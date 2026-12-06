package connector

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

func TestReplySizeRefusalIsPermanentAndReleasesNoPartialBody(t *testing.T) {
	reply := bodyReplyVersion(protocol.ContextInspect, struct{ Data string }{Data: strings.Repeat("x", protocol.MaxFrameBytes+1)}, protocol.WireVersion2)
	if len(reply.Body) != 0 || reply.Error == nil || reply.Error.Code != "resource_limit" || reply.Error.Component != "connector" || reply.Error.Stage != "response" || reply.Error.ReasonCode != "connector_reply_too_large" || reply.Error.NextAction != "inspect_response_limit" || reply.Error.Retryable {
		t.Fatalf("fixed encoded response bound was relabeled retryable occupancy: %+v", reply.Error)
	}
}

func TestLocalEarlyCapacityUsesNativeParityWithoutOpeningLegacyMetadata(t *testing.T) {
	for _, native := range []bool{false, true} {
		t.Run(fmt.Sprintf("native=%t", native), func(t *testing.T) {
			version := protocol.WireVersion2
			if native {
				version = protocol.WireVersion3
			}
			f := capacityAdapterFixture(t, version)
			for range cap(f.adapter.limits.ordinary) {
				f.adapter.limits.ordinary <- struct{}{}
			}
			defer func() {
				for len(f.adapter.limits.ordinary) > 0 {
					<-f.adapter.limits.ordinary
				}
			}()
			reply := f.adapter.Execute(t.Context(), f.command(protocol.ContextInspect))
			assertLocalCapacityReply(t, reply, version)
			if f.adapter.Status().Active != 0 || len(f.adapter.limits.ordinary) != cap(f.adapter.limits.ordinary) {
				t.Fatal("early refusal took CLI custody or released another permit")
			}
		})
	}
}

func assertLocalCapacityReply(t *testing.T, reply protocol.Reply, version int) {
	t.Helper()
	if reply.Error == nil || reply.Error.Code != "resource_limit" || !reply.Error.Retryable || len(reply.Body) != 0 {
		t.Fatalf("early permit denial lost its failure contract: %+v", reply.Error)
	}
	if version == protocol.WireVersion3 {
		if reply.Error.Component != "connector" || reply.Error.Stage != "native-control" || reply.Error.ReasonCode != "connector_ordinary_controls_full" || reply.Error.NextAction != "retry_later" {
			t.Fatalf("local Native-parity refusal lost owner facts: %+v", reply.Error)
		}
	} else if reply.Error.Component != "" || reply.Error.Stage != "" || reply.Error.ReasonCode != "" || reply.Error.NextAction != "" {
		t.Fatal("local legacy refusal acquired v3 metadata")
	}
	if err := reply.ValidateVersion(version); err != nil {
		t.Fatal(err)
	}
}

func TestPermitReasonsPreserveLaneOrderingAndReleasePartialAcquisition(t *testing.T) {
	for _, tc := range []struct {
		reason    string
		operation protocol.Operation
		lane      func(limits) chan struct{}
	}{
		{"connector_ordinary_controls_full", protocol.ContextInspect, func(l limits) chan struct{} { return l.ordinary }},
		{"connector_protected_controls_full", protocol.Cancel, func(l limits) chan struct{} { return l.urgent }},
		{"connector_admission_controls_full", protocol.Admit, func(l limits) chan struct{} { return l.admission }},
		{"connector_scan_controls_full", protocol.Status, func(l limits) chan struct{} { return l.scan }},
		{"connector_resolution_controls_full", protocol.ResolveProject, func(l limits) chan struct{} { return l.resolution }},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			l := newLimits()
			lane := tc.lane(l)
			for range cap(lane) {
				lane <- struct{}{}
			}
			_, err := l.acquire(tc.operation)
			got := capacityFailure(err)
			if got == nil || got.ReasonCode != tc.reason || !got.Retryable {
				t.Fatalf("wrong control lane refusal: %+v", got)
			}
			if len(lane) != cap(lane) {
				t.Fatal("refusal released another owner's permit")
			}
			if tc.reason != "connector_ordinary_controls_full" && len(l.ordinary) != 0 {
				t.Fatal("partial ordinary acquisition leaked")
			}
		})
	}
}

func TestIntakeClosingIsNotAFullQueueAndRejectUsesLegacyProjection(t *testing.T) {
	for _, closing := range []bool{false, true} {
		f := newFixture(t)
		s := &Service{adapter: f.adapter, ordinary: make(chan *job, 1), urgent: make(chan *job, 1), closing: closing}
		for _, lane := range []chan *job{s.ordinary, s.urgent} {
			lane <- &job{}
			err := s.enqueue(&job{}, lane)
			want := "connector_ordinary_intake_queue_full"
			if lane == s.urgent {
				want = "connector_protected_intake_queue_full"
			}
			if closing {
				want = "connector_intake_closing"
			}
			if got := capacityFailure(err); got == nil || got.ReasonCode != want {
				t.Fatalf("intake branch was guessed: %+v", got)
			}
			for _, version := range []int{protocol.Version, protocol.WireVersion2, protocol.WireVersion3} {
				assertIntakeProjection(t, s, f.command(protocol.Status), version, err, want, "")
			}
			// Filesystem v2 has an existing stage-bearing error contract.
			assertIntakeProjection(t, s, protocol.Command{Operation: protocol.FilesystemScopes, Root: protocol.WireContextGuard("root"), Body: encoded(t, protocol.FilesystemRequest{})}, 2, err, want, "intake")
		}
	}
}

func TestActiveControlCapacityIsNotExpiredAndMixedClaimsStayFaults(t *testing.T) {
	f := newFixture(t)
	p := &fakePeer{}
	ack := protocol.ControlInventoryAck{PolicyVersion: 1, CredentialMode: "regular", ProcessBoot: strings.Repeat("a", 32), BarrierID: strings.Repeat("b", 32), Generation: protocol.Generation{BootEpoch: "boot", Counter: 1}, Ready: true}
	s := &Service{owner: t.Context(), routing: routingState{acked: true, ack: ack, calls: make(map[protocol.ControlCall]bool)}}
	for i := range protocol.MaxActiveControls {
		s.routing.calls[protocol.ControlCall{RequestID: fmt.Sprintf("g:%d", i+1)}] = false
	}
	command := f.command(protocol.ContextInspect)
	incoming := p.control(t, command, 20)
	j := &job{control: incoming, command: command, connection: &connection{ctx: t.Context()}}
	_, capErr := s.claimControl(t.Context(), j)
	if got := capacityFailure(capErr); got == nil || got.ReasonCode != "connector_active_controls_full" {
		t.Fatalf("active owner did not report its cap: %+v", got)
	}
	for _, tc := range []struct {
		name string
		err  error
		code string
	}{
		{"actual active limit", capErr, "resource_limit"},
		{"join one", errors.Join(capErr), "resource_limit"},
		{"expiry preserved", ErrPending, "expired"},
		{"independent fault", errors.Join(capErr, errors.New("cleanup fixture")), "evidence_invalid"},
		{"repeated equal", errors.Join(capErr, capErr), "evidence_invalid"},
		{"ordinary wrapper", fmt.Errorf("fixture: %w", capErr), "evidence_invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reply := f.adapter.execute(t.Context(), command, acceptance{generation: f.adapter.Generation(), wireVersion: protocol.WireVersion3, claim: func(context.Context) error { return tc.err }})
			if reply.Error == nil || reply.Error.Code != tc.code || len(reply.Body) != 0 {
				t.Fatalf("claim fact changed: %+v", reply.Error)
			}
			if f.adapter.Status().Active != 0 || len(f.adapter.limits.ordinary) != 0 || incoming.claimed.Load() {
				t.Fatal("refused claim acquired CLI custody or leaked a permit")
			}
		})
	}
}

func TestCLICaptureLimitsArePermanentAndJoinAllOwners(t *testing.T) {
	for _, mode := range []string{"stdout", "stderr"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			f.state.Mode = mode
			f.writeState()
			reply := f.adapter.execute(t.Context(), f.command(protocol.Status), acceptance{generation: f.adapter.Generation(), wireVersion: protocol.WireVersion3})
			if reply.Error == nil || reply.Error.ReasonCode != "connector_"+mode+"_too_large" || reply.Error.Stage != "response" || reply.Error.Retryable || reply.Error.NextAction != "inspect_response_limit" || len(reply.Body) != 0 {
				t.Fatalf("capture overflow became occupancy or partial success: %+v", reply.Error)
			}
			if f.adapter.Status().Active != 0 {
				t.Fatal("oversized CLI capture did not join")
			}
		})
	}
}

func TestTemporaryStorageRefusalRetainsPrivateIdentityAndSafePublicFields(t *testing.T) {
	f := newFixture(t)
	cfg := *f.adapter.snapshot()
	cfg.TemporaryDirectory = filepath.Join(t.TempDir(), "absent")
	_, err := f.adapter.begin(t.Context(), &cfg)
	if !errors.Is(err, os.ErrNotExist) || !errors.Is(err, ErrCapacity) {
		t.Fatal("storage cause identity lost")
	}
	owner := &controlOwner{temporary: t.TempDir()}
	path, err := owner.file("control", []byte("fixture"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = owner.file("control", nil)
	if !errors.Is(err, os.ErrExist) {
		t.Fatal("exclusive control-file create failure lost")
	}
	failure := capacityFailure(err)
	if failure == nil || failure.ReasonCode != "connector_temporary_storage_unavailable" || failure.NextAction != "inspect_local_storage" || !failure.Retryable || strings.Contains(err.Error(), path) {
		t.Fatalf("temporary I/O was guessed or exposed: %+v", failure)
	}
	if got := failed(protocol.Status, errors.Join(err, errors.New("independent cleanup fixture"))); got.Error.Code == "resource_limit" {
		t.Fatal("independent cleanup was erased")
	}
}

func TestLegacyConversionErrorReentersCommonMetadataProjection(t *testing.T) {
	selection := protocol.FileSelection{ScopeID: protocol.SharedTempScope, RelativePath: "."}
	value := protocol.SelectionObservation{Selection: selection, Context: protocol.ContextBinding{Root: protocol.WireContextGuard("root"), Project: protocol.WireContextGuard("project")}, ObservedAt: time.Now(), Providers: []protocol.NativeProviderCapability{{Provider: "fixture", Authentication: "unknown", SupportedOptions: []string{strings.Repeat("a", 700<<10), strings.Repeat("b", 700<<10)}}}}
	if err := value.ValidateFor(protocol.SelectionRequest{Selection: selection}); err != nil {
		t.Fatal("legacy conversion fixture is not a valid boundary input", err)
	}
	reply := bodyReplyVersion(protocol.SelectProject, value, protocol.WireVersion3)
	if reply.Error != nil {
		t.Fatal("v3 fixture did not fit its supported body bound")
	}
	reply = projectControlReply(reply, protocol.WireVersion2, protocol.SelectProject, 0)
	if reply.Error == nil || reply.Error.Retryable || reply.Error.Component != "" || reply.Error.ReasonCode != "" || reply.Error.NextAction != "" || reply.Error.Stage != "response" || len(reply.Body) != 0 {
		t.Fatalf("legacy conversion skipped common projection or lost stage contract: %+v", reply.Error)
	}
	if err := reply.ValidateVersion(protocol.WireVersion2); err != nil {
		t.Fatal(err)
	}
}

type strictCapacityControl struct{ *fakeControl }

func (c strictCapacityControl) Reject(ctx context.Context, failure protocol.Failure) error {
	if err := (protocol.Reply{Operation: c.call.Operation, Error: &failure}).ValidateVersion(c.frame.Version); err != nil {
		return err
	}
	return c.fakeControl.Reject(ctx, failure)
}

func TestServiceCapacityRefusalUsesReceivedWireVersionBeforeAnyClaim(t *testing.T) {
	for _, version := range []int{1, 2, 3} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			f := capacityAdapterFixture(t, version)
			s := &Service{adapter: f.adapter, ordinary: make(chan *job, 1), urgent: make(chan *job, 1)}
			s.ordinary <- &job{}
			p := &fakePeer{}
			incoming := p.control(t, f.command(protocol.ContextInspect), 1)
			incoming.frame.Version = version
			if err := s.queueIncoming(t.Context(), &connection{}, strictCapacityControl{incoming}); err != nil {
				t.Fatal(err)
			}
			assertQueuedCapacityRefusal(t, f, incoming, version)
			// The decoder requires configured/peer equality before capacity.
			incoming = p.control(t, f.command(protocol.ContextInspect), 2)
			incoming.frame.Version = 4 - version
			if incoming.frame.Version == version {
				incoming.frame.Version = 1
			}
			if err := s.queueIncoming(t.Context(), &connection{}, strictCapacityControl{incoming}); err != nil {
				t.Fatal(err)
			}
			if !incoming.discarded.Load() || len(incoming.rejected) != 0 {
				t.Fatal("mismatched configured/peer wire acquired a capacity diagnosis")
			}
		})
	}
}

func capacityAdapterFixture(t *testing.T, version int) *fixture {
	t.Helper()
	if version == 1 {
		return newFixture(t)
	}
	f, _, _ := newWorkspaceFixture(t)
	if version == 3 {
		cfg := f.adapter.snapshot().Config
		cfg.NativeParity = true
		var err error
		f.adapter, err = NewAdapter(cfg, f.clock.now)
		if err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func assertQueuedCapacityRefusal(t *testing.T, f *fixture, incoming *fakeControl, version int) {
	t.Helper()
	select {
	case failure := <-incoming.rejected:
		if failure.Code != "resource_limit" || !failure.Retryable {
			t.Fatalf("valid intake did not refuse capacity: %+v", failure)
		}
		if version == 3 && failure.ReasonCode != "connector_ordinary_intake_queue_full" {
			t.Fatal("v3 owner fact lost")
		}
		if version != 3 && (failure.Component != "" || failure.ReasonCode != "" || failure.NextAction != "" || failure.Stage != "") {
			t.Fatal("legacy peer received new metadata")
		}
	default:
		t.Fatal("refusal was discarded or not emitted")
	}
	if incoming.claimed.Load() || len(f.adapter.limits.ordinary) != 0 {
		t.Fatal("intake refusal took CLI custody")
	}
}

func assertIntakeProjection(t *testing.T, s *Service, command protocol.Command, version int, cause error, want, legacyStage string) {
	t.Helper()
	p := &fakePeer{}
	incoming := p.control(t, command, 1)
	incoming.frame.Version = version
	if err := s.refuse(t.Context(), strictCapacityControl{incoming}, command, cause); err != nil {
		t.Fatal(err)
	}
	failure := <-incoming.rejected
	if version == protocol.WireVersion3 {
		if failure.ReasonCode != want || failure.Component != "connector" || failure.Stage != "intake" {
			t.Fatalf("v3 owner facts lost: %+v", failure)
		}
	} else if failure.Component != "" || failure.ReasonCode != "" || failure.NextAction != "" || failure.LastObservation != nil || failure.Stage != legacyStage {
		t.Fatalf("new intake metadata escaped legacy reply: %+v", failure)
	}
	if incoming.claimed.Load() {
		t.Fatal("refusal claimed a control")
	}
}
