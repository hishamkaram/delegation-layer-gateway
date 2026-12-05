package mcpadapter

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/gateway"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

func mcpAcceptedContext(root, id, spec, observed string) protocol.NativeStatusErrorContext {
	evidence := strings.Repeat("3", 64)
	outcome := &domain.NativeTaskOutcomeRecord{SchemaVersion: 1, RootID: strings.Repeat("4", 32), TaskID: id, SpecSHA256: spec, MetaSHA256: strings.Repeat("5", 64), EvidenceSHA256: evidence, Verdict: "committed", Payload: domain.NativeTaskPayloadDescriptor{Basename: "result.txt", SHA256: strings.Repeat("6", 64), Length: 17}}
	return protocol.NativeStatusErrorContext{Root: root, TaskID: id, SpecSHA256: spec, RefreshFailed: true, Facts: domain.NativeTaskFacts{Version: 1, Source: "native_current", ObservedAt: observed, Admission: "admitted", Liveness: "undetermined", Publication: "committed", Provider: domain.NativeTasklifecycleCurrentProviderObservation{Liveness: "undetermined"}, Closure: domain.NativeTasklifecycleCurrentClosureObservation{State: "unproven"}, Outcome: outcome, EvidenceSHA256: evidence}}
}

func attributedNativeErrorFixture(t *testing.T, recorder *responseRevokeRecorder) (*fixture, OperationInput, *gateway.RemoteError) {
	t.Helper()
	f := newRecordedFixture(t, 1, recorder)
	session := f.session(t, "alice")
	prepared := decodeResult[Prepared](t, f.call(t, session, "prepare_dispatch", args(t, prepareFixture("literal brief"))))
	if prepared.Data == nil {
		t.Fatal("preparation failed")
	}
	input := OperationInput{OperationID: prepared.Data.OperationID}
	sent := decodeResult[Operation](t, f.call(t, session, "dispatch_task", args(t, input)))
	if sent.Data == nil || sent.Error != nil {
		t.Fatal("dispatch fixture failed")
	}
	view, err := f.store.GetOperation(t.Context(), f.alice, domain.OperationID(input.OperationID))
	check(t, err)
	c := view.Correlation
	f.link.snapshot.WireVersion = protocol.WireVersion3
	f.link.snapshot.CapabilitiesV2 = &protocol.CapabilityReportV2{ObservedAt: f.clock.now(), Root: &protocol.RootCapability{Root: string(c.Context.Root), ContractVersion: 1, Features: []string{protocol.FeatureNamespaceAdmission, protocol.FeatureNamespaceMutationLease, protocol.WorkspaceFeature}}}
	check(t, f.link.snapshot.CapabilitiesV2.Validate())
	facts := mcpAcceptedContext(string(c.Context.Root), string(c.Task), view.Observation.SpecDigest.Hex(), f.clock.now().Format("2006-01-02T15:04:05.999999999Z07:00"))
	source := &gateway.NativeErrorSource{Operation: &gateway.NativeOperationErrorSource{Correlation: c, Binding: domain.OwnedRootBinding{Route: domain.RootRoute{Device: c.Destination.Device, Root: c.Context.Root}, Credential: f.link.snapshot.Credential, Connection: f.link.snapshot.Connection}}}
	failure := &gateway.RemoteError{Failure: protocol.Failure{Code: "pending", Component: "native", Stage: "observe", NextAction: "retry_later", LastObservation: &facts}, NativeSource: source}
	f.adapter.options.Operations = staleOperationBackend{Operations: f.service, view: view, failure: failure}
	return f, input, failure
}

func TestNativeErrorObservationPreservesAttributionAndAcceptedOutcomeWithoutSuccess(t *testing.T) {
	f, input, failure := attributedNativeErrorFixture(t, &responseRevokeRecorder{})
	raw := f.call(t, f.session(t, "alice"), "get_task_status", args(t, input))
	result := decodeResult[Operation](t, raw)
	assertNativeErrorObservation(t, result, input.OperationID)
	encoded, err := json.Marshal(raw)
	check(t, err)
	if strings.Contains(string(encoded), failure.Failure.LastObservation.Root) || strings.Contains(string(encoded), "root_token") {
		t.Fatal("private routing guard crossed Native error projection")
	}
}

func assertNativeErrorObservation(t *testing.T, result Envelope[Operation], operation string) {
	t.Helper()
	if result.Data != nil || result.Error == nil || result.Error.NativeObservation == nil {
		if result.Error != nil {
			t.Fatalf("Native context withheld: code=%s stage=%s reason=%s", result.Error.Code, result.Error.Stage, result.Error.ReasonCode)
		}
		t.Fatal("failed refresh became successful data")
	}
	value := result.Error.NativeObservation
	if result.Error.LastObservation == nil || !result.Error.LastObservation.Observation.Stale || !value.RefreshFailed || value.OperationID != operation || value.Facts.Outcome == nil || value.Facts.Closure.State != "unproven" {
		t.Fatal("Native context fabricated attribution, freshness or closure")
	}
}

func TestNativeErrorObservationIsWithheldAfterFinalAuthorizationOrSourceChange(t *testing.T) {
	for _, phase := range []string{"revocation", "root", "connection"} {
		t.Run(phase, func(t *testing.T) {
			recorder := &responseRevokeRecorder{}
			f, input, failure := attributedNativeErrorFixture(t, recorder)
			recorder.revoke = func() {
				switch phase {
				case "revocation":
					check(t, f.store.RevokeGrant(t.Context(), domain.GrantKey{Principal: f.alice.Principal, Destination: failure.NativeSource.Operation.Correlation.Destination}))
				case "root":
					f.link.snapshot.CapabilitiesV2.Root.Root = protocol.WireContextGuard("replaced-root")
				case "connection":
					f.link.snapshot.Connection.Counter++
				}
			}
			recorder.armed = true
			result := decodeResult[Operation](t, f.call(t, f.session(t, "alice"), "get_task_status", args(t, input)))
			if result.Data != nil || result.Error == nil || result.Error.NativeObservation != nil || result.Error.LastObservation != nil {
				t.Fatal("Native or historical facts crossed a revoked or retargeted final output gate")
			}
		})
	}
}

func TestNativeErrorProjectionUsesExistingLargeEnvelopeAndSingleByteOwner(t *testing.T) {
	f, input, failure := attributedNativeErrorFixture(t, &responseRevokeRecorder{})
	// This typed wire-boundary stress payload exceeds Native's current journal
	// state cap. It proves public encoding and charging, not Native acceptance.
	facts := &failure.Failure.LastObservation.Facts
	facts.Interaction = &domain.NativeTaskInteractionState{TurnID: "turn", Capabilities: domain.NativeTaskInteractionCapabilities{Clarification: true}, PendingRequests: []domain.NativeTaskInteractionRequest{
		{ID: "one", TurnID: "turn", Questions: []domain.NativeTaskInteractionQuestion{{ID: "q-one", Text: strings.Repeat("x", 620000), FreeText: true}}},
		{ID: "two", TurnID: "turn", Questions: []domain.NativeTaskInteractionQuestion{{ID: "q-two", Text: strings.Repeat("y", 620000), FreeText: true}}},
	}}
	check(t, failure.Failure.LastObservation.Validate())
	raw := f.call(t, f.session(t, "alice"), "get_task_status", args(t, input))
	encoded, err := protocol.Encode(raw.StructuredContent, protocol.MaxFrameBytesV3)
	check(t, err)
	var result Envelope[Operation]
	check(t, protocol.DecodeStrictVersion(encoded, &result, protocol.MaxFrameBytesV3, protocol.WireVersion3))
	assertNativeErrorObservation(t, result, input.OperationID)
	if len(encoded) <= protocol.MaxFrameBytes || len(result.Error.NativeObservation.Facts.Interaction.PendingRequests[1].Questions[0].Text) != 620000 {
		t.Fatal("large typed Native error context was cut or lowered to the legacy bound")
	}
	hold, err := f.adapter.responseBudget.scope(0, false)
	check(t, err)
	t.Cleanup(hold.close)
	f.adapter.options.Operations = &resultPressureOperations{Operations: f.adapter.options.Operations, budget: f.adapter.responseBudget, hold: hold}
	limited := decodeResult[Operation](t, f.call(t, f.session(t, "alice"), "get_task_status", args(t, input)))
	if limited.Error == nil || limited.Error.Code != "resource_limit" || limited.Error.OperationID != input.OperationID || limited.Error.NativeObservation != nil || limited.Error.LastObservation != nil {
		t.Fatal("large error context escaped aggregate capacity or lost retained identity")
	}
}

type localNativeErrorBackend struct {
	nativeReadBackend
	failure *gateway.RemoteError
}

func (b *localNativeErrorBackend) ObserveNativeTask(ctx context.Context, actor domain.Actor, _ domain.DeviceID, q protocol.NativeTaskQuery) (gateway.MetadataObservation[protocol.NativeTaskPage], error) {
	if q.Operation != "status" {
		return gateway.MetadataObservation[protocol.NativeTaskPage]{}, domain.ErrInvalid
	}
	if err := b.CheckMetadataObservation(ctx, actor, *b.failure.NativeSource.Metadata, nil); err != nil {
		return gateway.MetadataObservation[protocol.NativeTaskPage]{}, err
	}
	return gateway.MetadataObservation[protocol.NativeTaskPage]{}, b.failure
}

func TestLocalNativeErrorContextRechecksOwnerPolicyAtFinalHTTPGate(t *testing.T) {
	recorder := &responseRevokeRecorder{}
	backend := &localNativeErrorBackend{}
	f := newConfiguredFixture(t, 0, recorder, func(options *Options) { options.Workspaces = backend })
	device := ownedFilesystemDevice(t, f)
	id := strings.Repeat("a", 32)
	source := testMetadataSource(device, protocol.NativeTaskReadOp)
	source.Task = domain.TaskID(id)
	facts := mcpAcceptedContext(string(source.Binding.Route.Root), id, strings.Repeat("2", 64), f.clock.now().Format("2006-01-02T15:04:05.999999999Z07:00"))
	backend.failure = &gateway.RemoteError{Failure: protocol.Failure{Code: "pending", LastObservation: &facts}, NativeSource: &gateway.NativeErrorSource{Metadata: &source}}
	backend.metadataCheck = func(ctx context.Context, actor domain.Actor, received gateway.MetadataSource, _ domain.ScopeSet) error {
		if received.Task != source.Task || received.Binding != source.Binding {
			return domain.Reject(domain.EvidenceInvalid)
		}
		_, err := f.store.AuthorizeOwnedDevice(ctx, domain.OwnedDeviceRequest{Actor: actor, Device: device, Scope: domain.TaskRead})
		return err
	}
	session := f.session(t, "read")
	input := args(t, NativeTaskRef{DeviceID: string(device), TaskID: id})
	first := decodeResult[NativeTaskData](t, f.call(t, session, "get_native_task_status", input))
	if first.Data != nil || first.Error == nil || first.Error.NativeObservation == nil || first.Error.NativeObservation.OperationID != "" {
		t.Fatal("local Native error lost its own read identity or forged an operation")
	}
	recorder.revoke = func() {
		check(t, f.store.PutOwnerPolicy(t.Context(), f.alice.Principal, domain.OwnerPolicy{Enabled: true, Scopes: domain.ScopeSet{domain.TaskDispatch}, MaxDevices: 1}))
	}
	recorder.armed = true
	denied := decodeResult[NativeTaskData](t, f.call(t, session, "get_native_task_status", input))
	if denied.Data != nil || denied.Error == nil || denied.Error.Code != "not_found" || denied.Error.NativeObservation != nil || denied.Error.LastObservation != nil {
		t.Fatal("revoked local Native facts crossed the final current-owner policy gate")
	}
}
