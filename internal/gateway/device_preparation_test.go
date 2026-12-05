package gateway

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

func devicePreparationFixture(t *testing.T) (*dispatchFixture, SelectedPreparation) {
	t.Helper()
	f, input, observed := protectedFixture(t)
	input.Selection = protocol.FileSelection{AbsolutePath: "/alias/../project"}
	input.Request.Native.Version = 2
	input.Request.Native.DefaultPolicy = "gateway-v2"
	input.Request.Native.Interactive = true
	observed.DevicePath = domain.DevicePathConstraint{Version: 1}
	observed.WorkspaceGuard = ""
	observed.Features = append(observed.Features, protocol.FeatureGatewayPermissionV2, protocol.FeatureDevicePathContext)
	f.service.targeted = protectedSelectionInspector{observation: observed}
	f.link.snapshot.WireVersion = protocol.WireVersion3
	f.link.snapshot.CapabilitiesV2.Access = &domain.AccessPolicy{Mode: domain.AccessUnrestricted, Revision: 7}
	return f, input
}

func TestDevicePreparationOmittedRevisionReplaySurvivesPolicyChangeOfflineAndDisposedBody(t *testing.T) {
	f, input := devicePreparationFixture(t)
	prepared, err := f.service.PrepareSelected(t.Context(), f.actor, input)
	dispatchOK(t, err)
	if prepared.Correlation.Route.AccessRevision != 7 || prepared.Correlation.Route.AbsolutePath != input.Selection.AbsolutePath {
		t.Fatal("fresh preparation lost captured revision or OS path spelling")
	}
	view, err := f.store.GetForDispatch(t.Context(), f.actor, prepared.Correlation.Operation, f.now)
	dispatchOK(t, err)
	command, err := admissionCommand(view.Operation.Correlation, view.Request)
	dispatchOK(t, err)
	var admission protocol.Admission
	dispatchOK(t, protocol.DecodeStrict(command.Body, &admission, protocol.MaxFrameBytes))
	if !admission.Native.Interactive {
		t.Fatal("interactive intent was omitted from provider admission")
	}
	_, err = f.store.ExpireUnsent(t.Context(), f.now.Add(domain.DraftTTL))
	dispatchOK(t, err)
	f.link.snapshot.CapabilitiesV2.Access.Revision = 8
	f.link.snapshot = LinkSnapshot{} // Replay must not need a connected peer.
	f.service.targeted = nil
	f.entropy.deny = true
	got, replayErr := f.service.PrepareSelected(t.Context(), f.actor, input)
	dispatchOK(t, replayErr)
	if got != prepared {
		t.Fatal("acknowledgement loss minted replacement work")
	}
	changed := input
	changed.Selection.AccessRevision = 8
	_, err = f.service.PrepareSelected(t.Context(), f.actor, changed)
	dispatchCode(t, err, domain.Conflict)
	changed = input
	changed.Request.Native.Interactive = false
	_, err = f.service.PrepareSelected(t.Context(), f.actor, changed)
	dispatchCode(t, err, domain.Conflict)
	changed = input
	changed.Request.Brief = "changed intent"
	_, err = f.service.PrepareSelected(t.Context(), f.actor, changed)
	dispatchCode(t, err, domain.Conflict)
	dispatchOK(t, f.store.PutOwnerPolicy(t.Context(), f.actor.Principal, domain.OwnerPolicy{Enabled: false, Scopes: f.actor.Scopes, MaxDevices: 1}))
	_, err = f.service.PrepareSelected(t.Context(), f.actor, input)
	dispatchCode(t, err, domain.Forbidden)
	if f.link.reserves != 0 {
		t.Fatal("replay sent Native work")
	}
}

func TestInteractiveIntentIsAdditiveAndCommitted(t *testing.T) {
	input, _ := selectedPreparationExample()
	input.Request.Native.Version = 2
	input.Request.Native.DefaultPolicy = "gateway-v2"
	plain, err := selectedInputDigest(input)
	dispatchOK(t, err)
	raw, err := json.Marshal(wireNativeOptions(input.Request.Native))
	dispatchOK(t, err)
	if strings.Contains(string(raw), "interactive") {
		t.Fatal("false changed omitted legacy options bytes")
	}
	input.Request.Native.Interactive = true
	interactive, err := selectedInputDigest(input)
	dispatchOK(t, err)
	if interactive == plain || !wireNativeOptions(input.Request.Native).Interactive {
		t.Fatal("interactive intent escaped commitment or forwarding")
	}
}

type deviceContinuationReplayStore struct {
	DispatchStore
	saved   domain.PreparedOperation
	digest  domain.Digest
	parents int
}

func (s *deviceContinuationReplayStore) LookupPreparationRevision(ctx context.Context, actor domain.Actor, device domain.DeviceID, _ domain.RequestID) (uint64, bool, error) {
	_, err := s.AuthorizeOwnedDevice(ctx, domain.OwnedDeviceRequest{Actor: actor, Device: device, Scope: domain.TaskDispatch})
	return s.saved.Correlation.Route.AccessRevision, err == nil, err
}

func (s *deviceContinuationReplayStore) LookupPreparation(_ context.Context, _ domain.Actor, _ domain.DeviceID, _ domain.RequestID, digest domain.Digest) (domain.PreparedOperation, bool, error) {
	if digest != s.digest {
		return domain.PreparedOperation{}, false, domain.Reject(domain.Conflict)
	}
	return s.saved, true, nil
}

func (s *deviceContinuationReplayStore) GetForContinuation(context.Context, domain.Actor, domain.OperationID) (domain.RecoveryView, error) {
	s.parents++
	return domain.RecoveryView{}, domain.Reject(domain.NotFound)
}

func TestDeviceContinuationReplayCapturesOriginalRevisionBeforeMissingParent(t *testing.T) {
	f, _ := devicePreparationFixture(t)
	selection := protocol.FileSelection{Version: 2, ScopeID: protocol.DeviceFilesystemScope, AbsolutePath: "/saved/project", AccessRevision: 7}
	input := ContinuationPreparation{Device: "device", RequestID: domain.RequestID(strings.Repeat("d", 32)), Predecessor: "missing-parent", Selection: &selection, Overrides: domain.ContinuationOverrides{Version: 1, Budget: "30s"}}
	request, selector, err := input.request()
	dispatchOK(t, err)
	digest, err := domain.ContinuationInputDigestV2(input.Device, input.Predecessor, selector, request.SelectionExplicit, input.Overrides, false, domain.Digest{})
	dispatchOK(t, err)
	saved := domain.PreparedOperation{Correlation: domain.Correlation{Operation: "original-successor", Route: domain.OperationRoute{Version: 2, AccessRevision: 7}}}
	store := &deviceContinuationReplayStore{DispatchStore: f.store, saved: saved, digest: digest}
	f.service.store = store
	selection.AccessRevision = 0
	f.link.snapshot = LinkSnapshot{}
	f.entropy.deny = true
	got, err := f.service.PrepareContinuation(t.Context(), f.actor, input)
	dispatchOK(t, err)
	if got != saved || store.parents != 0 || f.link.reserves != 0 || f.entropy.reads != 0 {
		t.Fatal("continuation retry consulted mutable dependencies or minted work")
	}
	selection.AccessRevision = 8
	_, err = f.service.PrepareContinuation(t.Context(), f.actor, input)
	dispatchCode(t, err, domain.Conflict)
}
