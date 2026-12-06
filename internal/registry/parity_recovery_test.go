package registry

import (
	"encoding/base64"
	"testing"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

func parityPreparation(t *testing.T, f *fixture, label string) domain.Preparation {
	t.Helper()
	input := compactPreparation(t, f, label, domain.RequestKindDispatch)
	c := &input.Correlation
	c.RequestVersion = domain.NativeParityRequestVersion
	input.Request.Native.Version, input.Request.Native.DefaultPolicy = 2, "gateway-v2"
	input.Request.Native.Permission = ""
	c.Route = domain.OperationRoute{Version: 2, RequestID: c.Route.RequestID, InputFormat: domain.DispatchInputV2, ScopeID: protocol.DeviceFilesystemScope, AbsolutePathBase64: base64.StdEncoding.EncodeToString([]byte("/raw/\xff")), AccessRevision: 7, DevicePath: domain.DevicePathConstraint{Version: 1}}
	digest, err := domain.DispatchInputDigestV2(c.Destination.Device, c.Route.Selector(), input.Request.Options(), c.BriefDigest)
	c.Route.InputDigest = must(t, digest, err)
	digest, err = domain.RequestDigest(*c, input.Request)
	c.RequestDigest = must(t, digest, err)
	return input
}

func TestParityPreparationReloadRetainsExactByteSelectorAndOmittedPermissionIntent(t *testing.T) {
	f := newFixture(t)
	removeOwnedFixtureProjects(t, f)
	input := parityPreparation(t, f, "parity-byte-preparation")
	prepared, err := f.store.Prepare(t.Context(), f.actor, input)
	original := must(t, prepared, err)
	f.restart(t)
	view, err := f.store.GetForDispatch(t.Context(), f.actor, original.Correlation.Operation, f.now)
	got := must(t, view, err)
	if got.Operation.Correlation != original.Correlation || got.Request.Native != input.Request.Native || got.Request.Native.Permission != "" || got.Request.Native.DefaultPolicy != "gateway-v2" {
		t.Fatal("reload resolved a Native default or changed byte selector identity")
	}
	_, err = f.store.ExpireUnsent(t.Context(), f.now.Add(domain.DraftTTL))
	requireOK(t, err)
	replay, found, err := f.store.LookupPreparation(t.Context(), f.actor, input.Correlation.Destination.Device, input.Correlation.Route.RequestID, input.Correlation.Route.InputDigest)
	requireOK(t, err)
	if !found || replay != original {
		t.Fatal("expired v5 draft lost its original replay identity")
	}
}

func TestParityCanonicalImportRestoresOriginalBindingWithoutRequestedOptions(t *testing.T) {
	f := newFixture(t)
	removeOwnedFixtureProjects(t, f)
	input := parityPreparation(t, f, "parity-import")
	prepared, err := f.store.Prepare(t.Context(), f.actor, input)
	original := must(t, prepared, err).Correlation
	receipt := compactReceipt(t, original)
	_, err = f.store.db.ExecContext(t.Context(), "DELETE FROM operations WHERE id=?", original.Operation)
	requireOK(t, err)
	page := compactRestorePage(t, f)
	page.Entries = []domain.ImportedInventoryEntry{{Existing: &domain.CanonicalInventoryExisting{Receipt: receipt, Observation: domain.DelegateObservation{Kind: domain.Existing, ObservedAt: f.now, SpecDigest: receipt.Binding.SpecDigest}}}}
	result, err := f.store.ApplyImportedInventoryPage(t.Context(), page)
	if !must(t, result, err).CanonicalComplete {
		t.Fatal("v5 inventory did not retain canonical completeness")
	}
	f.restart(t)
	replay, found, err := f.store.LookupPreparation(t.Context(), f.actor, original.Destination.Device, original.Route.RequestID, original.Route.InputDigest)
	requireOK(t, err)
	if !found || replay.Correlation != original {
		t.Fatal("v5 recovery changed route, defaults commitment or original identity")
	}
	assertRestoredCompactState(t, f, original.Operation, false)
}
