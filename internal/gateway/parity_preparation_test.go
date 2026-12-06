package gateway

import (
	"context"
	"strings"
	"testing"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
)

type legacyContinuationStore struct {
	DispatchStore
	digest           domain.Digest
	saved            domain.PreparedOperation
	lookups, parents int
}

func (s *legacyContinuationStore) LookupPreparation(_ context.Context, _ domain.Actor, _ domain.DeviceID, _ domain.RequestID, digest domain.Digest) (domain.PreparedOperation, bool, error) {
	s.lookups++
	if digest == s.digest {
		return s.saved, true, nil
	}
	return domain.PreparedOperation{}, false, domain.Reject(domain.Conflict)
}

func (s *legacyContinuationStore) GetForContinuation(context.Context, domain.Actor, domain.OperationID) (domain.RecoveryView, error) {
	s.parents++
	return domain.RecoveryView{}, domain.Reject(domain.NotFound)
}

func TestParityContinuationRetryFindsExactLegacyDigestBeforeMissingParent(t *testing.T) {
	f := newDispatchFixture(t)
	i := ContinuationPreparation{RequestID: domain.RequestID(strings.Repeat("d", 32)), Device: "device", Predecessor: "lost-parent", Overrides: domain.ContinuationOverrides{Version: 1}}
	digest, err := domain.ContinuationInputDigestV1(i.Device, i.Predecessor, domain.RequestSelector{}, false, i.Overrides, false, domain.Digest{})
	dispatchOK(t, err)
	store := &legacyContinuationStore{DispatchStore: f.store, digest: digest, saved: domain.PreparedOperation{Correlation: domain.Correlation{RequestVersion: domain.CompactRequestVersion, Operation: "original-successor"}}}
	f.service.store = store
	f.entropy.deny = true
	got, err := f.service.PrepareContinuation(t.Context(), f.actor, i)
	dispatchOK(t, err)
	if got != store.saved || store.lookups != 2 || store.parents != 0 || f.entropy.reads != 0 || f.link.reserves != 0 {
		t.Fatal("legacy retry changed the preimage or consulted missing mutable dependencies")
	}
}
