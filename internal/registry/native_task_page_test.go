package registry

import (
	"strings"
	"testing"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
)

func TestNativeHistoryPageChecksCurrentOperationAuthorityAndExactBoundedRows(t *testing.T) {
	f := newFixture(t)
	makeOwnedFixture(t, f)
	c := f.prepare(t, "attributed-history-row")
	bound := domain.OwnedRootBinding{Route: domain.RootRoute{Device: c.Destination.Device, Root: c.Context.Root}, Credential: f.credential, Connection: f.connection}
	local := domain.TaskID(strings.Repeat("a", 32))
	rows := []domain.TaskID{local, c.Task}
	requireOK(t, f.store.CheckNativeTaskPage(t.Context(), f.actor, bound, rows, f.now))
	policy := testOwnerPolicy()
	policy.Scopes = domain.ScopeSet{domain.TaskDispatch}
	requireOK(t, f.store.PutOwnerPolicy(t.Context(), f.actor.Principal, policy))
	requireCode(t, f.store.CheckNativeTaskPage(t.Context(), f.actor, bound, rows, f.now), domain.NotFound)
	requireOK(t, f.store.PutOwnerPolicy(t.Context(), f.actor.Principal, testOwnerPolicy()))
	requireOK(t, f.store.CheckNativeTaskPage(t.Context(), f.actor, bound, []domain.TaskID{local}, f.now))
	for _, invalid := range [][]domain.TaskID{{local, local}, {domain.TaskID("malformed")}} {
		if f.store.CheckNativeTaskPage(t.Context(), f.actor, bound, invalid, f.now) == nil {
			t.Fatal("malformed or duplicate page identity was accepted")
		}
	}
	var count int
	requireOK(t, f.store.db.QueryRowContext(t.Context(), "SELECT count(*) FROM operations").Scan(&count))
	if count != 1 {
		t.Fatal("history authorization imported local task records")
	}
}
