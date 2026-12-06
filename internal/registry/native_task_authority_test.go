package registry

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
)

func nativeTaskReadCheck(t *testing.T, f *fixture, route domain.RootRoute, task domain.TaskID) error {
	t.Helper()
	_, err := transaction(t.Context(), f.store, func(tx *sql.Tx) (struct{}, error) {
		return struct{}{}, checkKnownNativeTask(t.Context(), tx, f.actor, route, string(task))
	})
	return err
}

func TestNativeTaskReferencePreservesKnownOperationGrantAndNeverImportsLocalTask(t *testing.T) {
	f := newFixture(t)
	c := f.prepare(t, "attributed-task")
	route := domain.RootRoute{Device: c.Destination.Device, Root: c.Context.Root}
	requireOK(t, nativeTaskReadCheck(t, f, route, c.Task))
	requireOK(t, f.store.RevokeGrant(t.Context(), domain.GrantKey{Principal: f.actor.Principal, Destination: c.Destination}))
	requireCode(t, nativeTaskReadCheck(t, f, route, c.Task), domain.NotFound)
	// An unknown Native ID remains only a read reference. It is not turned into
	// an operation even when no original per-project grant exists.
	local := domain.TaskID(strings.Repeat("a", 32))
	requireOK(t, nativeTaskReadCheck(t, f, route, local))
	var count int
	requireOK(t, f.store.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM operations").Scan(&count))
	if count != 1 {
		t.Fatal("a local task read imported an operation")
	}
	// A different root does not authorize or retarget this known correlation.
	changed := c
	changed.Context.Root = domain.RootGuard("changed")
	if err := f.store.CheckOperationAuthority(t.Context(), f.actor, changed, domain.TaskRead); err == nil {
		t.Fatal("derived response changed immutable root identity")
	}
}
