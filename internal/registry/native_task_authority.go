package registry

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
)

// checkKnownNativeTask preserves the original authority of attributed tasks.
// Absence is a local read reference, never an imported Gateway operation.
func checkKnownNativeTask(ctx context.Context, tx *sql.Tx, actor domain.Actor, route domain.RootRoute, task string) error {
	if task == "" {
		return nil
	}
	if domain.TaskID(task).Validate() != nil {
		return domain.ErrInvalid
	}
	var id domain.OperationID
	err := tx.QueryRowContext(ctx, "SELECT id FROM operations WHERE kind='attributed' AND device=? AND root_guard=? AND task=?", route.Device, route.Root, task).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	op, err := readOperation(ctx, tx, id)
	if err != nil {
		return err
	}
	_, err = authorizeOperation(ctx, tx, actor, op, domain.TaskRead)
	return err
}

func (s *Store) CheckNativeTaskMetadata(ctx context.Context, actor domain.Actor, binding domain.OwnedRootBinding, task domain.TaskID, now time.Time) error {
	_, err := transaction(ctx, s, func(tx *sql.Tx) (struct{}, error) {
		if err := checkWorkspaceMetadata(ctx, tx, actor, domain.ScopeSet{domain.TaskRead}, binding, now); err != nil {
			return struct{}{}, err
		}
		return struct{}{}, checkKnownNativeTask(ctx, tx, actor, binding.Route, string(task))
	})
	return err
}

func (s *Store) CheckNativeTaskPage(ctx context.Context, actor domain.Actor, binding domain.OwnedRootBinding, tasks []domain.TaskID, now time.Time) error {
	if len(tasks) > 200 {
		return domain.ErrInvalid
	}
	seen := make(map[domain.TaskID]bool, len(tasks))
	for _, id := range tasks {
		if id.Validate() != nil || seen[id] {
			return domain.ErrInvalid
		}
		seen[id] = true
	}
	_, err := transaction(ctx, s, func(tx *sql.Tx) (struct{}, error) {
		if err := checkWorkspaceMetadata(ctx, tx, actor, domain.ScopeSet{domain.TaskRead}, binding, now); err != nil {
			return struct{}{}, err
		}
		for _, id := range tasks {
			if err := checkKnownNativeTask(ctx, tx, actor, binding.Route, string(id)); err != nil {
				return struct{}{}, err
			}
		}
		return struct{}{}, nil
	})
	return err
}
