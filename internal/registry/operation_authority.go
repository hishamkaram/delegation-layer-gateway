package registry

import (
	"context"
	"database/sql"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
)

// CheckOperationAuthority binds a derived response to the original immutable
// operation under current authority. Cached correlations never become grants.
func (s *Store) CheckOperationAuthority(ctx context.Context, actor domain.Actor, c domain.Correlation, scope domain.Scope) error {
	if actor.Validate() != nil || c.Validate() != nil || !scope.IsTask() {
		return domain.ErrInvalid
	}
	_, err := transaction(ctx, s, func(tx *sql.Tx) (struct{}, error) {
		op, err := readOperation(ctx, tx, c.Operation)
		if err != nil {
			return struct{}{}, err
		}
		if op.view.Correlation != c {
			return struct{}{}, domain.Reject(domain.EvidenceInvalid)
		}
		_, err = authorizeOperation(ctx, tx, actor, op, scope)
		return struct{}{}, err
	})
	return err
}

func (s *Store) CheckOperationAccess(ctx context.Context, actor domain.Actor, id domain.OperationID, scope domain.Scope) error {
	if actor.Validate() != nil || domain.Token(string(id)) != nil || !scope.IsTask() {
		return domain.ErrInvalid
	}
	_, err := transaction(ctx, s, func(tx *sql.Tx) (struct{}, error) {
		op, err := readOperation(ctx, tx, id)
		if err != nil {
			return struct{}{}, err
		}
		_, err = authorizeOperation(ctx, tx, actor, op, scope)
		return struct{}{}, err
	})
	return err
}
