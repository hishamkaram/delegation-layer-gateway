package registry

import (
	"context"
	"database/sql"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
)

// GetForInteraction supplies immutable attribution/spec only. Native remains
// the authority for current turn, interaction eligibility and delivery state.
func (s *Store) GetForInteraction(ctx context.Context, actor domain.Actor, id domain.OperationID) (domain.RecoveryView, error) {
	if actor.Validate() != nil || domain.RoutingToken(string(id)) != nil {
		return domain.RecoveryView{}, domain.ErrInvalid
	}
	return transaction(ctx, s, func(tx *sql.Tx) (domain.RecoveryView, error) {
		op, err := readOperation(ctx, tx, id)
		if err != nil {
			return domain.RecoveryView{}, err
		}
		if _, err = authorizeOperation(ctx, tx, actor, op, domain.TaskDispatch); err != nil {
			return domain.RecoveryView{}, err
		}
		if _, err = checkOpenContext(ctx, tx, op.view.Correlation); err != nil {
			return domain.RecoveryView{}, err
		}
		spec := knownSpecDigest(op)
		if spec == (domain.Digest{}) {
			return domain.RecoveryView{}, domain.Reject(domain.Pending)
		}
		if err = validateStoredIntent(op); err != nil {
			return domain.RecoveryView{}, err
		}
		return domain.RecoveryView{Correlation: op.view.Correlation, SpecDigest: spec}, nil
	})
}
