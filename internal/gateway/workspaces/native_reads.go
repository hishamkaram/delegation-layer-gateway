package workspaces

import (
	"context"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/gateway"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

// ObserveNativeTask reads local or attributed tasks without importing an origin,
// registering an operation, or acquiring task mutation authority.
func (s *Service) ObserveNativeTask(ctx context.Context, actor domain.Actor, device domain.DeviceID, q protocol.NativeTaskQuery) (observation gateway.MetadataObservation[protocol.NativeTaskPage], err error) {
	if q.Validate() != nil {
		return observation, domain.ErrInvalid
	}
	body, err := protocol.Encode(q, protocol.MaxFrameBytes)
	if err != nil {
		return observation, err
	}
	var page protocol.NativeTaskPage
	source, err := s.exchangeOwnedMetadata(ctx, actor, device, protocol.NativeTaskReadOp, body, func(reply protocol.Reply, root domain.RootGuard) error {
		if protocol.DecodeReplyBody(reply.Body, &page, protocol.WireVersion3, protocol.NativeTaskReadOp) != nil || page.ValidateFor(q, string(root)) != nil {
			return domain.Reject(domain.EvidenceInvalid)
		}
		return nil
	})
	if err != nil {
		return observation, err
	}
	if q.Operation == "list" {
		source.Tasks = make([]domain.TaskID, len(page.Read.History.Entries))
		for i, row := range page.Read.History.Entries {
			source.Tasks[i] = domain.TaskID(row.TaskID)
		}
		if err = s.CheckMetadataObservation(ctx, actor, source, nil); err != nil {
			return observation, err
		}
	}
	return gateway.MetadataObservation[protocol.NativeTaskPage]{Value: page, Source: source}, nil
}

func (s *Service) ObserveNativeCatalog(ctx context.Context, actor domain.Actor, device domain.DeviceID, q protocol.NativeCatalogQuery) (observation gateway.MetadataObservation[domain.NativeCatalogRead], err error) {
	if q.Validate() != nil {
		return observation, domain.ErrInvalid
	}
	body, err := protocol.Encode(q, protocol.MaxFrameBytes)
	if err != nil {
		return observation, err
	}
	var value domain.NativeCatalogRead
	source, err := s.exchangeOwnedMetadata(ctx, actor, device, protocol.NativeCatalogReadOp, body, func(reply protocol.Reply, root domain.RootGuard) error {
		if protocol.DecodeReplyBody(reply.Body, &value, protocol.WireVersion3, protocol.NativeCatalogReadOp) != nil || protocol.ValidateNativeCatalog(value, q, string(root)) != nil {
			return domain.Reject(domain.EvidenceInvalid)
		}
		return nil
	})
	if err != nil {
		return observation, err
	}
	return gateway.MetadataObservation[domain.NativeCatalogRead]{Value: value, Source: source}, nil
}
