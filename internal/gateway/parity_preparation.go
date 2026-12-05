package gateway

import (
	"context"
	"errors"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

func selectedInputDigest(input SelectedPreparation) (domain.Digest, error) {
	brief := domain.Hash([]byte(input.Request.Brief))
	if input.Request.Native.Version == 2 {
		return domain.DispatchInputDigestV2(input.Device, input.Selection.DomainSelector(), input.Request.Options(), brief)
	}
	return domain.DispatchInputDigestV1(input.Device, input.Selection.DomainSelector(), input.Request.Options(), brief)
}

// A caller retry supplies the same user intent, while the new MCP server adds a
// new default-policy version. Only an already-owned matching old preimage may
// resolve that key; no historical body or digest is rewritten or sent here.
func (s *Service) lookupLegacyPreparation(ctx context.Context, actor domain.Actor, input SelectedPreparation, original error) (domain.PreparedOperation, bool, error) {
	var conflict *domain.Error
	if input.Request.Native.Version != 2 || input.Selection.Device() || !errors.As(SoleError(original), &conflict) || conflict.Code != domain.Conflict {
		return domain.PreparedOperation{}, false, original
	}
	legacy := input
	legacy.Request.Native.Version, legacy.Request.Native.DefaultPolicy = 1, ""
	digest, err := selectedInputDigest(legacy)
	if err != nil {
		return domain.PreparedOperation{}, false, original
	}
	previous, found, err := s.store.LookupPreparation(ctx, actor, input.Device, input.RequestID, digest)
	if err != nil || !found || previous.Correlation.RequestVersion != domain.CompactRequestVersion {
		if err != nil {
			return domain.PreparedOperation{}, false, err
		}
		return domain.PreparedOperation{}, false, original
	}
	return previous, true, nil
}

func parityOperationRoute(selection protocol.FileSelection, request domain.RequestID, digest domain.Digest, format domain.InputFormat, observed protocol.SelectionObservation) domain.OperationRoute {
	return domain.OperationRoute{Version: 2, RequestID: request, InputDigest: digest, InputFormat: format, ScopeID: selection.ScopeID, RelativePath: selection.RelativePath, AbsolutePath: selection.AbsolutePath, AbsolutePathBase64: selection.AbsolutePathBase64, AccessRevision: selection.AccessRevision, WorkspaceGuard: observed.WorkspaceGuard, DevicePath: observed.DevicePath}
}

func (s *Service) lookupLegacyContinuation(ctx context.Context, actor domain.Actor, input ContinuationPreparation, selector domain.RequestSelector, request domain.FrozenRequest, brief domain.Digest, original error) (domain.PreparedOperation, bool, error) {
	var conflict *domain.Error
	if input.Selection != nil && input.Selection.Device() || !errors.As(SoleError(original), &conflict) || conflict.Code != domain.Conflict {
		return domain.PreparedOperation{}, false, original
	}
	digest, err := domain.ContinuationInputDigestV1(input.Device, input.Predecessor, selector, request.SelectionExplicit, input.Overrides, request.BriefPresent, brief)
	if err != nil {
		return domain.PreparedOperation{}, false, original
	}
	prior, found, err := s.store.LookupPreparation(ctx, actor, input.Device, input.RequestID, digest)
	if err != nil {
		return domain.PreparedOperation{}, false, err
	}
	if !found || prior.Correlation.RequestVersion != domain.CompactRequestVersion {
		return domain.PreparedOperation{}, false, original
	}
	return prior, true, nil
}
