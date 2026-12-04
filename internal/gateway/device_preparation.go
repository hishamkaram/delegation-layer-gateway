package gateway

import (
	"context"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

// Registry owns the retained caller identity; this port reveals no request body.
type preparationCandidateStore interface {
	LookupPreparationCandidate(context.Context, domain.Actor, domain.DeviceID, domain.RequestID) (domain.PreparedOperation, bool, error)
}

// capturePreparationSelection preserves an omitted revision across retries.
// A retained identity wins before any live discovery. Fresh work captures dated
// advice; connector admission still checks the current authoritative policy.
func (s *Service) capturePreparationSelection(ctx context.Context, actor domain.Actor, device domain.DeviceID, request domain.RequestID, selection protocol.FileSelection) (protocol.FileSelection, error) {
	var err error
	selection, err = normalizePreparationDevicePath(selection)
	if err != nil {
		return protocol.FileSelection{}, err
	}
	if !selection.Device() {
		return selection, nil
	}
	if actor.Validate() != nil || domain.TaskID(request).Validate() != nil || domain.CredentialToken(string(device)) != nil {
		return protocol.FileSelection{}, domain.ErrInvalid
	}
	if selection.AccessRevision != 0 {
		return selection, nil
	}
	store, ok := s.store.(preparationCandidateStore)
	if !ok {
		return protocol.FileSelection{}, domain.Reject(domain.EvidenceInvalid)
	}
	prior, found, err := store.LookupPreparationCandidate(ctx, actor, device, request)
	if err != nil {
		return protocol.FileSelection{}, err
	}
	if found {
		if prior.Correlation.Route.AccessRevision == 0 {
			return protocol.FileSelection{}, domain.Reject(domain.Conflict)
		}
		selection.AccessRevision = prior.Correlation.Route.AccessRevision
		return selection, nil
	}
	snapshot, err := s.link.Snapshot(device)
	if err != nil {
		return protocol.FileSelection{}, err
	}
	selection.AccessRevision, err = preparationAccessRevision(snapshot)
	return selection, err
}

func preparationAccessRevision(snapshot LinkSnapshot) (uint64, error) {
	if snapshot.WireVersion != protocol.WireVersion3 || snapshot.CapabilitiesV2 == nil || snapshot.CapabilitiesV2.Access == nil || snapshot.CapabilitiesV2.Access.Validate() != nil {
		return 0, &RemoteError{Failure: protocol.Failure{Code: "connector_upgrade_required", NextAction: "upgrade_connector"}}
	}
	return snapshot.CapabilitiesV2.Access.Revision, nil
}

func normalizePreparationDevicePath(selection protocol.FileSelection) (protocol.FileSelection, error) {
	if selection.AbsolutePath == "" && selection.AbsolutePathBase64 == "" {
		return selection, nil
	}
	if selection.Version != 0 && selection.Version != 2 {
		return protocol.FileSelection{}, domain.ErrInvalid
	}
	selection.Version = 2
	if selection.ScopeID == "" {
		selection.ScopeID = protocol.DeviceFilesystemScope
	}
	shape := selection
	if shape.AccessRevision == 0 {
		shape.AccessRevision = 1
	}
	if shape.Validate() != nil {
		return protocol.FileSelection{}, domain.ErrInvalid
	}
	return selection, nil
}
