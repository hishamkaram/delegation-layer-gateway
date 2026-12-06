package gateway

import (
	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

// MetadataSource identifies the exact observation source. It is immutable
// evidence for a current-authority recheck, never a grant or a cached decision.
type MetadataSource struct {
	Binding   domain.OwnedRootBinding
	Operation protocol.Operation
	Task      domain.TaskID
	Tasks     []domain.TaskID
}

func (s MetadataSource) Validate() error {
	if s.Binding.Validate() != nil || s.Operation.ValidateVersion(protocol.WireVersion3) != nil {
		return domain.ErrInvalid
	}
	if s.Task != "" && (s.Operation != protocol.NativeTaskReadOp || s.Task.Validate() != nil) {
		return domain.ErrInvalid
	}
	if len(s.Tasks) > 200 || len(s.Tasks) > 0 && (s.Operation != protocol.NativeTaskReadOp || s.Task != "") {
		return domain.ErrInvalid
	}
	seen := make(map[domain.TaskID]bool, len(s.Tasks))
	for _, id := range s.Tasks {
		if id.Validate() != nil || seen[id] {
			return domain.ErrInvalid
		}
		seen[id] = true
	}
	return nil
}

// MetadataObservation carries a typed value and its original source across
// service boundaries. Consumers retain Source until their final output gate.
type MetadataObservation[T any] struct {
	Value  T
	Source MetadataSource
}
