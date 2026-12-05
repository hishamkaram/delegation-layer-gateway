package gateway

import (
	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

// NativeErrorSource is immutable provenance, not authority. The corresponding
// routing owner writes exactly one variant after checking the failed reply;
// public consumers retain it for current authorization and source rechecks.
type NativeErrorSource struct {
	Metadata  *MetadataSource
	Operation *NativeOperationErrorSource
}
type NativeOperationErrorSource struct {
	Correlation domain.Correlation
	Binding     domain.OwnedRootBinding
}

func (s NativeErrorSource) ValidateFor(facts protocol.NativeStatusErrorContext) error {
	if facts.Validate() != nil || (s.Metadata == nil) == (s.Operation == nil) {
		return domain.Reject(domain.EvidenceInvalid)
	}
	if s.Metadata != nil {
		m := s.Metadata
		if m.Validate() != nil || m.Operation != protocol.NativeTaskReadOp || len(m.Tasks) != 0 || string(m.Task) != facts.TaskID || string(m.Binding.Route.Root) != facts.Root {
			return domain.Reject(domain.EvidenceInvalid)
		}
		return nil
	}
	o := s.Operation
	if o.Correlation.Validate() != nil || o.Binding.Validate() != nil || o.Binding.Route.Device != o.Correlation.Destination.Device || o.Binding.Route.Root != o.Correlation.Context.Root || string(o.Correlation.Task) != facts.TaskID || string(o.Correlation.Context.Root) != facts.Root {
		return domain.Reject(domain.EvidenceInvalid)
	}
	return nil
}

func operationStatusFailure(c domain.Correlation, tx domain.Transmission, reply protocol.Reply, scope domain.Scope, spec domain.Digest) (*RemoteError, error) {
	failure := reply.Error
	if failure == nil {
		return nil, domain.Reject(domain.EvidenceInvalid)
	}
	result := &RemoteError{Failure: *failure}
	context := failure.LastObservation
	if context == nil {
		return result, nil
	}
	expectedSpec := ""
	if spec != (domain.Digest{}) {
		expectedSpec = spec.Hex()
	}
	if reply.Operation != protocol.Status || scope != domain.TaskRead || context.ValidateFor(string(c.Context.Root), string(c.Task), expectedSpec) != nil {
		return nil, domain.Reject(domain.EvidenceInvalid)
	}
	source := NativeErrorSource{Operation: &NativeOperationErrorSource{Correlation: c, Binding: domain.OwnedRootBinding{Route: domain.RootRoute{Device: c.Destination.Device, Root: c.Context.Root}, Credential: tx.Credential, Connection: tx.Connection}}}
	if source.ValidateFor(*context) != nil {
		return nil, domain.Reject(domain.EvidenceInvalid)
	}
	result.NativeSource = &source
	return result, nil
}

func metadataStatusFailure(command protocol.Command, failure protocol.Failure) (*RemoteError, error) {
	if context := failure.LastObservation; context != nil {
		var query protocol.NativeTaskQuery
		if command.Operation != protocol.NativeTaskReadOp || protocol.DecodeStrict(command.Body, &query, protocol.MaxFrameBytes) != nil || query.Validate() != nil || query.Operation != "status" || context.ValidateFor(command.Root, query.TaskID, "") != nil {
			return nil, domain.Reject(domain.EvidenceInvalid)
		}
	}
	return &RemoteError{Failure: failure}, nil
}
