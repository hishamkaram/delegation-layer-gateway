package mcpadapter

import (
	"context"
	"errors"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/gateway"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

// NativeErrorObservation preserves independently accepted Native facts while
// making the failed refresh explicit. Transport guards remain private.
type NativeErrorObservation struct {
	source        gateway.NativeErrorSource
	DeviceID      string                 `json:"device_id"`
	TaskID        string                 `json:"task_id"`
	OperationID   string                 `json:"operation_id,omitempty"`
	SpecSHA256    string                 `json:"spec_sha256"`
	RefreshFailed bool                   `json:"refresh_failed"`
	ObservedAt    string                 `json:"observed_at"`
	Facts         domain.NativeTaskFacts `json:"facts"`
}

func nativeObservationFromError(cause error) (*NativeErrorObservation, error) {
	var remote *gateway.RemoteError
	if !errors.As(gateway.SoleError(cause), &remote) || remote == nil || remote.Failure.LastObservation == nil {
		return nil, nil
	}
	facts := remote.Failure.LastObservation
	if remote.NativeSource == nil || remote.NativeSource.ValidateFor(*facts) != nil {
		return nil, domain.Reject(domain.EvidenceInvalid)
	}
	source := *remote.NativeSource
	value := &NativeErrorObservation{source: source, TaskID: facts.TaskID, SpecSHA256: facts.SpecSHA256, RefreshFailed: true, ObservedAt: facts.Facts.ObservedAt, Facts: facts.Facts}
	if source.Metadata != nil {
		value.DeviceID = string(source.Metadata.Binding.Route.Device)
	} else {
		value.DeviceID = string(source.Operation.Correlation.Destination.Device)
		value.OperationID = string(source.Operation.Correlation.Operation)
	}
	return value, nil
}

func (o NativeErrorObservation) responseAuthority(ctx context.Context, a *Adapter, actor domain.Actor) error {
	if o.source.Metadata != nil {
		checker, ok := a.options.Workspaces.(metadataChecker)
		if !ok {
			return domain.Reject(domain.EvidenceInvalid)
		}
		return checker.CheckMetadataObservation(ctx, actor, *o.source.Metadata, nil)
	}
	if o.source.Operation == nil {
		return domain.Reject(domain.EvidenceInvalid)
	}
	source := o.source.Operation
	if _, err := a.options.Registry.CheckConnection(ctx, source.Binding.Credential, source.Binding.Connection, a.options.Now()); err != nil {
		return err
	}
	if err := a.options.Registry.CheckOperationAuthority(ctx, actor, source.Correlation, domain.TaskRead); err != nil {
		return err
	}
	snapshot, online, err := a.snapshot(source.Binding.Route.Device)
	if err != nil {
		return err
	}
	if !online || snapshot.WireVersion != protocol.WireVersion3 || snapshot.Credential != source.Binding.Credential || snapshot.Connection != source.Binding.Connection || snapshot.CapabilitiesV2 == nil || snapshot.CapabilitiesV2.Root == nil || snapshot.CapabilitiesV2.Root.Root != string(source.Binding.Route.Root) {
		return domain.Reject(domain.Conflict)
	}
	return nil
}
