package mcpadapter

import (
	"context"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/gateway"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

// Device path callers supply only device/path. The server captures the current
// advisory profile revision; connector Start/output still consult the owner.
func (a *Adapter) selectUserPath(ctx context.Context, actor domain.Actor, device string, selection protocol.FileSelection) (protocol.FileSelection, error) {
	if selection.AbsolutePath == "" && selection.AbsolutePathBase64 == "" {
		return selection, nil
	}
	if domain.CredentialToken(device) != nil {
		return protocol.FileSelection{}, domain.ErrInvalid
	}
	if _, err := a.options.Registry.AuthorizeOwnedDevice(ctx, domain.OwnedDeviceRequest{Actor: actor, Device: domain.DeviceID(device), Scope: domain.TaskDispatch}); err != nil {
		return protocol.FileSelection{}, err
	}
	selection.Version = 2
	if selection.ScopeID == "" {
		selection.ScopeID = protocol.DeviceFilesystemScope
	}
	snapshot, online, err := a.snapshot(domain.DeviceID(device))
	if err != nil {
		return protocol.FileSelection{}, err
	}
	if !online {
		return protocol.FileSelection{}, &gateway.RemoteError{Failure: protocol.Failure{Code: "device_offline", Retryable: true}}
	}
	if snapshot.WireVersion != protocol.WireVersion3 || snapshot.CapabilitiesV2 == nil || snapshot.CapabilitiesV2.Access == nil || snapshot.CapabilitiesV2.Access.Validate() != nil {
		return protocol.FileSelection{}, &gateway.RemoteError{Failure: protocol.Failure{Code: "connector_upgrade_required"}}
	}
	if selection.AccessRevision == 0 {
		selection.AccessRevision = snapshot.CapabilitiesV2.Access.Revision
	}
	if selection.Validate() != nil {
		return protocol.FileSelection{}, domain.ErrInvalid
	}
	return selection, nil
}

func validUserSelection(selection protocol.FileSelection) bool {
	if selection.AbsolutePath != "" || selection.AbsolutePathBase64 != "" {
		selection.Version = 2
		if selection.ScopeID == "" {
			selection.ScopeID = protocol.DeviceFilesystemScope
		}
		if selection.AccessRevision == 0 {
			selection.AccessRevision = 1 // Shape validation only; never used to send.
		}
	}
	return selection.Validate() == nil
}
