package mcpadapter

import (
	"context"
	"slices"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/gateway"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

// Device discovery needs no prior selector. Profile access remains dated
// advice; connector rechecks its actual owner before starting/releasing I/O.
func (a *Adapter) deviceCapabilities(ctx context.Context, actor domain.Actor, id string) (Capabilities, error) {
	device := domain.DeviceID(id)
	authority, err := a.options.Registry.AuthorizeOwnedDevice(ctx, domain.OwnedDeviceRequest{Actor: actor, Device: device, Scope: domain.InventoryRead})
	if err != nil {
		return Capabilities{}, err
	}
	result := Capabilities{deviceOnly: true, DeviceID: id, Providers: []Provider{}, ExecutionReadiness: "not_ready", TaskReadAllowed: actor.Scopes.Has(domain.TaskRead) && authority.Policy.Scopes.Has(domain.TaskRead), TaskCancelAllowed: actor.Scopes.Has(domain.TaskCancel) && authority.Policy.Scopes.Has(domain.TaskCancel)}
	snapshot, online, err := a.snapshot(device)
	if err != nil || !online {
		return result, err
	}
	if snapshot.WireVersion != protocol.WireVersion3 || snapshot.CapabilitiesV2.Access == nil {
		return Capabilities{}, &gateway.RemoteError{Failure: protocol.Failure{Code: "connector_upgrade_required", Component: "connector", NextAction: "upgrade_connector"}}
	}
	access := *snapshot.CapabilitiesV2.Access
	result.Access, result.ObservedAt, result.Online = &access, &snapshot.ObservedAt, true
	if root := snapshot.CapabilitiesV2.Root; root != nil {
		result.DelegateReady = true
		result.ExecutionReadiness = "unknown"
		result.NativeFeatures = slices.Clone(root.Features)
		source := domain.OwnedRootBinding{Route: domain.RootRoute{Device: device, Root: domain.RootGuard(root.Root)}, Credential: snapshot.Credential, Connection: snapshot.Connection}
		result.deviceSource = &source
		if access.Mode == domain.AccessUnrestricted && !slices.Contains(root.Features, protocol.FeatureDevicePathContext) {
			result.NextAction = "enable_native_device_path"
		}
	} else {
		result.NextAction = "initialize_native_root"
	}
	return result, nil
}

func (a *Adapter) checkDeviceCapabilities(ctx context.Context, actor domain.Actor, o Capabilities) error {
	if _, err := a.options.Registry.AuthorizeOwnedDevice(ctx, domain.OwnedDeviceRequest{Actor: actor, Device: domain.DeviceID(o.DeviceID), Scope: domain.InventoryRead}); err != nil {
		return err
	}
	if o.deviceSource == nil {
		return nil
	}
	snapshot, online, err := a.snapshot(domain.DeviceID(o.DeviceID))
	if err != nil {
		return err
	}
	if !online || snapshot.Credential != o.deviceSource.Credential || snapshot.Connection != o.deviceSource.Connection || snapshot.CapabilitiesV2 == nil || snapshot.CapabilitiesV2.Root == nil || snapshot.CapabilitiesV2.Root.Root != string(o.deviceSource.Route.Root) {
		return domain.Reject(domain.Conflict)
	}
	return ctx.Err()
}
