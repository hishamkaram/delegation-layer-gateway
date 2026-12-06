package transport

import (
	"context"
	"crypto/x509"
	"sync"
	"time"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

const (
	MaxDevices             = 256
	QueueFrames            = 32
	DeviceQueueBytes       = 1 << 20
	GlobalQueueBytes       = 8 << 20
	DeviceQueueBytesV3     = 16 << 20
	GlobalQueueBytesV3     = 64 << 20
	ReceiveBufferBytesV3   = 64 << 20
	ProtectedFrames        = 2
	ProtectedDeviceBytes   = DeviceQueueBytes - protocol.MaxAdmissionFrameBytes
	ProtectedGlobalBytes   = 256 << 10
	MaxProtectedFrameBytes = protocol.MaxProtectedFrameBytes
)

type trafficClass uint8

const (
	ordinaryTraffic trafficClass = iota
	protectedTraffic
)

// Only fully validated bounded cancellation/fence controls receive headroom.
// There is no peer-supplied priority flag; replies inherit their request class.
func commandClass(command protocol.Command) (trafficClass, error) {
	switch command.Operation {
	case protocol.Cancel:
		var body protocol.Cancellation
		if protocol.DecodeStrict(command.Body, &body, protocol.MaxFrameBytes) != nil || body.Validate() != nil {
			return ordinaryTraffic, fail(ErrProtocol, nil)
		}
	case protocol.FenceAbsent:
		var body protocol.TaskControl
		if protocol.DecodeStrict(command.Body, &body, protocol.MaxFrameBytes) != nil || body.Task.Validate(false) != nil {
			return ordinaryTraffic, fail(ErrProtocol, nil)
		}
	case protocol.NativeTaskReadOp, protocol.NativeCatalogReadOp, protocol.ReplyInteraction, protocol.SteerInteraction, protocol.ResolveProject, protocol.SelectProject, protocol.ProviderModels, protocol.FilesystemScopes, protocol.ListDirectory, protocol.ReadFile, protocol.InspectFile, protocol.InspectGit:
		return ordinaryTraffic, validateMetadataCommand(command)
	case protocol.Continue:
		return ordinaryTraffic, validateMetadataBody(command.Body, &protocol.Continuation{})
	case protocol.ContextInspect, protocol.Admit, protocol.Resolve, protocol.ResumeExisting, protocol.Status, protocol.Collect, protocol.ResultChunk, protocol.OriginBarrier, protocol.OriginInventory, protocol.OriginReopen:
		return ordinaryTraffic, nil
	default:
		return ordinaryTraffic, fail(ErrProtocol, nil)
	}
	return protectedTraffic, nil
}

// New metadata bodies are validated before entering ordinary queue accounting;
// they cannot claim the cancellation/fence headroom.
func validateMetadataCommand(command protocol.Command) error {
	switch command.Operation {
	case protocol.NativeTaskReadOp:
		return validateMetadataBody(command.Body, &protocol.NativeTaskQuery{})
	case protocol.NativeCatalogReadOp:
		return validateMetadataBody(command.Body, &protocol.NativeCatalogQuery{})
	case protocol.ReplyInteraction, protocol.SteerInteraction:
		var body protocol.InteractionControl
		if protocol.DecodeStrictVersion(command.Body, &body, protocol.MaxFrameBytes, protocol.WireVersion3) == nil && body.ValidateFor(command.Operation) == nil {
			return nil
		}
		return fail(ErrProtocol, nil)
	case protocol.ResolveProject:
		return validateMetadataBody(command.Body, &protocol.ResolveProjectRequest{})
	case protocol.SelectProject:
		return validateMetadataBody(command.Body, &protocol.SelectionRequest{})
	case protocol.ProviderModels:
		return validateMetadataBody(command.Body, &protocol.ModelQuery{})
	case protocol.FilesystemScopes, protocol.ListDirectory, protocol.ReadFile, protocol.InspectFile, protocol.InspectGit:
		var body protocol.FilesystemRequest
		if protocol.DecodeStrictVersion(command.Body, &body, protocol.MaxFrameBytes, protocol.WireVersion3) == nil && body.ValidateFor(command.Operation) == nil {
			return nil
		}
	case protocol.ContextInspect, protocol.Admit, protocol.Continue, protocol.Resolve, protocol.ResumeExisting, protocol.FenceAbsent, protocol.Status, protocol.Collect, protocol.ResultChunk, protocol.Cancel, protocol.OriginBarrier, protocol.OriginInventory, protocol.OriginReopen:
		return fail(ErrProtocol, nil)
	}
	return fail(ErrProtocol, nil)
}

// Callers supply a concrete typed DTO pointer; decoding never accepts a remote
// implementation or an unvalidated generic map.
func validateMetadataBody[T interface{ Validate() error }](data []byte, body *T) error {
	if protocol.DecodeStrict(data, body, protocol.MaxFrameBytes) != nil || (*body).Validate() != nil {
		return fail(ErrProtocol, nil)
	}
	return nil
}

// CredentialChecker is the session's current authorization read boundary.
type CredentialChecker interface {
	CheckCredential(context.Context, domain.CredentialRef, time.Time) (domain.Credential, error)
}

type CredentialStore interface {
	CredentialChecker
	NextConnectionGeneration(context.Context, domain.CredentialRef, domain.BootEpoch, time.Time) (domain.ConnectionGeneration, error)
}

type Settings struct {
	HeartbeatInterval time.Duration
	OfflineTimeout    time.Duration
	HandshakeTimeout  time.Duration
	WriteTimeout      time.Duration
}

func settings(s Settings) (Settings, error) {
	if s.HeartbeatInterval == 0 {
		s.HeartbeatInterval = 15 * time.Second
	}
	if s.OfflineTimeout == 0 {
		s.OfflineTimeout = 45 * time.Second
	}
	if s.HandshakeTimeout == 0 {
		s.HandshakeTimeout = 5 * time.Second
	}
	if s.WriteTimeout == 0 {
		s.WriteTimeout = 5 * time.Second
	}
	if s.HeartbeatInterval <= 0 || s.OfflineTimeout <= s.HeartbeatInterval || s.HandshakeTimeout <= 0 || s.HandshakeTimeout > protocol.MaxTTL || s.WriteTimeout <= 0 || s.WriteTimeout > protocol.MaxTTL {
		return Settings{}, fail(ErrProtocol, nil)
	}
	return s, nil
}

type (
	Config struct {
		// EnableWireV2 explicitly opts this server into the new protocol. A
		// legacy deployment offers v1 only; negotiation never downgrades v2.
		EnableWireV2 bool
		EnableWireV3 bool
		// CredentialDenied observes only a verified new registration rejected by
		// the registry with a sole policy denial. It never changes authorization.
		CredentialDenied func(domain.CredentialRef)
		// ConnectionObserved runs outside owner mutexes and inside Hub's joined
		// handler lifetime. It must not call lifecycle methods that join itself.
		ConnectionObserved func(ConnectionObservation)
		Routing            RoutingAuthority
		GatewayID          domain.GatewayID
		BootEpoch          domain.BootEpoch
		Settings           Settings
	}
	ClientConfig struct {
		// Zero retains the original v1 wire contract.
		WireVersion    int
		Routing        ConnectorRouting
		URL            string
		GatewayID      domain.GatewayID
		Certificate    *x509.Certificate
		Mode           domain.CredentialMode
		Capabilities   protocol.CapabilityReport
		CapabilitiesV2 *protocol.CapabilityReportV2
		Settings       Settings
	}
)

// Metadata is immutable encoded-wire identity, suitable for registry accounting.
// It intentionally retains no brief or result payload after its write completes.
type Metadata struct {
	ProcessBoot       string
	Call              protocol.ControlCall
	Credential        domain.CredentialRef
	Connection        domain.ConnectionGeneration
	RequestID         string
	OperationID       string
	EncodedFrameBytes int
}

// SendGuard rechecks current application authorization immediately before write.
// It must honor cancellation; transport separately checks the device credential.
type SendGuard func(context.Context, Metadata) error

// budget is the sole byte owner; callers hold their session mutex first.
type budget struct {
	mu         sync.Mutex
	used       int
	legacyUsed int
	receiving  int
}

func (b *budget) acquire(s *session, n int, class trafficClass) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	deviceLimit, globalLimit := DeviceQueueBytes, GlobalQueueBytesV3
	legacy := s.wireVersion != protocol.WireVersion3
	if !legacy {
		deviceLimit = DeviceQueueBytesV3
	}
	legacyLimit := GlobalQueueBytes
	if class == ordinaryTraffic {
		deviceLimit -= ProtectedDeviceBytes
		globalLimit -= ProtectedGlobalBytes
		legacyLimit -= ProtectedGlobalBytes
	}
	if class == protectedTraffic && n > MaxProtectedFrameBytes {
		return protocol.ErrTooLarge
	}
	if n < 0 {
		return capacity("")
	}
	if n > deviceLimit-s.bytes {
		return capacity("transport_device_bytes_full")
	}
	if n > globalLimit-b.used {
		return capacity("transport_global_bytes_full")
	}
	if legacy && n > legacyLimit-b.legacyUsed {
		return capacity("transport_legacy_bytes_full")
	}
	b.used += n
	s.bytes += n
	if legacy {
		b.legacyUsed += n
	}
	return nil
}

func (b *budget) release(s *session, n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.used -= n
	if s.wireVersion != protocol.WireVersion3 {
		b.legacyUsed -= n
	}
	s.bytes -= n
}
