package protocol

import (
	"encoding/json"
	"time"
)

const (
	Version       = 1
	Subprotocol   = "delegate-gateway.v1"
	WireVersion2  = 2
	SubprotocolV2 = "delegate-gateway.v2"
	WireVersion3  = 3
	SubprotocolV3 = "delegate-gateway.v3"
	// Native contract compatibility is independent of the negotiated wire.
	NativeContractVersion = 1
	MaxFrameBytes         = 1 << 20
	// Admission must leave routing headroom for two cancellation/fence calls.
	MaxAdmissionFrameBytes = MaxFrameBytes - (64 << 10)
	// Protected requests and replies must each fit the reserved control budget.
	MaxProtectedFrameBytes = 16 << 10
	MaxTTL                 = 30 * time.Second
)

func WireSubprotocol(version int) (string, error) {
	switch version {
	case Version:
		return Subprotocol, nil
	case WireVersion2:
		return SubprotocolV2, nil
	case WireVersion3:
		return SubprotocolV3, nil
	default:
		return "", ErrInvalid
	}
}

func SubprotocolVersion(value string) (int, error) {
	switch value {
	case Subprotocol:
		return Version, nil
	case SubprotocolV2:
		return WireVersion2, nil
	case SubprotocolV3:
		return WireVersion3, nil
	default:
		return 0, ErrInvalid
	}
}

func SupportedWireVersion(version int) bool {
	return version == Version || WorkspaceWire(version)
}

// WorkspaceWire identifies the negotiated owned-device routing family.
func WorkspaceWire(version int) bool { return version == WireVersion2 || version == WireVersion3 }

type Kind string

const (
	Hello                  Kind = "hello"
	RoutingInventory       Kind = "control_inventory"
	RoutingInventoryAck    Kind = "control_inventory_ack"
	Capabilities           Kind = "capabilities"
	Request                Kind = "request"
	Response               Kind = "response"
	RenewCertificate       Kind = "renew_certificate"
	RenewCertificateResult Kind = "renew_certificate_result"
)

func (k Kind) Validate() error {
	switch k {
	case Hello, Capabilities, Request, Response, RenewCertificate, RenewCertificateResult, RoutingInventory, RoutingInventoryAck:
		return nil
	default:
		return ErrInvalid
	}
}

type Generation struct {
	BootEpoch string `json:"boot_epoch"`
	Counter   uint64 `json:"counter"`
}

func (g Generation) Validate() error {
	if !identifier(g.BootEpoch) || g.Counter == 0 {
		return ErrInvalid
	}
	return nil
}

// Frame carries one typed payload. DecodeFrame validates only the common
// envelope; its consumer must decode the payload into the type selected by Kind.
// Generation is assigned by Gateway, including the initial hello response.
type Frame struct {
	Version     int             `json:"version"`
	Type        Kind            `json:"type"`
	RequestID   string          `json:"request_id"`
	Generation  Generation      `json:"connection_generation"`
	OperationID string          `json:"operation_id,omitempty"`
	TTLMillis   int64           `json:"ttl_ms"`
	Payload     json.RawMessage `json:"payload"`
}

func (f Frame) Validate() error {
	return f.ValidateVersion(Version)
}

func (f Frame) ValidateVersion(version int) error {
	if !SupportedWireVersion(version) || f.Version != version || f.Type.Validate() != nil || !identifier(f.RequestID) || f.Generation.Validate() != nil {
		return ErrInvalid
	}
	if f.OperationID != "" && !identifier(f.OperationID) {
		return ErrInvalid
	}
	if f.TTLMillis < 1 || f.TTLMillis > MaxTTL.Milliseconds() || len(f.Payload) == 0 || string(f.Payload) == "null" {
		return ErrInvalid
	}
	return nil
}

func DecodeFrame(data []byte) (Frame, error) {
	return DecodeFrameVersion(data, Version)
}

// DecodeFrameVersion requires the session's negotiated version. A v2 frame is
// never accepted on a v1 session, even when its remaining envelope is identical.
func DecodeFrameVersion(data []byte, version int) (Frame, error) {
	var frame Frame
	if err := DecodeStrictVersion(data, &frame, FrameReadLimit(version), version); err != nil {
		return Frame{}, err
	}
	if err := frame.ValidateVersion(version); err != nil {
		return Frame{}, err
	}
	if err := validateFrameExtent(frame, len(data)); err != nil {
		return Frame{}, err
	}
	if version != WireVersion3 && frame.Type == Response {
		if err := validateLegacyResponseJSON(frame.Payload); err != nil {
			return Frame{}, err
		}
	}
	return frame, nil
}

// EncodeFrame performs the actual encoded-byte limit check before the caller
// may reserve durable possible-send accounting or queue a transmission.
func EncodeFrame(frame Frame) ([]byte, error) {
	return EncodeFrameVersion(frame, Version)
}

func EncodeFrameVersion(frame Frame, version int) ([]byte, error) {
	if err := frame.ValidateVersion(version); err != nil {
		return nil, err
	}
	data, err := Encode(frame, frameEncodingLimit(version, frame.Type))
	if err != nil {
		return nil, err
	}
	if _, err = DecodeFrameVersion(data, version); err != nil {
		return nil, err
	}
	return data, nil
}

// Deadline records receipt on the local monotonic clock. It never interprets
// the TTL as task closure or as elapsed time since the remote sender wrote.
func (f Frame) Deadline(received time.Time) time.Time {
	return received.Add(time.Duration(f.TTLMillis) * time.Millisecond)
}

type Operation string

const SelectProject Operation = "select_project"

const (
	ContextInspect   Operation = "context_inspect"
	Admit            Operation = "admit"
	Continue         Operation = "continue"
	Resolve          Operation = "resolve"
	ResumeExisting   Operation = "resume_existing"
	FenceAbsent      Operation = "fence_absent"
	Status           Operation = "status"
	Collect          Operation = "collect"
	ResultChunk      Operation = "result_chunk"
	Cancel           Operation = "cancel"
	OriginBarrier    Operation = "origin_barrier"
	OriginInventory  Operation = "origin_inventory"
	OriginReopen     Operation = "origin_reopen"
	ResolveProject   Operation = "resolve_project"
	FilesystemScopes Operation = "filesystem_scopes"
	ListDirectory    Operation = "list_directory"
	ReadFile         Operation = "read_file"
	InspectFile      Operation = "inspect_file"
	InspectGit       Operation = "inspect_git"
)

func (o Operation) Validate() error {
	return o.ValidateVersion(WireVersion3)
}

// ValidateVersion closes each wire operation set. Validate alone recognizes
// the complete internal union used by durable control accounting.
func (o Operation) ValidateVersion(version int) error {
	if !SupportedWireVersion(version) {
		return ErrInvalid
	}
	switch o {
	case NativeTaskReadOp, NativeCatalogReadOp, ReplyInteraction, SteerInteraction:
		if version == WireVersion3 {
			return nil
		}
		return ErrInvalid
	case ContextInspect, Admit, Resolve, ResumeExisting, FenceAbsent, Status, Collect, ResultChunk, Cancel, OriginBarrier, OriginInventory, OriginReopen:
		return nil
	case Continue, ResolveProject, SelectProject, ProviderModels, FilesystemScopes, ListDirectory, ReadFile, InspectFile, InspectGit:
		if WorkspaceWire(version) {
			return nil
		}
	default:
		return ErrInvalid
	}
	return ErrInvalid
}

func (o Operation) Administrative() bool {
	return o == OriginBarrier || o == OriginInventory || o == OriginReopen
}

func (o Operation) RootRouted() bool {
	return o == ContextInspect || o.Administrative() || o == ResolveProject || o == SelectProject || o == ProviderModels || o.Filesystem() || o == NativeTaskReadOp || o == NativeCatalogReadOp
}

func (o Operation) AllowedRecoveryOnly() bool {
	switch o {
	case NativeTaskReadOp, NativeCatalogReadOp:
		return true
	case ReplyInteraction, SteerInteraction:
		return false
	case ContextInspect, Resolve, FenceAbsent, Status, Collect, ResultChunk, Cancel, OriginBarrier, OriginInventory:
		return true
	case Admit, Continue, ResumeExisting, OriginReopen, ResolveProject, SelectProject, ProviderModels, FilesystemScopes, ListDirectory, ReadFile, InspectFile, InspectGit:
		return false
	default:
		return false
	}
}

// Command separates its typed operation body from the common device-local alias.
// Bodies never contain executable names, local paths, environment or raw argv.
type Command struct {
	Operation Operation       `json:"operation"`
	Project   string          `json:"project,omitempty"`
	Root      string          `json:"root,omitempty"`
	Body      json.RawMessage `json:"body"`
}

func DecodeCommand(frame Frame) (Command, error) {
	return DecodeCommandVersion(frame, Version)
}

func DecodeCommandVersion(frame Frame, version int) (Command, error) {
	var command Command
	if frame.Type != Request || frame.Version != version {
		return command, ErrInvalid
	}
	switch version {
	case Version:
		// Keep v1's unknown-field denial even as the internal union grows.
		var legacy struct {
			Operation Operation       `json:"operation"`
			Project   string          `json:"project"`
			Body      json.RawMessage `json:"body"`
		}
		if err := DecodeStrict(frame.Payload, &legacy, MaxFrameBytes); err != nil {
			return command, err
		}
		command = Command{Operation: legacy.Operation, Project: legacy.Project, Body: legacy.Body}
	case WireVersion2, WireVersion3:
		if err := DecodeStrictVersion(frame.Payload, &command, MaxFrameBytes, version); err != nil {
			return command, err
		}
	default:
		return command, ErrInvalid
	}
	if command.ValidateVersion(version) != nil {
		return Command{}, ErrInvalid
	}
	return command, nil
}

func (c Command) ValidateVersion(version int) error {
	if c.Operation.ValidateVersion(version) != nil || len(c.Body) == 0 || string(c.Body) == "null" {
		return ErrInvalid
	}
	if version != WireVersion3 && c.requiresWireV3() {
		return ErrInvalid
	}
	if version == Version {
		if c.Root == "" && identifier(c.Project) {
			return nil
		}
		return ErrInvalid
	}
	return c.validateWorkspaceRouting()
}

func (c Command) validateWorkspaceRouting() error {
	if c.Root != "" {
		if !guardToken(c.Root) || c.Project != "" {
			return ErrInvalid
		}
		if c.Operation.RootRouted() {
			return nil
		}
		return ErrInvalid
	}
	if identifier(c.Project) && (!c.Operation.RootRouted() || c.Operation == ContextInspect) {
		return nil
	}
	return ErrInvalid
}

func (c Command) requiresWireV3() bool {
	var shape struct {
		Native    json.RawMessage `json:"native"`
		Task      TaskBinding     `json:"task"`
		Selection FileSelection   `json:"selection"`
	}
	if json.Unmarshal(c.Body, &shape) != nil {
		return false
	}
	var options struct {
		Version       int             `json:"version"`
		DefaultPolicy json.RawMessage `json:"default_policy"`
		Interactive   json.RawMessage `json:"interactive"`
	}
	if shape.Native != nil && json.Unmarshal(shape.Native, &options) != nil {
		return false
	}
	return options.Version == 2 || options.DefaultPolicy != nil || options.Interactive != nil || shape.Task.Route.Version == 2 || shape.Selection.Version == 2
}

func (o Operation) Filesystem() bool {
	switch o {
	case FilesystemScopes, ListDirectory, ReadFile, InspectFile, InspectGit:
		return true
	case NativeTaskReadOp, NativeCatalogReadOp, ReplyInteraction, SteerInteraction, ContextInspect, Admit, Continue, Resolve, ResumeExisting, FenceAbsent, Status, Collect, ResultChunk, Cancel,
		OriginBarrier, OriginInventory, OriginReopen, ResolveProject, SelectProject, ProviderModels:
		return false
	default:
		return false
	}
}
