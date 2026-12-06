package protocol

import "encoding/json"

const (
	// MaxReadResponseBytes preserves the paired Native public metadata envelope.
	MaxReadResponseBytes = 4 << 20
	// MaxFrameBytesV3 leaves bounded control/envelope room around a read body.
	MaxFrameBytesV3 = 8 << 20
)

func (o Operation) largeReadResponse() bool {
	switch o {
	case NativeTaskReadOp, NativeCatalogReadOp, ContextInspect, Resolve, Status, Collect, ResultChunk, OriginInventory, ResolveProject, SelectProject, ProviderModels, FilesystemScopes, ListDirectory, ReadFile, InspectFile, InspectGit:
		return true
	case Admit, Continue, ResumeExisting, FenceAbsent, Cancel, OriginBarrier, OriginReopen, ReplyInteraction, SteerInteraction:
		return false
	}
	return false
}

func ReplyBodyLimit(version int, operation Operation) int {
	if version == WireVersion3 && operation.largeReadResponse() {
		return MaxReadResponseBytes
	}
	return MaxFrameBytes
}

// EncodeReplyBody uses the same no-HTML-escape encoder as the legacy contract.
// Only a negotiated v3 typed read acquires the larger body allowance.
func EncodeReplyBody[T any](value T, version int, operation Operation) ([]byte, error) {
	if operation.ValidateVersion(version) != nil {
		return nil, ErrInvalid
	}
	return Encode(value, ReplyBodyLimit(version, operation))
}

func DecodeReplyBody[T any](data []byte, target *T, version int, operation Operation) error {
	if operation.ValidateVersion(version) != nil {
		return ErrInvalid
	}
	return DecodeStrictVersion(data, target, ReplyBodyLimit(version, operation), version)
}

// ResponsePayloadLimit bounds the Reply/ControlResponse wrapper, independently
// of its body and of the final encoded frame. Requests retain their old limit.
func ResponsePayloadLimit(version int) int {
	if version == WireVersion3 {
		return MaxFrameBytesV3
	}
	return MaxFrameBytes
}

func FrameReadLimit(version int) int {
	if version == WireVersion3 {
		return MaxFrameBytesV3
	}
	return MaxFrameBytes
}

func frameEncodingLimit(version int, kind Kind) int {
	if version == WireVersion3 && kind == Response {
		return MaxFrameBytesV3
	}
	return MaxFrameBytes
}

// validateFrameExtent does not widen admissions, protected controls or other
// frame kinds. A larger response must contain the closed read reply envelope.
func validateFrameExtent(frame Frame, size int) error {
	if size <= MaxFrameBytes {
		return nil
	}
	if frame.Version != WireVersion3 || frame.Type != Response || size > MaxFrameBytesV3 {
		return ErrTooLarge
	}
	var header struct {
		Reply json.RawMessage `json:"reply"`
	}
	if json.Unmarshal(frame.Payload, &header) != nil {
		return ErrInvalid
	}
	var reply Reply
	if header.Reply != nil {
		var response ControlResponse
		if DecodeStrictVersion(frame.Payload, &response, MaxFrameBytesV3, WireVersion3) != nil || response.ValidateVersion(WireVersion3) != nil {
			return ErrInvalid
		}
		reply = response.Reply
	} else {
		if DecodeStrictVersion(frame.Payload, &reply, MaxFrameBytesV3, WireVersion3) != nil || reply.ValidateVersion(WireVersion3) != nil {
			return ErrInvalid
		}
	}
	if !reply.Operation.largeReadResponse() || len(reply.Body) > MaxReadResponseBytes {
		return ErrTooLarge
	}
	return nil
}
