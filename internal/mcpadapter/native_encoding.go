package mcpadapter

import "github.com/hishamkaram/delegation-layer-gateway/internal/protocol"

type nativePublicProjection interface{ nativeProjection() bool }

func (NativeTaskData) nativeProjection() bool      { return true }
func (NativeCatalogData) nativeProjection() bool   { return true }
func (InteractionDelivery) nativeProjection() bool { return true }
func (o Operation) nativeProjection() bool         { return o.Observation != nil && o.Observation.Facts != nil }

func (p OperationPage) nativeProjection() bool {
	for _, o := range p.Operations {
		if o.nativeProjection() {
			return true
		}
	}
	return false
}

// Native metadata may contain a full 4MiB body. The MCP data/error envelope has
// its own 8MiB bound; it never shrinks the Native read contract. The official SDK
// HTML-escapes both its structured JSON and text copy. Its serialized result
// can reach12times this envelope size plus fixed MCP framing; that SDK output
// and its memory copies are outside the connector's WSS byte-budget owner.
// Legacy public bytes and their existing 1MiB bound remain.
func encodeToolEnvelope[T any](e Envelope[T]) ([]byte, error) {
	limit := 1 << 20
	if e.Data != nil {
		if value, ok := any(*e.Data).(nativePublicProjection); ok && value.nativeProjection() {
			limit = protocol.MaxFrameBytesV3
		}
	}
	if e.Error != nil && e.Error.LastObservation != nil && e.Error.LastObservation.nativeProjection() {
		limit = protocol.MaxFrameBytesV3
	}
	return protocol.Encode(e, limit)
}
