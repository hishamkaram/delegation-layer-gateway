package mcpadapter

import (
	"context"
	"encoding/json"
	"errors"
	"sync"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

const (
	maxResponseCharge     = 256 << 20
	responseFramingMargin = 64 << 10
)

var (
	errResponseCapacity = errors.New("mcp response capacity unavailable")
	errResponseClosed   = errors.New("mcp response request closed")
)

// Adapter owns one aggregate logical serialized-response budget. This does not
// bound decoded objects, temporary buffers, SDK copies or total Go heap.
type responseByteBudget struct {
	mu            sync.Mutex
	used          int64
	ordinaryLimit int64
}
type responseScope struct {
	mu      sync.Mutex
	owner   *responseByteBudget
	charged int64
	closed  bool
}
type (
	responseScopeKey     struct{}
	protectedResponseKey struct{}
)

func newResponseBudget(discovery int64) *responseByteBudget {
	headroom := 6*int64(maxRequestBodyBytes) + responseFramingMargin + discovery + 12*protocol.MaxProtectedFrameBytes
	return &responseByteBudget{ordinaryLimit: maxResponseCharge - headroom}
}

func (b *responseByteBudget) scope(initial int64, protectedInitial bool) (*responseScope, error) {
	s := &responseScope{owner: b}
	if err := s.reserve(initial, protectedInitial); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *responseScope) reserve(amount int64, protected bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errResponseClosed
	}
	if amount < 0 {
		return errResponseCapacity
	}
	s.owner.mu.Lock()
	defer s.owner.mu.Unlock()
	limit := s.owner.ordinaryLimit
	if protected {
		limit = maxResponseCharge
	}
	if amount > limit-s.owner.used {
		return errResponseCapacity
	}
	s.owner.used += amount
	s.charged += amount
	return nil
}

func (s *responseScope) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	s.owner.mu.Lock()
	s.owner.used -= s.charged
	s.owner.mu.Unlock()
	s.charged = 0
}

func responseChargeScope(ctx context.Context) *responseScope {
	s, ok := ctx.Value(responseScopeKey{}).(*responseScope)
	if !ok {
		return nil
	}
	return s
}

// Registry facts and tool data are validated/encoded before charging. A scope
// lives through the SDK's stateless Close join and HTTP write completion.
func chargeToolResult[Out any](ctx context.Context, schema *jsonschema.Resolved, result *mcp.CallToolResult, fallback *ToolError, names ...string) *mcp.CallToolResult {
	raw, ok := result.StructuredContent.(json.RawMessage)
	if !ok {
		return result
	} // Fixed emergency error contains no application payload.
	scope := responseChargeScope(ctx)
	protected, present := ctx.Value(protectedResponseKey{}).(bool)
	if !present {
		protected = false
	}
	protected = protected && len(raw) <= protocol.MaxProtectedFrameBytes
	var err error
	if scope == nil {
		err = errResponseClosed
	} else {
		err = scope.reserve(12*int64(len(raw)), protected)
	}
	if err == nil {
		return result
	}
	failure := &ToolError{Code: "resource_limit", Component: "gateway", Stage: "response", Retryable: true, NextAction: "retry_same_request"}
	if errors.Is(err, errResponseCapacity) {
		failure.ReasonCode = "gateway_response_budget_busy"
	}
	if fallback != nil {
		failure.OperationID = fallback.OperationID
		failure.RequestID = fallback.RequestID
		failure.MessageID = fallback.MessageID
	}
	return toolResult(schema, Envelope[Out]{Error: failure}, "", fallback, names...)
}
