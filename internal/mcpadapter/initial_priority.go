package mcpadapter

import (
	"encoding/json"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

// initialPriorityRequest is a conservative resource hint. The SDK still parses
// the original bytes and owns protocol acceptance; this value grants no access.
type initialPriorityRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

func protectedInitialHint(data []byte) bool {
	var shape initialPriorityRequest
	if protocol.DecodeStrictVersion(data, &shape, maxRequestBodyBytes, protocol.WireVersion3) != nil {
		return false
	}
	message, err := jsonrpc.DecodeMessage(data)
	if err != nil {
		return false
	}
	request, ok := message.(*jsonrpc.Request)
	if !ok || !request.IsCall() || request.Method != "tools/call" {
		return false
	}
	var params mcp.CallToolParamsRaw
	if protocol.DecodeStrictVersion(request.Params, &params, maxRequestBodyBytes, protocol.WireVersion3) != nil || params.Name != "cancel_task" {
		return false
	}
	var input CancelInput
	return protocol.DecodeStrictVersion(params.Arguments, &input, maxRequestBodyBytes, protocol.WireVersion3) == nil && domain.Token(input.OperationID) == nil && domain.CancellationID(input.CancellationID).Validate() == nil
}
