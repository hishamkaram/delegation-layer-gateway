package workspaces_test

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/mcpadapter"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Native retains literal model values without a discovery allowlist or length
// ceiling. Each record here is below Native's 1 MiB canonical record bound even
// with HTML escaping; the page aggregates 40 valid records into nearly 4 MiB.
func largeNativeHistory() domain.NativeTaskreadHistoryPage {
	entries := make([]domain.NativeTaskreadHistoryEntry, 40)
	model := strings.Repeat("<>&", 34905) + `"literal"`
	for i := range entries {
		entries[i] = domain.NativeTaskreadHistoryEntry{TaskID: fmt.Sprintf("%032x", i+1), Provider: "codex:exec", Model: model, CwdBase64: base64.StdEncoding.EncodeToString([]byte("/raw/\xff"))}
	}
	return domain.NativeTaskreadHistoryPage{Entries: entries, EOF: true, Complete: true, Progress: domain.NativeTaskreadHistoryProgress{Indexed: 40, Observed: 40}}
}

func TestNativeMetadataSDKSerializationBound(t *testing.T) {
	history := largeNativeHistory()
	data := mcpadapter.NativeTaskData{Operation: "list", ObservedAt: time.Now().UTC(), DeviceID: "device", History: &history}
	projection, err := protocol.Encode(mcpadapter.Envelope[mcpadapter.NativeTaskData]{Data: &data}, protocol.MaxFrameBytesV3)
	require(t, err)
	result := &mcp.CallToolResult{StructuredContent: json.RawMessage(projection), Content: []mcp.Content{&mcp.TextContent{Text: string(projection)}}}
	serialized, err := json.Marshal(result)
	require(t, err)
	t.Logf("native_public_projection_bytes=%d sdk_call_tool_result_bytes=%d ratio=%.3f", len(projection), len(serialized), float64(len(serialized))/float64(len(projection)))
	if len(projection) < protocol.MaxReadResponseBytes*9/10 || len(serialized) > 12*len(projection)+4096 {
		t.Fatal("fixture or actual SDK serialization exceeded the documented closed JSON expansion bound")
	}
}

func TestNativeMetadataNearFourMiBTraversesWireAndMCPWithoutContentLoss(t *testing.T) {
	history := largeNativeHistory()
	read := func(command protocol.Command) (any, error) {
		var q protocol.NativeTaskQuery
		if err := protocol.DecodeStrict(command.Body, &q, protocol.MaxFrameBytes); err != nil {
			return nil, err
		}
		if q.Operation != "list" || q.Limit != 40 {
			return nil, protocol.ErrInvalid
		}
		return protocol.NativeTaskPage{Read: domain.NativeTaskRead{Version: 1, Operation: "list", RootToken: command.Root, History: &history}, ObservedAt: time.Now().UTC()}, nil
	}
	f := newWireFixture(t, protocol.WireVersion3, read, protocol.FeatureTaskHistory, protocol.FeatureTaskRead, protocol.FeatureBytePath)
	probe, err := read(protocol.Command{Root: string(f.root), Body: []byte(`{"operation":"list","limit":40}`)})
	require(t, err)
	body, err := protocol.EncodeReplyBody(probe, protocol.WireVersion3, protocol.NativeTaskReadOp)
	require(t, err)
	if len(body) < protocol.MaxReadResponseBytes*9/10 || len(body) > protocol.MaxReadResponseBytes {
		t.Fatalf("fixture did not exercise the near4MiB contract: %d", len(body))
	}
	result := callWorkspaceSDK(t, f, f.backend, "list_native_tasks", mcpadapter.NativeHistoryInput{DeviceID: string(f.device), Limit: 40}, 120*time.Second)
	encoded, err := protocol.Encode(result.StructuredContent, protocol.MaxFrameBytesV3)
	require(t, err)
	var envelope mcpadapter.Envelope[mcpadapter.NativeTaskData]
	require(t, protocol.DecodeStrict(encoded, &envelope, protocol.MaxFrameBytesV3))
	if result.IsError || envelope.Error != nil || envelope.Data == nil || envelope.Data.History == nil {
		t.Fatalf("large Native history failed: %+v", envelope.Error)
	}
	maxWire := assertLargeRoutingMeasurement(t, f)
	t.Logf("native_reply_body_bytes=%d encoded_wss_frame_bytes=%d public_projection_bytes=%d", len(body), maxWire, len(encoded))
	got := envelope.Data.History
	if len(got.Entries) != 40 || got.Entries[0].Model != history.Entries[0].Model || got.Entries[39].Model != history.Entries[39].Model || got.Entries[0].CwdBase64 != history.Entries[0].CwdBase64 {
		t.Fatal("large metadata or byte paths were truncated or changed")
	}
	if strings.Contains(string(encoded), "root_token") {
		t.Fatal("transport root guard crossed the public projection")
	}
}

func assertLargeRoutingMeasurement(t *testing.T, f *fixture) int {
	t.Helper()
	maxWire := 0
	for _, observation := range f.observations.snapshot() {
		if observation.Control.EncodedResponseFrameBytes > maxWire {
			if observation.Control.Validate() != nil {
				t.Fatal("large successful read lost valid dated routing measurements")
			}
			maxWire = observation.Control.EncodedResponseFrameBytes
		}
	}

	if maxWire <= protocol.MaxReadResponseBytes {
		t.Fatal("fixture did not exercise a legitimate encoded frame above4MiB")
	}
	return maxWire
}
