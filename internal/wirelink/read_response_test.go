package wirelink

import (
	"bytes"
	"strings"
	"testing"

	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

func readResponseFrame(t *testing.T, version int) protocol.Frame {
	t.Helper()
	body, err := protocol.EncodeReplyBody(struct {
		Text string `json:"text"`
	}{Text: strings.Repeat("<>&", 1<<20)}, protocol.WireVersion3, protocol.NativeTaskReadOp)
	if err != nil {
		t.Fatal(err)
	}
	response := protocol.ControlResponse{Reply: protocol.Reply{Operation: protocol.NativeTaskReadOp, Body: body}, Completion: protocol.ControlCompletion{ProcessBoot: strings.Repeat("a", 32), Disposition: protocol.ControlSettled, Call: protocol.ControlCall{Generation: protocol.Generation{BootEpoch: "boot", Counter: 1}, RequestID: "g:1", OperationID: "metadata-request", Operation: protocol.NativeTaskReadOp, RequestSHA256: strings.Repeat("b", 64)}}}
	data, err := protocol.Encode(response, protocol.MaxFrameBytesV3)
	if err != nil {
		t.Fatal(err)
	}
	return protocol.Frame{Version: version, Type: protocol.Response, Payload: data}
}

func TestControlReplyUsesNegotiatedLargeReadBoundWithoutWideningLegacy(t *testing.T) {
	frame := readResponseFrame(t, protocol.WireVersion3)
	reply, err := decodeControlReply(frame)
	if err != nil {
		t.Fatal(err)
	}
	if len(reply.Body) < 3<<20 || !bytes.Contains(reply.Body, []byte("<>&")) {
		t.Fatal("v3 metadata was cut or escaped")
	}
	for _, version := range []int{protocol.Version, protocol.WireVersion2} {
		legacy := frame
		legacy.Version = version
		if _, err = decodeControlReply(legacy); err == nil {
			t.Fatal("legacy response acquired the v3 read allowance")
		}
	}
	frame.Payload = append(frame.Payload[:len(frame.Payload)-1], []byte(`,"unexpected":true}`)...)
	if _, err = decodeControlReply(frame); err == nil {
		t.Fatal("large response weakened strict unknown-field refusal")
	}
}
