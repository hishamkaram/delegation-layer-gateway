package protocol

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestV3ReadBodiesPreserveLargeEscapedTextAndLegacyFrameLimits(t *testing.T) {
	text := strings.Repeat(`<>&"`, (MaxReadResponseBytes-(64<<10))/5)
	body, err := EncodeReplyBody(struct {
		Text      string `json:"text"`
		CwdBase64 string `json:"cwd_base64"`
	}{text, "L3RtcC//"}, WireVersion3, NativeTaskReadOp)
	if err != nil || len(body) <= 3<<20 || bytes.Contains(body, []byte(`\u003c`)) {
		t.Fatal("v3 read body used a lower/HTML-expanded limit", err)
	}
	reply := Reply{Operation: NativeTaskReadOp, Body: body}
	encoded, err := Encode(reply, MaxFrameBytesV3)
	if err != nil {
		t.Fatal(err)
	}
	frame := Frame{Version: WireVersion3, Type: Response, RequestID: "g:1", Generation: Generation{BootEpoch: "boot", Counter: 1}, TTLMillis: 30000, Payload: encoded}
	data, err := EncodeFrameVersion(frame, WireVersion3)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeFrameVersion(data, WireVersion3)
	if err != nil {
		t.Fatal(err)
	}
	var got Reply
	if DecodeStrict(decoded.Payload, &got, ResponsePayloadLimit(WireVersion3)) != nil || !bytes.Equal(got.Body, body) {
		t.Fatal("large body lost bytes in wire envelope")
	}
	for _, version := range []int{Version, WireVersion2} {
		legacy := frame
		legacy.Version = version
		if _, err = EncodeFrameVersion(legacy, version); !errors.Is(err, ErrTooLarge) {
			t.Fatal("legacy encoded frame ceiling grew", version, err)
		}
	}
	frame.Type = Request
	if _, err = EncodeFrameVersion(frame, WireVersion3); !errors.Is(err, ErrTooLarge) {
		t.Fatal("read allowance widened request frames", err)
	}
	frame.Type = Response
	reply.Operation = Admit
	frame.Payload, err = Encode(reply, MaxFrameBytesV3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = EncodeFrameVersion(frame, WireVersion3); err == nil {
		t.Fatal("large read allowance widened admission replies")
	}
}

func TestV3ReadBodyRejectsExcessWithoutSilentCut(t *testing.T) {
	text := strings.Repeat("x", MaxReadResponseBytes)
	if data, err := EncodeReplyBody(struct {
		Text string `json:"text"`
	}{text}, WireVersion3, NativeCatalogReadOp); data != nil || !errors.Is(err, ErrTooLarge) {
		t.Fatal("oversized metadata was truncated or accepted", err)
	}
}
