package protocol

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
)

func TestV3TypedMapsPreserveNativeQuestionIDsThroughEnvelopeAndConcreteDecode(t *testing.T) {
	message := domain.NativeInteractionMessage{ID: strings.Repeat("1", 32), Kind: "reply", RequestID: "native-request", Answers: map[string][]string{"q-id/雪": {"exact <>& answer"}, "Second Question": {"other"}}}
	value := InteractionControl{Message: message}
	body, err := Encode(value, MaxFrameBytes)
	if err != nil {
		t.Fatal(err)
	}
	command := Command{Operation: ReplyInteraction, Project: "operation", Body: body}
	encoded, err := Encode(command, MaxFrameBytes)
	if err != nil {
		t.Fatal(err)
	}
	frame := Frame{Version: WireVersion3, Type: Request, RequestID: "g:1", Generation: Generation{BootEpoch: "boot", Counter: 1}, TTLMillis: 30000, Payload: encoded}
	data, err := EncodeFrameVersion(frame, WireVersion3)
	if err != nil {
		t.Fatal("outer RawMessage rejected Native map data", err)
	}
	decoded, err := DecodeFrameVersion(data, WireVersion3)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := DecodeCommandVersion(decoded, WireVersion3)
	if err != nil {
		t.Fatal(err)
	}
	var got InteractionControl
	if DecodeStrictVersion(parsed.Body, &got, MaxFrameBytes, WireVersion3) != nil || got.Message.Answers["q-id/雪"][0] != "exact <>& answer" || got.Message.Answers["Second Question"][0] != "other" {
		t.Fatal("typed Native map keys changed")
	}
	for _, version := range []int{Version, WireVersion2} {
		var legacy InteractionControl
		if DecodeStrictVersion(body, &legacy, MaxFrameBytes, version) == nil {
			t.Fatal("legacy canonical key rules changed")
		}
	}
}

func TestV3StrictDecoderKeepsStructFieldsDuplicatesUTF8AndRawDepthClosed(t *testing.T) {
	type shape struct {
		Payload json.RawMessage     `json:"payload"`
		Answers map[string][]string `json:"answers"`
	}
	valid := []byte(`{"payload":{"Native-Key":{"雪":true}},"answers":{"Question-1":["answer"]}}`)
	var value shape
	if DecodeStrictVersion(valid, &value, MaxFrameBytes, WireVersion3) != nil {
		t.Fatal("valid typed-map/raw fixture rejected")
	}
	for _, data := range [][]byte{
		[]byte(`{"Payload":{},"answers":{}}`),
		[]byte(`{"unexpected":{},"answers":{}}`),
		[]byte(`{"payload":{"Native-Key":1,"Native-Key":2}}`),
		[]byte(`{"answers":{"Question-1":["a"],"Question-1":["b"]}}`),
		[]byte(`{"payload":` + strings.Repeat(`{"x":`, 26) + `0` + strings.Repeat(`}`, 26) + `}`),
		{'{', '"', 'p', 'a', 'y', 'l', 'o', 'a', 'd', '"', ':', '"', 255, '"', '}'},
	} {
		if DecodeStrictVersion(data, &value, MaxFrameBytes, WireVersion3) == nil {
			t.Fatal("strict v3 boundary accepted malformed JSON")
		}
	}
}

func TestInteractiveV2KeepsOldBytesAndRejectsLegacyFieldPresence(t *testing.T) {
	legacy := NativeOptions{Version: 1, Provider: "native", Model: Selection{Kind: "native_default"}, Effort: Selection{Kind: "native_default"}}
	encoded, err := json.Marshal(legacy)
	if err != nil || string(encoded) != `{"version":1,"provider":"native","model":{"kind":"native_default"},"effort":{"kind":"native_default"}}` {
		t.Fatal("historical options bytes changed", err)
	}
	legacy.Interactive = true
	if legacy.Validate() == nil {
		t.Fatal("v1 silently accepted interactive intent")
	}
	for _, literal := range []string{"true", "false", "null"} {
		command := Command{Operation: Admit, Project: "operation", Body: json.RawMessage(`{"native":{"version":1,"interactive":` + literal + `}}`)}
		if command.ValidateVersion(WireVersion2) == nil || command.ValidateVersion(Version) == nil {
			t.Fatal("new field presence crossed legacy decoder", literal)
		}
	}
}
