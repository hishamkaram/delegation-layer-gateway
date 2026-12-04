package protocol

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestLegacyReceiverRejectsV3FactsEvenWhenNull(t *testing.T) {
	task := TaskBinding{TaskID: strings.Repeat("1", 32), Context: ContextBinding{Root: WireContextGuard("root"), Project: WireContextGuard("project")}, Origin: Origin{GatewayID: "gateway", AdmissionGeneration: "generation", OperationID: "operation", PrincipalRef: "principal", RequestSHA256: strings.Repeat("a", 64)}, SpecSHA256: strings.Repeat("b", 64)}
	value := TaskObservation{Task: task, BriefSHA256: strings.Repeat("c", 64), Resolution: "existing", Admission: "admitted", Liveness: "undetermined", Publication: "pending"}
	body, err := Encode(value, MaxFrameBytes)
	if err != nil {
		t.Fatal(err)
	}
	reply := Reply{Operation: Status, Body: body}
	if reply.ValidateVersion(WireVersion2) != nil {
		t.Fatal("historical typed body rejected")
	}
	for _, facts := range []string{"null", "{}"} {
		reply.Body = append(append([]byte(nil), body[:len(body)-1]...), []byte(`,"facts":`+facts+`}`)...)
		if reply.ValidateVersion(WireVersion2) == nil || reply.ValidateVersion(Version) == nil {
			t.Fatal("legacy receive accepted new facts", facts)
		}
		if reply.ValidateVersion(WireVersion3) != nil {
			t.Fatal("v3 facts shape was removed")
		}
	}
	// Opaque user strings are not searched for reserved field words.
	value.Task.Origin.Binding = `{"facts":"arbitrary user text","interactive":true}`
	reply.Body, err = Encode(value, MaxFrameBytes)
	if err != nil || reply.ValidateVersion(WireVersion2) != nil {
		t.Fatal("legacy fence classified arbitrary string content", err)
	}
}

func TestLegacyReceiverRejectsAddedSelectionAndCapabilityFields(t *testing.T) {
	selected := SelectionObservation{Selection: FileSelection{ScopeID: "workspace", RelativePath: "."}, Providers: []NativeProviderCapability{{Provider: "native", ByteCwd: true}}, ObservedAt: time.Now()}
	body, err := Encode(selected, MaxFrameBytes)
	if err != nil {
		t.Fatal(err)
	}
	reply := Reply{Operation: SelectProject, Body: body}
	if reply.ValidateVersion(WireVersion2) == nil {
		t.Fatal("legacy receiver accepted new byte_cwd capability")
	}
	data := []byte(`{"observed_at":"2026-12-04T00:00:00Z","workspaces":[],"access":null}`)
	if ValidateLegacyCapabilityJSON(data, WireVersion2) == nil {
		t.Fatal("legacy capability field presence was erased before validation")
	}
}

func TestLegacyReceiveRejectsNewErrorFieldPresenceBeforeTypedDecode(t *testing.T) {
	for _, field := range []string{"component", "reason_code", "next_action", "last_observation"} {
		payload := json.RawMessage(`{"operation":"status","error":{"code":"pending","retryable":true,"` + field + `":null}}`)
		frame := Frame{Version: WireVersion2, Type: Response, RequestID: "g:1", Generation: Generation{BootEpoch: "boot", Counter: 1}, TTLMillis: 30000, Payload: payload}
		data, err := Encode(frame, MaxFrameBytes)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = DecodeFrameVersion(data, WireVersion2); err == nil {
			t.Fatal("legacy decoder erased new error metadata presence", field)
		}
	}
}
