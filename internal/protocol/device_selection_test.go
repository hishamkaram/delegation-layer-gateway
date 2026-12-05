package protocol

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestDeviceSelectionPreservesOSPathBytesAndLegacyEncoding(t *testing.T) {
	for _, value := range []string{"/", "/hidden/.key", "/a/../b", "/tmp/\xff"} {
		selection := FileSelection{Version: 2, ScopeID: DeviceFilesystemScope, AbsolutePathBase64: base64.StdEncoding.EncodeToString([]byte(value)), AccessRevision: 3}
		got, err := selection.Path()
		if err != nil || got != value {
			t.Fatal("device selector changed bytes or applied path normalization", err)
		}
	}
	legacy, err := json.Marshal(FileSelection{ScopeID: "workspace", RelativePath: "."})
	if err != nil || string(legacy) != `{"scope_id":"workspace","relative_path":"."}` {
		t.Fatal("new selection fields changed legacy encoding", err)
	}
}

func TestDeviceSelectionDeniesAmbiguousOrUnversionedInput(t *testing.T) {
	for _, selection := range []FileSelection{
		{ScopeID: DeviceFilesystemScope, AbsolutePath: "/", AccessRevision: 1},
		{Version: 2, ScopeID: DeviceFilesystemScope, AbsolutePath: "/"},
		{Version: 2, ScopeID: DeviceFilesystemScope, AbsolutePath: "relative", AccessRevision: 1},
		{Version: 2, ScopeID: DeviceFilesystemScope, AbsolutePath: "/bad\x00", AccessRevision: 1},
		{Version: 2, ScopeID: DeviceFilesystemScope, AbsolutePathBase64: "!!!", AccessRevision: 1},
		{Version: 2, ScopeID: DeviceFilesystemScope, AbsolutePathBase64: "Lw==\n", AccessRevision: 1},
		{Version: 2, ScopeID: DeviceFilesystemScope, AbsolutePath: "/", AbsolutePathBase64: "Lw==", AccessRevision: 1},
		{Version: 2, ScopeID: DeviceFilesystemScope, AbsolutePath: "/", RelativePath: ".", AccessRevision: 1},
	} {
		if selection.Validate() == nil {
			t.Fatal("invalid device selector accepted")
		}
	}
}

func TestDeviceReadsRequireNegotiatedWireV3(t *testing.T) {
	data, err := json.Marshal(FilesystemRequest{Selection: FileSelection{Version: 2, ScopeID: DeviceFilesystemScope, AbsolutePath: "/", AccessRevision: 1}})
	if err != nil {
		t.Fatal(err)
	}
	command := Command{Operation: ListDirectory, Root: WireContextGuard("root"), Body: data}
	if command.ValidateVersion(WireVersion3) != nil || command.ValidateVersion(WireVersion2) == nil || command.ValidateVersion(Version) == nil {
		t.Fatal("device body crossed a closed legacy wire boundary")
	}
	if p, err := WireSubprotocol(WireVersion3); err != nil || p != "delegate-gateway.v3" {
		t.Fatal("wire v3 protocol was not explicit", err)
	}
}

func TestDeviceEntryOmitsLegacyRelativeFieldsWithoutChangingV1Shape(t *testing.T) {
	now := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	entry := FileEntry{NameBase64: "YQ==", RelativePathBase64: "YQ==", Kind: "file", ModifiedAt: now, Version: "v1"}
	encoded, err := json.Marshal(entry)
	if err != nil || string(encoded) != `{"name_base64":"YQ==","relative_path_base64":"YQ==","kind":"file","size":0,"modified_at":"2026-12-04T00:00:00Z","version":"v1"}` {
		t.Fatal("v1 entry byte shape changed", err)
	}
	entry.RelativePathBase64 = ""
	entry.PathBase64 = "L2E="
	encoded, err = json.Marshal(entry)
	if err != nil || strings.Contains(string(encoded), "relative_path") || !strings.Contains(string(encoded), `"path_base64":"L2E="`) {
		t.Fatal("device entry retained legacy relative fields", err)
	}
}

func TestFileEntryPreservesNoHTMLEscapeWireEncoding(t *testing.T) {
	name, path := "<>&", "/<>&"
	entry := FileEntry{Name: &name, NameBase64: "PD4m", RelativePath: &name, RelativePathBase64: "PD4m", Kind: "file", ModifiedAt: time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC), Version: "v1"}
	legacy, err := Encode(entry, MaxFrameBytes)
	if err != nil || string(legacy) != `{"name":"<>&","name_base64":"PD4m","relative_path":"<>&","relative_path_base64":"PD4m","kind":"file","size":0,"modified_at":"2026-12-04T00:00:00Z","version":"v1"}` {
		t.Fatal("legacy no-HTML-escape bytes changed", string(legacy), err)
	}
	entry.RelativePath, entry.RelativePathBase64 = nil, ""
	entry.Path, entry.PathBase64 = &path, "Lzw+Jg=="
	device, err := Encode(entry, MaxReadResponseBytes)
	if err != nil || string(device) != `{"name":"<>&","name_base64":"PD4m","kind":"file","size":0,"modified_at":"2026-12-04T00:00:00Z","version":"v1","path":"/<>&","path_base64":"Lzw+Jg=="}` {
		t.Fatal("device entry escaped or retained legacy path fields", string(device), err)
	}
}

func TestWireV3NativeFailureVocabularyRemainsClosedOnLegacyVersions(t *testing.T) {
	for _, code := range []string{"supervisor_upgrade_required", "provider_unavailable", "task_submission_uncertain", "continuation_unavailable", "unsupported_permission", "task_not_found"} {
		reply := Reply{Operation: Status, Error: &Failure{Code: code, Component: "native", NextAction: "stop_and_report"}}
		if reply.ValidateVersion(WireVersion3) != nil || reply.ValidateVersion(WireVersion2) == nil || reply.ValidateVersion(Version) == nil {
			t.Fatal("Native error acquired legacy wire semantics", code)
		}
	}
}
