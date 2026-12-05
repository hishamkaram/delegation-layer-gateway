package connector

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

func TestDeviceFilesystemFailureRetainsKnownStageAndRedactsPrivateStages(t *testing.T) {
	for _, test := range []struct {
		name, nativeStage, publicStage, code string
		retryable                            bool
	}{
		// Fixed top-level Native workspacefiles.Error stages; producer locations
		// are device.go, request.go, list.go, read.go, metadata.go, execute.go
		// and scope.go. These fixtures protect transfer, not OS fault execution.
		{"device selector", "device_selector", "device_selector", "invalid_request", false},
		{"device scope", "device_scope", "device_scope", "invalid_request", false},
		{"directory open", "directory_open", "directory_open", "not_found", false},
		{"directory close", "directory_close", "directory_close", "changed", true},
		{"file stat", "file_stat", "file_stat", "changed", true},
		{"file close", "file_close", "file_close", "changed", true},
		{"inspect", "inspect", "inspect", "timeout", true},
		{"root close", "root_close", "root_close", "changed", true},
		{"scope open", "scope_open", "scope_open", "not_found", false},
		{"scope close", "scope_close", "scope_close", "changed", true},
		{"private path stage", "/PRIVATE-STAGE-CANARY/home/account/file", "", "changed", true},
		{"unknown fixed stage", "PRIVATE-STAGE-CANARY", "", "changed", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			f, store := newDeviceFilesystemFixture(t)
			f.state.NativeReply = encoded(t, cliResponse{SchemaVersion: 1, Command: "filesystem", Failure: &cliFailure{Code: test.code, Stage: test.nativeStage, Retryable: &test.retryable}, Error: "PRIVATE-CAUSE-CANARY"})
			f.state.NativeExit = 1
			f.writeState()
			selection := deviceFilesystemSelection(filepath.Join(t.TempDir(), "requested-雪.bin"))
			reply := f.adapter.Execute(t.Context(), filesystemCommand(t, f, selection))
			if reply.Error == nil || reply.Error.Component != "native" || reply.Error.Code != test.code || reply.Error.Stage != test.publicStage || reply.Error.Retryable != test.retryable || len(reply.Body) != 0 || reply.ValidateVersion(protocol.WireVersion3) != nil {
				t.Fatalf("Native filesystem failure changed safe metadata or released bytes: %+v", reply.Error)
			}
			if data := string(encoded(t, reply)); strings.Contains(data, "PRIVATE-STAGE-CANARY") || strings.Contains(data, "PRIVATE-CAUSE-CANARY") {
				t.Fatal("private Native diagnostics entered the reply")
			}
			assertDeviceFilesystemRequest(t, f, selection)
			assertDeviceFilesystemPassive(t, f, store)
		})
	}
}
