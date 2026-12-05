package connector

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

func helperFilesystem(flags map[string]string, action string, state helperState) int {
	if state.FilesystemFailure != "" {
		return emitHelperResponse(map[string]any{"schema_version": 1, "command": "filesystem", "failure": map[string]any{"code": state.FilesystemFailure, "stage": "file_read", "retryable": true}}, "")
	}
	data, err := os.ReadFile(flags["request"])
	if err != nil {
		return 91
	}
	var request cliFilesystemRequest
	if json.Unmarshal(data, &request) != nil {
		return 92
	}
	if request.ExpectedRoot != strings.Repeat("a", 64) {
		return emitHelperResponse(map[string]any{"schema_version": 1, "command": "filesystem", "failure": map[string]any{"code": "changed", "stage": "root_guard", "retryable": true}}, "")
	}
	if request.Scope.Kind == "device" {
		return helperDeviceFilesystemResponse(flags["root"], action, request, data, state)
	}
	result := cliFilesystemResult{FilesystemResponse: protocol.FilesystemResponse{SchemaVersion: 1, Operation: action, ObservedAt: time.Now().UTC()}}
	if action == "scopes" {
		if request.Scope != (filesystemScope{}) {
			return emitHelperResponse(map[string]any{"schema_version": 1, "command": "filesystem", "failure": map[string]any{"code": "invalid_request", "stage": "scopes", "retryable": false}}, "")
		}
		result.Scopes = &struct {
			Scopes []cliFilesystemScope `json:"scopes"`
		}{Scopes: []cliFilesystemScope{{ID: "native-shared-id", Kind: "shared_temp", Name: "Native shared temporary files", Directory: state.AutomaticDirectory}}}
	} else {
		directory := request.Scope.Directory
		if directory == "" {
			directory = state.AutomaticDirectory
		}
		path := request.RelativePath
		if request.RelativePathBase64 != "" {
			raw, decodeErr := base64.StdEncoding.Strict().DecodeString(request.RelativePathBase64)
			if decodeErr != nil {
				return 93
			}
			path = string(raw)
		}
		value, readErr := os.ReadFile(filepath.Join(directory, path))
		if readErr != nil {
			return 94
		}
		result.Read = &protocol.FileRange{DataBase64: base64.StdEncoding.EncodeToString(value), Offset: request.Offset, NextOffset: request.Offset + int64(len(value)), EOF: true, Version: "native-file-version"}
	}
	return emitHelperResponse(map[string]any{"schema_version": 1, "command": "filesystem", "filesystem": result}, "")
}

func filesystemCommand(t *testing.T, f *fixture, selection protocol.FileSelection) protocol.Command {
	t.Helper()
	return protocol.Command{Operation: protocol.ReadFile, Root: protocol.WireContextGuard(f.config.Projects[0].RootToken), Body: encoded(t, protocol.FilesystemRequest{Selection: selection})}
}

func TestFilesystemReadPreservesExactBytesAndCreatesNoPins(t *testing.T) {
	testFilesystemReadPreservesExactBytesAndCreatesNoPins(t, "f-雪.txt")
}

func testFilesystemReadPreservesExactBytesAndCreatesNoPins(t *testing.T, name string) {
	t.Helper()
	f, store, _ := newRoutedFixture(t)
	bytes := []byte{0, 1, 255, 'p', 'r', 'i', 'v', 'a', 't', 'e'}
	if err := os.WriteFile(filepath.Join(f.config.Projects[0].Directory, name), bytes, 0o600); err != nil {
		t.Fatal(err)
	}
	selection := protocol.FileSelection{ScopeID: "workspace-one", RelativePathBase64: base64.StdEncoding.EncodeToString([]byte(name))}
	reply := f.adapter.Execute(t.Context(), filesystemCommand(t, f, selection))
	if reply.Error != nil {
		t.Fatal(reply.Error.Code)
	}
	var result protocol.FilesystemResponse
	if protocol.DecodeStrict(reply.Body, &result, protocol.MaxFrameBytes) != nil || result.Read == nil || result.Read.DataBase64 != base64.StdEncoding.EncodeToString(bytes) {
		t.Fatal("connector changed requested bytes")
	}
	if len(store.pins) != 0 {
		t.Fatal("filesystem read saved a project pin")
	}
}

func TestAutomaticScopeDiscoveryNormalizesNativeDirectories(t *testing.T) {
	f, _, task := newRoutedFixture(t)
	f.state.AutomaticDirectory = t.TempDir()
	f.writeState()
	reply := f.adapter.Execute(t.Context(), protocol.Command{Operation: protocol.FilesystemScopes, Root: task.Context.Root, Body: encoded(t, protocol.FilesystemRequest{})})
	if reply.Error != nil {
		t.Fatal(reply.Error.Code)
	}
	var result protocol.FilesystemResponse
	if protocol.DecodeStrict(reply.Body, &result, protocol.MaxFrameBytes) != nil || result.Scopes == nil || len(result.Scopes.Scopes) != 1 || result.Scopes.Scopes[0].ID != protocol.SharedTempScope {
		t.Fatal("Native automatic scope was not mapped to stable wire identity")
	}
	if strings.Contains(string(reply.Body), f.state.AutomaticDirectory) {
		t.Fatal("Native temporary directory entered remote metadata")
	}
}

func TestFilesystemRevocationDuringNativeReadWithholdsBytes(t *testing.T) {
	f, store, _ := newRoutedFixture(t)
	if err := os.WriteFile(filepath.Join(f.config.Projects[0].Directory, "file.txt"), []byte("withheld bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.state.Block = "filesystem"
	f.writeState()
	result := make(chan protocol.Reply, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		result <- f.adapter.Execute(t.Context(), filesystemCommand(t, f, protocol.FileSelection{ScopeID: "workspace-one", RelativePath: "file.txt"}))
	}()
	t.Cleanup(func() {
		f.release()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("filesystem owner did not join")
		}
	})
	waitPath(t, filepath.Join(f.config.Projects[0].Root, "started-filesystem"))
	store.mu.Lock()
	store.state.Workspaces[0].Enabled = false
	store.mu.Unlock()
	f.release()
	reply := <-result
	if reply.Error == nil || len(reply.Body) != 0 {
		t.Fatal("revoked approval released Native file bytes")
	}
}

func helperDeviceFilesystemResponse(root, action string, request cliFilesystemRequest, data []byte, state helperState) int {
	if err := os.WriteFile(filepath.Join(root, "device-filesystem-request.json"), data, 0o600); err != nil {
		return 93
	}
	if len(state.NativeReply) > 0 {
		if _, err := os.Stdout.Write(state.NativeReply); err != nil {
			return 99
		}
		return state.NativeExit
	}
	return helperDeviceFilesystem(request, action)
}

func helperDeviceFilesystem(request cliFilesystemRequest, action string) int {
	path, err := domain.DecodeDevicePath(request.Path, request.PathBase64)
	if err != nil || request.Scope != (filesystemScope{Kind: "device"}) || request.RelativePath != "" || request.RelativePathBase64 != "" {
		return 93
	}
	if _, err = os.Stat(path); err != nil {
		return helperDeviceFilesystemFailure(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return 94
	}
	if request.ExpectedVersion != "" && request.ExpectedVersion != "native-device-version" {
		return 95
	}
	end := min(request.Offset+int64(request.Limit), int64(len(data)))
	if request.Limit == 0 {
		end = int64(len(data))
	}
	if request.Offset > end {
		return 96
	}
	result := protocol.FilesystemResponse{SchemaVersion: 2, Operation: action, ObservedAt: time.Now().UTC(), SelectedPathBase64: base64.StdEncoding.EncodeToString([]byte(path)), Read: &protocol.FileRange{DataBase64: base64.StdEncoding.EncodeToString(data[request.Offset:end]), Offset: request.Offset, NextOffset: end, EOF: end == int64(len(data)), Version: "native-device-version"}}
	if utf8.ValidString(path) {
		result.SelectedPath = &path
	}
	return emitHelperResponse(map[string]any{"schema_version": 1, "command": "filesystem", "filesystem": result}, "")
}

func helperDeviceFilesystemFailure(err error) int {
	code, retryable := "", false
	switch {
	case errors.Is(err, os.ErrNotExist):
		code = "not_found"
	case errors.Is(err, syscall.EILSEQ):
		code, retryable = "changed", true
	default:
		return 94
	}
	// Native's read checks file metadata before opening, preserves these OS
	// categories and publishes this fixed stage without the private cause.
	response := map[string]any{"schema_version": 1, "command": "filesystem", "failure": map[string]any{"code": code, "stage": "file_stat", "retryable": retryable}}
	if result := emitHelperResponse(response, ""); result != 0 {
		return result
	}
	return 1
}

func TestDeviceFilesystemReadsNeedNoTaskFeaturesRootActivationOrWorkspace(t *testing.T) {
	f, store := newDeviceFilesystemFixture(t)
	content := deviceFilesystemContent()
	path := filepath.Join(t.TempDir(), "requested-\xff.bin")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		if !errors.Is(err, syscall.EILSEQ) {
			t.Fatal(err)
		}
		assertDeviceFilesystemOSRefusal(t, f, store, path)
		t.Log("filesystem rejected byte-name creation with EILSEQ; checked Native refusal and exact byte selector")
		return
	}
	t.Log("filesystem accepted the raw byte filename; checking the complete paged device read")
	assertDeviceFilesystemPagedRead(t, f, store, path, content)
}

func TestDeviceFilesystemUnicodeReadNeedsNoTaskFeaturesRootActivationOrWorkspace(t *testing.T) {
	f, store := newDeviceFilesystemFixture(t)
	content := deviceFilesystemContent()
	path := filepath.Join(t.TempDir(), "requested-東京-λ.bin")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	assertDeviceFilesystemPagedRead(t, f, store, path, content)
}

func TestDeviceFilesystemMissingBytePathPreservesNativeRefusal(t *testing.T) {
	f, store := newDeviceFilesystemFixture(t)
	path := filepath.Join(t.TempDir(), "missing-\xff.bin")
	assertDeviceFilesystemOSRefusal(t, f, store, path)
}

func newDeviceFilesystemFixture(t *testing.T) (*fixture, *workspaceTestStore) {
	t.Helper()
	f, store, _ := newRoutedFixture(t)
	store.state.Access = domain.AccessPolicy{Mode: domain.AccessUnrestricted, Revision: 3}
	store.state.Workspaces = nil
	f.state.Features = []string{protocol.FeatureNamespaceAdmission, protocol.FeatureNamespaceMutationLease, protocol.WorkspaceFeature, protocol.FeatureDeviceFilesystem}
	config := f.adapter.snapshot().Config
	config.NativeParity = true
	if err := f.adapter.Reload(t.Context(), config); err != nil {
		t.Fatal(err)
	}
	f.writeState()
	return f, store
}

func deviceFilesystemContent() []byte {
	return bytes.Repeat([]byte{0, 255, 'a', '\n'}, (protocol.MaxFileReadBytes*2)/4+17)
}

func deviceFilesystemSelection(path string) protocol.FileSelection {
	selection := protocol.FileSelection{Version: 2, ScopeID: protocol.DeviceFilesystemScope, AccessRevision: 3}
	if utf8.ValidString(path) {
		selection.AbsolutePath = path
	} else {
		selection.AbsolutePathBase64 = base64.StdEncoding.EncodeToString([]byte(path))
	}
	return selection
}

func assertDeviceFilesystemPagedRead(t *testing.T, f *fixture, store *workspaceTestStore, path string, content []byte) {
	t.Helper()
	selection := deviceFilesystemSelection(path)
	var received []byte
	version := ""
	for offset := int64(0); offset < int64(len(content)); {
		input := protocol.FilesystemRequest{Selection: selection, Offset: offset, Limit: 65536, ExpectedVersion: version}
		reply := f.adapter.Execute(t.Context(), protocol.Command{Operation: protocol.ReadFile, Root: protocol.WireContextGuard(f.config.Projects[0].RootToken), Body: encoded(t, input)})
		if reply.Error != nil {
			t.Fatal("device read required unrelated task capabilities", reply.Error.Code)
		}
		var result protocol.FilesystemResponse
		if protocol.DecodeStrict(reply.Body, &result, protocol.MaxFrameBytes) != nil || result.ValidateFor(protocol.ReadFile, input) != nil || result.SelectedPathBase64 != base64.StdEncoding.EncodeToString([]byte(path)) {
			t.Fatal("device read changed selector or byte path projection")
		}
		if utf8.ValidString(path) {
			if result.SelectedPath == nil || *result.SelectedPath != path {
				t.Fatal("device read changed the Unicode path")
			}
		} else if result.SelectedPath != nil {
			t.Fatal("device read invented a lossy text path")
		}
		assertDeviceFilesystemRequest(t, f, selection)
		data, err := base64.StdEncoding.Strict().DecodeString(result.Read.DataBase64)
		if err != nil {
			t.Fatal(err)
		}
		received = append(received, data...)
		offset = result.Read.NextOffset
		version = result.Read.Version
		if result.Read.EOF != (offset == int64(len(content))) {
			t.Fatal("device file page lied about EOF")
		}
	}
	if !bytes.Equal(received, content) {
		t.Fatal("device file transfer lost bytes")
	}
	assertDeviceFilesystemPassive(t, f, store)
}

func assertDeviceFilesystemOSRefusal(t *testing.T, f *fixture, store *workspaceTestStore, path string) {
	t.Helper()
	_, err := os.Stat(path)
	code, retryable := "", false
	switch {
	case errors.Is(err, os.ErrNotExist):
		code = "not_found"
	case errors.Is(err, syscall.EILSEQ):
		code, retryable = "changed", true
	default:
		t.Fatalf("unexpected fixture read result: %v", err)
	}
	selection := deviceFilesystemSelection(path)
	input := protocol.FilesystemRequest{Selection: selection, Limit: protocol.MaxFileReadBytes}
	reply := f.adapter.Execute(t.Context(), protocol.Command{Operation: protocol.ReadFile, Root: protocol.WireContextGuard(f.config.Projects[0].RootToken), Body: encoded(t, input)})
	if reply.Error == nil || reply.Error.Code != code || reply.Error.Component != "native" || reply.Error.Stage != "file_stat" || reply.Error.Retryable != retryable || len(reply.Body) != 0 {
		t.Fatalf("Native filesystem refusal lost its checked category/stage or released bytes: %+v", reply.Error)
	}
	assertDeviceFilesystemRequest(t, f, selection)
	assertDeviceFilesystemPassive(t, f, store)
}

func assertDeviceFilesystemRequest(t *testing.T, f *fixture, selection protocol.FileSelection) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.config.Projects[0].Root, "device-filesystem-request.json"))
	if err != nil {
		t.Fatal(err)
	}
	var request cliFilesystemRequest
	if protocol.DecodeStrict(data, &request, 64<<10) != nil || request.Path != selection.AbsolutePath || request.PathBase64 != selection.AbsolutePathBase64 || request.Scope != (filesystemScope{Kind: "device"}) || request.RelativePath != "" || request.RelativePathBase64 != "" {
		t.Fatal("Native fixture received a changed device selector")
	}
}

func assertDeviceFilesystemPassive(t *testing.T, f *fixture, store *workspaceTestStore) {
	t.Helper()
	if len(store.pins) != 0 {
		t.Fatal("device read created workspace pins")
	}
	for _, call := range f.calls() {
		_, command, _, action := helperArguments(call.Args)
		if command == "context" && action == "inspect" || command == "capabilities" || command == "filesystem" {
			continue
		}
		t.Fatal("device filesystem observation attempted setup or task execution")
	}
}
