package mcpadapter

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/gateway"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

func nativeFilesystemVariant(device, emptyLegacy bool, operation protocol.Operation) protocol.FilesystemResponse {
	now := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	name := []byte(".hidden-\xff")
	entry := protocol.FileEntry{NameBase64: base64.StdEncoding.EncodeToString(name), RelativePathBase64: base64.StdEncoding.EncodeToString(name), Kind: "directory", Size: 0, ModifiedAt: now, Version: "entry-version"}
	response := protocol.FilesystemResponse{SchemaVersion: 1, ObservedAt: now}
	if emptyLegacy {
		entry.RelativePathBase64 = ""
	}
	if device {
		entry.RelativePathBase64 = ""
		entry.PathBase64 = base64.StdEncoding.EncodeToString(append([]byte("/owned/cwd-\xfe/"), name...))
		response.SchemaVersion = 2
		response.SelectedPathBase64 = base64.StdEncoding.EncodeToString([]byte("/owned/cwd-\xfe"))
	}
	if operation == protocol.ListDirectory {
		response.Operation = "list"
		response.List = &protocol.DirectoryPage{Entries: []protocol.FileEntry{entry}, Version: "directory-version", EOF: true}
	} else {
		response.Operation = "git"
		response.Inspect = &protocol.FileInspection{Entry: entry, Git: &protocol.GitInspection{Status: "not_repository"}}
	}
	return response
}

func filesystemVariantInput(t *testing.T, device domain.DeviceID, tool string, devicePath bool) json.RawMessage {
	t.Helper()
	selection := protocol.FileSelection{ScopeID: protocol.SharedTempScope, RelativePath: "."}
	if devicePath {
		selection = protocol.FileSelection{AbsolutePathBase64: base64.StdEncoding.EncodeToString([]byte("/owned/cwd-\xfe"))}
	}
	if tool == "list_directory" {
		return args(t, DirectoryInput{DeviceID: string(device), ScopeID: selection.ScopeID, RelativePath: selection.RelativePath, AbsolutePathBase64: selection.AbsolutePathBase64, Limit: 1})
	}
	return args(t, FileInspectInput{DeviceID: string(device), ScopeID: selection.ScopeID, RelativePath: selection.RelativePath, AbsolutePathBase64: selection.AbsolutePathBase64})
}

func filesystemVariantPresence(f *fixture, device domain.DeviceID) {
	f.adapter.options.Presence = &accessPresence{snapshot: gateway.LinkSnapshot{WireVersion: protocol.WireVersion3, ObservedAt: f.clock.now(), Credential: domain.CredentialRef{Device: device, Epoch: "filesystem-fixture", Generation: 1}, Connection: domain.ConnectionGeneration{BootEpoch: "filesystem-connection", Counter: 1}, CapabilitiesV2: &protocol.CapabilityReportV2{ObservedAt: f.clock.now(), Access: &domain.AccessPolicy{Mode: domain.AccessUnrestricted, Revision: 7}}}}
}

func assertFilesystemEntryVariant(t *testing.T, data *protocol.FilesystemResponse, wire resultWire, device, emptyLegacy bool) {
	t.Helper()
	var entry protocol.FileEntry
	if data.List != nil {
		entry = data.List.Entries[0]
	} else if data.Inspect != nil {
		entry = data.Inspect.Entry
	} else {
		t.Fatal("filesystem payload missing")
	}
	name := base64.StdEncoding.EncodeToString([]byte(".hidden-\xff"))
	if entry.NameBase64 != name || entry.Name != nil || entry.Path != nil {
		t.Fatal("byte name/path text projection changed")
	}
	if device {
		if data.SelectedPathBase64 != base64.StdEncoding.EncodeToString([]byte("/owned/cwd-\xfe")) || entry.PathBase64 != base64.StdEncoding.EncodeToString([]byte("/owned/cwd-\xfe/.hidden-\xff")) || strings.Contains(string(wire.Structured), "relative_path") {
			t.Fatal("device entry lost exact absolute bytes or retained legacy path fields")
		}
		return
	}
	if emptyLegacy {
		name = ""
	}
	if entry.RelativePathBase64 != name || !strings.Contains(string(wire.Structured), `"relative_path_base64":`) {
		t.Fatal("legacy entry's required path key/value changed")
	}
}

func TestFilesystemCustomEntryVariantsReachRegisteredMCP(t *testing.T) {
	for _, variant := range []struct {
		name        string
		device      bool
		emptyLegacy bool
	}{{name: "device bytes", device: true}, {name: "legacy"}, {name: "legacy empty", emptyLegacy: true}} {
		for _, tool := range []string{"list_directory", "inspect_git"} {
			t.Run(variant.name+"/"+tool, func(t *testing.T) {
				var validated atomic.Bool
				f, device, backend := filesystemFixture(t, nil, func(_ context.Context, call filesystemCall) (protocol.FilesystemResponse, error) {
					response := nativeFilesystemVariant(variant.device, variant.emptyLegacy, call.operation)
					err := response.ValidateFor(call.operation, call.request)
					validated.Store(err == nil)
					return response, err
				})
				filesystemVariantPresence(f, device)
				result := f.call(t, f.session(t, "alice"), tool, filesystemVariantInput(t, device, tool, variant.device))
				decoded := decodeResult[protocol.FilesystemResponse](t, result)
				if !validated.Load() {
					t.Fatalf("fixture did not reach a valid Native response: backend_reached=%t error=%+v", len(backend.calls) != 0, decoded.Error)
				}
				if decoded.Error != nil || decoded.Data == nil {
					t.Fatalf("protocol-valid entry lost at registered MCP output: %+v", decoded.Error)
				}
				call := <-backend.calls
				if variant.device && (!call.request.Selection.Device() || call.request.Selection.AccessRevision != 7) {
					t.Fatal("optional input scope did not capture the current device selector")
				}
				assertFilesystemEntryVariant(t, decoded.Data, sdkValue[resultWire](t, result), variant.device, variant.emptyLegacy)
			})
		}
	}
}

func invalidNativeFilesystemVariant(operation protocol.Operation, fault string) protocol.FilesystemResponse {
	response := nativeFilesystemVariant(true, false, operation)
	var entry *protocol.FileEntry
	if response.List != nil {
		entry = &response.List.Entries[0]
	} else {
		entry = &response.Inspect.Entry
	}
	switch fault {
	case "dual":
		entry.RelativePathBase64 = "YQ=="
	case "wrong variant":
		entry.PathBase64 = ""
		entry.RelativePathBase64 = "YQ=="
	case "invalid device path":
		entry.PathBase64 = "cmVsYXRpdmU="
	}
	return response
}

func TestFilesystemWrongEntryVariantsReleaseNoMCPData(t *testing.T) {
	for _, tool := range []string{"list_directory", "inspect_git"} {
		for _, fault := range []string{"dual", "wrong variant", "invalid device path"} {
			t.Run(tool+"/"+fault, func(t *testing.T) {
				f, device, _ := filesystemFixture(t, nil, func(_ context.Context, call filesystemCall) (protocol.FilesystemResponse, error) {
					return invalidNativeFilesystemVariant(call.operation, fault), nil
				})
				filesystemVariantPresence(f, device)
				expectError[protocol.FilesystemResponse](t, f.call(t, f.session(t, "alice"), tool, filesystemVariantInput(t, device, tool, true)), "evidence_invalid")
			})
		}
	}
}

func filesystemBodyWithEntryFault(t *testing.T, tool, fault string) json.RawMessage {
	t.Helper()
	operation := protocol.ListDirectory
	containerKey, entryKey := "list", "entries"
	if tool == "inspect_git" {
		operation, containerKey, entryKey = protocol.InspectGit, "inspect", "entry"
	}
	body := sdkValue[map[string]json.RawMessage](t, nativeFilesystemVariant(false, false, operation))
	container := sdkValue[map[string]json.RawMessage](t, body[containerKey])
	entryJSON := container[entryKey]
	if tool == "list_directory" {
		entryJSON = sdkValue[[]json.RawMessage](t, entryJSON)[0]
	}
	entry := sdkValue[map[string]json.RawMessage](t, entryJSON)
	switch fault {
	case "missing relative":
		delete(entry, "relative_path_base64")
	case "dual":
		entry["path_base64"] = json.RawMessage(`"L2E="`)
	case "unknown":
		entry["unadvertised"] = json.RawMessage(`true`)
	}
	if tool == "list_directory" {
		container[entryKey] = args(t, []map[string]json.RawMessage{entry})
	} else {
		container[entryKey] = args(t, entry)
	}
	body[containerKey] = args(t, container)
	return args(t, body)
}

func registeredOutputValidator(t *testing.T, f *fixture, name string) *jsonschema.Resolved {
	t.Helper()
	listed, err := f.session(t, "alice").ListTools(t.Context(), nil)
	check(t, err)
	for _, tool := range listed.Tools {
		if tool.Name == name {
			assertClosed(t, sdkValue[toolWire](t, tool).Output)
			schema := sdkValue[jsonschema.Schema](t, tool.OutputSchema)
			resolved, resolveErr := schema.Resolve(nil)
			return checked(t, resolved, resolveErr)
		}
	}
	t.Fatal("registered tool missing")
	return nil
}

func TestFilesystemOutputSchemaRejectsMissingDualAndUnknownEntryKeys(t *testing.T) {
	f, _, _ := filesystemFixture(t, nil, func(context.Context, filesystemCall) (protocol.FilesystemResponse, error) {
		return protocol.FilesystemResponse{}, nil
	})
	for _, tool := range []string{"list_directory", "inspect_git"} {
		schema := registeredOutputValidator(t, f, tool)
		for _, fault := range []string{"missing relative", "dual", "unknown"} {
			t.Run(tool+"/"+fault, func(t *testing.T) {
				invalid := filesystemBodyWithEntryFault(t, tool, fault)
				result := toolResult(schema, Envelope[json.RawMessage]{Data: &invalid}, "", nil, tool)
				expectError[protocol.FilesystemResponse](t, result, "evidence_invalid")
				if !sdkValue[resultWire](t, result).IsError {
					t.Fatal("invalid entry was not an SDK error envelope")
				}
			})
		}
	}
}

func TestFilesystemOutputSchemaOptionsOwnTheirSchemaNodes(t *testing.T) {
	baseline, err := jsonschema.For[Envelope[protocol.FilesystemResponse]](nil)
	check(t, err)
	before := args(t, baseline)
	for _, tool := range []string{"list_directory", "inspect_git"} {
		options, optionsErr := outputSchemaOptions[protocol.FilesystemResponse](tool)
		check(t, optionsErr)
		if len(options.TypeSchemas) != 1 || options.TypeSchemas[reflect.TypeFor[[]byte]()] != nil {
			t.Fatal("Native task byte override escaped into filesystem metadata")
		}
		schema, schemaErr := jsonschema.For[Envelope[protocol.FilesystemResponse]](options)
		check(t, schemaErr)
		// ForOptions clones schema nodes, with scalar slices kept read-only.
		// Replacing a source node's field must not mutate derived metadata or
		// another registration; mutating a shared slice element is unsupported.
		options.TypeSchemas[reflect.TypeFor[protocol.FileEntry]()].OneOf[0].Required = []string{"discarded-source"}
		resolved, resolveErr := schema.Resolve(nil)
		check(t, resolveErr)
		for _, variant := range []struct{ device, emptyLegacy bool }{{}, {device: true}, {emptyLegacy: true}} {
			response := nativeFilesystemVariant(variant.device, variant.emptyLegacy, protocol.ListDirectory)
			if !validJSON(resolved, args(t, Envelope[protocol.FilesystemResponse]{Data: &response})) {
				t.Fatal("discarded schema source mutated a derived output schema")
			}
		}
		t.Logf("filesystem output schema metadata bytes: default=%d variant=%d", len(before), len(args(t, schema)))
	}
	options, err := outputSchemaOptions[protocol.FilesystemResponse]("get_native_task")
	if err != nil || options != nil {
		t.Fatal("filesystem schema override escaped its registered tools", err)
	}
}
