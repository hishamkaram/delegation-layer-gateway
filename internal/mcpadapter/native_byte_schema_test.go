package mcpadapter

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/gateway"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

// Native taskread.LogRange and resultread.Range use []byte json:"data_base64".
// Their producers allocate non-nil empty slices, serialized as "", including EOF.
// These literal public shapes preserve Native's required zero/false fields.
const (
	nativeEmptyLogRead     = `{"version":1,"operation":"logs","root_token":"native-public-root","task_id":"11111111111111111111111111111111","log_range":{"stream":"stderr","offset":0,"length":0,"observed_size":0,"sealed":true,"whole_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","cursor":"native-log-cursor","data_base64":"","end_of_observed_file":true}}`
	nativeBinaryLogRead    = `{"version":1,"operation":"logs","root_token":"native-public-root","task_id":"11111111111111111111111111111111","log_range":{"stream":"stdout","offset":0,"length":3,"observed_size":3,"sealed":true,"whole_sha256":"a90a10503fbfc95789ff38a1bb5039cb71869ab9c0eb1cb51c4a9099f2933c6b","range_sha256":"a90a10503fbfc95789ff38a1bb5039cb71869ab9c0eb1cb51c4a9099f2933c6b","cursor":"native-log-cursor","data_base64":"AP9B","end_of_observed_file":true}}`
	nativeBinaryResultRead = `{"version":1,"operation":"result","root_token":"native-public-root","task_id":"11111111111111111111111111111111","result_range":{"descriptor":{"basename":"result.txt","length":3,"sha256":"a90a10503fbfc95789ff38a1bb5039cb71869ab9c0eb1cb51c4a9099f2933c6b"},"offset":0,"data_base64":"AP9B","next_offset":3,"eof":true}}`
	nativeEOFResultRead    = `{"version":1,"operation":"result","root_token":"native-public-root","task_id":"11111111111111111111111111111111","result_range":{"descriptor":{"basename":"result.txt","length":3,"sha256":"a90a10503fbfc95789ff38a1bb5039cb71869ab9c0eb1cb51c4a9099f2933c6b"},"offset":3,"data_base64":"","next_offset":3,"eof":true}}`
)

func decodeNativeByteRead(t *testing.T, public string) domain.NativeTaskRead {
	t.Helper()
	var read domain.NativeTaskRead
	check(t, protocol.DecodeReplyBody([]byte(public), &read, protocol.WireVersion3, protocol.NativeTaskReadOp))
	read.RootToken = protocol.WireContextGuard("root") // Connector's existing public-to-wire projection.
	return read
}

func nativeByteInput(t *testing.T, device domain.DeviceID, read domain.NativeTaskRead) (string, json.RawMessage) {
	t.Helper()
	ref := NativeTaskRef{DeviceID: string(device), TaskID: read.TaskID}
	if r := read.LogRange; r != nil {
		return "read_native_task_logs", args(t, NativeLogsInput{NativeTaskRef: ref, Stream: r.Stream, Offset: &r.Offset, Limit: 65536})
	}
	if r := read.ResultRange; r != nil {
		return "read_native_task_result", args(t, NativeResultInput{NativeTaskRef: ref, Descriptor: protocol.Descriptor{SHA256: r.Descriptor.SHA256, Length: r.Descriptor.Length}, Offset: r.Offset, Limit: 65536})
	}
	t.Fatal("fixture requires a Native byte range")
	return "", nil
}

func assertNativeByteResult(t *testing.T, raw *mcp.CallToolResult, read domain.NativeTaskRead, expected string) {
	t.Helper()
	result := decodeResult[NativeTaskData](t, raw)
	if result.Error != nil || result.Data == nil {
		t.Fatalf("valid Native byte range lost at registered MCP output: %+v", result.Error)
	}
	value := result.Data
	if !reflect.DeepEqual(value.LogRange, read.LogRange) || !reflect.DeepEqual(value.ResultRange, read.ResultRange) || value.TaskID != read.TaskID || value.Operation != string(read.Operation) || value.ObservedAt.IsZero() {
		t.Fatal("Native bytes, transfer metadata or observation identity changed")
	}
	type byteField struct {
		Data json.RawMessage `json:"data_base64"`
	}
	var envelope struct {
		Data struct {
			LogRange    *byteField `json:"log_range"`
			ResultRange *byteField `json:"result_range"`
		} `json:"data"`
	}
	wire := sdkValue[resultWire](t, raw)
	check(t, json.Unmarshal(wire.Structured, &envelope))
	field := envelope.Data.LogRange
	if field == nil {
		field = envelope.Data.ResultRange
	}
	if field == nil || string(field.Data) != expected || wire.IsError || strings.Contains(string(wire.Structured), "root_token") {
		t.Fatal("MCP byte representation or private projection changed")
	}
}

func TestNativeEmptyLogBytesReachRegisteredMCP(t *testing.T) {
	read := decodeNativeByteRead(t, nativeEmptyLogRead)
	if read.LogRange.Data == nil || len(read.LogRange.Data) != 0 {
		t.Fatal("fixture did not preserve Native's non-nil empty byte slice")
	}
	var accepted atomic.Bool
	backend := &nativeReadBackend{}
	f := newConfiguredFixture(t, 0, nil, func(o *Options) { o.Workspaces = backend })
	device := ownedFilesystemDevice(t, f)
	backend.task = func(q protocol.NativeTaskQuery) protocol.NativeTaskPage {
		page := protocol.NativeTaskPage{Read: read, ObservedAt: f.clock.now()}
		accepted.Store(page.ValidateFor(q, read.RootToken) == nil)
		return page
	}
	tool, input := nativeByteInput(t, device, read)
	raw := f.call(t, f.session(t, "read"), tool, input)
	if !accepted.Load() {
		t.Fatal("fixture did not reach protocol-valid backend acceptance")
	}
	assertNativeByteResult(t, raw, read, `""`)
	if len(f.link.commands) != 0 {
		t.Fatal("read-only reference launched a Gateway task")
	}
}

func TestNativeByteRangesPreserveBinaryResultEOFAndNull(t *testing.T) {
	backend := &nativeReadBackend{}
	f := newConfiguredFixture(t, 0, nil, func(o *Options) { o.Workspaces = backend })
	device, session := ownedFilesystemDevice(t, f), f.session(t, "read")
	for _, tc := range []struct{ name, public, expected string }{
		{"binary log", nativeBinaryLogRead, `"AP9B"`},
		{"binary result", nativeBinaryResultRead, `"AP9B"`},
		{"result EOF", nativeEOFResultRead, `""`},
		{"nil log compatibility", strings.Replace(nativeEmptyLogRead, `"data_base64":""`, `"data_base64":null`, 1), `null`},
		{"nil result compatibility", strings.Replace(nativeEOFResultRead, `"data_base64":""`, `"data_base64":null`, 1), `null`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read := decodeNativeByteRead(t, tc.public)
			var accepted atomic.Bool
			backend.task = func(q protocol.NativeTaskQuery) protocol.NativeTaskPage {
				page := protocol.NativeTaskPage{Read: read, ObservedAt: f.clock.now()}
				accepted.Store(page.ValidateFor(q, read.RootToken) == nil)
				return page
			}
			tool, input := nativeByteInput(t, device, read)
			raw := f.call(t, session, tool, input)
			if !accepted.Load() {
				t.Fatal("fixture did not reach protocol-valid backend acceptance")
			}
			assertNativeByteResult(t, raw, read, tc.expected)
		})
	}
	if len(backend.taskQueries) != 5 || len(f.link.commands) != 0 {
		t.Fatal("Native range reads were omitted, repeated or admitted task work")
	}
}

func TestNativeByteRangesRejectInvalidTransferAndIdentity(t *testing.T) {
	backend := &nativeReadBackend{}
	f := newConfiguredFixture(t, 0, nil, func(o *Options) { o.Workspaces = backend })
	device, session := ownedFilesystemDevice(t, f), f.session(t, "read")
	for _, tc := range []struct {
		name, public string
		mutate       func(*domain.NativeTaskRead)
	}{
		{"length", nativeEmptyLogRead, func(r *domain.NativeTaskRead) { r.LogRange.Length = 1 }},
		{"EOF", nativeEmptyLogRead, func(r *domain.NativeTaskRead) { r.LogRange.EndOfObservedFile = false }},
		{"hash", nativeBinaryLogRead, func(r *domain.NativeTaskRead) { r.LogRange.RangeSHA256 = strings.Repeat("a", 64) }},
		{"task", nativeEmptyLogRead, func(r *domain.NativeTaskRead) { r.TaskID = strings.Repeat("2", 32) }},
		{"root", nativeEmptyLogRead, func(r *domain.NativeTaskRead) { r.RootToken = protocol.WireContextGuard("different-root") }},
		{"offset", nativeEmptyLogRead, func(r *domain.NativeTaskRead) { r.LogRange.Offset = 1 }},
		{"result cursor", nativeBinaryResultRead, func(r *domain.NativeTaskRead) { r.ResultRange.NextOffset = 2 }},
		{"result descriptor", nativeBinaryResultRead, func(r *domain.NativeTaskRead) { r.ResultRange.Descriptor.SHA256 = strings.Repeat("b", 64) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read := decodeNativeByteRead(t, tc.public)
			tool, input := nativeByteInput(t, device, read) // Keep the requested identity independent of the faulty response.
			tc.mutate(&read)
			var rejected atomic.Bool
			backend.task = func(q protocol.NativeTaskQuery) protocol.NativeTaskPage {
				page := protocol.NativeTaskPage{Read: read, ObservedAt: f.clock.now()}
				rejected.Store(page.ValidateFor(q, protocol.WireContextGuard("root")) != nil)
				return page
			}
			expectError[NativeTaskData](t, f.call(t, session, tool, input), "evidence_invalid")
			if !rejected.Load() {
				t.Fatal("faulty response did not reach the decoded-value validator")
			}
		})
	}
	if len(backend.taskQueries) != 8 || len(f.link.commands) != 0 {
		t.Fatal("malformed range checks did not reach the backend exactly once each")
	}
}

func TestNativeByteDecoderRejectsMalformedBase64AndUnknownFields(t *testing.T) {
	for _, public := range []string{nativeEmptyLogRead, nativeEOFResultRead} {
		for _, replacement := range []string{`"data_base64":"%%%"`, `"data_base64":{}`, `"data_base64":"","unadvertised":true`} {
			var read domain.NativeTaskRead
			invalid := strings.Replace(public, `"data_base64":""`, replacement, 1)
			if protocol.DecodeReplyBody([]byte(invalid), &read, protocol.WireVersion3, protocol.NativeTaskReadOp) == nil {
				t.Fatalf("malformed Native byte field decoded: %s", replacement)
			}
		}
	}
}

func TestNativeByteOutputSchemaRejectsArrayObjectMissingAndUnknownFields(t *testing.T) {
	backend := &nativeReadBackend{}
	f := newConfiguredFixture(t, 0, nil, func(o *Options) { o.Workspaces = backend })
	device := ownedFilesystemDevice(t, f)
	for _, public := range []string{nativeEmptyLogRead, nativeEOFResultRead} {
		read := decodeNativeByteRead(t, public)
		tool, _ := nativeByteInput(t, device, read)
		schema := registeredOutputValidator(t, f, tool)
		data := NativeTaskData{DeviceID: string(device), TaskID: read.TaskID, Operation: string(read.Operation), ObservedAt: f.clock.now(), LogRange: read.LogRange, ResultRange: read.ResultRange}
		body := args(t, data)
		if bytes.Count(body, []byte(`"data_base64":"",`)) != 1 {
			t.Fatal("schema fixture did not retain the non-nil empty byte key")
		}
		for _, replacement := range []string{`"data_base64":[],`, `"data_base64":{},`, ``, `"data_base64":"","unadvertised":true,`} {
			invalid := json.RawMessage(bytes.Replace(body, []byte(`"data_base64":"",`), []byte(replacement), 1))
			// A raw output-array must fail the registered schema. Existing upstream
			// encoding/json []byte array coercion is not changed by this correction.
			expectError[NativeTaskData](t, toolResult(schema, Envelope[json.RawMessage]{Data: &invalid}, "", nil, tool), "evidence_invalid")
		}
	}
}

func TestNativeByteOutputRechecksRevocationAfterEncoding(t *testing.T) {
	backend, recorder := &nativeReadBackend{}, &nativeHistoryRecorder{}
	f := newConfiguredFixture(t, 0, recorder, func(o *Options) { o.Workspaces = backend })
	device := ownedFilesystemDevice(t, f)
	read := decodeNativeByteRead(t, nativeBinaryLogRead)
	backend.task = func(protocol.NativeTaskQuery) protocol.NativeTaskPage {
		return protocol.NativeTaskPage{Read: read, ObservedAt: f.clock.now()}
	}
	var revoked atomic.Bool
	var checks, beforeEncoding atomic.Int32
	backend.metadataCheck = func(_ context.Context, _ domain.Actor, source gateway.MetadataSource, _ domain.ScopeSet) error {
		checks.Add(1)
		if source.Task != domain.TaskID(read.TaskID) || revoked.Load() {
			return domain.Reject(domain.NotFound)
		}
		return nil
	}
	recorder.after = func() {
		beforeEncoding.Store(checks.Load())
		revoked.Store(true)
	}
	tool, input := nativeByteInput(t, device, read)
	raw := f.call(t, f.session(t, "read"), tool, input)
	expectError[NativeTaskData](t, raw, "not_found")
	if beforeEncoding.Load() == 0 || checks.Load() <= beforeEncoding.Load() || len(backend.taskQueries) != 1 {
		t.Fatal("Native range authority was not repeated after output encoding")
	}
	if strings.Contains(string(sdkValue[resultWire](t, raw).Structured), "AP9B") {
		t.Fatal("revoked byte content escaped in the fallback error")
	}
}

func TestNativeByteSchemaOptionsFollowOutputTypeAndOwnSchemaNodes(t *testing.T) {
	options, err := outputSchemaOptions[NativeTaskData]("read_native_task_logs")
	check(t, err)
	schema, err := jsonschema.For[Envelope[NativeTaskData]](options)
	check(t, err)
	resolved, err := schema.Resolve(nil)
	check(t, err)
	// The library clones schema nodes; replace the source node's Types slice
	// rather than mutating a scalar-slice element shared by documented design.
	options.TypeSchemas[reflect.TypeFor[[]byte]()].Types = []string{"array"}
	read := decodeNativeByteRead(t, nativeEmptyLogRead)
	data := NativeTaskData{DeviceID: "fixture-device", Operation: "logs", LogRange: read.LogRange}
	if !validJSON(resolved, args(t, Envelope[NativeTaskData]{Data: &data})) {
		t.Fatal("discarded source schema node mutated derived Native output metadata")
	}
	fresh, err := outputSchemaOptions[NativeTaskData]("get_native_task")
	check(t, err)
	if !reflect.DeepEqual(fresh.TypeSchemas[reflect.TypeFor[[]byte]()].Types, []string{"null", "string"}) {
		t.Fatal("one Native output registration mutated another")
	}
	catalog, err := outputSchemaOptions[NativeCatalogData]("read_native_task_logs")
	if err != nil || catalog != nil {
		t.Fatal("Native task byte override escaped its output type", err)
	}
	legacy, err := outputSchemaOptions[protocol.FilesystemResponse]("get_native_task")
	if err != nil || legacy != nil {
		t.Fatal("tool name selected a Native byte override for a different output", err)
	}
}
