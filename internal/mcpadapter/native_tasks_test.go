package mcpadapter

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/gateway"
	"github.com/hishamkaram/delegation-layer-gateway/internal/observability"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

// These fixtures exercise public SDK schema/projection. Real Registry routing
// and immutable-root/grant rechecks are covered at their production owners.
type nativeReadBackend struct {
	workspaceBackend
	task           func(protocol.NativeTaskQuery) protocol.NativeTaskPage
	catalog        func(protocol.NativeCatalogQuery) domain.NativeCatalogRead
	taskQueries    []protocol.NativeTaskQuery
	catalogQueries []protocol.NativeCatalogQuery
}

func (b *nativeReadBackend) ObserveNativeTask(_ context.Context, _ domain.Actor, d domain.DeviceID, q protocol.NativeTaskQuery) (gateway.MetadataObservation[protocol.NativeTaskPage], error) {
	b.taskQueries = append(b.taskQueries, q)
	source := testMetadataSource(d, protocol.NativeTaskReadOp)
	source.Task = domain.TaskID(q.TaskID)
	page := b.task(q)
	if q.Operation == "list" && page.Read.History != nil {
		for _, row := range page.Read.History.Entries {
			source.Tasks = append(source.Tasks, domain.TaskID(row.TaskID))
		}
	}
	return gateway.MetadataObservation[protocol.NativeTaskPage]{Value: page, Source: source}, nil
}

func (b *nativeReadBackend) ObserveNativeCatalog(_ context.Context, _ domain.Actor, d domain.DeviceID, q protocol.NativeCatalogQuery) (gateway.MetadataObservation[domain.NativeCatalogRead], error) {
	b.catalogQueries = append(b.catalogQueries, q)
	return gateway.MetadataObservation[domain.NativeCatalogRead]{Value: b.catalog(q), Source: testMetadataSource(d, protocol.NativeCatalogReadOp)}, nil
}

func TestNativeHistoryPreservesIncompleteEOFAndOpaqueCursor(t *testing.T) {
	b := &nativeReadBackend{}
	f := newConfiguredFixture(t, 0, nil, func(o *Options) { o.Workspaces = b })
	device := ownedFilesystemDevice(t, f)
	b.task = func(q protocol.NativeTaskQuery) protocol.NativeTaskPage {
		return protocol.NativeTaskPage{ObservedAt: f.clock.now(), Read: domain.NativeTaskRead{Version: 1, Operation: "list", RootToken: protocol.WireContextGuard("root"), History: &domain.NativeTaskreadHistoryPage{Entries: []domain.NativeTaskreadHistoryEntry{}, EOF: true, Complete: false, Progress: domain.NativeTaskreadHistoryProgress{Indexed: 2, Faults: 1, Incomplete: true}}}}
	}
	input := NativeHistoryInput{DeviceID: string(device), Cursor: "opaque+/==", Limit: 200}
	r := decodeResult[NativeTaskData](t, f.call(t, f.session(t, "read"), "list_native_tasks", args(t, input)))
	if r.Error != nil || r.Data == nil || r.Data.History == nil || !r.Data.History.EOF || r.Data.History.Complete || !r.Data.History.Progress.Incomplete || len(b.taskQueries) != 1 || b.taskQueries[0].Cursor != input.Cursor {
		t.Fatalf("history completeness or cursor changed: %+v", r)
	}
	if len(f.link.commands) != 0 {
		t.Fatal("read-only reference launched a Gateway task")
	}
}

func TestNativeShowPreservesByteCwdAndConfigWithoutPrivateGuards(t *testing.T) {
	b := &nativeReadBackend{}
	f := newConfiguredFixture(t, 0, nil, func(o *Options) { o.Workspaces = b })
	device := ownedFilesystemDevice(t, f)
	id := strings.Repeat("a", 32)
	cwd := base64.StdEncoding.EncodeToString([]byte("/raw/\xff"))
	b.task = func(q protocol.NativeTaskQuery) protocol.NativeTaskPage {
		return protocol.NativeTaskPage{ObservedAt: f.clock.now(), Read: domain.NativeTaskRead{Version: 1, Operation: "show", RootToken: protocol.WireContextGuard("root"), TaskID: q.TaskID, Task: &domain.NativeTaskreadTaskDetails{SpecSHA256: strings.Repeat("b", 64), Request: &domain.NativeTaskTaskRecord{TaskID: id, CanonicalCwdBase64: cwd, Mode: "unrestricted", RequestedConfig: domain.NativeTaskTaskConfig{Permission: "unrestricted", PermissionIntent: &domain.NativeTaskPermissionIntent{Policy: "gateway-v2"}}, ConnectorContext: &domain.NativeTaskConnectorContext{RootToken: privateCanary}, Origin: &domain.NativeTaskGatewayOrigin{Binding: privateCanary}}}}}
	}
	raw := f.call(t, f.session(t, "read"), "get_native_task", args(t, NativeTaskRef{DeviceID: string(device), TaskID: id}))
	r := decodeResult[NativeTaskData](t, raw)
	if r.Error != nil || r.Data == nil || r.Data.Task == nil || r.Data.Task.Request.CanonicalCwdBase64 != cwd || r.Data.Task.Request.RequestedConfig.PermissionIntent == nil || r.Data.Task.Request.Mode != "unrestricted" {
		t.Fatalf("requested task data dropped: %+v", r)
	}
	encoded, err := json.Marshal(raw.StructuredContent)
	check(t, err)
	if strings.Contains(string(encoded), privateCanary) || strings.Contains(string(encoded), "root_token") || r.Data.Task.Request.Origin != nil || r.Data.Task.Request.ConnectorContext != nil {
		t.Fatal("connector-private binding crossed MCP")
	}
}

type nativeHistoryRecorder struct{ after func() }

func (r *nativeHistoryRecorder) Record(e observability.Event) {
	if r.after != nil && e.Code == observability.MCPToolResponseReady {
		after := r.after
		r.after = nil
		after()
	}
}

func TestNativeHistoryRejectsWholePageAfterFinalRowAuthorizationChanges(t *testing.T) {
	recorder := &nativeHistoryRecorder{}
	backend := &nativeReadBackend{}
	f := newConfiguredFixture(t, 0, recorder, func(o *Options) { o.Workspaces = backend })
	device := ownedFilesystemDevice(t, f)
	ids := []domain.TaskID{domain.TaskID(strings.Repeat("a", 32)), domain.TaskID(strings.Repeat("b", 32))}
	denied := false
	checks := 0
	backend.metadataCheck = func(_ context.Context, _ domain.Actor, source gateway.MetadataSource, _ domain.ScopeSet) error {
		checks++
		if !slices.Equal(source.Tasks, ids) {
			return domain.Reject(domain.EvidenceInvalid)
		}
		if denied {
			return domain.Reject(domain.NotFound)
		}
		return nil
	}
	backend.task = func(protocol.NativeTaskQuery) protocol.NativeTaskPage {
		entries := []domain.NativeTaskreadHistoryEntry{{TaskID: string(ids[0]), Model: privateCanary}, {TaskID: string(ids[1]), Fault: "unreadable"}}
		return protocol.NativeTaskPage{ObservedAt: f.clock.now(), Read: domain.NativeTaskRead{Version: 1, Operation: "list", RootToken: protocol.WireContextGuard("root"), History: &domain.NativeTaskreadHistoryPage{Entries: entries, EOF: true, Complete: false, Progress: domain.NativeTaskreadHistoryProgress{Faults: 1, Incomplete: true}}}}
	}
	recorder.after = func() { denied = true }
	raw := f.call(t, f.session(t, "read"), "list_native_tasks", args(t, NativeHistoryInput{DeviceID: string(device)}))
	result := decodeResult[NativeTaskData](t, raw)
	if checks < 2 || result.Data != nil || result.Error == nil || result.Error.Code != "not_found" {
		t.Fatal("row authority was not repeated after output encoding")
	}
	encoded, err := json.Marshal(raw)
	check(t, err)
	if strings.Contains(string(encoded), privateCanary) {
		t.Fatal("denied page leaked retained metadata or silently dropped a row")
	}
}
