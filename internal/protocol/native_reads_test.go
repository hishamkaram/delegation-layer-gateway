package protocol

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
)

func TestNativeReadUnionRejectsUnrelatedPayloads(t *testing.T) {
	id := strings.Repeat("1", 32)
	root := "root-guard"
	events := []domain.NativeTaskInteractionEvent{}
	cursor := uint64(0)
	entries := []domain.NativeTaskdirLogDescriptor{}
	for _, operation := range []string{"list", "show", "status", "events", "logs", "result"} {
		t.Run(operation, func(t *testing.T) {
			query := NativeTaskQuery{Operation: operation, TaskID: id}
			read := domain.NativeTaskRead{Version: 1, Operation: domain.NativeTaskreadOperation(operation), RootToken: root, TaskID: id}
			page := NativeTaskPage{Read: read, ObservedAt: time.Now()}
			switch operation {
			case "list":
				query.TaskID = ""
				page.Read.TaskID = ""
				page.Read.History = &domain.NativeTaskreadHistoryPage{EOF: true, Complete: true}
			case "show":
				page.Read.Task = &domain.NativeTaskreadTaskDetails{Request: &domain.NativeTaskTaskRecord{TaskID: id}, SpecSHA256: strings.Repeat("a", 64)}
			case "status":
				page.Current = &domain.NativeTaskFacts{Version: 1, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano), Source: "native_current", Admission: "unknown", Liveness: "undetermined", Publication: "unknown", Provider: domain.NativeTasklifecycleCurrentProviderObservation{Liveness: "undetermined"}, Closure: domain.NativeTasklifecycleCurrentClosureObservation{State: "unproven"}}
			case "events":
				page.Read.Events = &events
				page.Read.EventCursor = &cursor
				page.Read.Interaction = &domain.NativeInteractionState{}
			case "logs":
				page.Read.Logs = &entries
			case "result":
				query.Descriptor = &Descriptor{SHA256: strings.Repeat("a", 64), Length: 0}
				page.Read.ResultRange = &domain.NativeResultreadRange{Descriptor: domain.NativeTaskPayloadDescriptor{Basename: "result.txt", SHA256: strings.Repeat("a", 64)}, EOF: true}
			}
			if page.ValidateFor(query, root) != nil {
				t.Fatal("exact Native fixture rejected")
			}
			if operation == "show" {
				page.Read.Logs = &entries
			} else {
				page.Read.Task = &domain.NativeTaskreadTaskDetails{Request: &domain.NativeTaskTaskRecord{TaskID: id}, SpecSHA256: strings.Repeat("a", 64)}
			}
			if page.ValidateFor(query, root) == nil {
				t.Fatal("operation accepted unrelated task data")
			}
		})
	}
}

func TestNativeCatalogQueryUsesClosedFieldsAndExactBytePaths(t *testing.T) {
	id := strings.Repeat("1", 32)
	path := base64.StdEncoding.EncodeToString([]byte("/tmp/byte-\xff/../same"))
	valid := []NativeCatalogQuery{
		{Operation: "providers", Request: domain.NativeCatalogRequest{Version: 1}},
		{Operation: "capabilities", Request: domain.NativeCatalogRequest{Version: 1, ID: "codex:exec"}},
		{Operation: "context", Request: domain.NativeCatalogRequest{Version: 1, CwdBase64: path}},
		{Operation: "workspaces", Request: domain.NativeCatalogRequest{Version: 1, Cursor: "native-page", Limit: 50}},
		{Operation: "workspace", Request: domain.NativeCatalogRequest{Version: 1, ID: id, OperationID: id}},
		{Operation: "checkpoint", Request: domain.NativeCatalogRequest{Version: 1, ID: id}},
		{Operation: "teams", Request: domain.NativeCatalogRequest{Version: 1, Cwd: "/project", ProjectRootBase64: path}},
		{Operation: "team", Request: domain.NativeCatalogRequest{Version: 1, Scope: "user", TeamID: "review"}},
		{Operation: "team-default", Request: domain.NativeCatalogRequest{Version: 1, ProjectRoot: "/project"}},
		{Operation: "schedule-history", Request: domain.NativeCatalogRequest{Version: 1, ID: id, Cursor: "2026-12-04T10:00:00Z", Limit: 50}},
	}
	for _, query := range valid {
		t.Run(query.Operation, func(t *testing.T) {
			if query.Validate() != nil {
				t.Fatal("frozen Native field subset rejected")
			}
			original := query.Request.CwdBase64
			query.Request.Scope = "unexpected-field"
			if query.Operation == "team" {
				query.Request.OperationID = id
			}
			if query.Validate() == nil {
				t.Fatal("unrelated catalog fields admitted")
			}
			if query.Request.CwdBase64 != original {
				t.Fatal("validation normalized a byte selector")
			}
		})
	}
}

func TestNativeRangesRejectNegativeOrCorruptTransferIdentity(t *testing.T) {
	query := NativeTaskQuery{Operation: "logs", TaskID: strings.Repeat("1", 32), Stream: "stdout", Limit: 4}
	data := []byte{0, 255, 'x'}
	read := domain.NativeTaskRead{Version: 1, Operation: "logs", RootToken: "root", TaskID: query.TaskID, LogRange: &domain.NativeTaskreadLogRange{Stream: "stdout", Offset: 0, Length: 3, ObservedSize: 3, Data: data, Cursor: "same-native-object", EndOfObservedFile: true, RangeSHA256: domain.Hash(data).Hex()}}
	page := NativeTaskPage{Read: read, ObservedAt: time.Now()}
	if page.ValidateFor(query, "root") != nil {
		t.Fatal("exact log range rejected")
	}
	page.Read.LogRange.Offset = -1
	if page.ValidateFor(query, "root") == nil {
		t.Fatal("negative Native output offset accepted")
	}
	page.Read.LogRange.Offset = 0
	page.Read.LogRange.RangeSHA256 = strings.Repeat("a", 64)
	if page.ValidateFor(query, "root") == nil {
		t.Fatal("changed transfer bytes accepted")
	}
}
