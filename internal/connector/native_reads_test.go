package connector

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

func nativeReadFixture(t *testing.T) (*fixture, *workspaceTestStore) {
	t.Helper()
	f, store, _ := newRoutedFixture(t)
	store.state.Access = domain.AccessPolicy{Mode: domain.AccessUnrestricted, Revision: 3}
	f.state.Features = append(f.state.Features, protocol.FeatureTaskRead, protocol.FeatureTaskObserve, protocol.FeatureTaskHistory, protocol.FeatureTaskEvents, protocol.FeatureTaskLogs, protocol.FeatureNativeRead)
	config := f.adapter.snapshot().Config
	config.NativeParity = true
	if err := f.adapter.Reload(t.Context(), config); err != nil {
		t.Fatal(err)
	}
	f.writeState()
	return f, store
}

func setNativeResponse(t *testing.T, f *fixture, command string, read domain.NativeTaskRead, current *domain.NativeTaskFacts) {
	t.Helper()
	f.state.NativeReply = encoded(t, struct {
		SchemaVersion int                     `json:"schema_version"`
		Command       string                  `json:"command"`
		Read          domain.NativeTaskRead   `json:"task_read"`
		Current       *domain.NativeTaskFacts `json:"task_observation,omitempty"`
	}{1, command, read, current})
	f.writeState()
}

func nativeTaskCommand(t *testing.T, f *fixture, q protocol.NativeTaskQuery) protocol.Command {
	t.Helper()
	return protocol.Command{Operation: protocol.NativeTaskReadOp, Root: protocol.WireContextGuard(f.config.Projects[0].RootToken), Body: encoded(t, q)}
}

func executeNativeTask(t *testing.T, f *fixture, q protocol.NativeTaskQuery) protocol.NativeTaskPage {
	t.Helper()
	command := nativeTaskCommand(t, f, q)
	reply := f.adapter.Execute(t.Context(), command)
	if reply.Error != nil {
		t.Fatal("Native read failed", reply.Error.Code)
	}
	var value protocol.NativeTaskPage
	if protocol.DecodeStrict(reply.Body, &value, protocol.MaxFrameBytes) != nil || value.ValidateFor(q, command.Root) != nil {
		t.Fatal("invalid typed Native task page")
	}
	return value
}

func TestNativeCurrentFactsPreserveActualExecutionAndLegacyProvenance(t *testing.T) {
	for _, intent := range []*domain.NativeTaskPermissionIntent{nil, {Policy: "gateway-v2", Requested: ""}} {
		name := "legacy"
		if intent != nil {
			name = "gateway-v2"
		}
		t.Run(name, func(t *testing.T) {
			f, _ := nativeReadFixture(t)
			id := strings.Repeat("1", 32)
			current := domain.NativeTaskFacts{Version: 1, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano), Source: "native_current", Admission: "admitted", Liveness: "undetermined", Publication: "pending", Provider: domain.NativeTasklifecycleCurrentProviderObservation{Liveness: "undetermined"}, Closure: domain.NativeTasklifecycleCurrentClosureObservation{State: "unproven"}, Execution: &domain.NativeTasklifecycleCurrentExecutionObservation{Permission: func() string {
				if intent != nil {
					return "unrestricted"
				}
				return "read-only"
			}(), Interactive: intent != nil, PermissionIntent: intent, EffectiveConfig: domain.NativeTaskEffectiveConfig{Containment: "provider-sandbox", Approval: "native-recorded", Digest: strings.Repeat("c", 64)}}}
			setNativeResponse(t, f, "task-read", domain.NativeTaskRead{Version: 1, Operation: "status", RootToken: f.config.Projects[0].RootToken, TaskID: id}, &current)
			page := executeNativeTask(t, f, protocol.NativeTaskQuery{Operation: "status", TaskID: id})
			actual := page.Current.Execution
			expectedPermission := "read-only"
			if intent != nil {
				expectedPermission = "unrestricted"
			}
			if actual == nil || actual.Permission != expectedPermission || actual.Interactive != (intent != nil) || actual.EffectiveConfig.Containment != "provider-sandbox" || (actual.PermissionIntent == nil) != (intent == nil) {
				t.Fatal("actual execution facts or legacy provenance changed")
			}
			if actual.PermissionIntent != nil && (actual.PermissionIntent.Policy != "gateway-v2" || actual.PermissionIntent.Requested != "") {
				t.Fatal("omitted requested permission was invented")
			}
			assertNativeRootOnlyCalls(t, f)
		})
	}
}

func TestNativeHistoryPreservesIncompleteEOFAndByteCwd(t *testing.T) {
	f, _ := nativeReadFixture(t)
	id := strings.Repeat("1", 32)
	encodedCwd := base64.StdEncoding.EncodeToString([]byte("/tmp/byte-\xff"))
	read := domain.NativeTaskRead{Version: 1, Operation: "list", RootToken: f.config.Projects[0].RootToken, History: &domain.NativeTaskreadHistoryPage{Entries: []domain.NativeTaskreadHistoryEntry{{TaskID: id, CwdBase64: encodedCwd}}, NextCursor: "native-page-2"}}
	setNativeResponse(t, f, "task-read", read, nil)
	first := executeNativeTask(t, f, protocol.NativeTaskQuery{Operation: "list", Limit: 1})
	if first.Read.History.EOF || first.Read.History.Entries[0].CwdBase64 != encodedCwd {
		t.Fatal("first page pretended complete or lost path bytes")
	}
	read.History = &domain.NativeTaskreadHistoryPage{Entries: []domain.NativeTaskreadHistoryEntry{}, EOF: true, Progress: domain.NativeTaskreadHistoryProgress{Incomplete: true, Unobserved: 2}}
	setNativeResponse(t, f, "task-read", read, nil)
	final := executeNativeTask(t, f, protocol.NativeTaskQuery{Operation: "list", Limit: 1, Cursor: first.Read.History.NextCursor})
	if !final.Read.History.EOF || final.Read.History.Complete || final.Read.History.Progress.Unobserved != 2 {
		t.Fatal("EOF was confused with observed completeness")
	}
	assertNativeRootOnlyCalls(t, f)
}

func TestNativeRangesRetrieveEveryByteThroughEOF(t *testing.T) {
	for _, operation := range []string{"logs", "result"} {
		t.Run(operation, func(t *testing.T) { assertNativeRangeTransfer(t, operation) })
	}
}

func assertNativeRangeTransfer(t *testing.T, operation string) {
	t.Helper()

	f, _ := nativeReadFixture(t)
	id := strings.Repeat("1", 32)
	content := bytes.Repeat([]byte{0, 255, 'a', '\n'}, (protocol.MaxFileReadBytes*2)/4+19)
	descriptor := protocol.Descriptor{SHA256: domain.Hash(content).Hex(), Length: int64(len(content))}
	var received []byte
	cursor := ""
	for offset := int64(0); offset < int64(len(content)); {
		end := min(offset+65536, int64(len(content)))
		data := content[offset:end]
		read := domain.NativeTaskRead{Version: 1, Operation: domain.NativeTaskreadOperation(operation), RootToken: f.config.Projects[0].RootToken, TaskID: id}
		query := protocol.NativeTaskQuery{Operation: operation, TaskID: id, Limit: 65536, Offset: offset}
		if operation == "logs" {
			query.Stream, query.Cursor = "stdout", cursor
			if cursor != "" {
				query.Offset = 0
			}
			cursor = "native-same-object-" + string(rune('a'+offset/65536))
			read.LogRange = &domain.NativeTaskreadLogRange{Stream: "stdout", Offset: offset, Length: int64(len(data)), ObservedSize: int64(len(content)), RangeSHA256: domain.Hash(data).Hex(), Data: data, Cursor: cursor, EndOfObservedFile: end == int64(len(content))}
		} else {
			query.Descriptor = &descriptor
			read.ResultRange = &domain.NativeResultreadRange{Descriptor: domain.NativeTaskPayloadDescriptor{Basename: "result.txt", SHA256: descriptor.SHA256, Length: descriptor.Length}, Offset: offset, Data: data, NextOffset: end, EOF: end == int64(len(content))}
		}
		setNativeResponse(t, f, "task-read", read, nil)
		page := executeNativeTask(t, f, query)
		if operation == "logs" {
			received = append(received, page.Read.LogRange.Data...)
			if page.Read.LogRange.EndOfObservedFile != (end == int64(len(content))) {
				t.Fatal("log EOF lied")
			}
		} else {
			received = append(received, page.Read.ResultRange.Data...)
			if page.Read.ResultRange.EOF != (end == int64(len(content))) {
				t.Fatal("result EOF lied")
			}
		}
		offset = end
	}
	if !bytes.Equal(received, content) {
		t.Fatal("range transfer omitted or changed bytes")
	}
	assertNativeRootOnlyCalls(t, f)
}

func assertNativeRootOnlyCalls(t *testing.T, f *fixture) {
	t.Helper()
	for _, call := range f.calls() {
		if call.Command != "task-read" {
			continue
		}
		flags, _, _, _ := helperArguments(call.Args)
		if flags["expected-root"] != f.config.Projects[0].RootToken || flags["origin"] != "" || flags["expected-origin"] != "" || flags["cwd"] != "" {
			t.Fatal("root-only read forged task origin or lost guard")
		}
	}
}

func TestGuardedInteractionUsesStableIDAndDoesNotReleaseQuestionData(t *testing.T) {
	for _, operation := range []protocol.Operation{protocol.ReplyInteraction, protocol.SteerInteraction} {
		t.Run(string(operation), func(t *testing.T) {
			f, store := nativeReadFixture(t)
			task := f.task()
			task.Route = protocol.TaskRoute{Version: 1, Selection: protocol.FileSelection{ScopeID: "workspace-one", RelativePath: "."}, WorkspaceGuard: protocol.WireContextGuard(store.state.Workspaces[0].NativeContext), GuardFormat: protocol.FeatureProjectHashGuard}
			message := domain.NativeInteractionMessage{ID: strings.Repeat("2", 32), Kind: "steer", Text: "exact steering text"}
			command := "steer"
			if operation == protocol.ReplyInteraction {
				command = "reply"
				message.Kind = "reply"
				message.Text = ""
				message.RequestID = "question-one"
				message.Answers = map[string][]string{"q-id/雪": {"exact answer"}}
			}
			f.state.NativeReply = encoded(t, map[string]any{"schema_version": 1, "command": command, "root_id": "fixture-root-a", "task_id": task.TaskID, "delivery": domain.NativeInteractionDelivery{MessageID: message.ID, State: "queued"}, "interaction": map[string]any{"turn_id": "PRIVATE-QUESTION-CANARY"}})
			f.writeState()
			reply := f.adapter.Execute(t.Context(), protocol.Command{Operation: operation, Project: task.Origin.OperationID, Body: encoded(t, protocol.InteractionControl{Task: task, Message: message})})
			if reply.Error != nil {
				t.Fatal(reply.Error.Code)
			}
			var result protocol.InteractionReply
			if protocol.DecodeStrict(reply.Body, &result, protocol.MaxFrameBytes) != nil || result.Delivery.State != "queued" || result.Delivery.MessageID != message.ID || strings.Contains(string(reply.Body), "PRIVATE-QUESTION") {
				t.Fatal("interaction receipt lost stable identity or released read-only data")
			}
			assertNativeInteractionCall(t, f, command, task, message.ID)
		})
	}
}

func assertNativeInteractionCall(t *testing.T, f *fixture, command string, task protocol.TaskBinding, messageID string) {
	t.Helper()

	submitted := 0
	for _, call := range f.calls() {
		if call.Command != command {
			continue
		}
		submitted++
		flags, _, _, _ := helperArguments(call.Args)
		if flags["id"] != messageID || flags["expected-spec-sha256"] != task.SpecSHA256 || flags["expected-project-sha256"] != strings.TrimPrefix(task.Context.Project, "ctx1_") || flags["expected-origin"] == "" {
			t.Fatal("interaction lost exact historical guards")
		}
	}
	if submitted != 1 {
		t.Fatal("interaction was retried")
	}
}

func TestNativeCapabilitiesAreCompleteAndIndependentOfTaskFeatureReadiness(t *testing.T) {
	f, _ := nativeReadFixture(t)
	f.state.Features = nil
	f.state.NativeReply = json.RawMessage(`{"schema_version":1,"command":"capabilities","capability":{"contract":"fixture","provider":"codex:exec","status":"unsupported","verification":"compiled","supported_modes":["read-only","unrestricted"],"supported_options":[],"required_flags":[],"interaction":{"clarification":false,"steering":false},"read_only":{"supported":false},"live_acceptance":{"status":"unverified","authentication":"unknown","reason_code":"not_probed"}},"error":"PRIVATE-CANARY"}`)
	f.state.NativeExit = 2
	f.writeState()
	q := protocol.NativeCatalogQuery{Operation: "capabilities", Request: domain.NativeCatalogRequest{Version: 1, ID: "codex:exec"}}
	reply := f.adapter.Execute(t.Context(), protocol.Command{Operation: protocol.NativeCatalogReadOp, Root: protocol.WireContextGuard(f.config.Projects[0].RootToken), Body: encoded(t, q)})
	if reply.Error != nil {
		t.Fatal(reply.Error.Code)
	}
	var value domain.NativeCatalogRead
	if protocol.DecodeStrict(reply.Body, &value, protocol.MaxFrameBytes) != nil || value.Capability == nil || len(value.Capability.SupportedModes) != 2 || strings.Contains(string(reply.Body), "PRIVATE-CANARY") {
		t.Fatal("full static capability was filtered or diagnostics leaked")
	}
	calls := f.calls()
	if len(calls) != 1 || calls[0].Command != "capabilities" {
		t.Fatal("pure provider capability required unrelated context/task readiness")
	}
}

func TestNativeFeatureFlagRejectionIsExplicitWithoutFallback(t *testing.T) {
	f, _ := nativeReadFixture(t)
	f.state.Mode = "native-feature-unsupported"
	f.writeState()
	reply := f.adapter.Execute(t.Context(), nativeTaskCommand(t, f, protocol.NativeTaskQuery{Operation: "list"}))
	assertCode(t, reply, "incompatible_delegate")
	if calls := f.calls(); len(calls) != 1 || calls[0].Command != "context" {
		t.Fatal("old Native feature probe retried or stripped flag")
	}
}

func TestNativeFailureMetadataPreservesCheckedCategoriesAndRejectsDiagnostics(t *testing.T) {
	for _, test := range []struct {
		native         cliFailure
		reason, action string
	}{
		{cliFailure{Code: "supervisor_upgrade_required", Stage: "prepare-provider", ReasonCode: "transition_pending", NextAction: "run_supervisor_migrate"}, "transition_pending", "run_supervisor_migrate"},
		{cliFailure{Code: "interaction_conflict", Stage: "task", ReasonCode: "PRIVATE-CANARY", NextAction: "PRIVATE-CANARY"}, "unrecognized_native_reason", "stop_and_report"},
	} {
		reply := nativeFailureReply(protocol.Status, &test.native)
		if reply.Error == nil || reply.Error.Code != test.native.Code || reply.Error.ReasonCode != test.reason || reply.Error.NextAction != test.action || strings.Contains(string(encoded(t, reply)), "PRIVATE-CANARY") {
			t.Fatal("Native fixed failure metadata changed or diagnostics leaked")
		}
	}
}

func TestNativeAttributedStatusUsesCurrentFactsWithoutPassiveOverwrite(t *testing.T) {
	f, store := nativeReadFixture(t)
	task := f.task()
	task.Route = protocol.TaskRoute{Version: 1, Selection: protocol.FileSelection{ScopeID: "workspace-one", RelativePath: "."}, WorkspaceGuard: protocol.WireContextGuard(store.state.Workspaces[0].NativeContext), GuardFormat: protocol.FeatureProjectHashGuard}
	facts := domain.NativeTaskFacts{Version: 1, Source: "native_current", ObservedAt: time.Now().UTC().Format(time.RFC3339Nano), Admission: "admitted", Liveness: "undetermined", Publication: "pending", Provider: domain.NativeTasklifecycleCurrentProviderObservation{Liveness: "undetermined"}, Closure: domain.NativeTasklifecycleCurrentClosureObservation{State: "unproven"}}
	receipt := &cliReceipt{RootToken: f.config.Projects[0].RootToken, ProjectToken: f.config.Projects[0].ProjectToken, TaskID: task.TaskID, Origin: task.Origin, SpecSHA256: task.SpecSHA256, BriefSHA256: helperHash(f.state.Brief), ExecutionOptions: executionOptions{Provider: f.state.Provider, Permission: f.state.Permission, BudgetNanoseconds: f.state.Budget, Model: protocol.Selection{Kind: "native_default"}, Effort: protocol.Selection{Kind: "native_default"}}, WorkspaceConstraint: &workspaceConstraint{Token: store.state.Workspaces[0].NativeContext, RelativeProject: "."}}
	f.state.NativeReply = encoded(t, cliResponse{SchemaVersion: 1, Command: "status", RootID: "fixture-root-a", TaskID: task.TaskID, Admission: "admitted", Liveness: "undetermined", Publication: "pending", TaskObservation: &facts, Connector: &cliConnector{ContractVersion: 1, Features: f.state.Features, RootToken: f.config.Projects[0].RootToken, Resolution: "existing", Receipt: receipt, ExecutionClosurePending: "closure_unproven"}})
	f.writeState()
	reply := f.adapter.Execute(t.Context(), protocol.Command{Operation: protocol.Status, Project: task.Origin.OperationID, Body: encoded(t, protocol.TaskControl{Task: task})})
	result := observation(t, reply)
	if result.Facts == nil || result.Liveness != "undetermined" || result.ExecutionClosure != nil {
		t.Fatal("current Native facts were overwritten by passive metadata")
	}
	for _, call := range f.calls() {
		if call.Command == "resolve" {
			t.Fatal("current status performed a passive overwrite")
		}
		if call.Command == "status" {
			flags, _, _, _ := helperArguments(call.Args)
			if flags["observe-only"] != "true" {
				t.Fatal("current status invoked mutating reconcile path")
			}
		}
	}
}

func TestNativeUnknownTaskStatusDoesNotInventAbsence(t *testing.T) {
	f, store := nativeReadFixture(t)
	task := f.task()
	task.Route = protocol.TaskRoute{Version: 1, Selection: protocol.FileSelection{ScopeID: "workspace-one", RelativePath: "."}, WorkspaceGuard: protocol.WireContextGuard(store.state.Workspaces[0].NativeContext), GuardFormat: protocol.FeatureProjectHashGuard}
	f.state.Absent = true
	f.state.NativeReply = json.RawMessage(`{"schema_version":1,"command":"status","failure":{"code":"task_not_found","stage":"task","next_action":"stop_and_report"},"error":"task_not_found: task"}`)
	f.state.NativeExit = 1
	f.writeState()
	reply := f.adapter.Execute(t.Context(), protocol.Command{Operation: protocol.Status, Project: task.Origin.OperationID, Body: encoded(t, protocol.TaskControl{Task: task})})
	assertCode(t, reply, "task_not_found")
	if len(reply.Body) != 0 || reply.Error.Retryable {
		t.Fatal("unknown task became absent/retryable state")
	}
	for _, call := range f.calls() {
		if call.Command == "resolve" {
			t.Fatal("current status inferred absence through passive resolve")
		}
	}
}

func TestNativeLargeHistoryMetadataSurvivesCLIAndNormalization(t *testing.T) {
	f, _ := nativeReadFixture(t)
	rows := make([]domain.NativeTaskreadHistoryEntry, 200)
	text := strings.Repeat(`<>&"`, 4000)
	for i := range rows {
		rows[i] = domain.NativeTaskreadHistoryEntry{TaskID: fmt.Sprintf("%032x", i+1), Model: text, CwdBase64: "L3RtcC//"}
	}
	native := domain.NativeTaskRead{Version: 1, Operation: "list", RootToken: f.config.Projects[0].RootToken, History: &domain.NativeTaskreadHistoryPage{Entries: rows, EOF: true, Complete: true, Progress: domain.NativeTaskreadHistoryProgress{Indexed: 200, Observed: 200}}}
	data, err := protocol.Encode(struct {
		SchemaVersion int                   `json:"schema_version"`
		Command       string                `json:"command"`
		Read          domain.NativeTaskRead `json:"task_read"`
	}{1, "task-read", native}, MaxWorkspaceStdoutBytes)
	if err != nil || len(data) < protocol.MaxReadResponseBytes-(256<<10) {
		t.Fatal("fixture did not cover near4MiB Native envelope", err)
	}
	f.state.NativeReply = data
	f.writeState()
	query := protocol.NativeTaskQuery{Operation: "list", Limit: 200}
	reply := f.adapter.Execute(t.Context(), nativeTaskCommand(t, f, query))
	if reply.Error != nil {
		t.Fatal("SDK retained an obsolete metadata ceiling", reply.Error.Code)
	}
	var page protocol.NativeTaskPage
	if protocol.DecodeReplyBody(reply.Body, &page, protocol.WireVersion3, protocol.NativeTaskReadOp) != nil || page.ValidateFor(query, protocol.WireContextGuard(f.config.Projects[0].RootToken)) != nil {
		t.Fatal("normalized metadata no longer matched its typed query")
	}
	if len(page.Read.History.Entries) != 200 || page.Read.History.Entries[199].Model != text || page.Read.History.Entries[0].CwdBase64 != "L3RtcC//" {
		t.Fatal("Native metadata or byte paths were truncated")
	}
}
