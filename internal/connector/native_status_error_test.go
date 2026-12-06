package connector

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

func failedNativeStatusFixture(t *testing.T, local bool) (*fixture, *workspaceTestStore, protocol.Command) {
	t.Helper()
	f, store := nativeReadFixture(t)
	task := f.task()
	task.Route = protocol.TaskRoute{Version: 1, Selection: protocol.FileSelection{ScopeID: "workspace-one", RelativePath: "."}, WorkspaceGuard: protocol.WireContextGuard(store.state.Workspaces[0].NativeContext), GuardFormat: protocol.FeatureProjectHashGuard}
	rootID := strings.Repeat("a", 32)
	outcome := &domain.NativeTaskOutcomeRecord{SchemaVersion: 1, RootID: rootID, TaskID: task.TaskID, SpecSHA256: task.SpecSHA256, MetaSHA256: strings.Repeat("d", 64), Verdict: "committed", EvidenceSHA256: strings.Repeat("e", 64), Payload: domain.NativeTaskPayloadDescriptor{Basename: "result.txt", SHA256: strings.Repeat("f", 64), Length: 17}}
	facts := &domain.NativeTaskFacts{Version: 1, Source: "native_current", ObservedAt: time.Now().UTC().Format(time.RFC3339Nano), Admission: "admitted", Liveness: "undetermined", Publication: "committed", Provider: domain.NativeTasklifecycleCurrentProviderObservation{Liveness: "undetermined"}, Closure: domain.NativeTasklifecycleCurrentClosureObservation{State: "unproven", PendingReason: "closure_unproven"}, Outcome: outcome, EvidenceSHA256: outcome.EvidenceSHA256}
	response := cliResponse{SchemaVersion: 1, Command: "status", RootID: rootID, TaskID: task.TaskID, Admission: "admitted", Liveness: "undetermined", Publication: "committed", TaskObservation: facts, Outcome: &cliOutcome{SchemaVersion: 1, RootID: rootID, TaskID: task.TaskID, SpecSHA256: task.SpecSHA256, MetaSHA256: outcome.MetaSHA256, Verdict: "committed", EvidenceSHA256: outcome.EvidenceSHA256, Payload: cliDescriptor{Basename: "result.txt", SHA256: outcome.Payload.SHA256, Length: 17}}, Failure: &cliFailure{Code: "supervisor_unavailable", Stage: "observe", NextAction: "stop_and_report"}, Error: "PRIVATE-CANARY", Diagnostics: json.RawMessage(`{"secret":"PRIVATE-CANARY"}`)}
	command := protocol.Command{Operation: protocol.Status, Project: task.Origin.OperationID, Body: encoded(t, protocol.TaskControl{Task: task})}
	if local {
		response.Command = "task-read"
		response.TaskRead = &domain.NativeTaskRead{Version: 1, Operation: "status", RootToken: f.config.Projects[0].RootToken, TaskID: task.TaskID}
		command = nativeTaskCommand(t, f, protocol.NativeTaskQuery{Operation: "status", TaskID: task.TaskID})
	} else {
		response.Connector = &cliConnector{ContractVersion: 1, Features: f.state.Features, RootToken: f.config.Projects[0].RootToken, Resolution: "existing", ExecutionClosurePending: "closure_unproven", Receipt: &cliReceipt{RootToken: f.config.Projects[0].RootToken, ProjectToken: f.config.Projects[0].ProjectToken, TaskID: task.TaskID, Origin: task.Origin, SpecSHA256: task.SpecSHA256, BriefSHA256: helperHash(f.state.Brief), ExecutionOptions: executionOptions{Provider: f.state.Provider, Permission: f.state.Permission, BudgetNanoseconds: f.state.Budget, Model: protocol.Selection{Kind: "native_default"}, Effort: protocol.Selection{Kind: "native_default"}}, WorkspaceConstraint: &workspaceConstraint{Token: store.state.Workspaces[0].NativeContext, RelativeProject: "."}}}
	}
	f.state.NativeReply, f.state.NativeExit = encoded(t, response), 1
	f.writeState()
	return f, store, command
}

func TestFailedNativeStatusRetainsAcceptedOutcomeAsErrorContext(t *testing.T) {
	for _, local := range []bool{false, true} {
		t.Run(map[bool]string{false: "attributed", true: "root-task"}[local], func(t *testing.T) {
			f, _, command := failedNativeStatusFixture(t, local)
			reply := f.adapter.Execute(t.Context(), command)
			if reply.Error == nil || reply.Error.Code != "supervisor_unavailable" || len(reply.Body) != 0 || reply.Error.LastObservation == nil {
				t.Fatal("failed refresh dropped independently accepted Native outcome", reply.Error)
			}
			last := reply.Error.LastObservation
			if last.ValidateFor(protocol.WireContextGuard(f.config.Projects[0].RootToken), f.task().TaskID, f.task().SpecSHA256) != nil || !last.RefreshFailed || last.Facts.Outcome.Payload.Length != 17 || last.Facts.Closure.State != "unproven" || last.Facts.Provider.Liveness != "undetermined" || strings.Contains(string(encoded(t, reply)), "PRIVATE-CANARY") {
				t.Fatal("error context changed Native facts, invented closure, or leaked diagnostics")
			}
			assertStatusErrorWire(t, reply)
		})
	}
}

func assertStatusErrorWire(t *testing.T, reply protocol.Reply) {
	t.Helper()
	frame := protocol.Frame{Version: protocol.WireVersion3, Type: protocol.Response, RequestID: "g:1", Generation: protocol.Generation{BootEpoch: "boot", Counter: 1}, TTLMillis: 30000, Payload: encoded(t, reply)}
	data, err := protocol.EncodeFrameVersion(frame, protocol.WireVersion3)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := protocol.DecodeFrameVersion(data, protocol.WireVersion3)
	var received protocol.Reply
	if err != nil || protocol.DecodeStrictVersion(decoded.Payload, &received, protocol.ResponsePayloadLimit(protocol.WireVersion3), protocol.WireVersion3) != nil || received.ValidateVersion(protocol.WireVersion3) != nil || received.Error == nil || received.Error.LastObservation == nil || received.Error.LastObservation.Facts.EvidenceSHA256 != reply.Error.LastObservation.Facts.EvidenceSHA256 {
		t.Fatal("v3 transport lost the typed error context", err)
	}
}

func TestFailedNativeStatusRejectsUnboundFactsAndAuthorityFaults(t *testing.T) {
	cases := []struct {
		name, code string
		mutate     func(*cliResponse)
	}{
		{"missing-facts", "supervisor_unavailable", func(r *cliResponse) { r.TaskObservation = nil }},
		{"missing-outcome", "supervisor_unavailable", func(r *cliResponse) { r.TaskObservation.Outcome = nil }},
		{"wrong-root", "evidence_invalid", func(r *cliResponse) { r.RootID = strings.Repeat("9", 32) }},
		{"wrong-task", "evidence_invalid", func(r *cliResponse) { r.TaskObservation.Outcome.TaskID = strings.Repeat("9", 32) }},
		{"different-selected-task", "evidence_invalid", func(r *cliResponse) {
			r.TaskID = strings.Repeat("9", 32)
			r.TaskObservation.Outcome.TaskID, r.Outcome.TaskID = r.TaskID, r.TaskID
			if r.TaskRead != nil {
				r.TaskRead.TaskID = r.TaskID
			}
		}},
		{"wrong-spec", "evidence_invalid", func(r *cliResponse) { r.TaskObservation.Outcome.SpecSHA256 = "invalid" }},
		{"guard-failure", "root_mismatch", func(r *cliResponse) { r.Failure.Code, r.Failure.Stage = "root_mismatch", "guard" }},
		{"cleanup-failure", "observation_failed", func(r *cliResponse) { r.Failure.Code, r.Failure.Stage = "observation_failed", "close" }},
	}
	for _, local := range []bool{false, true} {
		t.Run(map[bool]string{false: "attributed", true: "root-task"}[local], func(t *testing.T) {
			for _, test := range cases {
				t.Run(test.name, func(t *testing.T) {
					checkFailedNativeStatusRejected(t, local, test.code, test.mutate)
				})
			}
		})
	}
}

func TestAttributedFailedNativeStatusRejectsReceiptMismatches(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*cliResponse)
	}{
		{"different-facts-spec", func(r *cliResponse) { r.TaskObservation.Outcome.SpecSHA256 = strings.Repeat("9", 64) }},
		{"different-receipt-spec", func(r *cliResponse) { r.Connector.Receipt.SpecSHA256 = strings.Repeat("9", 64) }},
		{"different-outcome-spec", func(r *cliResponse) { r.Outcome.SpecSHA256 = strings.Repeat("9", 64) }},
		{"missing-receipt", func(r *cliResponse) { r.Connector.Receipt = nil }},
		{"non-existing-resolution", func(r *cliResponse) { r.Connector.Resolution = "unresolved" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			checkFailedNativeStatusRejected(t, false, "evidence_invalid", test.mutate)
		})
	}
}

func checkFailedNativeStatusRejected(t *testing.T, local bool, code string, mutate func(*cliResponse)) {
	t.Helper()
	f, _, command := failedNativeStatusFixture(t, local)
	var response cliResponse
	if protocol.DecodeStrictVersion(f.state.NativeReply, &response, protocol.MaxReadResponseBytes, protocol.WireVersion3) != nil {
		t.Fatal("invalid fixture")
	}
	mutate(&response)
	f.state.NativeReply = encoded(t, response)
	f.writeState()
	reply := f.adapter.Execute(t.Context(), command)
	if reply.Error == nil || reply.Error.Code != code || reply.Error.LastObservation != nil || len(reply.Body) != 0 {
		t.Fatal("unbound or authority-failed bytes escaped as error context", reply.Error)
	}
}

func prepareStatusErrorPublication(t *testing.T, local bool) (*fixture, *workspaceTestStore, protocol.Reply, *publicationGuard) {
	t.Helper()
	f, store, command := failedNativeStatusFixture(t, local)
	var guard *publicationGuard
	reply := f.adapter.execute(t.Context(), command, acceptance{generation: f.adapter.Generation(), wireVersion: protocol.WireVersion3, retainPublication: func(value *publicationGuard) { guard = value }})
	if reply.Error == nil || reply.Error.LastObservation == nil || guard == nil {
		t.Fatal("context-bearing error bypassed final output ownership", reply.Error)
	}
	return f, store, reply, guard
}

func TestFailedStatusContextRechecksRootAtTransportHandoff(t *testing.T) {
	for _, local := range []bool{false, true} {
		t.Run(map[bool]string{false: "attributed", true: "root-task"}[local], func(t *testing.T) {
			_, store, reply, guard := prepareStatusErrorPublication(t, local)
			store.mu.Lock()
			store.state.RootContext = strings.Repeat("9", 64)
			store.mu.Unlock()
			capture := &publicationCapture{}
			if err := publishControlReply(t.Context(), capture, reply, protocol.ControlCompletion{}, guard); err != nil {
				t.Fatal(err)
			}
			if capture.reply.Error == nil || capture.reply.Error.LastObservation != nil || len(capture.reply.Body) != 0 || capture.reply.Error.Code != "context_mismatch" {
				t.Fatal("changed root released context from a failed Native refresh")
			}
		})
	}
}

func TestFailedStatusContextRetainsOwnersThroughTransportHandoff(t *testing.T) {
	for _, local := range []bool{false, true} {
		t.Run(map[bool]string{false: "attributed", true: "root-task"}[local], func(t *testing.T) {
			f, store, reply, guard := prepareStatusErrorPublication(t, local)
			capture := &publicationCapture{during: func() {
				if store.mu.TryLock() {
					store.mu.Unlock()
					t.Error("context-bearing error released profile ownership before handoff")
				}
				if f.adapter.mu.TryLock() {
					f.adapter.mu.Unlock()
					t.Error("context-bearing error released config ownership before handoff")
				}
			}}
			if err := publishControlReply(t.Context(), capture, reply, protocol.ControlCompletion{}, guard); err != nil {
				t.Fatal(err)
			}
			if capture.reply.Error == nil || capture.reply.Error.LastObservation == nil || len(capture.reply.Body) != 0 {
				t.Fatal("authorized failure lost its accepted-outcome context")
			}
		})
	}
}
