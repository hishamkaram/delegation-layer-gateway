package workspaces_test

import (
	"strings"
	"testing"
	"time"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/mcpadapter"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

func acceptedReadContext(root, id string) protocol.NativeStatusErrorContext {
	spec, evidence := strings.Repeat("2", 64), strings.Repeat("3", 64)
	outcome := &domain.NativeTaskOutcomeRecord{SchemaVersion: 1, RootID: strings.Repeat("4", 32), TaskID: id, SpecSHA256: spec, MetaSHA256: strings.Repeat("5", 64), EvidenceSHA256: evidence, Verdict: "committed", Payload: domain.NativeTaskPayloadDescriptor{Basename: "result.txt", SHA256: strings.Repeat("6", 64), Length: 17}}
	return protocol.NativeStatusErrorContext{Root: root, TaskID: id, SpecSHA256: spec, RefreshFailed: true, Facts: domain.NativeTaskFacts{Version: 1, Source: "native_current", ObservedAt: time.Now().UTC().Format(time.RFC3339Nano), Admission: "admitted", Liveness: "undetermined", Publication: "committed", Provider: domain.NativeTasklifecycleCurrentProviderObservation{Liveness: "undetermined"}, Closure: domain.NativeTasklifecycleCurrentClosureObservation{State: "unproven"}, Outcome: outcome, EvidenceSHA256: evidence}}
}

func TestNativeStatusErrorContextCrossesWSSAndMCPOnlyForBoundStatusIdentity(t *testing.T) {
	id := strings.Repeat("a", 32)
	for _, test := range []struct {
		name, tool                     string
		wrongTask, wrongRoot, accepted bool
	}{
		{name: "status", tool: "get_native_task_status", accepted: true},
		{name: "show_is_not_status", tool: "get_native_task"},
		{name: "wrong_task", tool: "get_native_task_status", wrongTask: true},
		{name: "wrong_root", tool: "get_native_task_status", wrongRoot: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			read := nativeStatusErrorReader(test.wrongTask, test.wrongRoot)
			f := newWireFixture(t, protocol.WireVersion3, read, protocol.FeatureTaskObserve)
			raw := callWorkspaceSDK(t, f, f.backend, test.tool, mcpadapter.NativeTaskRef{DeviceID: string(f.device), TaskID: id})
			data, err := protocol.Encode(raw.StructuredContent, protocol.MaxFrameBytes)
			require(t, err)
			var result mcpadapter.Envelope[mcpadapter.NativeTaskData]
			require(t, protocol.DecodeStrictVersion(data, &result, protocol.MaxFrameBytes, protocol.WireVersion3))
			if !raw.IsError || result.Data != nil || result.Error == nil {
				t.Fatal("failed refresh became successful data")
			}
			if test.accepted {
				assertAcceptedNativeError(t, result.Error, string(f.device), id)
			} else if result.Error.NativeObservation != nil || result.Error.Code != "evidence_invalid" {
				t.Fatal("misbound or unrelated error context was published")
			}
			if strings.Contains(string(data), "\"root\"") || strings.Contains(string(data), "root_token") {
				t.Fatal("transport root guard crossed public Native error projection")
			}
			page, err := f.store.ListOperations(t.Context(), f.actor, domain.OperationPageRequest{})
			require(t, err)
			if len(page.Items) != 0 {
				t.Fatal("local Native failure context imported a Gateway operation")
			}
		})
	}
}

func nativeStatusErrorReader(wrongTask, wrongRoot bool) func(protocol.Command) (any, error) {
	return func(command protocol.Command) (any, error) {
		var q protocol.NativeTaskQuery
		if err := protocol.DecodeStrict(command.Body, &q, protocol.MaxFrameBytes); err != nil {
			return nil, err
		}
		root, task := command.Root, q.TaskID
		if wrongTask {
			task = strings.Repeat("b", 32)
		}
		if wrongRoot {
			root = protocol.WireContextGuard("other-root")
		}
		facts := acceptedReadContext(root, task)
		return protocol.Failure{Code: "pending", Component: "native", Stage: "observe", NextAction: "retry_later", LastObservation: &facts}, nil
	}
}

func assertAcceptedNativeError(t *testing.T, failure *mcpadapter.ToolError, device, id string) {
	t.Helper()
	observed := failure.NativeObservation
	if observed == nil {
		t.Fatal("failed refresh discarded independently accepted Native facts")
	}
	if !observed.RefreshFailed || observed.DeviceID != device || observed.TaskID != id || observed.OperationID != "" || observed.Facts.Outcome == nil || observed.Facts.Closure.State != "unproven" {
		t.Fatal("local read fabricated attribution, refresh success or closure")
	}
}
