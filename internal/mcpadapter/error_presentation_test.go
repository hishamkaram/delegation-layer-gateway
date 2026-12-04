package mcpadapter

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/gateway"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

func assertPublicControlFailure(t *testing.T, e Envelope[Operation], code, action, operation string) {
	t.Helper()
	if e.Data != nil || e.Error == nil {
		t.Fatal("control failure became successful data")
	}
	failure := e.Error
	if failure.Code != code || failure.NextAction != action || failure.OperationID != operation {
		t.Fatalf("public failure lost identity, cause or safe action: %+v", failure)
	}
	if failure.Component == "" || failure.Stage == "" || failure.ReasonCode == "" || failure.Explanation == "" {
		t.Fatal("public control error has no explanation or failed boundary")
	}
}

func TestMCPControlErrorsExplainBareOfflineTimeoutAndUnrecognizedFault(t *testing.T) {
	f := newFixture(t, 1)
	session := f.session(t, "alice")
	prepared := decodeResult[Prepared](t, f.call(t, session, "prepare_dispatch", args(t, prepareFixture("literal brief"))))
	if prepared.Data == nil || prepared.Error != nil {
		t.Fatal("preparation failed")
	}
	operation := prepared.Data.OperationID
	input := args(t, OperationInput{OperationID: operation})
	f.link.err = &gateway.RemoteError{Failure: protocol.Failure{Code: "device_offline", Retryable: true}}
	dispatch := decodeResult[Operation](t, f.call(t, session, "dispatch_task", input))
	assertPublicControlFailure(t, dispatch, "device_offline", "resolve_operation", operation)
	if len(f.link.commands) != 0 || dispatch.Error.LastObservation != nil {
		t.Fatal("offline dispatch fabricated admission or historical contents")
	}
	f.link.err = nil
	sent := decodeResult[Operation](t, f.call(t, session, "dispatch_task", input))
	if sent.Data == nil || sent.Error != nil {
		t.Fatal("fixture dispatch failed")
	}
	for _, test := range []struct {
		name, code, action string
		failure            error
	}{
		{"offline", "device_offline", "retry_same_read", &gateway.RemoteError{Failure: protocol.Failure{Code: "device_offline", Retryable: true}}},
		{"timeout", "timeout", "retry_same_read", context.DeadlineExceeded},
		{"unknown", "internal_error", "stop_and_report", errors.New(privateCanary)},
	} {
		t.Run(test.name, func(t *testing.T) {
			f.link.reserveError = test.failure
			raw := f.call(t, session, "get_task_status", input)
			result := decodeResult[Operation](t, raw)
			assertPublicControlFailure(t, result, test.code, test.action, operation)
			if result.Error.LastObservation == nil || !result.Error.LastObservation.Observation.Stale {
				t.Fatal("authorized prior evidence lost its dated qualification")
			}
			encoded, err := json.Marshal(raw)
			check(t, err)
			if strings.Contains(string(encoded), privateCanary) {
				t.Fatal("raw failure details crossed public error presentation")
			}
		})
	}
}

func TestPublicErrorPresentationPreservesNativeFieldsAndClassifierTruth(t *testing.T) {
	original := &ToolError{Code: "device_not_ready", Component: "native", Stage: "context", ReasonCode: "device_path_not_enabled", NextAction: "enable_native_device_path", OperationID: "operation", Retryable: false}
	presented := presentPublicError(original, "dispatch_task")
	if presented == original || presented.Component != original.Component || presented.Stage != original.Stage || presented.ReasonCode != original.ReasonCode || presented.NextAction != original.NextAction || presented.Retryable || presented.Code != original.Code || original.Explanation != "" || presented.Explanation == "" {
		t.Fatal("presentation changed classified Native facts or mutated its source")
	}
	pending := presentPublicError(&ToolError{Code: "admission_unknown", OperationID: "original", Retryable: true}, "dispatch_task")
	if pending.NextAction != "resolve_operation" || !pending.Retryable {
		t.Fatal("uncertain admission suggested replacement work")
	}
}

func TestMCPControlErrorRevocationRemovesSnapshotAndExplainsCurrentAccess(t *testing.T) {
	recorder := &responseRevokeRecorder{}
	f := newRecordedFixture(t, 1, recorder)
	session := f.session(t, "alice")
	prepared := decodeResult[Prepared](t, f.call(t, session, "prepare_dispatch", args(t, prepareFixture("literal brief"))))
	if prepared.Data == nil {
		t.Fatal("preparation failed")
	}
	input := args(t, OperationInput{OperationID: prepared.Data.OperationID})
	f.call(t, session, "dispatch_task", input)
	view, err := f.store.GetOperation(t.Context(), f.alice, domain.OperationID(prepared.Data.OperationID))
	check(t, err)
	f.link.reserveError = &gateway.RemoteError{Failure: protocol.Failure{Code: "device_offline", Retryable: true}}
	recorder.revoke = func() {
		check(t, f.store.RevokeGrant(t.Context(), domain.GrantKey{Principal: f.alice.Principal, Destination: view.Correlation.Destination}))
	}
	recorder.armed = true
	result := decodeResult[Operation](t, f.call(t, session, "get_task_status", input))
	assertPublicControlFailure(t, result, "not_found", "check_current_access", prepared.Data.OperationID)
	if result.Error.LastObservation != nil {
		t.Fatal("revoked historical evidence crossed final output gate")
	}
}
