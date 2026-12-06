package mcpadapter

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/gateway"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

func TestCapacityPresentationDoesNotInventRemoteOwnerOrRetryPermanentSize(t *testing.T) {
	for _, tc := range []struct {
		name, reason, stage, action string
		err                         error
		retry                       bool
	}{
		{"legacy remote", "capacity_unattributed", "capacity", "retry_later", &gateway.RemoteError{Failure: protocol.Failure{Code: "resource_limit", Retryable: true}}, true},
		{"permanent size", "message_too_large_unattributed", "size", "stop_and_report", protocol.ErrTooLarge, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := presentPublicError(classify(tc.err), "get_task_status")
			if got.Code != "resource_limit" || got.Component != "" || got.Stage != tc.stage || got.ReasonCode != tc.reason || got.NextAction != tc.action || got.Retryable != tc.retry || got.Explanation == "" {
				t.Fatalf("unproven capacity owner/direction or contradictory size retry: %+v", got)
			}
		})
	}
}

func TestCapacityGuidanceRespectsValidatedPeerRetryabilityAndFutureReasons(t *testing.T) {
	for _, tc := range []struct {
		name, reason, suppliedAction, wantAction, explanation, forbidden string
		retry                                                            bool
	}{
		{"known nonretryable", "transport_jobs_full", "", "stop_and_report", "nonretryable", "", false},
		{"same-request nonretryable", "gateway_response_budget_busy", "", "stop_and_report", "nonretryable", "", false},
		{"explicit owner action", "transport_jobs_full", "inspect_peer_capacity", "inspect_peer_capacity", "nonretryable", "", false},
		{"retryable control", "transport_jobs_full", "", "retry_later", "Retry later", "", true},
		{"permanent size inspection", "connector_reply_too_large", "", "inspect_response_limit", "fixed response bound", "before repeating this read", false},
		{"future reason", "future_native_pool_full", "inspect_future_capacity", "inspect_future_capacity", "does not recognize", "", false},
		{"nonretryable storage inspection", "connector_temporary_storage_unavailable", "", "inspect_local_storage", "Inspect local storage", "before retrying", false},
		{"nonretryable storage owner action", "connector_temporary_storage_unavailable", "inspect_owner_storage", "inspect_owner_storage", "Inspect local storage", "before retrying", false},
		{"retryable storage inspection", "connector_temporary_storage_unavailable", "", "inspect_local_storage", "Inspect local storage", "before retrying", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer := protocol.Failure{Code: "resource_limit", Component: "gateway", Stage: "reported-capacity", ReasonCode: tc.reason, NextAction: tc.suppliedAction, Retryable: tc.retry}
			if err := (protocol.Reply{Operation: protocol.Status, Error: &peer}).ValidateVersion(protocol.WireVersion3); err != nil {
				t.Fatal("peer fixture is outside the supported contract", err)
			}
			got := presentPublicError(classify(&gateway.RemoteError{Failure: peer}), "get_task_status")
			if got.Code != peer.Code || got.Component != peer.Component || got.Stage != peer.Stage || got.ReasonCode != peer.ReasonCode || got.Retryable != peer.Retryable || got.NextAction != tc.wantAction {
				t.Errorf("guidance contradicted authoritative peer fields: %+v", got)
			}
			if !strings.Contains(got.Explanation, tc.explanation) {
				t.Errorf("explanation contradicts the supplied peer facts: %q", got.Explanation)
			}
			if tc.forbidden != "" && strings.Contains(got.Explanation, tc.forbidden) {
				t.Errorf("inspection guidance manufactured a repeat instruction: %q", got.Explanation)
			}
		})
	}
}

func TestGenericCapacityReasonsRemainExplicitlyUnattributed(t *testing.T) {
	for _, reason := range []string{"", "capacity_unattributed", "capacity_unavailable"} {
		peer := protocol.Failure{Code: "resource_limit", ReasonCode: reason}
		if err := peer.Validate(); err != nil {
			t.Fatal(err)
		}
		got := presentPublicError(classify(&gateway.RemoteError{Failure: peer}), "get_task_status")
		wantReason := reason
		if wantReason == "" {
			wantReason = "capacity_unattributed"
		}
		if got.Component != "" || got.ReasonCode != wantReason || got.Retryable || got.NextAction != "stop_and_report" || !strings.Contains(got.Explanation, "the precise capacity was not reported") {
			t.Fatalf("generic legacy capacity acquired owner or retry facts: %+v", got)
		}
	}
}

type uncertainCapacityAsError struct{}

func (uncertainCapacityAsError) Error() string { return "uncertain fixture" }
func (uncertainCapacityAsError) As(any) bool   { return false }

func TestCapacityProjectionRequiresSoleCauseAndPreservesFuturePeerFacts(t *testing.T) {
	limit := domain.RejectRoutingCapacity("routing_ordinary_permits_full")
	for _, err := range []error{errors.Join(limit, limit), errors.Join(limit, errors.New("cleanup fixture")), fmt.Errorf("fixture: %w", limit), uncertainCapacityAsError{}} {
		if got := classify(err); got.Code == "resource_limit" {
			t.Fatalf("uncertain causes acquired clean capacity detail: %+v", got)
		}
	}
	if got := presentPublicError(classify(errors.Join(limit)), "get_task_status"); got.ReasonCode != "routing_ordinary_permits_full" || got.Stage != "routing" {
		t.Fatalf("Join1 lost sole owner fact: %+v", got)
	}
	future := protocol.Failure{Code: "resource_limit", Component: "native", Stage: "future-capacity", ReasonCode: "future_native_pool_full", NextAction: "inspect_future_capacity", Retryable: false}
	if err := future.Validate(); err != nil {
		t.Fatal(err)
	}
	got := presentPublicError(classify(&gateway.RemoteError{Failure: future}), "get_task_status")
	if got.Component != future.Component || got.Stage != future.Stage || got.ReasonCode != future.ReasonCode || got.NextAction != future.NextAction || got.Retryable {
		t.Fatalf("future peer facts overwritten: %+v", got)
	}
	retained := retainInputFailure(selectedPreparationInput(), got)
	if retained.RequestID != strings.Repeat("b", 32) || retained.ReasonCode != future.ReasonCode {
		t.Fatal("capacity enrichment lost caller request identity")
	}
}

func TestMCPCapacityRetainsDatedObservationOperationAndNeverSendsReplacement(t *testing.T) {
	f := newFixture(t, 1)
	session := f.session(t, "alice")
	p := decodeResult[Prepared](t, f.call(t, session, "prepare_dispatch", args(t, prepareFixture("fixed capacity fixture"))))
	if p.Error != nil || p.Data == nil {
		t.Fatal("preparation failed")
	}
	input := args(t, OperationInput{OperationID: p.Data.OperationID})
	sent := decodeResult[Operation](t, f.call(t, session, "dispatch_task", input))
	if sent.Error != nil || sent.Data == nil {
		t.Fatal("fixture dispatch failed")
	}
	commands := len(f.link.commands)
	for _, tc := range []struct {
		peer                           protocol.Failure
		action, explanation, forbidden string
	}{
		{protocol.Failure{Code: "resource_limit", Component: "connector", Stage: "native-control", ReasonCode: "connector_scan_controls_full", NextAction: "retry_later", Retryable: true}, "retry_later", "scan control slots are full", ""},
		{protocol.Failure{Code: "resource_limit", Component: "gateway", Stage: "transport", ReasonCode: "transport_jobs_full"}, "stop_and_report", "nonretryable", ""},
		{protocol.Failure{Code: "resource_limit", Component: "native", Stage: "future-capacity", ReasonCode: "future_native_pool_full", NextAction: "inspect_future_capacity"}, "inspect_future_capacity", "does not recognize", ""},
		{protocol.Failure{Code: "resource_limit", Component: "connector", Stage: "temporary-storage", ReasonCode: "connector_temporary_storage_unavailable"}, "inspect_local_storage", "Inspect local storage", "before retrying"},
		{protocol.Failure{Code: "resource_limit", Component: "connector", Stage: "temporary-storage", ReasonCode: "connector_temporary_storage_unavailable", NextAction: "inspect_owner_storage"}, "inspect_owner_storage", "Inspect local storage", "before retrying"},
		{protocol.Failure{Code: "resource_limit", Component: "connector", Stage: "response", ReasonCode: "connector_reply_too_large"}, "inspect_response_limit", "fixed response bound", "before repeating this read"},
	} {
		t.Run(tc.peer.ReasonCode+"/"+tc.action, func(t *testing.T) {
			if err := (protocol.Reply{Operation: protocol.Status, Error: &tc.peer}).ValidateVersion(protocol.WireVersion3); err != nil {
				t.Fatal("SDK peer fixture is outside the supported contract", err)
			}
			f.link.reserveError = &gateway.RemoteError{Failure: tc.peer}
			result := decodeResult[Operation](t, f.call(t, session, "get_task_status", input))
			if result.Error == nil || result.Data != nil {
				t.Fatal("capacity refusal returned successful task data")
			}
			failure := result.Error
			assertCapacityPeerFields(t, *failure, tc.peer, tc.action)
			if failure.OperationID != p.Data.OperationID || !strings.Contains(failure.Explanation, tc.explanation) || tc.forbidden != "" && strings.Contains(failure.Explanation, tc.forbidden) {
				t.Fatalf("SDK guidance changed owner truth or operation identity: %+v", failure)
			}
			assertCapacityStaleSnapshot(t, failure.LastObservation, *p.Data)
		})
	}
	if len(f.link.commands) != commands {
		t.Fatal("capacity observation triggered replacement work")
	}
}

func assertCapacityPeerFields(t *testing.T, got ToolError, peer protocol.Failure, action string) {
	t.Helper()
	if got.Code != peer.Code || got.Component != peer.Component || got.Stage != peer.Stage || got.ReasonCode != peer.ReasonCode || got.NextAction != action || got.Retryable != peer.Retryable {
		t.Fatalf("SDK guidance changed authoritative peer fields: %+v", got)
	}
}

func TestResponseBudgetReasonRequiresObservedPressure(t *testing.T) {
	schema, err := jsonschema.For[Envelope[Prepared]](nil)
	check(t, err)
	resolved, err := schema.Resolve(nil)
	check(t, err)
	for _, mode := range []string{"busy", "closed", "missing"} {
		t.Run(mode, func(t *testing.T) {
			budget := newResponseBudget(0)
			scope, err := budget.scope(0, false)
			check(t, err)
			defer scope.close()
			ctx := t.Context()
			if mode != "missing" {
				ctx = context.WithValue(ctx, responseScopeKey{}, scope)
			}
			if mode == "busy" {
				check(t, scope.reserve(budget.ordinaryLimit, false))
			}
			if mode == "closed" {
				scope.close()
			}
			data := Prepared{OperationID: "operation", TaskID: strings.Repeat("a", 32), ExpiresAt: time.Now()}
			result := toolResult(resolved, Envelope[Prepared]{Data: &data}, "", nil, "prepare_dispatch")
			fallback := &ToolError{OperationID: "operation", RequestID: strings.Repeat("b", 32), MessageID: strings.Repeat("c", 32)}
			got := decodeResult[Prepared](t, chargeToolResult[Prepared](ctx, resolved, result, fallback, "prepare_dispatch"))
			want := "capacity_unattributed"
			if mode == "busy" {
				want = "gateway_response_budget_busy"
			}
			if got.Data != nil || got.Error == nil || got.Error.ReasonCode != want || got.Error.NextAction != "retry_same_request" || !got.Error.Retryable || got.Error.OperationID != fallback.OperationID || got.Error.RequestID != fallback.RequestID || got.Error.MessageID != fallback.MessageID {
				t.Fatalf("response ownership or refusal identity was guessed/lost: %+v", got.Error)
			}
		})
	}
}

func assertCapacityStaleSnapshot(t *testing.T, snapshot *Operation, prepared Prepared) {
	t.Helper()
	if snapshot == nil || snapshot.Observation == nil || !snapshot.Observation.Stale || snapshot.Observation.AgeSeconds == nil || *snapshot.Observation.AgeSeconds <= 0 || snapshot.TaskID != prepared.TaskID || snapshot.OperationID != prepared.OperationID {
		t.Fatal("capacity refusal lost dated authorized context")
	}
}
