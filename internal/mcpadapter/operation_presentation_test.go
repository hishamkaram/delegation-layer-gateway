package mcpadapter

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/gateway"
	"github.com/hishamkaram/delegation-layer-gateway/internal/observability"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

func TestOperationPresentationPreservesNativeFactsAndNoInferredAdmission(t *testing.T) {
	now := time.Date(2026, 12, 4, 19, 0, 0, 0, time.UTC)
	facts := &domain.NativeTaskFacts{Version: 1, Source: "native_current", Closure: domain.NativeTasklifecycleCurrentClosureObservation{State: "unproven"}, ObservedAt: now.Add(-time.Hour).Format(time.RFC3339Nano), Admission: "admitted", Liveness: "running", Publication: "rejected", FailureCode: "provider_failed", Provider: domain.NativeTasklifecycleCurrentProviderObservation{Liveness: "undetermined"}, Attention: &domain.NativeTasklifecycleCurrentAttention{Code: "provider_failed", NextAction: "inspect_provider_failure"}}
	o := domain.DelegateObservation{SpecDigest: domain.Hash([]byte("canonical spec")), Kind: domain.Existing, ObservedAt: now, FactsObservedAt: now.Add(-time.Hour), Facts: facts, Admission: "admitted", Liveness: "running", Publication: "rejected"}
	view := domain.OperationView{Delivery: domain.Resolved, Observation: &o}
	value := publicOperation(view)
	if value.State != "attention_required" || value.NextAction != "inspect_provider_failure" || value.AdmissionConfirmation.Confirmed || !reflect.DeepEqual(value.Observation.Facts, facts) || value.Observation.FactsObservedAt == nil || !value.Observation.FactsObservedAt.Equal(now.Add(-time.Hour)) {
		t.Fatalf("Native facts or provenance changed: %+v", value)
	}
	for _, kind := range []domain.ObservationKind{domain.Existing, domain.Terminal} {
		o.Kind = kind
		if publicOperation(view).AdmissionConfirmation.Confirmed {
			t.Fatal("kind alone invented admission confirmation")
		}
	}
	o.Kind = domain.Existing
	o.Facts = nil
	o.Result = &domain.ResultDescriptor{Digest: domain.Hash([]byte("answer")), Bytes: 6}
	o.ClosurePending = domain.ClosureOwnerBusy
	value = publicOperation(view)
	if value.State != "result_available_closure_pending" || value.Observation.Closure != nil || value.Observation.Result == nil {
		t.Fatal("accepted result implied execution closure")
	}
}

func TestSDKDispatchConfirmsNativeAdmissionAndNeverRepeatsSend(t *testing.T) {
	f := newFixture(t, 1)
	session := f.session(t, "alice")
	prepared := decodeResult[Prepared](t, f.call(t, session, "prepare_dispatch", args(t, prepareFixture("literal brief"))))
	if prepared.Error != nil || prepared.Data == nil {
		t.Fatal("preparation failed")
	}
	input := args(t, OperationInput{OperationID: prepared.Data.OperationID})
	first := decodeResult[Operation](t, f.call(t, session, "dispatch_task", input))
	if first.Error != nil || first.Data == nil || !first.Data.NewSend || !first.Data.AdmissionConfirmation.Confirmed || first.Data.AdmissionConfirmation.ObservedAt.IsZero() || first.Data.Observation != nil {
		t.Fatalf("missing dispatch-only Native confirmation: %+v", first)
	}
	repeated := decodeResult[Operation](t, f.call(t, session, "dispatch_task", input))
	if repeated.Error != nil || repeated.Data == nil || repeated.Data.NewSend || !repeated.Data.AdmissionConfirmation.Confirmed || len(f.link.commands) != 1 {
		t.Fatal("repeat dispatch sent work again or lost dated admission")
	}
}

type staleOperationBackend struct {
	Operations
	view    domain.OperationView
	failure error
}

func (b staleOperationBackend) Status(context.Context, domain.Actor, domain.OperationID) (domain.OperationView, error) {
	return b.view, b.failure
}

type responseRevokeRecorder struct {
	armed  bool
	revoke func()
}

func (r *responseRevokeRecorder) Record(e observability.Event) {
	if r.armed && e.Code == observability.MCPToolErrorReady {
		r.armed = false
		r.revoke()
	}
}

func TestControlFailureReturnsAuthorizedDatedObservationOnlyInsideError(t *testing.T) {
	r := &responseRevokeRecorder{}
	f := newRecordedFixture(t, 1, r)
	session := f.session(t, "alice")
	p := decodeResult[Prepared](t, f.call(t, session, "prepare_dispatch", args(t, prepareFixture("literal brief"))))
	if p.Error != nil || p.Data == nil {
		t.Fatal("preparation failed")
	}
	input := args(t, OperationInput{OperationID: p.Data.OperationID})
	f.call(t, session, "dispatch_task", input)
	view, err := f.store.GetOperation(t.Context(), f.alice, domain.OperationID(p.Data.OperationID))
	check(t, err)
	f.adapter.options.Operations = staleOperationBackend{Operations: f.service, view: view, failure: &gateway.RemoteError{Failure: protocol.Failure{Code: "supervisor_unavailable", Component: "native", Stage: "observe", NextAction: "retry_later", Retryable: true}}}
	result := decodeResult[Operation](t, f.call(t, session, "get_task_status", input))
	if result.Data != nil || result.Error == nil || result.Error.Code != "supervisor_unavailable" || result.Error.Component != "native" || result.Error.NextAction != "retry_later" || result.Error.LastObservation == nil || !result.Error.LastObservation.Observation.Stale {
		t.Fatalf("control failure masqueraded as fresh data: %+v", result)
	}
	r.revoke = func() {
		check(t, f.store.RevokeGrant(t.Context(), domain.GrantKey{Principal: f.alice.Principal, Destination: view.Correlation.Destination}))
	}
	r.armed = true
	denied := decodeResult[Operation](t, f.call(t, session, "get_task_status", input))
	if denied.Error == nil || denied.Error.LastObservation != nil || denied.Data != nil || strings.Contains(denied.Error.Code, "supervisor") {
		t.Fatal("historical contents escaped after recorder-time revocation")
	}
}
