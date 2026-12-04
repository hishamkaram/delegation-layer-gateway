package mcpadapter

import (
	"strings"
	"testing"
	"time"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
)

func currentPresentationFacts(now time.Time) *domain.NativeTaskFacts {
	return &domain.NativeTaskFacts{Version: 1, Source: "native_current", ObservedAt: now.Format(time.RFC3339Nano), Admission: "admitted", Liveness: "running", Publication: "pending", Provider: domain.NativeTasklifecycleCurrentProviderObservation{Liveness: "undetermined"}, Closure: domain.NativeTasklifecycleCurrentClosureObservation{State: "unproven"}}
}

func TestNativePresentationSeparatesQueueInputStopResultAndCanonicalClosure(t *testing.T) {
	now := time.Date(2026, 12, 4, 20, 0, 0, 0, time.UTC)
	tests := []struct {
		name, want string
		change     func(*domain.NativeTaskFacts)
	}{
		{"queued", "queue_queued", func(f *domain.NativeTaskFacts) {
			f.Queue = &domain.NativeTasklifecycleCurrentQueueObservation{Matched: true, State: "queued", ObservedAt: now.Format(time.RFC3339Nano)}
		}},
		{"stashed", "queue_stashed", func(f *domain.NativeTaskFacts) {
			f.Queue = &domain.NativeTasklifecycleCurrentQueueObservation{Matched: true, State: "stashed", ObservedAt: now.Format(time.RFC3339Nano)}
		}},
		{"queue_running_is_not_provider_proof", "queue_running", func(f *domain.NativeTaskFacts) {
			f.Queue = &domain.NativeTasklifecycleCurrentQueueObservation{Matched: true, State: "running", ObservedAt: now.Format(time.RFC3339Nano)}
		}},
		{"unmatched_queue", "queue_unmatched", func(f *domain.NativeTaskFacts) {
			f.Queue = &domain.NativeTasklifecycleCurrentQueueObservation{State: "unknown", ObservedAt: now.Format(time.RFC3339Nano)}
		}},
		{"open_pending_input", "waiting_for_input", func(f *domain.NativeTaskFacts) {
			f.Interaction = &domain.NativeTaskInteractionState{PendingRequests: []domain.NativeTaskInteractionRequest{{ID: "request"}}}
		}},
		{"closed_pending_is_not_waiting", "admitted", func(f *domain.NativeTaskFacts) {
			f.Interaction = &domain.NativeTaskInteractionState{Closed: true, PendingRequests: []domain.NativeTaskInteractionRequest{{ID: "past"}}}
		}},
		{"empty_open_is_not_waiting", "admitted", func(f *domain.NativeTaskFacts) {
			f.Interaction = &domain.NativeTaskInteractionState{PendingRequests: []domain.NativeTaskInteractionRequest{}}
		}},
		{"stop_intent", "stop_requested", func(f *domain.NativeTaskFacts) {
			f.Stops = []domain.NativeTasklifecycleCurrentStopObservation{{Request: &domain.NativeTaskStopRequestRecord{TaskID: strings.Repeat("a", 32), RequestID: strings.Repeat("b", 32), SpecSHA256: domain.Hash([]byte("spec")).Hex(), Cause: "user"}}}
		}},
		{"closed_publication_pending", "closed", func(f *domain.NativeTaskFacts) {
			f.Provider.Liveness = "ended"
			f.Closure = domain.NativeTasklifecycleCurrentClosureObservation{State: "closed", Kind: "registered-native", Reference: strings.Repeat("a", 64)}
		}},
		{"closed_result", "closed_result_available", func(f *domain.NativeTaskFacts) {
			f.Provider.Liveness = "ended"
			f.Publication = "committed"
			f.Closure = domain.NativeTasklifecycleCurrentClosureObservation{State: "closed", Kind: "registered-native", Reference: strings.Repeat("a", 64)}
		}},
		{"failure_precedes_queue", "task_failed", func(f *domain.NativeTaskFacts) {
			f.FailureCode = "provider_failed"
			f.Queue = &domain.NativeTasklifecycleCurrentQueueObservation{Matched: true, State: "running", ObservedAt: now.Format(time.RFC3339Nano)}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			facts := currentPresentationFacts(now.Add(-time.Hour))
			test.change(facts)
			observation := domain.DelegateObservation{Kind: domain.Existing, ObservedAt: now, FactsObservedAt: now.Add(-time.Hour), SpecDigest: domain.Hash([]byte("spec")), Admission: "admitted", Liveness: "running", Publication: "pending", Facts: facts}
			value := publicOperation(domain.OperationView{Delivery: domain.Resolved, Observation: &observation}, now.Add(time.Minute))
			if value.invalidEvidence || value.State != test.want || value.Explanation == "" || value.NextAction == "" || value.AdmissionConfirmation.Confirmed || value.Observation.Facts != facts || !value.Observation.Stale || *value.Observation.AgeSeconds != 60 {
				t.Fatalf("presentation changed evidence or meaning: %+v", value)
			}
			if test.want == "queue_running" && !strings.Contains(value.Explanation, "undetermined") {
				t.Fatal("queue activity became provider liveness")
			}
		})
	}
}

func TestMalformedNativeQueueEvidenceIsRefusedInsteadOfPresentedAsUnknown(t *testing.T) {
	now := time.Now().UTC()
	facts := currentPresentationFacts(now)
	facts.Queue = &domain.NativeTasklifecycleCurrentQueueObservation{State: "invented", Matched: true, ObservedAt: now.Format(time.RFC3339Nano)}
	o := domain.DelegateObservation{Kind: domain.Existing, ObservedAt: now, FactsObservedAt: now, Facts: facts, SpecDigest: domain.Hash([]byte("spec"))}
	value := publicOperation(domain.OperationView{Delivery: domain.Resolved, Observation: &o})
	if !value.invalidEvidence || value.State != "" {
		t.Fatal("malformed Native enum became a fallback state")
	}
}

func TestReadinessReasonsPreserveObservedAuthenticationAndExplainUnknown(t *testing.T) {
	tests := []struct {
		online, ready bool
		state         string
		providers     []Provider
		want          string
	}{
		{false, false, "unknown", nil, "device_offline"},
		{true, false, "unknown", nil, "native_not_ready"},
		{true, true, "unknown", nil, "provider_authentication_not_observed"},
		{true, true, "ready", []Provider{{Authentication: "verified"}}, "provider_authentication_verified"},
		{true, true, "not_ready", []Provider{{Authentication: "unavailable"}}, "provider_authentication_unavailable"},
	}
	for _, test := range tests {
		reason, explanation := readinessExplanation(test.online, test.ready, test.state, test.providers)
		if reason != test.want || explanation == "" {
			t.Fatal("readiness lost its actual source or reason")
		}
	}
}

func TestFreshCanonicalClosureWinsOverRetainedPendingInputFacts(t *testing.T) {
	now := time.Now().UTC()
	facts := currentPresentationFacts(now.Add(-time.Hour))
	facts.Interaction = &domain.NativeTaskInteractionState{PendingRequests: []domain.NativeTaskInteractionRequest{{ID: "old-request"}}}
	facts.Attention = &domain.NativeTasklifecycleCurrentAttention{Code: "clarification_waiting", NextAction: "reply_to_request"}
	o := domain.DelegateObservation{Kind: domain.Terminal, ObservedAt: now, FactsObservedAt: now.Add(-time.Hour), Facts: facts, SpecDigest: domain.Hash([]byte("spec")), Admission: "admitted", Liveness: "ended", Publication: "committed", Closure: &domain.ClosureEvidence{Kind: domain.ClosureRegisteredNative, Reference: domain.Hash([]byte("closure"))}, Result: &domain.ResultDescriptor{Digest: domain.Hash([]byte("answer")), Bytes: 6}}
	value := publicOperation(domain.OperationView{Delivery: domain.Resolved, Observation: &o}, now)
	if value.invalidEvidence || value.State != "closed_result_available" || value.NextAction != "collect_result" || value.Observation.Facts != facts || !value.Observation.Stale {
		t.Fatal("retained pending-input attention masked canonical closure or disappeared")
	}
}

func TestFreshClosedNativeAttentionPreservesItsNextAction(t *testing.T) {
	now := time.Now().UTC()
	facts := currentPresentationFacts(now)
	facts.Provider.Liveness = "ended"
	facts.Closure = domain.NativeTasklifecycleCurrentClosureObservation{State: "closed", Kind: "registered-native", Reference: strings.Repeat("a", 64)}
	facts.Attention = &domain.NativeTasklifecycleCurrentAttention{Code: "provider_failed", NextAction: "inspect_provider_failure"}
	o := domain.DelegateObservation{Kind: domain.Existing, ObservedAt: now, FactsObservedAt: now, Facts: facts, SpecDigest: domain.Hash([]byte("spec"))}
	value := publicOperation(domain.OperationView{Delivery: domain.Resolved, Observation: &o}, now)
	if value.invalidEvidence || value.State != "closed_attention_required" || value.NextAction != "inspect_provider_failure" {
		t.Fatal("closed task attention lost closure or actionable Native failure")
	}
}
