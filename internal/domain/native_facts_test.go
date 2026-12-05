package domain

import (
	"strings"
	"testing"
	"time"
)

func validCurrentFacts() NativeTaskFacts {
	return NativeTaskFacts{Version: 1, Source: "native_current", ObservedAt: time.Now().UTC().Format(time.RFC3339Nano), Admission: "admitted", Liveness: "undetermined", Publication: "pending", Provider: NativeTasklifecycleCurrentProviderObservation{Liveness: "undetermined"}, Closure: NativeTasklifecycleCurrentClosureObservation{State: "unproven"}}
}

func TestNativeFactsKeepQueueAndStopEnumsClosedWithoutInferringClosure(t *testing.T) {
	for _, state := range []string{"unknown", "queued", "stashed", "running", "ended"} {
		facts := validCurrentFacts()
		facts.Queue = &NativeTasklifecycleCurrentQueueObservation{ObservedAt: facts.ObservedAt, State: state}
		if facts.ValidateFor("", "") != nil {
			t.Fatal("Native queue enum rejected", state)
		}
		if facts.Provider.Liveness != "undetermined" || facts.Closure.State != "unproven" {
			t.Fatal("queue label invented provider/closure proof")
		}
	}
	for _, state := range []string{"", "stopped", "Running"} {
		facts := validCurrentFacts()
		facts.Queue = &NativeTasklifecycleCurrentQueueObservation{ObservedAt: facts.ObservedAt, State: state}
		if facts.ValidateFor("", "") == nil {
			t.Fatal("malformed Native queue enum accepted", state)
		}
	}
	id, request, spec := strings.Repeat("1", 32), strings.Repeat("2", 32), strings.Repeat("a", 64)
	for _, test := range []struct {
		state             string
		terminated, valid bool
	}{{"queued", false, true}, {"running", false, true}, {"ended", true, true}, {"queued", true, false}, {"ended", false, false}, {"stopped", false, false}} {
		facts := validCurrentFacts()
		facts.Stops = []NativeTasklifecycleCurrentStopObservation{{Request: &NativeTaskStopRequestRecord{TaskID: id, RequestID: request, SpecSHA256: spec, Cause: "user"}, Observation: &NativeTaskStopObservedRecord{TaskID: id, RequestID: request, SpecSHA256: spec, State: test.state, Terminated: test.terminated}}}
		if (facts.ValidateFor(id, spec) == nil) != test.valid {
			t.Fatal("malformed Native stop state/termination accepted", test)
		}
		facts.Stops[0].Request.Cause = "invented"
		if facts.ValidateFor(id, spec) == nil {
			t.Fatal("malformed stop cause accepted")
		}
	}
}

func TestNativeFactsValidateStopRequestIDByCause(t *testing.T) {
	taskID := strings.Repeat("1", 32)
	spec := strings.Repeat("a", 64)
	hexID := strings.Repeat("2", 32)
	for _, test := range []struct {
		name      string
		cause     string
		requestID string
		wantValid bool
	}{
		{"budget", "budget", "budget", true},
		{"output silence", "output-silence", "output-silence", true},
		{"user", "user", hexID, true},
		{"automatic abandonment", "automatic-abandonment", hexID, true},
		{"budget with silence ID", "budget", "output-silence", false},
		{"silence with budget ID", "output-silence", "budget", false},
		{"budget with hex ID", "budget", hexID, false},
		{"silence with hex ID", "output-silence", hexID, false},
		{"user with deadline ID", "user", "budget", false},
		{"abandonment with deadline ID", "automatic-abandonment", "output-silence", false},
		{"user with uppercase ID", "user", strings.Repeat("A", 32), false},
		{"abandonment with cause as ID", "automatic-abandonment", "automatic-abandonment", false},
		{"unknown cause with hex ID", "idle", hexID, false},
		{"unknown cause with deadline ID", "idle", "budget", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			facts := validCurrentFacts()
			request := NativeTaskStopRequestRecord{
				SchemaVersion: 1, TaskID: taskID, SpecSHA256: spec,
				RequestID: test.requestID, Cause: test.cause,
			}
			if test.cause == "budget" || test.cause == "output-silence" {
				request.Deadline = facts.ObservedAt
				request.BudgetNanos = int64(3 * time.Minute)
			}
			if test.name == "budget" {
				// Shape from the public Native read, with synthetic identities and timestamps.
				facts.Status = "timed_out"
				facts.Liveness = "ended"
				facts.Publication = "unknown"
				facts.Provider.Liveness = "ended"
				facts.Closure = NativeTasklifecycleCurrentClosureObservation{
					State: "closed", Kind: "registered-native", Reference: strings.Repeat("b", 64),
				}
			}
			facts.Stops = []NativeTasklifecycleCurrentStopObservation{{Request: &request}}
			if err := facts.ValidateFor(taskID, spec); (err == nil) != test.wantValid {
				t.Fatalf("ValidateFor() = %v, want valid = %t", err, test.wantValid)
			}
		})
	}
}

func TestNativeFactsValidateDeadlineStopBindings(t *testing.T) {
	taskID := strings.Repeat("1", 32)
	spec := strings.Repeat("a", 64)
	for _, test := range []struct {
		name   string
		change func(*NativeTasklifecycleCurrentStopObservation)
	}{
		{"nil request", func(stop *NativeTasklifecycleCurrentStopObservation) { stop.Request = nil }},
		{"request task mismatch", func(stop *NativeTasklifecycleCurrentStopObservation) { stop.Request.TaskID = strings.Repeat("2", 32) }},
		{"request spec mismatch", func(stop *NativeTasklifecycleCurrentStopObservation) {
			stop.Request.SpecSHA256 = strings.Repeat("b", 64)
		}},
		{"observation task mismatch", func(stop *NativeTasklifecycleCurrentStopObservation) {
			stop.Observation.TaskID = strings.Repeat("2", 32)
		}},
		{"observation spec mismatch", func(stop *NativeTasklifecycleCurrentStopObservation) {
			stop.Observation.SpecSHA256 = strings.Repeat("b", 64)
		}},
		{"observation request mismatch", func(stop *NativeTasklifecycleCurrentStopObservation) { stop.Observation.RequestID = "output-silence" }},
		{"observation state invalid", func(stop *NativeTasklifecycleCurrentStopObservation) { stop.Observation.State = "stopped" }},
		{"observation termination mismatch", func(stop *NativeTasklifecycleCurrentStopObservation) { stop.Observation.Terminated = false }},
	} {
		t.Run(test.name, func(t *testing.T) {
			facts := validCurrentFacts()
			facts.Stops = []NativeTasklifecycleCurrentStopObservation{{
				Request: &NativeTaskStopRequestRecord{
					SchemaVersion: 1, TaskID: taskID, SpecSHA256: spec,
					Cause: "budget", RequestID: "budget", Deadline: facts.ObservedAt, BudgetNanos: int64(3 * time.Minute),
				},
				Observation: &NativeTaskStopObservedRecord{
					TaskID: taskID, SpecSHA256: spec, RequestID: "budget", State: "ended", Terminated: true,
				},
			}}
			if err := facts.ValidateFor(taskID, spec); err != nil {
				t.Fatalf("valid control: ValidateFor() = %v", err)
			}
			test.change(&facts.Stops[0])
			if err := facts.ValidateFor(taskID, spec); err == nil {
				t.Fatal("ValidateFor() accepted invalid deadline stop")
			}
		})
	}
}
