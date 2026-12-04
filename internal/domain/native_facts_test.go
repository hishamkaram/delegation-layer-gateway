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
