package mcpadapter

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

// Native admissibility here is source-checked shape and record/state caps, not
// provider execution: task/interaction.go applies this ready/request sequence;
// taskdir/interaction.go limits a state to256KiB and an event page to512KiB.
func boundedNativePageFacts(t *testing.T, now time.Time) *domain.NativeTaskFacts {
	t.Helper()
	request := domain.NativeTaskInteractionRequest{ID: "request", TurnID: "turn", Questions: []domain.NativeTaskInteractionQuestion{{ID: "question", Text: strings.Repeat("x", 200000), FreeText: true}}}
	state := &domain.NativeTaskInteractionState{Capabilities: domain.NativeTaskInteractionCapabilities{Clarification: true}, TurnID: "turn", PendingRequests: []domain.NativeTaskInteractionRequest{request}, Deliveries: []domain.NativeTaskInteractionDelivery{}, Cursor: 2}
	encoded, err := json.Marshal(state)
	check(t, err)
	if len(encoded)+1 >= 256<<10 {
		t.Fatal("fixture exceeds Native interaction state bound")
	}
	record := struct {
		Schema int                               `json:"schema_version"`
		Root   string                            `json:"root_id"`
		Task   string                            `json:"task_id"`
		Event  domain.NativeTaskInteractionEvent `json:"event"`
	}{1, strings.Repeat("a", 32), strings.Repeat("b", 32), domain.NativeTaskInteractionEvent{Sequence: 2, Kind: "request", Request: &request}}
	encoded, err = json.Marshal(record)
	check(t, err)
	if len(encoded)+1 >= 512<<10 {
		t.Fatal("fixture exceeds Native interaction event page bound")
	}
	facts := &domain.NativeTaskFacts{Version: 1, Source: "native_current", ObservedAt: now.Format(time.RFC3339Nano), Admission: "admitted", Liveness: "undetermined", Publication: "pending", Provider: domain.NativeTasklifecycleCurrentProviderObservation{Liveness: "undetermined"}, Closure: domain.NativeTasklifecycleCurrentClosureObservation{State: "unproven"}, Interaction: state}
	_, err = protocol.Encode(facts, protocol.MaxReadResponseBytes)
	check(t, err)
	return facts
}

func cacheBoundedClosedOperation(t *testing.T, f *fixture, facts *domain.NativeTaskFacts) string {
	t.Helper()
	request := domain.FrozenRequest{Provider: "provider", Permission: "read-only", BudgetSeconds: 60, Brief: "literal brief", Model: domain.Selection{Kind: domain.NativeDefault}, Effort: domain.Selection{Kind: domain.NativeDefault}}
	prepared, err := f.service.Prepare(t.Context(), f.alice, domain.Destination{Device: deviceID(0), Project: "public"}, request)
	check(t, err)
	c := prepared.Correlation
	origin, err := protocol.OriginFromCorrelation(c)
	check(t, err)
	admission := protocol.Admission{Task: protocol.TaskBinding{TaskID: string(c.Task), Context: protocol.ContextBinding{Root: string(c.Context.Root), Project: string(c.Context.Project)}, Origin: origin}, Provider: "provider", Permission: "read-only", BudgetSeconds: 60, Brief: request.Brief, Model: protocol.Selection{Kind: "native_default"}, Effort: protocol.Selection{Kind: "native_default"}}
	body, err := protocol.Encode(admission, protocol.MaxFrameBytes)
	check(t, err)
	reservation, err := f.link.Reserve(t.Context(), c.Destination.Device, c.Operation, protocol.Command{Operation: protocol.Admit, Project: "public", Body: body})
	check(t, err)
	defer func() { check(t, reservation.Release(t.Context())) }()
	route, err := reservation.Routing()
	check(t, err)
	transmission := reservation.Transmission()
	transmission.Now, route.Now = f.clock.now(), f.clock.now()
	_, err = f.store.MarkPossibleSendRouted(t.Context(), f.alice, transmission, route)
	check(t, err)
	check(t, f.store.CompleteRouting(t.Context(), transmission.Credential, transmission.Connection, protocol.ControlCompletion{ProcessBoot: route.ProcessBoot, Call: route.Call, Disposition: protocol.ControlSettled}, f.clock.now()))
	spec := domain.Hash([]byte("canonical spec " + string(c.Task)))
	check(t, facts.ValidateFor(string(c.Task), spec.Hex()))
	observedAt, err := time.Parse(time.RFC3339Nano, facts.ObservedAt)
	check(t, err)
	observation := domain.ValidatedObservation{Correlation: c, Credential: transmission.Credential, Connection: transmission.Connection, Now: f.clock.now(), Observation: domain.DelegateObservation{Kind: domain.Existing, ObservedAt: observedAt, FactsObservedAt: observedAt, Facts: facts, SpecDigest: spec, Admission: "admitted", Liveness: "undetermined", Publication: "pending"}}
	check(t, f.store.RecordObservation(t.Context(), observation))
	// Later closure frees the execution reservation and retains the dated Native
	// snapshot. Repeating this legal cache transition does not send any command.
	observation.Observation = domain.DelegateObservation{Kind: domain.Terminal, ObservedAt: f.clock.now(), SpecDigest: spec, Closure: &domain.ClosureEvidence{Kind: domain.ClosureRegisteredNative, Reference: domain.Hash([]byte(c.Task))}, Admission: "admitted", Liveness: "ended", Publication: "pending"}
	check(t, f.store.RecordObservation(t.Context(), observation))
	return string(c.Operation)
}

func TestOversizedOperationPageIsResourceFailureAndSmallerSameCursorPreservesEveryID(t *testing.T) {
	f := newConfiguredFixture(t, 1, nil, func(o *Options) { o.Timeout = 120 * time.Second })
	facts := boundedNativePageFacts(t, f.clock.now().Add(-time.Nanosecond))
	want := make(map[string]bool)
	for range 50 {
		want[cacheBoundedClosedOperation(t, f, facts)] = true
	}
	session := f.session(t, "alice")
	large := decodeResult[OperationPage](t, f.call(t, session, "list_operations", args(t, PageInput{Limit: 50})))
	if large.Data != nil || large.Error == nil || large.Error.Code != "resource_limit" || large.Error.Component != "gateway" || large.Error.Stage != "response" || large.Error.ReasonCode != "response_too_large" || large.Error.NextAction != "reduce_page_size_keep_cursor" {
		t.Fatalf("valid oversized cache page became corrupt evidence: %+v", large.Error)
	}
	assertSmallerOperationPages(t, f, session, want)
	if len(f.link.commands) != 0 {
		t.Fatal("listing or its fixture sent Native task work")
	}
}

func assertSmallerOperationPages(t *testing.T, f *fixture, session *mcp.ClientSession, want map[string]bool) {
	t.Helper()
	seen := make(map[string]bool)
	cursor := ""
	for range 6 {
		raw := f.call(t, session, "list_operations", args(t, PageInput{Cursor: cursor, Limit: 10}))
		encoded, err := protocol.Encode(raw.StructuredContent, protocol.MaxFrameBytesV3)
		check(t, err)
		var page Envelope[OperationPage]
		check(t, protocol.DecodeStrictVersion(encoded, &page, protocol.MaxFrameBytesV3, protocol.WireVersion3))
		if page.Error != nil || page.Data == nil {
			t.Fatal("smaller read from the same cursor failed")
		}
		for _, operation := range page.Data.Operations {
			assertBoundedCachedOperation(t, operation, seen, want)
		}
		next := page.Data.NextCursor
		if next == "" {
			if len(seen) != len(want) {
				t.Fatal("pagination lost authorized operation IDs")
			}
			return
		}
		if next == cursor {
			t.Fatal("pagination repeated its cursor")
		}
		cursor = next
	}
	t.Fatal("bounded operation pagination did not end")
}

func assertBoundedCachedOperation(t *testing.T, operation Operation, seen, want map[string]bool) {
	t.Helper()
	if !want[operation.OperationID] || seen[operation.OperationID] {
		t.Fatal("operation pagination duplicated or changed an ID")
	}
	seen[operation.OperationID] = true
	if operation.Observation == nil || operation.Observation.Facts == nil || !operation.Observation.Stale || operation.Observation.Facts.Interaction == nil {
		t.Fatal("bounded Native facts were cut, dropped or made fresh")
	}
	requests := operation.Observation.Facts.Interaction.PendingRequests
	if len(requests) != 1 || len(requests[0].Questions) != 1 || len(requests[0].Questions[0].Text) != 200000 {
		t.Fatal("bounded Native question content was cut or dropped")
	}
}

func TestResponseSizeClassificationRequiresSoleEncoderLimit(t *testing.T) {
	// These cases also protect the existing schema-invalid fallback. A compound
	// fault must not become a clean capacity refusal.
	for _, cause := range []error{nil, errors.Join(protocol.ErrTooLarge, errors.New("other fault"))} {
		fallback := &ToolError{Code: "evidence_invalid", OperationID: "operation"}
		failure := failedToolEncoding(cause, "list_operations", fallback)
		if failure.Code != "evidence_invalid" || failure.OperationID != "operation" {
			t.Fatal("mixed or schema failure was masked as resource pressure")
		}
	}
}
