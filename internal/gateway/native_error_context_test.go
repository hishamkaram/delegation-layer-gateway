package gateway

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

func acceptedStatusContext(root, task, spec string, now time.Time) protocol.NativeStatusErrorContext {
	evidence := strings.Repeat("3", 64)
	outcome := &domain.NativeTaskOutcomeRecord{SchemaVersion: 1, RootID: strings.Repeat("4", 32), TaskID: task, SpecSHA256: spec, MetaSHA256: strings.Repeat("5", 64), EvidenceSHA256: evidence, Verdict: "committed", Payload: domain.NativeTaskPayloadDescriptor{Basename: "result.txt", SHA256: strings.Repeat("6", 64), Length: 17}}
	return protocol.NativeStatusErrorContext{Root: root, TaskID: task, SpecSHA256: spec, RefreshFailed: true, Facts: domain.NativeTaskFacts{Version: 1, Source: "native_current", ObservedAt: now.Format(time.RFC3339Nano), Admission: "admitted", Liveness: "undetermined", Publication: "committed", Provider: domain.NativeTasklifecycleCurrentProviderObservation{Liveness: "undetermined"}, Closure: domain.NativeTasklifecycleCurrentClosureObservation{State: "unproven"}, Outcome: outcome, EvidenceSHA256: evidence}}
}

func TestStatusErrorRetainsAcceptedNativeFactsWithoutUpdatingLifecycleCache(t *testing.T) {
	f := newDispatchFixture(t)
	c := f.possible(t)
	f.seedExisting(t, c, false)
	before := f.view(t, c.Operation)
	facts := acceptedStatusContext(string(c.Context.Root), string(c.Task), specFixture().Hex(), f.now)
	f.link.respond = func(_ context.Context, command protocol.Command) (protocol.Reply, error) {
		return protocol.Reply{Operation: command.Operation, Error: &protocol.Failure{Code: "pending", Component: "native", Stage: "observe", NextAction: "retry_later", LastObservation: &facts}}, nil
	}
	value, err := f.service.Status(t.Context(), f.actor, c.Operation)
	var remote *RemoteError
	if !errors.As(err, &remote) || remote.Failure.LastObservation == nil || remote.NativeSource == nil || remote.NativeSource.ValidateFor(facts) != nil {
		t.Fatal("accepted Native failure evidence lost its validated source")
	}
	if value.Correlation != c || !reflect.DeepEqual(f.view(t, c.Operation), before) {
		t.Fatal("failed refresh updated Gateway lifecycle or correlation")
	}
	facts.SpecSHA256 = strings.Repeat("9", 64)
	facts.Facts.Outcome.SpecSHA256 = facts.SpecSHA256
	_, err = f.service.Status(t.Context(), f.actor, c.Operation)
	dispatchCode(t, err, domain.EvidenceInvalid)
	if !reflect.DeepEqual(f.view(t, c.Operation), before) {
		t.Fatal("misbound failed refresh changed retained evidence")
	}
}

func TestNativeAdmissionFollowedByReplyCapacityFailureNeverResends(t *testing.T) {
	f := newDispatchFixture(t)
	prepared := f.prepare(t)
	c := prepared.Correlation
	nativeAdmissions := 0
	f.link.respond = func(_ context.Context, command protocol.Command) (protocol.Reply, error) {
		if command.Operation == protocol.Admit {
			nativeAdmissions++ // Controlled Native canonical admission precedes failed handoff.
			return protocol.Reply{Operation: protocol.Admit, Error: &protocol.Failure{Code: "resource_limit", Component: "connector", Stage: "response", ReasonCode: "native_reply_handoff_deadline", NextAction: "resolve_operation", Retryable: true}}, nil
		}
		return encodeReplyFixture(command.Operation, observationFixture(c))
	}
	_, err := f.service.Dispatch(t.Context(), f.actor, c.Operation)
	var remote *RemoteError
	if !errors.As(err, &remote) || remote.Failure.Code != "resource_limit" {
		t.Fatal("failed handoff became successful admission")
	}
	pending := f.view(t, c.Operation)
	if pending.Delivery != domain.PossibleSend || !pending.Reserved || nativeAdmissions != 1 {
		t.Fatal("failed handoff lost possibly-sent custody")
	}
	f.entropy.deny = true
	retry, err := f.service.Dispatch(t.Context(), f.actor, c.Operation)
	dispatchOK(t, err)
	if retry.NewSend || retry.Operation.Correlation != c || nativeAdmissions != 1 {
		t.Fatal("reply failure retried Native admission or minted work")
	}
	observed, err := f.service.Resolve(t.Context(), f.actor, c.Operation)
	dispatchOK(t, err)
	if observed.Correlation != c || observed.Observation == nil || observed.Observation.Kind != domain.Existing || !observed.Reserved || nativeAdmissions != 1 {
		t.Fatal("resolution changed identity or invented closure")
	}
	assertPublishedOperations(t, f.link, protocol.Admit, protocol.Resolve)
}
