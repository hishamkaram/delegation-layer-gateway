package gateway

import (
	"context"
	"strings"
	"testing"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

func interactionFixture(t *testing.T) (*dispatchFixture, domain.Correlation) {
	t.Helper()
	f := newDispatchFixture(t)
	c := f.possible(t)
	f.seedExisting(t, c, false)
	f.link.snapshot.WireVersion = protocol.WireVersion3
	f.link.snapshot.CapabilitiesV2 = &protocol.CapabilityReportV2{Root: &protocol.RootCapability{Root: string(c.Context.Root), Features: []string{protocol.FeatureTaskEvents}}}
	return f, c
}

func TestGuardedInteractionRoutesStableMessageWithoutLaunchingOrReadingTask(t *testing.T) {
	for _, kind := range []string{"reply", "steer"} {
		t.Run(kind, func(t *testing.T) {
			f, c := interactionFixture(t)
			message := domain.NativeInteractionMessage{ID: strings.Repeat("a", 32), Kind: kind}
			operation := protocol.ReplyInteraction
			if kind == "reply" {
				message.RequestID = "native-question-19"
				message.Answers = map[string][]string{"color": {"Blue"}}
			} else {
				operation = protocol.SteerInteraction
				message.Text = "Focus on latency"
			}
			f.link.respond = func(_ context.Context, command protocol.Command) (protocol.Reply, error) {
				return queuedInteractionReply(t, command, c, message, operation)
			}
			actor := domain.Actor{Principal: f.actor.Principal, Scopes: domain.ScopeSet{domain.TaskDispatch}}
			for range 2 {
				result, err := f.service.Interact(t.Context(), actor, c.Operation, message)
				dispatchOK(t, err)
				if result.Correlation != c || result.Delivery.MessageID != message.ID || result.Delivery.State != "queued" {
					t.Fatal("delivery invented acknowledgment or lost original attribution")
				}
			}
			assertPublishedOperations(t, f.link, operation, operation)
			stored, err := f.store.GetOperation(t.Context(), f.actor, c.Operation)
			dispatchOK(t, err)
			if stored.Observation == nil || stored.Observation.Kind != domain.Existing || !stored.Reserved {
				t.Fatal("interaction delivery changed the Native task lifecycle cache")
			}
		})
	}
}

func queuedInteractionReply(t *testing.T, command protocol.Command, c domain.Correlation, message domain.NativeInteractionMessage, operation protocol.Operation) (protocol.Reply, error) {
	t.Helper()
	var control protocol.InteractionControl
	if protocol.DecodeStrict(command.Body, &control, protocol.MaxFrameBytes) != nil || control.ValidateFor(operation) != nil || control.Task.TaskID != string(c.Task) || control.Task.SpecSHA256 != specFixture().Hex() || control.Message.ID != message.ID || control.Message.TurnID != "" {
		t.Fatal("guarded message identity changed")
	}
	return encodeReplyFixture(operation, protocol.InteractionReply{Task: control.Task, Delivery: domain.NativeInteractionDelivery{MessageID: message.ID, State: "queued"}})
}

func TestInteractionRefusesRevocationAndMismatchedDeliveryAtResponse(t *testing.T) {
	for _, fault := range []string{"grant_revoked", "wrong_message", "question_leak"} {
		t.Run(fault, func(t *testing.T) {
			f, c := interactionFixture(t)
			message := domain.NativeInteractionMessage{ID: strings.Repeat("b", 32), Kind: "steer", Text: "literal steering"}
			f.link.respond = func(ctx context.Context, command protocol.Command) (protocol.Reply, error) {
				var control protocol.InteractionControl
				if err := protocol.DecodeStrict(command.Body, &control, protocol.MaxFrameBytes); err != nil {
					return protocol.Reply{}, err
				}
				response := protocol.InteractionReply{Task: control.Task, Delivery: domain.NativeInteractionDelivery{MessageID: message.ID, State: "acknowledged"}}
				switch fault {
				case "grant_revoked":
					dispatchOK(t, f.store.RevokeGrant(ctx, domain.GrantKey{Principal: f.actor.Principal, Destination: c.Destination}))
				case "wrong_message":
					response.Delivery.MessageID = strings.Repeat("c", 32)
				case "question_leak":
					response.Interaction = &domain.NativeInteractionState{}
				}
				return encodeReplyFixture(protocol.SteerInteraction, response)
			}
			result, err := f.service.Interact(t.Context(), f.actor, c.Operation, message)
			if err == nil || result.Delivery.State != "" {
				t.Fatal("unauthorized or mismatched delivery escaped")
			}
			assertPublishedOperations(t, f.link, protocol.SteerInteraction)
		})
	}
}
