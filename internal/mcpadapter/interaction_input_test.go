package mcpadapter

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/gateway"
)

type interactionInputBackend struct {
	Operations
	correlation domain.Correlation
	received    domain.NativeInteractionMessage
}

func (b *interactionInputBackend) Interact(_ context.Context, _ domain.Actor, _ domain.OperationID, message domain.NativeInteractionMessage) (gateway.InteractionResult, error) {
	b.received = message
	return gateway.InteractionResult{Correlation: b.correlation, Delivery: domain.NativeInteractionDelivery{MessageID: message.ID, State: "queued"}}, nil
}

func TestMCPReplyPreservesUnicodeAndHyphenQuestionIDsThroughStrictInput(t *testing.T) {
	f := newFixture(t, 1)
	session := f.session(t, "alice")
	prepared := decodeResult[Prepared](t, f.call(t, session, "prepare_dispatch", args(t, prepareFixture("literal brief"))))
	if prepared.Data == nil || prepared.Error != nil {
		t.Fatal("preparation failed")
	}
	view, err := f.store.GetOperation(t.Context(), f.alice, domain.OperationID(prepared.Data.OperationID))
	check(t, err)
	backend := &interactionInputBackend{Operations: f.service, correlation: view.Correlation}
	f.adapter.options.Operations = backend
	input := ReplyInput{OperationID: prepared.Data.OperationID, MessageID: strings.Repeat("a", 32), RequestID: strings.Repeat("request", 300), Answers: map[string][]string{"question-one": {"literal-answer"}, "سؤال": {"نعم"}}}
	result := decodeResult[InteractionDelivery](t, f.call(t, session, "reply_to_task", args(t, input)))
	if result.Error != nil || result.Data == nil || result.Data.Delivery.State != "queued" || !reflect.DeepEqual(backend.received.Answers, input.Answers) || backend.received.ID != input.MessageID || backend.received.RequestID != input.RequestID {
		t.Fatalf("valid Native question identifiers were rejected or changed: %+v", result.Error)
	}
	if len(f.link.commands) != 0 {
		t.Fatal("input parsing test launched Native work")
	}
}
