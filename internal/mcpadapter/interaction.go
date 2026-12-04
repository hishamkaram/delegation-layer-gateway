package mcpadapter

import (
	"context"
	"errors"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/gateway"
)

type ReplyInput struct {
	OperationID string              `json:"operation_id"`
	MessageID   string              `json:"message_id" jsonschema:"Stable 32-character lowercase hex message ID. Reuse identical ID and answers after uncertainty."`
	RequestID   string              `json:"request_id" jsonschema:"Native pending clarification request ID returned by task events or status."`
	Answers     map[string][]string `json:"answers"`
}
type SteerInput struct {
	OperationID string `json:"operation_id"`
	MessageID   string `json:"message_id" jsonschema:"Stable 32-character lowercase hex message ID. Reuse identical ID and text after uncertainty."`
	Text        string `json:"text"`
}
type InteractionDelivery struct {
	correlation domain.Correlation
	OperationID string                           `json:"operation_id"`
	Delivery    domain.NativeInteractionDelivery `json:"delivery"`
}
type interactionOperations interface {
	Interact(context.Context, domain.Actor, domain.OperationID, domain.NativeInteractionMessage) (gateway.InteractionResult, error)
}

func (a *Adapter) registerInteractionTools() error {
	if _, ok := a.options.Operations.(interactionOperations); !ok {
		return nil
	}
	scopes := []domain.Scope{domain.TaskDispatch}
	hints := toolHints{Idempotent: true}
	return errors.Join(
		register(a, "reply_to_task", "Reply to a pending Native clarification on an attributed operation. Retain the same message_id and exact answers on retry. Native owns current turn and queued/unknown/sent/acknowledged/rejected delivery. This is not tool approval and creates no successor task.", scopes, hints, a.replyToTask),
		register(a, "steer_task", "Send steering text to the current Native turn of an attributed operation. Retain the same message_id and exact text on retry. Acknowledgment records delivery, never compliance, completion or a new turn.", scopes, hints, a.steerTask),
	)
}

func (a *Adapter) replyToTask(ctx context.Context, actor domain.Actor, i ReplyInput) (InteractionDelivery, error) {
	return a.interact(ctx, actor, i.OperationID, domain.NativeInteractionMessage{ID: i.MessageID, Kind: "reply", RequestID: i.RequestID, Answers: i.Answers})
}

func (a *Adapter) steerTask(ctx context.Context, actor domain.Actor, i SteerInput) (InteractionDelivery, error) {
	return a.interact(ctx, actor, i.OperationID, domain.NativeInteractionMessage{ID: i.MessageID, Kind: "steer", Text: i.Text})
}

func (a *Adapter) interact(ctx context.Context, actor domain.Actor, id string, message domain.NativeInteractionMessage) (InteractionDelivery, error) {
	backend, ok := a.options.Operations.(interactionOperations)
	if !ok {
		return InteractionDelivery{}, domain.ErrInvalid
	}
	result, err := backend.Interact(ctx, actor, domain.OperationID(id), message)
	if err != nil {
		return InteractionDelivery{}, err
	}
	return InteractionDelivery{correlation: result.Correlation, OperationID: id, Delivery: result.Delivery}, nil
}

func (o InteractionDelivery) responseAuthority(ctx context.Context, a *Adapter, actor domain.Actor) error {
	return a.options.Registry.CheckOperationAuthority(ctx, actor, o.correlation, domain.TaskDispatch)
}

func (i ReplyInput) responseAuthority(ctx context.Context, a *Adapter, actor domain.Actor) error {
	return a.options.Registry.CheckOperationAccess(ctx, actor, domain.OperationID(i.OperationID), domain.TaskDispatch)
}

func (i SteerInput) responseAuthority(ctx context.Context, a *Adapter, actor domain.Actor) error {
	return a.options.Registry.CheckOperationAccess(ctx, actor, domain.OperationID(i.OperationID), domain.TaskDispatch)
}
