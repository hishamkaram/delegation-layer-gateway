package gateway

import (
	"context"
	"slices"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
	"github.com/hishamkaram/delegation-layer-gateway/internal/routing"
)

type (
	interactionStore interface {
		GetForInteraction(context.Context, domain.Actor, domain.OperationID) (domain.RecoveryView, error)
	}
	InteractionResult struct {
		Correlation domain.Correlation
		Delivery    domain.NativeInteractionDelivery
	}
)

func (s *Service) Interact(ctx context.Context, actor domain.Actor, id domain.OperationID, message domain.NativeInteractionMessage) (result InteractionResult, err error) {
	operation := protocol.ReplyInteraction
	if message.Kind == "steer" {
		operation = protocol.SteerInteraction
	}
	attempt := s.startObservation(actor, routing.ControlClass(operation))
	defer func() { attempt.finish(err) }()
	store, ok := s.store.(interactionStore)
	if !ok {
		return result, &RemoteError{Failure: protocol.Failure{Code: "unsupported_feature", NextAction: "upgrade_gateway"}}
	}
	view, err := store.GetForInteraction(ctx, actor, id)
	attempt.authorize(err)
	if err != nil {
		return result, err
	}
	attempt.bind(view.Correlation)
	control, command, err := interactionCommand(view, message, operation)
	if err != nil {
		return result, err
	}
	snapshot, err := s.link.Snapshot(view.Correlation.Destination.Device)
	if err != nil {
		return result, err
	}
	if err = interactionFeature(snapshot); err != nil {
		return result, err
	}
	guard := func(call context.Context) error {
		current, e := store.GetForInteraction(call, actor, id)
		if e != nil {
			return e
		}
		if current != view {
			return domain.Reject(domain.Conflict)
		}
		return nil
	}
	reply, _, err := s.control(ctx, actor, view.Correlation, domain.TaskDispatch, command, attempt, guard)
	if err != nil {
		return result, err
	}
	if err = guard(ctx); err != nil {
		return result, err
	}
	if reply.Error != nil {
		return result, &RemoteError{Failure: *reply.Error}
	}
	var observed protocol.InteractionReply
	if protocol.DecodeReplyBody(reply.Body, &observed, protocol.WireVersion3, reply.Operation) != nil || observed.ValidateFor(control) != nil {
		return result, domain.Reject(domain.EvidenceInvalid)
	}
	return InteractionResult{Correlation: view.Correlation, Delivery: observed.Delivery}, nil
}

func interactionFeature(snapshot LinkSnapshot) error {
	if snapshot.WireVersion != protocol.WireVersion3 || snapshot.CapabilitiesV2 == nil || snapshot.CapabilitiesV2.Root == nil || !slices.Contains(snapshot.CapabilitiesV2.Root.Features, protocol.FeatureTaskEvents) {
		return &RemoteError{Failure: protocol.Failure{Code: "unsupported_feature", Component: "native", ReasonCode: protocol.FeatureTaskEvents, NextAction: "upgrade_native"}}
	}
	return nil
}

func interactionCommand(view domain.RecoveryView, message domain.NativeInteractionMessage, operation protocol.Operation) (protocol.InteractionControl, protocol.Command, error) {
	task, err := binding(view.Correlation, view.SpecDigest)
	if err != nil {
		return protocol.InteractionControl{}, protocol.Command{}, err
	}
	control := protocol.InteractionControl{Task: task, Message: message}
	if control.ValidateFor(operation) != nil {
		return protocol.InteractionControl{}, protocol.Command{}, domain.ErrInvalid
	}
	body, err := protocol.Encode(control, protocol.MaxFrameBytes)
	return control, protocol.Command{Operation: operation, Project: string(view.Correlation.Destination.Project), Body: body}, err
}
