package connector

import (
	"context"

	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

// Native owns validation against the current question/turn and durable inbox.
// This boundary commits the stable message ID and frozen task guards only.
func (r request) interactionInvocation(ctx context.Context, owner *controlOwner) (invocation, error) {
	message := r.interaction.Message
	args := []string{"--id", message.ID}
	command := "steer"
	filename := "interaction-brief.txt"
	data := []byte(message.Text)
	if r.command.Operation == protocol.ReplyInteraction {
		command = "reply"
		filename = "interaction-answers.json"
		var err error
		data, err = protocol.Encode(message.Answers, 256<<10)
		if err != nil {
			return invocation{}, ErrEvidence
		}
		args = append(args, "--request", message.RequestID)
	}
	file, err := owner.file(filename, data)
	if err != nil {
		return invocation{}, err
	}
	flag := "--brief"
	if command == "reply" {
		flag = "--answers"
	}
	args = append(args, flag, file)
	return r.guarded(ctx, owner, command, args...)
}

func (a *Adapter) executeInteraction(ctx context.Context, r request, owner *controlOwner) protocol.Reply {
	canonical, err := a.canonicalRead(ctx, r, owner)
	if err != nil {
		return failed(r.command.Operation, err)
	}
	if canonical.Connector.Receipt == nil || canonical.RootID == "" {
		return failed(r.command.Operation, ErrEvidence)
	}
	response, err := a.invoke(ctx, r, owner)
	if err != nil {
		return failed(r.command.Operation, err)
	}
	if response.Failure != nil {
		return nativeFailureReply(r.command.Operation, response.Failure)
	}
	if response.exitCode != 0 || response.Error != "" {
		return failed(r.command.Operation, ErrPending)
	}
	if response.TaskID != r.task.TaskID || response.RootID != canonical.RootID || response.Delivery == nil {
		return failed(r.command.Operation, ErrEvidence)
	}
	result := protocol.InteractionReply{Task: r.task, Delivery: *response.Delivery}
	if result.ValidateFor(*r.interaction) != nil {
		return failed(r.command.Operation, ErrEvidence)
	}
	// Dispatch authorization does not imply access to question text or answers.
	return bodyReplyVersion(r.command.Operation, result, protocol.WireVersion3)
}
