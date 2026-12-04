package connector

import (
	"time"

	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

func (r request) nativeStatusFailure(response cliResponse) protocol.Reply {
	reply := nativeFailureReply(r.command.Operation, response.Failure)
	if reply.Error == nil || reply.Error.Component != "native" || response.Failure.Stage != "observe" || response.TaskObservation == nil || response.TaskObservation.Outcome == nil {
		return reply
	}
	status := r.command.Operation == protocol.Status || r.nativeTask != nil && r.nativeTask.Operation == "status"
	if !status {
		return reply
	}
	last, err := r.nativeStatusErrorContext(response)
	if err != nil {
		return failed(r.command.Operation, err)
	}
	reply.Error.LastObservation = last
	if reply.ValidateVersion(protocol.WireVersion3) != nil {
		return failed(r.command.Operation, ErrEvidence)
	}
	return reply
}

func (r request) nativeStatusErrorContext(response cliResponse) (*protocol.NativeStatusErrorContext, error) {
	facts := response.TaskObservation
	last := &protocol.NativeStatusErrorContext{Root: protocol.WireContextGuard(r.project.RootToken), TaskID: response.TaskID, SpecSHA256: facts.Outcome.SpecSHA256, RefreshFailed: true, Facts: *facts}
	if response.RootID != facts.Outcome.RootID || response.Admission != facts.Admission || response.Liveness != facts.Liveness || response.Publication != facts.Publication {
		return nil, ErrEvidence
	}
	if r.nativeTask != nil {
		if r.validateLocalStatusError(response) != nil || last.ValidateFor(r.command.Root, r.nativeTask.TaskID, "") != nil {
			return nil, ErrEvidence
		}
		return last, nil
	}
	if r.receipt(response) != nil || response.Connector.Receipt == nil || response.Connector.Resolution != "existing" {
		return nil, ErrEvidence
	}
	receipt := response.Connector.Receipt
	if last.ValidateFor(r.task.Context.Root, r.task.TaskID, receipt.SpecSHA256) != nil {
		return nil, ErrEvidence
	}
	observation := protocol.TaskObservation{Task: r.task}
	observation.Task.SpecSHA256 = receipt.SpecSHA256
	if r.outcome(response, &observation) != nil {
		return nil, ErrEvidence
	}
	return last, nil
}

func (r request) validateLocalStatusError(response cliResponse) error {
	if response.TaskRead == nil || response.TaskRead.RootToken != r.project.RootToken {
		return ErrEvidence
	}
	read := *response.TaskRead
	read.RootToken = r.command.Root
	page := protocol.NativeTaskPage{Read: read, Current: response.TaskObservation}
	date, err := time.Parse(time.RFC3339Nano, response.TaskObservation.ObservedAt)
	page.ObservedAt = date
	if err != nil || page.ValidateFor(*r.nativeTask, r.command.Root) != nil {
		return ErrEvidence
	}
	return nil
}
