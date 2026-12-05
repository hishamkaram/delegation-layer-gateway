package mcpadapter

import (
	"context"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
)

func publicObservation(o domain.DelegateObservation) *Observation {
	result := &Observation{Kind: string(o.Kind), ObservedAt: o.ObservedAt, ClosurePending: string(o.ClosurePending), Resolution: o.Resolution, Admission: o.Admission, Liveness: o.Liveness, Publication: o.Publication, Verdict: o.Verdict, Facts: o.Facts, Stale: o.Facts != nil && o.FactsObservedAt.Before(o.ObservedAt)}
	if !o.FactsObservedAt.IsZero() {
		observed := o.FactsObservedAt
		result.FactsObservedAt = &observed
	}
	return result
}

// operationPresentation explains received Native evidence without creating a
// lifecycle policy. Every statement remains qualified by its observation time.
func operationPresentation(v domain.OperationView) (state, explanation, action string) {
	o := v.Observation
	if o == nil {
		return deliveryPresentation(v.Delivery)
	}
	if state, explanation, action := nativeClosurePresentation(o); state != "" {
		return state, explanation, action
	}
	if state, explanation, action := nativeAttentionPresentation(o.Facts); state != "" {
		if o.FactsObservedAt.Before(o.ObservedAt) {
			explanation = "Retained earlier Native facts: " + explanation
		}
		return state, explanation, action
	}
	if o.Result != nil {
		return "result_available_closure_pending", "A Native result is available; execution closure remains unproven.", "read_result_chunk"
	}
	if state, explanation, action := nativeProgressPresentation(o.Facts); state != "" && o.Kind != domain.Terminal {
		return state, explanation, action
	}
	switch o.Kind {
	case domain.Terminal:
		return nativeClosurePresentation(o)
	case domain.Refused:
		return "admission_refused", "Native permanently refused admission for this identity.", "inspect_failure"
	case domain.Existing:
		if o.Admission == "admitted" {
			return "admitted", "Native observed an admitted task. Queue state and historical activity do not independently prove a live provider.", "get_task_status"
		}
		return "existing", "Native found this task. Admission, provider liveness and publication remain separate reported facts.", "get_task_status"
	case domain.Unknown:
		return "admission_unconfirmed", "Native has not confirmed admission. Retain the same operation identity.", "resolve_operation"
	}
	return "", "", "" // publicOperation rejects malformed enums before output.
}

func nativeClosurePresentation(o *domain.DelegateObservation) (string, string, string) {
	if o.Kind != domain.Terminal && (o.Facts == nil || o.Facts.Closure.State != "closed") {
		return "", "", ""
	}
	if o.Facts != nil && !o.FactsObservedAt.Before(o.ObservedAt) {
		if _, explanation, action := nativeAttentionPresentation(o.Facts); explanation != "" {
			return "closed_attention_required", "Native confirmed execution closure. " + explanation, action
		}
	}
	if o.Kind != domain.Terminal {
		return nativeProgressPresentation(o.Facts)
	}
	if o.Publication == "committed" || o.Verdict == "committed" {
		return "closed_result_available", "Native confirmed execution closure and accepted result publication.", "collect_result"
	}
	return "closed", "Native confirmed execution closure. Publication and outcome remain separate facts.", "get_task_status"
}

func deliveryPresentation(delivery domain.DeliveryState) (string, string, string) {
	switch delivery {
	case domain.Prepared:
		return "prepared", "Prepared; no admission has been sent.", "dispatch_task"
	case domain.ExpiredUnsent:
		return "expired_unsent", "Preparation expired before sending.", "prepare_dispatch"
	case domain.PossibleSend, domain.Resolved:
		return "admission_unconfirmed", "A send may have occurred; Native admission is not confirmed by this response.", "resolve_operation"
	}
	return "", "", ""
}

func nativeAttentionPresentation(f *domain.NativeTaskFacts) (string, string, string) {
	if f != nil {
		if f.Attention != nil {
			if f.Attention.Code == "clarification_waiting" && f.Interaction != nil && !f.Interaction.Closed && len(f.Interaction.PendingRequests) > 0 {
				return "waiting_for_input", "Native reported a pending clarification request; its deadline and reply capability are in the dated facts.", f.Attention.NextAction
			}
			return "attention_required", "Native reported attention is required: " + f.Attention.Code + ".", f.Attention.NextAction
		}
		if f.FailureCode != "" {
			return "task_failed", "Native reported task failure: " + f.FailureCode + ".", "get_task_status"
		}
	}
	return "", "", ""
}

func nativeProgressPresentation(f *domain.NativeTaskFacts) (string, string, string) {
	if f == nil {
		return "", "", ""
	}
	if f.Closure.State == "closed" {
		if f.Publication == "committed" {
			return "closed_result_available", "Native confirmed canonical execution closure and accepted result publication.", "collect_result"
		}
		return "closed", "Native confirmed canonical execution closure; publication remains " + f.Publication + ".", "get_task_status"
	}
	if f.Interaction != nil && !f.Interaction.Closed && len(f.Interaction.PendingRequests) > 0 {
		return "waiting_for_input", "Native reported an open pending interaction request. Deadline and reply capability remain separate facts.", "reply_to_task"
	}
	for _, stop := range f.Stops {
		if stop.Request != nil {
			return "stop_requested", "Native recorded stop intent. Request acceptance and supervisor stop observations do not prove canonical execution closure.", "get_task_status"
		}
	}
	if f.Queue != nil {
		if !f.Queue.Matched {
			return "queue_unmatched", "The dated Native queue observation did not match the canonical task. Admission is unchanged and provider liveness remains undetermined.", "get_task_status"
		}
		return "queue_" + f.Queue.State, "Native queue state was observed as " + f.Queue.State + ". Provider liveness remains " + f.Provider.Liveness + "; a queue observation is not execution closure.", "get_task_status"
	}
	return "", "", ""
}

func (o Operation) responseAuthority(ctx context.Context, a *Adapter, actor domain.Actor) error {
	if o.invalidEvidence {
		return domain.Reject(domain.EvidenceInvalid)
	}
	if o.correlation == nil {
		return domain.Reject(domain.EvidenceInvalid)
	}
	return a.options.Registry.CheckOperationAuthority(ctx, actor, *o.correlation, o.responseScope)
}

func (p OperationPage) responseAuthority(ctx context.Context, a *Adapter, actor domain.Actor) error {
	for _, o := range p.Operations {
		if err := o.responseAuthority(ctx, a, actor); err != nil {
			return err
		}
	}
	return nil
}

func (o Operation) lastObservation() *Operation {
	if o.correlation == nil || o.Observation == nil {
		return nil
	}
	observation := *o.Observation
	observation.Stale = true
	o.Observation = &observation
	return &o
}

type historicalObservation interface{ lastObservation() *Operation }

type (
	retainedOperationInput interface{ retainedOperationID() string }
	retainedMessageInput   interface{ retainedMessageID() string }
)

func checkedOperationID(id string) string {
	if domain.Token(id) != nil {
		return ""
	}
	return id
}
func (i OperationInput) retainedOperationID() string { return checkedOperationID(i.OperationID) }
func (i CancelInput) retainedOperationID() string    { return checkedOperationID(i.OperationID) }
func (i RangeInput) retainedOperationID() string     { return checkedOperationID(i.OperationID) }
func (i ReplyInput) retainedOperationID() string     { return checkedOperationID(i.OperationID) }
func (i SteerInput) retainedOperationID() string     { return checkedOperationID(i.OperationID) }
func (i ReplyInput) retainedMessageID() string {
	if domain.TaskID(i.MessageID).Validate() != nil {
		return ""
	}
	return i.MessageID
}

func (i SteerInput) retainedMessageID() string {
	if domain.TaskID(i.MessageID).Validate() != nil {
		return ""
	}
	return i.MessageID
}

func (e *ToolError) responseAuthority(ctx context.Context, a *Adapter, actor domain.Actor) error {
	if e.LastObservation != nil {
		if err := e.LastObservation.responseAuthority(ctx, a, actor); err != nil {
			return err
		}
	}
	if e.NativeObservation != nil {
		return e.NativeObservation.responseAuthority(ctx, a, actor)
	}
	return nil
}

func (i RangeInput) responseAuthority(ctx context.Context, a *Adapter, actor domain.Actor) error {
	return a.options.Registry.CheckOperationAccess(ctx, actor, domain.OperationID(i.OperationID), domain.TaskRead)
}

func (i CancelInput) responseAuthority(ctx context.Context, a *Adapter, actor domain.Actor) error {
	return a.options.Registry.CheckOperationAccess(ctx, actor, domain.OperationID(i.OperationID), domain.TaskCancel)
}
