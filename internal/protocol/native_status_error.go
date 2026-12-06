package protocol

import "github.com/hishamkaram/delegation-layer-gateway/internal/domain"

// NativeStatusErrorContext carries independently accepted Native evidence from
// a failed refresh. It is not a successful current observation or task authority.
type NativeStatusErrorContext struct {
	Root          string                 `json:"root"`
	TaskID        string                 `json:"task_id"`
	SpecSHA256    string                 `json:"spec_sha256"`
	RefreshFailed bool                   `json:"refresh_failed"`
	Facts         domain.NativeTaskFacts `json:"facts"`
}

func (o NativeStatusErrorContext) Validate() error {
	return o.ValidateFor(o.Root, o.TaskID, o.SpecSHA256)
}

// ValidateFor binds the retained facts to the caller's authorized status
// selector. A root-only consumer additionally requires query.operation=status.
func (o NativeStatusErrorContext) ValidateFor(root, task, spec string) error {
	if !o.RefreshFailed || !guardToken(o.Root) || !lowerHex(o.TaskID, 32) || !lowerHex(o.SpecSHA256, 64) || o.Root != root || o.TaskID != task || spec != "" && o.SpecSHA256 != spec {
		return ErrInvalid
	}
	if o.Facts.ValidateFor(o.TaskID, o.SpecSHA256) != nil || o.validateAcceptedOutcome() != nil {
		return ErrInvalid
	}
	return nil
}

func (o NativeStatusErrorContext) validateAcceptedOutcome() error {
	outcome := o.Facts.Outcome
	if outcome == nil || !oneOf(outcome.Verdict, "committed", "rejected") || !lowerHex(outcome.RootID, 32) || !lowerHex(outcome.MetaSHA256, 64) || !lowerHex(outcome.EvidenceSHA256, 64) || o.Facts.EvidenceSHA256 != outcome.EvidenceSHA256 {
		return ErrInvalid
	}
	if outcome.Verdict == "committed" && (outcome.Payload.Basename != "result.txt" || (Descriptor{SHA256: outcome.Payload.SHA256, Length: outcome.Payload.Length}).Validate() != nil) {
		return ErrInvalid
	}
	return nil
}
