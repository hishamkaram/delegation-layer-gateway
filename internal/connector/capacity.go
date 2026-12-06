package connector

import (
	"errors"

	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

// capacityError is an owner-observed refusal, not an operational error wrapper.
// A private storage cause retains errors.Is identity without exposing its text.
type capacityError struct {
	reason string
	cause  error
}

func (e *capacityError) Error() string { return ErrCapacity.Error() }
func (e *capacityError) Is(other error) bool {
	if e == nil {
		return false
	}
	return other == ErrCapacity || e.sizeLimit() && other == protocol.ErrTooLarge || e.cause != nil && errors.Is(e.cause, other)
}

func (e *capacityError) sizeLimit() bool {
	return e.reason == "connector_stdout_too_large" || e.reason == "connector_stderr_too_large" || e.reason == "connector_reply_too_large"
}
func capacity(reason string) error { return &capacityError{reason: reason} }
func temporaryStorage(cause error) error {
	return &capacityError{reason: "connector_temporary_storage_unavailable", cause: cause}
}

// soleCapacityCause recognizes only transparent Join1. Agreement of several
// causes, ordinary wrappers and custom As cannot establish a sole refusal.
func soleCapacityCause(err error) error {
	for {
		if _, uncertain := err.(interface{ As(any) bool }); uncertain {
			return nil
		}
		if joined, ok := err.(interface{ Unwrap() []error }); ok {
			causes := joined.Unwrap()
			if len(causes) != 1 {
				return nil
			}
			err = causes[0]
			continue
		}
		_, wrapped := err.(interface{ Unwrap() error })
		_, customAs := err.(interface{ As(any) bool })
		if wrapped || customAs {
			return nil
		}
		return err
	}
}

func capacityFailure(err error) *protocol.Failure {
	cause := soleCapacityCause(err)
	if !errors.Is(cause, ErrCapacity) {
		return nil
	}
	f := &protocol.Failure{Code: "resource_limit", Component: "connector", Stage: "capacity", ReasonCode: "capacity_unattributed", Retryable: true, NextAction: "retry_later"}
	var detail *capacityError
	if !errors.As(cause, &detail) || detail == nil {
		return f
	}
	switch detail.reason {
	case "connector_ordinary_controls_full", "connector_protected_controls_full", "connector_admission_controls_full", "connector_scan_controls_full", "connector_resolution_controls_full", "connector_active_controls_full":
		f.Stage = "native-control"
	case "connector_ordinary_intake_queue_full", "connector_protected_intake_queue_full", "connector_intake_closing":
		f.Stage = "intake"
	case "connector_stdout_too_large", "connector_stderr_too_large", "connector_reply_too_large":
		f.Stage, f.Retryable, f.NextAction = "response", false, "inspect_response_limit"
	case "connector_temporary_storage_unavailable":
		f.Stage, f.NextAction = "temporary-storage", "inspect_local_storage"
	default:
		return f
	}
	f.ReasonCode = detail.reason
	return f
}
