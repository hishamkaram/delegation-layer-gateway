// Package transport owns bounded wire sessions, never Delegate task state.
package transport

import (
	"errors"
	"reflect"

	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

var (
	ErrNoSession = errors.New("device_offline_no_session")
	ErrNotReady  = errors.New("device_not_ready")
	ErrOffline   = errors.New("device_offline")
	ErrProtocol  = errors.New("protocol_error")
	ErrCapacity  = errors.New("resource_limit")
	ErrConflict  = errors.New("conflict")
	ErrExpired   = errors.New("expired")
	ErrForbidden = errors.New("forbidden")
)

// Error formats only a fixed classification; native details are caller-only.
type Error struct {
	kind  error
	cause error
}

func (e *Error) Error() string { return e.kind.Error() }
func (e *Error) Unwrap() []error {
	if e.cause == nil {
		return []error{e.kind}
	}
	return []error{e.kind, e.cause}
}
func fail(kind, errorCause error) error { return &Error{kind: kind, cause: errorCause} }

// NewError preserves a transport classification and a non-public cause.
func NewError(kind, cause error) error {
	for _, known := range []error{ErrNoSession, ErrNotReady, ErrOffline, ErrProtocol, ErrCapacity, ErrConflict, ErrExpired, ErrForbidden} {
		if errors.Is(kind, known) {
			return fail(known, cause)
		}
	}
	return fail(ErrProtocol, errors.Join(kind, cause))
}

// IsProtocolSizeError preserves the historical protocol-tagged size refusal.
// This exact owner wrapper has one size cause; arbitrary joins, ordinary
// wrappers and custom As uncertainty do not establish that fact.
func IsProtocolSizeError(err error) bool {
	for {
		if _, uncertain := err.(interface{ As(any) bool }); uncertain {
			return false
		}
		if reflect.TypeOf(err) == reflect.TypeFor[*Error]() {
			var tagged *Error
			if !errors.As(err, &tagged) || tagged == nil {
				return false
			}
			// These sentinel concrete types have no Is/As/Unwrap behavior:
			// errors.Is is exact identity after the checked owner/type guards.
			return reflect.TypeOf(tagged.kind) == reflect.TypeOf(ErrProtocol) &&
				reflect.TypeOf(tagged.cause) == reflect.TypeOf(protocol.ErrTooLarge) &&
				errors.Is(tagged.kind, ErrProtocol) && errors.Is(tagged.cause, protocol.ErrTooLarge)
		}
		joined, ok := err.(interface{ Unwrap() []error })
		if !ok {
			return false
		}
		causes := joined.Unwrap()
		if len(causes) != 1 {
			return false
		}
		err = causes[0]
	}
}
