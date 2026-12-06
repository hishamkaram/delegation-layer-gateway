package wirelink

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/hishamkaram/delegation-layer-gateway/internal/gateway"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
	"github.com/hishamkaram/delegation-layer-gateway/internal/transport"
)

func TestCapacityProjectionDoesNotCleanMixedOrWrappedFaults(t *testing.T) {
	for _, err := range []error{
		errors.Join(transport.ErrCapacity, errors.New("cleanup fixture")),
		errors.Join(transport.ErrCapacity, transport.ErrCapacity),
		fmt.Errorf("ordinary wrapper: %w", transport.ErrCapacity),
		errors.Join(transport.ErrProtocol, protocol.ErrTooLarge),
		errors.Join(transport.NewError(transport.ErrProtocol, protocol.ErrTooLarge), errors.New("third cause fixture")),
		fmt.Errorf("ordinary wrapper: %w", transport.NewError(transport.ErrProtocol, protocol.ErrTooLarge)),
	} {
		var remote *gateway.RemoteError
		if !errors.As(publicError(err), &remote) || remote.Failure.Code != "protocol_error" {
			t.Fatal("ambiguous transport fault became clean retryable occupancy")
		}
	}
	if !errors.Is(publicError(errors.Join(protocol.ErrTooLarge)), protocol.ErrTooLarge) {
		t.Fatal("sole permanent size identity changed")
	}
	var remote *gateway.RemoteError
	if !errors.As(publicError(errors.Join(protocol.ErrTooLarge, errors.New("cleanup fixture"))), &remote) || remote.Failure.Code != "protocol_error" {
		t.Fatal("mixed permanent size failure lost hard-fault routing")
	}
}

func TestUnrelatedLegacyTransportClassificationsRemainUnchanged(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code string
	}{
		{transport.NewError(transport.ErrExpired, context.DeadlineExceeded), "timeout"},
		{transport.NewError(transport.ErrOffline, context.Canceled), "device_offline"},
	} {
		var remote *gateway.RemoteError
		if !errors.As(publicError(tc.err), &remote) || remote.Failure.Code != tc.code || !remote.Failure.Retryable {
			t.Fatalf("unrelated legacy classification changed: %v", tc.err)
		}
	}
}

type pretendingSizeError struct{}

func (pretendingSizeError) Error() string        { return "pretend size fixture" }
func (pretendingSizeError) Is(target error) bool { return errors.Is(target, protocol.ErrTooLarge) }

type uncertainSizeJoinError struct{ cause error }

func (uncertainSizeJoinError) Error() string     { return "uncertain size fixture" }
func (e uncertainSizeJoinError) Unwrap() []error { return []error{e.cause} }
func (uncertainSizeJoinError) As(any) bool       { return false }

func TestLegacySizeExceptionRequiresExactOwnerAndSentinelIdentity(t *testing.T) {
	tagged := transport.NewError(transport.ErrProtocol, protocol.ErrTooLarge)
	for _, err := range []error{tagged, errors.Join(tagged)} {
		if !errors.Is(publicError(err), protocol.ErrTooLarge) {
			t.Fatal("known legacy size identity lost")
		}
	}
	for _, err := range []error{
		transport.NewError(transport.ErrProtocol, errors.New(protocol.ErrTooLarge.Error())),
		transport.NewError(transport.ErrProtocol, pretendingSizeError{}),
		transport.NewError(transport.ErrProtocol, fmt.Errorf("cause wrapper: %w", protocol.ErrTooLarge)),
		uncertainSizeJoinError{tagged},
		errors.Join(tagged, tagged),
	} {
		var remote *gateway.RemoteError
		if !errors.As(publicError(err), &remote) || remote.Failure.Code != "protocol_error" {
			t.Fatal("uncertain or same-text error acquired permanent size proof")
		}
	}
}
