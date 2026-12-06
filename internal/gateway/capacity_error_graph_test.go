package gateway

import (
	"errors"
	"fmt"
	"testing"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
)

type capacityAsJoinError struct{ cause error }

func (e capacityAsJoinError) Error() string   { return "uncertain capacity fixture" }
func (e capacityAsJoinError) Unwrap() []error { return []error{e.cause} }
func (capacityAsJoinError) As(any) bool       { return false }

func TestSoleCapacityCannotTraverseCustomAsJoin(t *testing.T) {
	leaf := domain.RejectRoutingCapacity("routing_ordinary_permits_full")
	for _, tc := range []struct {
		name    string
		err     error
		allowed bool
	}{
		{"leaf", leaf, true},
		{"ordinary join one", errors.Join(leaf), true},
		{"custom As join one", capacityAsJoinError{leaf}, false},
		{"custom As under join one", errors.Join(capacityAsJoinError{leaf}), false},
		{"repeated equal", errors.Join(leaf, leaf), false},
		{"ordinary wrapper", fmt.Errorf("fixture: %w", leaf), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := SoleError(tc.err); errors.Is(got, leaf) != tc.allowed {
				t.Fatal("uncertain error graph acquired a sole capacity observation")
			}
			if ResourceDeniedObservation(tc.err) != tc.allowed {
				t.Fatal("uncertain capacity graph acquired resource-denied evidence")
			}
		})
	}
}
