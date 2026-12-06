package registry

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
	"github.com/hishamkaram/delegation-layer-gateway/internal/routing"
)

func TestRoutingCapacityNamesObservedSQLiteCheckInDecisionOrder(t *testing.T) {
	for _, tc := range []struct {
		reason            string
		count             int
		stored, requested protocol.Operation
		otherDevice       bool
	}{
		{"routing_ordinary_permits_full", routing.MaxOrdinaryPermits, protocol.ContextInspect, protocol.ContextInspect, false},
		{"routing_protected_permits_full", routing.MaxProtectedPermits, protocol.Cancel, protocol.Cancel, true},
		{"routing_ordinary_scans_full", routing.MaxOrdinaryScans, protocol.Status, protocol.Status, true},
		{"routing_protected_scans_full", routing.MaxProtectedScans, protocol.Cancel, protocol.Cancel, true},
		{"routing_device_scans_full", routing.MaxDeviceScans, protocol.Status, protocol.Status, false},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			f := newFixture(t)
			seedCapacityPermits(t, f, tc.count, tc.stored, tc.otherDevice)
			var err error
			r := routingRequest(t, f, tc.requested, tc.count+1)
			_, err = transaction(t.Context(), f.store, func(tx *sql.Tx) (struct{}, error) {
				return struct{}{}, checkRoutingCapacity(t.Context(), tx, r)
			})
			var policy *domain.Error
			if !errors.As(err, &policy) || policy.Code != domain.ResourceLimit || policy.RoutingCapacityReason() != tc.reason {
				t.Fatalf("routing owner lost observed bound: %v", err)
			}
			var retained int
			requireOK(t, f.store.db.QueryRowContext(context.WithoutCancel(t.Context()), "SELECT COUNT(*) FROM routing_permits").Scan(&retained))
			if retained != tc.count {
				t.Fatal("diagnostic refusal mutated durable permit custody")
			}
		})
	}
}

// Isolate count decisions with real durable rows; this does not claim each
// counterstate can pass every earlier readiness/device guard simultaneously.
func seedCapacityPermits(t *testing.T, f *fixture, count int, operation protocol.Operation, otherDevice bool) {
	t.Helper()
	_, err := transaction(t.Context(), f.store, func(tx *sql.Tx) (struct{}, error) {
		for i := range count {
			r := routingRequest(t, f, operation, i+1)
			if otherDevice {
				r.Credential.Device = domain.DeviceID(fmt.Sprintf("other-%d", i))
			}
			if err := insertRoutingPermit(t.Context(), tx, r); err != nil {
				return struct{}{}, err
			}
		}
		return struct{}{}, nil
	})
	requireOK(t, err)
}
