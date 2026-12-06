package wirelink_test

import (
	"context"
	"errors"
	"testing"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/gateway"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
	"github.com/hishamkaram/delegation-layer-gateway/internal/transport"
	"github.com/hishamkaram/delegation-layer-gateway/internal/wirelink"
)

func TestActualTransportCapacityRetainsOwnerThroughWirelink(t *testing.T) {
	f := newBridgeFixture(t)
	command := protocol.Command{Operation: protocol.ContextInspect, Project: "project-one", Body: []byte(`{}`)}
	var held []gateway.Reservation
	t.Cleanup(func() {
		for _, r := range held {
			mustOK(t, r.Release(t.Context()))
		}
	})
	for range transport.QueueFrames - transport.ProtectedFrames {
		r, err := f.link.Reserve(t.Context(), "device-one", "operation-one", command)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, r)
	}
	_, err := f.link.Reserve(t.Context(), "device-one", "operation-one", command)
	var remote *gateway.RemoteError
	if !errors.As(err, &remote) || remote.Failure.Component != "gateway" || remote.Failure.Stage != "transport" || remote.Failure.ReasonCode != "transport_ordinary_jobs_full" || !remote.Failure.Retryable || remote.Failure.NextAction != "retry_later" {
		t.Fatalf("observed transport refusal lost through consumer: %v", err)
	}
	uncertain, err := wirelink.New(capacityAsOnlyHub{Hub: f.hub})
	mustOK(t, err)
	_, err = uncertain.Reserve(t.Context(), "device-one", "operation-one", command)
	if !errors.As(err, &remote) || remote.Failure.Code != "protocol_error" || remote.Failure.ReasonCode != "" || remote.Failure.Retryable {
		t.Fatal("custom As without an owner marker manufactured qualified capacity", err)
	}
}

type capacityAsOnlyHub struct{ wirelink.Hub }

func (h capacityAsOnlyHub) Reserve(ctx context.Context, device domain.DeviceID, frame protocol.Frame) (*transport.Reservation, error) {
	r, err := h.Hub.Reserve(ctx, device, frame)
	var leaf *transport.CapacityError
	if errors.As(err, &leaf) && leaf != nil {
		return r, capacityAsOnlyError{leaf: leaf}
	}
	return r, err
}

type capacityAsOnlyError struct{ leaf *transport.CapacityError }

func (capacityAsOnlyError) Error() string { return "uncertain capacity fixture" }
func (e capacityAsOnlyError) As(target any) bool {
	if leaf, ok := target.(**transport.CapacityError); ok {
		*leaf = e.leaf
		return true
	}
	return false
}
