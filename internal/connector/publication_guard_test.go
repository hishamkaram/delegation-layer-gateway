package connector

import (
	"context"
	"testing"
	"time"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

type publicationCapture struct {
	control
	reply  protocol.Reply
	during func()
}

func (c *publicationCapture) ReplyControl(_ context.Context, reply protocol.Reply, _ protocol.ControlCompletion) error {
	if c.during != nil {
		c.during()
	}
	c.reply = reply
	return nil
}

func prepareNativeCatalogPublication(t *testing.T) (*fixture, *workspaceTestStore, protocol.Reply, *publicationGuard) {
	t.Helper()
	f, store := nativeReadFixture(t)
	native := domain.NativeCatalogRead{NativeAppNativeReadResponse: domain.NativeAppNativeReadResponse{Version: 1, Operation: "context", ObservedAt: time.Now().UTC().Format(time.RFC3339Nano), RootToken: f.config.Projects[0].RootToken, Context: &domain.NativeTaskdirConnectorContextObservation{ContractVersion: 1, RootToken: f.config.Projects[0].RootToken}}}
	f.state.NativeReply = encoded(t, struct {
		SchemaVersion int                      `json:"schema_version"`
		Command       string                   `json:"command"`
		Read          domain.NativeCatalogRead `json:"native_read"`
	}{1, "native-read", native})
	f.writeState()
	query := protocol.NativeCatalogQuery{Operation: "context", Request: domain.NativeCatalogRequest{Version: 1, Cwd: "/exact/requested/path"}}
	command := protocol.Command{Operation: protocol.NativeCatalogReadOp, Root: protocol.WireContextGuard(f.config.Projects[0].RootToken), Body: encoded(t, query)}
	var guard *publicationGuard
	reply := f.adapter.execute(t.Context(), command, acceptance{generation: f.adapter.Generation(), wireVersion: protocol.WireVersion3, retainPublication: func(value *publicationGuard) { guard = value }})
	if reply.Error != nil || guard == nil {
		t.Fatal("fixture did not finish and retain its output guard", reply.Error)
	}
	return f, store, reply, guard
}

func TestPublicationRejectsPolicyChangeBetweenJoinedControlAndTransportHandoff(t *testing.T) {
	_, store, reply, guard := prepareNativeCatalogPublication(t)
	store.mu.Lock()
	store.state.Access = domain.AccessPolicy{Mode: domain.AccessWorkspaces, Revision: 4}
	store.mu.Unlock()
	capture := &publicationCapture{}
	if err := publishControlReply(t.Context(), capture, reply, protocol.ControlCompletion{}, guard); err != nil {
		t.Fatal(err)
	}
	if len(capture.reply.Body) != 0 || capture.reply.Error == nil || capture.reply.Error.Code != "context_mismatch" || capture.reply.Error.ReasonCode != "access_revision_changed" {
		t.Fatal("old access policy released data after the CLI joined")
	}
}

func TestPublicationRetainsPolicyAndConfigurationOwnersThroughTransportHandoff(t *testing.T) {
	f, store, reply, guard := prepareNativeCatalogPublication(t)
	capture := &publicationCapture{during: func() {
		if store.mu.TryLock() {
			store.mu.Unlock()
			t.Error("profile lease was released before the output handoff")
		}
		if f.adapter.mu.TryLock() {
			f.adapter.mu.Unlock()
			t.Error("config owner could change during the output handoff")
		}
	}}
	if err := publishControlReply(t.Context(), capture, reply, protocol.ControlCompletion{}, guard); err != nil {
		t.Fatal(err)
	}
	if capture.reply.Error != nil || len(capture.reply.Body) == 0 {
		t.Fatal("unchanged policy withheld its authorized output")
	}
	if !store.mu.TryLock() {
		t.Fatal("profile lease leaked after handoff")
	}
	store.mu.Unlock()
	if !f.adapter.mu.TryLock() {
		t.Fatal("configuration read lease leaked after handoff")
	}
	f.adapter.mu.Unlock()
}
