package transport

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

func v3ReadClient(t *testing.T, forcedClose bool) (*fixture, *Client) {
	t.Helper()
	f := newVersionFixture(t, Settings{WriteTimeout: 10 * time.Second}, true)
	// The fixture has no sessions/requests yet; configure its immutable server
	// offer before the first handshake rather than changing a live generation.
	f.hub.config.EnableWireV3 = true
	config := f.config()
	config.WireVersion = protocol.WireVersion3
	config.Capabilities = protocol.CapabilityReport{}
	access := domain.AccessPolicy{Mode: domain.AccessUnrestricted, Revision: 1}
	config.CapabilitiesV2 = &protocol.CapabilityReportV2{ObservedAt: f.clock.now(), Access: &access}
	client, err := Dial(t.Context(), config, f.http, f.clock.now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := client.Close(); closeErr != nil {
			if forcedClose && errors.Is(closeErr, ErrOffline) {
				t.Log("forced peer shutdown retained an offline close diagnostic")
			} else {
				t.Error(closeErr)
			}
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err = f.hub.WaitReady(ctx, "device-one"); err != nil {
		t.Fatal(err)
	}
	return f, client
}

func largeNativeHistory(t *testing.T) (protocol.NativeTaskQuery, protocol.NativeTaskPage, []byte) {
	t.Helper()
	query := protocol.NativeTaskQuery{Operation: "list", Limit: 200}
	rows := make([]domain.NativeTaskreadHistoryEntry, 200)
	for i := range rows {
		rows[i] = domain.NativeTaskreadHistoryEntry{TaskID: fmt.Sprintf("%032x", i+1), Provider: "native-provider", Model: strings.Repeat(`<>&"`, 4000), CwdBase64: "L3RtcC//"}
	}
	page := protocol.NativeTaskPage{Read: domain.NativeTaskRead{Version: 1, Operation: "list", RootToken: protocol.WireContextGuard("root"), History: &domain.NativeTaskreadHistoryPage{Entries: rows, EOF: true, Complete: true, Progress: domain.NativeTaskreadHistoryProgress{Indexed: 200, Observed: 200}}}, ObservedAt: time.Now().UTC()}
	body, err := protocol.EncodeReplyBody(page, protocol.WireVersion3, protocol.NativeTaskReadOp)
	if err != nil || len(body) < protocol.MaxReadResponseBytes-(256<<10) {
		t.Fatal("fixture did not reach near4MiB Native metadata size", err)
	}
	return query, page, body
}

func requestLargeRead(t *testing.T, f *fixture, client *Client, query protocol.NativeTaskQuery) (*Reservation, *Received) {
	t.Helper()
	frame := protocol.Frame{Version: protocol.WireVersion3, Type: protocol.Request, TTLMillis: 30000, Payload: payload(t, protocol.Command{Operation: protocol.NativeTaskReadOp, Root: protocol.WireContextGuard("root"), Body: payload(t, query)})}
	reservation, err := f.hub.Reserve(t.Context(), "device-one", frame)
	if err != nil {
		t.Fatal(err)
	}
	if err = reservation.Publish(t.Context(), allowed); err != nil {
		t.Fatal(err)
	}
	received, err := client.Receive(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = received.Claim(t.Context()); err != nil {
		t.Fatal(err)
	}
	return reservation, received
}

func TestV3RealWSSPreservesNearFourMiBNativeMetadataAndReleasesBuffers(t *testing.T) {
	f, client := v3ReadClient(t, false)
	server := gatewaySession(t, f)
	query, want, body := largeNativeHistory(t)
	reservation, received := requestLargeRead(t, f, client, query)
	if err := received.Reply(t.Context(), protocol.Reply{Operation: protocol.NativeTaskReadOp, Body: body}); err != nil {
		t.Fatal(err)
	}
	frame, err := reservation.Await(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var reply protocol.Reply
	if protocol.DecodeStrict(frame.Payload, &reply, protocol.ResponsePayloadLimit(protocol.WireVersion3)) != nil {
		t.Fatal("wire reply rejected")
	}
	var got protocol.NativeTaskPage
	if protocol.DecodeReplyBody(reply.Body, &got, protocol.WireVersion3, protocol.NativeTaskReadOp) != nil || got.ValidateFor(query, want.Read.RootToken) != nil {
		t.Fatal("large typed page failed after realTLS/WSS")
	}
	if len(got.Read.History.Entries) != 200 || !got.Read.History.EOF || got.Read.History.Entries[199].Model != want.Read.History.Entries[199].Model || got.Read.History.Entries[0].CwdBase64 != "L3RtcC//" {
		t.Fatal("large metadata was cut, HTML-expanded or lost byte paths")
	}
	if observed := reservation.TransferSnapshot(); !observed.ResponseKnown || observed.EncodedResponseFrameBytes <= 3<<20 {
		t.Fatal("large response did not traverse transport")
	}
	if err = client.Close(); err != nil {
		t.Fatal(err)
	}
	waitSessionJoined(t, server)
	assertReceiveBudget(t, &f.hub.budget, 0)
}

func TestV3ReceivePressureClosesWithoutReplayOrUnaccountedAllocation(t *testing.T) {
	f, client := v3ReadClient(t, true)
	server := gatewaySession(t, f)
	query, _, body := largeNativeHistory(t)
	reservation, received := requestLargeRead(t, f, client, query)
	identity := reservation.Frame()
	if !f.hub.budget.acquireReceive(ReceiveBufferBytesV3) {
		t.Fatal("pressure fixture unavailable")
	}
	defer f.hub.budget.releaseReceive(ReceiveBufferBytesV3)
	// A completed local write is permitted even if the peer cannot allocate its
	// incoming buffer. Await remains the separate response observation boundary.
	replyErr := received.Reply(t.Context(), protocol.Reply{Operation: protocol.NativeTaskReadOp, Body: body})
	if replyErr != nil && !errors.Is(replyErr, ErrOffline) && !errors.Is(replyErr, ErrExpired) {
		t.Fatal(replyErr)
	}
	_, err := reservation.Await(t.Context())
	if !errors.Is(err, ErrCapacity) && !errors.Is(err, ErrOffline) {
		t.Fatal("ingress pressure became successful/absent state", err)
	}
	waitSessionJoined(t, server)
	if reservation.Frame() != identity {
		t.Fatal("pressure changed possible-send identity")
	}
	server.mu.Lock()
	sequence := server.sequence
	server.mu.Unlock()
	if sequence != 1 {
		t.Fatal("capacity failure replayed the request")
	}
	assertReceiveBudget(t, &f.hub.budget, ReceiveBufferBytesV3)
}

func TestV3PartialFrameCancellationJoinsChargedReceiveBuffer(t *testing.T) {
	f, client := v3ReadClient(t, true)
	server := gatewaySession(t, f)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	writer, err := client.session.conn.Writer(ctx, websocket.MessageText)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if writerCloseErr := writer.Close(); writerCloseErr != nil {
			t.Log("partial frame writer joined after forced connection closure")
		}
	})
	if _, err = writer.Write([]byte(strings.Repeat(" ", 128<<10))); err != nil {
		t.Fatal(err)
	}
	waitReceiveBudget(t, &f.hub.budget)
	server.stop(fail(ErrOffline, context.Canceled))
	closeErr := writer.Close()
	if closeErr != nil {
		if ctx.Err() != nil {
			t.Fatal("partial-frame cleanup exceeded its bounded context")
		}
		t.Log("partial frame writer observed forced connection closure")
	}
	waitSessionJoined(t, server)
	assertReceiveBudget(t, &f.hub.budget, 0)
}

func assertReceiveBudget(t *testing.T, b *budget, want int) {
	t.Helper()
	b.mu.Lock()
	actual := b.receiving
	b.mu.Unlock()
	if actual != want {
		t.Fatal("receive capacity leaked", actual, want)
	}
}

func waitReceiveBudget(t *testing.T, b *budget) {
	t.Helper()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		b.mu.Lock()
		actual := b.receiving
		b.mu.Unlock()
		if actual > 0 {
			return
		}
		select {
		case <-deadline.C:
			t.Fatal("partial frame never reached its receive owner")
		case <-tick.C:
		}
	}
}
