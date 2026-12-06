package mcpadapter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

func responseUsed(b *responseByteBudget) int64 { b.mu.Lock(); defer b.mu.Unlock(); return b.used }

func TestResponseBudgetKeepsControlHeadroomAndRejectsLatePublish(t *testing.T) {
	b := newResponseBudget(1000)
	large, err := b.scope(1000, false)
	check(t, err)
	check(t, large.reserve(b.ordinaryLimit-responseUsed(b), false))
	control, err := b.scope(6*maxRequestBodyBytes+responseFramingMargin+1000, true)
	check(t, err)
	check(t, control.reserve(12*protocol.MaxProtectedFrameBytes, true))
	if err = large.reserve(1, false); err == nil {
		t.Fatal("ordinary output consumed protected response headroom")
	}
	large.close()
	control.close()
	if responseUsed(b) != 0 {
		t.Fatal("response charges leaked after request completion")
	}
	if err = large.reserve(1, true); err == nil {
		t.Fatal("a closed HTTP request published new output")
	}
	large.close()
	if responseUsed(b) != 0 {
		t.Fatal("duplicate close released another request's charge")
	}
}

func TestResponseCapacityRetainsIdentityAndAllowsBoundedCancellation(t *testing.T) {
	f := newFixture(t, 1)
	session := f.session(t, "alice")
	p := decodeResult[Prepared](t, f.call(t, session, "prepare_dispatch", args(t, prepareFixture("literal brief"))))
	if p.Error != nil || p.Data == nil {
		t.Fatal("preparation failed")
	}
	hold, err := f.adapter.responseBudget.scope(0, false)
	check(t, err)
	t.Cleanup(hold.close)
	// This case targets publication capacity after HTTP initial admission. Initial
	// capacity refusal is protected separately by the real HTTP pressure test.
	f.adapter.options.Operations = &resultPressureOperations{Operations: f.service, budget: f.adapter.responseBudget, hold: hold}
	input := args(t, OperationInput{OperationID: p.Data.OperationID})
	r := decodeResult[Operation](t, f.call(t, session, "get_task_status", input))
	assertResponseCapacityFailure(t, r, p.Data.OperationID)
	c := decodeResult[Cancellation](t, f.call(t, session, "cancel_task", args(t, CancelInput{OperationID: p.Data.OperationID, CancellationID: strings.Repeat("a", 32)})))
	if c.Error != nil || c.Data == nil || !c.Data.DefinitelyUnsent {
		t.Fatal("large ordinary output pressure blocked bounded cancellation")
	}
	if len(f.link.commands) != 0 {
		t.Fatal("response capacity tests launched Native task work")
	}
	hold.close()
	r = decodeResult[Operation](t, f.call(t, session, "get_task_status", input))
	if r.Error != nil || r.Data == nil {
		t.Fatal("response capacity did not recover after release")
	}
	t.Logf("immutable_discovery_charge_bytes=%d ordinary_payload_ceiling_bytes=%d aggregate_bytes=%d", f.adapter.discoveryCharge, f.adapter.responseBudget.ordinaryLimit, maxResponseCharge)
}

type resultPressureOperations struct {
	Operations
	budget *responseByteBudget
	hold   *responseScope
	once   sync.Once
}

func (o *resultPressureOperations) Status(ctx context.Context, actor domain.Actor, id domain.OperationID) (domain.OperationView, error) {
	value, err := o.Operations.Status(ctx, actor, id)
	var pressureErr error
	o.once.Do(func() { pressureErr = o.hold.reserve(o.budget.ordinaryLimit-responseUsed(o.budget), false) })
	return value, errors.Join(err, pressureErr)
}

func TestInitialResponseCapacityFailsBeforeSDKWithoutEchoingID(t *testing.T) {
	f := newFixture(t, 0)
	hold, err := f.adapter.responseBudget.scope(maxResponseCharge, true)
	check(t, err)
	t.Cleanup(hold.close)
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, f.server.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":"unparsed-private-id","method":"tools/list"}`))
	check(t, err)
	request.Header.Set("Authorization", "Bearer alice")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	response, err := f.server.Client().Do(request)
	check(t, err)
	defer func() { check(t, response.Body.Close()) }()
	data, err := io.ReadAll(response.Body)
	check(t, err)
	if response.StatusCode != http.StatusTooManyRequests || strings.Contains(string(data), "unparsed-private-id") {
		t.Fatal("initial capacity did not refuse before SDK parsing")
	}
}

type responseWriteGate struct {
	armed                  atomic.Bool
	claimed                atomic.Bool
	entered, release, done chan struct{}
	once                   sync.Once
	bytes                  atomic.Int64
	toolFailure            *ToolError
	discoveryTools         atomic.Int64
}
type heldResponseWriter struct {
	http.ResponseWriter
	gate *responseWriteGate
}

func (w heldResponseWriter) Write(data []byte) (int, error) {
	w.gate.bytes.Store(int64(len(data)))
	var response struct {
		Result struct {
			Tools             []json.RawMessage `json:"tools"`
			StructuredContent struct {
				Error *ToolError `json:"error"`
			} `json:"structuredContent"`
		} `json:"result"`
	}
	if json.Unmarshal(data, &response) == nil {
		w.gate.toolFailure = response.Result.StructuredContent.Error
		w.gate.discoveryTools.Store(int64(len(response.Result.Tools)))
	}
	w.gate.once.Do(func() { close(w.gate.entered) })
	<-w.gate.release
	return w.ResponseWriter.Write(data)
}

func (g *responseWriteGate) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if g.armed.Load() && g.claimed.CompareAndSwap(false, true) {
			defer close(g.done)
			next.ServeHTTP(heldResponseWriter{ResponseWriter: w, gate: g}, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func TestResponseLeaseSurvivesActualHTTPWriteAndCancellationUntilSDKJoin(t *testing.T) {
	gate := &responseWriteGate{entered: make(chan struct{}), release: make(chan struct{}), done: make(chan struct{})}
	backend := &nativeReadBackend{}
	f := newHTTPFixture(t, 0, nil, func(o *Options) { o.Workspaces = backend; o.Timeout = 120 * time.Second }, gate.wrap)
	device := ownedFilesystemDevice(t, f)
	backend.task = func(q protocol.NativeTaskQuery) protocol.NativeTaskPage {
		entries := make([]domain.NativeTaskreadHistoryEntry, 40)
		for i := range entries {
			entries[i] = domain.NativeTaskreadHistoryEntry{TaskID: fmt.Sprintf("%032x", i+1), Provider: "codex:exec", Model: strings.Repeat("<>&", 33000) + `"literal"`}
		}
		history := &domain.NativeTaskreadHistoryPage{Entries: entries, EOF: true, Complete: true, Progress: domain.NativeTaskreadHistoryProgress{Indexed: 40, Observed: 40}}
		return protocol.NativeTaskPage{Read: domain.NativeTaskRead{Version: 1, Operation: "list", RootToken: protocol.WireContextGuard("root"), History: history}, ObservedAt: f.clock.now()}
	}
	session := f.session(t, "read")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	returned := make(chan struct{})
	var callErr error
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(gate.release) }) }
	t.Cleanup(release)
	gate.armed.Store(true)
	arguments := json.RawMessage(args(t, NativeHistoryInput{DeviceID: string(device), Limit: 40}))
	go func() {
		_, callErr = session.CallTool(ctx, &mcp.CallToolParams{Name: "list_native_tasks", Arguments: arguments})
		close(returned)
	}()
	t.Cleanup(func() {
		cancel()
		release()
		select {
		case <-returned:
		case <-time.After(60 * time.Second):
			t.Error("MCP call did not join")
		}
	})
	select {
	case <-gate.entered:
	case <-time.After(60 * time.Second):
		t.Fatal("MCP SDK did not reach held HTTP response write")
	}
	if responseUsed(f.adapter.responseBudget) < 12*(3<<20) {
		t.Fatalf("large SDK output had no aggregate byte lease: used=%d wire=%d queries=%d failure=%+v", responseUsed(f.adapter.responseBudget), gate.bytes.Load(), len(backend.taskQueries), gate.toolFailure)
	}
	cancel()
	if responseUsed(f.adapter.responseBudget) < 12*(3<<20) {
		t.Fatal("HTTP cancellation released a still-serializing response")
	}
	release()
	select {
	case <-gate.done:
	case <-time.After(60 * time.Second):
		t.Fatal("SDK stateless handler did not join")
	}
	if responseUsed(f.adapter.responseBudget) != 0 {
		t.Fatal("joined HTTP response leaked its byte lease")
	}
	select {
	case <-returned:
		if callErr == nil {
			t.Fatal("canceled MCP call reported success")
		}
	case <-time.After(60 * time.Second):
		t.Fatal("canceled MCP client call did not join")
	}
}

func assertResponseCapacityFailure(t *testing.T, r Envelope[Operation], operation string) {
	t.Helper()
	if r.Data != nil || r.Error == nil || r.Error.Code != "resource_limit" || r.Error.Component != "gateway" || r.Error.Stage != "response" || r.Error.ReasonCode != "gateway_response_budget_busy" || !r.Error.Retryable || r.Error.NextAction != "retry_same_request" || r.Error.OperationID != operation || r.Error.LastObservation != nil {
		t.Fatalf("capacity refusal lost identity or invented Native failure: %+v", r)
	}
}

func TestHTTPFramingLeaseCoversLargeRPCIDAndImmutableDiscovery(t *testing.T) {
	gate := &responseWriteGate{entered: make(chan struct{}), release: make(chan struct{}), done: make(chan struct{})}
	f := newHTTPFixture(t, 0, nil, nil, gate.wrap)
	body := `{"jsonrpc":"2.0","id":"` + strings.Repeat("<", 128<<10) + `","method":"tools/list"}`
	ctx, cancel := context.WithCancel(t.Context())
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, f.server.URL+"/mcp", strings.NewReader(body))
	check(t, err)
	request.Header.Set("Authorization", "Bearer alice")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	request.Header.Set("MCP-Protocol-Version", "2025-11-25")
	request.Header.Set("Mcp-Method", "tools/list")
	gate.armed.Store(true)
	returned := make(chan error, 1)
	go func() {
		response, callErr := f.server.Client().Do(request)
		if callErr == nil {
			_, readErr := io.Copy(io.Discard, response.Body)
			callErr = errors.Join(readErr, response.Body.Close())
		}
		returned <- callErr
	}()
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(gate.release) }) }
	t.Cleanup(func() {
		release()
		cancel()
		select {
		case <-returned:
		case <-time.After(60 * time.Second):
			t.Error("raw MCP HTTP request did not join")
		}
	})
	select {
	case <-gate.entered:
	case <-time.After(60 * time.Second):
		t.Fatal("SDK did not write discovery response")
	}
	charged := responseUsed(f.adapter.responseBudget)
	if charged < gate.bytes.Load() || gate.discoveryTools.Load() != int64(len(f.adapter.registeredTools)) {
		t.Fatalf("actual SDK discovery response exceeded framing lease or did not return registered tools: response=%d charged=%d", gate.bytes.Load(), charged)
	}
	release()
	select {
	case <-gate.done:
	case <-time.After(60 * time.Second):
		t.Fatal("discovery HTTP handler did not join")
	}
	if responseUsed(f.adapter.responseBudget) != 0 {
		t.Fatal("discovery response lease leaked")
	}
	t.Logf("discovery_response_bytes=%d held_charge_bytes=%d immutable_discovery_charge_bytes=%d", gate.bytes.Load(), charged, f.adapter.discoveryCharge)
}
