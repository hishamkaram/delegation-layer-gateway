package mcpadapter

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type ordinaryInitialGate struct {
	responseWriteGate
	started chan struct{}
}

func newOrdinaryInitialGate() *ordinaryInitialGate {
	return &ordinaryInitialGate{responseWriteGate: responseWriteGate{entered: make(chan struct{}), release: make(chan struct{}), done: make(chan struct{})}, started: make(chan struct{})}
}

type initialPressureWriter struct {
	http.ResponseWriter
	gate   *ordinaryInitialGate
	status int
}

func (w *initialPressureWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *initialPressureWriter) Write(data []byte) (int, error) {
	if w.status >= http.StatusBadRequest {
		return w.ResponseWriter.Write(data)
	}
	return (heldResponseWriter{ResponseWriter: w.ResponseWriter, gate: &w.gate.responseWriteGate}).Write(data)
}

func initialPressureHTTP(gates map[string]*ordinaryInitialGate, cancelDone chan struct{}) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Mcp-Name") == "cancel_task" {
				defer close(cancelDone)
			}
			gate := gates[r.Header.Get("X-Test-Initial")]
			if gate == nil {
				next.ServeHTTP(w, r)
				return
			}
			close(gate.started)
			defer close(gate.done)
			next.ServeHTTP(&initialPressureWriter{ResponseWriter: w, gate: gate}, r)
		})
	}
}

type heldOrdinaryInitial struct {
	gate    *ordinaryInitialGate
	done    chan struct{}
	release func()
	status  int
	callErr error
}

func startOrdinaryInitial(t *testing.T, f *fixture, gate *ordinaryInitialGate, label, body string) *heldOrdinaryInitial {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, f.server.URL+"/mcp", strings.NewReader(body))
	check(t, err)
	r.Header.Set("Authorization", "Bearer alice")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	r.Header.Set("MCP-Protocol-Version", "2025-11-25")
	r.Header.Set("Mcp-Method", "tools/list")
	r.Header.Set("X-Test-Initial", label)
	var once sync.Once
	h := &heldOrdinaryInitial{gate: gate, done: make(chan struct{}), release: func() { once.Do(func() { close(gate.release) }) }}
	go func() {
		response, callErr := f.server.Client().Do(r)
		if callErr == nil {
			h.status = response.StatusCode
			_, readErr := io.Copy(io.Discard, response.Body)
			callErr = errors.Join(readErr, response.Body.Close())
		}
		h.callErr = callErr
		close(h.done)
	}()
	t.Cleanup(func() {
		h.release()
		cancel()
		waitInitialGate(t, h.done, "ordinary HTTP client did not join")
		waitInitialGate(t, gate.done, "ordinary HTTP handler did not join")
	})
	select {
	case <-gate.started:
	case <-h.done:
		t.Fatalf("ordinary HTTP request never entered the server: %v", h.callErr)
	case <-time.After(60 * time.Second):
		t.Fatal("ordinary HTTP request never reached its owner")
	}
	return h
}

func waitInitialGate(t *testing.T, ready <-chan struct{}, failure string) {
	t.Helper()
	select {
	case <-ready:
	case <-time.After(60 * time.Second):
		t.Fatal(failure)
	}
}

type initialContentTypeTransport struct {
	base        http.RoundTripper
	contentType string
}

func (transport initialContentTypeTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	clone := request.Clone(request.Context())
	clone.Header = request.Header.Clone()
	clone.Header.Set("Content-Type", transport.contentType)
	return transport.base.RoundTrip(clone)
}

func TestOrdinaryHTTPInitialsCannotConsumeCancellationHeadroom(t *testing.T) {
	for _, test := range []struct{ name, contentType string }{
		{"canonical", "application/json"},
		{"parameterized", "application/json; charset=utf-8"},
		{"case_variant", "Application/JSON; charset=utf-8"},
	} {
		t.Run(test.name, func(t *testing.T) { checkOrdinaryInitialHeadroom(t, test.contentType) })
	}
}

func checkOrdinaryInitialHeadroom(t *testing.T, contentType string) {
	t.Helper()
	firstGate, overflowGate := newOrdinaryInitialGate(), newOrdinaryInitialGate()
	cancelDone := make(chan struct{})
	wrap := initialPressureHTTP(map[string]*ordinaryInitialGate{"first": firstGate, "overflow": overflowGate}, cancelDone)
	f := newHTTPFixture(t, 1, nil, func(o *Options) { o.Timeout = 120 * time.Second }, wrap)
	client := f.server.Client()
	client.Transport = initialContentTypeTransport{base: client.Transport, contentType: contentType}
	session := f.session(t, "alice")
	prepared := decodeResult[Prepared](t, f.call(t, session, "prepare_dispatch", args(t, prepareFixture("literal brief"))))
	if prepared.Data == nil {
		t.Fatal("preparation failed")
	}
	first := startOrdinaryInitial(t, f, firstGate, "first", `{"jsonrpc":"2.0","id":"ordinary","method":"tools/list"}`)
	waitInitialGate(t, firstGate.entered, "ordinary metadata did not reach held response write")
	hold, err := f.adapter.responseBudget.scope(0, false)
	check(t, err)
	t.Cleanup(hold.close)
	check(t, hold.reserve(f.adapter.responseBudget.ordinaryLimit-responseUsed(f.adapter.responseBudget), false))
	prefix, suffix := `{"jsonrpc":"2.0","id":"`, `","method":"tools/list"}`
	body := prefix + strings.Repeat("x", maxRequestBodyBytes-len(prefix)-len(suffix)) + suffix
	overflow := startOrdinaryInitial(t, f, overflowGate, "overflow", body)
	select {
	case <-overflowGate.entered:
	case <-overflow.done:
	case <-time.After(60 * time.Second):
		t.Fatal("overflow ordinary HTTP request did not settle")
	}
	assertInitialPressureCancellation(t, f, session, prepared.Data.OperationID)
	waitInitialGate(t, cancelDone, "cancellation HTTP handler did not join")
	select {
	case <-overflow.done:
		if overflow.callErr != nil || overflow.status != http.StatusTooManyRequests {
			t.Fatalf("ordinary initial did not preserve protected headroom: status=%d error=%v", overflow.status, overflow.callErr)
		}
	default:
		t.Fatal("ordinary initial borrowed headroom and remained held in SDK output")
	}
	first.release()
	overflow.release()
	waitInitialGate(t, firstGate.done, "held ordinary HTTP handler did not join")
	waitInitialGate(t, first.done, "held ordinary HTTP client did not join")
	hold.close()
	if responseUsed(f.adapter.responseBudget) != 0 {
		t.Fatal("initial pressure test leaked response charges")
	}
}

func assertInitialPressureCancellation(t *testing.T, f *fixture, session *mcp.ClientSession, operation string) {
	t.Helper()
	input := CancelInput{OperationID: operation, CancellationID: strings.Repeat("a", 32)}
	raw, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "cancel_task", Arguments: input})
	if err != nil {
		t.Fatalf("ordinary initial pressure blocked cancellation: %v", err)
	}
	result := decodeResult[Cancellation](t, raw)
	if result.Error != nil || result.Data == nil || !result.Data.DefinitelyUnsent || result.Data.OperationID != operation || result.Data.CancellationID != input.CancellationID {
		t.Fatal("protected cancellation lost its identity or definitely-unsent evidence")
	}
	if len(f.link.commands) != 0 {
		t.Fatal("headroom test launched Native work")
	}
}

func TestInitialPriorityHintUsesOnlyUnambiguousCancellation(t *testing.T) {
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"cancel_task","arguments":{"operation_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","cancellation_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}`
	for _, version := range []string{"2025-06-18", "2025-11-25", "2026-07-28"} {
		withMeta := strings.Replace(body, `"name":"cancel_task"`, `"_meta":{"protocolVersion":"`+version+`","question-key":"δ"},"name":"cancel_task"`, 1)
		if !protectedInitialHint([]byte(withMeta)) {
			t.Fatalf("supported SDK metadata lost cancellation priority: %s", version)
		}
	}
	for _, test := range []struct {
		name, data string
		protected  bool
	}{
		{"cancel", body, true},
		{"ordinary_tool", strings.Replace(body, "cancel_task", "get_task_status", 1), false},
		{"unknown_tool", strings.Replace(body, "cancel_task", "cancel_task_extra", 1), false},
		{"ordinary_method", strings.Replace(body, "tools/call", "tools/list", 1), false},
		{"unknown_method", strings.Replace(body, "tools/call", "TOOLS/CALL", 1), false},
		{"unknown_rpc_field", strings.Replace(body, `"id":1`, `"id":1,"extra":true`, 1), false},
		{"unknown_params_field", strings.Replace(body, `"name":`, `"extra":true,"name":`, 1), false},
		{"unknown_argument", strings.Replace(body, `"operation_id":`, `"extra":true,"operation_id":`, 1), false},
		{"duplicate_id", strings.Replace(body, `"id":1`, `"id":1,"id":2`, 1), false},
		{"duplicate_method", strings.Replace(body, `"method":`, `"method":"tools/list","method":`, 1), false},
		{"duplicate_name", strings.Replace(body, `"name":`, `"name":"get_task_status","name":`, 1), false},
		{"duplicate_argument", strings.Replace(body, `"operation_id":`, `"operation_id":"other","operation_id":`, 1), false},
		{"noncanonical_name", strings.Replace(body, `"name":`, `"Name":`, 1), false},
		{"notification", strings.Replace(body, `"id":1,`, "", 1), false},
		{"response", `{"jsonrpc":"2.0","id":1,"result":{}}`, false},
		{"batch", "[" + body + "]", false},
		{"trailing_json", body + "{}", false},
		{"malformed", body[:len(body)-1], false},
		{"invalid_utf8", strings.Replace(body, "cancel_task", "cancel_task\xff", 1), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if protectedInitialHint([]byte(test.data)) != test.protected {
				t.Fatal("ambiguous input changed the resource priority hint")
			}
		})
	}
}

func TestInitialPriorityPreservesOriginalSDKBytesAndContentTypeBoundary(t *testing.T) {
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"cancel_task","arguments":{"operation_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","cancellation_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}`
	for _, test := range []struct {
		contentType string
		protected   bool
	}{
		{"application/json", true},
		{"application/json; charset=utf-8", true},
		{"Application/JSON", true},
		{"Application/JSON; charset=utf-8", true},
		{"application/json-seq", false},
		{"application/json; charset", false},
		{"text/plain", false},
		{"", false},
	} {
		t.Run(test.contentType, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
			r.Header.Set("Content-Type", test.contentType)
			if singleMessage(httptest.NewRecorder(), r) != framingAdmitted {
				t.Fatal("resource classification changed protocol admission")
			}
			replay, ok := r.Body.(replayBody)
			if (ok && replay.protectedInitial) != test.protected {
				t.Fatal("initial capacity disagreed with the SDK's JSON media-type boundary")
			}
			if r.Header.Get("Content-Type") != test.contentType {
				t.Fatal("resource hint changed the header delivered to the SDK")
			}
			data, err := io.ReadAll(r.Body)
			check(t, errors.Join(err, r.Body.Close()))
			if string(data) != body {
				t.Fatal("resource hint changed bytes delivered to the SDK")
			}
		})
	}
}

func TestInitialPriorityUnsupportedMediaTypesRetainSDKRejection(t *testing.T) {
	f := newFixture(t, 0)
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"cancel_task","arguments":{"operation_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","cancellation_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}`
	for _, contentType := range []string{"application/json-seq", "application/json; charset", "text/plain"} {
		t.Run(contentType, func(t *testing.T) {
			request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, f.server.URL+"/mcp", strings.NewReader(body))
			check(t, err)
			request.Header.Set("Authorization", "Bearer alice")
			request.Header.Set("Content-Type", contentType)
			request.Header.Set("Accept", "application/json, text/event-stream")
			request.Header.Set("MCP-Protocol-Version", "2026-07-28")
			response, _ := readHTTPResponse(t, f.server.Client(), request)
			if response.StatusCode != http.StatusUnsupportedMediaType {
				t.Fatal("resource classification changed the SDK's unsupported-media rejection")
			}
			if responseUsed(f.adapter.responseBudget) != 0 || len(f.link.commands) != 0 {
				t.Fatal("rejected media type retained a response lease or sent Native work")
			}
		})
	}
}
