package connector

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

func interactiveAdmissionFixture(t *testing.T) (*fixture, protocol.Admission) {
	t.Helper()
	f, _, admission := compactAdmissionFixture(t)
	c, err := domain.ParseOriginBinding(admission.Task.Origin.Binding)
	if err != nil {
		t.Fatal(err)
	}
	c.RequestVersion = domain.NativeParityRequestVersion
	c.Route.Version = 2
	c.Route.InputFormat = domain.DispatchInputV2
	admission.Native.Version = 2
	admission.Native.DefaultPolicy = "gateway-v2"
	admission.Native.Permission = "read-only"
	admission.Native.Interactive = true
	requested := domain.FrozenRequest{Native: domain.NativeOptions{Version: 2, Provider: domain.ProviderID(admission.Native.Provider), DefaultPolicy: "gateway-v2", Permission: "read-only", Interactive: true, Model: domain.Selection{Kind: domain.NativeDefault}, Effort: domain.Selection{Kind: domain.NativeDefault}}, Brief: admission.Brief, BriefPresent: true}
	c.Route.InputDigest, err = domain.DispatchInputDigestV2(c.Destination.Device, c.Route.Selector(), requested.Options(), c.BriefDigest)
	if err != nil {
		t.Fatal(err)
	}
	admission.Task.Route.Version = 2
	admission.Task.Origin = compactTestOrigin(t, c, requested)
	config := f.adapter.snapshot().Config
	config.NativeParity = true
	if err = f.adapter.Reload(t.Context(), config); err != nil {
		t.Fatal(err)
	}
	f.state.Features = append(f.state.Features, protocol.FeatureGatewayPermissionV2, protocol.FeatureTaskEvents)
	f.state.NativeDefaultPolicy = "gateway-v2"
	f.state.NativeRequestedPermission = "read-only"
	f.state.NativeInteractive = true
	f.writeState()
	return f, admission
}

func TestInteractiveDispatchForwardsTrueAndVerifiesCanonicalReceipt(t *testing.T) {
	f, admission := interactiveAdmissionFixture(t)
	command := protocol.Command{Operation: protocol.Admit, Project: admission.Task.Origin.OperationID, Body: encoded(t, admission)}
	if reply := f.adapter.Execute(t.Context(), command); reply.Error != nil {
		t.Fatal("new interactive intent rejected", reply.Error.Code)
	}
	dispatches := 0
	for _, call := range f.calls() {
		if call.Command != "dispatch" {
			continue
		}
		dispatches++
		flags, _, _, _ := helperArguments(call.Args)
		if flags["interactive"] != "true" || flags["permission-default-policy"] != "gateway-v2" || flags["permission"] != "read-only" {
			t.Fatal("Native interactive intent/default policy was dropped")
		}
	}
	if dispatches != 1 {
		t.Fatal("interactive admission retried/fell back")
	}
}

func TestInteractiveUnsupportedModeReturnsNativeRefusalWithoutFallback(t *testing.T) {
	f, admission := interactiveAdmissionFixture(t)
	f.state.NativeReply = json.RawMessage(`{"schema_version":1,"command":"dispatch","failure":{"code":"unsupported_option","stage":"validate-request","next_action":"correct_request"},"error":"PRIVATE-CANARY"}`)
	f.state.NativeExit = 2
	f.writeState()
	reply := f.adapter.Execute(t.Context(), protocol.Command{Operation: protocol.Admit, Project: admission.Task.Origin.OperationID, Body: encoded(t, admission)})
	assertCode(t, reply, "unsupported_option")
	if len(reply.Body) != 0 || strings.Contains(string(encoded(t, reply)), "PRIVATE-CANARY") {
		t.Fatal("Native unsupported mode became a fallback/diagnostic")
	}
	dispatches := 0
	for _, call := range f.calls() {
		if call.Command == "dispatch" {
			dispatches++
		}
	}
	if dispatches != 1 {
		t.Fatal("unsupported interactive admission silently retried")
	}
}

func TestInteractiveReceiptMustMatchRequestedTrue(t *testing.T) {
	f, admission := interactiveAdmissionFixture(t)
	r := request{admission: &admission, task: admission.Task}
	receipt := &cliReceipt{BriefSHA256: briefHash(f.state.Brief), ExecutionOptions: executionOptions{Interactive: false, PermissionIntent: &permissionIntent{Policy: "gateway-v2", Requested: "read-only"}}}
	if r.receiptIntent(receipt) == nil {
		t.Fatal("missing interactive receipt proof accepted")
	}
	receipt.ExecutionOptions.Interactive = true
	if r.receiptIntent(receipt) != nil {
		t.Fatal("matching canonical interactive receipt rejected")
	}
}
