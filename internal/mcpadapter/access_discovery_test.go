package mcpadapter

import (
	"strings"
	"testing"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/gateway"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

func TestCapabilitiesInputSupportsClientsWithoutBranchNegation(t *testing.T) {
	f := newFixture(t, 0)
	session := f.session(t, "inventory")
	listed, err := session.ListTools(t.Context(), nil)
	check(t, err)
	for _, tool := range listed.Tools {
		if tool.Name != "get_capabilities" {
			continue
		}
		// Model a connector that checks required keys but drops branch-local
		// negation. Keep the complete advertised schema as the server control.
		full := sdkValue[jsonschema.Schema](t, tool.InputSchema)
		client := sdkValue[jsonschema.Schema](t, tool.InputSchema)
		for _, branch := range client.OneOf {
			branch.Not = nil
		}
		strict, err := full.Resolve(nil)
		check(t, err)
		projected, err := client.Resolve(nil)
		check(t, err)
		for _, input := range []string{
			`{"device_id":"device-one"}`,
			`{"device_id":"device-one","selection":{"version":2,"scope_id":"device-filesystem","absolute_path":"/repo","access_revision":2}}`,
			`{"device_id":"device-one","selection":{"scope_id":"workspace","relative_path":"repo"}}`,
			`{"device_id":"device-one","project_alias":"legacy"}`,
		} {
			if !validJSON(strict, []byte(input)) {
				t.Errorf("server rejected valid capability request %s", input)
			}
			if !validJSON(projected, []byte(input)) {
				t.Errorf("connector rejected valid capability request %s", input)
			}
		}
		for _, input := range []string{
			`{"project_alias":"legacy"}`,
			`{"device_id":"device-one","selection":{"scope_id":"workspace","relative_path":"repo"},"project_alias":"legacy"}`,
			`{"device_id":"device-one","unexpected":true}`,
		} {
			if validJSON(strict, []byte(input)) {
				t.Errorf("advertised schema accepted invalid capability request %s", input)
			}
			expectError[Capabilities](t, f.call(t, session, "get_capabilities", []byte(input)), "invalid_request")
		}
		return
	}
	t.Fatal("get_capabilities missing from tool catalog")
}

type accessPresence struct{ snapshot gateway.LinkSnapshot }

func (p *accessPresence) Snapshot(domain.DeviceID) (gateway.LinkSnapshot, error) {
	return p.snapshot, nil
}

func TestDeviceOnlyCapabilitiesDiscoverAccessBeforeAnyPathSelection(t *testing.T) {
	f := newFixture(t, 0)
	device := ownedFilesystemDevice(t, f)
	p := &accessPresence{snapshot: gateway.LinkSnapshot{WireVersion: protocol.WireVersion3, ObservedAt: f.clock.now(), Credential: domain.CredentialRef{Device: device, Epoch: "access-fixture", Generation: 1}, Connection: domain.ConnectionGeneration{BootEpoch: "access-connection", Counter: 1}, CapabilitiesV2: &protocol.CapabilityReportV2{ObservedAt: f.clock.now(), Root: &protocol.RootCapability{Root: protocol.WireContextGuard("root"), ContractVersion: 1, Features: []string{protocol.FeatureNamespaceAdmission, protocol.FeatureNamespaceMutationLease, protocol.WorkspaceFeature}}, Access: &domain.AccessPolicy{Mode: domain.AccessUnrestricted, Revision: 7}}}}
	f.adapter.options.Presence = p
	input := args(t, CapabilitiesInput{DeviceID: string(device)})
	r := decodeResult[Capabilities](t, f.call(t, f.session(t, "inventory"), "get_capabilities", input))
	assertUnactivatedDeviceAccess(t, r)
	p.snapshot.CapabilitiesV2.Root.Features = append(p.snapshot.CapabilitiesV2.Root.Features, protocol.FeatureDevicePathContext)
	r = decodeResult[Capabilities](t, f.call(t, f.session(t, "inventory"), "get_capabilities", input))
	if r.Error != nil || r.Data == nil || r.Data.NextAction != "" || r.Data.Access.Revision != 7 {
		t.Fatal("activated context was not distinct from profile access")
	}
	expectError[Capabilities](t, f.call(t, f.session(t, "bob"), "get_capabilities", input), "not_found")
	if len(f.link.commands) != 0 {
		t.Fatal("access discovery performed Native filesystem or task work")
	}
	encoded := string(args(t, r))
	if strings.Contains(encoded, "root_token") || strings.Contains(encoded, "access-connection") {
		t.Fatal("device access discovery exposed private routing source")
	}
}

func assertUnactivatedDeviceAccess(t *testing.T, r Envelope[Capabilities]) {
	t.Helper()
	if r.Error != nil || r.Data == nil || r.Data.Access == nil || r.Data.Access.Mode != domain.AccessUnrestricted || r.Data.Access.Revision != 7 || r.Data.NextAction != "enable_native_device_path" || r.Data.ExecutionReadiness != "unknown" || r.Data.ObservedAt == nil {
		t.Fatalf("device access discovery required a selector or invented readiness: %+v", r)
	}
}
