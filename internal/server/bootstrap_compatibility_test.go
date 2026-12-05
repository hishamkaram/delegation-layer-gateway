package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hishamkaram/delegation-layer-gateway/deviceclient"
	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
	"github.com/hishamkaram/delegation-layer-gateway/internal/selfservice/contract"
	"github.com/hishamkaram/delegation-layer-gateway/internal/transport"
)

func TestSchema1BootstrapPreservesOldDiscoveryFullPinAndNewWire3(t *testing.T) {
	f := configFixture(t)
	owner := f.owner(t, "subject")
	f.start(t)
	status, body := f.request(t, f.client, http.MethodGet, f.cfg.PublicURL+contract.DescriptorPath, nil, "")
	if status != http.StatusOK {
		t.Fatal("bootstrap descriptor unavailable")
	}
	var discovered legacySchema1Descriptor
	require(t, protocol.DecodeStrict(body, &discovered, 64<<10))
	require(t, discovered.Validate())
	if !slices.Contains(discovered.SupportedWireVersions, 2) {
		t.Fatal("historical SDK discovery lost workspace wire support")
	}
	expected := historicalBootstrap(t, f)
	if !legacyDescriptorPinMatches(expected, discovered) {
		t.Fatal("unchanged historical profile would reject the full descriptor pin")
	}
	assertHistoricalDiscoveryResource(t, f, discovered)
	assertHistoricalDescriptorRejectsAdditiveTrustChange(t, expected)
	assertNewSDKDiscoversBootstrap(t, f, owner)
	assertBootstrapStillNegotiatesWire3(t, f)
}

func historicalBootstrap(t *testing.T, f *fixture) legacySchema1Descriptor {
	t.Helper()
	ca, err := os.ReadFile(f.cfg.DeviceCA.Certificate)
	require(t, err)
	return legacySchema1Descriptor{SchemaVersion: 1, GatewayID: f.cfg.GatewayID, PublicURL: f.cfg.PublicURL, Issuer: f.cfg.Identity.Issuer, NativeClientID: f.cfg.DeviceLogin.NativeClientID, Audience: f.cfg.Identity.Audience, EnrollmentURL: f.cfg.PublicURL + "/v1/enroll", SelfEnrollmentURL: f.cfg.PublicURL + legacyEnrollmentPath, RevokeURL: f.cfg.PublicURL + legacyRevocationPath, DeviceWSSURL: f.cfg.DeviceLogin.DeviceWSSURL, DeviceCAPEM: string(ca), SupportedWireVersions: []int{1, 2}, Capabilities: []string{"self-enrollment", "owner-revocation", "workspace-projects"}}
}

func assertHistoricalDiscoveryResource(t *testing.T, f *fixture, descriptor legacySchema1Descriptor) {
	t.Helper()
	status, data := f.request(t, f.client, http.MethodGet, f.cfg.PublicURL+"/.well-known/oauth-protected-resource/mcp", nil, "")
	if status != http.StatusOK {
		t.Fatal("historical SDK resource discovery unavailable")
	}
	var resource struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
	}
	// Historical discovery decodes OAuth metadata with requestJSON(strict=false).
	// OAuth extension fields remain accepted by that original boundary.
	require(t, json.Unmarshal(data, &resource))
	if resource.Resource != descriptor.Audience || len(resource.AuthorizationServers) != 1 || resource.AuthorizationServers[0] != descriptor.Issuer {
		t.Fatal("historical SDK resource binding changed")
	}
}

func assertHistoricalDescriptorRejectsAdditiveTrustChange(t *testing.T, baseline legacySchema1Descriptor) {
	t.Helper()
	changed := baseline
	changed.SupportedWireVersions = []int{1, 2, 3}
	if changed.Validate() == nil {
		t.Fatal("historical validator fixture silently widened accepted wire versions")
	}
	changed = baseline
	changed.Capabilities = append(append([]string(nil), baseline.Capabilities...), "native-parity-v1")
	require(t, changed.Validate())
	if legacyDescriptorPinMatches(baseline, changed) {
		t.Fatal("historical full descriptor pin ignored an additive capability change")
	}
}

type bootstrapDiscoveryStop struct{ called atomic.Bool }

// The SDK only reads finite token sources; this source ends with a controlled error.
func (*bootstrapDiscoveryStop) Len() int { return 0 }

func (s *bootstrapDiscoveryStop) Read([]byte) (int, error) {
	s.called.Store(true)
	return 0, errors.New("controlled stop after discovery")
}

func assertNewSDKDiscoversBootstrap(t *testing.T, f *fixture, owner domain.PrincipalID) {
	t.Helper()
	executable, err := os.Executable()
	require(t, err)
	stop := &bootstrapDiscoveryStop{}
	directory := t.TempDir()
	_, err = deviceclient.Connect(t.Context(), deviceclient.ConnectOptions{GatewayURL: f.cfg.PublicURL, ProfileDirectory: filepath.Join(directory, "profile"), DelegateExecutable: executable, DelegateRoot: directory, DelegateRootContext: strings.Repeat("a", 64), DeviceName: "Compatibility fixture", PrivateCAFile: f.publicCA.files.Certificate, EnrollmentTokenReader: stop})
	if err == nil || !stop.called.Load() {
		t.Fatal("current SDK did not pass descriptor/resource discovery before the controlled token boundary")
	}
	devices, err := f.runtime.store.ListDevices(t.Context(), domain.Actor{Principal: owner, Scopes: domain.ScopeSet{domain.InventoryRead}}, domain.DevicePageRequest{})
	require(t, err)
	if len(devices.Items) != 0 {
		t.Fatal("discovery unexpectedly enrolled a remote identity")
	}
}

func assertBootstrapStillNegotiatesWire3(t *testing.T, f *fixture) {
	t.Helper()
	receipt, certificate := f.selfEnroll(t)
	endpoint := strings.Replace(f.deviceURL(t), "https://", "wss://", 1)
	report := protocol.CapabilityReportV2{ObservedAt: time.Now(), Workspaces: []protocol.WorkspaceCapability{}, Access: &domain.AccessPolicy{Mode: domain.AccessUnrestricted, Revision: 1}}
	connected := diagnosticDeviceDial(t, transport.ClientConfig{WireVersion: protocol.WireVersion3, URL: endpoint, GatewayID: f.runtime.gatewayID, Certificate: certificate.Leaf, CapabilitiesV2: &report, Routing: &emptyCensus{boot: strings.Repeat("a", 32)}}, f.deviceHTTP(t, &certificate))
	t.Cleanup(func() { require(t, connected.Close()) })
	ready, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	require(t, f.runtime.hub.WaitReady(ready, domain.DeviceID(receipt.DeviceID)))
	if connected.WireVersion() != protocol.WireVersion3 {
		t.Fatal("schema1 baseline downgraded the actual socket protocol")
	}
}
