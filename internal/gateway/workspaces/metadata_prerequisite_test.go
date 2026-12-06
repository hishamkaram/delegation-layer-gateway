package workspaces_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/gateway"
	"github.com/hishamkaram/delegation-layer-gateway/internal/gateway/workspaces"
	"github.com/hishamkaram/delegation-layer-gateway/internal/mcpadapter"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

type metadataPrerequisitePresence struct {
	base        workspaces.Presence
	missingRoot bool
	missingRead bool
}

func (p metadataPrerequisitePresence) Snapshot(id domain.DeviceID) (gateway.LinkSnapshot, error) {
	snapshot, err := p.base.Snapshot(id)
	if err != nil {
		return snapshot, err
	}
	report := *snapshot.CapabilitiesV2
	if p.missingRoot {
		report.Root, report.Workspaces, report.ProjectBudget = nil, nil, nil
	} else if p.missingRead {
		root := *report.Root
		root.Features = nil
		for _, feature := range report.Root.Features {
			if feature != protocol.FeatureNativeRead {
				root.Features = append(root.Features, feature)
			}
		}
		report.Root = &root
	}
	snapshot.CapabilitiesV2 = &report
	return snapshot, report.ValidateVersion(snapshot.WireVersion)
}

type metadataPrerequisiteCase struct {
	name, tool, code, component, stage, reason, action string
	wire                                               int
	missingRoot, missingRead                           bool
}

func TestNativeMetadataPrerequisitesGiveConsistentMCPActionsWithoutStartingControls(t *testing.T) {
	for _, test := range []metadataPrerequisiteCase{
		{name: "catalog_root", tool: "read_native_catalog", wire: 3, missingRoot: true, code: "device_not_ready", component: "native", stage: "context", reason: "native_root_uninitialized", action: "initialize_native_root"},
		{name: "history_root", tool: "list_native_tasks", wire: 3, missingRoot: true, code: "device_not_ready", component: "native", stage: "context", reason: "native_root_uninitialized", action: "initialize_native_root"},
		{name: "catalog_feature", tool: "read_native_catalog", wire: 3, missingRead: true, code: "unsupported_feature", component: "native", stage: "capability", reason: protocol.FeatureNativeRead, action: "upgrade_native"},
		{name: "legacy_catalog", tool: "read_native_catalog", wire: 2, code: "connector_upgrade_required", component: "connector", stage: "capability", reason: "connector_contract_unavailable", action: "upgrade_connector"},
		{name: "legacy_history", tool: "list_native_tasks", wire: 2, code: "connector_upgrade_required", component: "connector", stage: "capability", reason: "connector_contract_unavailable", action: "upgrade_connector"},
	} {
		t.Run(test.name, func(t *testing.T) { checkMetadataPrerequisite(t, test) })
	}
}

func checkMetadataPrerequisite(t *testing.T, test metadataPrerequisiteCase) {
	t.Helper()
	f := newWireFixture(t, test.wire, nil, protocol.FeatureNativeRead, protocol.FeatureTaskHistory)
	service := workspaceInventoryService(t, f, metadataPrerequisitePresence{base: f.link, missingRoot: test.missingRoot, missingRead: test.missingRead})
	var public []byte
	if test.tool == "list_native_tasks" {
		result := callWorkspaceSDK(t, f, service, test.tool, mcpadapter.NativeHistoryInput{DeviceID: string(f.device)})
		var err error
		public, err = protocol.Encode(result.StructuredContent, protocol.MaxFrameBytes)
		require(t, err)
	} else {
		result := callWorkspaceSDK(t, f, service, test.tool, mcpadapter.NativeCatalogInput{DeviceID: string(f.device), Operation: "context"})
		var err error
		public, err = protocol.Encode(result.StructuredContent, protocol.MaxFrameBytes)
		require(t, err)
	}
	var envelope mcpadapter.Envelope[json.RawMessage]
	require(t, protocol.DecodeStrict(public, &envelope, protocol.MaxFrameBytes))
	assertMetadataPrerequisite(t, envelope, test)
	if strings.Contains(string(public), string(f.root)) {
		t.Fatal("prerequisite error exposed the private Native root guard")
	}
	if f.metadataCalls.Load() != 0 {
		t.Fatal("unsupported metadata request reached Native")
	}
	assertInventoryStartedNoControls(t, f)
	page, err := f.store.ListOperations(t.Context(), f.actor, domain.OperationPageRequest{})
	require(t, err)
	if len(page.Items) != 0 {
		t.Fatal("metadata prerequisite refusal created an operation")
	}
}

func assertMetadataPrerequisite(t *testing.T, envelope mcpadapter.Envelope[json.RawMessage], test metadataPrerequisiteCase) {
	t.Helper()
	failure := envelope.Error
	if envelope.Data != nil || failure == nil {
		t.Fatal("metadata prerequisite became successful data")
	}
	if failure.Code != test.code || failure.Component != test.component || failure.Stage != test.stage || failure.ReasonCode != test.reason || failure.NextAction != test.action {
		t.Fatalf("metadata prerequisite lost its exact safe action: %+v", failure)
	}
	if !strings.Contains(strings.ToLower(failure.Explanation), test.component) || failure.LastObservation != nil || failure.NativeObservation != nil {
		t.Fatal("metadata error explanation or historical facts contradict its failed boundary")
	}
}
