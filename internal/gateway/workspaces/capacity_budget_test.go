package workspaces_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/gateway"
	"github.com/hishamkaram/delegation-layer-gateway/internal/gateway/workspaces"
	"github.com/hishamkaram/delegation-layer-gateway/internal/mcpadapter"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

func TestReportedProjectBudgetDenialsKeepConnectorProvenanceAndRequest(t *testing.T) {
	f := newFixture(t)
	for _, tc := range []struct {
		name, reason string
		budget       protocol.ProjectBudget
	}{
		{"records", "connector_reported_project_records_full", protocol.ProjectBudget{Limit: 1024, Used: 1024, ByteLimit: 4 << 20}},
		{"bytes", "connector_reported_project_bytes_full", protocol.ProjectBudget{Limit: 1024, ByteLimit: 4 << 20, BytesUsed: 4 << 20}},
		{"both select records first", "connector_reported_project_records_full", protocol.ProjectBudget{Limit: 1024, Used: 1024, ByteLimit: 4 << 20, BytesUsed: 4 << 20}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observedAt := reportProjectBudget(bounded(t), t, f, &tc.budget)
			assertReportedBudgetDenied(t, f, tc.reason)
			inventory, err := f.backend.ListWorkspaces(bounded(t), f.actor, f.device)
			require(t, err)
			if inventory.ProjectBudget == nil || *inventory.ProjectBudget != tc.budget || !inventory.ObservedAt.Equal(observedAt) {
				t.Fatal("public budget ceased to be the dated connector observation")
			}
			assertNoBudgetPreparation(t, f)
		})
	}
}

func assertReportedBudgetDenied(t *testing.T, f *fixture, reason string) {
	t.Helper()
	input := f.input()
	result, err := f.backend.ResolveProject(bounded(t), f.actor, input)
	want := assertReportedBudgetFailure(t, result, err, reason)
	response := callWorkspaceSDK(t, f, f.backend, "resolve_project", mcpadapter.ResolveProjectInput{DeviceID: string(input.Device), RequestID: input.Request.RequestID, WorkspaceID: input.Request.WorkspaceID, RelativePath: input.Request.RelativePath})
	data, err := json.Marshal(response.StructuredContent)
	require(t, err)
	var envelope mcpadapter.Envelope[mcpadapter.ResolvedProject]
	require(t, protocol.DecodeStrict(data, &envelope, 1<<20))
	if !response.IsError || envelope.Data != nil || envelope.Error == nil {
		t.Fatal("reported budget released successful resolution data")
	}
	failure := envelope.Error
	if failure.Code != want.Code || failure.Component != want.Component || failure.Stage != want.Stage || failure.ReasonCode != want.ReasonCode || failure.NextAction != want.NextAction || !failure.Retryable || failure.RequestID != input.Request.RequestID || !strings.Contains(failure.Explanation, "dated") || strings.Contains(string(data), input.Request.RelativePath) {
		t.Fatalf("SDK budget error lost dated report/identity or exposed a path: %+v", failure)
	}
}

func assertReportedBudgetFailure(t *testing.T, result workspaces.Resolution, err error, reason string) protocol.Failure {
	t.Helper()
	var remote *gateway.RemoteError
	if result != (workspaces.Resolution{}) || !errors.As(err, &remote) {
		t.Fatal("reported connector budget became generic Gateway occupancy", err)
	}
	want := protocol.Failure{Code: "resource_limit", Component: "connector", Stage: "selection", ReasonCode: reason, Retryable: true, NextAction: "inspect_project_budget"}
	if remote.Failure != want || remote.Failure.Validate() != nil {
		t.Fatalf("reported budget lost its exact owner facts: %+v", remote.Failure)
	}
	return want
}

func assertNoBudgetPreparation(t *testing.T, f *fixture) {
	t.Helper()
	input := f.input()
	_, found, err := f.store.LookupProjectResolution(bounded(t), f.actor, f.device, domain.ResolutionID(input.Request.RequestID))
	require(t, err)
	if found || f.resolveCalls.Load() != 0 || f.barrierCalls.Load() != 0 {
		t.Fatal("reported-budget refusal reserved or initialized a new project")
	}
	route := domain.RootRoute{Device: f.device, Root: f.root}
	_, err = f.store.ReadRootInitializationProgress(bounded(t), domain.RootInitializationLookup{RootRoute: &route})
	requireCode(t, err, domain.NotFound)
}

func TestResolutionReplayPrecedesReportedBudgetAndAbsentReportAllowsCreation(t *testing.T) {
	f := newFixture(t)
	reportProjectBudget(bounded(t), t, f, nil)
	f.registerFailures.Store(1)
	input := f.input()
	_, err := f.backend.ResolveProject(bounded(t), f.actor, input)
	requireCode(t, err, domain.Pending)
	saved, found, err := f.store.LookupProjectResolution(bounded(t), f.actor, f.device, domain.ResolutionID(input.Request.RequestID))
	require(t, err)
	if !found || saved.Pin == nil || saved.Registered || f.resolveCalls.Load() != 1 || f.barrierCalls.Load() != 1 {
		t.Fatal("absent budget report blocked creation or lost the original pin")
	}
	full := protocol.ProjectBudget{Limit: 1024, Used: 1024, ByteLimit: 4 << 20, BytesUsed: 4 << 20}
	reportProjectBudget(bounded(t), t, f, &full)
	completed, err := f.backend.ResolveProject(bounded(t), f.actor, input)
	require(t, err)
	repeated, err := f.backend.ResolveProject(bounded(t), f.actor, input)
	require(t, err)
	if completed != repeated || completed.Request != saved.Request || completed.Project != *saved.Pin {
		t.Fatal("reported budget took priority over same-request pending/completed replay")
	}
	input.Request.RequestID = strings.Repeat("f", 32)
	rejected, err := f.backend.ResolveProject(bounded(t), f.actor, input)
	assertReportedBudgetFailure(t, rejected, err, "connector_reported_project_records_full")
	_, found, err = f.store.LookupProjectResolution(bounded(t), f.actor, f.device, domain.ResolutionID(input.Request.RequestID))
	require(t, err)
	if found || f.resolveCalls.Load() != 1 || f.barrierCalls.Load() != 1 {
		t.Fatal("replay exception allowed a new request to reserve or initialize another pin")
	}
}

func reportProjectBudget(ctx context.Context, t *testing.T, f *fixture, budget *protocol.ProjectBudget) time.Time {
	t.Helper()
	snapshot, err := f.link.Snapshot(f.device)
	require(t, err)
	report := *snapshot.CapabilitiesV2
	report.ProjectBudget = budget
	report.ObservedAt = time.Now()
	require(t, report.Validate())
	require(t, f.peer.ReportCapabilitiesV2(ctx, report))
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		current, readErr := f.link.Snapshot(f.device)
		require(t, readErr)
		if current.CapabilitiesV2.ObservedAt.Equal(report.ObservedAt) {
			return current.ObservedAt
		}
		select {
		case <-ctx.Done():
			t.Fatal("dated project-budget report was not observed")
		case <-tick.C:
		}
	}
}
