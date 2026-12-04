package mcpadapter

import (
	"context"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/gateway"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

// NativeCatalogInput is a closed read vocabulary. Wire/schema versions belong
// to the adapter; callers select user metadata, never a transport protocol.
type NativeCatalogInput struct {
	DeviceID          string `json:"device_id"`
	Operation         string `json:"operation"`
	ID                string `json:"id,omitempty"`
	Cursor            string `json:"cursor,omitempty"`
	Limit             int    `json:"limit,omitempty"`
	Cwd               string `json:"cwd,omitempty"`
	CwdBase64         string `json:"cwd_base64,omitempty"`
	ProjectRoot       string `json:"project_root,omitempty"`
	ProjectRootBase64 string `json:"project_root_base64,omitempty"`
	Scope             string `json:"scope,omitempty"`
	TeamID            string `json:"team_id,omitempty"`
	OperationID       string `json:"operation_id,omitempty"`
}

// The connector root/project tokens are transport guards. They remain inside
// source through the output gate; public metadata preserves Native user facts.
type NativeContextSummary struct {
	ContractVersion int                                    `json:"contract_version,omitempty"`
	Features        []string                               `json:"features,omitempty"`
	DevicePath      *domain.NativeTaskDevicePathConstraint `json:"device_path,omitempty"`
	RelativeProject string                                 `json:"relative_project,omitempty"`
}
type NativeCatalogData struct {
	source            gateway.MetadataSource
	DeviceID          string                                          `json:"device_id"`
	Version           int                                             `json:"version"`
	Operation         domain.NativeTaskreadCatalogOperation           `json:"operation"`
	ObservedAt        string                                          `json:"observed_at"`
	Context           *NativeContextSummary                           `json:"context,omitempty"`
	Workspaces        *[]domain.NativeAppWorkspaceResponse            `json:"workspaces,omitempty"`
	Workspace         *domain.NativeAppWorkspaceResponse              `json:"workspace,omitempty"`
	WorkspaceCursor   string                                          `json:"workspace_cursor,omitempty"`
	Checkpoints       *[]domain.NativeWorkspacesCheckpointDescription `json:"checkpoints,omitempty"`
	Checkpoint        *domain.NativeWorkspacesCheckpointDescription   `json:"checkpoint,omitempty"`
	CheckpointCursor  string                                          `json:"checkpoint_cursor,omitempty"`
	Teams             *domain.NativeAppTeamsResponse                  `json:"teams,omitempty"`
	Team              *domain.NativeAppTeamsResponse                  `json:"team,omitempty"`
	TeamDefault       *domain.NativeAppTeamsResponse                  `json:"team_default,omitempty"`
	TeamCursor        string                                          `json:"team_cursor,omitempty"`
	Schedules         *[]domain.NativeAppScheduleListRow              `json:"schedules,omitempty"`
	Schedule          *domain.NativeAppScheduleResponse               `json:"schedule,omitempty"`
	ScheduleCursor    string                                          `json:"schedule_cursor,omitempty"`
	ScheduleHealth    *domain.NativeSchedulerContractHealth           `json:"schedule_health,omitempty"`
	SchedulePolicy    *domain.NativeSchedulerContractQuotaPolicy      `json:"schedule_policy,omitempty"`
	ScheduleHistory   *domain.NativeAppScheduleHistoryResponse        `json:"schedule_history,omitempty"`
	ScheduleExecution *domain.NativeAppScheduleExecutionResponse      `json:"schedule_execution,omitempty"`
	Providers         *[]domain.NativeProviderDescription             `json:"providers,omitempty"`
	Capability        *domain.NativeAppCapabilityReport               `json:"capability,omitempty"`
}

func (i NativeCatalogInput) query() protocol.NativeCatalogQuery {
	return protocol.NativeCatalogQuery{Operation: i.Operation, Request: domain.NativeCatalogRequest{Version: 1, ID: i.ID, Cursor: i.Cursor, Limit: i.Limit, Cwd: i.Cwd, CwdBase64: i.CwdBase64, ProjectRoot: i.ProjectRoot, ProjectRootBase64: i.ProjectRootBase64, Scope: i.Scope, TeamID: i.TeamID, OperationID: i.OperationID}}
}

func (a *Adapter) nativeCatalog(ctx context.Context, actor domain.Actor, i NativeCatalogInput) (NativeCatalogData, error) {
	q := i.query()
	if domain.CredentialToken(i.DeviceID) != nil || q.Validate() != nil {
		return NativeCatalogData{}, domain.ErrInvalid
	}
	tools, ok := a.options.Workspaces.(nativeReadTools)
	if !ok {
		return NativeCatalogData{}, &gateway.RemoteError{Failure: protocol.Failure{Code: "unsupported_feature", NextAction: "upgrade_gateway"}}
	}
	observed, err := tools.ObserveNativeCatalog(ctx, actor, domain.DeviceID(i.DeviceID), q)
	if err != nil {
		return NativeCatalogData{}, err
	}
	v, source := observed.Value, observed.Source
	if !metadataSourceMatches(source, domain.DeviceID(i.DeviceID), protocol.NativeCatalogReadOp) || protocol.ValidateNativeCatalog(v, q, string(source.Binding.Route.Root)) != nil {
		return NativeCatalogData{}, domain.Reject(domain.EvidenceInvalid)
	}
	result := NativeCatalogData{
		source: source, DeviceID: i.DeviceID,
		Version: v.Version, Operation: v.Operation, ObservedAt: v.ObservedAt, Workspaces: v.Workspaces, Workspace: v.Workspace, WorkspaceCursor: v.WorkspaceCursor, Checkpoints: v.Checkpoints, Checkpoint: v.Checkpoint, CheckpointCursor: v.CheckpointCursor, Teams: v.Teams, Team: v.Team, TeamDefault: v.TeamDefault, TeamCursor: v.TeamCursor, Schedules: v.Schedules, Schedule: v.Schedule, ScheduleCursor: v.ScheduleCursor, ScheduleHealth: v.ScheduleHealth, SchedulePolicy: v.SchedulePolicy, ScheduleHistory: v.ScheduleHistory, ScheduleExecution: v.ScheduleExecution, Providers: v.Providers, Capability: v.Capability,
	}
	if v.Context != nil {
		c := v.Context
		result.Context = &NativeContextSummary{ContractVersion: c.ContractVersion, Features: c.Features, DevicePath: c.DevicePath}
		if c.WorkspaceConstraint != nil {
			result.Context.RelativeProject = c.WorkspaceConstraint.RelativeProject
		}
	}
	return result, nil
}

func (o NativeCatalogData) responseAuthority(ctx context.Context, a *Adapter, actor domain.Actor) error {
	tools, ok := a.options.Workspaces.(nativeReadTools)
	if !ok {
		return domain.Reject(domain.EvidenceInvalid)
	}
	return tools.CheckMetadataObservation(ctx, actor, o.source, nil)
}
