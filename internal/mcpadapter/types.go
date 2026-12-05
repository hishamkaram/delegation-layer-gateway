// Package mcpadapter exposes strict public DTOs over the official MCP SDK.
// It never serializes registry records, local contexts or native CLI errors.
package mcpadapter

import (
	"context"
	"time"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/gateway"
	"github.com/hishamkaram/delegation-layer-gateway/internal/gateway/workspaces"
	"github.com/hishamkaram/delegation-layer-gateway/internal/identity"
	"github.com/hishamkaram/delegation-layer-gateway/internal/observability"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

// Recorder handles its own sink failures through protected health/counters;
// observation never changes a prepared tool response or Delegate task outcome.
type Recorder interface{ Record(observability.Event) }

type Registry interface {
	CheckConnection(context.Context, domain.CredentialRef, domain.ConnectionGeneration, time.Time) (domain.Credential, error)
	CheckOperationAuthority(context.Context, domain.Actor, domain.Correlation, domain.Scope) error
	CheckOperationAccess(context.Context, domain.Actor, domain.OperationID, domain.Scope) error
	CheckProjectReadiness(context.Context, domain.ProjectReadinessRequest) (bool, error)
	Authorize(context.Context, domain.AuthorizationRequest) (domain.Authorization, error)
	AuthorizeOwnedDevice(context.Context, domain.OwnedDeviceRequest) (domain.OwnedDeviceAuthorization, error)
	ListDevices(context.Context, domain.Actor, domain.DevicePageRequest) (domain.DevicePage, error)
	ListProjects(context.Context, domain.Actor, domain.DeviceID, domain.ProjectPageRequest) (domain.ProjectPage, error)
	ListOperations(context.Context, domain.Actor, domain.OperationPageRequest) (domain.OperationPage, error)
}
type Operations interface {
	Prepare(context.Context, domain.Actor, domain.Destination, domain.FrozenRequest) (domain.PreparedOperation, error)
	Dispatch(context.Context, domain.Actor, domain.OperationID) (gateway.DispatchResult, error)
	Resolve(context.Context, domain.Actor, domain.OperationID) (domain.OperationView, error)
	Status(context.Context, domain.Actor, domain.OperationID) (domain.OperationView, error)
	Collect(context.Context, domain.Actor, domain.OperationID) (domain.OperationView, error)
	Recover(context.Context, domain.Actor, domain.OperationID) (domain.OperationView, error)
	Cancel(context.Context, domain.Actor, domain.OperationID, domain.CancellationID) (gateway.CancellationResult, error)
	ReadResult(context.Context, domain.Actor, domain.OperationID, protocol.Descriptor, int64, int) (protocol.ResultRange, error)
}

type WorkspaceTools interface {
	gateway.TargetedCapabilities
	ObserveWorkspaces(context.Context, domain.Actor, domain.DeviceID) (workspaces.InventoryObservation, error)
	metadataChecker
	ResolveProject(context.Context, domain.Actor, workspaces.ResolveInput) (workspaces.Resolution, error)
}
type (
	Presence interface {
		Snapshot(domain.DeviceID) (gateway.LinkSnapshot, error)
	}
	Authenticator interface {
		AuthenticateToken(context.Context, string) (identity.VerifiedToken, error)
	}
)

type PageInput struct {
	Cursor string `json:"cursor,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}
type ProjectsInput struct {
	DeviceID string `json:"device_id"`
	Cursor   string `json:"cursor,omitempty"`
	Limit    int    `json:"limit,omitempty"`
}
type CapabilitiesInput struct {
	Selection    *protocol.FileSelection `json:"selection,omitempty"`
	DeviceID     string                  `json:"device_id"`
	ProjectAlias string                  `json:"project_alias,omitempty"`
}
type PrepareInput struct {
	RequestID     string                  `json:"request_id,omitempty" jsonschema:"Stable 32-character lowercase hex preparation ID. Retain and reuse it with identical selection, brief and Native options after every uncertain response."`
	Selection     *protocol.FileSelection `json:"selection,omitempty"`
	NativeOptions *NativeOptionsInput     `json:"native_options,omitempty"`
	DeviceID      string                  `json:"device_id"`
	ProjectAlias  string                  `json:"project_alias,omitempty"`
	Brief         string                  `json:"brief" jsonschema:"UTF-8 brief up to 256 KiB; encoded frame must also fit 1 MiB."`
	Provider      string                  `json:"provider,omitempty"`
	Permission    string                  `json:"permission,omitempty"`
	BudgetSeconds uint32                  `json:"budget_seconds,omitempty"`
	Model         *string                 `json:"model,omitempty" jsonschema:"Omit for the provider native default; otherwise request an explicit Native model."`
	Effort        *string                 `json:"effort,omitempty" jsonschema:"Omit for the provider native default; otherwise request an explicit Native effort."`
}
type (
	OperationInput struct {
		OperationID string `json:"operation_id"`
	}
	CancelInput struct {
		OperationID    string `json:"operation_id"`
		CancellationID string `json:"cancellation_id" jsonschema:"Stable 32-character lowercase hex control ID; reuse it on every retry."`
	}
)

type RangeInput struct {
	OperationID string              `json:"operation_id"`
	Descriptor  protocol.Descriptor `json:"descriptor"`
	Offset      int64               `json:"offset"`
	Limit       int                 `json:"limit"`
}

type Envelope[T any] struct {
	Data  *T         `json:"data,omitempty"`
	Error *ToolError `json:"error,omitempty"`
}
type ToolError struct {
	NativeObservation *NativeErrorObservation `json:"native_observation,omitempty"`
	Explanation       string                  `json:"explanation,omitempty"`
	MessageID         string                  `json:"message_id,omitempty"`
	Component         string                  `json:"component,omitempty"`
	Code              string                  `json:"code"`
	Stage             string                  `json:"stage,omitempty"`
	Retryable         bool                    `json:"retryable"`
	OperationID       string                  `json:"operation_id,omitempty"`
	RequestID         string                  `json:"request_id,omitempty"`
	RetryAfterMS      int                     `json:"retry_after_ms,omitempty"`
	ReasonCode        string                  `json:"reason_code,omitempty"`
	NextAction        string                  `json:"next_action,omitempty"`
	LastObservation   *Operation              `json:"last_observation,omitempty"`
}

type (
	WorkspacesInput struct {
		DeviceID string `json:"device_id"`
	}
	ResolveProjectInput struct {
		DeviceID     string `json:"device_id"`
		RequestID    string `json:"request_id" jsonschema:"Stable 32-character lowercase hex pin request ID; retain and reuse it with identical selection after retries."`
		WorkspaceID  string `json:"workspace_id"`
		RelativePath string `json:"relative_path" jsonschema:"Existing directory relative to the approved workspace; use a dot for its root. No absolute paths or traversal."`
	}
)

type WorkspaceInventory struct {
	metadataSource      *gateway.MetadataSource
	Scopes              []protocol.FilesystemScope     `json:"scopes"`
	ScopeDiscoveryError string                         `json:"scope_discovery_error,omitempty"`
	DeviceID            string                         `json:"device_id"`
	Online              bool                           `json:"online"`
	DelegateReady       bool                           `json:"delegate_ready"`
	ObservedAt          *time.Time                     `json:"observed_at,omitempty"`
	Workspaces          []protocol.WorkspaceCapability `json:"workspaces"`
	ProjectBudget       *protocol.ProjectBudget        `json:"project_budget,omitempty"`
}
type ResolvedProject struct {
	DeviceID     string                    `json:"device_id"`
	RequestID    string                    `json:"request_id"`
	ProjectAlias string                    `json:"project_alias"`
	Workspace    protocol.WorkspaceBinding `json:"workspace"`
	Context      protocol.ContextBinding   `json:"context"`
}
type Device struct {
	ReadinessReasonCode  string     `json:"execution_readiness_reason_code"`
	ReadinessExplanation string     `json:"execution_readiness_explanation"`
	DeviceID             string     `json:"device_id"`
	Name                 string     `json:"name"`
	Online               bool       `json:"online"`
	DelegateReady        bool       `json:"delegate_ready"`
	ExecutionReadiness   string     `json:"execution_readiness"`
	ObservedAt           *time.Time `json:"observed_at,omitempty"`
}
type DevicePage struct {
	Devices    []Device `json:"devices"`
	NextCursor string   `json:"next_cursor,omitempty"`
}
type Project struct {
	ReadinessReasonCode  string     `json:"execution_readiness_reason_code"`
	ReadinessExplanation string     `json:"execution_readiness_explanation"`
	Alias                string     `json:"alias"`
	Online               bool       `json:"online"`
	DelegateReady        bool       `json:"delegate_ready"`
	ExecutionReadiness   string     `json:"execution_readiness"`
	ObservedAt           *time.Time `json:"observed_at,omitempty"`
}
type ProjectPage struct {
	Projects   []Project `json:"projects"`
	NextCursor string    `json:"next_cursor,omitempty"`
}
type Capabilities struct {
	ReadinessReasonCode   string `json:"execution_readiness_reason_code"`
	ReadinessExplanation  string `json:"execution_readiness_explanation"`
	deviceOnly            bool
	deviceSource          *domain.OwnedRootBinding
	Access                *domain.AccessPolicy `json:"access,omitempty"`
	NativeFeatures        []string             `json:"native_features,omitempty"`
	NextAction            string               `json:"next_action,omitempty"`
	metadataSource        *gateway.MetadataSource
	Selection             *protocol.FileSelection    `json:"selection,omitempty"`
	AdmissionOpen         bool                       `json:"admission_open"`
	DeviceID              string                     `json:"device_id"`
	ProjectAlias          string                     `json:"project_alias"`
	TaskReadAllowed       bool                       `json:"task_read_allowed"`
	TaskCancelAllowed     bool                       `json:"task_cancel_allowed"`
	Online                bool                       `json:"online"`
	DelegateReady         bool                       `json:"delegate_ready"`
	ExecutionReadiness    string                     `json:"execution_readiness"`
	ObservedAt            *time.Time                 `json:"observed_at,omitempty"`
	Providers             []Provider                 `json:"providers"`
	Workspace             *protocol.WorkspaceBinding `json:"workspace,omitempty"`
	CurrentPolicyRevision *uint64                    `json:"current_policy_revision,omitempty"`
}

type Provider struct {
	SupportedModes   []string `json:"supported_modes,omitempty"`
	SupportedOptions []string `json:"supported_options,omitempty"`
	RequiredOptions  []string `json:"required_options,omitempty"`
	Continuation     string   `json:"continuation,omitempty"`
	Provider         string   `json:"provider"`
	Models           []string `json:"models"`
	Efforts          []string `json:"efforts"`
	Authentication   string   `json:"authentication"`
	DispatchAllowed  bool     `json:"dispatch_allowed"`
	Permissions      []string `json:"permissions"`
	MaxBudgetSeconds uint32   `json:"max_budget_seconds,omitempty"`
}
type Prepared struct {
	OperationID string    `json:"operation_id"`
	TaskID      string    `json:"task_id"`
	ExpiresAt   time.Time `json:"expires_at"`
}

func projectPrepared(value domain.PreparedOperation) (Prepared, error) {
	if domain.Token(string(value.Correlation.Operation)) != nil || value.Correlation.Task.Validate() != nil || value.ExpiresAt.IsZero() {
		return Prepared{}, domain.Reject(domain.EvidenceInvalid)
	}
	return Prepared{OperationID: string(value.Correlation.Operation), TaskID: string(value.Correlation.Task), ExpiresAt: value.ExpiresAt}, nil
}

type Observation struct {
	Kind            string                     `json:"kind"`
	ObservedAt      time.Time                  `json:"observed_at"`
	Result          *protocol.Descriptor       `json:"result,omitempty"`
	Closure         *protocol.ExecutionClosure `json:"execution_closure,omitempty"`
	ClosurePending  string                     `json:"execution_closure_pending,omitempty"`
	Resolution      string                     `json:"resolution,omitempty"`
	Admission       string                     `json:"admission,omitempty"`
	Liveness        string                     `json:"liveness,omitempty"`
	Publication     string                     `json:"publication,omitempty"`
	Verdict         string                     `json:"verdict,omitempty"`
	Facts           *domain.NativeTaskFacts    `json:"facts,omitempty"`
	Stale           bool                       `json:"stale"`
	FactsObservedAt *time.Time                 `json:"facts_observed_at,omitempty"`
	AgeSeconds      *int64                     `json:"age_seconds,omitempty"`
}
type Operation struct {
	invalidEvidence       bool
	correlation           *domain.Correlation
	responseScope         domain.Scope
	OperationID           string                       `json:"operation_id"`
	TaskID                string                       `json:"task_id"`
	DeviceID              string                       `json:"device_id"`
	ProjectAlias          string                       `json:"project_alias"`
	Delivery              string                       `json:"delivery"`
	CreatedAt             time.Time                    `json:"created_at"`
	ExpiresAt             time.Time                    `json:"expires_at"`
	Reserved              bool                         `json:"reserved"`
	CancellationID        string                       `json:"cancellation_id,omitempty"`
	Observation           *Observation                 `json:"observation,omitempty"`
	State                 string                       `json:"state"`
	Explanation           string                       `json:"explanation"`
	NextAction            string                       `json:"next_action"`
	NewSend               bool                         `json:"new_send"`
	AdmissionConfirmation domain.AdmissionConfirmation `json:"admission_confirmation"`
}
type OperationPage struct {
	Operations []Operation `json:"operations"`
	NextCursor string      `json:"next_cursor,omitempty"`
}
type Cancellation struct {
	OperationID      string `json:"operation_id"`
	CancellationID   string `json:"cancellation_id"`
	DefinitelyUnsent bool   `json:"definitely_unsent"`
	ClosureConfirmed bool   `json:"closure_confirmed"`
}
