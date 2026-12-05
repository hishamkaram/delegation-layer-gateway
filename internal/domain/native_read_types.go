// Consumer-owned DTOs mirror the paired Native public JSON read contracts.
// Native owns meaning; Gateway validates shape and immutable response identity.
package domain

import time "time"

type NativeAppCapabilityReport struct {
	ProviderExecutable string                            `json:"provider_executable,omitempty"`
	Interaction        NativeTaskInteractionCapabilities `json:"interaction"`
	Contract           string                            `json:"contract"`
	Provider           string                            `json:"provider"`
	Status             string                            `json:"status"`
	Verification       string                            `json:"verification"`
	Continuation       string                            `json:"continuation"`
	SupportedModes     []string                          `json:"supported_modes"`
	SupportedOptions   []string                          `json:"supported_options"`
	RequiredOptions    []string                          `json:"required_options,omitempty"`
	ReadOnly           NativeProviderReadOnlyCapability  `json:"read_only"`
	Version            string                            `json:"version,omitempty"`
	ExecutableSHA256   string                            `json:"executable_sha256,omitempty"`
	HelpArgs           []string                          `json:"help_args,omitempty"`
	RequiredFlags      []string                          `json:"required_flags"`
	ReasonCode         string                            `json:"reason_code"`
	LiveAcceptance     NativeAppLiveAcceptanceReport     `json:"live_acceptance"`
}

type NativeAppCapabilityResponse struct {
	SchemaVersion int                       `json:"schema_version"`
	Command       string                    `json:"command"`
	Capability    NativeAppCapabilityReport `json:"capability"`
	Error         string                    `json:"error,omitempty"`
}

type NativeAppLiveAcceptanceReport struct {
	Status         string `json:"status"`
	Authentication string `json:"authentication"`
	ReasonCode     string `json:"reason_code"`
}

type NativeAppNativeReadResponse struct {
	Version           int                                       `json:"version"`
	Operation         NativeTaskreadCatalogOperation            `json:"operation"`
	ObservedAt        string                                    `json:"observed_at"`
	RootToken         string                                    `json:"root_token"`
	Context           *NativeTaskdirConnectorContextObservation `json:"context,omitempty"`
	Workspaces        *[]NativeAppWorkspaceResponse             `json:"workspaces,omitempty"`
	Workspace         *NativeAppWorkspaceResponse               `json:"workspace,omitempty"`
	WorkspaceCursor   string                                    `json:"workspace_cursor,omitempty"`
	Checkpoints       *[]NativeWorkspacesCheckpointDescription  `json:"checkpoints,omitempty"`
	Checkpoint        *NativeWorkspacesCheckpointDescription    `json:"checkpoint,omitempty"`
	CheckpointCursor  string                                    `json:"checkpoint_cursor,omitempty"`
	Teams             *NativeAppTeamsResponse                   `json:"teams,omitempty"`
	Team              *NativeAppTeamsResponse                   `json:"team,omitempty"`
	TeamDefault       *NativeAppTeamsResponse                   `json:"team_default,omitempty"`
	TeamCursor        string                                    `json:"team_cursor,omitempty"`
	Schedules         *[]NativeAppScheduleListRow               `json:"schedules,omitempty"`
	Schedule          *NativeAppScheduleResponse                `json:"schedule,omitempty"`
	ScheduleCursor    string                                    `json:"schedule_cursor,omitempty"`
	ScheduleHealth    *NativeSchedulerContractHealth            `json:"schedule_health,omitempty"`
	SchedulePolicy    *NativeSchedulerContractQuotaPolicy       `json:"schedule_policy,omitempty"`
	ScheduleHistory   *NativeAppScheduleHistoryResponse         `json:"schedule_history,omitempty"`
	ScheduleExecution *NativeAppScheduleExecutionResponse       `json:"schedule_execution,omitempty"`
}

type NativeAppProviderResponse struct {
	SchemaVersion int                         `json:"schema_version"`
	Providers     []NativeProviderDescription `json:"providers"`
	Error         string                      `json:"error,omitempty"`
}

type NativeAppScheduleExecutionClosure struct {
	Kind              NativeTaskLifetimeClosureKind `json:"kind"`
	Closed            bool                          `json:"closed"`
	TerminationCause  string                        `json:"termination_cause,omitempty"`
	TerminatedAt      string                        `json:"terminated_at,omitempty"`
	WorkerCompletedAt string                        `json:"worker_completed_at,omitempty"`
}

type NativeAppScheduleExecutionEvidenceResponse struct {
	Provenance        string                            `json:"provenance"`
	TaskPresence      string                            `json:"task_presence"`
	Admission         string                            `json:"admission"`
	Liveness          string                            `json:"liveness"`
	Publication       string                            `json:"publication"`
	SubmittedAt       string                            `json:"submitted_at,omitempty"`
	SupervisorReceipt bool                              `json:"supervisor_receipt"`
	ProviderStartedAt string                            `json:"provider_started_at,omitempty"`
	ProviderClosedAt  string                            `json:"provider_closed_at,omitempty"`
	InvocationState   string                            `json:"invocation_state,omitempty"`
	ProviderExitCode  *int                              `json:"provider_exit_code,omitempty"`
	Closure           NativeAppScheduleExecutionClosure `json:"closure"`
	Verdict           string                            `json:"verdict,omitempty"`
	OutcomeSHA256     string                            `json:"outcome_sha256,omitempty"`
	EvidenceSHA256    string                            `json:"evidence_sha256,omitempty"`
	Payload           *NativeTaskPayloadDescriptor      `json:"payload,omitempty"`
	Predicate         *NativeTaskPredicateRef           `json:"predicate,omitempty"`
	DiagnosticCodes   []string                          `json:"diagnostic_codes,omitempty"`
	Stops             []NativeAppScheduleExecutionStop  `json:"stops"`
	Raw               []NativeTaskdirLogDescriptor      `json:"raw"`
}

type NativeAppScheduleExecutionResponse struct {
	Occurrence    NativeAppScheduleOccurrenceResponse         `json:"occurrence"`
	Complete      bool                                        `json:"complete"`
	LocalEvidence *NativeAppScheduleExecutionEvidenceResponse `json:"local_evidence,omitempty"`
	NextAction    string                                      `json:"next_action"`
}

type NativeAppScheduleExecutionStop struct {
	RequestID     string `json:"request_id"`
	Cause         string `json:"cause,omitempty"`
	RequestedAt   string `json:"requested_at,omitempty"`
	Attempted     bool   `json:"attempted"`
	Acknowledged  *bool  `json:"acknowledged,omitempty"`
	RepliedAt     string `json:"replied_at,omitempty"`
	ObservedState string `json:"observed_state,omitempty"`
	Terminated    bool   `json:"terminated"`
	ObservedAt    string `json:"observed_at,omitempty"`
}

type NativeAppScheduleHistoryEntry struct {
	Kind       string                               `json:"kind"`
	Endpoint   time.Time                            `json:"endpoint"`
	Occurrence *NativeAppScheduleOccurrenceResponse `json:"occurrence,omitempty"`
	Skip       *NativeAppScheduleSkipResponse       `json:"skip,omitempty"`
}

type NativeAppScheduleHistoryResponse struct {
	ScheduleID string                          `json:"schedule_id"`
	Entries    []NativeAppScheduleHistoryEntry `json:"entries"`
	NextBefore string                          `json:"next_before,omitempty"`
}

type NativeAppScheduleListRow struct {
	ID        string                       `json:"id"`
	State     NativeSchedulerContractState `json:"state"`
	CreatedAt time.Time                    `json:"created_at"`
	Cursor    time.Time                    `json:"cursor"`
	Cron      string                       `json:"cron"`
	Timezone  string                       `json:"timezone"`
}

type NativeAppScheduleObservationResponse struct {
	Provenance    string     `json:"provenance"`
	ObservedAt    *time.Time `json:"observed_at,omitempty"`
	Admission     string     `json:"admission"`
	Liveness      string     `json:"liveness"`
	Publication   string     `json:"publication"`
	OutcomeSHA256 string     `json:"outcome_sha256,omitempty"`
	FaultCode     string     `json:"fault_code,omitempty"`
}

type NativeAppScheduleOccurrenceResponse struct {
	ResultCode       string                                 `json:"result_code,omitempty"`
	ResultStatus     string                                 `json:"result_status,omitempty"`
	ResultObservedAt *time.Time                             `json:"result_observed_at,omitempty"`
	ScheduleID       string                                 `json:"schedule_id"`
	TaskID           string                                 `json:"task_id"`
	Due              time.Time                              `json:"due"`
	ArmedAt          time.Time                              `json:"armed_at"`
	Reservation      string                                 `json:"reservation"`
	Release          *NativeAppScheduleReleaseResponse      `json:"release,omitempty"`
	Observation      NativeAppScheduleObservationResponse   `json:"observation"`
	Failure          *NativeSchedulerContractAttemptFailure `json:"failure,omitempty"`
}

type NativeAppScheduleReleaseResponse struct {
	ReleasedAt time.Time                          `json:"released_at"`
	Kind       NativeSchedulerContractReleaseKind `json:"kind"`
	Ref        string                             `json:"ref"`
}

type NativeAppScheduleResponse struct {
	ID                string                              `json:"id"`
	Saved             bool                                `json:"saved,omitempty"`
	State             NativeSchedulerContractState        `json:"state,omitempty"`
	CreatedAt         *time.Time                          `json:"created_at,omitempty"`
	Cursor            *time.Time                          `json:"cursor,omitempty"`
	Cron              string                              `json:"cron,omitempty"`
	Timezone          string                              `json:"timezone,omitempty"`
	Request           *NativeSchedulerContractRequest     `json:"request,omitempty"`
	Hook              *NativeSchedulerContractFailureHook `json:"hook,omitempty"`
	BriefLength       int                                 `json:"brief_length,omitempty"`
	BriefSHA256       string                              `json:"brief_sha256,omitempty"`
	DefinitionSHA256  string                              `json:"definition_sha256,omitempty"`
	DefinitionMatched bool                                `json:"definition_matched,omitempty"`
	NextAction        string                              `json:"next_action,omitempty"`
}

type NativeAppScheduleSkipResponse struct {
	From   time.Time                         `json:"from"`
	To     time.Time                         `json:"to"`
	Reason NativeSchedulerContractSkipReason `json:"reason"`
}

type NativeAppTeamsDefaultResponse struct {
	State     string                     `json:"state"`
	Reference *NativeTaskTeamReference   `json:"reference,omitempty"`
	Team      *NativeTeamsContractRecord `json:"team,omitempty"`
}

type NativeAppTeamsDiagnostic struct {
	Code      string                   `json:"code"`
	Message   string                   `json:"message"`
	Reference *NativeTaskTeamReference `json:"reference,omitempty"`
}

type NativeAppTeamsFailure struct {
	Code       string `json:"code"`
	NextAction string `json:"next_action"`
}

type NativeAppTeamsListRow struct {
	Reference   NativeTaskTeamReference `json:"reference"`
	Revision    int64                   `json:"revision"`
	Name        string                  `json:"name"`
	Purpose     string                  `json:"purpose"`
	RoleCount   int                     `json:"role_count"`
	MemberCount int                     `json:"member_count"`
	Truncated   bool                    `json:"truncated,omitempty"`
}

type NativeAppTeamsMutation struct {
	Operation  string                    `json:"operation"`
	Reference  *NativeTaskTeamReference  `json:"reference,omitempty"`
	Revision   int64                     `json:"revision,omitempty"`
	Validation *NativeAppTeamsValidation `json:"validation,omitempty"`
}

type NativeAppTeamsResponse struct {
	SchemaVersion  int                            `json:"schema_version"`
	Command        string                         `json:"command"`
	Action         string                         `json:"action"`
	DefaultAction  string                         `json:"default_action,omitempty"`
	Status         string                         `json:"status"`
	CatalogID      string                         `json:"catalog_id,omitempty"`
	Team           *NativeTeamsContractRecord     `json:"team,omitempty"`
	Teams          *[]NativeAppTeamsListRow       `json:"teams,omitempty"`
	NextCursor     string                         `json:"next_cursor,omitempty"`
	Mutation       *NativeAppTeamsMutation        `json:"mutation,omitempty"`
	Default        *NativeAppTeamsDefaultResponse `json:"default,omitempty"`
	Diagnostics    []NativeAppTeamsDiagnostic     `json:"diagnostics,omitempty"`
	Failure        *NativeAppTeamsFailure         `json:"failure,omitempty"`
	Error          string                         `json:"error,omitempty"`
	ErrorTruncated bool                           `json:"error_truncated,omitempty"`
}

type NativeAppTeamsValidation struct {
	Definition           string `json:"definition"`
	ProviderCapabilities string `json:"provider_capabilities"`
	Readiness            string `json:"readiness"`
}

type NativeAppWorkspaceResponse NativeWorkspacesDescription

type NativeProviderDescription NativeProviderContractDescription

type NativeProviderReadOnlyCapability NativeProviderContractReadOnlyCapability

type NativeProviderContractContinuationMode string

type NativeProviderContractDescription struct {
	Interaction      NativeTaskInteractionCapabilities        `json:"interaction"`
	ID               string                                   `json:"id"`
	SupportedModes   []string                                 `json:"supported_modes"`
	SupportedOptions []string                                 `json:"supported_options"`
	RequiredOptions  []string                                 `json:"required_options,omitempty"`
	Continuation     NativeProviderContractContinuationMode   `json:"continuation"`
	ReadOnly         NativeProviderContractReadOnlyCapability `json:"read_only"`
	Runtime          NativeProviderContractRuntimeCapability  `json:"runtime"`
	ByteCwd          bool                                     `json:"byte_cwd,omitempty"`
}

type NativeProviderContractReadOnlyCapability struct {
	Supported   bool                                      `json:"supported"`
	Mechanism   NativeProviderContractReadOnlyMechanism   `json:"mechanism,omitempty"`
	Containment NativeProviderContractReadOnlyContainment `json:"containment,omitempty"`
}

type NativeProviderContractReadOnlyContainment string

type NativeProviderContractReadOnlyMechanism string

type NativeProviderContractRuntimeCapability struct {
	VersionArgs   []string `json:"version_args,omitempty"`
	HelpArgs      []string `json:"help_args,omitempty"`
	RequiredFlags []string `json:"required_flags"`
}

type NativeResultreadRange struct {
	Descriptor NativeTaskPayloadDescriptor `json:"descriptor"`
	Offset     int64                       `json:"offset"`
	Data       []byte                      `json:"data_base64"`
	NextOffset int64                       `json:"next_offset"`
	EOF        bool                        `json:"eof"`
}

type NativeSchedulerContractAttemptFailure struct {
	Code       string `json:"code"`
	Stage      string `json:"stage"`
	NextAction string `json:"next_action"`
	Message    string `json:"message"`
}

type NativeSchedulerContractFailureHook struct {
	Executable string        `json:"executable"`
	Threshold  int64         `json:"threshold"`
	Timeout    time.Duration `json:"timeout_nanos"`
}

type NativeSchedulerContractHealth struct {
	ScheduleID              string                                   `json:"schedule_id"`
	LastOccurrence          *NativeSchedulerContractHealthOccurrence `json:"last_occurrence,omitempty"`
	LastCommitted           *NativeSchedulerContractHealthOccurrence `json:"last_committed,omitempty"`
	ConsecutiveNonCommitted int64                                    `json:"consecutive_non_committed"`
	DominantFailureCode     string                                   `json:"dominant_failure_code,omitempty"`
	Complete                bool                                     `json:"complete"`
	Unresolved              int64                                    `json:"unresolved"`
	Hold                    *NativeSchedulerContractQuotaHold        `json:"hold,omitempty"`
	HoldDeferred            bool                                     `json:"hold_deferred"`
	LastNotification        *NativeSchedulerContractNotification     `json:"last_notification,omitempty"`
}

type NativeSchedulerContractHealthOccurrence struct {
	TaskID     string     `json:"task_id"`
	Due        time.Time  `json:"due"`
	ObservedAt *time.Time `json:"observed_at,omitempty"`
}

type NativeSchedulerContractNotification struct {
	EventID      string    `json:"event_id"`
	ScheduleID   string    `json:"schedule_id"`
	Kind         string    `json:"kind"`
	AnchorTaskID string    `json:"anchor_task_id"`
	LastTaskID   string    `json:"last_task_id"`
	StreakCount  int64     `json:"streak_count"`
	FailureCode  string    `json:"failure_code,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	Result       string    `json:"result"`
}

type NativeSchedulerContractQuotaHold struct {
	SourceTaskID string    `json:"source_task_id"`
	Reason       string    `json:"reason"`
	CreatedAt    time.Time `json:"created_at"`
	Until        time.Time `json:"until"`
	Capped       bool      `json:"capped"`
}

type NativeSchedulerContractQuotaPolicy struct {
	Enabled  bool          `json:"enabled"`
	MaxHold  time.Duration `json:"max_hold_nanos"`
	Revision int64         `json:"revision"`
}

type NativeSchedulerContractReleaseKind string

type NativeSchedulerContractRequest struct {
	Provider     string                `json:"provider,omitempty"`
	Auto         bool                  `json:"auto,omitempty"`
	CanonicalCwd string                `json:"canonical_cwd"`
	Config       NativeTaskTaskConfig  `json:"config"`
	Team         *NativeTaskTeamTarget `json:"team,omitempty"`
}

type NativeSchedulerContractSkipReason string

type NativeSchedulerContractState string

type NativeTaskConnectorContext struct {
	RootToken           string                          `json:"root_token"`
	Project             NativeTaskDirectoryIdentity     `json:"project"`
	WorkspaceConstraint *NativeTaskWorkspaceConstraint  `json:"workspace_constraint,omitempty"`
	DevicePath          *NativeTaskDevicePathConstraint `json:"device_path,omitempty"`
}

type NativeTaskDevicePathConstraint struct {
	Version int `json:"version"`
}

type NativeTaskDirectoryBindingKind string

type NativeTaskDirectoryIdentity struct {
	Path       string                         `json:"path"`
	PathBase64 string                         `json:"path_base64,omitempty"`
	Device     uint64                         `json:"device"`
	Inode      uint64                         `json:"inode"`
	Kind       NativeTaskDirectoryBindingKind `json:"kind,omitempty"`
}

type NativeTaskEffectiveConfig struct {
	Containment string                   `json:"containment"`
	Approval    string                   `json:"approval"`
	Digest      string                   `json:"digest"`
	Policy      *NativeTaskPolicyDetails `json:"policy,omitempty"`
}

type NativeTaskExecutableIdentity string

type NativeTaskGatewayOrigin struct {
	GatewayID            string `json:"gateway_id"`
	AdmissionGeneration  string `json:"admission_generation"`
	OperationID          string `json:"operation_id"`
	PrincipalRef         string `json:"principal_ref"`
	GatewayRequestSHA256 string `json:"gateway_request_sha256"`
	Binding              string `json:"binding,omitempty"`
}

type NativeTaskInteractionCapabilities struct {
	SupportedModes []string `json:"supported_modes,omitempty"`
	Clarification  bool     `json:"clarification"`
	Steering       bool     `json:"steering"`
}

type NativeTaskInteractionDelivery struct {
	MessageID string `json:"message_id"`
	State     string `json:"state"`
	Reason    string `json:"reason,omitempty"`
}

type NativeTaskInteractionEvent struct {
	Deadline     string                             `json:"deadline,omitempty"`
	Sequence     uint64                             `json:"sequence"`
	Kind         string                             `json:"kind"`
	TurnID       string                             `json:"turn_id,omitempty"`
	Request      *NativeTaskInteractionRequest      `json:"request,omitempty"`
	RequestID    string                             `json:"request_id,omitempty"`
	Message      *NativeTaskInteractionMessage      `json:"message,omitempty"`
	Delivery     *NativeTaskInteractionDelivery     `json:"delivery,omitempty"`
	Capabilities *NativeTaskInteractionCapabilities `json:"capabilities,omitempty"`
}

type NativeTaskInteractionMessage struct {
	ID        string              `json:"id"`
	Kind      string              `json:"kind"`
	RequestID string              `json:"request_id,omitempty"`
	TurnID    string              `json:"turn_id"`
	Answers   map[string][]string `json:"answers,omitempty"`
	Text      string              `json:"text,omitempty"`
}

type NativeTaskInteractionQuestion struct {
	ID       string   `json:"id"`
	Text     string   `json:"text"`
	Options  []string `json:"options,omitempty"`
	Multiple bool     `json:"multiple"`
	FreeText bool     `json:"free_text"`
}

type NativeTaskInteractionRequest struct {
	ID        string                          `json:"id"`
	TurnID    string                          `json:"turn_id"`
	Questions []NativeTaskInteractionQuestion `json:"questions"`
	Blocking  bool                            `json:"blocking"`
}

type NativeTaskInteractionState struct {
	Deadline        string                            `json:"deadline,omitempty"`
	Capabilities    NativeTaskInteractionCapabilities `json:"capabilities"`
	TurnID          string                            `json:"turn_id,omitempty"`
	PendingRequests []NativeTaskInteractionRequest    `json:"pending_requests"`
	Deliveries      []NativeTaskInteractionDelivery   `json:"deliveries"`
	Cursor          uint64                            `json:"cursor"`
	Closed          bool                              `json:"closed"`
}

type NativeTaskLifetimeClosureKind string

type NativeTaskOutcomeRecord struct {
	Quota          *NativeTaskQuotaAdvice       `json:"quota,omitempty"`
	SchemaVersion  int                          `json:"schema_version"`
	RootID         string                       `json:"root_id"`
	TaskID         string                       `json:"task_id"`
	SpecSHA256     string                       `json:"spec_sha256"`
	MetaSHA256     string                       `json:"meta_sha256"`
	Verdict        string                       `json:"verdict"`
	EvidenceSHA256 string                       `json:"evidence_sha256"`
	Predicate      NativeTaskPredicateRef       `json:"predicate"`
	Payload        NativeTaskPayloadDescriptor  `json:"payload"`
	Usage          []NativeTaskUsageMetadata    `json:"usage,omitempty"`
	Diagnostics    []NativeTaskOutputDiagnostic `json:"diagnostics,omitempty"`
}

type NativeTaskOutputDiagnostic struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Field   string `json:"field,omitempty"`
	Event   uint64 `json:"event,omitempty"`
	Offset  int64  `json:"offset,omitempty"`
}

type NativeTaskPayloadDescriptor struct {
	Basename string `json:"basename"`
	Length   int64  `json:"length"`
	SHA256   string `json:"sha256"`
}

type NativeTaskPermissionIntent struct {
	Policy    string `json:"policy"`
	Requested string `json:"requested"`
}

type NativeTaskPolicyDetails struct {
	ProfileRevision string                         `json:"profile_revision"`
	RuntimeSHA256   string                         `json:"runtime_sha256"`
	Workspace       string                         `json:"workspace"`
	WorkspaceBase64 string                         `json:"workspace_base64,omitempty"`
	WritableRoots   []string                       `json:"writable_roots,omitempty"`
	Sources         []NativeTaskPolicySourceDigest `json:"sources,omitempty"`
}

type NativeTaskPolicySourceDigest struct {
	Path    string `json:"path"`
	Kind    string `json:"kind"`
	Present bool   `json:"present"`
	SHA256  string `json:"sha256"`
}

type NativeTaskPredicateRef struct {
	Adapter string `json:"adapter"`
	Mode    string `json:"mode"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

type NativeTaskPriorSession struct {
	Provider          string `json:"provider"`
	ConversationID    string `json:"conversation_id"`
	PredecessorTaskID string `json:"predecessor_task_id"`
}

type NativeTaskQuotaAdvice struct {
	NotBefore string `json:"not_before"`
}

type NativeTaskRemoteBinding struct {
	StorageLayout NativeTaskRemoteDataLayout `json:"storage_layout,omitempty"`
	OriginRootID  string                     `json:"origin_root_id"`
	IntentSHA256  string                     `json:"intent_sha256"`
	InputSHA256   string                     `json:"input_sha256,omitempty"`
	OutputPaths   []string                   `json:"output_paths,omitempty"`
}

type NativeTaskRemoteDataLayout uint8

type NativeTaskReviewTarget struct {
	Kind  string `json:"kind"`
	Value string `json:"value,omitempty"`
}

type NativeTaskStopObservedRecord struct {
	State         string                   `json:"state,omitempty"`
	MetaSHA256    string                   `json:"meta_sha256,omitempty"`
	Label         string                   `json:"label,omitempty"`
	Supervisor    *NativeTaskSupervisorRef `json:"supervisor,omitempty"`
	RequestSHA256 string                   `json:"request_sha256,omitempty"`
	NumericTaskID *int64                   `json:"numeric_task_id,omitempty"`
	SchemaVersion int                      `json:"schema_version"`
	RootID        string                   `json:"root_id"`
	TaskID        string                   `json:"task_id"`
	SpecSHA256    string                   `json:"spec_sha256"`
	RequestID     string                   `json:"request_id"`
	Terminated    bool                     `json:"terminated"`
	ObservedAt    string                   `json:"observed_at"`
}

type NativeTaskStopRequestRecord struct {
	NumericTaskID   *int64                  `json:"numeric_task_id,omitempty"`
	MetaSHA256      string                  `json:"meta_sha256,omitempty"`
	Label           string                  `json:"label,omitempty"`
	BudgetNanos     int64                   `json:"budget_nanos,omitempty"`
	BudgetUnlimited bool                    `json:"budget_unlimited,omitempty"`
	Deadline        string                  `json:"deadline,omitempty"`
	SchemaVersion   int                     `json:"schema_version"`
	RootID          string                  `json:"root_id"`
	TaskID          string                  `json:"task_id"`
	SpecSHA256      string                  `json:"spec_sha256"`
	RequestID       string                  `json:"request_id"`
	Cause           string                  `json:"cause"`
	Supervisor      NativeTaskSupervisorRef `json:"supervisor"`
	RequestedAt     string                  `json:"requested_at"`
}

type NativeTaskSupervisorRef struct {
	ClientExecutable     string                       `json:"client_executable,omitempty"`
	ClientSHA256         string                       `json:"client_sha256,omitempty"`
	DaemonExecutable     string                       `json:"daemon_executable,omitempty"`
	DaemonSHA256         string                       `json:"daemon_sha256,omitempty"`
	ExecutableIdentity   NativeTaskExecutableIdentity `json:"executable_identity,omitempty"`
	ResolutionOS         string                       `json:"resolution_os,omitempty"`
	ResolutionHome       string                       `json:"resolution_home,omitempty"`
	ResolutionDataLocal  string                       `json:"resolution_data_local,omitempty"`
	ResolutionConfig     string                       `json:"resolution_config,omitempty"`
	ResolutionRuntime    string                       `json:"resolution_runtime,omitempty"`
	ResolutionUsername   string                       `json:"resolution_username,omitempty"`
	ResolutionCwd        string                       `json:"resolution_cwd,omitempty"`
	ResolvedConfigSHA256 string                       `json:"resolved_config_sha256,omitempty"`
	Endpoint             string                       `json:"endpoint"`
	ConfigPath           string                       `json:"config_path"`
	ConfigDigest         string                       `json:"config_digest"`
	ObservedVersion      string                       `json:"observed_version"`
}

type NativeTaskTaskConfig struct {
	Interactive          bool                        `json:"interactive,omitempty"`
	Model                string                      `json:"model,omitempty"`
	Effort               string                      `json:"effort,omitempty"`
	Permission           string                      `json:"permission,omitempty"`
	PermissionIntent     *NativeTaskPermissionIntent `json:"permission_intent,omitempty"`
	Budget               string                      `json:"budget,omitempty"`
	OutputSilenceTimeout string                      `json:"output_silence_timeout,omitempty"`
	NativeTimeout        string                      `json:"native_timeout,omitempty"`
	ReviewTarget         *NativeTaskReviewTarget     `json:"review_target,omitempty"`
}

type NativeTaskTaskRecord struct {
	Origin             *NativeTaskGatewayOrigin    `json:"origin,omitempty"`
	ConnectorContext   *NativeTaskConnectorContext `json:"connector_context,omitempty"`
	SchemaVersion      int                         `json:"schema_version"`
	RootID             string                      `json:"root_id"`
	TaskID             string                      `json:"task_id"`
	Provider           string                      `json:"provider"`
	Mode               string                      `json:"mode"`
	CanonicalCwd       string                      `json:"canonical_cwd"`
	CanonicalCwdBase64 string                      `json:"canonical_cwd_base64,omitempty"`
	RequestedConfig    NativeTaskTaskConfig        `json:"requested_config"`
	BudgetNanos        int64                       `json:"budget_nanos"`
	PriorSession       *NativeTaskPriorSession     `json:"prior_session,omitempty"`
	BriefSHA256        string                      `json:"brief_sha256"`
	BriefLength        int64                       `json:"brief_length"`
	Workspace          *NativeTaskWorkspaceBinding `json:"workspace,omitempty"`
	Team               *NativeTaskTeamContext      `json:"team,omitempty"`
	Remote             *NativeTaskRemoteBinding    `json:"remote,omitempty"`
}

type NativeTaskTeamContext struct {
	SchemaVersion int                         `json:"schema_version"`
	Target        NativeTaskTeamTarget        `json:"target"`
	TeamRevision  int64                       `json:"team_revision"`
	TeamName      string                      `json:"team_name"`
	TeamPurpose   string                      `json:"team_purpose"`
	MemberName    string                      `json:"member_name"`
	Roles         []NativeTaskTeamRoleContext `json:"roles"`
	Intent        NativeTaskTeamIntent        `json:"intent"`
}

type NativeTaskTeamIntent struct {
	Provider string               `json:"provider,omitempty"`
	Auto     bool                 `json:"auto,omitempty"`
	Config   NativeTaskTaskConfig `json:"config"`
}

type NativeTaskTeamProject struct {
	Kind string `json:"kind"`
	Path string `json:"path"`
}

type NativeTaskTeamReference struct {
	Scope   string                 `json:"scope"`
	TeamID  string                 `json:"team_id"`
	Project *NativeTaskTeamProject `json:"project,omitempty"`
}

type NativeTaskTeamRoleContext struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Responsibility string `json:"responsibility"`
}

type NativeTaskTeamTarget struct {
	Team      NativeTaskTeamReference `json:"team"`
	MemberID  string                  `json:"member_id"`
	CatalogID string                  `json:"catalog_id,omitempty"`
}

type NativeTaskUsageMetadata struct {
	Scope               string  `json:"scope"`
	Source              string  `json:"source"`
	Reliability         string  `json:"reliability"`
	InputTokens         *int64  `json:"input_tokens,omitempty"`
	OutputTokens        *int64  `json:"output_tokens,omitempty"`
	ThinkingTokens      *int64  `json:"thinking_tokens,omitempty"`
	TotalTokens         *int64  `json:"total_tokens,omitempty"`
	CacheReadTokens     *int64  `json:"cache_read_tokens,omitempty"`
	NumTurns            *int64  `json:"num_turns,omitempty"`
	DurationSeconds     *string `json:"duration_seconds,omitempty"`
	Model               *string `json:"model,omitempty"`
	CacheCreationTokens *int64  `json:"cache_creation_tokens,omitempty"`
	EstimatedCostUSD    *string `json:"estimated_cost_usd,omitempty"`
}

type NativeTaskWorkspaceBinding struct {
	ID            string `json:"id"`
	Reservation   uint64 `json:"reservation"`
	RequestSHA256 string `json:"request_sha256"`
	BudgetNanos   int64  `json:"budget_nanos"`
}

type NativeTaskWorkspaceConstraint struct {
	Token           string `json:"token"`
	RelativeProject string `json:"relative_project"`
}

type NativeTaskdirConnectorClosureKind string

type NativeTaskdirConnectorClosurePendingReason string

type NativeTaskdirConnectorContextObservation struct {
	ContractVersion     int                             `json:"contract_version"`
	Features            []string                        `json:"features"`
	RootToken           string                          `json:"root_token"`
	ProjectToken        string                          `json:"project_token,omitempty"`
	WorkspaceConstraint *NativeTaskWorkspaceConstraint  `json:"workspace_constraint,omitempty"`
	DevicePath          *NativeTaskDevicePathConstraint `json:"device_path,omitempty"`
}

type NativeTaskdirLogDescriptor struct {
	Path      string `json:"path"`
	Available bool   `json:"available"`
	Sealed    bool   `json:"sealed"`
	Size      *int64 `json:"size,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
}

type NativeTasklifecycleContinuationSessionSource string

type NativeTasklifecycleCurrentAttention struct {
	Code       string `json:"code"`
	NextAction string `json:"next_action"`
}

type NativeTasklifecycleCurrentClosureObservation struct {
	State         string                                     `json:"state"`
	Kind          NativeTaskdirConnectorClosureKind          `json:"kind,omitempty"`
	Reference     string                                     `json:"reference,omitempty"`
	PendingReason NativeTaskdirConnectorClosurePendingReason `json:"pending_reason,omitempty"`
}

type NativeTasklifecycleCurrentContinuation struct {
	Resumable         bool                                         `json:"resumable"`
	Mode              string                                       `json:"mode"`
	PredecessorTaskID string                                       `json:"predecessor_task_id,omitempty"`
	SessionSource     NativeTasklifecycleContinuationSessionSource `json:"session_source,omitempty"`
	Reason            string                                       `json:"reason,omitempty"`
}

type NativeTasklifecycleCurrentExecutionObservation struct {
	Permission       string                      `json:"permission"`
	Interactive      bool                        `json:"interactive,omitempty"`
	PermissionIntent *NativeTaskPermissionIntent `json:"permission_intent,omitempty"`
	EffectiveConfig  NativeTaskEffectiveConfig   `json:"effective_config"`
}

type NativeTasklifecycleCurrentProviderObservation struct {
	StartedAt      string `json:"started_at,omitempty"`
	LastOutputAt   string `json:"last_output_at,omitempty"`
	ActivitySource string `json:"activity_source,omitempty"`
	Liveness       string `json:"liveness"`
}

type NativeTasklifecycleCurrentQueueObservation struct {
	ObservedAt    string `json:"observed_at"`
	Matched       bool   `json:"matched"`
	State         string `json:"state"`
	NumericTaskID *int64 `json:"numeric_task_id,omitempty"`
}

type NativeTasklifecycleCurrentStopObservation struct {
	Request     *NativeTaskStopRequestRecord  `json:"request"`
	Observation *NativeTaskStopObservedRecord `json:"observation,omitempty"`
}

type NativeTasklifecycleCurrentTaskObservation struct {
	Version        int                                             `json:"version"`
	ObservedAt     string                                          `json:"observed_at"`
	Source         string                                          `json:"source"`
	Admission      string                                          `json:"admission"`
	Liveness       string                                          `json:"liveness"`
	Publication    string                                          `json:"publication"`
	Status         string                                          `json:"status,omitempty"`
	FailureCode    string                                          `json:"failure_code,omitempty"`
	Queue          *NativeTasklifecycleCurrentQueueObservation     `json:"queue,omitempty"`
	Provider       NativeTasklifecycleCurrentProviderObservation   `json:"provider"`
	Interaction    *NativeTaskInteractionState                     `json:"interaction,omitempty"`
	Continuation   *NativeTasklifecycleCurrentContinuation         `json:"continuation,omitempty"`
	Stops          []NativeTasklifecycleCurrentStopObservation     `json:"stops"`
	Outcome        *NativeTaskOutcomeRecord                        `json:"outcome,omitempty"`
	EvidenceSHA256 string                                          `json:"evidence_sha256,omitempty"`
	Closure        NativeTasklifecycleCurrentClosureObservation    `json:"closure"`
	Execution      *NativeTasklifecycleCurrentExecutionObservation `json:"execution,omitempty"`
	Attention      *NativeTasklifecycleCurrentAttention            `json:"attention,omitempty"`
}

type NativeTaskreadCatalogOperation string

type NativeTaskreadCatalogRequest struct {
	Version           int    `json:"version"`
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

type NativeTaskreadHistoryEntry struct {
	TaskID      string `json:"task_id"`
	Provider    string `json:"provider"`
	Model       string `json:"model"`
	Effort      string `json:"effort"`
	Cwd         string `json:"cwd,omitempty"`
	CwdBase64   string `json:"cwd_base64,omitempty"`
	CreatedAt   string `json:"created_at,omitempty"`
	Admission   string `json:"admission,omitempty"`
	Liveness    string `json:"liveness,omitempty"`
	Publication string `json:"publication,omitempty"`
	Status      string `json:"status,omitempty"`
	FailureCode string `json:"failure_code,omitempty"`
	ObservedAt  string `json:"observed_at,omitempty"`
	Fault       string `json:"fault,omitempty"`
}

type NativeTaskreadHistoryPage struct {
	Entries    []NativeTaskreadHistoryEntry  `json:"entries"`
	NextCursor string                        `json:"next_cursor,omitempty"`
	Progress   NativeTaskreadHistoryProgress `json:"progress"`
	EOF        bool                          `json:"eof"`
	Complete   bool                          `json:"complete"`
}

type NativeTaskreadHistoryProgress struct {
	Indexed    int64  `json:"indexed"`
	Observed   int64  `json:"observed"`
	Faults     int64  `json:"faults"`
	Unobserved int64  `json:"unobserved"`
	LastScan   string `json:"last_scan,omitempty"`
	Incomplete bool   `json:"incomplete"`
}

type NativeTaskreadLogRange struct {
	Stream            string `json:"stream"`
	Offset            int64  `json:"offset"`
	Length            int64  `json:"length"`
	ObservedSize      int64  `json:"observed_size"`
	Sealed            bool   `json:"sealed"`
	WholeSHA256       string `json:"whole_sha256,omitempty"`
	RangeSHA256       string `json:"range_sha256,omitempty"`
	Cursor            string `json:"cursor"`
	Data              []byte `json:"data_base64"`
	EndOfObservedFile bool   `json:"end_of_observed_file"`
}

type NativeTaskreadOperation string

type NativeTaskreadResponse struct {
	Version     int                           `json:"version"`
	Operation   NativeTaskreadOperation       `json:"operation"`
	RootToken   string                        `json:"root_token"`
	TaskID      string                        `json:"task_id,omitempty"`
	Task        *NativeTaskreadTaskDetails    `json:"task,omitempty"`
	History     *NativeTaskreadHistoryPage    `json:"history,omitempty"`
	Interaction *NativeTaskInteractionState   `json:"interaction,omitempty"`
	Events      *[]NativeTaskInteractionEvent `json:"events,omitempty"`
	EventCursor *uint64                       `json:"event_cursor,omitempty"`
	Logs        *[]NativeTaskdirLogDescriptor `json:"logs,omitempty"`
	LogRange    *NativeTaskreadLogRange       `json:"log_range,omitempty"`
	ResultRange *NativeResultreadRange        `json:"result_range,omitempty"`
}

type NativeTaskreadTaskDetails struct {
	Request         *NativeTaskTaskRecord     `json:"request"`
	EffectiveConfig NativeTaskEffectiveConfig `json:"effective_config"`
	Containment     string                    `json:"containment"`
	Approval        string                    `json:"approval"`
	CreatedAt       string                    `json:"created_at"`
	SpecSHA256      string                    `json:"spec_sha256"`
	MetaSHA256      string                    `json:"meta_sha256"`
}

type NativeTeamsContractExecutionDefaults struct {
	Provider string `json:"provider"`
	Model    string `json:"model,omitempty"`
	Effort   string `json:"effort,omitempty"`
}

type NativeTeamsContractMember struct {
	ID                string                                `json:"id"`
	Name              string                                `json:"name"`
	RoleIDs           []string                              `json:"role_ids"`
	ExecutionDefaults *NativeTeamsContractExecutionDefaults `json:"execution_defaults,omitempty"`
}

type NativeTeamsContractMemberUnavailable string

type NativeTeamsContractRecord struct {
	Reference  NativeTaskTeamReference `json:"reference"`
	Revision   int64                   `json:"revision"`
	Definition NativeTeamsContractTeam `json:"definition"`
}

type NativeTeamsContractRole struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Responsibility string `json:"responsibility"`
}

type NativeTeamsContractTeam struct {
	SchemaVersion     int                                  `json:"schema_version"`
	ID                string                               `json:"id"`
	Name              string                               `json:"name"`
	Purpose           string                               `json:"purpose"`
	Roles             []NativeTeamsContractRole            `json:"roles"`
	Members           []NativeTeamsContractMember          `json:"members"`
	MemberUnavailable NativeTeamsContractMemberUnavailable `json:"member_unavailable,omitempty"`
}

type NativeWorkspaceCaptureReceipt NativeWorkspaceContractCaptureReceipt

type NativeWorkspaceOperationResult NativeWorkspaceContractOperationResult

type NativeWorkspaceContractArtifact struct {
	Name      string `json:"name"`
	Length    int64  `json:"length"`
	SHA256    string `json:"sha256,omitempty"`
	Omitted   string `json:"omitted,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

type NativeWorkspaceContractCaptureCandidate struct {
	SchemaVersion int                                     `json:"schema_version"`
	WorkspaceID   string                                  `json:"workspace_id"`
	OperationID   string                                  `json:"operation_id"`
	Subject       NativeWorkspaceContractSubject          `json:"subject"`
	BaseOID       string                                  `json:"base_oid"`
	ObservedHEAD  string                                  `json:"observed_head"`
	TreeOID       string                                  `json:"tree_oid"`
	SnapshotRef   string                                  `json:"snapshot_ref"`
	ObjectFormat  string                                  `json:"object_format"`
	IndexSHA256   string                                  `json:"index_sha256,omitempty"`
	Turn          *NativeWorkspaceContractTurnObservation `json:"turn,omitempty"`
}

type NativeWorkspaceContractCaptureReceipt struct {
	LifetimeClosure   NativeTaskLifetimeClosureKind            `json:"lifetime_closure,omitempty"`
	SchemaVersion     int                                      `json:"schema_version"`
	WorkspaceID       string                                   `json:"workspace_id"`
	OperationID       string                                   `json:"operation_id"`
	Subject           NativeWorkspaceContractSubject           `json:"subject"`
	Status            string                                   `json:"status"`
	ReasonCode        string                                   `json:"reason_code,omitempty"`
	Candidate         *NativeWorkspaceContractCaptureCandidate `json:"candidate,omitempty"`
	Artifacts         []NativeWorkspaceContractArtifact        `json:"artifacts,omitempty"`
	TerminationSHA256 string                                   `json:"termination_sha256,omitempty"`
	WorkerWaitSHA256  string                                   `json:"worker_wait_sha256,omitempty"`
	UnlaunchedSHA256  string                                   `json:"unlaunched_sha256,omitempty"`
}

type NativeWorkspaceContractOperationResult struct {
	SchemaVersion int                               `json:"schema_version"`
	OperationID   string                            `json:"operation_id"`
	RequestSHA256 string                            `json:"request_sha256"`
	Status        string                            `json:"status"`
	ReasonCode    string                            `json:"reason_code,omitempty"`
	CommandExit   *int                              `json:"command_exit,omitempty"`
	Artifacts     []NativeWorkspaceContractArtifact `json:"artifacts,omitempty"`
}

type NativeWorkspaceContractSubject struct {
	Kind   string `json:"kind"`
	ID     string `json:"id"`
	SHA256 string `json:"sha256"`
}

type NativeWorkspaceContractTurnObservation struct {
	Status           string `json:"status"`
	ReasonCode       string `json:"reason_code,omitempty"`
	BaselineRef      string `json:"baseline_ref,omitempty"`
	StartHEAD        string `json:"start_head,omitempty"`
	StartTreeOID     string `json:"start_tree_oid,omitempty"`
	StartIndexSHA256 string `json:"start_index_sha256,omitempty"`
	Content          string `json:"content,omitempty"`
	HEAD             string `json:"head,omitempty"`
	Index            string `json:"index,omitempty"`
}

type NativeWorkspacesArtifactDescription struct {
	Name          string `json:"name"`
	Length        int64  `json:"length"`
	SHA256        string `json:"sha256,omitempty"`
	Omitted       string `json:"omitted,omitempty"`
	Truncated     bool   `json:"truncated,omitempty"`
	OperationID   string `json:"operation_id"`
	Path          string `json:"path,omitempty"`
	PathBase64    string `json:"path_base64,omitempty"`
	EvidenceState string `json:"evidence_state"`
}

type NativeWorkspacesCheckpointDescription struct {
	ID          string                                        `json:"id"`
	Selection   string                                        `json:"selection"`
	WorkspaceID string                                        `json:"workspace_id,omitempty"`
	Cwd         string                                        `json:"cwd,omitempty"`
	CwdBase64   string                                        `json:"cwd_base64,omitempty"`
	State       string                                        `json:"state"`
	ReasonCode  string                                        `json:"reason_code,omitempty"`
	SnapshotRef string                                        `json:"snapshot_ref,omitempty"`
	CommitOID   string                                        `json:"commit_oid,omitempty"`
	Usable      bool                                          `json:"usable"`
	Removal     *NativeWorkspacesCheckpointRemovalDescription `json:"removal,omitempty"`
}

type NativeWorkspacesCheckpointRemovalDescription struct {
	OperationID string `json:"operation_id"`
	Attempts    uint64 `json:"attempts"`
	State       string `json:"state"`
	ReasonCode  string `json:"reason_code,omitempty"`
}

type NativeWorkspacesDescription struct {
	ID                    string                                `json:"id"`
	Isolation             string                                `json:"isolation"`
	State                 string                                `json:"state"`
	Path                  string                                `json:"path,omitempty"`
	PathBase64            string                                `json:"path_base64,omitempty"`
	CanonicalCwd          string                                `json:"canonical_cwd,omitempty"`
	CanonicalCwdBase64    string                                `json:"canonical_cwd_base64,omitempty"`
	SourceRoot            string                                `json:"source_root,omitempty"`
	SourceRootBase64      string                                `json:"source_root_base64,omitempty"`
	SourceChangesExcluded bool                                  `json:"source_changes_excluded"`
	BaseOID               string                                `json:"base_oid,omitempty"`
	BaseRef               string                                `json:"base_ref,omitempty"`
	OperationID           string                                `json:"operation_id,omitempty"`
	Operation             *NativeWorkspaceOperationResult       `json:"operation,omitempty"`
	Capture               *NativeWorkspaceCaptureReceipt        `json:"capture,omitempty"`
	NextAction            string                                `json:"next_action,omitempty"`
	ReasonCode            string                                `json:"reason_code,omitempty"`
	EvidenceState         string                                `json:"evidence_state"`
	Artifacts             []NativeWorkspacesArtifactDescription `json:"artifacts,omitempty"`
}
