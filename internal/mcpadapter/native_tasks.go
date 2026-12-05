package mcpadapter

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/gateway"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

type nativeReadTools interface {
	ObserveNativeTask(context.Context, domain.Actor, domain.DeviceID, protocol.NativeTaskQuery) (gateway.MetadataObservation[protocol.NativeTaskPage], error)
	ObserveNativeCatalog(context.Context, domain.Actor, domain.DeviceID, protocol.NativeCatalogQuery) (gateway.MetadataObservation[domain.NativeCatalogRead], error)
	metadataChecker
}

// NativeTaskRef is a read selector. No mutation or admission accepts it.
type NativeTaskRef struct {
	DeviceID string `json:"device_id"`
	TaskID   string `json:"task_id"`
}

type NativeHistoryInput struct {
	DeviceID    string `json:"device_id"`
	Cursor      string `json:"cursor,omitempty"`
	Limit       int    `json:"limit,omitempty"`
	Search      string `json:"search,omitempty"`
	Admission   string `json:"admission,omitempty"`
	Liveness    string `json:"liveness,omitempty"`
	Publication string `json:"publication,omitempty"`
	Status      string `json:"status,omitempty"`
}
type NativeEventsInput struct {
	NativeTaskRef
	After uint64 `json:"after,omitempty"`
}
type NativeLogsInput struct {
	NativeTaskRef
	Stream string `json:"stream,omitempty"`
	Cursor string `json:"cursor,omitempty"`
	Offset *int64 `json:"offset,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}
type NativeResultInput struct {
	NativeTaskRef
	Descriptor protocol.Descriptor `json:"descriptor"`
	Offset     int64               `json:"offset,omitempty"`
	Limit      int                 `json:"limit,omitempty"`
}

type NativeTaskData struct {
	source      gateway.MetadataSource
	DeviceID    string                               `json:"device_id"`
	TaskID      string                               `json:"task_id,omitempty"`
	Operation   string                               `json:"operation"`
	ObservedAt  time.Time                            `json:"observed_at"`
	Task        *domain.NativeTaskreadTaskDetails    `json:"task,omitempty"`
	Context     *NativeContextSummary                `json:"context,omitempty"`
	History     *domain.NativeTaskreadHistoryPage    `json:"history,omitempty"`
	Current     *domain.NativeTaskFacts              `json:"current,omitempty"`
	Interaction *domain.NativeTaskInteractionState   `json:"interaction,omitempty"`
	Events      *[]domain.NativeTaskInteractionEvent `json:"events,omitempty"`
	EventCursor *uint64                              `json:"event_cursor,omitempty"`
	Logs        *[]domain.NativeTaskdirLogDescriptor `json:"logs,omitempty"`
	LogRange    *domain.NativeTaskreadLogRange       `json:"log_range,omitempty"`
	ResultRange *domain.NativeResultreadRange        `json:"result_range,omitempty"`
}

func (a *Adapter) registerNativeReadTools() error {
	if _, ok := a.options.Workspaces.(nativeReadTools); !ok {
		return nil
	}
	scopes := []domain.Scope{domain.TaskRead}
	hints := toolHints{ReadOnly: true, Idempotent: true}
	return errors.Join(
		register(a, "list_native_tasks", "Read one page of local Native task history on the explicit device. Follow next_cursor until EOF and require complete before claiming a complete scan. This creates no Gateway operation.", scopes, hints, a.nativeHistory),
		register(a, "get_native_task", "Read an immutable Native request and effective configuration by device and task ID. A known attributed task retains its original operation authorization. This read selector grants no mutation authority.", scopes, hints, a.nativeTask),
		register(a, "get_native_task_status", "Observe current Native task facts without repair, resume, launch or stop. Provider liveness, queue activity, accepted outcome and closure are separate dated facts.", scopes, hints, a.nativeTaskStatus),
		register(a, "get_native_task_events", "Read the next bounded Native interaction event page after the retained sequence. An empty page is an observation, not a watch or closure claim.", scopes, hints, a.nativeEvents),
		register(a, "read_native_task_logs", "Omit stream for log descriptors; otherwise read an exact bounded stdout/stderr range. Continue the returned cursor to end_of_observed_file. Sealed is separate from the current observed end.", scopes, hints, a.nativeLogs),
		register(a, "read_native_task_result", "Read verified canonical Native result bytes using the retained descriptor. Continue next_offset until EOF; each page rechecks current authorization and verifies the whole payload.", scopes, hints, a.nativeResult),
		register(a, "read_native_catalog", "Read one entry or page from the closed Native metadata catalog: providers, capabilities, context, workspaces, workspace, checkpoints, checkpoint, teams, team, team-default, schedules, schedule, schedule-health, schedule-policy, schedule-history or schedule-execution. For capabilities, id names the Native provider. No repair or mutation is performed. Paths accept exact canonical base64 for Unix byte names.", scopes, hints, a.nativeCatalog),
	)
}

func (a *Adapter) nativeHistory(ctx context.Context, actor domain.Actor, i NativeHistoryInput) (NativeTaskData, error) {
	return a.nativeRead(ctx, actor, i.DeviceID, protocol.NativeTaskQuery{Operation: "list", Cursor: i.Cursor, Limit: i.Limit, Search: i.Search, Admission: i.Admission, Liveness: i.Liveness, Publication: i.Publication, Status: i.Status})
}

func (a *Adapter) nativeTask(ctx context.Context, actor domain.Actor, i NativeTaskRef) (NativeTaskData, error) {
	return a.nativeRead(ctx, actor, i.DeviceID, protocol.NativeTaskQuery{Operation: "show", TaskID: i.TaskID})
}

func (a *Adapter) nativeTaskStatus(ctx context.Context, actor domain.Actor, i NativeTaskRef) (NativeTaskData, error) {
	return a.nativeRead(ctx, actor, i.DeviceID, protocol.NativeTaskQuery{Operation: "status", TaskID: i.TaskID})
}

func (a *Adapter) nativeEvents(ctx context.Context, actor domain.Actor, i NativeEventsInput) (NativeTaskData, error) {
	return a.nativeRead(ctx, actor, i.DeviceID, protocol.NativeTaskQuery{Operation: "events", TaskID: i.TaskID, After: i.After})
}

func (a *Adapter) nativeLogs(ctx context.Context, actor domain.Actor, i NativeLogsInput) (NativeTaskData, error) {
	q := protocol.NativeTaskQuery{Operation: "logs", TaskID: i.TaskID, Stream: i.Stream, Cursor: i.Cursor, Limit: i.Limit}
	if i.Offset != nil {
		q.Offset, q.OffsetSet = *i.Offset, true
	}
	return a.nativeRead(ctx, actor, i.DeviceID, q)
}

func (a *Adapter) nativeResult(ctx context.Context, actor domain.Actor, i NativeResultInput) (NativeTaskData, error) {
	return a.nativeRead(ctx, actor, i.DeviceID, protocol.NativeTaskQuery{Operation: "result", TaskID: i.TaskID, Descriptor: &i.Descriptor, Offset: i.Offset, Limit: i.Limit})
}

func (a *Adapter) nativeRead(ctx context.Context, actor domain.Actor, device string, q protocol.NativeTaskQuery) (NativeTaskData, error) {
	if domain.CredentialToken(device) != nil || q.Validate() != nil {
		return NativeTaskData{}, domain.ErrInvalid
	}
	tools, ok := a.options.Workspaces.(nativeReadTools)
	if !ok {
		return NativeTaskData{}, &gateway.RemoteError{Failure: protocol.Failure{Code: "unsupported_feature", NextAction: "upgrade_gateway"}}
	}
	observed, err := tools.ObserveNativeTask(ctx, actor, domain.DeviceID(device), q)
	if err != nil {
		return NativeTaskData{}, err
	}
	source, page := observed.Source, observed.Value
	source.Tasks = slices.Clone(source.Tasks)
	if !metadataSourceMatches(source, domain.DeviceID(device), protocol.NativeTaskReadOp) || source.Task != domain.TaskID(q.TaskID) || page.ValidateFor(q, string(source.Binding.Route.Root)) != nil {
		return NativeTaskData{}, domain.Reject(domain.EvidenceInvalid)
	}
	if q.Operation == "list" && !nativeHistorySourceMatches(page.Read.History, source.Tasks) {
		return NativeTaskData{}, domain.Reject(domain.EvidenceInvalid)
	}
	r := page.Read
	result := NativeTaskData{source: source, DeviceID: device, TaskID: r.TaskID, Operation: q.Operation, ObservedAt: page.ObservedAt, Task: r.Task, History: r.History, Current: page.Current, Interaction: r.Interaction, Events: r.Events, EventCursor: r.EventCursor, Logs: r.Logs, LogRange: r.LogRange, ResultRange: r.ResultRange}
	if r.Task != nil && r.Task.Request != nil {
		details, request := *r.Task, *r.Task.Request
		if c := request.ConnectorContext; c != nil {
			result.Context = &NativeContextSummary{DevicePath: c.DevicePath}
			if c.WorkspaceConstraint != nil {
				result.Context.RelativeProject = c.WorkspaceConstraint.RelativeProject
			}
		}
		request.Origin, request.ConnectorContext = nil, nil
		details.Request = &request
		result.Task = &details
	}
	return result, nil
}

func nativeHistorySourceMatches(page *domain.NativeTaskreadHistoryPage, ids []domain.TaskID) bool {
	if page == nil || len(page.Entries) != len(ids) {
		return false
	}
	for i, row := range page.Entries {
		if row.TaskID != string(ids[i]) {
			return false
		}
	}
	return true
}

func (o NativeTaskData) responseAuthority(ctx context.Context, a *Adapter, actor domain.Actor) error {
	tools, ok := a.options.Workspaces.(nativeReadTools)
	if !ok {
		return domain.Reject(domain.EvidenceInvalid)
	}
	return tools.CheckMetadataObservation(ctx, actor, o.source, nil)
}
