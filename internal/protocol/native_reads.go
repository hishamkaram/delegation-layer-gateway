package protocol

import (
	"encoding/base64"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
)

const (
	NativeTaskReadOp    Operation = "native_task_read"
	NativeCatalogReadOp Operation = "native_catalog_read"
	ReplyInteraction    Operation = "reply_interaction"
	SteerInteraction    Operation = "steer_interaction"
)

// NativeTaskQuery identifies only a read within the profile-selected root. It
// cannot encode origin adoption, launch, recovery or a mutation command.
type NativeTaskQuery struct {
	Operation   string      `json:"operation"`
	TaskID      string      `json:"task_id,omitempty"`
	Cursor      string      `json:"cursor,omitempty"`
	Limit       int         `json:"limit,omitempty"`
	Search      string      `json:"search,omitempty"`
	Admission   string      `json:"admission,omitempty"`
	Liveness    string      `json:"liveness,omitempty"`
	Publication string      `json:"publication,omitempty"`
	Status      string      `json:"status,omitempty"`
	After       uint64      `json:"after,omitempty"`
	Stream      string      `json:"stream,omitempty"`
	Offset      int64       `json:"offset,omitempty"`
	OffsetSet   bool        `json:"offset_set,omitempty"`
	Descriptor  *Descriptor `json:"descriptor,omitempty"`
}

func (q NativeTaskQuery) Validate() error {
	if len(q.Cursor) > 4096 || len(q.Search) > 512 || q.Limit < 0 || q.Offset < 0 {
		return ErrInvalid
	}
	if q.Operation == "list" {
		return q.validateListSelection()
	}
	if !lowerHex(q.TaskID, 32) || q.Search != "" || q.Admission != "" || q.Liveness != "" || q.Publication != "" || q.Status != "" {
		return ErrInvalid
	}
	return q.validateReadOperation()
}

func (q NativeTaskQuery) validateListSelection() error {
	if q.TaskID != "" || q.Limit > 200 || q.After != 0 || q.Stream != "" || q.Offset != 0 || q.OffsetSet || q.Descriptor != nil {
		return ErrInvalid
	}
	return nil
}

func (q NativeTaskQuery) validateReadOperation() error {
	switch q.Operation {
	case "show", "status":
		if q.After != 0 {
			return ErrInvalid
		}
		return q.validateMetadataSelection()
	case "events":
		return q.validateMetadataSelection()
	case "logs":
		return q.validateLogSelection()
	case "result":
		return q.validateResultSelection()
	default:
		return ErrInvalid
	}
}

func (q NativeTaskQuery) validateMetadataSelection() error {
	if q.Cursor != "" || q.Limit != 0 || q.Stream != "" || q.Offset != 0 || q.OffsetSet || q.Descriptor != nil {
		return ErrInvalid
	}
	return nil
}

func (q NativeTaskQuery) validateLogSelection() error {
	if q.After != 0 || q.Descriptor != nil || q.Limit > MaxFileReadBytes || q.Stream != "" && q.Stream != "stdout" && q.Stream != "stderr" {
		return ErrInvalid
	}
	if q.Stream == "" && (q.Cursor != "" || q.Limit != 0 || q.Offset != 0 || q.OffsetSet) {
		return ErrInvalid
	}
	return nil
}

func (q NativeTaskQuery) validateResultSelection() error {
	if q.Descriptor == nil || q.Descriptor.Validate() != nil || q.Offset > q.Descriptor.Length || q.Cursor != "" || q.After != 0 || q.Stream != "" || q.Limit > MaxFileReadBytes {
		return ErrInvalid
	}
	return nil
}

type NativeTaskPage struct {
	Read       domain.NativeTaskRead   `json:"read"`
	Current    *domain.NativeTaskFacts `json:"current,omitempty"`
	ObservedAt time.Time               `json:"observed_at"`
}

func (p NativeTaskPage) ValidateFor(q NativeTaskQuery, root string) error {
	if p.validateTaskHeader(q, root) != nil {
		return ErrInvalid
	}
	switch q.Operation {
	case "list":
		return validateNativeHistory(p.Read.History, q.Limit)
	case "status":
		if p.Current == nil || p.Current.ValidateFor(q.TaskID, "") != nil {
			return ErrInvalid
		}
	case "show":
		if p.Read.Task == nil || p.Read.Task.Request == nil || p.Read.Task.Request.TaskID != q.TaskID || !lowerHex(p.Read.Task.SpecSHA256, 64) {
			return ErrInvalid
		}
	case "events":
		return validateNativeEvents(p.Read, q.After)
	case "logs":
		return validateNativeLog(p.Read, q)
	case "result":
		return validateNativeResult(p.Read, q)
	default:
		return ErrInvalid
	}
	return nil
}

func (p NativeTaskPage) validateTaskHeader(q NativeTaskQuery, root string) error {
	if q.Validate() != nil || !nativeTaskPayload(p, q) || p.ObservedAt.IsZero() || p.Read.Version != 1 || string(p.Read.Operation) != q.Operation || p.Read.RootToken != root || p.Read.TaskID != q.TaskID {
		return ErrInvalid
	}
	return nil
}

func validateNativeResult(read domain.NativeTaskRead, q NativeTaskQuery) error {
	if read.ResultRange == nil {
		return ErrInvalid
	}
	r := read.ResultRange
	limit := q.Limit
	if limit == 0 {
		limit = MaxFileReadBytes
	}
	result := ResultRange{Descriptor: Descriptor{SHA256: r.Descriptor.SHA256, Length: r.Descriptor.Length}, Offset: r.Offset, NextOffset: r.NextOffset, DataBase64: base64.StdEncoding.EncodeToString(r.Data), EOF: r.EOF}
	return result.ValidateDataFor(*q.Descriptor, q.Offset, limit)
}

func validateNativeEvents(read domain.NativeTaskRead, after uint64) error {
	if read.Events == nil || read.EventCursor == nil || len(*read.Events) > 100 || *read.EventCursor < after {
		return ErrInvalid
	}
	cursor := after
	for _, event := range *read.Events {
		if event.Sequence <= cursor {
			return ErrInvalid
		}
		cursor = event.Sequence
	}
	if *read.EventCursor != cursor {
		return ErrInvalid
	}
	return nil
}

func nativeTaskPayload(p NativeTaskPage, q NativeTaskQuery) bool {
	r := p.Read
	count := 0
	for _, present := range []bool{r.Task != nil, r.History != nil, r.Interaction != nil, r.Events != nil, r.EventCursor != nil, r.Logs != nil, r.LogRange != nil, r.ResultRange != nil} {
		if present {
			count++
		}
	}
	if q.Operation == "status" {
		return count == 0 && p.Current != nil
	}
	if p.Current != nil {
		return false
	}
	if q.Operation == "events" {
		return count == 3 && r.Interaction != nil && r.Events != nil && r.EventCursor != nil
	}
	return count == 1
}

func validateNativeHistory(page *domain.NativeTaskreadHistoryPage, limit int) error {
	if limit == 0 {
		limit = 50
	}
	if page == nil || len(page.Entries) > limit || page.EOF != (page.NextCursor == "") || page.Complete != (page.EOF && !page.Progress.Incomplete) {
		return ErrInvalid
	}
	for _, entry := range page.Entries {
		if !lowerHex(entry.TaskID, 32) {
			return ErrInvalid
		}
	}
	return nil
}

func validateNativeLog(read domain.NativeTaskRead, q NativeTaskQuery) error {
	if q.Stream == "" {
		if read.Logs == nil || read.LogRange != nil {
			return ErrInvalid
		}
		return nil
	}
	r := read.LogRange
	limit := q.Limit
	if limit == 0 {
		limit = MaxFileReadBytes
	}
	if r == nil || r.Stream != q.Stream || (q.OffsetSet || q.Cursor == "") && r.Offset != q.Offset {
		return ErrInvalid
	}
	if validateNativeLogRange(r, limit) != nil {
		return ErrInvalid
	}

	if r.RangeSHA256 != "" && r.RangeSHA256 != domain.Hash(r.Data).Hex() {
		return ErrInvalid
	}
	return nil
}

func validateNativeLogRange(r *domain.NativeTaskreadLogRange, limit int) error {
	if r.Offset < 0 || r.Length != int64(len(r.Data)) || len(r.Data) > limit || r.ObservedSize < 0 || r.Offset > r.ObservedSize || r.Length > r.ObservedSize-r.Offset || r.EndOfObservedFile != (r.Offset+r.Length == r.ObservedSize) || r.Cursor == "" || !r.EndOfObservedFile && r.Length == 0 {
		return ErrInvalid
	}
	return nil
}

type NativeCatalogQuery struct {
	Operation string                      `json:"operation"`
	Request   domain.NativeCatalogRequest `json:"request"`
}

func (q NativeCatalogQuery) Validate() error {
	request := q.Request
	if request.Version != 1 || request.Limit < 0 || request.Limit > 50 || len(request.Cursor) > 4096 {
		return ErrInvalid
	}
	if q.validateCatalogFields() != nil {
		return ErrInvalid
	}
	if q.Operation != "capabilities" && request.ID != "" && !lowerHex(request.ID, 32) || request.OperationID != "" && !lowerHex(request.OperationID, 32) {
		return ErrInvalid
	}
	switch q.Operation {
	case "workspace", "checkpoint", "schedule", "schedule-health", "schedule-policy", "schedule-history", "schedule-execution":
		if request.ID == "" {
			return ErrInvalid
		}
	}
	return validateCatalogPaths(request)
}

func validateCatalogPaths(request domain.NativeCatalogRequest) error {
	for _, path := range []struct{ text, encoded string }{{request.Cwd, request.CwdBase64}, {request.ProjectRoot, request.ProjectRootBase64}} {
		if path.text != "" || path.encoded != "" {
			if _, err := domain.DecodeDevicePath(path.text, path.encoded); err != nil {
				return ErrInvalid
			}
		}
	}
	return nil
}

func (q NativeCatalogQuery) validateCatalogFields() error {
	request := q.Request

	remaining := request
	remaining.Version = 0
	switch q.Operation {
	case "providers":
	case "capabilities":
		if !identifier(request.ID) {
			return ErrInvalid
		}
		remaining.ID = ""
	case "context":
		remaining.Cwd, remaining.CwdBase64 = "", ""
	case "workspaces", "checkpoints", "schedules":
		remaining.Cursor, remaining.Limit = "", 0
	case "workspace":
		remaining.ID, remaining.OperationID = "", ""
	case "checkpoint", "schedule", "schedule-health", "schedule-policy", "schedule-execution":
		remaining.ID = ""
	case "teams":
		remaining.Cursor, remaining.Limit, remaining.Cwd, remaining.CwdBase64, remaining.ProjectRoot, remaining.ProjectRootBase64 = "", 0, "", "", "", ""
	case "team":
		remaining.Scope, remaining.TeamID, remaining.Cwd, remaining.CwdBase64, remaining.ProjectRoot, remaining.ProjectRootBase64 = "", "", "", "", "", ""
	case "team-default":
		remaining.Cwd, remaining.CwdBase64, remaining.ProjectRoot, remaining.ProjectRootBase64 = "", "", "", ""
	case "schedule-history":
		remaining.ID, remaining.Cursor, remaining.Limit = "", "", 0
	default:
		return ErrInvalid
	}
	if remaining != (domain.NativeCatalogRequest{}) {
		return ErrInvalid
	}
	return nil
}

func ValidateNativeCatalog(value domain.NativeCatalogRead, q NativeCatalogQuery, root string) error {
	if q.Validate() != nil || value.Version != 1 || string(value.Operation) != q.Operation || value.RootToken != root {
		return ErrInvalid
	}
	if observed, err := time.Parse(time.RFC3339Nano, value.ObservedAt); err != nil || observed.IsZero() {
		return ErrInvalid
	}
	count := 0
	for _, present := range []bool{value.Context != nil, value.Workspaces != nil, value.Workspace != nil, value.Checkpoints != nil, value.Checkpoint != nil, value.Teams != nil, value.Team != nil, value.TeamDefault != nil, value.Schedules != nil, value.Schedule != nil, value.ScheduleHealth != nil, value.SchedulePolicy != nil, value.ScheduleHistory != nil, value.ScheduleExecution != nil, value.Providers != nil, value.Capability != nil} {
		if present {
			count++
		}
	}
	if count != 1 {
		return ErrInvalid
	}
	return validateCatalogSelection(value, q.Operation)
}

func validateCatalogSelection(value domain.NativeCatalogRead, operation string) error {
	selected := map[string]bool{"providers": value.Providers != nil, "capabilities": value.Capability != nil, "context": value.Context != nil, "workspaces": value.Workspaces != nil, "workspace": value.Workspace != nil, "checkpoints": value.Checkpoints != nil, "checkpoint": value.Checkpoint != nil, "teams": value.Teams != nil, "team": value.Team != nil, "team-default": value.TeamDefault != nil, "schedules": value.Schedules != nil, "schedule": value.Schedule != nil, "schedule-health": value.ScheduleHealth != nil, "schedule-policy": value.SchedulePolicy != nil, "schedule-history": value.ScheduleHistory != nil, "schedule-execution": value.ScheduleExecution != nil}
	if !selected[operation] {
		return ErrInvalid
	}
	if value.Providers != nil && len(*value.Providers) > 100 {
		return ErrInvalid
	}
	return nil
}

type InteractionControl struct {
	Task    TaskBinding                     `json:"task"`
	Message domain.NativeInteractionMessage `json:"message"`
}

func (c InteractionControl) ValidateFor(operation Operation) error {
	if c.Task.Validate(true) != nil || !lowerHex(c.Message.ID, 32) || c.Message.TurnID != "" {
		return ErrInvalid
	}
	if operation == ReplyInteraction {
		return c.validateReplyMessage()
	}
	if operation == SteerInteraction {
		return c.validateSteerMessage()
	}
	return ErrInvalid
}

func (c InteractionControl) validateReplyMessage() error {
	m := c.Message
	if m.Kind != "reply" || m.RequestID == "" || len(m.RequestID) > 4096 || !utf8.ValidString(m.RequestID) || len(m.Answers) == 0 || m.Text != "" {
		return ErrInvalid
	}
	for question, answers := range m.Answers {
		if question == "" || !utf8.ValidString(question) || len(answers) == 0 {
			return ErrInvalid
		}
		for _, answer := range answers {
			if strings.TrimSpace(answer) == "" || !utf8.ValidString(answer) {
				return ErrInvalid
			}
		}
	}
	if _, err := Encode(m.Answers, 256<<10); err != nil {
		return ErrInvalid
	}
	return nil
}

func (c InteractionControl) validateSteerMessage() error {
	m := c.Message
	if m.Kind != "steer" || strings.TrimSpace(m.Text) == "" || !utf8.ValidString(m.Text) || len(m.Text) > 256<<10 || m.Answers != nil || m.RequestID != "" {
		return ErrInvalid
	}
	return nil
}

type InteractionReply struct {
	Task        TaskBinding                      `json:"task"`
	Interaction *domain.NativeInteractionState   `json:"interaction,omitempty"`
	Delivery    domain.NativeInteractionDelivery `json:"delivery"`
}

func (r InteractionReply) ValidateFor(c InteractionControl) error {
	if r.Task != c.Task || r.Interaction != nil || r.Delivery.MessageID != c.Message.ID {
		return ErrInvalid
	}
	switch r.Delivery.State {
	case "queued", "unknown", "sent", "acknowledged", "rejected":
		return nil
	default:
		return ErrInvalid
	}
}
