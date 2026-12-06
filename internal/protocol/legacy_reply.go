package protocol

import (
	"encoding/json"
	"time"
)

// These are frozen JSON shapes from a3ab93c, before wire3. Reusing the expanded
// DTOs would make new optional fields silently valid on old connections.
type (
	legacyWireSelection struct {
		ScopeID            string `json:"scope_id"`
		RelativePath       string `json:"relative_path,omitempty"`
		RelativePathBase64 string `json:"relative_path_base64,omitempty"`
	}
	legacyWireRoute struct {
		Version        int                 `json:"version"`
		Selection      legacyWireSelection `json:"selection"`
		WorkspaceGuard string              `json:"workspace_guard,omitempty"`
		GuardFormat    string              `json:"guard_format"`
	}
	legacyWireTask struct {
		Route      legacyWireRoute `json:"route,omitzero"`
		TaskID     string          `json:"task_id"`
		Context    ContextBinding  `json:"context"`
		Origin     Origin          `json:"origin"`
		SpecSHA256 string          `json:"spec_sha256,omitempty"`
	}
	legacyWireTaskObservation struct {
		Task                    legacyWireTask    `json:"task"`
		BriefSHA256             string            `json:"brief_sha256,omitempty"`
		Resolution              string            `json:"resolution"`
		Admission               string            `json:"admission"`
		Liveness                string            `json:"liveness"`
		Publication             string            `json:"publication"`
		Verdict                 string            `json:"verdict,omitempty"`
		Result                  *Descriptor       `json:"result,omitempty"`
		Stop                    *StopObservation  `json:"stop,omitempty"`
		ExecutionClosure        *ExecutionClosure `json:"execution_closure,omitempty"`
		ExecutionClosurePending string            `json:"execution_closure_pending,omitempty"`
	}
)

type (
	legacyWireProvider struct {
		Provider         string   `json:"provider"`
		SupportedModes   []string `json:"supported_modes"`
		SupportedOptions []string `json:"supported_options"`
		RequiredOptions  []string `json:"required_options,omitempty"`
		Continuation     string   `json:"continuation"`
		Authentication   string   `json:"authentication"`
	}
	legacyWireSelectionObservation struct {
		Selection           legacyWireSelection  `json:"selection"`
		Context             ContextBinding       `json:"context"`
		WorkspaceGuard      string               `json:"workspace_guard,omitempty"`
		AdmissionOpen       bool                 `json:"admission_open"`
		AdmissionGeneration string               `json:"admission_generation"`
		Features            []string             `json:"features"`
		Providers           []legacyWireProvider `json:"providers"`
		ObservedAt          time.Time            `json:"observed_at"`
	}
	legacyWireFileEntry struct {
		Name               *string        `json:"name,omitempty"`
		NameBase64         string         `json:"name_base64"`
		RelativePath       *string        `json:"relative_path,omitempty"`
		RelativePathBase64 string         `json:"relative_path_base64"`
		Kind               string         `json:"kind"`
		Size               int64          `json:"size"`
		ModifiedAt         time.Time      `json:"modified_at"`
		Version            string         `json:"version"`
		Git                *GitInspection `json:"git,omitempty"`
	}
	legacyWireDirectory struct {
		Entries    []legacyWireFileEntry `json:"entries"`
		Version    string                `json:"version"`
		NextCursor string                `json:"next_cursor,omitempty"`
		EOF        bool                  `json:"eof"`
	}
	legacyWireInspection struct {
		Entry legacyWireFileEntry `json:"entry"`
		Git   *GitInspection      `json:"git,omitempty"`
	}
	legacyWireFilesystem struct {
		SchemaVersion int                     `json:"schema_version"`
		Operation     string                  `json:"operation"`
		ObservedAt    time.Time               `json:"observed_at"`
		List          *legacyWireDirectory    `json:"list,omitempty"`
		Read          *FileRange              `json:"read,omitempty"`
		Inspect       *legacyWireInspection   `json:"inspect,omitempty"`
		Scopes        *FilesystemScopesResult `json:"scopes,omitempty"`
	}
	legacyWireCapabilities struct {
		ObservedAt    time.Time             `json:"observed_at"`
		Root          *RootCapability       `json:"root,omitempty"`
		Workspaces    []WorkspaceCapability `json:"workspaces"`
		ProjectBudget *ProjectBudget        `json:"project_budget,omitempty"`
	}
	legacyWireFailure struct {
		Stage     string `json:"stage,omitempty"`
		Code      string `json:"code"`
		Retryable bool   `json:"retryable"`
	}
	legacyWireReply struct {
		Operation Operation          `json:"operation"`
		Error     *legacyWireFailure `json:"error,omitempty"`
		Body      json.RawMessage    `json:"body,omitempty"`
	}
)

func validateLegacyReplyShape(reply Reply) error {
	// The transport also supports opaque low-level test/library replies. A body
	// usable by the typed consumer has its required discriminator; that complete
	// shape is fenced here before the expanded DTO can accept new fields.
	switch reply.Operation {
	case Admit, Continue, Resolve, ResumeExisting, FenceAbsent, Status, Collect, Cancel:
		if !legacyBodyField(reply.Body, "task") {
			return nil
		}
		var value legacyWireTaskObservation
		return DecodeStrict(reply.Body, &value, MaxFrameBytes)
	case SelectProject:
		if !legacyBodyField(reply.Body, "selection") {
			return nil
		}
		var value legacyWireSelectionObservation
		return DecodeStrict(reply.Body, &value, MaxFrameBytes)
	case FilesystemScopes, ListDirectory, ReadFile, InspectFile, InspectGit:
		return validateLegacyFilesystem(reply.Body)
	case NativeTaskReadOp, NativeCatalogReadOp, ReplyInteraction, SteerInteraction, ContextInspect, ResultChunk, OriginBarrier, OriginInventory, OriginReopen, ResolveProject, ProviderModels:
		return nil
	}
	return nil
}

func legacyBodyField(data []byte, field string) bool {
	var header map[string]json.RawMessage
	return json.Unmarshal(data, &header) == nil && header[field] != nil
}

func validateLegacyFilesystem(data []byte) error {
	if !legacyBodyField(data, "schema_version") {
		return nil
	}
	var value legacyWireFilesystem
	if DecodeStrict(data, &value, MaxFrameBytes) != nil || value.SchemaVersion != 1 {
		return ErrInvalid
	}
	if value.Scopes != nil {
		for _, scope := range value.Scopes.Scopes {
			if scope.Kind == "device" {
				return ErrInvalid
			}
		}
	}
	return nil
}

// JSON field presence matters even for null/empty new error metadata. This is
// checked before the JSON decoder erases that distinction in a typed Failure.
func validateLegacyResponseJSON(data []byte) error {
	var header struct {
		Reply json.RawMessage `json:"reply"`
	}
	if json.Unmarshal(data, &header) != nil {
		return ErrInvalid
	}
	payload := data
	if header.Reply != nil {
		payload = header.Reply
	}
	var reply legacyWireReply
	return DecodeStrict(payload, &reply, MaxFrameBytes)
}

func ValidateLegacyCapabilityJSON(data []byte, version int) error {
	if version != WireVersion2 {
		return nil
	}
	var value legacyWireCapabilities
	return DecodeStrict(data, &value, MaxFrameBytes)
}
