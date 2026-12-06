package connector

import "github.com/hishamkaram/delegation-layer-gateway/internal/protocol"

// Adapter owns this one compatibility projection after decoding the route and
// settling CLI cleanup. Service supplies the validated negotiated version. New
// Native error codes must never acquire a different meaning on legacy readers.
func projectControlReply(reply protocol.Reply, version int, operation protocol.Operation, routeVersion int) protocol.Reply {
	if reply.Error == nil && version != protocol.WireVersion3 {
		reply = legacySuccessReply(reply)
	}
	if reply.Error != nil && version != protocol.WireVersion3 {
		copy := *reply.Error
		copy.Component, copy.ReasonCode, copy.NextAction = "", "", ""
		copy.LastObservation = nil
		reply.Error = &copy
	}
	if reply.Error == nil || !legacyFailureContract(version, operation, routeVersion) {
		return reply
	}
	if !legacyFailureCode(reply.Error.Code) {
		return failed(reply.Operation, ErrPending)
	}
	failure := *reply.Error
	failure.Stage = ""
	failure.Component, failure.ReasonCode, failure.NextAction = "", "", ""
	reply.Error = &failure
	return reply
}

func legacySuccessReply(reply protocol.Reply) protocol.Reply {
	switch reply.Operation {
	case protocol.Admit, protocol.Continue, protocol.Resolve, protocol.ResumeExisting, protocol.FenceAbsent, protocol.Status, protocol.Collect, protocol.Cancel:
		var value protocol.TaskObservation
		if protocol.DecodeStrictVersion(reply.Body, &value, protocol.MaxReadResponseBytes, protocol.WireVersion3) != nil {
			return failed(reply.Operation, ErrEvidence)
		}
		value.Facts = nil
		return bodyReply(reply.Operation, value)
	case protocol.SelectProject:
		var value protocol.SelectionObservation
		if protocol.DecodeStrictVersion(reply.Body, &value, protocol.MaxReadResponseBytes, protocol.WireVersion3) != nil {
			return failed(reply.Operation, ErrEvidence)
		}
		for i := range value.Providers {
			value.Providers[i].ByteCwd = false
		}
		return bodyReply(reply.Operation, value)
	case protocol.FilesystemScopes:
		var value protocol.FilesystemResponse
		if protocol.DecodeStrictVersion(reply.Body, &value, protocol.MaxReadResponseBytes, protocol.WireVersion3) != nil || value.Scopes == nil {
			return failed(reply.Operation, ErrEvidence)
		}
		scopes := value.Scopes.Scopes[:0]
		for _, scope := range value.Scopes.Scopes {
			if scope.Kind != "device" {
				scopes = append(scopes, scope)
			}
		}
		value.Scopes.Scopes = scopes
		return bodyReply(reply.Operation, value)
	case protocol.NativeTaskReadOp, protocol.NativeCatalogReadOp, protocol.ReplyInteraction, protocol.SteerInteraction, protocol.ContextInspect, protocol.ResultChunk, protocol.OriginBarrier, protocol.OriginInventory, protocol.OriginReopen, protocol.ResolveProject, protocol.ProviderModels, protocol.ListDirectory, protocol.ReadFile, protocol.InspectFile, protocol.InspectGit:
		return reply
	}
	return reply
}

func legacyFailureContract(version int, operation protocol.Operation, routeVersion int) bool {
	if version == protocol.WireVersion3 || operation.ValidateVersion(protocol.WireVersion2) != nil {
		return false
	}
	if version == protocol.Version {
		return true
	}
	return routeVersion == 0 && !operation.Filesystem() && operation != protocol.SelectProject && operation != protocol.ProviderModels
}

// Frozen from 8937a4a:internal/protocol/peer.go. Extending the current protocol
// must not extend the accepted error vocabulary of previous v1/v2 Gateways.
func legacyFailureCode(code string) bool {
	switch code {
	case "unauthenticated", "forbidden", "not_found", "device_offline", "device_not_ready", "conflict", "expired", "pending", "admission_unknown", "permanently_refused", "context_mismatch", "incompatible_delegate", "resource_limit", "result_unavailable", "evidence_invalid", "timeout", "result_verification_timeout", "protocol_error":
		return true
	default:
		return false
	}
}

func nativeFailureReply(operation protocol.Operation, native *cliFailure) protocol.Reply {
	// Filesystem declares a boolean. Task/model failures instead declare a
	// fixed public next action; omission of a boolean is not a Native false.
	retryable := native.NextAction == "retry_later"
	if native.Retryable != nil {
		retryable = *native.Retryable
	}
	failure := protocol.Failure{Code: native.Code, Retryable: retryable, Stage: safeNativeStage(native.Stage), Component: "native", ReasonCode: safeNativeReason(native.ReasonCode), NextAction: safeNativeAction(native.NextAction)}
	if failure.Validate() != nil {
		return failed(operation, ErrEvidence)
	}
	return protocol.Reply{Operation: operation, Error: &failure}
}

// Only fixed stages from the inspected Native task/filesystem contracts may
// leave the local boundary. Unknown Native diagnostics remain local.
func safeNativeStage(stage string) string {
	switch stage {
	case "scheduler", "close", "interaction", "guard", "evidence", "task", "descriptor", "result", "history-query", "teams", "schedule", "workspace", "logs", "local-access", "permission-default-policy":
		return stage
	case "prepare-model-discovery", "open-state", "close-state", "close-supervisor":
		return stage
	case "device_selector", "device_scope", "directory_open", "directory_close", "file_stat", "file_close", "inspect", "root_close", "scope_open", "scope_close":
		return stage
	case "request", "root", "observe", "context", "cursor", "directory_scan", "file_kind", "file_link", "file_open", "file_read", "git_inspect", "list_options", "metadata", "metadata_read", "observation_options", "operation", "range", "read_options", "response_encoding", "root_guard", "scope", "scope_identity", "scopes", "scopes_options", "selector", "temp_lookup", "temp_scope", "version", "workspace_guard", "dispatch", "wait", "collect", "context-inspect", "context-initialize", "task-namespace", "verify-result", "validate-request", "prepare-provider", "finalize-provider", "select-provider", "validate-profile", "record-runtime-capability", "prepare-supervisor-executables", "prepare-supervisor-options", "start-supervisor", "inspect-provider", "prepare-task-submission", "resolve-runner", "resolve-state-root", "prepare-workspace", "resolve-predecessor", "load-predecessor", "load-continuation-session", "validate-continuation", "resolve-continuation-supervisor", "resolve-continuation-provider", "check-continuation-capability":
		return stage
	default:
		return ""
	}
}
