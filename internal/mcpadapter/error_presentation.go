package mcpadapter

// publicErrorPresentation is a pure projection of already-classified errors.
// Typed Native fields remain authoritative. No raw error or diagnostic payload
// enters this boundary, and guidance never changes retry or admission truth.
type publicErrorPresentation struct {
	component, stage, reason, action, explanation string
}

func presentPublicError(original *ToolError, tool string) *ToolError {
	if original == nil {
		return nil
	}
	value := *original
	details, known := controlErrorPresentation(value.Code)
	if !known {
		details, known = requestErrorPresentation(value.Code)
	}
	if !known {
		details, known = nativeErrorPresentation(value.Code)
	}
	if !known {
		details = publicErrorPresentation{component: "gateway", stage: "control", reason: "unrecognized_failure", action: "stop_and_report", explanation: "The action failed without a recognized safe explanation. Stop and report the retained identifiers; do not create replacement work."}
		if value.Component != "" && value.NextAction != "" {
			details.explanation = "The action failed. Follow the supplied next action; this error does not establish task admission or execution closure."
		}
	}
	if details.action == "" {
		details.action = uncertainAction(tool, value)
	}
	if value.Component == "" {
		value.Component = details.component
	}
	if value.Stage == "" {
		value.Stage = details.stage
	}
	if value.ReasonCode == "" {
		value.ReasonCode = details.reason
	}
	if value.NextAction == "" {
		value.NextAction = details.action
	}
	if value.Explanation == "" {
		value.Explanation = details.explanation
	}
	return &value
}

func controlErrorPresentation(code string) (publicErrorPresentation, bool) {
	switch code {
	case "device_offline":
		return publicErrorPresentation{component: "connector", stage: "connection", reason: "device_offline", explanation: "The connector is offline. Reconnect it, then use the retained identity and next action. This error does not establish task admission or closure."}, true
	case "timeout":
		return publicErrorPresentation{component: "gateway", stage: "control", reason: "reply_deadline_elapsed", explanation: "Gateway did not obtain a confirmed reply before the deadline. Keep the same identity; a timeout proves neither no admission nor execution closure."}, true
	case "admission_unknown":
		return publicErrorPresentation{component: "native", stage: "admission", reason: "admission_not_confirmed", explanation: "Native admission is not confirmed. Resolve the same operation; do not create replacement work."}, true
	case "pending":
		return publicErrorPresentation{component: "gateway", stage: "control", reason: "current_action_pending", explanation: "The requested step is pending. Use the same retained identity; pending does not prove provider activity or task closure."}, true
	default:
		return publicErrorPresentation{}, false
	}
}

func requestErrorPresentation(code string) (publicErrorPresentation, bool) {
	switch code {
	case "invalid_request":
		return publicErrorPresentation{component: "gateway", stage: "validation", reason: "invalid_request", action: "correct_request", explanation: "The request does not match the supported input contract. Correct it before retrying."}, true
	case "unauthenticated":
		return publicErrorPresentation{component: "gateway", stage: "authorization", reason: "identity_not_authenticated", action: "reauthenticate", explanation: "A current verified identity is required. Authenticate again before retrying."}, true
	case "forbidden", "not_found", "authorization_denied":
		return publicErrorPresentation{component: "gateway", stage: "authorization", reason: "current_access_not_authorized", action: "check_current_access", explanation: "Current access does not authorize this request. Check access and the retained identifiers; no task contents are disclosed."}, true
	case "conflict":
		return publicErrorPresentation{component: "gateway", stage: "identity", reason: "current_state_conflict", action: "inspect_existing_identity", explanation: "The request conflicts with retained identity or current context. Inspect the same identity and current context before changing input."}, true
	case "expired":
		return publicErrorPresentation{component: "gateway", stage: "preparation", reason: "preparation_expired", action: "inspect_existing_operation", explanation: "The preparation expired. Inspect its retained operation before deciding whether new work is needed."}, true
	case "resource_limit":
		return publicErrorPresentation{component: "gateway", stage: "capacity", reason: "capacity_unavailable", action: "retry_later", explanation: "The requested resource capacity is unavailable. Keep the same identity and retry only through the supplied next action."}, true
	case "evidence_invalid", "protocol_error":
		return publicErrorPresentation{component: "gateway", stage: "validation", reason: "reply_not_verified", action: "stop_and_report", explanation: "Gateway could not verify the reply. Stop and report the retained identifiers; do not infer task admission or closure."}, true
	case "migration_required", "configuration_invalid":
		return publicErrorPresentation{component: "connector", stage: "configuration", reason: "configuration_prerequisite", action: "review_configuration", explanation: "A configuration or migration prerequisite is incomplete. Review it before retrying the same request."}, true
	default:
		return publicErrorPresentation{}, false
	}
}

func nativeErrorPresentation(code string) (publicErrorPresentation, bool) {
	switch code {
	case "interaction_unavailable":
		return publicErrorPresentation{component: "native", stage: "interaction", reason: "native_interaction_unavailable", action: "stop_and_report", explanation: "Native interaction is unavailable for this task or channel. Use task status and logs to inspect execution evidence."}, true
	case "supervisor_unavailable":
		return publicErrorPresentation{component: "native", stage: "observation", reason: "native_observer_unavailable", action: "retry_same_read", explanation: "Native could not refresh the supervisor observation. Independently accepted outcome facts remain separate; this failure does not establish provider activity or execution closure."}, true
	case "unsupported_permission", "unsupported_cwd_encoding", "unsupported_option":
		return publicErrorPresentation{component: "native", stage: "preparation", reason: "unsupported_native_option", action: "inspect_native_capabilities", explanation: "Native cannot prepare the requested execution option. Inspect supported Native capabilities and the supplied next action."}, true
	case "unsupported_feature", "delegate_upgrade_required":
		return publicErrorPresentation{component: "native", stage: "capability", reason: "native_feature_unavailable", action: "upgrade_native", explanation: "The required Native feature is unavailable. Complete the stated Native prerequisite before retrying."}, true
	case "connector_upgrade_required", "incompatible_delegate":
		return publicErrorPresentation{component: "connector", stage: "capability", reason: "connector_contract_unavailable", action: "upgrade_connector", explanation: "The connector does not provide the required contract. Upgrade or configure it before retrying."}, true
	case "device_not_ready":
		return publicErrorPresentation{component: "native", stage: "context", reason: "native_context_not_ready", action: "inspect_native_context", explanation: "The Native context is not ready. Inspect its reported prerequisites before requesting execution."}, true
	case "permanently_refused":
		return publicErrorPresentation{component: "native", stage: "admission", reason: "permanent_admission_refusal", action: "inspect_failure", explanation: "Native permanently refused admission for this identity. Inspect the failure; repeating a send cannot change that identity."}, true
	case "context_mismatch", "changed", "catalog_changed":
		return publicErrorPresentation{component: "native", stage: "observation", reason: "selected_evidence_changed", action: "refresh_same_selection", explanation: "The selected context or requested evidence changed. Refresh that selection before continuing."}, true
	case "not_directory", "not_regular_file", "outside_scope", "os_permission_denied":
		return publicErrorPresentation{component: "native", stage: "filesystem", reason: "filesystem_request_refused", action: "inspect_selected_path", explanation: "Native could not read the selected path under the current filesystem contract or OS access. Inspect the selection and stated reason."}, true
	case "result_unavailable":
		return publicErrorPresentation{component: "native", stage: "result", reason: "accepted_result_unavailable", action: "get_task_status", explanation: "No accepted result is available from this observation. Inspect task status; this does not establish execution closure."}, true
	case "result_verification_timeout":
		return publicErrorPresentation{component: "native", stage: "verification", reason: "verification_deadline_elapsed", action: "retry_same_read", explanation: "Result verification did not finish within its bound. Retry the same read explicitly; no unverified bytes are returned."}, true
	default:
		return publicErrorPresentation{}, false
	}
}

func uncertainAction(tool string, failure ToolError) string {
	switch tool {
	case "dispatch_task", "recover_admission":
		return "resolve_operation"
	case "reply_to_task", "steer_task":
		return "retry_same_message"
	case "prepare_dispatch", "prepare_continuation":
		if failure.RequestID != "" {
			return "retry_same_request"
		}
		return "inspect_existing_operation"
	case "cancel_task":
		return "get_task_status"
	case "get_task_status", "resolve_operation", "get_native_task", "get_native_task_status", "get_native_task_events", "read_native_task_logs", "read_native_task_result", "read_native_catalog", "collect_result", "read_result_chunk", "get_capabilities", "list_devices", "list_projects", "list_operations", "list_native_tasks", "list_workspaces", "list_models", "list_directory", "read_file", "inspect_file", "inspect_git":
		return "retry_same_read"
	default:
		return "stop_and_report"
	}
}
