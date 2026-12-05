package connector

// These fixed metadata categories mirror Native public dispatch/task-read errors.
// Unknown executable metadata is explicit and never forwarded as diagnostic text.
func safeNativeReason(value string) string {
	if value == "" {
		return ""
	}
	switch value {
	case "scheduler_record_not_found", "scheduler_not_initialized", "scheduler_migration_required", "scheduler_newer_schema", "scheduler_incompatible", "scheduler_observation_incomplete", "scheduler_busy", "catalog_io", "catalog_schema", "invalid_input", "not_found", "revision_conflict", "catalog_identity", "project_mismatch", "project_context", "invalid_definition", "active_work", "cgroup_cpu_critical", "cgroup_cpu_sustained", "cgroup_memory_critical", "cgroup_memory_sustained", "continuation_profiles_unavailable", "continuation_runner_conflict", "continuation_validation_failed", "endpoint_owner_unknown", "endpoint_refused_live", "historical_target_not_ready", "host_cpu_critical", "host_cpu_sustained", "host_memory_critical", "host_memory_sustained", "identity_conflict", "managed_workspace_runner_conflict", "observation_failed", "predecessor_environment_unrecorded", "predecessor_observation_failed", "predecessor_outcome_unavailable", "predecessor_pair_unavailable", "predecessor_reconciliation_failed", "predecessor_records_unavailable", "predecessor_runner_lease_busy", "predecessor_runner_lease_observation_failed", "predecessor_session_handoff_failed", "predecessor_session_unavailable", "predecessor_submission_unavailable", "provider_capability_changed", "published_pair_unavailable_live", "runtime_restart_pending", "scheduling_refresh_required", "state_unreadable", "successor_birth_unknown", "successor_not_ready", "successor_owner_pending", "successor_retirement_limit", "successor_wait_custody_unknown", "transition_pending":
		return value
	default:
		return "unrecognized_native_reason"
	}
}

func safeNativeAction(value string) string {
	switch value {
	case "":
		return ""
	case "stop_and_report", "retry_later", "correct_request", "choose_supported_permission", "choose_provider_with_byte_cwd_support", "run_supervisor_migrate", "wait_for_legacy_work", "check_status", "inspect_before_retry", "inspect_current_revision":
		return value
	default:
		return "stop_and_report"
	}
}
