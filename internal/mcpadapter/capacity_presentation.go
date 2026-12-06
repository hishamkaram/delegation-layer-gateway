package mcpadapter

func capacityErrorPresentation(value ToolError) publicErrorPresentation {
	for _, lookup := range []func(string) (publicErrorPresentation, bool){routingCapacityPresentation, transportCapacityPresentation, connectorCapacityPresentation, responseCapacityPresentation} {
		if details, ok := lookup(value.ReasonCode); ok {
			if !value.Retryable && (details.action == "retry_later" || details.action == "retry_same_request") {
				details.action = "stop_and_report"
				details.explanation = "This resource limit was reported as nonretryable. Follow the supplied next action; this error does not establish admission or closure."
			}
			return details
		}
	}
	action := "stop_and_report"
	if value.Retryable {
		action = "retry_later"
	}
	explanation := "A resource limit was reported, but the precise capacity was not reported. Keep the retained identity and follow the supplied next action; this error does not establish admission or closure."
	if value.ReasonCode != "" && value.ReasonCode != "capacity_unattributed" && value.ReasonCode != "capacity_unavailable" {
		explanation = "A resource limit was reported with a reason this Gateway does not recognize. Follow the supplied next action; this error does not establish admission or closure."
	}
	return publicErrorPresentation{stage: "capacity", reason: "capacity_unattributed", action: action, explanation: explanation}
}

func routingCapacityPresentation(reason string) (publicErrorPresentation, bool) {
	explanation := ""
	switch reason {
	case "routing_ordinary_permits_full":
		explanation = "The ordinary routing permit slots are full. Retry later with the same retained identity."
	case "routing_protected_permits_full":
		explanation = "The protected routing permit slots are full. Retry later with the same retained identity."
	case "routing_ordinary_scans_full":
		explanation = "The ordinary routing scan slots are full. Retry the same scan later."
	case "routing_protected_scans_full":
		explanation = "The protected routing scan slots are full. Retry the same scan later."
	case "routing_device_scans_full":
		explanation = "The device routing scan slots are full. Retry the same scan later."
	default:
		return publicErrorPresentation{}, false
	}
	return publicErrorPresentation{component: "gateway", stage: "routing", reason: reason, action: "retry_later", explanation: explanation}, true
}

func transportCapacityPresentation(reason string) (publicErrorPresentation, bool) {
	explanation := ""
	switch reason {
	case "transport_jobs_full":
		explanation = "The transport write-job slots are full. Retry later with the same retained identity."
	case "transport_ordinary_jobs_full":
		explanation = "The ordinary transport write-job slots are full. Protected control headroom remains separately bounded."
	case "transport_correlations_full":
		explanation = "The transport request-correlation slots are full. Retry later with the same retained identity."
	case "transport_ordinary_correlations_full":
		explanation = "The ordinary transport request-correlation slots are full. Retry later with the same retained identity."
	case "transport_device_bytes_full":
		explanation = "The device transport byte allowance is full. Retry later with the same retained identity."
	case "transport_global_bytes_full":
		explanation = "The shared transport byte allowance is full. Retry later with the same retained identity."
	case "transport_legacy_bytes_full":
		explanation = "The legacy transport byte allowance is full. Retry later with the same retained identity."
	case "transport_write_queue_full":
		explanation = "The transport write queue is full. Retry later with the same retained identity."
	case "transport_received_controls_full":
		explanation = "The transport received-control slots are full. Retry later with the same retained identity."
	case "transport_ordinary_received_controls_full":
		explanation = "The ordinary transport received-control slots are full. Retry later with the same retained identity."
	case "transport_session_requests_full":
		explanation = "The transport session request-history allowance is full. Reconnect before explicitly retrying with the same identity."
	case "transport_intake_queue_full":
		explanation = "The transport intake queue is full. Retry later with the same retained identity."
	case "transport_receive_bytes_full":
		explanation = "The shared transport receive-byte allowance is full. Retry later with the same retained identity."
	case "transport_connections_full":
		explanation = "The transport device-connection slots are full. Retry later with the same retained identity."
	default:
		return publicErrorPresentation{}, false
	}
	return publicErrorPresentation{component: "gateway", stage: "transport", reason: reason, action: "retry_later", explanation: explanation}, true
}

func connectorCapacityPresentation(reason string) (publicErrorPresentation, bool) {
	stage, action, explanation := "native-control", "retry_later", ""
	switch reason {
	case "connector_ordinary_controls_full":
		explanation = "The connector's ordinary CLI control slots are full. Retry later with the same retained identity."
	case "connector_protected_controls_full":
		explanation = "The connector's protected CLI control slots are full. Retry later with the same retained identity."
	case "connector_admission_controls_full":
		explanation = "The connector's admission control slots are full. Keep the retained request identity; this does not establish Native admission."
	case "connector_scan_controls_full":
		explanation = "The connector's scan control slots are full. Retry the same scan later."
	case "connector_resolution_controls_full":
		explanation = "The connector's resolution control slots are full. Retry the same selection later."
	case "connector_active_controls_full":
		explanation = "The connector's active control slots are full. Retry later with the same retained identity; active control custody is separate from task closure."
	case "connector_ordinary_intake_queue_full", "connector_protected_intake_queue_full":
		stage, explanation = "intake", "The selected connector intake queue is full. Retry later with the same retained identity."
	case "connector_intake_closing":
		stage, explanation = "intake", "Connector intake is closing. Wait for a current connection before explicitly retrying with the same identity."
	case "connector_temporary_storage_unavailable":
		stage, action, explanation = "temporary-storage", "inspect_local_storage", "The connector could not complete its temporary control-storage I/O. Inspect local storage before retrying with the same retained identity."
	case "connector_reported_project_records_full":
		stage, action, explanation = "selection", "inspect_project_budget", "The dated connector report reached its project-record budget limit. Inspect the project_budget in list_workspaces; this observation does not reserve capacity or establish current availability."
	case "connector_reported_project_bytes_full":
		stage, action, explanation = "selection", "inspect_project_budget", "The dated connector report reached its encoded project-byte budget limit. Inspect the project_budget in list_workspaces; this observation does not reserve capacity or establish current availability."
	default:
		return publicErrorPresentation{}, false
	}
	return publicErrorPresentation{component: "connector", stage: stage, reason: reason, action: action, explanation: explanation}, true
}

func responseCapacityPresentation(reason string) (publicErrorPresentation, bool) {
	component, stage, action, explanation := "connector", "response", "inspect_response_limit", ""
	switch reason {
	case "connector_stdout_too_large":
		explanation = "Native stdout exceeded the connector's fixed capture bound. Inspect supported response limits; repeating the same oversized response will not resolve this refusal."
	case "connector_stderr_too_large":
		explanation = "Native stderr exceeded the connector's fixed capture bound. Inspect supported response limits; repeating the same oversized response will not resolve this refusal."
	case "connector_reply_too_large":
		explanation = "The encoded connector reply exceeded its fixed response bound. Inspect supported response limits before repeating this read."
	case "message_too_large_unattributed":
		component, stage, action = "", "size", "stop_and_report"
		explanation = "A fixed message-size bound was exceeded, but the request or reply direction was not reported. Stop and report the retained identifiers; waiting for capacity will not change this bound."
	case "response_too_large":
		component = "gateway"
		explanation = "The authorized response exceeds Gateway's output limit. Inspect supported page or range limits using the same retained identity."
	case "gateway_response_budget_busy":
		component, action = "gateway", "retry_same_request"
		explanation = "The shared MCP serialized-response allowance is busy. Retry the same retained request later; this error does not establish task admission or closure."
	default:
		return publicErrorPresentation{}, false
	}
	return publicErrorPresentation{component: component, stage: stage, reason: reason, action: action, explanation: explanation}, true
}
