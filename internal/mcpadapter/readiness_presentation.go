package mcpadapter

func readinessExplanation(online, delegate bool, state string, providers []Provider) (string, string) {
	if !online {
		return "device_offline", "The device is offline; execution readiness was not observed."
	}
	if !delegate {
		return "native_not_ready", "The connected device has no ready Native root report."
	}
	switch state {
	case "ready":
		return "provider_authentication_verified", "A dated authorized Native report verified provider authentication and route readiness."
	case "unknown":
		return "provider_authentication_not_observed", "Capability discovery did not observe provider authentication. Native validates the selected provider when execution is requested."
	case "not_ready":
		for _, p := range providers {
			if p.Authentication == "verified" || p.Authentication == "unknown" {
				return "route_not_ready", "The current Native route is not ready. Provider authentication remains a separate reported fact."
			}
		}
		if len(providers) > 0 {
			return "provider_authentication_unavailable", "The Native report has no provider with verified authentication."
		}
		return "provider_not_observed", "No provider authentication report was observed for this device or selection."
	default:
		return "readiness_not_observed", "No recognized execution readiness report was observed."
	}
}

func (c *Capabilities) explainReadiness() {
	c.ReadinessReasonCode, c.ReadinessExplanation = readinessExplanation(c.Online, c.DelegateReady, c.ExecutionReadiness, c.Providers)
	if c.NextAction == "enable_native_device_path" {
		c.ReadinessReasonCode = "device_path_not_enabled"
		c.ReadinessExplanation = "The profile permits unrestricted paths, but this Native root has not enabled device-path context. Explicit Native activation is required before selecting a device cwd."
	}
}
