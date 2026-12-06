package domain

// RejectRoutingCapacity retains only the Registry's observed, closed routing
// refusal. The reason is immutable outside this owner and is not durable state.
func RejectRoutingCapacity(reason string) error {
	e := &Error{Code: ResourceLimit, capacityReason: reason}
	if e.RoutingCapacityReason() == "" {
		e.capacityReason = ""
	}
	return e
}

func (e *Error) RoutingCapacityReason() string {
	if e == nil || e.Code != ResourceLimit {
		return ""
	}
	switch e.capacityReason {
	case "routing_ordinary_permits_full", "routing_protected_permits_full", "routing_ordinary_scans_full", "routing_protected_scans_full", "routing_device_scans_full":
		return e.capacityReason
	default:
		return ""
	}
}
