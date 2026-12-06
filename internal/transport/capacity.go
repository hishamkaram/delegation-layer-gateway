package transport

// CapacityError is a sole observed transport refusal, not an error wrapper.
// Legacy Error/NewError keep their original error graphs and semantics.
type CapacityError struct{ reason string }

func (e *CapacityError) Error() string       { return ErrCapacity.Error() }
func (e *CapacityError) Is(other error) bool { return e != nil && other == ErrCapacity }

// ReasonCode returns only transport-owned, fixed public observations.
func (e *CapacityError) ReasonCode() string {
	if e == nil {
		return ""
	}
	switch e.reason {
	case "transport_jobs_full", "transport_ordinary_jobs_full", "transport_correlations_full", "transport_ordinary_correlations_full", "transport_device_bytes_full", "transport_global_bytes_full", "transport_legacy_bytes_full", "transport_write_queue_full", "transport_received_controls_full", "transport_ordinary_received_controls_full", "transport_session_requests_full", "transport_intake_queue_full", "transport_receive_bytes_full", "transport_connections_full":
		return e.reason
	default:
		return ""
	}
}

func capacity(reason string) error { return &CapacityError{reason: reason} }

func checkCountCapacity(total, ordinary int, class trafficClass, totalReason, ordinaryReason string) error {
	if total >= QueueFrames {
		return capacity(totalReason)
	}
	if class == ordinaryTraffic && ordinary >= QueueFrames-ProtectedFrames {
		return capacity(ordinaryReason)
	}
	return nil
}
