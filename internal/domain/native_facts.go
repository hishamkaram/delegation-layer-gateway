package domain

import "time"

type (
	NativeTaskFacts   = NativeTasklifecycleCurrentTaskObservation
	NativeTaskRead    = NativeTaskreadResponse
	NativeCatalogRead struct {
		NativeAppNativeReadResponse
		Providers  *[]NativeProviderDescription `json:"providers,omitempty"`
		Capability *NativeAppCapabilityReport   `json:"capability,omitempty"`
	}
)

type (
	NativeCatalogRequest      = NativeTaskreadCatalogRequest
	NativeInteractionState    = NativeTaskInteractionState
	NativeInteractionMessage  = NativeTaskInteractionMessage
	NativeInteractionDelivery = NativeTaskInteractionDelivery
)

func nativeTime(value string) bool {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	return err == nil && !parsed.IsZero()
}

// ValidateFor checks the public fact contract and canonical task identity. It
// never derives provider liveness, admission or closure from a queue label.
func (o NativeTasklifecycleCurrentTaskObservation) ValidateFor(taskID, spec string) error {
	if o.Version != 1 || o.Source != "native_current" || !nativeTime(o.ObservedAt) || !nativeDisposition(o.Admission, o.Liveness, o.Publication) {
		return ErrInvalid
	}
	if o.validateNativeProviderAndQueue() != nil {
		return ErrInvalid
	}
	if o.validateNativeClosure() != nil || o.validateNativeOutcome(taskID, spec) != nil || validateNativeExecution(o.Execution) != nil {
		return ErrInvalid
	}

	return validateNativeStops(o.Stops, taskID, spec)
}

func (o NativeTasklifecycleCurrentTaskObservation) validateNativeProviderAndQueue() error {
	if o.Provider.Liveness != "undetermined" && o.Provider.Liveness != "ended" {
		return ErrInvalid
	}
	for _, value := range []string{o.Provider.StartedAt, o.Provider.LastOutputAt} {
		if value != "" && !nativeTime(value) {
			return ErrInvalid
		}
	}
	if o.Queue != nil && (!nativeTime(o.Queue.ObservedAt) || !nativeQueueState(o.Queue.State)) {
		return ErrInvalid
	}
	return nil
}

func nativeDisposition(admission, liveness, publication string) bool {
	validAdmission := admission == "unknown" || admission == "not-admitted" || admission == "admitted"
	validLiveness := liveness == "undetermined" || liveness == "running" || liveness == "ended"
	validPublication := publication == "unknown" || publication == "pending" || publication == "committed" || publication == "rejected"
	return validAdmission && validLiveness && validPublication
}

func validateNativeStops(stops []NativeTasklifecycleCurrentStopObservation, id, spec string) error {
	if len(stops) > 1024 {
		return ErrInvalid
	}
	for _, stop := range stops {
		if validateNativeStop(stop, id, spec) != nil {
			return ErrInvalid
		}
	}

	return nil
}

func (o NativeTasklifecycleCurrentTaskObservation) validateNativeClosure() error {
	if o.Closure.State == "closed" {
		if ClosureKind(o.Closure.Kind).Validate() != nil || len(o.Closure.Reference) != 64 || o.Closure.PendingReason != "" || o.Provider.Liveness != "ended" {
			return ErrInvalid
		}
		if _, err := bindingDigest(o.Closure.Reference); err != nil {
			return ErrInvalid
		}
	} else if o.Closure.State != "unproven" || o.Closure.Kind != "" || o.Closure.Reference != "" || o.Provider.Liveness == "ended" {
		return ErrInvalid
	}
	return nil
}

func (o NativeTasklifecycleCurrentTaskObservation) validateNativeOutcome(taskID, spec string) error {
	if o.Outcome != nil {
		if o.Outcome.SchemaVersion != 1 || taskID != "" && o.Outcome.TaskID != taskID || spec != "" && o.Outcome.SpecSHA256 != spec || o.Outcome.Verdict != o.Publication {
			return ErrInvalid
		}
	}
	return nil
}

func nativeQueueState(value string) bool {
	switch value {
	case "unknown", "queued", "stashed", "running", "ended":
		return true
	default:
		return false
	}
}

func validateNativeStop(stop NativeTasklifecycleCurrentStopObservation, id, spec string) error {
	if validateNativeStopRequest(stop.Request, id, spec) != nil {
		return ErrInvalid
	}
	if stop.Observation == nil {
		return nil
	}
	observed := stop.Observation
	if observed.TaskID != stop.Request.TaskID || observed.RequestID != stop.Request.RequestID || observed.SpecSHA256 != stop.Request.SpecSHA256 {
		return ErrInvalid
	}
	switch observed.State {
	case "queued", "running", "ended":
	default:
		return ErrInvalid
	}
	if observed.Terminated != (observed.State == "ended") {
		return ErrInvalid
	}
	return nil
}

func validateNativeStopRequest(request *NativeTaskStopRequestRecord, id, spec string) error {
	if request == nil || TaskID(request.TaskID).Validate() != nil || id != "" && request.TaskID != id || spec != "" && request.SpecSHA256 != spec {
		return ErrInvalid
	}
	switch request.Cause {
	case "budget", "output-silence":
		if request.RequestID == request.Cause {
			return nil
		}
	case "user", "automatic-abandonment":
		if TaskID(request.RequestID).Validate() == nil {
			return nil
		}
	}
	return ErrInvalid
}

func validateNativeExecution(execution *NativeTasklifecycleCurrentExecutionObservation) error {
	if execution == nil {
		return nil
	}
	if Permission(execution.Permission).Validate() != nil {
		return ErrInvalid
	}
	if _, err := bindingDigest(execution.EffectiveConfig.Digest); err != nil {
		return ErrInvalid
	}
	if intent := execution.PermissionIntent; intent != nil {
		if intent.Policy != "gateway-v2" || intent.Requested != "" && Permission(intent.Requested).Validate() != nil {
			return ErrInvalid
		}
	}
	return nil
}
