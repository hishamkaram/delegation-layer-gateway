package protocol

import "github.com/hishamkaram/delegation-layer-gateway/internal/domain"

type DevicePathConstraint = domain.DevicePathConstraint

// NativeOptions is execution intent with omission preserved. Validation here
// checks only transport shape. Delegate owns provider support and defaults.
type NativeOptions struct {
	Version              int       `json:"version"`
	Provider             string    `json:"provider"`
	Model                Selection `json:"model"`
	Effort               Selection `json:"effort"`
	Permission           string    `json:"permission,omitempty"`
	Budget               string    `json:"budget,omitempty"`
	ReviewTarget         string    `json:"review_target,omitempty"`
	NativeTimeout        string    `json:"native_timeout,omitempty"`
	OutputSilenceTimeout string    `json:"output_silence_timeout,omitempty"`
	Interactive          bool      `json:"interactive,omitempty"`
	DefaultPolicy        string    `json:"default_policy,omitempty"`
}

func (o NativeOptions) Validate() error {
	if !o.validVersion() || !identifier(o.Provider) || o.Model.Validate() != nil || o.Effort.Validate() != nil {
		return ErrInvalid
	}
	for _, v := range []string{o.Permission, o.Budget, o.ReviewTarget, o.NativeTimeout, o.OutputSilenceTimeout} {
		if v != "" && !selectionToken(v) {
			return ErrInvalid
		}
	}
	return nil
}

// TaskRoute is an operation-bound selector. It is never registered as a project
// pin. GuardFormat makes historical digest controls explicit, not heuristic.
type TaskRoute struct {
	Version        int                  `json:"version"`
	Selection      FileSelection        `json:"selection"`
	WorkspaceGuard string               `json:"workspace_guard,omitempty"`
	GuardFormat    string               `json:"guard_format"`
	DevicePath     DevicePathConstraint `json:"device_path,omitzero"`
}

func (o NativeOptions) validVersion() bool {
	return o.Version == 1 && o.DefaultPolicy == "" && !o.Interactive || o.Version == 2 && o.DefaultPolicy == "gateway-v2"
}

func (r TaskRoute) Validate() error {
	if (r.Version != 1 && r.Version != 2) || r.Selection.Validate() != nil || r.Selection.RelativePathBase64 != "" || r.GuardFormat != FeatureProjectHashGuard {
		return ErrInvalid
	}
	if r.Selection.Device() {
		if r.Version != 2 || r.DevicePath.Validate() != nil || r.WorkspaceGuard != "" {
			return ErrInvalid
		}
	} else if r.DevicePath != (DevicePathConstraint{}) {
		return ErrInvalid
	}
	if r.WorkspaceGuard != "" && !guardToken(r.WorkspaceGuard) {
		return ErrInvalid
	}
	return nil
}

func (r TaskRoute) OperationOwned() bool { return r.Version == 1 || r.Version == 2 }
