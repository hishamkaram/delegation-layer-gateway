package domain

import (
	"encoding/hex"
	"unicode/utf8"
)

// NativeOptions carries execution intent, not Gateway execution policy. Only
// Delegate decides whether a provider supports these values or their defaults.
// Version zero is absent; version one preserves omitted Native options.
type NativeOptions struct {
	Version              int        `json:"version"`
	Provider             ProviderID `json:"provider"`
	Model                Selection  `json:"model"`
	Effort               Selection  `json:"effort"`
	Permission           string     `json:"permission,omitempty"`
	Budget               string     `json:"budget,omitempty"`
	ReviewTarget         string     `json:"review_target,omitempty"`
	NativeTimeout        string     `json:"native_timeout,omitempty"`
	OutputSilenceTimeout string     `json:"output_silence_timeout,omitempty"`
	Interactive          bool       `json:"interactive,omitempty"`
	DefaultPolicy        string     `json:"default_policy,omitempty"`
}

func (o NativeOptions) Validate() error {
	if !o.validVersion() || Token(string(o.Provider)) != nil || o.Model.Validate() != nil || o.Effort.Validate() != nil {
		return ErrInvalid
	}
	for _, value := range []string{o.Permission, o.Budget, o.ReviewTarget, o.NativeTimeout, o.OutputSilenceTimeout} {
		if value != "" && optionValue(value) != nil {
			return ErrInvalid
		}
	}
	return nil
}

func (o NativeOptions) validVersion() bool {
	return o.Version == 1 && o.DefaultPolicy == "" && !o.Interactive || o.Version == 2 && o.DefaultPolicy == "gateway-v2"
}

// OperationRoute is immutable operation-owned selection, never a project pin.
// Registry retains it after discarding request bodies. Context stores one-way
// Native guard commitments; no local context token enters this record.
type OperationRoute struct {
	Version            int
	RequestID          RequestID
	InputDigest        Digest
	ScopeID            string
	RelativePath       string
	WorkspaceGuard     string
	Predecessor        OperationID
	InputFormat        InputFormat          `json:",omitzero"`
	AbsolutePath       string               `json:",omitempty"`
	AbsolutePathBase64 string               `json:",omitempty"`
	AccessRevision     uint64               `json:",omitempty"`
	DevicePath         DevicePathConstraint `json:",omitzero"`
}

func (r OperationRoute) Validate() error {
	if r.Version == 2 {
		return r.validateParity()
	}
	if r.AbsolutePath != "" || r.AbsolutePathBase64 != "" || r.AccessRevision != 0 || r.DevicePath != (DevicePathConstraint{}) {
		return ErrInvalid
	}
	if r.Version != 1 || TaskID(r.RequestID).Validate() != nil || r.InputDigest.Validate() != nil || Token(r.ScopeID) != nil {
		return ErrInvalid
	}
	return r.validateLegacySelector()
}

func (r OperationRoute) validateLegacySelector() error {
	if len(r.RelativePath) == 0 || len(r.RelativePath) > 4096 || !utf8.ValidString(r.RelativePath) {
		return ErrInvalid
	}
	if r.WorkspaceGuard != "" && ContextToken(r.WorkspaceGuard) != nil {
		return ErrInvalid
	}
	if r.Predecessor != "" && Token(string(r.Predecessor)) != nil {
		return ErrInvalid
	}
	if r.InputFormat != "" && r.InputFormat != DispatchInputV1 && r.InputFormat != ContinuationInputV1 {
		return ErrInvalid
	}
	return nil
}

func (r OperationRoute) OperationOwned() bool { return r.Version == 1 || r.Version == 2 }

func (r OperationRoute) Selector() RequestSelector {
	selection := RequestSelector{ScopeID: r.ScopeID, RelativePath: r.RelativePath}
	if r.ScopeID == DeviceFilesystemScope {
		selection.Version, selection.AbsolutePath, selection.AbsolutePathBase64, selection.AccessRevision = 2, r.AbsolutePath, r.AbsolutePathBase64, r.AccessRevision
	}
	return selection
}

func (r OperationRoute) validateParity() error {
	if TaskID(r.RequestID).Validate() != nil || r.InputDigest.Validate() != nil || r.Predecessor != "" || validParitySelector(r.Selector()) != nil {
		return ErrInvalid
	}
	if r.ScopeID == DeviceFilesystemScope {
		if r.DevicePath.Validate() != nil || r.WorkspaceGuard != "" {
			return ErrInvalid
		}
	} else if r.DevicePath != (DevicePathConstraint{}) || ContextToken(r.WorkspaceGuard) != nil || r.AbsolutePath != "" || r.AbsolutePathBase64 != "" || r.AccessRevision != 0 {
		return ErrInvalid
	}
	if r.InputFormat != DispatchInputV2 && r.InputFormat != ContinuationInputV2 {
		return ErrInvalid
	}
	return nil
}

func (d Digest) Hex() string { return hex.EncodeToString(d[:]) }
