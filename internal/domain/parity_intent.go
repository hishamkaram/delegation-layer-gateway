package domain

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// V5 is additive: the v4 structs/builders remain the complete historical
// encoding. New selectors/default intent receive independent preimages.
type parityRoute struct {
	Version        int                  `json:"version"`
	RequestID      string               `json:"request_id"`
	InputFormat    InputFormat          `json:"input_format"`
	InputSHA256    string               `json:"input_sha256"`
	Selection      RequestSelector      `json:"selection"`
	WorkspaceGuard string               `json:"workspace_guard,omitempty"`
	DevicePath     DevicePathConstraint `json:"device_path,omitzero"`
}

type parityBinding struct {
	compactBinding
	Route parityRoute `json:"route"`
}

type parityNativeOptions struct {
	frozenNativeOptions
	DefaultPolicy string `json:"default_policy"`
	Interactive   bool   `json:"interactive,omitempty"`
}

func validParitySelector(s RequestSelector) error {
	if s.ScopeID != DeviceFilesystemScope {
		return validCompactSelector(s)
	}
	if s.Version != 2 || s.AccessRevision == 0 || s.RelativePath != "" || s.RelativePathBase64 != "" {
		return ErrInvalid
	}
	_, err := DecodeDevicePath(s.AbsolutePath, s.AbsolutePathBase64)
	return err
}

func DispatchInputDigestV2(device DeviceID, selection RequestSelector, options ExecutionOptions, brief Digest) (Digest, error) {
	if CredentialToken(string(device)) != nil || validParitySelector(selection) != nil || options.Native.Version != 2 || options.Validate() != nil || brief.Validate() != nil {
		return Digest{}, ErrInvalid
	}
	value := struct {
		Version   int
		Device    string
		Selection RequestSelector
		Options   parityNativeOptions
		Brief     [32]byte
	}{2, string(device), selection, parityNativeOptions{frozenNativeOptions: freezeOptions(options).Native, DefaultPolicy: options.Native.DefaultPolicy, Interactive: options.Native.Interactive}, [32]byte(brief)}
	encoded, err := json.Marshal(value)
	if err != nil {
		return Digest{}, ErrInvalid
	}
	return Hash(encoded), nil
}

func ContinuationInputDigestV2(device DeviceID, predecessor OperationID, selection RequestSelector, explicit bool, overrides ContinuationOverrides, briefPresent bool, brief Digest) (Digest, error) {
	if CredentialToken(string(device)) != nil || Token(string(predecessor)) != nil || overrides.Validate() != nil || validRequestedBrief(briefPresent, brief) != nil {
		return Digest{}, ErrInvalid
	}
	if explicit && validParitySelector(selection) != nil || !explicit && selection != (RequestSelector{}) {
		return Digest{}, ErrInvalid
	}
	value := struct {
		Version           int
		Device            string
		Predecessor       string
		Selection         RequestSelector
		SelectionExplicit bool
		Overrides         frozenContinuationOverrides
		BriefPresent      bool
		Brief             [32]byte
	}{2, string(device), string(predecessor), selection, explicit, frozenContinuationOverrides(overrides), briefPresent, [32]byte(brief)}
	encoded, err := json.Marshal(value)
	if err != nil {
		return Digest{}, ErrInvalid
	}
	return Hash(encoded), nil
}

func validateParityRequest(c Correlation) error {
	if c.Route.Version != 2 || c.Route.Validate() != nil || validRequestedBrief(c.BriefPresent, c.BriefDigest) != nil {
		return ErrInvalid
	}
	switch c.Kind {
	case RequestKindDispatch:
		if c.Route.InputFormat != DispatchInputV2 || !c.BriefPresent || c.Predecessor != (ContinuationPredecessor{}) {
			return ErrInvalid
		}
	case RequestKindContinuation:
		if c.Route.InputFormat != ContinuationInputV2 || c.Predecessor.Validate() != nil || c.Predecessor.Operation == c.Operation || c.Predecessor.Task == c.Task {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}

func parityInputDigest(c Correlation, r FrozenRequest, brief Digest) (Digest, error) {
	selection := c.Route.Selector()
	switch c.Kind {
	case RequestKindDispatch:
		if r.Native.Version != 2 || r.Continuation != (ContinuationOverrides{}) || r.SelectionExplicit {
			return Digest{}, ErrInvalid
		}
		return DispatchInputDigestV2(c.Destination.Device, selection, r.Options(), brief)
	case RequestKindContinuation:
		if r.Continuation.Version != 1 || r.Options() != (ExecutionOptions{}) {
			return Digest{}, ErrInvalid
		}
		if !r.SelectionExplicit {
			selection = RequestSelector{}
		}
		return ContinuationInputDigestV2(c.Destination.Device, c.Predecessor.Operation, selection, r.SelectionExplicit, r.Continuation, r.BriefPresent, brief)
	default:
		return Digest{}, ErrInvalid
	}
}

func buildParityBinding(c Correlation) (string, error) {
	if c.RequestVersion != NativeParityRequestVersion || c.validateBinding() != nil {
		return "", ErrInvalid
	}
	value := parityBinding{compactBinding: compactBinding{Version: NativeParityRequestVersion, Kind: c.Kind, Gateway: string(c.Gateway), Generation: string(c.AdmissionGeneration), Operation: string(c.Operation), Task: string(c.Task), Principal: string(c.Owner.Principal), Device: string(c.Destination.Device), ProjectAlias: string(c.Destination.Project), Context: compactContext{string(c.Context.Root), string(c.Context.Project)}, Brief: compactBrief{Present: c.BriefPresent}}, Route: parityRoute{Version: 2, RequestID: string(c.Route.RequestID), InputFormat: c.Route.InputFormat, InputSHA256: c.Route.InputDigest.Hex(), Selection: c.Route.Selector(), WorkspaceGuard: c.Route.WorkspaceGuard, DevicePath: c.Route.DevicePath}}
	if c.BriefPresent {
		value.Brief.SHA256 = c.BriefDigest.Hex()
	}
	if c.Kind == RequestKindContinuation {
		p := c.Predecessor
		value.Predecessor = compactPredecessor{string(p.Operation), string(p.Task), p.SpecDigest.Hex(), p.RequestDigest.Hex()}
	}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return "", ErrInvalid
	}
	return strings.TrimSuffix(buffer.String(), "\n"), nil
}

func parseParityBinding(binding string) (Correlation, error) {
	decoder := json.NewDecoder(strings.NewReader(binding))
	decoder.DisallowUnknownFields()
	var value parityBinding
	if decoder.Decode(&value) != nil {
		return Correlation{}, Reject(EvidenceInvalid)
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return Correlation{}, Reject(EvidenceInvalid)
	}
	base := value.compactBinding
	base.Route = compactRoute{RequestID: value.Route.RequestID, InputFormat: value.Route.InputFormat, InputSHA256: value.Route.InputSHA256}
	c, err := base.correlation()
	if err != nil {
		return Correlation{}, Reject(EvidenceInvalid)
	}
	s := value.Route.Selection
	c.Route = OperationRoute{Version: value.Route.Version, RequestID: RequestID(value.Route.RequestID), InputFormat: value.Route.InputFormat, InputDigest: c.Route.InputDigest, ScopeID: s.ScopeID, RelativePath: s.RelativePath, WorkspaceGuard: value.Route.WorkspaceGuard, AbsolutePath: s.AbsolutePath, AbsolutePathBase64: s.AbsolutePathBase64, AccessRevision: s.AccessRevision, DevicePath: value.Route.DevicePath}
	if c.Route.Selector() != s {
		return Correlation{}, Reject(EvidenceInvalid)
	}
	canonical, err := BuildOriginBinding(c)
	if err != nil || canonical != binding {
		return Correlation{}, Reject(EvidenceInvalid)
	}
	c.RequestDigest = Hash([]byte(binding))
	if c.Validate() != nil {
		return Correlation{}, Reject(EvidenceInvalid)
	}
	return c, nil
}
