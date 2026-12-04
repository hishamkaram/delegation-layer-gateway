package connector

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

type scopedRequest struct {
	selection protocol.FileSelection
	scope     filesystemScope
}

func (a *Adapter) decodeOperationRoute(ctx context.Context, r request) (request, error) {
	if r.task.Validate(r.command.Operation == protocol.ResumeExisting || r.command.Operation == protocol.ResultChunk) != nil || r.command.Project != r.task.Origin.OperationID || r.task.Origin.GatewayID != string(r.config.GatewayID) {
		return request{}, ErrConflict
	}
	if r.task.Origin.Binding != "" && r.validateCompactIntent() != nil {
		return request{}, ErrEvidence
	}
	state, err := r.config.ProjectStore.Snapshot(ctx)
	if err != nil {
		return request{}, err
	}
	if !validRootSnapshot(state) || r.task.Context.Root != protocol.WireContextGuard(state.RootContext) {
		return request{}, ErrConflict
	}
	r.project = Project{Alias: r.command.Project, Root: state.RootDirectory, RootToken: state.RootContext}
	r.scoped = &scopedRequest{selection: r.task.Route.Selection}
	return r, nil
}

func (a *Adapter) decodeSelection(ctx context.Context, r request) (request, error) {
	state, err := r.config.ProjectStore.Snapshot(ctx)
	if err != nil {
		return request{}, err
	}
	if !validRootSnapshot(state) || r.command.Root != protocol.WireContextGuard(state.RootContext) {
		return request{}, ErrConflict
	}
	r.project = Project{Root: state.RootDirectory, RootToken: state.RootContext}
	r.scoped = &scopedRequest{selection: r.selection.Selection}
	if err = checkSelectionAccess(state, r.selection.Selection); err != nil {
		return request{}, err
	}
	return r, nil
}

func (a *Adapter) bindScopedProject(ctx context.Context, r request, owner *controlOwner) (request, error) {
	state, err := r.config.ProjectStore.Snapshot(ctx)
	if err != nil {
		return r, err
	}
	if !validRootSnapshot(state) || state.RootDirectory != r.project.Root || state.RootContext != r.project.RootToken {
		return r, ErrConflict
	}
	scope, err := selectFilesystemScope(state, r.scoped.selection.ScopeID)
	if err != nil {
		return r, err
	}
	if r.scoped.selection.Device() {
		return r.bindDeviceScopedProject(state, scope)
	}
	if scope.Kind != "workspace" {
		directory, lookupErr := a.automaticScopeDirectory(ctx, r, owner, scope.Kind)
		if lookupErr != nil {
			return r, lookupErr
		}
		scope.Directory = directory
	}
	path, err := r.scoped.selection.Path()
	if err != nil {
		return r, ErrEvidence
	}
	copy := *r.scoped
	copy.scope = scope
	copy.selection.RelativePath = path
	r.scoped = &copy
	r.project.Directory = filepath.Join(scope.Directory, filepath.FromSlash(path))
	if scope.Kind != "workspace" {
		token, tokenErr := a.automaticScopeToken(ctx, r, owner)
		if tokenErr != nil {
			return r, tokenErr
		}
		r.scoped.scope.ExpectedWorkspace = token
	}
	if r.task.Route.OperationOwned() && protocol.WireContextGuard(r.scoped.scope.ExpectedWorkspace) != r.task.Route.WorkspaceGuard {
		return r, ErrConflict
	}
	return r, nil
}

func (r request) bindDeviceScopedProject(state WorkspaceSnapshot, scope filesystemScope) (request, error) {
	if err := checkSelectionAccess(state, r.scoped.selection); err != nil {
		return r, err
	}
	selected, pathErr := r.scoped.selection.Path()
	if pathErr != nil {
		return r, ErrEvidence
	}
	copy := *r.scoped
	copy.scope = scope
	r.scoped = &copy
	r.project.Directory = selected
	return r, nil
}

// Native supplies both the automatic scope path and its opaque path token.
// Inspect the approved root, then let Native resolve the selected child beneath
// that root. Inspecting a joined child would discard the scope constraint.
func (a *Adapter) automaticScopeToken(ctx context.Context, r request, owner *controlOwner) (string, error) {
	inspection := r
	copy := *r.scoped
	copy.selection.RelativePath = "."
	copy.selection.RelativePathBase64 = ""
	inspection.scoped = &copy
	inspection.project.Directory = copy.scope.Directory
	response, err := a.inspect(ctx, inspection, owner)
	if err != nil {
		return "", err
	}
	c := response.Connector
	if c == nil || c.ContractVersion != protocol.NativeContractVersion || c.RootToken != r.project.RootToken || !protocol.NativeFeaturesCompatible(c.Features) || c.WorkspaceConstraint != nil || !validNativeProjectToken(c.ProjectToken) {
		return "", ErrEvidence
	}
	if !slices.Contains(c.Features, protocol.FeaturePathProject) {
		return "", ErrUnsupported
	}
	return c.ProjectToken, nil
}

func (a *Adapter) automaticScopeDirectory(ctx context.Context, r request, owner *controlOwner, kind string) (string, error) {
	data, err := protocol.Encode(cliFilesystemRequest{ExpectedRoot: r.project.RootToken, Scope: filesystemScope{}}, 64<<10)
	if err != nil {
		return "", ErrEvidence
	}
	path, err := owner.file("automatic-scopes.json", data)
	if err != nil {
		return "", err
	}
	call, err := r.common(ctx, "filesystem", "scopes", "--request", path)
	if err != nil {
		return "", err
	}
	call.directory = owner.temporary
	response, err := a.run(ctx, call)
	if err != nil {
		return "", err
	}
	if response.exitCode != 0 || response.Filesystem == nil || response.Filesystem.Scopes == nil {
		return "", ErrEvidence
	}
	for _, scope := range response.Filesystem.Scopes.Scopes {
		if scope.Kind == kind && filepath.IsAbs(scope.Directory) && filepath.Clean(scope.Directory) == scope.Directory {
			return scope.Directory, nil
		}
	}
	return "", ErrUnsupported
}

func (r request) scopedStartGuard(ctx context.Context) (func() error, error) {
	lease, err := r.config.ProjectStore.Lock(ctx)
	if err != nil {
		return nil, err
	}
	state := lease.Snapshot()
	if state.RootDirectory != r.project.Root || state.RootContext != r.project.RootToken {
		return nil, errors.Join(ErrConflict, lease.Close())
	}
	if r.command.Operation == protocol.ResumeExisting && !r.scoped.selection.Device() {
		if err = r.recoveryScopeAllowed(state); err != nil {
			return nil, errors.Join(err, lease.Close())
		}
		return lease.Close, nil
	}
	current, err := selectFilesystemScope(state, r.scoped.selection.ScopeID)
	if err == nil {
		err = checkSelectionAccess(state, r.scoped.selection)
	}
	if err == nil && current.Kind == "workspace" && current != r.scoped.scope {
		err = ErrConflict
	}
	if err != nil {
		return nil, errors.Join(err, lease.Close())
	}
	return lease.Close, nil
}

func (r request) recoveryScopeAllowed(state WorkspaceSnapshot) error {
	if state.Access != (domain.AccessPolicy{}) {
		if state.Access.Validate() != nil {
			return ErrEvidence
		}
		if state.Access.Mode == domain.AccessUnrestricted {
			return nil
		}
	}
	current, err := selectFilesystemScope(state, r.scoped.selection.ScopeID)
	if err != nil {
		return err
	}
	switch current.Kind {
	case "workspace":
		if current.ExpectedWorkspace != r.scoped.scope.ExpectedWorkspace {
			return ErrConflict
		}
	case "user_temp", "shared_temp":
		// Native supplies and validates these automatic scope identities;
		// they have no profile approval token to compare with the receipt.
	default:
		return ErrConflict
	}
	return nil
}

func requireRouteFeatures(features []string, filesystem bool) error {
	for _, feature := range []string{protocol.FeatureNativeOptions, protocol.FeatureProjectHashGuard} {
		if !slices.Contains(features, feature) {
			return ErrUnsupported
		}
	}
	if filesystem && !slices.Contains(features, protocol.FeatureFilesystem) {
		return ErrUnsupported
	}
	return nil
}

func (a *Adapter) executeRouted(ctx context.Context, r request, owner *controlOwner) protocol.Reply {
	if (r.command.Operation == protocol.Admit || r.command.Operation == protocol.ResumeExisting) && r.task.Origin.Binding == "" {
		// Native owns the prerequisite durable binding of the complete new intent.
		// Legacy receipts cannot authorize a Route1 execution or recovery.
		return protocol.Reply{Operation: r.command.Operation, Error: &protocol.Failure{Code: "delegate_upgrade_required", Stage: "admission"}}
	}
	root, err := a.verifiedRoot(ctx, r, owner)
	if err != nil {
		return failed(r.command.Operation, err)
	}
	if err = requireRouteFeatures(root.Features, false); err != nil {
		return failed(r.command.Operation, err)
	}
	if r.task.Origin.Binding != "" && !slices.Contains(root.Features, protocol.FeatureOriginBinding) {
		return failed(r.command.Operation, ErrUnsupported)
	}
	if r.admission != nil && r.admission.Native.Version == 2 && !slices.Contains(root.Features, protocol.FeatureGatewayPermissionV2) {
		return failed(r.command.Operation, ErrUnsupported)
	}
	if r.task.Route.Selection.Device() && !slices.Contains(root.Features, protocol.FeatureDeviceFilesystem) {
		return failed(r.command.Operation, ErrUnsupported)
	}
	if taskControl(r.command.Operation) {
		return a.executeTaskControl(ctx, r, owner)
	}
	return a.executeRoutedExecution(ctx, r, owner, root)
}

func nativeFeatureFailure(operation protocol.Operation, feature string) protocol.Reply {
	return protocol.Reply{Operation: operation, Error: &protocol.Failure{Code: "unsupported_feature", Component: "native", ReasonCode: feature, NextAction: "upgrade_native"}}
}

func deviceCwdFailure(features []string, selection protocol.FileSelection) *protocol.Failure {
	if !selection.Device() {
		return nil
	}
	if !slices.Contains(features, protocol.FeatureDevicePathContext) {
		return &protocol.Failure{Code: "device_not_ready", Component: "native", Stage: "context", ReasonCode: "device_path_not_enabled", NextAction: "enable_native_device_path"}
	}
	path, err := selection.Path()
	if err != nil {
		return &protocol.Failure{Code: "evidence_invalid"}
	}
	if !utf8.ValidString(path) && !slices.Contains(features, protocol.FeatureBytePath) {
		return nativeFeatureFailure(protocol.SelectProject, protocol.FeatureBytePath).Error
	}
	return nil
}

func (a *Adapter) executeRoutedExecution(ctx context.Context, r request, owner *controlOwner, root protocol.RootCapability) protocol.Reply {
	if refusal := deviceCwdFailure(root.Features, r.task.Route.Selection); refusal != nil {
		return protocol.Reply{Operation: r.command.Operation, Error: refusal}
	}
	if r.command.Operation != protocol.Admit && r.command.Operation != protocol.Continue && r.command.Operation != protocol.ResumeExisting {
		return failed(r.command.Operation, ErrEvidence)
	}
	if r.command.Operation == protocol.Continue && !slices.Contains(root.Features, protocol.FeatureGuardedContinuation) {
		return failed(r.command.Operation, ErrUnsupported)
	}
	if !r.executionBudgetSupported(root.Features) {
		return failed(r.command.Operation, ErrUnsupported)
	}
	if a.Status().CleanupPending != 0 {
		return failed(r.command.Operation, ErrPending)
	}
	if r.command.Operation == protocol.ResumeExisting {
		// Recovery preserves the canonical receipt's saved Native tokens.
		// The profile lease rechecks current access at actual recovery Start.
		if !root.OriginRegistered || root.Origin == nil || !root.Origin.AdmissionOpen {
			return failed(r.command.Operation, ErrConfiguration)
		}
		return a.resume(ctx, r, owner)
	}
	r, probe, err := a.bindRoutedProject(ctx, r, owner)
	if err != nil {
		return failed(r.command.Operation, err)
	}
	if !originOpen(r, probe) {
		return failed(r.command.Operation, ErrConfiguration)
	}
	return a.invokeReply(ctx, r, owner)
}

func (a *Adapter) bindRoutedProject(ctx context.Context, r request, owner *controlOwner) (request, cliResponse, error) {
	r, err := a.bindScopedProject(ctx, r, owner)
	if err != nil {
		return r, cliResponse{}, err
	}
	probe, err := a.inspect(ctx, r, owner)
	if err != nil {
		return r, probe, err
	}
	if probe.Connector == nil || !r.matchesProjectToken(probe.Connector.ProjectToken) {
		return r, probe, ErrConflict
	}
	r.project.ProjectToken = probe.Connector.ProjectToken
	if !compatible(r, probe) {
		return r, probe, ErrEvidence
	}
	return r, probe, nil
}

func (a *Adapter) selectProject(ctx context.Context, r request, owner *controlOwner) protocol.Reply {
	root, err := a.verifiedRoot(ctx, r, owner)
	if err != nil {
		return failed(r.command.Operation, err)
	}
	if err = requireRouteFeatures(root.Features, !r.selection.Selection.Device()); err != nil {
		return failed(r.command.Operation, err)
	}
	if r.selection.Selection.Device() && !slices.Contains(root.Features, protocol.FeatureDeviceFilesystem) {
		return failed(r.command.Operation, ErrUnsupported)
	}
	if refusal := deviceCwdFailure(root.Features, r.selection.Selection); refusal != nil {
		return protocol.Reply{Operation: r.command.Operation, Error: refusal}
	}
	r, err = a.bindScopedProject(ctx, r, owner)
	if err != nil {
		return failed(r.command.Operation, err)
	}
	probe, err := a.inspect(ctx, r, owner)
	if err != nil {
		return failed(r.command.Operation, err)
	}
	c := probe.Connector
	if !r.validSelectionContext(c) {
		return failed(r.command.Operation, ErrEvidence)
	}
	providers, err := a.providerCatalog(ctx, r, owner)
	if err != nil {
		return failed(r.command.Operation, err)
	}
	result, err := selectionObservation(r, c, providers, a.now())
	if err != nil {
		return failed(r.command.Operation, err)
	}
	return a.publishMetadata(ctx, r, result)
}

func (r request) validSelectionContext(c *cliConnector) bool {
	return c != nil && c.RootToken == r.project.RootToken && validNativeProjectToken(c.ProjectToken) && protocol.NativeFeaturesCompatible(c.Features) && r.matchesSelectedWorkspace(c.WorkspaceConstraint) && r.matchesDeviceConstraint(c.DevicePath)
}

func (r request) matchesSelectedWorkspace(constraint *workspaceConstraint) bool {
	if r.scoped.scope.ExpectedWorkspace == "" {
		return constraint == nil
	}
	return constraint != nil && constraint.Token == r.scoped.scope.ExpectedWorkspace && constraint.RelativeProject == r.scoped.selection.RelativePath
}

func selectionObservation(r request, c *cliConnector, providers []protocol.NativeProviderCapability, now time.Time) (protocol.SelectionObservation, error) {
	result := protocol.SelectionObservation{Selection: r.selection.Selection, Context: protocol.ContextBinding{Root: protocol.WireContextGuard(c.RootToken), Project: protocol.WireContextGuard(c.ProjectToken)}, Providers: providers, Features: protocol.RecognizedNativeFeatures(c.Features), ObservedAt: now}
	if r.selection.Selection.Device() {
		result.DevicePath = protocol.DevicePathConstraint{Version: 1}
	} else {
		result.WorkspaceGuard = protocol.WireContextGuard(r.scoped.scope.ExpectedWorkspace)
	}
	if c.OriginBarrier != nil {
		result.AdmissionGeneration = c.OriginBarrier.Generation
		result.AdmissionOpen = c.OriginBarrier.AdmissionOpen
	}
	if result.ValidateFor(*r.selection) != nil {
		return result, ErrEvidence
	}
	return result, nil
}

func (r request) executionBudgetSupported(features []string) bool {
	var budget string
	if r.command.Operation == protocol.Continue {
		budget = r.continuation.Overrides.Budget
	} else if r.admission != nil {
		budget = r.admission.Native.Budget
	}
	return budget != "unlimited" || slices.Contains(features, protocol.FeatureExecutionBudget)
}
