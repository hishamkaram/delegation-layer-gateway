package connector

import (
	"context"
	"encoding/hex"
	"strconv"
	"strings"
	"time"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

type request struct {
	models          *protocol.ModelQuery
	selection       *protocol.SelectionRequest
	scoped          *scopedRequest
	filesystem      *protocol.FilesystemRequest
	filesystemScope filesystemScope
	command         protocol.Command
	rootOnly        bool
	project         Project
	config          *configuration
	task            protocol.TaskBinding
	admission       *protocol.Admission
	continuation    *protocol.Continuation
	cancellation    *protocol.Cancellation
	rangeRequest    *protocol.RangeRequest
	barrier         *protocol.OriginBarrierRequest
	inventory       *protocol.OriginInventoryRequest
	reopen          *protocol.OriginReopenRequest
	workspace       *workspaceRequest
	resolution      *protocol.ResolveProjectRequest
	nativeTask      *protocol.NativeTaskQuery
	nativeCatalog   *protocol.NativeCatalogQuery
	interaction     *protocol.InteractionControl
	readAccess      domain.AccessPolicy
	owner           *controlOwner
}

func decodeRequest(cfg *configuration, command protocol.Command) (request, error) {
	project, ok := cfg.projects[command.Project]
	if !ok || command.Operation.Validate() != nil {
		return request{}, ErrConfiguration
	}
	r := request{command: command, project: project, config: cfg}
	if err := r.decodeBody(); err != nil {
		return request{}, err
	}
	if command.Operation == protocol.ContextInspect || command.Operation.Administrative() {
		return r, nil
	}
	if r.task.Validate(command.Operation == protocol.ResumeExisting || command.Operation == protocol.ResultChunk) != nil || r.task.Context != project.wireContext() || r.task.Origin.GatewayID != string(cfg.GatewayID) {
		return request{}, ErrConflict
	}
	if r.task.Route != (protocol.TaskRoute{}) || r.task.Origin.Binding != "" {
		return request{}, ErrUnsupported
	}
	return r, nil
}

func (r *request) decodeBody() error {
	switch r.command.Operation {
	case protocol.ReplyInteraction, protocol.SteerInteraction:
		var body protocol.InteractionControl
		if protocol.DecodeStrictVersion(r.command.Body, &body, protocol.MaxFrameBytes, protocol.WireVersion3) != nil || body.ValidateFor(r.command.Operation) != nil {
			return ErrEvidence
		}
		r.interaction = &body
		r.task = body.Task
		return nil
	case protocol.Admit:
		return r.decodeAdmission()
	case protocol.Continue:
		return r.decodeContinuation()
	case protocol.Resolve, protocol.ResumeExisting, protocol.FenceAbsent, protocol.Status, protocol.Collect:
		return r.decodeTask()
	case protocol.Cancel:
		return r.decodeCancellation()
	case protocol.ResultChunk:
		return r.decodeRange()
	case protocol.ContextInspect:
		return r.decodeInspection()
	case protocol.OriginBarrier:
		return r.decodeBarrier()
	case protocol.OriginInventory:
		return r.decodeInventory()
	case protocol.OriginReopen:
		return r.decodeReopen()
	case protocol.NativeTaskReadOp, protocol.NativeCatalogReadOp, protocol.ProviderModels, protocol.SelectProject, protocol.FilesystemScopes, protocol.ListDirectory, protocol.ReadFile, protocol.InspectFile, protocol.InspectGit, protocol.ResolveProject:
		return ErrEvidence // Decoded separately before root/project lookup.
	default:
		return ErrEvidence
	}
}

func (r *request) decodeAdmission() error {
	var body protocol.Admission
	if protocol.DecodeStrict(r.command.Body, &body, protocol.MaxFrameBytes) != nil || body.Validate() != nil {
		return ErrEvidence
	}
	r.admission = &body
	r.task = body.Task
	return nil
}

func (r *request) decodeTask() error {
	var body protocol.TaskControl
	if protocol.DecodeStrict(r.command.Body, &body, protocol.MaxFrameBytes) != nil {
		return ErrEvidence
	}
	r.task = body.Task
	return nil
}

func (r *request) decodeContinuation() error {
	var body protocol.Continuation
	if protocol.DecodeStrict(r.command.Body, &body, protocol.MaxFrameBytes) != nil || body.Validate() != nil {
		return ErrEvidence
	}
	r.continuation, r.task = &body, body.Task
	return nil
}

func (r *request) decodeCancellation() error {
	var body protocol.Cancellation
	if protocol.DecodeStrict(r.command.Body, &body, protocol.MaxFrameBytes) != nil || body.Validate() != nil {
		return ErrEvidence
	}
	r.cancellation = &body
	r.task = body.Task
	return nil
}

func (r *request) decodeRange() error {
	var body protocol.RangeRequest
	if protocol.DecodeStrict(r.command.Body, &body, protocol.MaxFrameBytes) != nil || body.Validate() != nil {
		return ErrEvidence
	}
	r.rangeRequest = &body
	r.task = body.Task
	return nil
}

func (r *request) decodeInspection() error {
	var body protocol.InspectRequest
	if protocol.DecodeStrict(r.command.Body, &body, protocol.MaxFrameBytes) != nil || body.GatewayID != string(r.config.GatewayID) {
		return ErrConflict
	}
	r.rootOnly = body.RootOnly
	return nil
}

func (r request) matchesRoot(gateway, root string) bool {
	return gateway == string(r.config.GatewayID) && root == r.project.wireContext().Root
}

func (r *request) decodeBarrier() error {
	var body protocol.OriginBarrierRequest
	if protocol.DecodeStrict(r.command.Body, &body, protocol.MaxFrameBytes) != nil || !r.matchesRoot(body.GatewayID, body.ExpectedRoot) {
		return ErrConflict
	}
	if !wireIdentifier(body.RecoveryID) || (body.ExpectedGeneration != "" && !wireIdentifier(body.ExpectedGeneration)) || !wireIdentifier(body.Generation) || body.ExpectedGeneration == body.Generation {
		return ErrConflict
	}
	r.barrier = &body
	return nil
}

func (r *request) decodeInventory() error {
	var body protocol.OriginInventoryRequest
	if protocol.DecodeStrict(r.command.Body, &body, protocol.MaxFrameBytes) != nil || !r.matchesRoot(body.GatewayID, body.ExpectedRoot) {
		return ErrConflict
	}
	if !wireIdentifier(body.Generation) || (body.Cursor != "" && domain.TaskID(body.Cursor).Validate() != nil) || body.Limit < 1 || body.Limit > 100 {
		return ErrConflict
	}
	r.inventory = &body
	return nil
}

func (r *request) decodeReopen() error {
	var body protocol.OriginReopenRequest
	if protocol.DecodeStrict(r.command.Body, &body, protocol.MaxFrameBytes) != nil || !r.matchesRoot(body.GatewayID, body.ExpectedRoot) {
		return ErrConflict
	}
	if !wireIdentifier(body.RecoveryID) || !wireIdentifier(body.Generation) || !digest(body.CompletenessReceipt) {
		return ErrConflict
	}
	r.reopen = &body
	return nil
}

func wireIdentifier(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	for _, c := range value {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-", c) {
			return false
		}
	}
	return true
}

func admissionOptions(a protocol.Admission) executionOptions {
	return executionOptions{Provider: a.Provider, Permission: a.Permission, BudgetNanoseconds: int64(a.BudgetSeconds) * int64(time.Second), Model: a.Model, Effort: a.Effort}
}

func (r request) common(ctx context.Context, command string, arguments ...string) (invocation, error) {
	duration := r.config.ControlTimeout
	if deadline, ok := ctx.Deadline(); ok {
		duration = min(duration, time.Until(deadline))
	}
	if duration <= 0 {
		return invocation{}, ErrPending
	}
	if command == "filesystem" || command == "task-read" || command == "native-read" {
		duration = min(duration, protocol.MaxTTL)
	}
	args := append([]string{command}, arguments...)
	probe := command == "context" && r.config.NativeParity
	if probe {
		args = append(args, "--include-native-features")
	}
	args = append(args, "--root", r.project.Root, "--json", "--control-timeout", duration.String())
	return invocation{command: command, args: args, config: r.config, nativeFeatureProbe: probe || command == "status" && r.config.NativeParity}, nil
}

func (r request) guarded(ctx context.Context, owner *controlOwner, command string, extra ...string) (invocation, error) {
	origin, err := protocol.Encode(r.task.Origin, protocol.NativeInputRecordBytes)
	if err != nil {
		return invocation{}, ErrEvidence
	}
	file, err := owner.file("origin-"+strconv.Itoa(len(owner.files))+".json", origin)
	if err != nil {
		return invocation{}, err
	}
	flag := "--expected-origin"
	if command == "dispatch" {
		flag = "--origin"
	}
	projectFlag, projectGuard := "--expected-project", r.project.ProjectToken
	if r.task.Route.OperationOwned() && command != "dispatch" && r.command.Operation != protocol.ResumeExisting {
		projectFlag, projectGuard = "--expected-project-sha256", strings.TrimPrefix(r.task.Context.Project, "ctx1_")
	}
	args := []string{r.task.TaskID, "--expected-root", r.project.RootToken, projectFlag, projectGuard, flag, file}
	if command == "dispatch" {
		args = args[1:]
		args = append(args, "--id", r.task.TaskID)
	}
	if r.task.SpecSHA256 != "" {
		args = append(args, "--expected-spec-sha256", r.task.SpecSHA256)
	}
	args = append(args, extra...)
	return r.common(ctx, command, r.constraintArguments(command, args)...)
}

func (r request) constraintArguments(command string, args []string) []string {
	if r.task.Route.OperationOwned() {
		args = append(args, "--include-workspace-constraint")
	}
	if r.scoped != nil && (command == "dispatch" || r.command.Operation == protocol.ResumeExisting) && r.scoped.scope.ExpectedWorkspace != "" {
		args = append(args, "--expected-workspace", r.scoped.scope.ExpectedWorkspace, "--relative-project", r.scoped.selection.RelativePath)
	}
	if r.task.Route.Selection.Device() && (command == "dispatch" || r.command.Operation == protocol.ResumeExisting) {
		args = append(args, "--device-path")
	}
	if r.workspace != nil {
		args = append(args, "--expected-workspace", r.workspace.pin.WorkspaceContext, "--relative-project", r.workspace.pin.Request.RelativePath)
	}
	return args
}

func (r request) invocation(ctx context.Context, owner *controlOwner) (invocation, error) {
	if r.command.Operation.Administrative() {
		return r.originInvocation(ctx)
	}
	switch r.command.Operation {
	case protocol.ReplyInteraction, protocol.SteerInteraction:
		return r.interactionInvocation(ctx, owner)
	case protocol.ContextInspect:
		return r.inspectionInvocation(ctx)
	case protocol.Admit:
		return r.admissionInvocation(ctx, owner)
	case protocol.Continue:
		return r.continuationInvocation(ctx, owner)
	case protocol.Resolve:
		return r.guarded(ctx, owner, "resolve")
	case protocol.ResumeExisting:
		return r.guarded(ctx, owner, "resolve", "--resume-admission")
	case protocol.FenceAbsent:
		return r.guarded(ctx, owner, "resolve", "--fence-if-absent")
	case protocol.Status:
		return r.statusInvocation(ctx, owner)
	case protocol.Collect:
		return r.guarded(ctx, owner, "collect", "--watch", "0s")
	case protocol.Cancel:
		return r.guarded(ctx, owner, "cancel", "--id", r.cancellation.CancellationID)
	case protocol.ResultChunk:
		return r.resultInvocation(ctx, owner)
	case protocol.OriginBarrier, protocol.OriginInventory, protocol.OriginReopen:
		return invocation{}, ErrEvidence
	case protocol.NativeTaskReadOp, protocol.NativeCatalogReadOp, protocol.ProviderModels, protocol.SelectProject, protocol.FilesystemScopes, protocol.ListDirectory, protocol.ReadFile, protocol.InspectFile, protocol.InspectGit, protocol.ResolveProject:
		return invocation{}, ErrEvidence // Resolution uses guarded context inspection.
	default:
		return invocation{}, ErrEvidence
	}
}

func (r request) statusInvocation(ctx context.Context, owner *controlOwner) (invocation, error) {
	if r.config.NativeParity {
		return r.guarded(ctx, owner, "status", "--observe-only")
	}
	return r.guarded(ctx, owner, "status")
}

func (r request) originInvocation(ctx context.Context) (invocation, error) {
	// The caller already classified this exact administrative subset.
	if r.command.Operation == protocol.OriginBarrier {
		return r.common(ctx, "origin", "barrier", "--gateway-id", r.barrier.GatewayID, "--recovery-id", r.barrier.RecoveryID, "--expected-generation", r.barrier.ExpectedGeneration, "--generation", r.barrier.Generation, "--expected-root", r.project.RootToken)
	}
	if r.command.Operation == protocol.OriginInventory {
		return r.inventoryInvocation(ctx)
	}
	return r.common(ctx, "origin", "reopen", "--gateway-id", r.reopen.GatewayID, "--recovery-id", r.reopen.RecoveryID, "--generation", r.reopen.Generation, "--completeness-receipt", r.reopen.CompletenessReceipt, "--expected-root", r.project.RootToken)
}

func (r request) admissionInvocation(ctx context.Context, owner *controlOwner) (invocation, error) {
	brief, err := owner.file("brief.txt", []byte(r.admission.Brief))
	if err != nil {
		return invocation{}, err
	}
	args := []string{"--cwd", r.project.Directory, "--brief", brief}
	if r.admission.Native.Version > 0 {
		native := r.admission.Native
		if native.Interactive {
			args = append(args, "--interactive")
		}
		if native.Version == 2 {
			args = append(args, "--permission-default-policy", native.DefaultPolicy)
		}
		args = append(args, "--provider", native.Provider)
		for _, option := range []struct{ flag, value string }{{"--permission", native.Permission}, {"--budget", native.Budget}, {"--review-target", native.ReviewTarget}, {"--native-timeout", native.NativeTimeout}, {"--output-silence-timeout", native.OutputSilenceTimeout}} {
			if option.value != "" {
				args = append(args, option.flag, option.value)
			}
		}
		if native.Model.Kind == "explicit" {
			args = append(args, "--model", native.Model.Value)
		}
		if native.Effort.Kind == "explicit" {
			args = append(args, "--effort", native.Effort.Value)
		}
	} else {
		args = append(args, "--provider", r.admission.Provider, "--permission", r.admission.Permission, "--budget", (time.Duration(r.admission.BudgetSeconds) * time.Second).String())
		if r.admission.Model.Kind == "explicit" {
			args = append(args, "--model", r.admission.Model.Value)
		}
		if r.admission.Effort.Kind == "explicit" {
			args = append(args, "--effort", r.admission.Effort.Value)
		}
	}
	call, err := r.guarded(ctx, owner, "dispatch", args...)
	call.classifyArgumentExit2 = r.task.Route.OperationOwned() && r.admission.Native.Version > 0
	return call, err
}

func (r request) resultInvocation(ctx context.Context, owner *controlOwner) (invocation, error) {
	descriptor := cliDescriptor{Basename: "result.txt", SHA256: r.rangeRequest.Descriptor.SHA256, Length: r.rangeRequest.Descriptor.Length}
	data, err := protocol.Encode(descriptor, MaxStdoutBytes)
	if err != nil {
		return invocation{}, ErrEvidence
	}
	path, err := owner.file("descriptor.json", data)
	if err != nil {
		return invocation{}, err
	}
	call, err := r.guarded(ctx, owner, "result", "--expected-descriptor", path, "--offset", strconv.FormatInt(r.rangeRequest.Offset, 10), "--limit", strconv.Itoa(r.rangeRequest.Limit))
	if err != nil {
		return invocation{}, err
	}
	call.args = append([]string{"result", "read"}, call.args[1:]...)
	return call, nil
}

func briefHash(value string) string {
	digest := domain.Hash([]byte(value))
	return hex.EncodeToString(digest[:])
}

func (r request) inspectionInvocation(ctx context.Context) (invocation, error) {
	if r.scoped != nil && r.scoped.selection.Device() && !r.rootOnly {
		return r.common(ctx, "context", "inspect", "--cwd", r.project.Directory, "--device-path", "--gateway-id", string(r.config.GatewayID))
	}
	if r.scoped != nil && !r.rootOnly {
		if r.scoped.scope.ExpectedWorkspace != "" {
			return r.common(ctx, "context", "inspect", "--expected-workspace", r.scoped.scope.ExpectedWorkspace, "--relative-project", r.scoped.selection.RelativePath, "--gateway-id", string(r.config.GatewayID))
		}
		return r.common(ctx, "context", "inspect", "--cwd", r.project.Directory, "--gateway-id", string(r.config.GatewayID))
	}
	if r.rootOnly {
		return r.common(ctx, "context", "inspect", "--gateway-id", string(r.config.GatewayID))
	}
	if r.workspace != nil {
		return r.common(ctx, "context", "inspect", "--expected-workspace", r.workspace.pin.WorkspaceContext, "--relative-project", r.workspace.pin.Request.RelativePath, "--gateway-id", string(r.config.GatewayID))
	}
	return r.common(ctx, "context", "inspect", "--cwd", r.project.Directory, "--gateway-id", string(r.config.GatewayID))
}

func (r request) inventoryInvocation(ctx context.Context) (invocation, error) {
	limit := r.inventory.Limit
	if r.config.ProjectStore != nil {
		// Shorter pages are valid. Bound local raw tokens before normalizing
		// them to path-free wire guards, independently of wire page capacity.
		limit = 1
	}
	call, err := r.common(ctx, "origin", "inventory", "--gateway-id", r.inventory.GatewayID, "--generation", r.inventory.Generation, "--cursor", r.inventory.Cursor, "--limit", strconv.Itoa(limit), "--expected-root", r.project.RootToken)
	if r.config.ProjectStore != nil {
		call.args = append(call.args, "--include-workspace-constraint")
	}
	return call, err
}
