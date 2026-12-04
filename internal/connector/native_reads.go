package connector

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

func (a *Adapter) decodeNativeRead(ctx context.Context, r request) (request, error) {
	state, err := r.config.ProjectStore.Snapshot(ctx)
	if err != nil {
		return request{}, err
	}
	if !validRootSnapshot(state) || r.command.Root != protocol.WireContextGuard(state.RootContext) {
		return request{}, ErrConflict
	}
	r.project = Project{Root: state.RootDirectory, RootToken: state.RootContext}
	if r.command.Operation == protocol.NativeTaskReadOp {
		var q protocol.NativeTaskQuery
		if protocol.DecodeStrict(r.command.Body, &q, protocol.MaxFrameBytes) != nil || q.Validate() != nil {
			return request{}, ErrEvidence
		}
		r.nativeTask = &q
	} else {
		var q protocol.NativeCatalogQuery
		if protocol.DecodeStrict(r.command.Body, &q, protocol.MaxFrameBytes) != nil || q.Validate() != nil {
			return request{}, ErrEvidence
		}
		if q.Request.Cwd != "" || q.Request.CwdBase64 != "" || q.Request.ProjectRoot != "" || q.Request.ProjectRootBase64 != "" {
			if state.Access.Validate() != nil || state.Access.Mode != domain.AccessUnrestricted {
				return request{}, errAccessDenied
			}
			r.readAccess = state.Access
		}
		r.nativeCatalog = &q
	}
	return r, nil
}

func (r request) rootReadGuard(ctx context.Context) (func() error, error) {
	lease, err := r.config.ProjectStore.Lock(ctx)
	if err != nil {
		return nil, err
	}
	state := lease.Snapshot()
	if state.RootDirectory != r.project.Root || state.RootContext != r.project.RootToken {
		return nil, errors.Join(ErrConflict, lease.Close())
	}
	if r.readAccess != (domain.AccessPolicy{}) && state.Access != r.readAccess {
		return nil, errors.Join(errAccessChanged, lease.Close())
	}
	return lease.Close, nil
}

func nativeReadFeature(q *protocol.NativeTaskQuery) string {
	if q == nil {
		return protocol.FeatureNativeRead
	}
	switch q.Operation {
	case "list":
		return protocol.FeatureTaskHistory
	case "status":
		return protocol.FeatureTaskObserve
	case "events":
		return protocol.FeatureTaskEvents
	case "logs":
		return protocol.FeatureTaskLogs
	default:
		return protocol.FeatureTaskRead
	}
}

func (a *Adapter) executeNativeRead(ctx context.Context, r request, owner *controlOwner) protocol.Reply {
	if r.nativeCatalog != nil && (r.nativeCatalog.Operation == "providers" || r.nativeCatalog.Operation == "capabilities") {
		return a.executeNativeProviderRead(ctx, r, owner)
	}
	root, err := a.verifiedRoot(ctx, r, owner)
	if err != nil {
		return failed(r.command.Operation, err)
	}
	if !slices.Contains(root.Features, nativeReadFeature(r.nativeTask)) {
		return failed(r.command.Operation, ErrUnsupported)
	}
	var call invocation
	if r.nativeTask != nil {
		call, err = r.taskReadInvocation(ctx, owner)
	} else {
		call, err = r.catalogReadInvocation(ctx, owner)
	}
	if err != nil {
		return failed(r.command.Operation, err)
	}
	call.directory = owner.temporary
	call.startGuard = r.rootReadGuard
	response, err := a.run(ctx, call)
	if err != nil {
		return failed(r.command.Operation, err)
	}
	if response.Failure != nil {
		return nativeFailureReply(r.command.Operation, response.Failure)
	}
	if response.exitCode != 0 || response.Error != "" {
		return failed(r.command.Operation, ErrEvidence)
	}
	if r.nativeTask != nil {
		return a.publishTaskRead(ctx, r, response)
	}
	return a.publishCatalogRead(ctx, r, response)
}

func (a *Adapter) executeNativeProviderRead(ctx context.Context, r request, owner *controlOwner) protocol.Reply {
	operation := r.nativeCatalog.Operation
	args := []string{operation, "--json"}
	if operation == "capabilities" {
		args = append(args, "--provider", r.nativeCatalog.Request.ID)
	}
	response, err := a.run(ctx, invocation{command: operation, args: args, config: r.config, directory: owner.temporary, startGuard: r.rootReadGuard})
	if err != nil {
		return failed(r.command.Operation, err)
	}
	value := domain.NativeCatalogRead{NativeAppNativeReadResponse: domain.NativeAppNativeReadResponse{Version: 1, Operation: domain.NativeTaskreadCatalogOperation(operation), ObservedAt: a.now().UTC().Format(time.RFC3339Nano), RootToken: r.command.Root}}
	if operation == "providers" {
		if response.exitCode != 0 || response.Error != "" {
			return failed(r.command.Operation, ErrEvidence)
		}
		providers := append([]domain.NativeProviderDescription{}, response.providerCatalog...)
		value.Providers = &providers
	} else {
		if response.nativeCapability == nil || response.nativeCapability.Provider != r.nativeCatalog.Request.ID || response.exitCode != 0 && (response.exitCode != 2 || response.nativeCapability.Status != "unsupported") {
			return failed(r.command.Operation, ErrEvidence)
		}
		value.Capability = response.nativeCapability
	}
	if protocol.ValidateNativeCatalog(value, *r.nativeCatalog, r.command.Root) != nil {
		return failed(r.command.Operation, ErrEvidence)
	}
	return a.publishMetadata(ctx, r, value)
}

func (r request) taskReadInvocation(ctx context.Context, owner *controlOwner) (invocation, error) {
	q := r.nativeTask
	args := []string{q.Operation}
	if q.TaskID != "" {
		args = append(args, q.TaskID)
	}
	args = append(args, "--expected-root", r.project.RootToken)
	for _, option := range []struct{ flag, value string }{{"--cursor", q.Cursor}, {"--search", q.Search}, {"--admission", q.Admission}, {"--liveness", q.Liveness}, {"--publication", q.Publication}, {"--status", q.Status}, {"--stream", q.Stream}} {
		if option.value != "" {
			args = append(args, option.flag, option.value)
		}
	}
	if q.Limit > 0 {
		args = append(args, "--limit", strconv.Itoa(q.Limit))
	}
	if q.After > 0 {
		args = append(args, "--after", strconv.FormatUint(q.After, 10))
	}
	if q.Operation == "result" || q.Operation == "logs" && q.Stream != "" && (q.OffsetSet || q.Offset > 0 || q.Cursor == "") {
		args = append(args, "--offset", strconv.FormatInt(q.Offset, 10))
	}
	if q.Descriptor != nil {
		data, err := protocol.Encode(cliDescriptor{Basename: "result.txt", SHA256: q.Descriptor.SHA256, Length: q.Descriptor.Length}, 4096)
		if err != nil {
			return invocation{}, ErrEvidence
		}
		file, err := owner.file("native-result-descriptor.json", data)
		if err != nil {
			return invocation{}, err
		}
		args = append(args, "--expected-descriptor", file)
	}
	return r.common(ctx, "task-read", args...)
}

func (r request) catalogReadInvocation(ctx context.Context, owner *controlOwner) (invocation, error) {
	data, err := protocol.Encode(r.nativeCatalog.Request, protocol.MaxFrameBytes)
	if err != nil {
		return invocation{}, ErrEvidence
	}
	file, err := owner.file("native-read.json", data)
	if err != nil {
		return invocation{}, err
	}
	return r.common(ctx, "native-read", r.nativeCatalog.Operation, "--request", file, "--expected-root", r.project.RootToken)
}

func (a *Adapter) publishTaskRead(ctx context.Context, r request, response cliResponse) protocol.Reply {
	if response.TaskRead == nil || response.TaskRead.RootToken != r.project.RootToken {
		return failed(r.command.Operation, ErrEvidence)
	}
	read := *response.TaskRead
	read.RootToken = r.command.Root
	if read.Task != nil && read.Task.Request != nil {
		if c := read.Task.Request.ConnectorContext; c != nil {
			if c.RootToken != r.project.RootToken {
				return failed(r.command.Operation, ErrEvidence)
			}
			c.RootToken = r.command.Root
			if c.WorkspaceConstraint != nil {
				c.WorkspaceConstraint.Token = protocol.WireContextGuard(c.WorkspaceConstraint.Token)
			}
		}
	}
	page := protocol.NativeTaskPage{Read: read, Current: response.TaskObservation, ObservedAt: a.now()}
	if page.ValidateFor(*r.nativeTask, r.command.Root) != nil {
		return failed(r.command.Operation, ErrEvidence)
	}
	return a.publishMetadata(ctx, r, page)
}

func (a *Adapter) publishCatalogRead(ctx context.Context, r request, response cliResponse) protocol.Reply {
	if response.NativeRead == nil || response.NativeRead.RootToken != r.project.RootToken {
		return failed(r.command.Operation, ErrEvidence)
	}
	value := *response.NativeRead
	value.RootToken = r.command.Root
	if c := value.Context; c != nil {
		if c.RootToken != r.project.RootToken {
			return failed(r.command.Operation, ErrEvidence)
		}
		c.RootToken = r.command.Root
		if c.ProjectToken != "" {
			c.ProjectToken = protocol.WireContextGuard(c.ProjectToken)
		}
		if c.WorkspaceConstraint != nil {
			c.WorkspaceConstraint.Token = protocol.WireContextGuard(c.WorkspaceConstraint.Token)
		}
	}
	if protocol.ValidateNativeCatalog(value, *r.nativeCatalog, r.command.Root) != nil {
		return failed(r.command.Operation, ErrEvidence)
	}
	return a.publishMetadata(ctx, r, value)
}
