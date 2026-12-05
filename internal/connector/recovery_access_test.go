package connector

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

func TestWorkspaceRecoveryRequiresCurrentApprovalAtActualStart(t *testing.T) {
	for _, change := range []string{"disabled-before-read", "disabled-at-start", "changed-token-at-start"} {
		t.Run(change, func(t *testing.T) {
			f, store, admission := compactAdmissionFixture(t)
			task := admission.Task
			task.SpecSHA256 = strings.Repeat("c", 64)
			store.state.Access = domain.AccessPolicy{Mode: domain.AccessWorkspaces, Revision: 1}
			command := protocol.Command{Operation: protocol.ResumeExisting, Project: task.Origin.OperationID, Body: encoded(t, protocol.TaskControl{Task: task})}
			if change == "disabled-before-read" {
				store.state.Workspaces[0].Enabled = false
				assertRecoveryRefused(t, f, f.adapter.Execute(t.Context(), command))
				return
			}
			f.state.Block = "resolve"
			f.writeState()
			result, joined := make(chan protocol.Reply, 1), make(chan struct{})
			go func() {
				defer close(joined)
				result <- f.adapter.Execute(t.Context(), command)
			}()
			t.Cleanup(func() {
				f.release()
				select {
				case <-joined:
				case <-time.After(10 * time.Second):
					t.Error("recovery CLI owner did not join")
				}
			})
			waitPath(t, filepath.Join(f.config.Projects[0].Root, "started-"+task.TaskID))
			store.mu.Lock()
			store.beforeLock = func(state *WorkspaceSnapshot) {
				if change == "changed-token-at-start" {
					state.Workspaces[0].NativeContext = "changed-native-token"
				} else {
					state.Workspaces[0].Enabled = false
				}
			}
			store.mu.Unlock()
			f.release()
			assertRecoveryRefused(t, f, <-result)
		})
	}
}

func TestRecoveryScopeGuardKeepsNativeAutomaticScopes(t *testing.T) {
	for _, scope := range []string{protocol.UserTempScope, protocol.SharedTempScope, "unrecognized-scope"} {
		t.Run(scope, func(t *testing.T) {
			assertRecoveryScopeGuard(t, scope)
		})
	}
}

func assertRecoveryScopeGuard(t *testing.T, scope string) {
	t.Helper()
	f, store, _ := compactAdmissionFixture(t)
	store.state.Access = domain.AccessPolicy{Mode: domain.AccessWorkspaces, Revision: 1}
	store.state.Workspaces = nil
	r := request{config: f.adapter.snapshot(), project: f.config.Projects[0], command: protocol.Command{Operation: protocol.ResumeExisting}, scoped: &scopedRequest{selection: protocol.FileSelection{ScopeID: scope, RelativePath: "."}, scope: filesystemScope{ExpectedWorkspace: "canonical-native-temp-token"}}}
	release, err := r.scopedStartGuard(context.Background())
	if scope == "unrecognized-scope" {
		if err == nil {
			if closeErr := release(); closeErr != nil {
				t.Error(closeErr)
			}
			t.Fatal("an unknown scope acquired recovery Start authority")
		}
		return
	}
	if err != nil {
		t.Fatal("Native automatic scope required a nonexistent profile approval token", err)
	}
	if store.mu.TryLock() {
		store.mu.Unlock()
		t.Error("recovery guard released the profile lease before Start")
	}
	if err = release(); err != nil {
		t.Fatal(err)
	}
}

func assertRecoveryRefused(t *testing.T, f *fixture, reply protocol.Reply) {
	t.Helper()
	if reply.Error == nil {
		t.Fatal("revoked workspace approval allowed Native existing-task recovery")
	}
	for _, call := range f.calls() {
		if slicesContains(call.Args, "--resume-admission") || call.Command == "dispatch" || call.Command == "continue" {
			t.Fatal("revoked workspace approval reached a Native execution Start")
		}
	}
}

func deviceRecoveryFixture(t *testing.T) (*fixture, *workspaceTestStore, protocol.TaskBinding, protocol.Command) {
	t.Helper()
	f, store, admission := compactAdmissionFixture(t)
	c, err := domain.ParseOriginBinding(admission.Task.Origin.Binding)
	if err != nil {
		t.Fatal(err)
	}
	c.RequestVersion = domain.NativeParityRequestVersion
	c.Route = domain.OperationRoute{Version: 2, RequestID: c.Route.RequestID, InputFormat: domain.DispatchInputV2, ScopeID: protocol.DeviceFilesystemScope, AbsolutePath: t.TempDir(), AccessRevision: 7, DevicePath: domain.DevicePathConstraint{Version: 1}}
	requested := domain.FrozenRequest{Native: domain.NativeOptions{Version: 2, Provider: "fixture", DefaultPolicy: "gateway-v2", Permission: "read-only", Model: domain.Selection{Kind: domain.NativeDefault}, Effort: domain.Selection{Kind: domain.NativeDefault}}, Brief: admission.Brief, BriefPresent: true}
	c.Route.InputDigest, err = domain.DispatchInputDigestV2(c.Destination.Device, c.Route.Selector(), requested.Options(), c.BriefDigest)
	if err != nil {
		t.Fatal(err)
	}
	task := admission.Task
	task.Route, err = protocol.TaskRouteFromDomain(c.Route)
	if err != nil {
		t.Fatal(err)
	}
	task.Origin = compactTestOrigin(t, c, requested)
	task.SpecSHA256 = strings.Repeat("c", 64)
	config := f.adapter.snapshot().Config
	config.NativeParity = true
	if err = f.adapter.Reload(t.Context(), config); err != nil {
		t.Fatal(err)
	}
	store.state.Access = domain.AccessPolicy{Mode: domain.AccessUnrestricted, Revision: 9}
	store.state.Workspaces = nil
	f.state.Features = append(f.state.Features, protocol.FeatureDeviceFilesystem, protocol.FeatureDevicePathContext, protocol.FeatureGatewayPermissionV2)
	f.state.FrozenWorkspaceToken = ""
	f.state.FrozenDevicePath = true
	f.state.NativeDefaultPolicy, f.state.NativeRequestedPermission = "gateway-v2", "read-only"
	f.writeState()
	command := protocol.Command{Operation: protocol.ResumeExisting, Project: task.Origin.OperationID, Body: encoded(t, protocol.TaskControl{Task: task})}
	return f, store, task, command
}

func TestDeviceRecoveryRecapturesCurrentUnrestrictedRevision(t *testing.T) {
	f, _, task, command := deviceRecoveryFixture(t)
	// The saved route commits revision 7; current unrestricted access is 9.
	assertDeviceRecoverySucceeded(t, f, task, f.adapter.Execute(t.Context(), command), f.calls())
}

func TestDeviceRecoveryRestrictedModeStartsNoMutation(t *testing.T) {
	f, store, _, command := deviceRecoveryFixture(t)
	store.state.Access = domain.AccessPolicy{Mode: domain.AccessWorkspaces, Revision: 8}
	assertDeviceRecoveryDenied(t, f, f.adapter.Execute(t.Context(), command), "authorization_denied", "update_access_policy")
}

func TestDeviceRecoveryRejectsInvalidSavedConstraint(t *testing.T) {
	for _, kind := range []string{"missing-device", "contradictory-workspace"} {
		t.Run(kind, func(t *testing.T) {
			f, _, _, command := deviceRecoveryFixture(t)
			if kind == "missing-device" {
				f.state.FrozenDevicePath = false
			} else {
				f.state.FrozenWorkspaceToken = "contradictory-workspace-token"
			}
			f.writeState()
			assertDeviceRecoveryDenied(t, f, f.adapter.Execute(t.Context(), command), "evidence_invalid", "")
		})
	}
}

func TestDeviceRecoveryPolicyChangeAtStartRequiresExplicitRetry(t *testing.T) {
	for _, change := range []string{"revision", "restricted-mode"} {
		t.Run(change, func(t *testing.T) {
			checkDeviceRecoveryPolicyChange(t, change)
		})
	}
}

func checkDeviceRecoveryPolicyChange(t *testing.T, change string) {
	t.Helper()
	f, store, task, command := deviceRecoveryFixture(t)
	f.state.Block = "resolve"
	f.writeState()
	result, joined := make(chan protocol.Reply, 1), make(chan struct{})
	go func() {
		defer close(joined)
		result <- f.adapter.Execute(t.Context(), command)
	}()
	t.Cleanup(func() {
		f.release()
		select {
		case <-joined:
		case <-time.After(10 * time.Second):
			t.Error("device recovery CLI owner did not join")
		}
	})
	waitPath(t, filepath.Join(f.config.Projects[0].Root, "started-"+task.TaskID))
	changedAtStart := false
	store.mu.Lock()
	store.beforeLock = func(state *WorkspaceSnapshot) {
		changedAtStart = true
		state.Access = domain.AccessPolicy{Mode: domain.AccessUnrestricted, Revision: 11}
		if change == "restricted-mode" {
			state.Access = domain.AccessPolicy{Mode: domain.AccessWorkspaces, Revision: 10}
		}
	}
	store.mu.Unlock()
	f.release()
	var denied protocol.Reply
	select {
	case denied = <-result:
	case <-time.After(10 * time.Second):
		t.Fatal("device recovery did not settle after passive receipt")
	}
	if !changedAtStart {
		t.Fatal("policy transition missed the actual Start lease")
	}
	code, action := "context_mismatch", "refresh_access_policy"
	if change == "restricted-mode" {
		code, action = "authorization_denied", "update_access_policy"
	}
	assertDeviceRecoveryDenied(t, f, denied, code, action)
	store.mu.Lock()
	store.state.Access = domain.AccessPolicy{Mode: domain.AccessUnrestricted, Revision: 11}
	store.mu.Unlock()
	f.state.Block = ""
	f.writeState()
	before := len(f.calls())
	// This is a new caller invocation of the same frozen command, not a retry
	// hidden inside the failed attempt. Its route remains at revision 7.
	reply := f.adapter.Execute(t.Context(), command)
	assertDeviceRecoverySucceeded(t, f, task, reply, f.calls()[before:])
}

func assertDeviceRecoveryDenied(t *testing.T, f *fixture, reply protocol.Reply, code, action string) {
	t.Helper()
	if reply.Error == nil || reply.Error.Code != code || reply.Error.NextAction != action || len(reply.Body) != 0 {
		t.Fatal("device recovery lost its current-policy refusal", reply.Error)
	}
	for _, call := range f.calls() {
		if slicesContains(call.Args, "--resume-admission") || call.Command == "dispatch" || call.Command == "continue" {
			t.Fatal("refused device recovery started Native mutation")
		}
	}
	assertNativeFeaturesSettled(t, f)
}

func assertDeviceRecoverySucceeded(t *testing.T, f *fixture, task protocol.TaskBinding, reply protocol.Reply, calls []helperCall) {
	t.Helper()
	observed := observation(t, reply)
	if observed.Task != task || observed.Task.Route.Selection.AccessRevision != 7 {
		t.Fatal("recovery rewrote the frozen route, origin, context, task or spec")
	}
	reads, resumes := 0, 0
	for _, call := range calls {
		if call.Command == "dispatch" || call.Command == "continue" {
			t.Fatal("existing-only device recovery created replacement work")
		}
		if call.Command != "resolve" {
			continue
		}
		if assertDeviceRecoveryCall(t, f, task, call) {
			resumes++
		} else {
			reads++
		}
	}
	if reads != 2 || resumes != 1 {
		t.Fatalf("device recovery reads=%d resumes=%d, want 2 and 1", reads, resumes)
	}
	assertNativeFeaturesSettled(t, f)
}

func assertDeviceRecoveryCall(t *testing.T, f *fixture, task protocol.TaskBinding, call helperCall) bool {
	t.Helper()
	flags, _, id, _ := helperArguments(call.Args)
	if id != task.TaskID || flags["expected-root"] != f.config.Projects[0].RootToken || flags["expected-spec-sha256"] != task.SpecSHA256 || call.ExpectedOrigin != task.Origin {
		t.Fatal("device recovery changed original Native identity guards")
	}
	if flags["resume-admission"] != "true" {
		if flags["expected-project-sha256"] != strings.TrimPrefix(task.Context.Project, "ctx1_") {
			t.Fatal("passive recovery read changed the saved project guard")
		}
		return false
	}
	if flags["device-path"] != "true" || flags["expected-project"] != f.config.Projects[0].ProjectToken || flags["expected-workspace"] != "" || flags["relative-project"] != "" || flags["permission-default-policy"] != "" {
		t.Fatal("existing-only device resume changed its frozen constraint or defaults")
	}
	return true
}
