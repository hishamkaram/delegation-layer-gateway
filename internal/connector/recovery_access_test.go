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
