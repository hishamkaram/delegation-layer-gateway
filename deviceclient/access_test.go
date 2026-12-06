package deviceclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
)

func savedAccessProfile(t *testing.T, directory string) profile {
	t.Helper()
	store, err := openProfile(directory, false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	}()
	if store.value == nil {
		t.Fatal("missing committed profile")
	}
	return *store.value
}

func savedProfileBytes(t *testing.T, directory string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(directory, profileName))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestNewConnectionAccessDefaultsAndExplicitRestriction(t *testing.T) {
	for _, test := range []struct {
		name       string
		mode       AccessMode
		approvals  bool
		wantAccess AccessPolicy
	}{
		{"zero approvals default unrestricted", "", false, AccessPolicy{Mode: AccessUnrestricted, Revision: 1}},
		{"shortcut does not restrict", "", true, AccessPolicy{Mode: AccessUnrestricted, Revision: 1}},
		{"explicit workspaces", AccessWorkspaces, false, AccessPolicy{Mode: AccessWorkspaces, Revision: 1}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newGatewayFixture(t)
			f.options.AccessMode = test.mode
			if !test.approvals {
				f.options.Workspaces = nil
			}
			if _, err := Connect(t.Context(), f.options); err != nil {
				t.Fatal(err)
			}
			policy, err := GetAccessPolicy(t.Context(), f.options.ProfileDirectory)
			if err != nil || policy != test.wantAccess {
				t.Fatal("new connection did not retain selected access", policy, err)
			}
			p := savedAccessProfile(t, f.options.ProfileDirectory)
			if p.Version != 4 || p.Access != test.wantAccess || len(p.Workspaces) != len(f.options.Workspaces) {
				t.Fatal("setup did not publish explicit schema-4 access independently of approvals")
			}
		})
	}
}

func TestAccessUpdatePreservesProfileAndCredentialIdentity(t *testing.T) {
	f, projects, pin := projectFixture(t)
	commitProject(t, projects, pin)
	if _, err := Connect(t.Context(), f.options); err != nil {
		t.Fatal(err)
	}
	directory := f.options.ProfileDirectory
	before := savedAccessProfile(t, directory)
	statusBefore, err := Status(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := UpdateAccessPolicy(t.Context(), directory, 1, AccessWorkspaces)
	if err != nil || policy != (AccessPolicy{Mode: AccessWorkspaces, Revision: 2}) {
		t.Fatal("access change did not advance exactly once", policy, err)
	}
	want := before
	want.Access = AccessPolicy{Mode: AccessWorkspaces, Revision: 2}
	if after := savedAccessProfile(t, directory); !reflect.DeepEqual(after, want) {
		t.Fatal("access update changed selected installation, approvals, pins or trust")
	}
	statusAfter, err := Status(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	statusAfter.ObservedAt = statusBefore.ObservedAt
	if !reflect.DeepEqual(statusAfter, statusBefore) {
		t.Fatal("access update changed credential identity")
	}
	assertAccessCASAndReconnect(t, f, policy)
}

func assertAccessCASAndReconnect(t *testing.T, f *gatewayFixture, policy AccessPolicy) {
	t.Helper()
	directory := f.options.ProfileDirectory
	bytesBefore := savedProfileBytes(t, directory)
	if same, updateErr := UpdateAccessPolicy(t.Context(), directory, 2, AccessWorkspaces); updateErr != nil || same != policy {
		t.Fatal("same-mode update was not idempotent", same, updateErr)
	}
	if _, updateErr := UpdateAccessPolicy(t.Context(), directory, 1, AccessWorkspaces); !errors.Is(updateErr, ErrConflict) {
		t.Fatal("stale same-mode CAS was accepted", updateErr)
	}
	if _, updateErr := UpdateAccessPolicy(t.Context(), directory, 1, AccessUnrestricted); !errors.Is(updateErr, ErrConflict) {
		t.Fatal("stale access change was accepted", updateErr)
	}
	if !bytes.Equal(bytesBefore, savedProfileBytes(t, directory)) {
		t.Fatal("idempotent or refused access update rewrote profile")
	}
	if _, err := Connect(t.Context(), f.options); err != nil {
		t.Fatal("reconnect with omitted mode did not preserve existing policy", err)
	}
	if got, getErr := GetAccessPolicy(t.Context(), directory); getErr != nil || got != policy {
		t.Fatal("reconnect widened committed access", got, getErr)
	}
	f.options.AccessMode = AccessUnrestricted
	if _, err := Connect(t.Context(), f.options); !errors.Is(err, ErrConflict) {
		t.Fatal("reconnect changed mode without supported update", err)
	}
}

func TestAccessPolicyUsesConnectorLeaseAndCopiedCommittedSnapshots(t *testing.T) {
	f := connectedWorkspaceProfile(t)
	directory := f.options.ProfileDirectory
	projects := newProfileProjects(directory)
	before, err := projects.Snapshot(t.Context())
	if err != nil || before.Access != (AccessPolicy{Mode: AccessUnrestricted, Revision: 1}) {
		t.Fatal("connector snapshot lost committed policy", err)
	}
	lease, err := projects.Lock(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	_, updateErr := UpdateAccessPolicy(t.Context(), directory, 1, AccessWorkspaces)
	locked := lease.Snapshot()
	closeErr := lease.Close()
	if !IsBusy(updateErr) || closeErr != nil || locked.Access != before.Access {
		t.Fatal("connector lease did not serialize policy mutation", updateErr, closeErr)
	}
	if _, err = UpdateAccessPolicy(t.Context(), directory, 1, AccessWorkspaces); err != nil {
		t.Fatal(err)
	}
	lease, err = projects.Lock(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	current := lease.Snapshot()
	if err = lease.Close(); err != nil {
		t.Fatal(err)
	}
	if before.Access != (AccessPolicy{Mode: AccessUnrestricted, Revision: 1}) || current.Access != (AccessPolicy{Mode: AccessWorkspaces, Revision: 2}) {
		t.Fatal("later output lease did not read newly committed policy")
	}
	current.Access.Mode = AccessUnrestricted
	if got, getErr := GetAccessPolicy(t.Context(), directory); getErr != nil || got != (AccessPolicy{Mode: AccessWorkspaces, Revision: 2}) {
		t.Fatal("connector snapshot mutation changed profile authority", got, getErr)
	}
}

func TestConcurrentAccessCASHasOneWinner(t *testing.T) {
	f := connectedWorkspaceProfile(t)
	ready := make(chan struct{})
	results := make(chan error, 2)
	var workers sync.WaitGroup
	for range 2 {
		workers.Go(func() {
			<-ready
			_, err := UpdateAccessPolicy(t.Context(), f.options.ProfileDirectory, 1, AccessWorkspaces)
			results <- err
		})
	}
	close(ready)
	workers.Wait()
	close(results)
	winners := 0
	for err := range results {
		if err == nil {
			winners++
		} else if !IsBusy(err) && !errors.Is(err, ErrConflict) {
			t.Fatal("unexpected concurrent update failure", err)
		}
	}
	policy, err := GetAccessPolicy(t.Context(), f.options.ProfileDirectory)
	if winners != 1 || err != nil || policy != (AccessPolicy{Mode: AccessWorkspaces, Revision: 2}) {
		t.Fatal("concurrent updates lost CAS identity", winners, policy, err)
	}
}

func TestAccessRevisionExhaustionPreservesCommit(t *testing.T) {
	f := connectedWorkspaceProfile(t)
	directory := f.options.ProfileDirectory
	store, err := openProfile(directory, false, true)
	if err != nil {
		t.Fatal(err)
	}
	next := *store.value
	next.Access.Revision = ^uint64(0)
	saveErr := store.save(next)
	closeErr := store.Close()
	if err = errors.Join(saveErr, closeErr); err != nil {
		t.Fatal(err)
	}
	before := savedProfileBytes(t, directory)
	if _, err = UpdateAccessPolicy(t.Context(), directory, ^uint64(0), AccessWorkspaces); !errors.Is(err, ErrCapacity) {
		t.Fatal("access revision wrapped", err)
	}
	if got, sameErr := UpdateAccessPolicy(t.Context(), directory, ^uint64(0), AccessUnrestricted); sameErr != nil || got.Revision != ^uint64(0) {
		t.Fatal("same-mode update consumed revision", sameErr)
	}
	if !bytes.Equal(before, savedProfileBytes(t, directory)) {
		t.Fatal("exhausted or idempotent update changed profile")
	}
}

func TestAccessAPIsRejectInvalidAndCanceledInput(t *testing.T) {
	f := connectedWorkspaceProfile(t)
	directory := f.options.ProfileDirectory
	for _, input := range []struct {
		revision uint64
		mode     AccessMode
	}{{0, AccessWorkspaces}, {1, ""}, {1, "unknown"}} {
		if _, err := UpdateAccessPolicy(t.Context(), directory, input.revision, input.mode); !errors.Is(err, ErrConfiguration) {
			t.Fatal("invalid policy update accepted", err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, input := range []struct {
		ctx  context.Context
		want error
	}{{nil, ErrConfiguration}, {ctx, context.Canceled}} {
		if _, err := GetAccessPolicy(input.ctx, directory); !errors.Is(err, input.want) {
			t.Fatal("invalid read context accepted", err)
		}
		if _, err := UpdateAccessPolicy(input.ctx, directory, 1, AccessWorkspaces); !errors.Is(err, input.want) {
			t.Fatal("invalid update context accepted", err)
		}
	}
	f.options.AccessMode = "unknown"
	if _, err := Connect(t.Context(), f.options); !errors.Is(err, ErrConfiguration) {
		t.Fatal("invalid connection mode accepted", err)
	}
}

func TestProfileAccessSchemaIsRequiredAndClosed(t *testing.T) {
	for _, test := range []struct {
		name    string
		version string
		access  string
		wantErr error
	}{
		{"missing access", "4", "", ErrProfile},
		{"zero revision", "4", `{"mode":"unrestricted","revision":0}`, ErrProfile},
		{"unknown mode", "4", `{"mode":"unknown","revision":1}`, ErrProfile},
		{"unknown access field", "4", `{"mode":"unrestricted","revision":1,"extra":true}`, ErrProfile},
		{"future schema", "5", `{"mode":"unrestricted","revision":1}`, ErrMigrationRequired},
		{"old schema cannot carry access", "3", `{"mode":"unrestricted","revision":1}`, ErrProfile},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := connectedWorkspaceProfile(t)
			var document map[string]json.RawMessage
			if err := json.Unmarshal(savedProfileBytes(t, f.options.ProfileDirectory), &document); err != nil {
				t.Fatal(err)
			}
			document["schema_version"] = json.RawMessage(test.version)
			if test.access == "" {
				delete(document, "access")
			} else {
				document["access"] = json.RawMessage(test.access)
			}
			data, err := json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			writePrivate(t, filepath.Join(f.options.ProfileDirectory, profileName), data)
			if _, err = PreviewProfileMigration(t.Context(), f.options.ProfileDirectory); !errors.Is(err, test.wantErr) {
				t.Fatal("invalid profile schema accepted", err)
			}
		})
	}
}

func legacyAccessFixture(t *testing.T, schema int, approvals bool) (*gatewayFixture, profile) {
	t.Helper()
	f := newGatewayFixture(t)
	if !approvals {
		f.options.Workspaces = nil
	}
	if _, err := Connect(t.Context(), f.options); err != nil {
		t.Fatal(err)
	}
	original := savedAccessProfile(t, f.options.ProfileDirectory)
	var document map[string]json.RawMessage
	if err := json.Unmarshal(savedProfileBytes(t, f.options.ProfileDirectory), &document); err != nil {
		t.Fatal(err)
	}
	delete(document, "access")
	version, err := json.Marshal(schema)
	if err != nil {
		t.Fatal(err)
	}
	document["schema_version"] = version
	if schema == 2 {
		document["providers"] = json.RawMessage(`[{"provider":"legacy-private-policy"}]`)
	}
	data, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	writePrivate(t, filepath.Join(f.options.ProfileDirectory, profileName), data)
	return f, original
}

func TestLegacyProfileAccessMigrationPreservesRestrictionAndExplicitAdoption(t *testing.T) {
	for _, schema := range []int{2, 3} {
		for _, approvals := range []bool{false, true} {
			for _, adopt := range []bool{false, true} {
				name := "schema3"
				if schema == 2 {
					name = "schema2"
				}
				if approvals {
					name += "/approvals"
				} else {
					name += "/zero-approvals"
				}
				if adopt {
					name += "/adopt"
				} else {
					name += "/preserve"
				}
				t.Run(name, func(t *testing.T) { assertLegacyAccessMigration(t, schema, approvals, adopt) })
			}
		}
	}
}

func assertLegacyAccessMigration(t *testing.T, schema int, approvals, adopt bool) {
	t.Helper()
	f, original := legacyAccessFixture(t, schema, approvals)
	directory := f.options.ProfileDirectory
	before := savedProfileBytes(t, directory)
	if _, err := GetAccessPolicy(t.Context(), directory); !errors.Is(err, ErrMigrationRequired) {
		t.Fatal("runtime accepted unmigrated access policy", err)
	}
	preview, err := PreviewProfileMigration(t.Context(), directory)
	if err != nil || preview.FromVersion != schema || preview.ToVersion != 4 {
		t.Fatal("migration preview lost schema transition", preview, err)
	}
	if !bytes.Equal(before, savedProfileBytes(t, directory)) {
		t.Fatal("migration preview changed legacy profile")
	}
	options := ProfileMigrationOptions{ProfileDirectory: directory, AdoptUnrestricted: adopt}
	if schema == 2 {
		if _, err = MigrateProfile(t.Context(), options); !errors.Is(err, ErrMigrationAcceptanceRequired) {
			t.Fatal("access adoption bypassed old execution policy acceptance", err)
		}
		if !bytes.Equal(before, savedProfileBytes(t, directory)) {
			t.Fatal("refused migration changed profile")
		}
		options.AcceptExecutionPolicyRemoval = true
	}
	if _, err = MigrateProfile(t.Context(), options); err != nil {
		t.Fatal(err)
	}
	assertMigratedAccess(t, directory, original, options, adopt)
}

func assertMigratedAccess(t *testing.T, directory string, original profile, options ProfileMigrationOptions, adopt bool) {
	t.Helper()
	want := AccessPolicy{Mode: AccessWorkspaces, Revision: 1}
	if adopt {
		want = AccessPolicy{Mode: AccessUnrestricted, Revision: 2}
	}
	if got, getErr := GetAccessPolicy(t.Context(), directory); getErr != nil || got != want {
		t.Fatal("migration did not preserve actual legacy access or explicit adoption", got, getErr)
	}
	original.Access = want
	if got := savedAccessProfile(t, directory); !reflect.DeepEqual(got, original) {
		t.Fatal("access migration changed profile identity or approvals")
	}
	committed := savedProfileBytes(t, directory)
	if _, err := MigrateProfile(t.Context(), options); err != nil {
		t.Fatal("migration retry failed", err)
	}
	if !bytes.Equal(committed, savedProfileBytes(t, directory)) {
		t.Fatal("migration retry changed revision or profile bytes")
	}
}

func TestProfileAbsenceRejectsJoinedCleanupAndValidationFaults(t *testing.T) {
	for _, test := range []struct {
		name   string
		err    error
		absent bool
	}{
		{"missing directory", failed(ErrProfile, os.ErrNotExist), true},
		{"missing saved profile", failed(ErrProfile, os.ErrNotExist), true},
		{"cleanup fault", errors.Join(failed(ErrProfile, os.ErrNotExist), ErrPersistence), false},
		{"invalid profile", errors.Join(failed(ErrProfile, os.ErrNotExist), ErrProfile), false},
		{"no cause", ErrProfile, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if IsProfileAbsent(test.err) != test.absent {
				t.Fatal("profile absence classification lost an independent fault")
			}
		})
	}
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := GetAccessPolicy(t.Context(), directory)
	if !IsProfileAbsent(err) {
		t.Fatal("empty existing directory was not a missing profile", err)
	}
}
