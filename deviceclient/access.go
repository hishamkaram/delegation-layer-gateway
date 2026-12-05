package deviceclient

import (
	"context"
	"errors"
	"os"

	"github.com/hishamkaram/delegation-layer-gateway/internal/domain"
)

// AccessMode selects local filesystem/cwd access. It does not choose Native's
// provider execution permission or expand the operating system account's rights.
type AccessMode = domain.AccessMode

const (
	AccessUnrestricted = domain.AccessUnrestricted
	AccessWorkspaces   = domain.AccessWorkspaces
)

// AccessPolicy is a copied local policy. Revision is the profile owner's
// monotonic compare-and-swap identity, not a Gateway or Native permission grant.
type AccessPolicy = domain.AccessPolicy

// GetAccessPolicy reads the committed access policy without changing the profile,
// contacting Gateway or acquiring the enrolled credential's identity lease.
func GetAccessPolicy(ctx context.Context, directory string) (policy AccessPolicy, result error) {
	if ctx == nil {
		return policy, ErrConfiguration
	}
	if err := ctx.Err(); err != nil {
		return policy, failed(ErrProfile, err)
	}
	store, err := openProfile(directory, false, false)
	if err != nil {
		return policy, err
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			result = errors.Join(result, failed(ErrProfile, closeErr))
		}
	}()
	if store.value == nil {
		return policy, failed(ErrProfile, os.ErrNotExist)
	}
	if err = store.directory.Sync(); err != nil {
		return policy, failed(ErrPersistence, err)
	}
	return store.value.Access, nil
}

// IsProfileAbsent distinguishes a genuinely missing profile from joined
// validation, storage or cleanup faults. Absence alone permits new setup.
func IsProfileAbsent(err error) bool {
	return errors.Is(err, os.ErrNotExist) && onlyProfileAbsentCauses(err)
}

func onlyProfileAbsentCauses(err error) bool {
	if err == nil {
		return false
	}
	if owner, ok := err.(interface{ profileAbsenceCause() (error, bool) }); ok {
		cause, profileFailure := owner.profileAbsenceCause()
		return profileFailure && onlyProfileAbsentCauses(cause)
	}

	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		causes := joined.Unwrap()
		if len(causes) == 0 {
			return false
		}
		for _, cause := range causes {
			if !onlyProfileAbsentCauses(cause) {
				return false
			}
		}
		return true
	}
	if cause := errors.Unwrap(err); cause != nil {
		return onlyProfileAbsentCauses(cause)
	}
	return errors.Is(err, os.ErrNotExist)
}

// UpdateAccessPolicy uses the same profile lease as connector Start/output and
// workspace edits. A same-mode update preserves the revision and profile bytes;
// stale revisions always conflict. No approval, pin or credential is changed.
func UpdateAccessPolicy(ctx context.Context, directory string, expectedRevision uint64, mode AccessMode) (policy AccessPolicy, result error) {
	if ctx == nil || expectedRevision == 0 || mode.Validate() != nil {
		return policy, ErrConfiguration
	}
	if err := ctx.Err(); err != nil {
		return policy, failed(ErrProfile, err)
	}
	store, err := openProfile(directory, false, true)
	if err != nil {
		return policy, err
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			result = errors.Join(result, failed(ErrPersistence, closeErr))
		}
	}()
	if store.value == nil {
		return policy, ErrProfile
	}
	policy, changed, err := nextAccessPolicy(store.value.Access, expectedRevision, mode)
	if err != nil {
		return AccessPolicy{}, err
	}
	if !changed {
		if err = store.directory.Sync(); err != nil {
			return AccessPolicy{}, failed(ErrPersistence, err)
		}
		return policy, nil
	}
	if err = ctx.Err(); err != nil {
		return AccessPolicy{}, failed(ErrPersistence, err)
	}
	next := *store.value
	next.Access = policy
	// Access restriction must remain available when ordinary profile growth has
	// spent its partition. The fixed-size policy uses the revocation reserve.
	if err = store.savePartition(next, true); err != nil {
		return AccessPolicy{}, err
	}
	return policy, nil
}

func nextAccessPolicy(current AccessPolicy, expectedRevision uint64, mode AccessMode) (AccessPolicy, bool, error) {
	if current.Revision != expectedRevision {
		return AccessPolicy{}, false, ErrConflict
	}
	if current.Mode == mode {
		return current, false, nil
	}
	if current.Revision == ^uint64(0) {
		return AccessPolicy{}, false, ErrCapacity
	}
	return AccessPolicy{Mode: mode, Revision: current.Revision + 1}, true, nil
}

// Only the SDK error owner exposes its immediate kind. errors.As here would
// find descendants and could hide another independently joined fault.
func (e failure) profileAbsenceCause() (error, bool) { return e.cause, errors.Is(e.kind, ErrProfile) }
