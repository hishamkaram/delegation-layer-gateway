package domain

// AccessMode controls local filesystem/cwd routing, independently of Native's
// provider execution permissions. The device profile is its sole authority.
type AccessMode string

const (
	AccessUnrestricted AccessMode = "unrestricted"
	AccessWorkspaces   AccessMode = "workspaces"
)

func (m AccessMode) Validate() error {
	switch m {
	case AccessUnrestricted, AccessWorkspaces:
		return nil
	default:
		return ErrInvalid
	}
}

// AccessPolicy is a copied committed profile value. Only its profile owner
// changes Mode or advances Revision; readers cannot grant authority by editing it.
type AccessPolicy struct {
	Mode     AccessMode `json:"mode"`
	Revision uint64     `json:"revision"`
}

func (p AccessPolicy) Validate() error {
	if p.Mode.Validate() != nil || p.Revision == 0 {
		return ErrInvalid
	}
	return nil
}
