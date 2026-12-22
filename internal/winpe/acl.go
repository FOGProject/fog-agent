package winpe

import (
	"fmt"
	"path/filepath"
)

// Security is the owner and the access list of a folder, with the SIDs as
// strings. Link says the folder is a junction or another reparse point; the
// rest then describes the link, not what it points to.
type Security struct {
	Owner string
	ACEs  []ACE
	Link  bool
}

// ACE is one entry of an access list, as Windows stores it.
type ACE struct {
	Type, Flags byte
	Mask        uint32
	SID         string
}

const (
	aceAllowed     = 0    // ACCESS_ALLOWED_ACE_TYPE
	aceDenied      = 1    // ACCESS_DENIED_ACE_TYPE
	aceInheritOnly = 0x08 // INHERIT_ONLY_ACE
)

// The rights that let their holder replace a folder below, or change who
// may: DELETE, FILE_DELETE_CHILD, WRITE_DAC, WRITE_OWNER, and GENERIC_ALL,
// which is all of them. Creating files and folders is not among them:
// ProgramData gives Users that.
const (
	rightDelete   = 0x00010000
	replaceRights = rightDelete | 0x00000040 | 0x00040000 | 0x00080000 | 0x10000000
)

// trustedSID is SYSTEM, Administrators or TrustedInstaller.
func trustedSID(sid string) bool {
	switch sid {
	case "S-1-5-18", "S-1-5-32-544",
		"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464":
		return true
	}
	return false
}

// aceRefuses says whether one entry on a parent folder makes the staging
// folder unsafe. An inherit-only entry does not apply to the folder itself.
// An entry of a type this does not read refuses, unless it only denies.
func aceRefuses(a ACE) bool {
	switch {
	case a.Flags&aceInheritOnly != 0 || a.Type == aceDenied:
		return false
	case a.Type != aceAllowed:
		return true
	}
	return a.Mask&replaceRights != 0 && !trustedSID(a.SID)
}

// trustedParents refuses a folder that somebody else could move away and put
// their own in place of: every folder above it, up to the volume root, must
// be owned by a trusted account and give no other account the rights to
// delete or re-permission it. None may be a link: whoever owns the link can
// point it elsewhere after the check.
func trustedParents(folder string, sys System) error {
	for dir := filepath.Dir(folder); ; dir = filepath.Dir(dir) {
		root := dir == filepath.Dir(dir)
		s, err := sys.Security(dir)
		if err != nil {
			return fmt.Errorf("the owner and permissions of %s could not be read; check them with icacls", dir)
		}
		if s.Link {
			return fmt.Errorf("%s is a link to another folder; replace it with a real folder", dir)
		}
		if !trustedSID(s.Owner) {
			return fmt.Errorf("%s is owned by %s; check the owner: it must be SYSTEM, Administrators or TrustedInstaller", dir, s.Owner)
		}
		for _, a := range s.ACEs {
			// A volume root cannot be deleted or renamed, and a newly
			// formatted one lets every user "delete" it. FOG deploys to
			// such volumes.
			if root && a.Type == aceAllowed {
				a.Mask &^= rightDelete
			}
			if aceRefuses(a) {
				return fmt.Errorf("%s lets %s delete or re-permission it; check it with icacls and remove that right", dir, a.SID)
			}
		}
		if root {
			return nil
		}
	}
}
