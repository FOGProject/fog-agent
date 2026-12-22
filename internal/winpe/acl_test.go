package winpe

import (
	"path/filepath"
	"testing"
)

func TestAceRefuses(t *testing.T) {
	const (
		users   = "S-1-5-32-545"
		system  = "S-1-5-18"
		full    = 0x001f01ff
		creates = 0x0002 | 0x0004 | 0x0010 | 0x0100 // ProgramData's grant to Users
	)
	for _, c := range []struct {
		name string
		ace  ACE
		want bool
	}{
		{"SYSTEM full control", ACE{SID: system, Mask: full}, false},
		{"Administrators full control", ACE{SID: "S-1-5-32-544", Mask: full}, false},
		{"TrustedInstaller full control", ACE{SID: "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", Mask: full}, false},
		{"Users may create", ACE{SID: users, Mask: creates, Flags: 0x02}, false},
		{"Users read", ACE{SID: users, Mask: 0x001200a9}, false},
		{"DELETE", ACE{SID: users, Mask: 0x00010000}, true},
		{"FILE_DELETE_CHILD", ACE{SID: users, Mask: 0x40}, true},
		{"WRITE_DAC", ACE{SID: users, Mask: 0x00040000}, true},
		{"WRITE_OWNER", ACE{SID: users, Mask: 0x00080000}, true},
		{"GENERIC_ALL", ACE{SID: users, Mask: 0x10000000}, true},
		{"inherit only", ACE{SID: "S-1-3-0", Mask: full, Flags: 0x0b}, false},
		{"deny", ACE{Type: 1, SID: users, Mask: full}, false},
		{"a type not read", ACE{Type: 9, SID: system}, true},
	} {
		if got := aceRefuses(c.ace); got != c.want {
			t.Errorf("%s: refuses = %t, want %t", c.name, got, c.want)
		}
	}
}

// oneFolder is a System that only answers Security.
type oneFolder struct {
	System
	bad string
	ace ACE
}

func (o oneFolder) Security(path string) (Security, error) {
	s := Security{Owner: "S-1-5-18"}
	if path == o.bad {
		s.ACEs = []ACE{o.ace}
	}
	return s, nil
}

// Authenticated Users have Modify, so DELETE, on a newly formatted volume.
func TestDeleteOnTheVolumeRootIsHarmless(t *testing.T) {
	const modify = 0x001301bf
	parent := t.TempDir()
	root := parent
	for root != filepath.Dir(root) {
		root = filepath.Dir(root)
	}
	folder := filepath.Join(parent, "winpe")
	if err := trustedParents(folder, oneFolder{bad: root, ace: ACE{SID: "S-1-5-11", Mask: modify}}); err != nil {
		t.Errorf("Modify on the root: %v", err)
	}
	if trustedParents(folder, oneFolder{bad: root, ace: ACE{SID: "S-1-5-11", Mask: modify | 0x00040000}}) == nil {
		t.Error("WRITE_DAC on the root passed")
	}
	if trustedParents(folder, oneFolder{bad: parent, ace: ACE{SID: "S-1-5-11", Mask: modify}}) == nil {
		t.Error("Modify on a parent folder passed")
	}
}
