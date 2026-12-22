package winpe

import "testing"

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
