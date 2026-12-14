package directoryjoin

import (
	"strings"
	"syscall"
	"testing"
)

func TestNativeError(t *testing.T) {
	for _, tc := range []struct {
		status uint32
		want   string
	}{
		{2732, "KB5020276"},
		{2732, "NERR_AccountReuseBlockedByPolicy"},
		{2691, "NERR_SetupAlreadyJoined"},
		{nerrUserExists, "NERR_UserExists"},
		{1326, "ERROR_LOGON_FAILURE"},
		// The system text for 2 names a file; the message must name the OU.
		{2, "Active Directory tab"},
		// Not in the table: falls back to the system text.
		{0x7fffffff, syscall.Errno(0x7fffffff).Error()},
	} {
		if got := NativeError(tc.status); !strings.Contains(got, tc.want) {
			t.Errorf("NativeError(%d) = %q, want it to contain %q", tc.status, got, tc.want)
		}
	}
	// A domain admin join account turns AD's reuse check off for every
	// computer, so the 2732 advice must never suggest one (forum 18344).
	if got := NativeError(2732); strings.Contains(strings.ToLower(got), "domain admin") {
		t.Errorf("NativeError(2732) = %q, must not advise a domain admin join account", got)
	}
}
