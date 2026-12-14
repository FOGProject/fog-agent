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
		{8557, "ERROR_DS_MACHINE_ACCOUNT_QUOTA_EXCEEDED"},
		{8240, "ERROR_DS_NO_SUCH_OBJECT"},
		// Not in the table: falls back to the system text.
		{0x7fffffff, syscall.Errno(0x7fffffff).Error()},
	} {
		if got := NativeError(tc.status); !strings.Contains(got, tc.want) {
			t.Errorf("NativeError(%d) = %q, want it to contain %q", tc.status, got, tc.want)
		}
	}
	// Status 2 means the OU only for a join, which is the one call that
	// passes an OU. A rename or rebind must keep the system text.
	if got := JoinError(2); !strings.Contains(got, "Active Directory tab") {
		t.Errorf("JoinError(2) = %q, want it to name the OU to check", got)
	}
	if got, want := NativeError(2), syscall.Errno(2).Error(); got != want {
		t.Errorf("NativeError(2) = %q, want the system text %q", got, want)
	}
	if got, want := JoinError(1326), NativeError(1326); got != want {
		t.Errorf("JoinError(1326) = %q, want NativeError's %q", got, want)
	}
	// The rejoin log line reads the plan: the OU reading only where the
	// native call sent an OU.
	const someOU = "OU=Labs,DC=example,DC=com"
	for _, tc := range []struct {
		op, mode, ou string
		want         bool
	}{
		{"join", "join", someOU, true},
		{"rebind", "create", someOU, true},
		{"rebind", "existing", someOU, false},
		{"rename", "rename", someOU, false},
		// No OU sent: the advice "leave the OU empty" would be wrong.
		{"join", "join", "", false},
		{"rebind", "create", "", false},
	} {
		got := RejoinPlan{Operation: tc.op, Mode: tc.mode}.FailureText(2, tc.ou)
		if named := strings.Contains(got, "Active Directory tab"); named != tc.want {
			t.Errorf("%s/%s ou=%q FailureText(2) = %q, OU reading %v, want %v", tc.op, tc.mode, tc.ou, got, named, tc.want)
		}
	}
	// A domain admin join account turns AD's reuse check off for every
	// computer, so the 2732 advice must never suggest one (forum 18344).
	if got := NativeError(2732); strings.Contains(strings.ToLower(got), "domain admin") {
		t.Errorf("NativeError(2732) = %q, must not advise a domain admin join account", got)
	}
}
