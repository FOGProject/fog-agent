package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/FOGProject/fog-agent/internal/enroll"
	"github.com/FOGProject/fog-agent/internal/identity"
	"github.com/FOGProject/fog-agent/internal/identity/smbios"
	"github.com/FOGProject/fog-agent/internal/provider/update"
)

// openTestProfile approves a profile for pin on root and opens it. It writes
// the approved file by hand, copying the format AllowProfile uses in
// internal/enroll/profiles.go (the pin plus "\n" at profiles/<pin>/approved).
// It does not call AllowProfile because that probes a live TLS server for the
// peer's SPKI, and these tests have no server.
func openTestProfile(t *testing.T, root *enroll.State, pin string) *enroll.State {
	t.Helper()
	dir := filepath.Join(root.Dir, "profiles", pin)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "approved"), []byte(pin+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	live := identity.Host{Identity: smbios.Identity{SystemUUID: "synthetic-wiring"}}
	p, err := root.OpenProfile(pin, live)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Probation is device-wide: armed on profile A, a successful poll on
// profile B clears it.
func TestProbationArmedOnOneProfileIsClearedByAnother(t *testing.T) {
	root, err := enroll.Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := root.EnableProfiles(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	pinA, pinB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	a := openTestProfile(t, root, pinA)
	b := openTestProfile(t, root, pinB)
	if a.DeviceDir() != b.DeviceDir() {
		t.Fatal("profiles do not share a device directory")
	}
	arm := update.Probation{From: "0.1.50", To: "0.1.51", Sequence: 1,
		Deadline: time.Now().Add(time.Hour), ProfileSPKI: pinA}
	if err := update.Arm(update.Config{StateDir: a.DeviceDir()}, arm); err != nil {
		t.Fatal(err)
	}
	passedProbation(b, &sayer{})
	if p, err := update.LoadProbation(b.DeviceDir()); err != nil || p != nil {
		t.Fatalf("probation survived a successful poll on another profile: %v, %v", p, err)
	}
}

// A profile-bound enrollment never sends a token, from the flag or from
// the pending one setup kept.
func TestProfileModeRefusesEnrollmentToken(t *testing.T) {
	root, err := enroll.Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root.Config.PendingToken = "pending"
	if got := enrollToken(root, "flag"); got != "flag" {
		t.Fatalf("single-server flag token = %q", got)
	}
	if got := enrollToken(root, ""); got != "pending" {
		t.Fatalf("single-server pending token = %q", got)
	}
	if err := root.EnableProfiles(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	p := openTestProfile(t, root, strings.Repeat("c", 64))
	p.Config.PendingToken = "pending"
	if got := enrollToken(p, "flag"); got != "" {
		t.Fatalf("profile mode sent token %q", got)
	}
	if got := enrollToken(p, ""); got != "" {
		t.Fatalf("profile mode sent pending token %q", got)
	}
}

// profiles enable refuses while the service runs, before it touches state.
func TestProfilesEnableRefusesRunningService(t *testing.T) {
	old := agentServiceRunning
	agentServiceRunning = func() (bool, error) { return true, nil }
	defer func() { agentServiceRunning = old }()
	dir := t.TempDir()
	err := cmdProfiles([]string{"enable", "--dir", dir, "--server", "https://127.0.0.1:1"})
	if err == nil || !strings.Contains(err.Error(), "stop the fog-agent service") {
		t.Fatalf("enable with a running service: %v", err)
	}
}
