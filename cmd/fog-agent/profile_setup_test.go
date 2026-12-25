package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FOGProject/fog-agent/internal/enroll"
	"github.com/FOGProject/fog-agent/internal/identity"
)

func TestProfileSetupValidatesTheEntireListBeforeTouchingState(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new-state")
	err := prepareSetupState(flagsFor(t, "--dir", dir),
		strings.Repeat("a", 64)+",bad-pin", &sayer{})
	if err == nil || !strings.Contains(err.Error(), `entry 2 ("bad-pin")`) {
		t.Fatalf("unexpected validation result: %v", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid input touched the state directory: %v", err)
	}
}

func TestProfileSetupRefusesAnEnrolledSingleServer(t *testing.T) {
	dir := enrolledState(t, false)
	mockProfileSetupEnvironment(t)
	err := prepareSetupState(flagsFor(t, "--dir", dir), strings.Repeat("a", 64), &sayer{})
	if err == nil || !strings.Contains(err.Error(), "fog-agent profiles enable --spki") {
		t.Fatalf("wanted verified migration instructions, got %v", err)
	}
	root, err := enroll.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, enabled, err := root.Profiles(); err != nil || enabled || root.Config.HostID != 42 || len(root.Cert) == 0 {
		t.Fatalf("legacy enrollment was modified: enabled=%t, host=%d, error=%v", enabled, root.Config.HostID, err)
	}
}

func TestProfileSetupInstallsAddsAndPreservesCredentials(t *testing.T) {
	mockProfileSetupEnvironment(t)
	pinA, pinB, pinC := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	for _, pins := range [][]string{{pinA}, {pinA, pinB}} {
		t.Run(fmt.Sprintf("%d pins", len(pins)), func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			stubProbe(t, trustedProbe)
			f := flagsFor(t, "--dir", dir, "--server", "https://fog.example.org/fog")
			out := &sayer{}
			if err := prepareSetupState(f, strings.Join(pins, ","), out); err != nil {
				t.Fatal(err)
			}
			root, err := enroll.Load(dir)
			if err != nil {
				t.Fatal(err)
			}
			live := identity.Host{}
			certs := make([][]byte, len(pins))
			for i, pin := range pins {
				p, err := root.OpenProfile(pin, live)
				if err != nil {
					t.Fatal(err)
				}
				certs[i] = []byte("synthetic-cert-for-" + pin)
				if err := p.SaveIssued(certs[i], i+1); err != nil {
					t.Fatal(err)
				}
			}
			for _, input := range []string{"", pinA + "," + pinA, pinC} {
				var log bytes.Buffer
				saved := logOut
				logOut = &log
				err := prepareSetupState(flagsFor(t, "--dir", dir), input, out)
				logOut = saved
				if err != nil {
					t.Fatal(err)
				}
				if input == pinC {
					for _, pin := range append(pins, pinC) {
						if strings.Count(log.String(), pin) != 1 {
							t.Fatalf("missing or duplicate approval in setup output: %s", log.String())
						}
					}
				}
				root, err = enroll.Load(dir)
				if err != nil {
					t.Fatal(err)
				}
				for i, pin := range pins {
					p, err := root.OpenProfile(pin, live)
					if err != nil {
						t.Fatal(err)
					}
					if p.Config.HostID != i+1 || !bytes.Equal(p.Cert, certs[i]) {
						t.Fatalf("profile %d did not preserve its seat and credential", i+1)
					}
				}
			}
			if _, err := root.OpenProfile(pinC, live); err != nil {
				t.Fatalf("new approval missing: %v", err)
			}
		})
	}
}

func TestProfileSetupWithoutOptionKeepsSingleServerEnrollment(t *testing.T) {
	mockProfileSetupEnvironment(t)
	dir := enrolledState(t, false)
	stubCheckTrust(t, nil)
	if err := prepareSetupState(flagsFor(t, "--dir", dir), "", &sayer{}); err != nil {
		t.Fatal(err)
	}
	root, err := enroll.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, enabled, err := root.Profiles(); err != nil || enabled || root.Config.HostID != 42 {
		t.Fatalf("single-server setup changed mode or binding: enabled=%t, host=%d, err=%v", enabled, root.Config.HostID, err)
	}
}

// A computer that waits for approval has a key and no certificate. The list
// turns profiles on, says that the old request is dead and drops its token.
func TestProfileSetupSaysThatAPendingRequestIsNoLongerUsed(t *testing.T) {
	mockProfileSetupEnvironment(t)
	dir := t.TempDir()
	st, err := enroll.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.Config.ServerURL = trustedProbe.ServerURL
	st.Config.PendingToken = "synthetic"
	if _, err := st.EnsureKey(identity.Host{}); err != nil {
		t.Fatal(err)
	}
	if err := st.UseSystemTrust(); err != nil {
		t.Fatal(err)
	}
	stubCheckTrust(t, nil)
	var log bytes.Buffer
	saved := logOut
	logOut = &log
	err = prepareSetupState(flagsFor(t, "--dir", dir), strings.Repeat("a", 64), &sayer{})
	logOut = saved
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "earlier enrollment request") {
		t.Fatalf("setup did not mention the earlier request: %s", log.String())
	}
	root, err := enroll.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, enabled, err := root.Profiles(); err != nil || !enabled || root.Config.PendingToken != "" {
		t.Fatalf("enabled=%t, token kept=%t, err=%v", enabled, root.Config.PendingToken != "", err)
	}
}

// Stored trust that no longer verifies the server is settled again, as
// setup without a list does it.
func TestProfileSetupSettlesStaleTrust(t *testing.T) {
	mockProfileSetupEnvironment(t)
	dir := t.TempDir()
	st, err := enroll.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.Config.ServerURL = trustedProbe.ServerURL
	if err := st.SaveCA(oldCA); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveConfig(); err != nil {
		t.Fatal(err)
	}
	stubCheckTrust(t, staleErr)
	calls := stubProbeCounts(t, trustedProbe)
	if err := prepareSetupState(flagsFor(t, "--dir", dir), strings.Repeat("a", 64), &sayer{}); err != nil {
		t.Fatal(err)
	}
	root, err := enroll.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if *calls != 1 || !root.Config.SystemTrust {
		t.Fatalf("server asked %d times, system trust %t", *calls, root.Config.SystemTrust)
	}
}

// A fingerprint that cannot be settled fails setup before any approval.
func TestProfileSetupWithUnsettledTrustWritesNoApproval(t *testing.T) {
	mockProfileSetupEnvironment(t)
	dir := t.TempDir()
	st, err := enroll.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.Config.ServerURL = trustedProbe.ServerURL
	if err := st.SaveCA(oldCA); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveConfig(); err != nil {
		t.Fatal(err)
	}
	stubCheckTrust(t, staleErr)
	stubProbeFails(t)
	if err := prepareSetupState(flagsFor(t, "--dir", dir, "--ca-fingerprint", "AA:BB"), strings.Repeat("a", 64), &sayer{}); err == nil {
		t.Fatal("a fingerprint that could not be checked was ignored")
	}
	if _, err := os.Stat(filepath.Join(dir, "profiles")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("setup wrote approvals: %v", err)
	}
}

// An invalid list leaves the approvals that exist as they were, and with
// profiles on, setup says that a fingerprint was not checked.
func TestProfileSetupOnAnAgentWithProfiles(t *testing.T) {
	mockProfileSetupEnvironment(t)
	stubProbe(t, trustedProbe)
	pin := strings.Repeat("a", 64)
	dir := filepath.Join(t.TempDir(), "state")
	if err := prepareSetupState(flagsFor(t, "--dir", dir, "--server", "https://fog.example.org/fog"), pin, &sayer{}); err != nil {
		t.Fatal(err)
	}
	if err := prepareSetupState(flagsFor(t, "--dir", dir), strings.Repeat("b", 64)+",bad", &sayer{}); err == nil {
		t.Fatal("an invalid list was accepted")
	}
	entries, err := os.ReadDir(filepath.Join(dir, "profiles"))
	if err != nil || len(entries) != 1 || entries[0].Name() != pin {
		t.Fatalf("approvals changed: %v, %v", entries, err)
	}
	var log bytes.Buffer
	saved := logOut
	logOut = &log
	err = prepareSetupState(flagsFor(t, "--dir", dir, "--ca-fingerprint", "AA:BB"), pin, &sayer{})
	logOut = saved
	if err != nil || !strings.Contains(log.String(), "--ca-fingerprint was not checked") {
		t.Fatalf("err=%v, output: %s", err, log.String())
	}
}

// A refusal writes no approval.
func TestProfileSetupRefusalsTouchNothing(t *testing.T) {
	pin := strings.Repeat("a", 64)
	for name, c := range map[string]struct {
		running bool
		args    []string
		want    string
	}{
		"running service": {true, nil, "stop the fog-agent service"},
		"token":           {false, []string{"--token", "synthetic"}, "--token is unavailable"},
		"not HTTPS":       {false, []string{"--server", "ftp://fog.example.org/fog"}, "HTTPS server URL"},
	} {
		t.Run(name, func(t *testing.T) {
			mockProfileSetupEnvironment(t)
			agentServiceRunning = func() (bool, error) { return c.running, nil }
			dir := filepath.Join(t.TempDir(), "state")
			err := prepareSetupState(flagsFor(t, append([]string{"--dir", dir}, c.args...)...), pin, &sayer{})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want %q, got %v", c.want, err)
			}
			if _, err := os.Stat(filepath.Join(dir, "profiles")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a refusal wrote approvals: %v", err)
			}
		})
	}
}

func mockProfileSetupEnvironment(t *testing.T) {
	t.Helper()
	oldService, oldACL := agentServiceRunning, restrictSetupStateDir
	agentServiceRunning = func() (bool, error) { return false, nil }
	restrictSetupStateDir = func(string) error { return nil }
	t.Cleanup(func() { agentServiceRunning, restrictSetupStateDir = oldService, oldACL })
}
