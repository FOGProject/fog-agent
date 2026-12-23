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

func mockProfileSetupEnvironment(t *testing.T) {
	t.Helper()
	oldService, oldACL := agentServiceRunning, restrictSetupStateDir
	agentServiceRunning = func() (bool, error) { return false, nil }
	restrictSetupStateDir = func(string) error { return nil }
	t.Cleanup(func() { agentServiceRunning, restrictSetupStateDir = oldService, oldACL })
}
