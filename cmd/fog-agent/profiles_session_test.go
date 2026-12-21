package main

import (
	"context"
	"errors"
	"flag"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FOGProject/fog-agent/internal/enroll"
	"github.com/FOGProject/fog-agent/internal/identity"
	"github.com/FOGProject/fog-agent/internal/identity/smbios"
)

// profileSeams shortens the profile timers and stands in for the session,
// the probe and the name lookup. Every value is restored after the test.
func profileSeams(t *testing.T, resolve, fallback, gap time.Duration,
	session func(context.Context, commonFlags, *bool, *enroll.State) error,
	probe func(*enroll.State, context.Context) (string, error),
	lookup func(context.Context, string) ([]string, error)) {
	t.Helper()
	oldResolve, oldFallback, oldGap := profileResolveInterval, profileFallbackInterval, profileProbeMinGap
	oldRetry, oldSession, oldProbe, oldLookup := profileRetryMin, agentSession, probeSPKI, resolveServiceName
	oldIdentity := readIdentity
	profileResolveInterval, profileFallbackInterval, profileProbeMinGap = resolve, fallback, gap
	profileRetryMin, agentSession, probeSPKI, resolveServiceName = time.Millisecond, session, probe, lookup
	readIdentity = func() identity.Host { return identity.Host{Identity: smbios.Identity{SystemUUID: "synthetic-session"}} }
	t.Cleanup(func() {
		profileResolveInterval, profileFallbackInterval, profileProbeMinGap = oldResolve, oldFallback, oldGap
		profileRetryMin, agentSession, probeSPKI, resolveServiceName = oldRetry, oldSession, oldProbe, oldLookup
		readIdentity = oldIdentity
	})
}

func profileRoot(t *testing.T) (*enroll.State, commonFlags) {
	t.Helper()
	dir := t.TempDir()
	root, err := enroll.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	root.Config.ServerURL = "https://fog.test"
	if err := root.SaveConfig(); err != nil {
		t.Fatal(err)
	}
	if err := root.EnableProfiles(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	f := addCommonFlags(flag.NewFlagSet("t", flag.ContinueOnError))
	*f.dir = dir
	return root, f
}

func stableLookup(context.Context, string) ([]string, error) { return []string{"192.0.2.1"}, nil }

// A session with a stable service name opens no probe on a timer. Only a
// poll failure starts one, and further failures inside the minimum gap
// start no more. The old monitor probed every profileProbeInterval.
func TestProfileSessionProbesOnlyOnTrigger(t *testing.T) {
	pin := strings.Repeat("a", 64)
	var probes atomic.Int32
	profileSeams(t, time.Millisecond, time.Hour, time.Hour,
		func(ctx context.Context, _ commonFlags, _ *bool, _ *enroll.State) error {
			// About 100 resolve ticks with the same addresses.
			time.Sleep(100 * time.Millisecond)
			if n := probes.Load(); n != 0 {
				t.Errorf("%d probes with no trigger", n)
			}
			hintProfileProbe(ctx)
			time.Sleep(20 * time.Millisecond)
			hintProfileProbe(ctx)
			time.Sleep(20 * time.Millisecond)
			return nil
		},
		func(*enroll.State, context.Context) (string, error) { probes.Add(1); return pin, nil },
		stableLookup)
	root, f := profileRoot(t)
	once := false
	if err := runProfileSession(context.Background(), f, &once, root, root, pin); err != nil {
		t.Fatalf("session: %v", err)
	}
	if n := probes.Load(); n != 1 {
		t.Fatalf("probes = %d, want 1 (the first poll failure only)", n)
	}
}

// A verified DNS change still selects the new server's profile: the name
// resolves to new addresses, the probe sees B's SPKI, and the next session
// runs on B's profile.
func TestProfileDNSChangeSelectsNewProfile(t *testing.T) {
	pinA, pinB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	var moved atomic.Bool
	var mu sync.Mutex
	var ran []string
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	profileSeams(t, time.Millisecond, time.Hour, time.Hour,
		func(session context.Context, _ commonFlags, _ *bool, p *enroll.State) error {
			mu.Lock()
			ran = append(ran, p.ProfileSPKI())
			n := len(ran)
			mu.Unlock()
			if n > 1 {
				stop()
				return nil
			}
			// Let the monitor record the old addresses first.
			time.Sleep(20 * time.Millisecond)
			moved.Store(true)
			select {
			case <-session.Done():
				return session.Err()
			case <-time.After(5 * time.Second):
				return errors.New("DNS change did not end the session")
			}
		},
		func(*enroll.State, context.Context) (string, error) {
			if moved.Load() {
				return pinB, nil
			}
			return pinA, nil
		},
		func(context.Context, string) ([]string, error) {
			if moved.Load() {
				return []string{"192.0.2.2"}, nil
			}
			return []string{"192.0.2.1"}, nil
		})
	root, f := profileRoot(t)
	openTestProfile(t, root, pinA)
	openTestProfile(t, root, pinB)
	once := false
	if err := runCredentialProfiles(ctx, f, &once, root); !errors.Is(err, context.Canceled) {
		t.Fatalf("run: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(ran) != 2 || ran[0] != pinA || ran[1] != pinB {
		t.Fatalf("sessions ran on %v, want [A B]", ran)
	}
}

// runProfileSession returns only after its monitor has stopped, so a probe
// for the old profile never runs beside the next profile's session.
func TestProfileSessionWaitsForMonitor(t *testing.T) {
	pin := strings.Repeat("a", 64)
	probing := make(chan struct{}, 1)
	release := make(chan struct{})
	profileSeams(t, time.Hour, time.Millisecond, time.Hour,
		func(context.Context, commonFlags, *bool, *enroll.State) error {
			<-probing
			return nil
		},
		func(*enroll.State, context.Context) (string, error) {
			select {
			case probing <- struct{}{}:
			default:
			}
			<-release // a probe that has not seen the cancel yet
			return pin, nil
		},
		stableLookup)
	root, f := profileRoot(t)
	once := false
	returned := make(chan error, 1)
	go func() { returned <- runProfileSession(context.Background(), f, &once, root, root, pin) }()
	select {
	case err := <-returned:
		t.Fatalf("returned with its monitor still probing: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-returned:
		if err != nil {
			t.Fatalf("session: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not return after the monitor stopped")
	}
}

// A DNS answer that changes on every lookup (a random subset of many
// records, an AAAA answer that comes and goes) probes no more often than
// the minimum gap allows.
func TestProfileFlappingDNSKeepsTheProbeGap(t *testing.T) {
	pin := strings.Repeat("a", 64)
	const gap = 20 * time.Millisecond
	const run = 200 * time.Millisecond
	var probes, lookups atomic.Int32
	profileSeams(t, time.Millisecond, time.Hour, gap,
		func(context.Context, commonFlags, *bool, *enroll.State) error {
			time.Sleep(run)
			return nil
		},
		func(*enroll.State, context.Context) (string, error) { probes.Add(1); return pin, nil },
		func(context.Context, string) ([]string, error) {
			if lookups.Add(1)%2 == 0 {
				return []string{"192.0.2.1"}, nil
			}
			return []string{"192.0.2.1", "192.0.2.2"}, nil
		})
	root, f := profileRoot(t)
	once := false
	if err := runProfileSession(context.Background(), f, &once, root, root, pin); err != nil {
		t.Fatalf("session: %v", err)
	}
	// One probe per gap, plus one for the first change.
	if n, most := probes.Load(), int32(run/gap)+1; n > most {
		t.Fatalf("%d probes in %v with a %v gap, want at most %d", n, run, gap, most)
	}
	if probes.Load() == 0 {
		t.Fatal("a changed address set never probed")
	}
}

// A probe that fails (the server is unreachable) keeps the session: its
// client still accepts only the selected SPKI.
func TestProfileFailedProbeKeepsSession(t *testing.T) {
	pin := strings.Repeat("a", 64)
	var probes atomic.Int32
	profileSeams(t, time.Hour, time.Hour, 0,
		func(ctx context.Context, _ commonFlags, _ *bool, _ *enroll.State) error {
			hintProfileProbe(ctx)
			time.Sleep(50 * time.Millisecond)
			if probes.Load() == 0 {
				t.Error("the poll failure did not probe")
			}
			return ctx.Err()
		},
		func(*enroll.State, context.Context) (string, error) {
			probes.Add(1)
			return "", errors.New("connection refused")
		},
		stableLookup)
	root, f := profileRoot(t)
	once := false
	if err := runProfileSession(context.Background(), f, &once, root, root, pin); err != nil {
		t.Fatalf("a failed probe ended the session: %v", err)
	}
}
