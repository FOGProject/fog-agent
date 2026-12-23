package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"math/rand/v2"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/FOGProject/fog-agent/internal/enroll"
	"github.com/FOGProject/fog-agent/internal/provider/update"
)

// A probe is an anonymous TLS handshake with the server. A session does not
// probe on a timer of its own: at 1,000 agents a 10-second probe is 100
// handshakes a second on each server. It probes when the service name
// resolves to new addresses, when a poll fails, and on a long jittered
// fallback. The values are variables so a test can shorten them.
var (
	// profileResolveInterval is how often a session looks up the service
	// name. A lookup opens no TLS connection. It is not always cached: Go's
	// own resolver (CGO_ENABLED=0 on Linux without systemd-resolved) keeps
	// no cache and sends A and AAAA queries each time. The old monitor
	// looked the name up at this same rate, inside each 10 s probe.
	profileResolveInterval = 10 * time.Second
	// profileProbeMinGap is the least time between two triggered probes,
	// so a failing poll or a flapping DNS answer costs no more than the old
	// 10 s cadence. A trigger inside the gap waits for it, not dropped.
	profileProbeMinGap = 10 * time.Second
	// profileFallbackInterval catches a change that leaves the address set
	// as it was, such as a new server behind the same address.
	profileFallbackInterval = 15 * time.Minute
	// profileRetryMin and profileRetryMax bound the wait between attempts
	// to select a profile when the server is unreachable or not approved.
	profileRetryMin = 10 * time.Second
	profileRetryMax = 5 * time.Minute
)

// Test seams: the session a profile runs, the probe, and the name lookup.
var (
	agentSession       = runAgentSession
	probeSPKI          = (*enroll.State).ProbeSPKI
	resolveServiceName = net.DefaultResolver.LookupHost
)

// jittered returns a duration from d/2 to 3d/2, so a fleet that restarted
// together does not probe together.
func jittered(d time.Duration) time.Duration {
	if d <= 0 {
		return d
	}
	return d/2 + rand.N(d)
}

type profileProbeHintKey struct{}

// hintProfileProbe asks the session's profile monitor to probe the server
// now. It is a no-op outside a profile session.
func hintProfileProbe(ctx context.Context) {
	if ch, ok := ctx.Value(profileProbeHintKey{}).(chan struct{}); ok {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// An authenticated, profile-local revocation needs a fresh client before
// enrollment, so Windows negotiates Directory Identity without the old cert.
var errReselectProfile = errors.New("reload the current server credential profile")

// agentServiceRunning is a variable so a test can stand in for the service
// manager.
var agentServiceRunning = serviceRunning

func cmdProfiles(args []string) error {
	if len(args) == 0 {
		return errors.New("use profiles probe, profiles enable, or profiles allow")
	}
	fs := flag.NewFlagSet("profiles "+args[0], flag.ContinueOnError)
	f := addCommonFlags(fs)
	pin := fs.String("spki", "", "operator-confirmed lowercase SHA-256 Web SPKI")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected profile argument")
	}
	if *f.token != "" {
		return errors.New("--token is unavailable in credential profile mode")
	}
	if args[0] == "enable" {
		// Design 0021: enabling rewrites state a running agent reads.
		if running, err := agentServiceRunning(); err != nil {
			return err
		} else if running {
			return errors.New("stop the fog-agent service before enabling credential profiles")
		}
	}
	if err := settleDir(*f.dir, false, &sayer{}); err != nil {
		return err
	}
	st, err := enroll.Load(*f.dir)
	if args[0] == "enable" && err == nil {
		st, err = openState(f)
		if err == nil {
			err = restrictStateDir(*f.dir)
		}
	}
	if err != nil {
		return err
	}
	if st.Config.ServerURL == "" || !st.HasTrust() {
		return errors.New("remember the HTTPS server and trust with setup first")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	switch args[0] {
	case "probe":
		verified, err := st.ProbeSPKI(ctx)
		if err != nil {
			return err
		}
		fmt.Println(verified)
		return nil
	case "enable":
		_, alreadyEnabled, err := st.Profiles()
		if err != nil {
			return err
		}
		if !alreadyEnabled {
			p, err := update.LoadProbation(st.DeviceDir())
			if err != nil {
				return err
			}
			if p != nil {
				return errors.New("finish the current binary update probation before enabling credential profiles")
			}
		}
		return st.EnableProfiles(ctx, *pin)
	case "allow":
		return st.AllowProfile(ctx, *pin)
	default:
		return errors.New("use profiles probe, profiles enable, or profiles allow")
	}
}

func selectCredentialProfile(ctx context.Context, st *enroll.State) (*enroll.State, error) {
	_, enabled, err := st.Profiles()
	if err != nil || !enabled {
		return st, err
	}
	pin, err := st.ProbeSPKI(ctx)
	if err != nil {
		return nil, err
	}
	return st.OpenProfile(pin, readIdentity())
}

func runCredentialProfiles(ctx context.Context, f commonFlags, once *bool, root *enroll.State) error {
	if *f.token != "" {
		return errors.New("credential profile enrollment requires local approval; --token is unavailable in profile mode")
	}
	out := &sayer{}
	retry := profileRetryMin
	for {
		if checkProbation(root, out) {
			return errUpdated
		}
		pin, err := probeSPKI(root, ctx)
		if err == nil {
			var profile *enroll.State
			profile, err = root.OpenProfile(pin, readIdentity())
			if err == nil {
				retry = profileRetryMin
				directoryOn, directoryRetry = false, false
				if *once {
					return agentSession(ctx, f, once, profile)
				}
				out.say("selected server credential profile " + pin)
				err = runProfileSession(ctx, f, once, root, profile, pin)
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if err != nil && !errors.Is(err, errReselectProfile) {
					return err
				}
				// Reload after a session: the migrated legacy state may just
				// have renewed or dropped its certificate.
				root, err = enroll.Load(*f.dir)
				if err != nil {
					return err
				}
				continue
			}
			if errors.Is(err, enroll.ErrProfileNotApproved) {
				err = fmt.Errorf("%w (%s); waiting for local approval", err, pin)
			}
		}
		if *once {
			return err
		}
		out.say("credential profiles: " + err.Error())
		// Back off while the server is unreachable or the profile waits
		// for approval, so a fleet does not probe every 10 s for hours.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(jittered(retry)):
		}
		retry = min(retry*2, profileRetryMax)
	}
}

// serviceAddresses returns the sorted addresses the service name resolves
// to, or "" when the lookup fails.
func serviceAddresses(ctx context.Context, host string) string {
	addrs, err := resolveServiceName(ctx, host)
	if err != nil || len(addrs) == 0 {
		return ""
	}
	slices.Sort(addrs)
	return strings.Join(addrs, ",")
}

// watchProfile probes on a new anonymous TLS connection, so a pooled
// connection to the old server cannot hide a verified DNS change. It probes
// when the service name resolves to new addresses, when the session hints
// that a poll failed, and on the jittered fallback. It cancels the session
// when the verified peer is a different SPKI. A failed probe keeps the
// session: its client still accepts only pin.
func watchProfile(session context.Context, cancel context.CancelFunc, rootDir, host, pin string, hint <-chan struct{}) {
	resolve := time.NewTicker(profileResolveInterval)
	defer resolve.Stop()
	fallback := time.NewTimer(jittered(profileFallbackInterval))
	defer fallback.Stop()
	addrs := serviceAddresses(session, host)
	var last time.Time
	// pending is a trigger (new addresses or a failed poll) that has not
	// probed yet because the last probe was inside the minimum gap. The
	// next resolve tick after the gap probes for it.
	pending := false
	for {
		probe := false
		select {
		case <-session.Done():
			return
		case <-resolve.C:
			if now := serviceAddresses(session, host); now != "" && now != addrs {
				addrs, pending = now, true
			}
			probe = pending && time.Since(last) >= profileProbeMinGap
		case <-hint:
			pending = true
			probe = time.Since(last) >= profileProbeMinGap
		case <-fallback.C:
			probe = true
			fallback.Reset(jittered(profileFallbackInterval))
		}
		if !probe {
			continue
		}
		last, pending = time.Now(), false
		// Reload discovery trust independently of the session's mutable
		// profile, including when it is the legacy state.
		st, err := enroll.Load(rootDir)
		if err != nil {
			cancel()
			return
		}
		actual, err := probeSPKI(st, session)
		if err == nil && actual != pin {
			cancel()
			return
		}
	}
}

// One session owns all work for one profile. Wait for it and its monitor
// to unwind before running a different profile.
func runProfileSession(ctx context.Context, f commonFlags, once *bool, root, profile *enroll.State, pin string) error {
	hint := make(chan struct{}, 1)
	session, cancel := context.WithCancel(context.WithValue(ctx, profileProbeHintKey{}, hint))
	done := make(chan struct{})
	go func() {
		defer close(done)
		host := ""
		if u, err := url.Parse(root.Config.ServerURL); err == nil {
			host = u.Hostname()
		}
		watchProfile(session, cancel, root.Dir, host, pin, hint)
	}()
	err := agentSession(session, f, once, profile)
	switched := session.Err() != nil
	cancel()
	<-done
	if switched && (err == nil || errors.Is(err, context.Canceled)) {
		return errReselectProfile
	}
	return err
}
