package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"time"

	"github.com/FOGProject/fog-agent/internal/enroll"
	"github.com/FOGProject/fog-agent/internal/provider/update"
)

const profileProbeInterval = 10 * time.Second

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
	for {
		if checkProbation(root, out) {
			return errUpdated
		}
		pin, err := root.ProbeSPKI(ctx)
		if err == nil {
			var profile *enroll.State
			profile, err = root.OpenProfile(pin, readIdentity())
			if err == nil {
				directoryOn, directoryRetry = false, false
				if *once {
					return runAgentSession(ctx, f, once, profile)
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
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(profileProbeInterval):
		}
	}
}

// Resolve on a new anonymous TLS connection even when the HTTP transport
// has a live pooled connection. One session owns all work for one profile.
// Wait for it to unwind before running a different profile.
func runProfileSession(ctx context.Context, f commonFlags, once *bool, root, profile *enroll.State, pin string) error {
	session, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(profileProbeInterval)
		defer ticker.Stop()
		for {
			select {
			case <-session.Done():
				return
			case <-ticker.C:
				// Reload discovery trust independently of the session's
				// mutable profile, including when it is the legacy state.
				probe, err := enroll.Load(root.Dir)
				if err != nil {
					cancel()
					return
				}
				actual, err := probe.ProbeSPKI(session)
				if err != nil || actual != pin {
					cancel()
					return
				}
			}
		}
	}()
	err := runAgentSession(session, f, once, profile)
	switched := session.Err() != nil
	cancel()
	<-done
	if switched && (err == nil || errors.Is(err, context.Canceled)) {
		return errReselectProfile
	}
	return err
}
