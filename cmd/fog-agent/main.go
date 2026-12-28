// fog-agent is the FOG management agent. Today it reports identity, enrolls
// and polls; the providers follow the design in
// docs/design/0001-architecture.md.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha512"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/FOGProject/fog-agent/internal/boot"
	"github.com/FOGProject/fog-agent/internal/directory"
	"github.com/FOGProject/fog-agent/internal/enroll"
	"github.com/FOGProject/fog-agent/internal/identity"
	"github.com/FOGProject/fog-agent/internal/netboot"
	"github.com/FOGProject/fog-agent/internal/printers"
	"github.com/FOGProject/fog-agent/internal/provider"
	"github.com/FOGProject/fog-agent/internal/provider/activation"
	"github.com/FOGProject/fog-agent/internal/provider/autologout"
	"github.com/FOGProject/fog-agent/internal/provider/directoryjoin"
	"github.com/FOGProject/fog-agent/internal/provider/hostname"
	"github.com/FOGProject/fog-agent/internal/provider/power"
	"github.com/FOGProject/fog-agent/internal/provider/printerset"
	"github.com/FOGProject/fog-agent/internal/provider/snapin"
	"github.com/FOGProject/fog-agent/internal/provider/software"
	"github.com/FOGProject/fog-agent/internal/provider/update"
	"github.com/FOGProject/fog-agent/internal/provider/wake"
	"github.com/FOGProject/fog-agent/internal/reboot"
	"github.com/FOGProject/fog-agent/internal/statedir"
	"github.com/FOGProject/fog-agent/internal/winpe"
)

// Version is stamped by the release build (-ldflags "-X main.Version=...").
var Version = "dev"

func main() {
	// Under the Windows service control manager there is no terminal:
	// the same run loop, with the log in a file and a stop request
	// canceling the context (service_windows.go).
	if isService() {
		if err := runService(); err != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "identity":
		err = printJSON(identity.Read())
	case "version":
		fmt.Printf("fog-agent %s %s/%s\n", Version, runtime.GOOS, runtime.GOARCH)
	case "enroll":
		err = cmdEnroll(os.Args[2:])
	case "setup":
		err = cmdSetup(os.Args[2:])
	case "run":
		err = cmdRun(os.Args[2:])
	case "renew":
		err = cmdRenew(os.Args[2:])
	case "profiles":
		err = cmdProfiles(os.Args[2:])
	case "update":
		err = cmdUpdate(os.Args[2:])
	case "update-revert":
		err = cmdUpdateRevert(os.Args[2:])
	case "status":
		err = cmdStatus(os.Args[2:])
	case "ca":
		err = cmdCA(os.Args[2:])
	case "service":
		err = cmdService(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(logOut, "fog-agent:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  fog-agent identity                      print the SMBIOS identity and MACs
  fog-agent enroll --server URL --ca FILE [--token T] [--once] [--dir DIR] [--reset-identity]
  fog-agent run [--server URL] [--ca FILE] [--token T] [--once] [--dir DIR]
                                          enroll if needed, then poll the server
  fog-agent renew [--dir DIR]             renew the certificate now, whatever its expiry
  fog-agent profiles probe|enable|allow [--spki SHA256] [--dir DIR]
  fog-agent update --to VERSION           verify and apply a version now, without waiting for a poll
  fog-agent update-revert [--dir DIR]     put back the binary an update replaced
  fog-agent status [--dir DIR]
  fog-agent ca probe --server URL         show what the agent would trust for the server
  fog-agent service install --server URL [--ca-fingerprint FP | --ca FILE] [--token T] [--dir DIR]
  fog-agent setup --server URL [--ca-fingerprint FP | --ca FILE] [--token T] [--dir DIR]
                                          Windows: install and start the service
  --server is asked for at the prompt when "service install" or "setup" is
  run without it. The agent then asks the server what to trust. A server
  on FOG's own certificates shows a fingerprint to confirm; unattended,
  pass it as --ca-fingerprint. A server on a public or corporate
  certificate this machine already trusts needs nothing more. --ca FILE
  pins a CA file instead, for a CA this machine does not trust.
  fog-agent service uninstall|start|stop|status
  fog-agent version`)
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// logOut is where the agent talks: stderr from a terminal, the log file
// under the service (runService swaps it before anything is said).
var logOut io.Writer = os.Stderr

// sayer prints a line only when it changes, so a loop that repeats the
// same state every few minutes writes one line per change of state, not
// one per iteration (design doc 5.1: informative, never noisy). Under
// the service each line is stamped, since nothing else dates it.
//
// A poll can say several lines. The last-line rule alone let three
// alternating lines print every poll (forum 18352). So the poll loop calls
// nextPoll. A line the previous poll said is not said again. A line that
// skips a poll and comes back is said again, because that is a change of
// state.
type sayer struct {
	last string
	// prev holds the lines of the previous poll, and cur the lines of this
	// one. Both stay nil without nextPoll, so retryOut and the other sayers
	// outside the poll loop keep the last-line rule only.
	prev, cur map[string]bool
}

func (s *sayer) say(msg string) {
	if s.cur != nil {
		// Marked even when suppressed, so a line that repeats every poll
		// stays suppressed.
		s.cur[msg] = true
	}
	if msg == s.last || s.prev[msg] {
		return
	}
	// Remember the unstamped line: a stamped one never equals the next
	// call's msg, and the service then logged every repeat.
	s.last = msg
	if logOut != os.Stderr {
		msg = time.Now().Format(time.RFC3339) + " " + msg
	}
	fmt.Fprintln(logOut, msg)
}

// nextPoll starts a new poll: this poll's lines become the ones not to repeat.
// It also forgets the last line. Otherwise an error, then a silent good poll,
// then the same error, hides the error's return. The first call keeps the
// last line: startup lines are in no poll, so only the last line stops the
// first poll from saying a startup line again (the update probation line).
func (s *sayer) nextPoll() {
	first := s.cur == nil
	s.prev, s.cur = s.cur, map[string]bool{}
	if !first {
		s.last = ""
	}
}

// commonFlags are shared by enroll and run.
type commonFlags struct {
	server, caPath, token, dir *string
	// caFingerprint pins what the server is allowed to publish when no CA
	// file is given, so an unattended install can fetch the anchor without
	// trusting whatever answers.
	caFingerprint *string
}

func addCommonFlags(fs *flag.FlagSet) commonFlags {
	return commonFlags{
		server:        fs.String("server", "", "FOG server base URL, e.g. https://fog.example.org/fog (remembered after the first enroll)"),
		caPath:        fs.String("ca", "", "PEM or DER CA certificate to pin for the server instead of asking it, for a CA this machine does not trust (remembered)"),
		caFingerprint: fs.String("ca-fingerprint", "", "SHA-256 of the certificate the server publishes; with this and no --ca the agent fetches it and refuses anything else"),
		token:         fs.String("token", "", "enrollment token minted by an admin (optional)"),
		dir:           fs.String("dir", enroll.DefaultDir, "state directory"),
	}
}

// repairConfig logs and finishes a recovery when Load had to start from
// config.json.prev. It also logs and saves an http:// server address that
// Load moved to https://, so this call can write config.json. The service start, setup, renew and update paths call it
// right after Load, before anything saves config.json or copies it to .prev.
func repairConfig(st *enroll.State, out *sayer) error {
	if st.ServerURLMoved != "" {
		// Load moved an http:// address to https://. Say so once and save
		// it, so the next start does not move it again.
		sayMoved(st.ServerURLMoved, st.Config.ServerURL, out)
		st.ServerURLMoved = ""
		if st.ConfigRecovered == "" {
			if err := st.SaveConfig(); err != nil {
				return fmt.Errorf("could not save the https:// server address to config.json in %s; check that the state directory is writable: %w", st.Dir, err)
			}
		}
	}
	if st.ConfigRecovered == "" {
		return nil
	}
	out.say(st.ConfigRecovered)
	return st.RepairConfig()
}

// movedServerLine is the one line for an http:// address the agent moved.
// Both addresses are redacted: one with user:password@ in it must not put
// the password in the log.
func movedServerLine(from, to string) string {
	from, to = redactedURL(from), redactedURL(to)
	return "the server address " + from + " is not https://; using " + to +
		". The agent's certificate travels only over HTTPS. If this fails, check that the FOG server answers on " + to
}

func redactedURL(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return s
	}
	return u.Redacted()
}

// movedSaid is the last move line logged by this process. Setup can meet the
// same move twice: config.json and --server both http://, or the restore
// path opening the state a second time. Each sayer is fresh, so the sayer's
// own repeat check cannot catch it.
var movedSaid string

func sayMoved(from, to string, out *sayer) {
	line := movedServerLine(from, to)
	if line != movedSaid {
		movedSaid = line
		out.say(line)
	}
}

// serverFlag is --server, moved to https:// when it is http:// (see
// enroll.HTTPSAddress), with the move logged.
func serverFlag(raw string, out *sayer) string {
	moved, ok := enroll.HTTPSAddress(raw)
	if ok {
		sayMoved(raw, moved, out)
	}
	return moved
}

// openState loads the state directory and settles the server URL and what
// to trust for it, from flags or from what an earlier enroll remembered.
func openState(f commonFlags) (*enroll.State, error) {
	st, err := enroll.Load(*f.dir)
	if err != nil {
		return nil, err
	}
	if err := repairConfig(st, &sayer{}); err != nil {
		return nil, err
	}
	if *f.server != "" {
		st.Config.ServerURL = serverFlag(*f.server, &sayer{})
	}
	if st.Config.ServerURL == "" {
		return nil, errors.New("--server is required the first time")
	}
	if *f.caPath != "" {
		caPEM, err := enroll.ReadCABundle(*f.caPath)
		if err != nil {
			return nil, err
		}
		if err := st.SaveCA(caPEM); err != nil {
			return nil, err
		}
	}
	if !st.HasTrust() {
		// No file, and nothing remembered: ask the server. Only here, so an
		// agent that pinned a CA never falls back to this machine's trust
		// store when that CA stops verifying. acquireCA settles neither a
		// bundle nor system trust when a FOG CA has nobody to confirm it,
		// and the error below is then the honest one.
		caPEM, system, err := acquireCA(f, st.Config.ServerURL)
		if err != nil {
			return nil, err
		}
		switch {
		case system:
			if err := st.UseSystemTrust(); err != nil {
				return nil, err
			}
		case len(caPEM) > 0:
			if err := st.SaveCA(caPEM); err != nil {
				return nil, err
			}
		}
	}
	if !st.HasTrust() {
		return nil, errors.New("nothing to trust for the server yet: its certificate is issued by the CA it publishes, " +
			"and nothing confirmed that CA. Pass --ca-fingerprint with the SHA-256 from FOG Configuration -> Certificates, or --ca with the CA file")
	}
	if err := st.SaveConfig(); err != nil {
		return nil, err
	}
	return st, nil
}

// readIdentity reads the live SMBIOS identity. A variable so a test can
// present a machine other than the one it runs on.
var readIdentity = identity.Read

// enrollRequest reads the machine's identity, settles the key for it and
// builds the request protocol-v1.md describes.
func enrollRequest(st *enroll.State, token string, out *sayer) (enroll.Request, error) {
	live := readIdentity()
	regen, err := st.EnsureKey(live)
	if err != nil {
		return enroll.Request{}, err
	}
	if regen {
		out.say("generated a new key for this machine's identity")
	}
	csr, err := st.CSR()
	if err != nil {
		return enroll.Request{}, err
	}
	hostname, _ := os.Hostname()
	var features []string
	if directoryOn && !st.Config.PlainRequest {
		features = []string{enroll.DirectoryJoinTargetFeature}
	}
	return enroll.Request{
		Features: features,
		Protocol: enroll.Protocol, AgentVersion: Version,
		OS: runtime.GOOS, Arch: runtime.GOARCH, Hostname: hostname,
		Identity: live, CSRPEM: string(csr), Token: token,
	}, nil
}

// enrollRetry is the wait between two enrollment requests. A variable only
// so a test can shorten it.
var enrollRetry = 5 * time.Minute

// directoryCapable says whether this platform has the directory feature. A
// variable only so a test can run off Windows.
var directoryCapable = runtime.GOOS == "windows"

// enrollLoop repeats the request until the server issues, and keeps
// repeating on a slower cadence when denied so a later approval is still
// reachable. With once set it returns after a single exchange, issued or
// not, and the caller prints the answer.
//
// The request stays the same, except when the server says that it leaves the
// directory feature out. A service often starts before the network is up. Its
// feature check fails, so its request has no feature. If setup already sent
// one with it, the server refuses every repeat, and the computer never
// collects its certificate (fogproject#4168). No other error asks again: the
// server may hold this key's request without the feature, and then a request
// with it costs the key and its approval.
func enrollLoop(ctx context.Context, st *enroll.State, client *enroll.Client, req enroll.Request, once bool, out *sayer) (*enroll.Response, error) {
	rotated := false
	// Its own memory of the last line, so a down server logs it once.
	retryOut := &sayer{}
	for {
		resp, err := client.Enroll(ctx, req)
		wait := enrollRetry
		switch {
		case errors.Is(err, enroll.ErrUpgradeRequiresNewKey) && !rotated:
			// The server holds this key's request without the directory
			// identity feature, and the key can never acquire it (forum
			// 18319: an identity conflict turned the feature off for the
			// first request). A new key is a new request, which the server
			// resolves with the feature. Once per loop, so a server that
			// refuses again cannot make the agent rotate keys forever.
			rotated = true
			live := readIdentity()
			if err := st.RotateIdentity(live); err != nil {
				return nil, err
			}
			csr, err := st.CSR()
			if err != nil {
				return nil, err
			}
			req.Identity, req.CSRPEM = live, string(csr)
			out.say("enroll: the server needs a new key for the directory identity feature; generated one and enrolling again")
			continue
		case err != nil:
			out.say("enroll: " + err.Error())
		case resp.Status == enroll.StatusIssued:
			// The token, if one was kept for this attempt, is spent.
			st.Config.PendingToken = ""
			st.Config.PlainRequest = false
			if err := st.SaveIssued([]byte(resp.CertificatePEM), resp.HostID); err != nil {
				return nil, err
			}
			if err := st.SaveConfig(); err != nil {
				return nil, err
			}
			out.say(fmt.Sprintf("enrolled as host %d, certificate valid until %s", resp.HostID, resp.NotAfter))
			return resp, nil
		case resp.Status == enroll.StatusPending:
			out.say(fmt.Sprintf("pending approval on the server (%s); waiting", resp.Reason))
			// An approval belongs to this key, and the server refuses this key
			// with the feature. So a restart must not add it (#110). Two
			// reasons are the exception, because the server never looks for
			// the host of such a row again: a conflict (forum 18319), and a
			// request that named no MAC. Only a new key gets a new answer.
			plain := directoryCapable && len(req.Features) == 0 &&
				resp.Reason != enroll.ReasonIdentityConflict && resp.Reason != enroll.ReasonNoMAC
			if plain != st.Config.PlainRequest {
				st.Config.PlainRequest = plain
				if err := st.SaveConfig(); err != nil {
					return nil, err
				}
			}
			if resp.RetryAfter > 0 {
				wait = time.Duration(resp.RetryAfter) * time.Second
			}
		case resp.Status == enroll.StatusDenied:
			out.say(fmt.Sprintf("denied by the server (%s); retrying hourly", resp.Reason))
			wait = time.Hour
		default:
			out.say("server does not support agent protocol 1; retrying hourly")
			wait = time.Hour
		}
		if once {
			return resp, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
		if errors.Is(err, enroll.ErrDirectoryFeatureRequired) && directoryCapable && len(req.Features) == 0 {
			if st.Config.PlainRequest {
				st.Config.PlainRequest = false
				if err := st.SaveConfig(); err != nil {
					return nil, err
				}
			}
			if !directoryOn {
				var e error
				if directoryOn, directoryRetry, e = prepareDirectoryIdentity(ctx, st, client, retryOut); e != nil {
					return nil, e
				}
			}
			if directoryOn {
				var e error
				if req, e = enrollRequest(st, req.Token, out); e != nil {
					return nil, e
				}
				out.say("enroll: the server offers the directory identity feature; enrolling with it")
			}
		}
	}
}

func cmdEnroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	f := addCommonFlags(fs)
	once := fs.Bool("once", false, "send one request and exit instead of waiting for approval")
	reset := fs.Bool("reset-identity", false, "explicit administrator reset; stop the service first")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := settleDir(*f.dir, false, &sayer{}); err != nil {
		return err
	}
	st, err := openState(f)
	if err != nil {
		return err
	}
	st, err = selectCredentialProfile(context.Background(), st)
	if err != nil {
		return err
	}
	if st.ProfileBound() && *f.token != "" {
		return errors.New("--token is unavailable in credential profile mode")
	}
	out := &sayer{}
	if runtime.GOOS == "windows" {
		probe, e := st.Client()
		if e != nil {
			return e
		}
		if *reset {
			if e = allowIdentityReset(); e != nil {
				return e
			}
			// An operator reset is not proof that the saved Host was the clone source.
			if e = st.RotateIdentity(readIdentity()); e != nil {
				return e
			}
		}
		// Off is not an error here: enrollRequest settles the key as it did
		// before the feature.
		var retry bool
		if directoryOn, retry, e = prepareDirectoryIdentity(context.Background(), st, probe, out); e != nil {
			return e
		}
		if st.ProfileBound() && retry && len(st.Cert) == 0 {
			return errors.New("enroll: waiting to verify the server's Directory Identity requirements")
		}
	} else if *reset {
		return errors.New("identity reset is supported on Windows only")
	}
	req, err := enrollRequest(st, *f.token, out)
	if err != nil {
		return err
	}
	client, err := st.Client()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	resp, err := enrollLoop(ctx, st, client, req, *once, out)
	if err != nil {
		return err
	}
	if *once {
		return printJSON(resp)
	}
	return nil
}

// cmdRun is the service loop: enroll if there is no certificate, then poll
// with it. A 401 from the poll means the server no longer knows this
// certificate -- the host was deleted, or re-enrolled from elsewhere -- so
// the agent drops it and goes back to enrolling, where it will be pended
// for an admin like any unknown machine.
func cmdRun(args []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return startAgent(ctx, args)
}

// settleDir runs before anything in the state directory is opened, and says
// what it did.
func settleDir(dir string, reinstall bool, out *sayer) error {
	notes, err := prepareDir(dir, reinstall)
	for _, n := range notes {
		out.say("state directory: " + n)
	}
	return err
}

// startAgent settles the state directory before anything in it is opened,
// and then runs the agent.
func startAgent(ctx context.Context, args []string) error {
	dir, out := dirArg(args), &sayer{}
	err := settleDir(dir, false, out)
	if errors.Is(err, statedir.ErrMove) && revertFailedMove(dir, out) {
		return errUpdated
	}
	if err != nil {
		return err
	}
	return runAgent(ctx, args)
}

// runAgent is the agent: enroll if needed, then poll until ctx ends. The
// command line gives it an interrupt context; the Windows service gives it
// one the service control manager cancels.
func runAgent(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	f := addCommonFlags(fs)
	once := fs.Bool("once", false, "one poll (enrolling first if needed), print the answer and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// Nothing runs before Windows setup finishes: no enrollment, no poll, no
	// reboot. A sysprepped image starts this service during specialize and
	// OOBE, where a rename reboot breaks setup. Off Windows this returns at
	// once.
	if err := waitForWindowsSetup(ctx, readImageState, &sayer{}); err != nil {
		return err
	}
	st, err := openState(f)
	if err != nil {
		return err
	}
	_, enabled, err := st.Profiles()
	if err != nil {
		return err
	}
	if enabled {
		return runCredentialProfiles(ctx, f, once, st)
	}
	return runAgentSession(ctx, f, once, st)
}

// enrollToken is the token an enrollment sends. A token setup kept
// outranks nothing on the command line: the service is registered with
// plain `run`. A profile-bound state never sends one.
func enrollToken(st *enroll.State, flagToken string) string {
	if st.ProfileBound() {
		return ""
	}
	if flagToken != "" {
		return flagToken
	}
	return st.Config.PendingToken
}

func runAgentSession(ctx context.Context, f commonFlags, once *bool, st *enroll.State) error {
	client, err := st.Client()
	if err != nil {
		return err
	}
	defer client.HTTP.CloseIdleConnections()
	out := &sayer{}
	// The clone and reimage guard (design doc 4.4) runs on every start, not
	// only on the way into an enrollment. A captured image carries the
	// certificate as well as the key, so a clone never went that way: it
	// polled as the machine the image was captured from, and applied that
	// host's name, tasks and snapins to itself.
	probeLine := ""
	if runtime.GOOS == "windows" {
		if directoryOn, directoryRetry, err = prepareWindowsRun(ctx, st, client, out); err != nil {
			return err
		}
		probeLine = out.last
		if !directoryOn {
			if err = localCloneGuard(st, out); err != nil {
				return err
			}
		}
	} else if err = localCloneGuard(st, out); err != nil {
		return err
	}
	identityVerified := false
	identitySignature := ""
	// Seeded with the startup probe's own line (taken before the clone guard
	// speaks), so an outage at start is not logged again by a retry.
	retryOut := &sayer{last: probeLine}
	// A first-pass skip, not state: the startup probe above has just asked,
	// so the first pass sends no second request.
	probedAtStart := true
	watch := &sessionWatcher{}
	// Reports a rejoin hold on the rename and the join to the server, once.
	holds := &holdReporter{}
	for {
		out.nextPoll()
		// Checked every time round, not only at start. A binary that
		// crashes is the service manager's problem and it has recovery
		// actions for it; the case this catches is the quieter one --
		// a binary that starts perfectly well, runs for hours and
		// cannot talk to its server. Evaluating the deadline only at
		// startup would leave that host up on a broken version until
		// something else happened to restart it, which on a machine
		// nobody logs into is "until somebody notices".
		if checkProbation(st, out) {
			return errUpdated
		}
		// A service often starts before the network is up. Ask again, once a
		// poll, while the only reason directory rejoin is off is that the
		// server could not be asked. retryOut has its own memory of the last
		// line, so a down server logs its line once, not once a poll, while
		// a final outcome (unsupported, host disagreement) still prints.
		// This runs before enrollment: an identity mismatch drops the
		// certificate, and the enrollment below then replaces it.
		if runtime.GOOS == "windows" && !directoryOn && directoryRetry && !probedAtStart {
			on, retry, e := prepareDirectoryIdentity(ctx, st, client, retryOut)
			if e != nil {
				return e
			}
			directoryOn, directoryRetry = on, retry
			if on {
				// Through retryOut, so its memory moves past the outage
				// line and a later outage logs that line again.
				retryOut.say("directory rejoin: the server now offers it; on")
				identityVerified = false
			}
		}
		probedAtStart = false
		if len(st.Cert) == 0 {
			if st.ProfileBound() && runtime.GOOS == "windows" && directoryRetry {
				if *once {
					return errors.New("enroll: waiting to verify the server's Directory Identity requirements")
				}
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(profileRetryMin):
				}
				continue
			}
			token := enrollToken(st, *f.token)
			req, err := enrollRequest(st, token, out)
			if err != nil {
				return err
			}
			resp, err := enrollLoop(ctx, st, client, req, *once, out)
			if err != nil {
				return err
			}
			if *once && resp.Status != enroll.StatusIssued {
				return printJSON(resp)
			}
		}
		if err := client.UseCertificate(st.Cert, st.Key); err != nil {
			return err
		}
		// skipDirectory is set when this poll's identity check failed: the
		// normal poll still runs, the directory work waits for the next one.
		skipDirectory := false
		if directoryOn {
			live := readIdentity()
			encoded, _ := json.Marshal(live)
			if !identityVerified || identitySignature != string(encoded) {
				a, e := client.CheckIdentity(ctx, live)
				if e != nil {
					// Hand over to the retry path above: it asks again
					// each poll and logs the line once, not every poll.
					retryOut.say(identityUnconfirmed(e))
					skipDirectory = true
					directoryOn, directoryRetry = false, true
				} else if a.Identity.Status == "mismatch" {
					if e = st.RotateIdentity(live); e != nil {
						return e
					}
					out.say(msgClonedState)
					identityVerified = false
					continue
				} else {
					identityVerified = true
					identitySignature = string(encoded)
				}
			}
		}
		wait := 5 * time.Minute
		// A machine back from a local WinPE boot needs the task again, to
		// learn whether it still waits (design 0022 section 8). The
		// revision need not have moved, so ask for the state.
		if winpeReturned(st.Config.WinPE) {
			st.Config.AppliedRevision = ""
		}
		// The poll carries what this agent applied; the server answers
		directoryCheckChanged := false
		// with the state only when that is not current. A build that
		// learned a capability sends nothing, so it gets the state once.
		req := newPollRequest(st, skipDirectory)
		if st.Config.AppliedWith != supportedCapabilities {
			req.AppliedRevision = ""
		}
		// Facts ride up the same request the desired state comes down
		// (design 0006): sent only when their hash moved or the server
		// asked, and recorded only once the poll has succeeded.
		now := time.Now()
		sent := attachFacts(st, &req, now, out)
		sessionDigest, sessionsSent := watch.attach(st, &req, now)
		resp, err := client.Poll(ctx, req)
		if st.ProfileBound() && ctx.Err() != nil {
			return ctx.Err()
		}
		directoryHeld := false
		if err == nil && skipDirectory && resp.State != nil {
			// The identity is unverified, so no directory or hostname
			// change may apply and the revision must come back next poll.
			// This does not set RenameHeld on purpose: with the identity
			// unverified, nothing about the machine's name is trusted here.
			resp.State.Directory = nil
			resp.State.Hostname = nil
			directoryHeld = true
		}
		if err == nil && directoryOn && !skipDirectory {
			changed, obsErr := refreshDirectoryCheck(st, resp.DirectoryCheck)
			if obsErr != nil {
				out.say("directory observation: " + obsErr.Error())
			} else {
				directoryCheckChanged = changed
			}
			operationBlocked := rejoinPoll(ctx, st, client, resp.DirectoryRejoin, obsErr, resp.Revision, holds, out)
			if (resp.DirectoryHold || operationBlocked || resp.DirectoryRejoin != nil) && resp.State != nil {
				holdDirectoryState(resp.State, hostname.Current)
				directoryHeld = true
			}
		}
		switch {
		case errors.Is(err, enroll.ErrCertificateUnknown):
			// The server has this certificate and says it binds to no
			// host. That is the one 401 worth acting on.
			out.say("server no longer recognizes this certificate; enrolling again")
			if err := st.DropIssued(); err != nil {
				return err
			}
			if *once {
				return err
			}
			if st.ProfileBound() {
				return errReselectProfile
			}
			continue
		case errors.Is(err, enroll.ErrUnauthorized):
			// A 401 that is NOT about this binding: no certificate reached
			// the application, the database was down, a proxy answered, or
			// the webroot does not serve the agent routes. The certificate
			// is probably fine and re-enrolling would need an admin to
			// approve this host again, so keep it and keep asking.
			// Read before the next line: it shadows err.
			detail := refusalDetail(err)
			drop, err := unauthorizedTooLong(st, now)
			if err != nil {
				return err
			}
			if !drop {
				out.say("server refused this certificate (" + unauthorizedFor(st, now) +
					"): " + detail + "; keeping it and retrying")
				if *once {
					return enroll.ErrUnauthorized
				}
				// NOT continue. This branch changes nothing -- the
				// certificate is kept and the next poll is byte for byte
				// the same request -- so skipping the wait at the bottom
				// of the loop retries the identical failing call as fast
				// as the network answers. Observed on telliottwin11 over a
				// six-minute window while the webroot was mid-deploy:
				// 15,100 identical lines, 1.37 MB of log, every one of
				// them stamped the same second.
				//
				// break leaves the switch, not the loop, so control
				// reaches waitOrFire like any other poll outcome. Falling
				// out of this if would run the drop path below instead.
				break
			}
			out.say("server has refused this certificate for " + unauthorizedFor(st, now) +
				" (" + detail + "); enrolling again")
			if err := st.DropIssued(); err != nil {
				return err
			}
			if *once {
				return enroll.ErrUnauthorized
			}
			if st.ProfileBound() {
				return errReselectProfile
			}
			continue
		case err != nil:
			out.say("poll: " + err.Error())
			// The server may have moved: in profile mode, check which
			// server the service name now reaches.
			hintProfileProbe(ctx)
		default:
			// This answer is the later poll a staging waited for.
			st.HoldTaskReboot = false
			// A poll got through, so any run of refusals is over: it must
			// not carry over toward the grace period of a later, unrelated
			// outage.
			if err := clearUnauthorized(st); err != nil {
				out.say("state: " + err.Error())
			}
			// A poll got through, which is the whole of the probation
			// test: not that this binary starts, which the service
			// manager already checks, but that it can still talk to the
			// server that manages it.
			passedProbation(st, out)
			// A revert that already happened, reported by the binary it
			// restored. Next to passedProbation because the two are the
			// same fact from opposite ends -- this update worked out, or
			// it did not -- and both are only sayable once a poll has
			// got through.
			reportRevert(ctx, st, client, out)
			if resp.State != nil {
				out.say(fmt.Sprintf("host %d (%s), server capabilities: [%s]", resp.Host.ID, resp.Host.Name, strings.Join(resp.State.Capabilities, " ")))
			}
			if resp.PollInterval > 0 {
				wait = time.Duration(resp.PollInterval) * time.Second
			}
			if err := recordSessions(st, sessionDigest, sessionsSent, resp, now); err != nil {
				out.say("state: " + err.Error())
			}
			if err := recordFacts(st, sent, resp, now); err != nil {
				out.say("facts: " + err.Error())
			}
			// Renewal rides the same session, once the poll has proved
			// it. A failed renewal is reported and retried next poll;
			// the current certificate keeps working until it expires.
			if enroll.RenewDue(st.Cert, time.Now()) {
				if err := renew(ctx, st, client, out); err != nil {
					out.say("renew: " + err.Error())
				}
			}
			// Converge when the server's revision is not the one this
			// agent last applied. A failure leaves the revision
			// unapplied, so the next poll tries again.
			switch {
			case needsReconcile(st.Config, resp.Revision) && resp.State == nil:
				out.say("poll: the revision moved but the server sent no state")
			case needsReconcile(st.Config, resp.Revision):
				if err := reconcileHeld(ctx, st, client, resp.State, out, directoryHeld); err != nil {
					if errors.Is(err, errUpdated) {
						// The binary under this process is no longer the
						// one that started it. Leave with a non-zero
						// status so the service manager starts the new
						// one; that is the same recovery path a crashing
						// new binary takes, deliberately (design 0015 §6).
						//
						// Nothing is logged here. The update provider has
						// already said "applied (X -> Y, restarting)",
						// which names the versions; repeating the
						// sentinel added a second line saying the same
						// thing in fewer words, and on Windows the
						// service handler adds a third at the moment the
						// process actually goes.
						return err
					}
					out.say("reconcile: " + err.Error())
				}
			case resp.State != nil && driftMayBeDue(st):
				// The drift check: the set has not changed, the host
				// might have. The interval is the one the last
				// reconcile saw, so this costs nothing until it is due.
				if err := drift(ctx, st, client, resp.State, out); err != nil {
					out.say("software drift: " + err.Error())
				}
			}
			// The coordinator runs every poll, not only when state
			// moved: a reboot deferred for a logged-in user becomes
			// due when they leave, and nothing else notices that.
			if err := coordinate(ctx, st, client, out); err != nil {
				out.say("reboot: " + err.Error())
			}
			if *once {
				return printJSON(resp)
			}
		}
		if *once {
			return err
		}
		// After a staging, the reboot waits for one more poll. An error
		// keeps the normal wait, so a server that is down is not asked
		// every two seconds.
		if (directoryCheckChanged || (st.HoldTaskReboot && err == nil)) && wait > 2*time.Second {
			wait = 2 * time.Second
		}
		// Sleep until the poll is due or a power schedule fires,
		// whichever is first; a firing runs the coordinator right away.
		if fired, err := waitOrFire(ctx, st, client, now, wait, watch, out); err != nil {
			return err
		} else if fired {
			continue
		}
	}
}

// maxLateFiring is how late a power schedule may still fire. A pass that
// installs software can run for a long time. A laptop that sleeps during a
// pass and wakes the next morning must not shut down for the night before.
const maxLateFiring = 2 * time.Hour

// firingAfter is the time after which a schedule's next firing counts. It is
// the start of this poll, not now: a schedule that came due while the pass
// ran software or snapins fires late instead of not at all. The schedules
// are never newer than the poll, so an older minute than that stays skipped.
// Wall clock on purpose (Round(0)): the monotonic clock can stop in sleep.
func firingAfter(polled, now, fired time.Time) time.Time {
	after := polled.Round(0)
	now = now.Round(0)
	if after.After(now) {
		after = now
	}
	if oldest := now.Add(-maxLateFiring); after.Before(oldest) {
		after = oldest
	}
	if fired.After(after) {
		after = fired
	}
	return after
}

// waitOrFire sleeps for wait unless a power schedule is due sooner, in
// which case it records the firing, hands the coordinator a forced
// reason and runs it, and reports true so the loop polls again at once
// (a shutdown that went through never returns here).
func waitOrFire(ctx context.Context, st *enroll.State, client *enroll.Client, polled time.Time, wait time.Duration, watch *sessionWatcher, out *sayer) (bool, error) {
	now := time.Now()
	next, sched, ok := power.Next(st.Config.PowerSchedules, firingAfter(polled, now, st.Config.PowerFired))
	if !ok || next.Sub(now) >= wait {
		if err := sleepSampling(ctx, st, watch, wait, out); err != nil {
			return false, err
		}
		return false, nil
	}
	if err := sleepSampling(ctx, st, watch, next.Sub(now), out); err != nil {
		return false, err
	}
	st.Config.PowerFired = next
	st.Config.PendingReboot = reboot.Merge(st.Config.PendingReboot, reboot.Reason{
		Source: "power", Detail: fmt.Sprintf("scheduled %s (%s)", sched.Action, sched.Cron), Force: true, Mode: sched.Action,
	})
	if err := st.SaveConfig(); err != nil {
		return false, err
	}
	out.say(fmt.Sprintf("power: scheduled %s (%s) is due", sched.Action, sched.Cron))
	if err := coordinate(ctx, st, client, out); err != nil {
		out.say("reboot: " + err.Error())
	}
	return true, nil
}

// renew asks for a new certificate for the current key and switches the
// client to it. The old certificate is not touched until the new one is
// on disk, so a failure anywhere leaves the agent as it was.
func renew(ctx context.Context, st *enroll.State, client *enroll.Client, out *sayer) error {
	csr, err := st.CSR()
	if err != nil {
		return err
	}
	resp, err := client.Renew(ctx, csr)
	if err != nil {
		return err
	}
	if err := st.SaveIssued([]byte(resp.CertificatePEM), resp.HostID); err != nil {
		return err
	}
	if err := client.UseCertificate(st.Cert, st.Key); err != nil {
		return err
	}
	out.say(fmt.Sprintf("certificate renewed, valid until %s", resp.NotAfter))
	return nil
}

// reconcile runs every provider the server listed in the desired state,
// reporting each result. The revision is recorded as applied only
// when nothing failed: a failed provider is retried on the next poll
// rather than forgotten.
// capabilityOrder is the server's order, with one exception: a rename in
// the domain runs `directory` before `hostname` (design 0017). The rename
// leaves the new name pending, and hostname then reports the reboot in the
// same poll instead of failing first. A join keeps the server's order,
// hostname first, so the join runs under the name already pending.
//
// The second exception: `software` runs before `snapin` when both are listed,
// whatever order the server sent. A snapin such as Sysprep must not start
// while installs are unfinished (forum 18322), and servers released before
// this rule list snapin first. Software moves to just before snapin; every
// other capability keeps the server's order.
//
// The third exception: `directory` runs before `software` when both are listed
// and the server sent software first. A join queues its restart before software
// decides whether to wait for it (forum 18340). Hostname still runs before
// directory, because the server lists it first.
func capabilityOrder(desired *enroll.DesiredState) []string {
	caps := desired.Capabilities
	if desired.Directory == nil || strings.TrimSpace(desired.Directory.RenameTo) == "" ||
		!slices.Contains(caps, "directory") {
		return directoryBeforeSoftware(softwareBeforeSnapin(caps))
	}
	out := []string{"directory"}
	for _, c := range caps {
		if c != "directory" {
			out = append(out, c)
		}
	}
	return softwareBeforeSnapin(out)
}

// directoryBeforeSoftware moves `directory` to just before `software` when the
// list names it after software. Any other list comes back as it is. It never
// modifies the slice it is given: that slice is the server's own list.
func directoryBeforeSoftware(caps []string) []string {
	dir, sw := slices.Index(caps, "directory"), slices.Index(caps, "software")
	if dir < 0 || sw < 0 || dir < sw {
		return caps
	}
	out := slices.Delete(slices.Clone(caps), dir, dir+1)
	// sw < dir, so deleting directory did not move software's index.
	return slices.Insert(out, sw, "directory")
}

// identityRestartPending says whether a pending reboot finishes a rename or a
// domain join: the machine's name or membership changes at that restart.
func identityRestartPending(reasons []reboot.Reason) bool {
	for _, r := range reasons {
		if r.Source == "hostname" || r.Source == "directory" || r.Source == reboot.SourceDirectoryRejoin {
			return true
		}
	}
	return false
}

// renameOutstanding says whether the machine still has to take the host's
// name: want is set and differs from current. Names compare without case.
func renameOutstanding(current, want string) bool {
	want = strings.TrimSpace(want)
	return want != "" && !strings.EqualFold(current, want)
}

// holdDirectoryState drops the directory and hostname blocks while the server
// holds a rejoin. The held rename leaves no restart reason, so it first sets
// RenameHeld when the machine's name differs from the host's: software must not
// run under a name the server is about to replace (forum 18340). A name that
// cannot be read does not hold.
func holdDirectoryState(state *enroll.DesiredState, current func() (string, error)) {
	if state.Hostname != nil {
		if cur, err := current(); err == nil && renameOutstanding(cur, state.Hostname.Name) {
			state.RenameHeld = true
		}
	}
	state.Directory = nil
	state.Hostname = nil
}

// softwareBeforeSnapin moves `software` to just before `snapin` when the list
// names it after snapin. Any other list comes back as it is. It never modifies
// the slice it is given: that slice is the server's own list.
func softwareBeforeSnapin(caps []string) []string {
	sw, sn := slices.Index(caps, "software"), slices.Index(caps, "snapin")
	if sw < 0 || sn < 0 || sw < sn {
		return caps
	}
	out := slices.Delete(slices.Clone(caps), sw, sw+1)
	// sn < sw, so deleting software did not move snapin's index.
	return slices.Insert(out, sn, "software")
}

// splitBeforeSoftware divides the snapin queue into the tasks that run before
// the software block (before_software true) and the rest. Each part keeps the
// server's order. It never modifies the queue it is given.
func splitBeforeSoftware(queue []snapin.Task) (pre, post []snapin.Task) {
	for _, t := range queue {
		if t.BeforeSoftware {
			pre = append(pre, t)
		} else {
			post = append(post, t)
		}
	}
	return pre, post
}

// holdsSnapins says whether one software entry's result keeps the snapin
// queue waiting: the entry is flagged stop_snapins and it did not succeed.
// A failed or retry outcome, or a report that never landed, is "did not
// succeed". Success and reboot are not: a reboot means the install finished.
func holdsSnapins(e software.Entry, outcome string, reportErr error) bool {
	if !e.StopSnapins {
		return false
	}
	return reportErr != nil || outcome == enroll.OutcomeFailed || outcome == enroll.OutcomeRetry
}

// errUpdated is how reconcile says the binary under this process is no
// longer the one that started it. Not an error in the ordinary sense: the
// process must now exit non-zero so the service manager starts the new
// binary, which is the same mechanism that recovers from a new binary
// that crashes on start (design 0015 section 6).
var errUpdated = errors.New("the agent replaced itself; restarting")

// reconcileHeld runs reconcile. When held is true the directory and hostname
// changes were stripped from desired, so a clean reconcile must not leave the
// revision marked applied.
func reconcileHeld(ctx context.Context, st *enroll.State, client *enroll.Client, desired *enroll.DesiredState, out *sayer, held bool) error {
	prevRev, prevWith := st.Config.AppliedRevision, st.Config.AppliedWith
	err := reconcile(ctx, st, client, desired, out)
	if err == nil && held {
		// A held directory/hostname change was not applied, so the
		// revision must come back next poll.
		st.Config.AppliedRevision, st.Config.AppliedWith = prevRev, prevWith
		return st.SaveConfig()
	}
	return err
}

func reconcile(ctx context.Context, st *enroll.State, client *enroll.Client, desired *enroll.DesiredState, out *sayer) error {
	if desired.Reboot != nil {
		st.Config.RebootGrace = desired.Reboot.Grace
	}
	allOK := true
	// deferred says work waited on purpose this pass: software for a rename
	// or join, or a snapin for the reboot it asked for. Like a failure it
	// leaves the revision unapplied; unlike one it is reported as a wait.
	deferred := false
	// snapinHolders names the software entries that hold the snapin queue
	// this pass. Not reconcileHeld's `held`, which is about directory/hostname.
	var snapinHolders []string
	// The snapin queue runs in three phases: tasks marked before_software,
	// then software, then the rest. preRan says the software case already
	// ran the first phase; skipPost says the last phase must not run this
	// poll (the first phase did not finish, or its job aborted).
	pre, post := splitBeforeSoftware(desired.Snapins)
	var preRan, skipPost bool
	// With task reboots off, a local WinPE staging has nothing to serve, and
	// a task reason from an earlier poll must not reboot the machine.
	if !has(desired.Capabilities, "taskreboot") {
		winpeSync(ctx, st, client, nil, out)
		st.Config.PendingReboot = reboot.Drop(st.Config.PendingReboot, reboot.SourceTask)
	}
	for _, capability := range capabilityOrder(desired) {
		var r provider.Result
		force := false
		switch capability {
		case "hostname":
			if desired.Hostname == nil {
				continue
			}
			r = hostname.Ensure(*desired.Hostname)
			force = desired.Hostname.Enforce
		case "activation":
			// Design 0016: install the host's product key and activate.
			// A failed install holds the revision and is tried again next
			// poll; an activation Windows could not finish is applied,
			// because Windows retries that itself.
			if desired.Activation == nil {
				continue
			}
			r = activation.Ensure(ctx, *desired.Activation)
		case "taskreboot":
			// Not a provider: a waiting task is a reboot request, and
			// a cancelled one withdraws it. The coordinator acts on it
			// below, under the same policy as everything else.
			// Before the test below: a machine back from a local WinPE
			// boot clears RebootedForTask for its one PXE attempt.
			if winpeSync(ctx, st, client, desired.Task, out) {
				deferred = true
			}
			if desired.Task == nil || taskRebootDone(st, desired.Task.ID) {
				st.Config.PendingReboot = reboot.Drop(st.Config.PendingReboot, reboot.SourceTask)
				continue
			}
			st.Config.PendingReboot = reboot.Merge(st.Config.PendingReboot, reboot.Reason{
				Source: reboot.SourceTask,
				Detail: fmt.Sprintf("task %d (%s)", desired.Task.ID, desired.Task.Type),
				Force:  desired.Task.Force,
				TaskID: desired.Task.ID,
			})
			out.say(fmt.Sprintf("%s: task %d (%s) waiting", capability, desired.Task.ID, desired.Task.Type))
			continue
		case "power":
			// Schedules are kept for the run loop to fire between polls;
			// an on-demand action is a forced request to the coordinator,
			// accepted here and consumed on the server by that report.
			if desired.Power == nil {
				st.Config.PowerSchedules = nil
				continue
			}
			st.Config.PowerSchedules = desired.Power.Schedules
			for _, od := range desired.Power.OnDemand {
				st.Config.PendingReboot = reboot.Merge(st.Config.PendingReboot, reboot.Reason{
					Source: "power", Detail: fmt.Sprintf("on-demand %s", od.Action), Force: true, Mode: od.Action,
				})
				out.say(fmt.Sprintf("power: on-demand %s accepted", od.Action))
				if _, err := client.Result(ctx, enroll.ResultRequest{
					Revision: desired.Revision, Capability: capability, Status: provider.StatusApplied,
					Detail: fmt.Sprintf("on-demand %s accepted (id %d)", od.Action, od.ID),
				}); err != nil {
					out.say("result: " + err.Error())
					allOK = false
				}
			}
			continue
		case "autologout":
			// Stored, not acted on here. The policy is in minutes and the
			// poll interval is an admin's choice -- five minutes by
			// default and often far more -- so it is evaluated on the
			// session sampler's tick instead (cmd/fog-agent/autologout.go).
			// Nothing to report but the fact that it was accepted: the
			// capability produces a result when it logs somebody off, and
			// an idle-timeout policy that has not fired yet has no outcome.
			was := st.Config.AutoLogout
			if desired.AutoLogout == nil {
				st.Config.AutoLogout = autologout.Policy{}
			} else {
				st.Config.AutoLogout = *desired.AutoLogout
			}
			if was != st.Config.AutoLogout {
				if st.Config.AutoLogout.Enabled() {
					out.say(fmt.Sprintf("autologout: %d minutes idle, %ds warning",
						st.Config.AutoLogout.Minutes, st.Config.AutoLogout.WarnSeconds))
				} else {
					out.say("autologout: off")
				}
			}
			continue
		case "software":
			// The desired package set, converged in order. For an
			// unflagged entry an outcome does not hold the revision: a
			// failed install is reported and tried again at the drift
			// check, not every poll. A report that did not land keeps the
			// revision unapplied. A stop_snapins entry that fails or
			// retries, while snapins that run after software are queued,
			// holds the revision too
			// (see the snapin case), so software re-runs at the next poll.
			if desired.Software == nil {
				st.Config.SoftwareDrift = 0
				continue
			}
			st.Config.SoftwareDrift = desired.Software.DriftInterval
			if identityRestartPending(st.Config.PendingReboot) || desired.RenameHeld {
				// A rename or join is waiting for its restart (forum 18340).
				// An installer that keeps working after it exits would be cut
				// off by that restart, and one that registers the machine
				// name would register the old one. Wait: the revision stays
				// unapplied, so the first poll after the restart runs software
				// (not the drift check). Snapins wait too; they run around
				// software on purpose. RenameHeld is the same wait before
				// any restart exists: the server holds the rejoin and the
				// machine's name is not yet the host's name.
				reason := "a rename or domain join is waiting for its restart"
				if desired.RenameHeld {
					reason = "the server has not renamed this machine yet"
				}
				out.say("software: deferred; " + reason)
				// A wait, not a failure: the revision stays unapplied, but
				// the log must not say a provider failed (forum 18340).
				deferred = true
				preRan, skipPost = true, true
				continue
			}
			// Snapins marked before_software run first. Without the snapin
			// capability, or with none marked, there is no first phase.
			if len(pre) > 0 && slices.Contains(desired.Capabilities, "snapin") {
				preRan = true
				// A snapin that asked to reboot and run again waits for the
				// reboot: the same as an unfinished first phase.
				preOK, aborted := false, false
				rerunWait := awaitingRerunReboot(st, desired.Snapins, out)
				if !rerunWait {
					preOK, aborted = runSnapins(ctx, st, client, pre, out)
				}
				if !preOK {
					// The snapin must run before the package, so the
					// software must not run past it. The revision stays
					// unapplied and the next poll starts here again.
					out.say("software: waiting; a snapin marked to run before software has not finished")
					// Waiting for a reboot the snapin asked for is not a
					// failure; a snapin that did not finish is.
					if rerunWait {
						deferred = true
					} else {
						allOK = false
					}
					skipPost = true
					continue
				}
				// An aborted job leaves the rest of the snapins to the
				// server. The software is not a snapin, so it still runs.
				skipPost = aborted
			}
			var swOK bool
			swOK, snapinHolders = runSoftware(ctx, st, client, desired.Revision, desired.Software, out)
			if !swOK {
				allOK = false
			}
			continue
		case "directory":
			// Design 0009 §6: join the machine to the domain the host
			// record asks for. The block is absent for nearly every
			// host -- the server sends it only to one it believes is
			// unjoined -- and absent means there is nothing to do, not
			// that the machine should leave anything.
			if desired.Directory == nil {
				continue
			}
			if !runDirectory(ctx, st, client, desired.Revision, desired.Directory, out) {
				allOK = false
			}
			continue
		case "wake":
			// Design 0011: send a magic packet for a FOG host on this
			// machine's own link, because FOG owns no machine there.
			// The block names hosts and their MACs and NEVER a
			// destination -- the agent broadcasts on its own
			// interfaces, and there is no field in which it could be
			// aimed anywhere else.
			if desired.Wake == nil {
				continue
			}
			if !runWake(ctx, client, desired.Revision, desired.Wake, out) {
				allOK = false
			}
			continue
		case "printers":
			// The assigned print queues, converged and reported one by
			// one. Like software and unlike a snapin, nothing here is a
			// task: the set is read fresh every time and an outcome
			// refreshes a row rather than closing one.
			if desired.Printers == nil {
				st.Config.PrintersManaged = false
				continue
			}
			st.Config.PrintersManaged = desired.Printers.Manage != printerset.ManageOff && desired.Printers.Manage != ""
			if !runPrinters(ctx, st, client, desired.Revision, desired.Printers, out) {
				allOK = false
			}
			continue
		case "snapin":
			// The queue in the server's run order, one at a time. A
			// task that could not be fetched stays open for the next
			// poll; everything else closes with a result. The reboot
			// or shutdown a snapin asks for is a reason for the
			// coordinator, forced the way the legacy client's was.
			//
			// A software entry marked stop_snapins that did not install
			// holds the queue. allOK goes false so the revision stays
			// unapplied and the next poll re-sends the state, running
			// software again before the snapins.
			//
			// When the software case already ran the before_software
			// tasks, only the rest is left. Otherwise (no software block,
			// or no software capability) the whole queue runs in the
			// server's order, as it did before the flag existed.
			queue := desired.Snapins
			if preRan {
				if skipPost {
					continue
				}
				queue = post
			}
			if len(snapinHolders) > 0 && len(queue) > 0 {
				out.say(fmt.Sprintf("snapin: waiting; %s did not install and is marked to stop snapins", strings.Join(snapinHolders, ", ")))
				allOK = false
				continue
			}
			if len(queue) > 0 && awaitingRerunReboot(st, desired.Snapins, out) {
				// A wait for the reboot the snapin asked for, not a failure.
				deferred = true
				continue
			}
			if ok, _ := runSnapins(ctx, st, client, queue, out); !ok {
				allOK = false
			}
			continue
		default:
			// A capability this build has no provider for: the server
			// is newer, and that is fine (design 0001 5.1).
			continue
		}
		out.say(fmt.Sprintf("%s: %s (%s)", capability, r.Status, r.Detail))
		if _, err := client.Result(ctx, enroll.ResultRequest{
			Revision: desired.Revision, Capability: capability, Status: r.Status, Detail: r.Detail,
		}); err != nil {
			out.say("result: " + err.Error())
		}
		switch r.Status {
		case provider.StatusFailed:
			allOK = false
		case provider.StatusPendingReboot:
			st.Config.PendingReboot = reboot.Merge(st.Config.PendingReboot, reboot.Reason{
				Source: capability, Detail: r.Detail, Force: force,
			})
		}
	}
	// Update runs last, on purpose and outside the loop. Everything above
	// it is sequential in this goroutine, so by the time it runs there is
	// no snapin child and no package manager mid-install to be killed by
	// the process going away -- which is why Busy is nil rather than a
	// lock nothing else takes.
	//
	// It runs whether or not a provider failed above: a broken print
	// queue must not be able to hold up a security update.
	if desired.Update != nil && has(desired.Capabilities, "update") {
		if updateYieldsFor(st) {
			// Yield. The machine is going down this poll and the agent
			// comes back with it; doing both means two restarts and a
			// window where a half-applied update meets a reboot.
			out.say("update: deferred, a reboot is pending")
		} else {
			cfg := updateConfig(st)
			cfg.Payload = updatePayload(client)
			r, restart := update.Run(ctx, *desired.Update, cfg)
			out.say(fmt.Sprintf("update: %s (%s)", r.Status, r.Detail))
			if _, err := client.Result(ctx, enroll.ResultRequest{
				Revision: desired.Revision, Capability: "update", Status: r.Status, Detail: r.Detail,
			}); err != nil {
				out.say("result: " + err.Error())
			}
			if restart {
				// Save first. Exiting here skips the bottom of this
				// function, and a pending reboot reason recorded above
				// would otherwise be lost across the restart.
				if err := st.SaveConfig(); err != nil {
					out.say("state: " + err.Error())
				}
				return errUpdated
			}
			if r.Status == provider.StatusFailed {
				allOK = false
			}
		}
	}
	if !allOK {
		// Keep whatever reasons were recorded; only the revision waits.
		_ = st.SaveConfig()
		return errors.New("a provider failed; will retry next poll")
	}
	if deferred {
		// Same as above, but nothing failed. The lines logged above say
		// what waits and for what.
		_ = st.SaveConfig()
		return errors.New("waiting; will run on a later poll")
	}
	st.Config.AppliedRevision = desired.Revision
	st.Config.AppliedWith = supportedCapabilities
	return st.SaveConfig()
}

// supportedCapabilities names what this build's reconcile handles, in the
// order of its switch. It is stored next to the applied revision so an
// upgrade that learns a capability re-runs the revision it inherited:
// the Windows lab upgrade to the power build sat on an on-demand shutdown
// for ten minutes because the old binary had already marked that revision
// applied, and nothing moved it until an unrelated task did.
const supportedCapabilities = "hostname,taskreboot,power,software,printers,directory,wake,snapin,autologout,update"

// needsReconcile says whether the server's revision must be converged: it
// is not the one applied, or it was applied by a build that handled a
// different set of capabilities.
func needsReconcile(cfg enroll.Config, revision string) bool {
	return revision != cfg.AppliedRevision || cfg.AppliedWith != supportedCapabilities
}

// bootID names the current OS boot. A variable so a test can reboot.
var bootID = boot.ID

// awaitingRerunReboot says whether a snapin asked to reboot and run again
// and the machine has not rebooted yet; when the wait is over it clears
// RerunBoot and RerunTask, so the caller saves that. The wait ends when the boot id
// changes, when it cannot be read, or when the task that asked is no
// longer in queue (an admin canceled it), so a machine never waits for
// a reboot nobody needs. It does not ask for the reboot again: asking
// during a countdown the OS already accepted would restart the countdown.
// If someone aborts the reboot, the snapins wait for the next one or for
// the task to be canceled.
func awaitingRerunReboot(st *enroll.State, queue []snapin.Task, out *sayer) bool {
	if st.Config.RerunBoot == "" {
		return false
	}
	queued := slices.ContainsFunc(queue, func(t snapin.Task) bool { return t.ID == st.Config.RerunTask })
	now, err := bootID()
	if err != nil || now != st.Config.RerunBoot || !queued {
		st.Config.RerunBoot, st.Config.RerunTask = "", 0
		return false
	}
	out.say(fmt.Sprintf("snapin: waiting for the reboot snapin task %d asked for before running it again", st.Config.RerunTask))
	return true
}

// snapinReboot is the forced reboot a snapin's reboot or reboot_rerun
// answer asks for.
func snapinReboot(detail string) reboot.Reason {
	return reboot.Reason{Source: "snapin", Detail: detail, Force: true, Mode: reboot.ModeReboot}
}

// snapinFetchers lists where one snapin's file comes from, in order: the
// storage node its entry names, then the main server. Any node failure, a
// wrong hash included, falls back to the main server. The log line never
// carries the token.
func snapinFetchers(t snapin.Task, fallback snapin.Fetch, out *sayer) []snapin.Fetch {
	var fetches []snapin.Fetch
	if s := t.Source; s != nil {
		fetches = append(fetches, func(ctx context.Context, w io.Writer) error {
			h := sha512.New()
			err := enroll.NodePayload(ctx, s.URL, s.Pin, s.Token, io.MultiWriter(w, h))
			if err != nil {
				out.say(fmt.Sprintf("snapin %q (task %d): storage node fetch failed (%s); using the main server", t.Name, t.ID, err))
			} else if !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), t.SHA512) {
				// snapin.Run's own hash check does the fallback; this line
				// only says why.
				out.say(fmt.Sprintf("snapin %d: node copy hash mismatch, using the server", t.ID))
			}
			return err
		})
	}
	return append(fetches, fallback)
}

// runSnapins runs the queue in order and reports each task. Two results:
//
//   - ok is false when a task is left open (a fetch failed), a report did
//     not land, or the server's outcome was retry or reboot_rerun. The
//     revision stays unapplied and the next poll comes back.
//   - aborted is true when a task failed in a job that aborts on failure
//     (ok is true then: the rest is the server's to cancel). The caller
//     runs no further snapin phase this poll.
func runSnapins(ctx context.Context, st *enroll.State, client *enroll.Client, queue []snapin.Task, out *sayer) (ok, aborted bool) {
	dir, err := runDir(st.Dir)
	if err != nil {
		out.say("snapin: no folder to run it from: " + err.Error() + "; will retry next poll")
		return false, false
	}
	dir = filepath.Join(dir, "snapins")
	for _, t := range queue {
		r := snapin.Run(ctx, t, dir, snapinFetchers(t, func(ctx context.Context, w io.Writer) error {
			return client.Payload(ctx, "snapin", t.ID, w)
		}, out)...)
		if !r.Fetched {
			out.say(fmt.Sprintf("snapin %q (task %d): %s; will retry next poll", t.Name, t.ID, r.Details))
			return false, false
		}
		outcome, err := client.Result(ctx, enroll.ResultRequest{
			Revision: st.Config.AppliedRevision, Capability: "snapin", Status: provider.StatusApplied,
			Item: &enroll.ResultItem{ID: t.ID, Status: r.Status, ExitCode: r.ExitCode, Details: r.Details},
		})
		if err != nil {
			out.say("snapin result: " + err.Error())
			return false, false
		}
		out.say(fmt.Sprintf("snapin %q (task %d): %s, exit %d, outcome %s (%s)", t.Name, t.ID, r.Status, r.ExitCode, outcome, firstLine(r.Details)))
		// The server read the exit code against the snapin's return-code
		// table; the agent acts on its answer, not on the number.
		switch outcome {
		case enroll.OutcomeRetry:
			// The task went back to queued (an installer was busy, say).
			// Stop here so the revision stays unapplied and the next poll
			// starts the queue again from this task.
			out.say("snapin: retry later; stopping the queue for this poll")
			return false, false
		case enroll.OutcomeRebootRerun:
			// The installer is not finished and needs a reboot. The server
			// queued the task again, so record a forced reboot and stop the
			// queue: later snapins must not run before the reboot, and the
			// revision stays unapplied. The snapin's own action is not
			// applied; the reboot replaces it, and the task runs again after.
			st.Config.PendingReboot = reboot.Merge(st.Config.PendingReboot,
				snapinReboot(fmt.Sprintf("snapin %q asked to reboot and run again (exit %d)", t.Name, r.ExitCode)))
			// The coordinator clears the reason before the reboot happens
			// (and a refused or aborted reboot leaves the machine up), so
			// remember this boot. The queue waits until the boot id changes.
			if id, err := bootID(); err != nil {
				out.say("snapin: cannot read the boot id, so the rerun is not held for the reboot: " + err.Error())
			} else {
				st.Config.RerunBoot, st.Config.RerunTask = id, t.ID
			}
			out.say("snapin: reboot and run again; stopping the queue for this poll")
			return false, false
		case enroll.OutcomeReboot:
			st.Config.PendingReboot = reboot.Merge(st.Config.PendingReboot,
				snapinReboot(fmt.Sprintf("snapin %q asked for a reboot (exit %d)", t.Name, r.ExitCode)))
		case enroll.OutcomeFailed:
			if t.AbortOnFail {
				out.say("snapin: job aborts on failure; leaving the rest to the server")
				return true, true
			}
		}
		if t.Action != "" {
			st.Config.PendingReboot = reboot.Merge(st.Config.PendingReboot, reboot.Reason{
				Source: "snapin", Detail: fmt.Sprintf("snapin %q", t.Name), Force: true, Mode: t.Action,
			})
		}
	}
	return true, false
}

// runSoftware converges the software set and reports every entry. It
// returns false only when a report did not land, and the package names of the
// stop_snapins entries that did not succeed (they hold the snapin queue).
func runSoftware(ctx context.Context, st *enroll.State, client *enroll.Client, revision string, policy *software.Policy, out *sayer) (bool, []string) {
	names, groups := software.Group(policy.Entries)
	bootstrapFailed := false
	// Only a set with a choco entry has any use for the bootstrap.
	chocoMissing := false
	if len(groups["choco"]) > 0 {
		ok, _ := (&software.Choco{}).Available()
		chocoMissing = !ok
	}
	// The bootstrap is a PowerShell script, so only Windows tries it; a
	// Linux host with a choco entry just reports Chocolatey missing.
	if chocoMissing && policy.Bootstrap.URL != "" && runtime.GOOS == "windows" {
		// The backend is missing and the server says to install it.
		// Reported as a result on the capability, so the audit says
		// where Chocolatey came from; the entries then run as usual.
		out.say("software: Chocolatey is missing; bootstrapping from " + policy.Bootstrap.URL)
		bctx, cancel := context.WithTimeout(ctx, software.BootstrapTimeout)
		tail, err := software.InstallChoco(bctx, software.BootstrapClient(st.CA()), policy.Bootstrap, st.Dir)
		cancel()
		status, detail := provider.StatusApplied, "Chocolatey bootstrap: installed from "+policy.Bootstrap.URL
		if err != nil {
			bootstrapFailed = true
			status, detail = provider.StatusFailed, "Chocolatey bootstrap failed: "+err.Error()+"\n"+tail
		}
		out.say(firstLine(detail))
		if _, err := client.Result(ctx, enroll.ResultRequest{Revision: revision, Capability: "software", Status: status, Detail: detail}); err != nil {
			out.say("result: " + err.Error())
		}
	}
	// Each backend converges its own group, in the order the backends first
	// appear in the set. A name this agent has no backend for is reported,
	// not skipped, so the audit shows why the entry did nothing.
	var reports []software.Report
	var missing []string
	for _, name := range names {
		b := software.BackendFor(name)
		if b == nil {
			for _, e := range groups[name] {
				reports = append(reports, software.Report{Entry: e, Status: software.StatusCannotRun, Details: "this agent has no " + name + " backend"})
			}
			continue
		}
		// A cached winget entry writes the FOG server's manifest into the
		// state directory, which only SYSTEM and Administrators can write.
		if w, ok := b.(*software.Winget); ok {
			w.ManifestDir = filepath.Join(st.Dir, software.WingetManifestDir)
		}
		// A snapin entry fetches its snapin over the agent's session, runs
		// it in the run folder, and reads the revisions it applied
		// (design 0020).
		if sb, ok := b.(*software.SnapinBackend); ok {
			sb.Fetch = func(ctx context.Context, snapinID int, w io.Writer) error {
				return client.Payload(ctx, "software", snapinID, w)
			}
			if dir, err := runDir(st.Dir); err != nil {
				// WorkDir stays empty, so the backend reports it cannot run.
				out.say("software: no folder to run snapins from: " + err.Error())
			} else {
				sb.WorkDir = filepath.Join(dir, softwareSnapinDir)
			}
			// One map for both: the backend reads what recordRevision
			// writes, so it must exist before it is shared.
			if st.Config.SoftwareRevisions == nil {
				st.Config.SoftwareRevisions = map[string]int{}
			}
			sb.Revisions = st.Config.SoftwareRevisions
		}
		if ok, _ := b.Available(); !ok {
			missing = append(missing, name)
		}
		rs := software.Converge(ctx, b, groups[name], software.RetainedEntries(name, *policy)...)
		reports = append(reports, rs...)
		// Exclusive level: after the assigned entries, remove what is
		// installed and neither assigned nor protected. Not reported per
		// item; each removal is logged.
		software.ConvergeExclusive(ctx, name, b, groups[name], rs, *policy, out.say)
	}
	// An exclusive set also cleans a backend that has no entries: with
	// nothing assigned, everything it lists is unwanted. Only an available
	// backend, and never the Chocolatey bootstrap, which is for entries.
	if policy.Manage == software.ManageExclusive {
		for _, name := range software.BackendNames() {
			if _, has := groups[name]; has {
				continue
			}
			if b := software.BackendFor(name); b != nil {
				software.ConvergeExclusive(ctx, name, b, nil, nil, *policy, out.say)
			}
		}
	}
	if bootstrapFailed {
		// Not every poll: a bootstrap that failed is tried again at the
		// drift check, like any other failed action.
		missing = slices.DeleteFunc(missing, func(n string) bool { return n == "choco" })
	}
	ok := true
	var snapinHolders []string
	for _, r := range reports {
		outcome, err := client.Result(ctx, enroll.ResultRequest{
			Revision: revision, Capability: "software", Status: provider.StatusApplied,
			Item: &enroll.ResultItem{ID: r.Entry.ID, Status: r.Status, ExitCode: r.ExitCode, InstalledVersion: r.InstalledVersion, Details: r.Details},
		})
		if holdsSnapins(r.Entry, outcome, err) {
			snapinHolders = append(snapinHolders, r.Entry.Package)
		}
		if err != nil {
			out.say(fmt.Sprintf("software %q: %s", r.Entry.Package, err))
			ok = false
			continue
		}
		recordRevision(&st.Config, r, outcome)
		out.say(fmt.Sprintf("software %q: %s, exit %d, outcome %s, installed %q (%s)", r.Entry.Package, r.Status, r.ExitCode, outcome, r.InstalledVersion, firstLine(r.Details)))
		if outcome == enroll.OutcomeReboot {
			// Not forced: an installer that wants a reboot to finish can
			// wait for the logged-in user, unlike a task or a snapin.
			st.Config.PendingReboot = reboot.Merge(st.Config.PendingReboot, reboot.Reason{
				Source: "software", Detail: fmt.Sprintf("%s asked for a reboot (exit %d)", r.Entry.Package, r.ExitCode), Mode: reboot.ModeReboot,
			})
		}
	}
	pruneRevisions(&st.Config, policy.Entries)
	st.Config.SoftwareChecked = time.Now()
	// A backend that was not installed is reported once, and the binary is
	// then looked for every poll: installing it is the admin's next move,
	// and six hours is the wrong wait for it. Behavior change: before, a
	// choco whose `list` failed made every report cannot_run, set
	// SoftwareBlocked, and re-converged on every poll. Now only a backend
	// whose binary is missing is watched per poll, and a failing list
	// retries at the drift check.
	st.Config.SoftwareMissing = missing
	return ok, snapinHolders
}

// softwareSnapinDir is the folder under runDir where snapin software
// entries run and keep their detection scripts. Only SYSTEM and
// Administrators can write there.
const softwareSnapinDir = "software-snapins"

// recordRevision keeps the snapin revision a snapin entry applied, from the
// server's outcome for its report (design 0020). An install, upgrade or
// converged report that the server read as success or reboot records the
// entry's revision; converged with no record is the adoption of a package
// that was already there. A removal that succeeded deletes the record.
// Anything else leaves it, so a failed run is tried again.
func recordRevision(cfg *enroll.Config, r software.Report, outcome string) {
	if r.Entry.Backend != software.BackendSnapin || r.Entry.Snapin == nil {
		return
	}
	id := strconv.Itoa(r.Entry.ID)
	switch r.Status {
	case software.StatusInstalled, software.StatusUpgraded, software.StatusConverged:
		if outcome != enroll.OutcomeSuccess && outcome != enroll.OutcomeReboot {
			return
		}
		if cfg.SoftwareRevisions == nil {
			cfg.SoftwareRevisions = map[string]int{}
		}
		cfg.SoftwareRevisions[id] = r.Entry.Snapin.Revision
	case software.StatusRemoved:
		if outcome == enroll.OutcomeSuccess {
			delete(cfg.SoftwareRevisions, id)
		}
	}
}

// pruneRevisions drops the record of every id that is not a snapin entry in
// the current set: a deleted entry, or one moved to another backend. The
// caller's SaveConfig persists the change.
func pruneRevisions(cfg *enroll.Config, entries []software.Entry) {
	current := map[string]bool{}
	for _, e := range entries {
		if e.Backend == software.BackendSnapin {
			current[strconv.Itoa(e.ID)] = true
		}
	}
	for id := range cfg.SoftwareRevisions {
		if !current[id] {
			delete(cfg.SoftwareRevisions, id)
		}
	}
}

// runPrinters converges the assigned print queues and reports every one of
// them, including the ones that needed nothing. It returns false only when a
// report did not land.
//
// The two ways nothing can be attempted are reported rather than swallowed:
// no lpadmin, and an installed set that could not be read. The second is the
// one worth spelling out -- converging against an unknown installed set would
// decide "not installed" for every printer and run lpadmin against the whole
// estate every poll, which is the hot loop this design keeps avoiding.
func runPrinters(ctx context.Context, st *enroll.State, client *enroll.Client, revision string, policy *printerset.Policy, out *sayer) bool {
	if !st.Config.PrintersManaged {
		return true
	}
	backend := printerset.Native()
	var reports []printerset.Report
	switch observed, read := printers.Gather(); {
	case !read:
		reports = printerset.Unsupported(*policy, "the installed printers could not be read; nothing was changed")
	default:
		if ok, why := backend.Available(); !ok {
			reports = printerset.Unsupported(*policy, why)
			break
		}
		reports = printerset.Converge(ctx, backend, *policy, observed)
	}

	ok := true
	for _, r := range reports {
		outcome, err := client.Result(ctx, enroll.ResultRequest{
			Revision: revision, Capability: "printers", Status: provider.StatusApplied,
			Item: &enroll.ResultItem{ID: r.Printer.ID, Status: r.Status, Details: r.Error},
		})
		if err != nil {
			out.say(fmt.Sprintf("printer %q: %s", r.Printer.Name, err))
			ok = false
			continue
		}
		// The provider's own words when there are any: a printer that
		// would not install is the whole reason this capability exists,
		// and the reason it did not is the useful half of the line.
		why := r.Detail
		if r.Error != "" {
			why = r.Error
		}
		out.say(fmt.Sprintf("printer %q: %s, outcome %s (%s)", r.Printer.Name, r.Status, outcome, firstLine(why)))
	}
	st.Config.PrintersChecked = time.Now()
	return ok
}

// runWake broadcasts a magic packet for each FOG host the server named,
// and reports what went out.
//
// Nothing here is stateful and nothing is a task: the block is a list of
// wakes pending right now, and an outcome closes the server's request
// rather than moving a revision. An agent that fails to relay has cost the
// wake nothing that the current path -- fire and forget from a node that
// cannot reach the link at all -- was not already costing it.
func runWake(ctx context.Context, client *enroll.Client, revision string, policy *wake.Policy, out *sayer) bool {
	sender, err := wake.NewUDPSender(ctx)
	if err != nil {
		out.say("wake: " + err.Error())
		return false
	}
	defer sender.Close()

	ok := true
	for _, r := range wake.Run(sender, *policy) {
		outcome, err := client.Result(ctx, enroll.ResultRequest{
			Revision: revision, Capability: "wake", Status: provider.StatusApplied,
			Item: &enroll.ResultItem{ID: r.Target.ID, Status: r.Status,
				Packets: r.Packets, Details: r.Detail},
		})
		if err != nil {
			out.say(fmt.Sprintf("wake host %d: %s", r.Target.ID, err))
			ok = false
			continue
		}
		why := r.Detail
		if r.Error != "" {
			why = r.Error
		}
		out.say(fmt.Sprintf("wake host %d: %s, outcome %s (%s)",
			r.Target.ID, r.Status, outcome, firstLine(why)))
	}

	return ok
}

// runDirectory joins the machine to its domain if it should be, and reports
// what happened either way. It returns false only when the report did not
// land.
//
// The credential never reaches this function's log line, its state file or
// its error path: it lives inside a secret.Secret, which redacts itself
// under every printer and marshaler in the process, and Converge zeroes it
// on the way out.
func runDirectory(ctx context.Context, st *enroll.State, client *enroll.Client, revision string, policy *directoryjoin.Policy, out *sayer) bool {
	observed, read := directory.Gather()
	if !read {
		// Nothing is known about this machine's membership, so nothing can
		// be decided about it -- and a join attempted on no information is
		// a join attempted against a machine that may already be in the
		// domain. Reported so it is visible rather than silent.
		observed = directory.Directory{}
		out.say("directory: this platform cannot report its membership; not joining")
		r := directoryjoin.Report{Status: directoryjoin.StatusUnsupported,
			Error: "the machine's directory membership could not be read; nothing was attempted"}
		return reportDirectory(ctx, st, client, revision, r, out)
	}

	current, _ := hostname.Current()
	names := directoryjoin.Names{Current: current, Pending: hostname.Pending()}
	r := directoryjoin.Converge(ctx, directoryjoin.Native(), policy, observed, names)
	return reportDirectory(ctx, st, client, revision, r, out)
}

// reportDirectory sends one join outcome and acts on the reboot it asks for.
func reportDirectory(ctx context.Context, st *enroll.State, client *enroll.Client, revision string, r directoryjoin.Report, out *sayer) bool {
	why := r.Detail
	if r.Error != "" {
		why = r.Error
	}
	out.say(fmt.Sprintf("directory: %s (%s)", r.Status, firstLine(why)))
	// An ITEM report, addressed by this agent's own host id: the join's
	// status vocabulary (joined, refused, unsupported) does not fit in the
	// capability's applied/failed, and `failed` would mean two different
	// things in one field.
	if _, err := client.Result(ctx, enroll.ResultRequest{
		Revision: revision, Capability: "directory", Status: provider.StatusApplied,
		Item: &enroll.ResultItem{ID: st.Config.HostID, Status: r.Status, Details: r.Error},
	}); err != nil {
		out.say("directory result: " + err.Error())
		return false
	}
	// The machine just changed its own membership, so the facts this agent
	// last sent are stale by its own doing. Marking them due re-collects on
	// the next poll instead of waiting out FactsInterval.
	//
	// Not a tidy-up. The server decides whether to send the join credential
	// from the FACT, not from this result, and it cannot ask for a refresh
	// -- `want_directory` is true only while it has no hash at all. So
	// without this the server can believe a freshly joined host unjoined
	// for up to an hour, and DirectoryJoin's own cooldown is exactly an
	// hour: the two line up, and the credential goes out once more to a
	// machine that is already in the domain. Measured on the Windows lab
	// host 2026-09-04, where the join landed moments after that poll's
	// facts had been gathered and the polls after it reported nothing.
	//
	// FactsChecked and not DirectoryHash: the hash is compared only AFTER
	// factsDue has already let the collection run, so clearing it changes
	// nothing on its own -- and the hash will differ anyway, because the
	// membership did. Re-collecting the other facts once after a join is
	// the price, and a join is rare.
	if r.Status == directoryjoin.StatusJoined ||
		r.Status == directoryjoin.StatusAlreadyJoined ||
		r.Status == directoryjoin.StatusRenamed {
		st.Config.FactsChecked = time.Time{}
	}
	if r.Reboot {
		// Forced when the host's "Enforce Hostname | AD Join Reboots" flag
		// is set (protocol-v1, the reboot coordinator): a logged-in user
		// gets FOG_GRACE_TIMEOUT of warning, then the restart. Unset, it
		// waits for every user to leave.
		st.Config.PendingReboot = reboot.Merge(st.Config.PendingReboot, reboot.Reason{
			Source: "directory", Detail: "joined a domain; a restart finishes it",
			Force: r.Force, Mode: reboot.ModeReboot,
		})
	}
	return true
}

// newPollRequest is the poll body before facts and the applied-with check.
// It always declares the software-backends feature, so the server may send
// this agent entries for any backend. The directory context sets Features
// first and the software feature is appended after it.
func newPollRequest(st *enroll.State, skipDirectory bool) enroll.PollRequest {
	req := enroll.PollRequest{AgentVersion: Version, AppliedRevision: st.Config.AppliedRevision, WantState: driftMayBeDue(st)}
	if !skipDirectory {
		attachDirectoryContext(st, &req)
	}
	req.Features = append(req.Features, enroll.SoftwareBackendsFeature, enroll.SnapinNodeFeature)
	// The name is sent on every poll. A read error leaves it empty (omitted)
	// and is not logged: it must not fail or spam the poll.
	if name, err := hostname.Current(); err == nil {
		req.Hostname = name
	}
	return req
}

// printersDriftDue says whether the assigned printers should be re-converged
// without the revision having moved. FactsInterval, because that is the
// cadence at which the agent looks at the printer set anyway.
func printersDriftDue(cfg enroll.Config, now time.Time) bool {
	return cfg.PrintersManaged && now.Sub(cfg.PrintersChecked) >= FactsInterval
}

// missingBackendAppeared says whether any backend that was missing at the last run
// is there now. A backend may stat its binary or glob one directory (winget),
// so it costs little per poll.
func missingBackendAppeared(st *enroll.State) bool {
	for _, name := range st.Config.SoftwareMissing {
		if b := software.BackendFor(name); b != nil {
			if ok, _ := b.Available(); ok {
				return true
			}
		}
	}
	return false
}

// driftDue says whether the software set should be re-checked without
// the revision having moved.
func driftDue(st *enroll.State, policy *software.Policy, now time.Time) bool {
	// An exclusive set with no entries still has work: removing what is
	// installed and not assigned.
	if policy == nil || policy.DriftInterval <= 0 {
		return false
	}
	if len(policy.Entries) == 0 && policy.Manage != software.ManageExclusive {
		return false
	}
	return now.Sub(st.Config.SoftwareChecked) >= time.Duration(policy.DriftInterval)*time.Second || missingBackendAppeared(st)
}

// firstLine is enough of a detail for the console; the server has the rest.
func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// driftMayBeDue is the cheap half of the drift decision, made before the
// poll so the state can be asked for: the interval the last reconcile
// saw has passed, a missing backend may have appeared, or the printers
// are due another look.
func driftMayBeDue(st *enroll.State) bool {
	return softwareDriftMayBeDue(st) || printersDriftDue(st.Config, time.Now())
}

// softwareDriftMayBeDue is that decision for the software set alone.
func softwareDriftMayBeDue(st *enroll.State) bool {
	return st.Config.SoftwareDrift > 0 && (time.Since(st.Config.SoftwareChecked) >= time.Duration(st.Config.SoftwareDrift)*time.Second || missingBackendAppeared(st))
}

// drift converges the parts of a state whose revision has not moved,
// leaving the applied revision alone. Each subsystem decides for itself
// whether it is due; the poll asked for the state because at least one was.
func drift(ctx context.Context, st *enroll.State, client *enroll.Client, desired *enroll.DesiredState, out *sayer) error {
	if driftDue(st, desired.Software, time.Now()) {
		_, _ = runSoftware(ctx, st, client, desired.Revision, desired.Software, out)
	}
	if desired.Printers != nil && printersDriftDue(st.Config, time.Now()) {
		runPrinters(ctx, st, client, desired.Revision, desired.Printers, out)
	}
	return st.SaveConfig()
}

// coordinate is the reboot coordinator's turn: with reasons outstanding it
// looks at who is logged in, applies the policy, reports the decision as
// a result, and reboots when allowed. It is the only caller of
// reboot.Execute in the agent.
func coordinate(ctx context.Context, st *enroll.State, client *enroll.Client, out *sayer) error {
	// The directory-rejoin filter runs on every Windows machine, whether or
	// not directory mode is on: a persisted rejoin reason must never reach
	// the reboot path unless its marker allows it.
	return coordinateForPlatform(ctx, st, client, out, coordinateWindows)
}

// coordinateWindows says whether the coordinator applies the Windows
// directory-rejoin filter. A variable so a test can drive it off Windows.
var coordinateWindows = runtime.GOOS == "windows"

var rebootUsers = reboot.LoggedIn
var requestReboot = reboot.Execute
var armNetboot = netboot.Arm
var disarmNetboot = netboot.Disarm

// rebootableReasons is the pending reasons the coordinator may act on, and
// the directory-rejoin marker it loaded (nil off Windows). The coordinator
// and the update gate both start here, so the gate never yields to a reason
// the coordinator drops.
func rebootableReasons(st *enroll.State, windows bool) ([]reboot.Reason, *directoryjoin.Attempt) {
	if !windows {
		return st.Config.PendingReboot, nil
	}
	attempt, markerErr := directoryjoin.LoadAttempt(st.Dir)
	var pending []reboot.Reason
	for _, reason := range st.Config.PendingReboot {
		// A completed/archived operation cannot authorize another reboot.
		// Only an unrequested awaiting_reboot latch can be acquired below.
		if reason.Source == reboot.SourceDirectoryRejoin && (markerErr != nil || attempt == nil || attempt.Phase != "awaiting_reboot" || attempt.RebootRequested) {
			continue
		}
		// A staging just finished: the task waits one poll.
		if reason.Source == reboot.SourceTask && st.HoldTaskReboot {
			continue
		}
		pending = append(pending, reason)
	}
	return pending, attempt
}

func coordinateForPlatform(ctx context.Context, st *enroll.State, client *enroll.Client, out *sayer, windows bool) error {
	// A local WinPE removal that failed is retried every poll.
	if windows && st.Config.WinPE != nil && st.Config.WinPE.Removing {
		winpeDrop(st, out)
	}
	if len(st.Config.PendingReboot) == 0 {
		return nil
	}
	pending, attempt := rebootableReasons(st, windows)
	var rejoinRebootClaimed bool
	users, err := rebootUsers()
	if err != nil {
		return err
	}

	// A task reason means the machine has to come back in FOS, and it
	// reaches FOS by booting from the network (design 0013). If the
	// firmware cannot be pointed there, rebooting for that task takes the
	// machine away from whoever is using it and changes nothing: the task
	// is still queued when it comes back, so the next poll asks again and
	// the machine reboots on a loop.
	//
	// So the task reason is withheld rather than acted on. It stays
	// pending -- an admin may yet enable PXE in firmware setup -- and any
	// OTHER reason still gets its reboot, because a machine must not be
	// held hostage by a task it cannot serve.
	var armTo netboot.Option
	arming := false
	var findErr error
	// A staged local WinPE replaces the network boot (design 0022): the
	// firmware needs no network entry, and none is armed.
	local := localBootPlan(st, pending, windows)
	if hasTaskReason(pending) && local == nil {
		armTo, findErr = findNetboot()
		arming = findErr == nil
	}
	reasons, withheld, refusal := planReboot(pending, findErr)
	// A task reason held for one poll stays pending.
	if windows && st.HoldTaskReboot {
		for _, r := range st.Config.PendingReboot {
			if r.Source == reboot.SourceTask {
				withheld = append(withheld, r)
			}
		}
		if len(reasons) == 0 && hasTaskReason(withheld) && refusal == "" {
			return nil
		}
	}
	if refusal != "" {
		out.say("netboot: " + refusal)
	} else if findErr != nil && hasTaskReason(st.Config.PendingReboot) {
		// Not armed, but not held back either. Said out loud because an
		// unarmed task reboot is otherwise indistinguishable in the log
		// from an armed one.
		out.say("netboot: " + netbootNote(findErr))
	}

	if len(reasons) == 0 {
		// Every reason was withheld. Report the refusal so the task shows
		// why it is not moving, and leave the reasons pending.
		if _, err := client.Result(ctx, enroll.ResultRequest{
			Revision: st.Config.AppliedRevision, Capability: "reboot",
			Status: provider.StatusFailed, Detail: refusal,
		}); err != nil {
			out.say("result: " + err.Error())
		}
		st.Config.PendingReboot = withheld
		return st.SaveConfig()
	}

	d := reboot.Decide(reasons, users, reboot.Policy{Grace: st.Config.RebootGrace})
	status := provider.StatusPendingReboot
	if d.Reboot {
		status = provider.StatusApplied
	}
	detail := d.Why
	if refusal != "" {
		detail += "; task reboot withheld: " + refusal
	}
	if d.Reboot {
		// Not "applied": the arming below can still refuse.
		out.say(fmt.Sprintf("reboot: preparing (%s, mode %s)", detail, d.Mode))
	} else {
		out.say(fmt.Sprintf("reboot: %s (%s)", status, detail))
	}
	if _, err := client.Result(ctx, enroll.ResultRequest{
		Revision: st.Config.AppliedRevision, Capability: "reboot", Status: status, Detail: detail,
	}); err != nil {
		out.say("result: " + err.Error())
	}
	if !d.Reboot {
		return nil
	}
	// Persist before asking: the reboot is asynchronous and the reasons
	// are satisfied the moment it is accepted. A refused request puts
	// them back.
	if attempt != nil && !attempt.RebootRequested {
		for _, reason := range reasons {
			if reason.Source == reboot.SourceDirectoryRejoin {
				if e := directoryjoin.SetAttemptRebootRequested(st.Dir, attempt, true); e != nil {
					return e
				}
				attempt.RebootRequested = true
				rejoinRebootClaimed = true
				break
			}
		}
	}
	oldRebootedFor := st.Config.RebootedForTask
	for _, r := range reasons {
		if r.TaskID != 0 {
			st.Config.RebootedForTask = r.TaskID
		}
	}
	st.Config.PendingReboot = withheld
	// A reboot finishes a rename or a join, so the facts gathered before it
	// are about to be stale. Collect on the first poll after the boot, not
	// an hour later: the server decides whether to send a rename's
	// credential from the reported machine account (design 0017 section
	// 3.2), and an hour of the old account is an hour of a second rename.
	st.Config.FactsChecked = time.Time{}
	// The boot this is armed in, saved with the rest: a later boot with the
	// task still waiting means WinPE did not run. Without the id that could
	// never be noticed, so nothing is armed.
	var localErr error
	oldBootID, oldLocalTask := "", st.Config.LocalBootTask
	if local != nil {
		oldBootID = local.BootID
		if id, err := bootID(); err != nil || id == "" {
			localErr = errors.New("Windows did not give a boot id; check the BootId value under Session Manager\\Memory Management\\PrefetchParameters in the registry")
		} else {
			local.BootID = id
			st.Config.LocalBootTask = local.TaskID
		}
	}
	if err := st.SaveConfig(); err != nil {
		if local != nil {
			local.BootID = oldBootID
			st.Config.LocalBootTask = oldLocalTask
		}
		st.Config.RebootedForTask = oldRebootedFor
		st.Config.PendingReboot = append(withheld, reasons...)
		_ = refusedDirectoryReboot(st, attempt, rejoinRebootClaimed)
		return err
	}
	// Armed as late as possible, and undone if the reboot does not happen:
	// a BootNext left set by a reboot that was refused would send the
	// machine to the network on whatever boot came next, for whatever
	// reason, which is a surprise nobody asked for.
	if local != nil {
		err := localErr
		if err == nil {
			err = winpe.Arm(local, winpeSystem)
		}
		if err != nil {
			// BootID stays, so the cleanup disarms: a half-armed boot, or
			// one from an earlier try, may be left.
			if e := refusedDirectoryReboot(st, attempt, rejoinRebootClaimed); e != nil {
				return e
			}
			st.Config.PendingReboot = append(withheld, reasons...)
			st.Config.RebootedForTask = oldRebootedFor
			// No reboot now; the next poll takes the PXE path.
			winpeFail(st, out, local.TaskID, err)
			_ = st.SaveConfig()
			if _, rerr := client.Result(ctx, enroll.ResultRequest{
				Revision: st.Config.AppliedRevision, Capability: "reboot",
				Status: provider.StatusFailed, Detail: "local WinPE boot: " + err.Error(),
			}); rerr != nil {
				out.say("result: " + rerr.Error())
			}
			return fmt.Errorf("local WinPE boot: %w", err)
		}
		out.say("winpe: armed the local WinPE for one boot")
	}
	if arming {
		if err := armNetboot(armTo); err != nil {
			if e := refusedDirectoryReboot(st, attempt, rejoinRebootClaimed); e != nil {
				return e
			}
			st.Config.PendingReboot = append(withheld, reasons...)
			st.Config.RebootedForTask = oldRebootedFor
			_ = st.SaveConfig()
			return fmt.Errorf("arming a network boot: %w", err)
		}
		out.say("netboot: armed " + armTo.String() + " for one boot")
	}
	if err := requestReboot(d.Mode, d.Delay, "FOG: "+d.Mode+" for "+d.Why); err != nil {
		if e := refusedDirectoryReboot(st, attempt, rejoinRebootClaimed); e != nil {
			return e
		}
		if arming {
			if derr := disarmNetboot(); derr != nil {
				out.say("netboot: could not disarm after a failed reboot: " + derr.Error())
			}
		}
		// Nothing rebooted, so an attempt from before this one stays used.
		st.Config.RebootedForTask = oldRebootedFor
		if local != nil {
			// The staging stays for the next attempt.
			// So does the boot id if the one-time boot is still set.
			if derr := winpe.Disarm(winpeSystem); derr != nil {
				out.say("winpe: " + derr.Error())
			} else {
				local.BootID = ""
				st.Config.LocalBootTask = oldLocalTask
			}
		}
		st.Config.PendingReboot = append(withheld, reasons...)
		_ = st.SaveConfig()
		// The server was told "applied" before the request. Correct it.
		if _, rerr := client.Result(ctx, enroll.ResultRequest{
			Revision: st.Config.AppliedRevision, Capability: "reboot",
			Status: provider.StatusFailed, Detail: "the system refused the " + d.Mode + ": " + err.Error(),
		}); rerr != nil {
			out.say("result: " + rerr.Error())
		}
		return err
	}
	return nil
}

// Execute returns an error only for a refused request (in-progress is success).
// A crash with an uncertain request keeps the latch; a known refusal may retry.
func refusedDirectoryReboot(st *enroll.State, attempt *directoryjoin.Attempt, claimed bool) error {
	if !claimed || attempt == nil || !attempt.RebootRequested {
		return nil
	}
	if err := directoryjoin.SetAttemptRebootRequested(st.Dir, attempt, false); err != nil {
		return err
	}
	attempt.RebootRequested = false
	return nil
}

// findNetboot is netboot.Find, swappable so the withholding policy can be
// tested without firmware.
var findNetboot = netboot.Find

// planReboot splits the pending reasons into the ones to act on now and the
// ones to hold back, given whether a network boot could be armed (design
// 0013 section 3).
//
// findErr nil means armable, or that no task reason was present and the
// question never arose -- both are "nothing to withhold". A non-nil findErr
// withholds every task reason and returns the sentence explaining why. It
// is deliberately only the TASK reasons that are held: a hostname change or
// a software install wants the machine back in its own OS, which a plain
// reboot delivers, so those are unaffected by there being nowhere to
// netboot to.
func planReboot(pending []reboot.Reason, findErr error) (act, withheld []reboot.Reason, refusal string) {
	if findErr == nil || !withholdsTask(findErr) {
		return pending, nil, ""
	}
	for _, r := range pending {
		if r.Source == reboot.SourceTask {
			withheld = append(withheld, r)
		}
	}
	if len(withheld) == 0 {
		return pending, nil, ""
	}
	return reboot.Drop(pending, reboot.SourceTask), withheld, netbootRefusal(findErr)
}

// updateYieldsFor is the update gate on this agent's own state: the
// coordinator's filter, then its policy.
func updateYieldsFor(st *enroll.State) bool {
	pending, _ := rebootableReasons(st, coordinateWindows)
	return updateYieldsToReboot(pending, reboot.Policy{Grace: st.Config.RebootGrace},
		localBootPlan(st, pending, coordinateWindows) != nil)
}

// updateYieldsToReboot reports whether the pending reasons hold an update
// back. Only a reason the coordinator will act on counts. A task reason
// that planReboot withholds never reboots the machine, so yielding to it
// would defer the update for as long as the task stays queued -- including
// the update that fixes the withholding (issue #64: v0.1.30 could not
// update to the Lenovo fix while its task was stuck).
//
// The same holds for a reason that waits for a logged-in user: the
// machine is not going down this poll, and a user who stays signed in for
// days would otherwise hold back every update, security fixes included.
// So the gate yields only when reboot.Decide would reboot now, which is
// what the coordinator does next in this same poll.
func updateYieldsToReboot(pending []reboot.Reason, policy reboot.Policy, localBoot bool) bool {
	act := pending
	if hasTaskReason(pending) && !localBoot {
		_, findErr := findNetboot()
		act, _, _ = planReboot(pending, findErr)
	}
	if len(act) == 0 {
		return false
	}
	users, err := rebootUsers()
	if err != nil {
		// The coordinator cannot reboot without a user count either; it
		// returns this error and does nothing. So nothing to yield to.
		return false
	}
	// The coordinator's own policy, so the two decisions cannot drift.
	return reboot.Decide(act, users, policy).Reboot
}

// hasTaskReason reports whether a FOG task is among the reasons: the one
// kind of reboot that has to land somewhere other than the local disk.
func hasTaskReason(reasons []reboot.Reason) bool {
	for _, r := range reasons {
		if r.Source == reboot.SourceTask {
			return true
		}
	}
	return false
}

// withholdsTask reports whether a Find() failure is positive evidence that
// a reboot cannot reach the task.
//
// ONLY ErrNoOption is. It is a fact about the machine: the firmware has a
// boot manager, and that boot manager holds no network entry. A reboot
// provably lands on the local disk, so it must not happen.
//
// ErrUnsupported is not a fact about where the machine will boot, only that
// there is no boot manager to ask -- a BIOS/CSM machine, which is how most
// of FOG's fleet has always reached FOS: by a firmware boot order set to
// network-first that the agent cannot see and never could. Withholding
// there would strand machines that image perfectly today in order to
// prevent a reboot that in all likelihood works. That is a worse failure
// than the one design 0013 set out to fix, and it is the behavior change
// section 7 of that document promised not to make.
//
// Any other error is a failed measurement rather than a finding -- a
// malformed BootOrder, an unreadable variable -- and gets the same benefit
// of the doubt, because "I could not look" is not "there is nothing there".
func withholdsTask(err error) bool {
	return errors.Is(err, netboot.ErrNoOption)
}

// netbootRefusal is the sentence an admin reads on a task that is being
// held back. Only withholdsTask failures reach it.
func netbootRefusal(err error) string {
	if errors.Is(err, netboot.ErrNoOption) {
		return "the firmware lists no network boot entry to arm; enable PXE or network boot in firmware setup"
	}
	return "could not arm a network boot: " + err.Error()
}

// netbootNote is the sentence for a failure that does NOT hold the task
// back. The reboot is going ahead unarmed and will land wherever the
// firmware's own boot order sends it, so saying nothing would make a task
// that quietly did not run look like one that never tried.
func netbootNote(err error) string {
	if errors.Is(err, netboot.ErrUnsupported) {
		return "no UEFI boot manager here, so there is nothing to arm; the task reboot relies on this machine's firmware boot order reaching the network, as it always has"
	}
	return "could not look for a network boot entry (" + err.Error() + "); rebooting unarmed"
}

// cmdRenew renews now, regardless of expiry: an operator's rotation, and
// the way a lab proves the route without waiting out the lead time.
func cmdRenew(args []string) error {
	fs := flag.NewFlagSet("renew", flag.ContinueOnError)
	dir := fs.String("dir", enroll.DefaultDir, "state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := enroll.Load(*dir)
	if err != nil {
		return err
	}
	if err := repairConfig(st, &sayer{}); err != nil {
		return err
	}
	st, err = selectCredentialProfile(context.Background(), st)
	if err != nil {
		return err
	}
	if len(st.Cert) == 0 {
		return errors.New("not enrolled: nothing to renew")
	}
	if st.Config.ServerURL == "" || !st.HasTrust() {
		return errors.New("no server or certificate trust remembered; enroll first")
	}
	client, err := st.Client()
	if err != nil {
		return err
	}
	if err := client.UseCertificate(st.Cert, st.Key); err != nil {
		return err
	}
	// Only a server that offers the directory features is asked; any other
	// answer renews as it did before the feature.
	out := &sayer{}
	if runtime.GOOS == "windows" && client.RequireDirectoryFeatures(context.Background()) == nil {
		a, e := client.CheckIdentity(context.Background(), readIdentity())
		switch {
		case errors.Is(e, enroll.ErrIdentityConflict):
			// A duplicate MAC on a host record, not the network: say so.
			out.say("renew: this machine's MAC addresses or SMBIOS identity match more than one FOG host; renewing without that check. Check which hosts list this machine's MACs")
		case e != nil:
			// Not proof of a different machine: renew as before the feature.
			out.say("renew: the server could not confirm this machine's identity; renewing without that check. Check that the server is reachable")
		case a.Identity.Status == "mismatch":
			return errors.New("renew: this machine is not the host this certificate belongs to; the service re-enrolls it on its next start")
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := renew(ctx, st, client, out); err != nil {
		return err
	}
	return printJSON(map[string]any{"host_id": st.Config.HostID, "enrolled": true})
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	dir := fs.String("dir", enroll.DefaultDir, "state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := enroll.Load(*dir)
	if err != nil {
		return err
	}
	st, err = selectCredentialProfile(context.Background(), st)
	if err != nil {
		return err
	}
	out := map[string]any{
		"state_dir": st.Dir,
		"server":    st.Config.ServerURL,
		"host_id":   st.Config.HostID,
		"has_key":   st.Key != nil,
		"enrolled":  len(st.Cert) > 0,
	}
	if st.Identity != nil {
		out["key_identity"] = st.Identity.Identity
	}
	return printJSON(out)
}

// askMissing fills in what the command line did not say, when there is a
// person there to be asked. `fog-agent service install` typed at an
// administrator prompt used to answer "--server is required the first
// time" and leave the reader to go and find the flags; the MSI's wizard
// covers a double-click install, and this covers the binary.
//
// Nothing is asked unless stdin is a console -- under msiexec, a
// deployment script or the service itself nobody can answer and the error
// is the right answer -- and nothing is asked once the state directory
// remembers a server, which is the reinstall and the upgrade.
func askMissing(f commonFlags) {
	if !stdinIsConsole() {
		return
	}
	// A named server means somebody is scripting this, and a script that
	// gets asked a question hangs. Only the bare "fog-agent service
	// install" is treated as an invitation to ask; anything with --server
	// on it gets errors, or the certificate confirmation in acquireCA,
	// which is a decision and not a convenience.
	if *f.server != "" {
		return
	}
	st, err := enroll.Load(*f.dir)
	if err != nil || st.Config.ServerURL != "" || st.HasTrust() {
		return
	}
	if *f.server == "" {
		*f.server = ask("FOG server address, the web UI address ending in /fog",
			"https://fog.example.org/fog")
	}
	if *f.token == "" {
		*f.token = ask("Enrollment token, or empty to approve this machine by hand in Host Management", "")
	}
}

// stdinReader is kept across prompts: a fresh bufio.Reader each time would
// discard whatever the last one had already buffered.
var stdinReader = bufio.NewReader(os.Stdin)

// ask puts one question on the terminal. Prompts go to stderr, not through
// logOut, which setup has already pointed at the log file as well.
func ask(label, example string) string {
	fmt.Fprintf(os.Stderr, "\n%s\n", label)
	if example != "" {
		fmt.Fprintf(os.Stderr, "  example: %s\n", example)
	}
	fmt.Fprint(os.Stderr, "> ")
	line, err := stdinReader.ReadString('\n')
	if err != nil && line == "" {
		return ""
	}
	return strings.TrimSpace(line)
}

// stdinIsConsole reports whether somebody is there typing. A character
// device is the portable test: a pipe, a redirected file and the service's
// null handle are all something else, on Windows as well as on Linux.
func stdinIsConsole() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// cmdSetup prepares the state directory for a service that something else
// registers and starts: the MSI on Windows, a package's unit elsewhere. It
// is the install-time half of `service install` without the service
// control manager half.
func cmdSetup(args []string) (err error) {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	f := addCommonFlags(fs)
	pins := addProfileSetupFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pins != "" && fs.NArg() != 0 {
		return errors.New("unexpected setup argument")
	}
	// Under msiexec there is no console, so what setup says goes to the
	// service log as well, where the person reading an install failure
	// will look.
	if lf, lerr := openSetupLog(*f.dir); lerr == nil && lf != nil {
		console := logOut
		logOut = io.MultiWriter(console, lf)
		defer func() {
			logOut = console
			if err != nil {
				// The caller prints it to the console only.
				fmt.Fprintln(lf, time.Now().Format(time.RFC3339), "setup failed:", err)
			}
			lf.Close()
		}()
	}
	// Before anything in the state directory is opened. The log is beside it.
	out := &sayer{}
	if err := prepareSetupState(f, *pins, out); err != nil {
		return err
	}
	return postSetup()
}

// checkTrust is enroll.State.CheckTrust. A variable so a test can say what
// the handshake found without standing up a TLS server.
var checkTrust = func(ctx context.Context, st *enroll.State) error { return st.CheckTrust(ctx) }

// trustSnapshot is the trust a state directory held before setup touched it.
type trustSnapshot struct {
	system bool
	ca     []byte
	server string // the stored server URL, put back with the trust on a failed settle
}

// forgetStaleTrust checks the trust an earlier install stored against the
// server setup is pointed at, and forgets it when it no longer verifies that
// server. An uninstall keeps the state directory, so a reinstall against a
// rebuilt server finds the old pinned CA: every connection then fails and the
// token is never used. Forgetting the trust lets openState settle it again,
// as a first install does. Only a certificate verification failure counts. A
// server that does not answer leaves everything as it is, because a server
// that is offline at install time is not a failure (the service keeps
// trying). It returns what the trust was before, and whether it forgot it,
// for settleTrust.
func forgetStaleTrust(f commonFlags, out *sayer) (snap trustSnapshot, forgot bool, err error) {
	st, err := enroll.Load(*f.dir)
	if err != nil {
		return trustSnapshot{}, false, err
	}
	// ForgetTrust below saves the config, after which openState's Load
	// parses cleanly and would never say a recovery happened. Say it here.
	if err := repairConfig(st, out); err != nil {
		return trustSnapshot{}, false, err
	}
	snap = trustSnapshot{system: st.Config.SystemTrust, ca: st.CA(), server: st.Config.ServerURL}
	if *f.server != "" {
		// Not logged here: openState moves the same flag and says so.
		st.Config.ServerURL, _ = enroll.HTTPSAddress(*f.server)
	}
	if !st.HasTrust() || st.Config.ServerURL == "" {
		return snap, false, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	err = checkTrust(ctx, st)
	cancel()
	var verify *tls.CertificateVerificationError
	if !errors.As(err, &verify) && !errors.Is(err, enroll.ErrNoCACertificate) {
		return snap, false, nil
	}
	out.say(fmt.Sprintf("the trust stored for %s no longer verifies it (%v); setup settles it again as a first install does",
		st.Config.ServerURL, err))
	return snap, true, st.ForgetTrust()
}

// settleTrust is openState for setup. It forgets stored trust that no
// longer verifies the server, then settles trust as a first install does.
// If that fails, the old trust goes back on disk. An admin who gave a
// fingerprint or a CA file asked for new trust, so the failure is theirs to
// see. Otherwise (an MSI upgrade passes no properties) setup carries on with
// the stored trust, as it did before this check existed, so an upgrade does
// not start failing. When the trust was forgotten and a different one is
// settled, the certificate issued under the old trust is dropped and the
// host enrolls again with the token. The same trust settled again keeps the
// enrollment, and with it the host's identity.
func settleTrust(f commonFlags, out *sayer) (*enroll.State, error) {
	snap, forgot, err := forgetStaleTrust(f, out)
	if err != nil {
		return nil, err
	}
	st, err := openState(f)
	if err != nil && forgot {
		// openState may have saved a CA before it failed, so put back the
		// snapshot, whichever kind of trust it was.
		// The server URL goes back too: ForgetTrust saved the config with
		// --server already in it. A restore error is joined to the settle
		// error, so the admin still sees why settling failed.
		old, rerr := enroll.Load(*f.dir)
		if rerr == nil {
			old.Config.ServerURL = snap.server
			if snap.system {
				rerr = old.UseSystemTrust()
			} else if rerr = old.SaveCA(snap.ca); rerr == nil {
				rerr = old.SaveConfig()
			}
		}
		if rerr != nil {
			return nil, errors.Join(err, fmt.Errorf("restoring the old trust: %w", rerr))
		}
		if *f.caFingerprint != "" || *f.caPath != "" {
			return nil, err
		}
		out.say(fmt.Sprintf("new trust could not be settled (%v); the stored trust is kept", err))
		return openState(f)
	}
	if err != nil {
		return nil, err
	}
	if forgot && len(st.Cert) > 0 && (st.Config.SystemTrust != snap.system || !bytes.Equal(st.CA(), snap.ca)) {
		if err := st.DropIssued(); err != nil {
			return nil, err
		}
		out.say("the certificate issued under the old trust was dropped; this host enrolls again")
	}
	return st, nil
}

// prepareState settles the state directory: server and CA remembered, the
// directory locked down before a key is written into it, and one
// enrollment attempt. A server that does not answer is not an error here.
// The token is kept for the service's first attempt instead, so an install
// run by a deployment tool does not fail on a network blip and does not
// lose the token. A fresh directory with no server or CA is an error.
func prepareState(f commonFlags, out *sayer) (*enroll.State, error) {
	askMissing(f)
	root, err := enroll.Load(*f.dir)
	if err != nil {
		return nil, err
	}
	if _, enabled, err := root.Profiles(); err != nil {
		return nil, err
	} else if enabled {
		if *f.token != "" {
			return nil, errors.New("--token is unavailable in credential profile mode")
		}
		if err := restrictSetupStateDir(*f.dir); err != nil {
			return nil, err
		}
		// The service owns profile selection and enrollment. In particular
		// an MSI upgrade must not re-enroll the unspecialized root state.
		return openState(f)
	}
	// Setup has an admin present, so it is the one place trust that no
	// longer verifies the server is settled again. The service never does
	// this by itself: openState stays as it was.
	st, err := settleTrust(f, out)
	if err != nil {
		return nil, err
	}
	if err := restrictSetupStateDir(*f.dir); err != nil {
		return nil, err
	}
	if len(st.Cert) > 0 {
		out.say(fmt.Sprintf("already enrolled as host %d", st.Config.HostID))
		return st, nil
	}
	if *f.token != "" {
		st.Config.PendingToken = *f.token
		if err := st.SaveConfig(); err != nil {
			return nil, err
		}
	}
	client, err := st.Client()
	if err != nil {
		return nil, err
	}
	if runtime.GOOS == "windows" {
		directoryOn, _, err = prepareDirectoryIdentity(context.Background(), st, client, out)
		if err != nil {
			return nil, err
		}
	}
	req, err := enrollRequest(st, st.Config.PendingToken, out)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	resp, err := enrollLoop(ctx, st, client, req, true, out)
	cancel()
	switch {
	case err != nil:
		out.say("the server did not answer; the service will keep trying")
	case resp.Status == enroll.StatusPending:
		out.say("the service will keep asking until an admin approves this host in Host Management")
	}
	return st, nil
}
