package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/FOGProject/fog-agent/internal/enroll"
	"github.com/FOGProject/fog-agent/internal/provider"
	"github.com/FOGProject/fog-agent/internal/provider/directoryjoin"
	"github.com/FOGProject/fog-agent/internal/reboot"
)

var observeRejoin = directoryjoin.ObserveRejoin
var rebindDirectory = directoryjoin.Rebind
var joinDirectory = directoryjoin.JoinForPlan
var setRejoinName = directoryjoin.SetRejoinName
var renameDirectory = func(ctx context.Context, policy directoryjoin.Policy, plan directoryjoin.RejoinPlan) (uint32, error) {
	return directoryjoin.RenameForPlan(ctx, policy, plan)
}

// A failed network gate must never prevent a due local update rollback.
// Keep this boundary independent of GOOS so its ordering is testable offline.
func prepareWindowsRun(ctx context.Context, st *enroll.State, c *enroll.Client, out *sayer) (on, retry bool, err error) {
	err = beforeDirectoryNetwork(func() bool { return checkProbation(st, out) }, func() error {
		var e error
		on, retry, e = prepareDirectoryIdentity(ctx, st, c, out)
		return e
	})
	return on, retry, err
}

func beforeDirectoryNetwork(rollback func() bool, prepare func() error) error {
	if rollback() {
		return errUpdated
	}
	return prepare()
}

// directoryOn is true only on Windows when this process negotiated both
// directory features at startup and the server identity check resolved.
// Everything directory-rejoin related is skipped when it is false, and the
// agent behaves as it did before the feature.
var directoryOn bool

// directoryRetry is true when directory mode is off only because the server
// could not be asked or could not confirm the identity just now, for example
// a service that starts before the network is up. The run loop asks again
// each poll. An unsupported server does not set it: that stays off until the
// agent restarts.
var directoryRetry bool

// localCloneGuard is the clone and reimage guard as it ran before directory
// rejoin: settle the key against the live identity and say what happened.
func localCloneGuard(st *enroll.State, out *sayer) error {
	hadKey := st.Key != nil
	regen, err := st.EnsureKey(readIdentity())
	if err != nil {
		return err
	}
	switch {
	case regen && hadKey:
		out.say(msgClonedState)
	case regen:
		out.say("generated a new key for this machine's identity")
	}
	return nil
}

// msgClonedState is the one line for a clone, whether the local guard or the
// server found it. Startup, the retry path and the per-poll check all pick
// their failed-check line through identityUnconfirmed: the retry logger
// prints a repeated line once, which works only while every site picks the
// same text for the same cause.
const (
	msgClonedState         = "this state was made on another machine (a cloned or reimaged disk); generated a new key and enrolling as this machine"
	msgIdentityUnconfirmed = "directory rejoin: the server could not confirm this machine's identity; the agent asks again later. Check that the server is reachable"
	msgIdentityConflict    = "directory rejoin: this machine's MAC addresses or SMBIOS identity match more than one FOG host; the agent asks again later. Check which hosts list this machine's MACs (an image can carry a virtual adapter's MAC)"
)

// blockedReasonHints says what to check for each blocked reason the server
// sends. A reason not listed here prints as the raw reason alone.
var blockedReasonHints = map[string]string{
	"directory_membership_unknown":     "the server has no workgroup report for this PC; the next facts collection sends it",
	"directory_role_unsupported":       "this PC is not a workstation or member server",
	"directory_dc_unreachable":         "this PC cannot reach the domain controller on TCP 445; check DNS and the firewall",
	"directory_domain_mismatch":        "this PC is joined to a different domain than the host's AD Domain setting; check the AD Domain field in FOG or the domain in the image",
	"directory_secure_channel_unknown": "Test-ComputerSecureChannel gave no answer; a domain-joined image whose computer account does not exist causes this; check the image is not domain-joined, or create the account",
	"directory_observation_unknown":    "the server could not trust this PC's directory observation; update the FOG server for the exact cause",
	"directory_observation_required":   "the server has no current directory observation from this PC; the agent sends one on the next poll",
	"directory_local_operation_requires_review": "this PC keeps a record of an earlier directory operation that the server no longer tracks; " +
		"for a failed one, use \"Clear directory operation review\" on the host's Active Directory tab, or deploy the host again",
}

// blockedReasonHint returns what to check for a blocked reason, or "" when
// the reason has no hint.
func blockedReasonHint(reason string) string {
	return blockedReasonHints[reason]
}

// domainMismatch is the error for a plan whose domain does not fit this PC:
// what the server planned, and where the PC is.
func domainMismatch(operation, planned, observed string) string {
	where := "is in a workgroup"
	if observed != "" {
		where = "is in domain " + observed
	}
	// A join plan names no domain worth printing: the PC is not meant to be
	// in one yet, so the PC's own domain is the fact that matters.
	plan := "a join"
	if operation != "join" {
		plan = "a " + operation + " in domain " + planned
	}
	return "directory rejoin domain mismatch: the server planned " + plan + ", and this PC " + where +
		"; check the host's Active Directory tab in FOG"
}

// rejoinPoll runs this poll's rejoin plan and says whether the agent refused
// it. A hold on the rename and the join goes to Agent Activity as well as to
// this PC's log (fog-agent#84). obsErr is this poll's observation failure,
// or nil.
func rejoinPoll(ctx context.Context, st *enroll.State, c *enroll.Client, plan *directoryjoin.RejoinPlan, obsErr error, revision string, holds *holdReporter, out *sayer) (refused bool) {
	err := processRejoin(ctx, st, c, plan, out)
	line := rejoinHoldLine(plan, err, obsErr)
	if line != "" {
		line += foreignAttemptHint(st)
		out.say(line)
	}
	holds.observe(ctx, c, revision, line, out)
	return err != nil
}

// foreignAttemptHint names an unfinished operation that belongs to another
// host, for example one that came with an image. Neither the operator's clear
// nor a new Deploy releases it, because both need this host's ID in the file.
// It stays held: the agent cannot know what that operation did.
func foreignAttemptHint(st *enroll.State) string {
	a, err := directoryjoin.LoadAttempt(st.Dir)
	if err != nil || a == nil || a.Phase == "verified" || a.Plan.HostID == st.Config.HostID {
		return ""
	}
	return fmt.Sprintf("; the unfinished operation belongs to host %d, not to this host. If it came with an image, stop the fog-agent service, delete %s, and start the service",
		a.Plan.HostID, directoryjoin.AttemptPath(st.Dir))
}

// rejoinHoldLine says why this poll's rejoin holds the rename and the domain
// join: the agent refused the plan (err), or the server blocked it. "" means
// the rejoin holds nothing for a reason the server cannot already see.
//
// A server waiting for an observation the agent could not make gets the
// agent's reason in place of the hint. That line also goes to Agent
// Activity, so the admin sees the cause in FOG, not only on the PC.
func rejoinHoldLine(plan *directoryjoin.RejoinPlan, err, obsErr error) string {
	if err != nil {
		return "directory rejoin: " + err.Error()
	}
	if plan != nil && plan.Phase == "blocked" {
		line := "directory rejoin: blocked (" + plan.Reason + ")"
		if plan.Reason == "directory_observation_required" && obsErr != nil {
			return line + ": " + obsErr.Error()
		}
		if h := blockedReasonHint(plan.Reason); h != "" {
			line += ": " + h
		}
		return line
	}
	return ""
}

// holdReporter tells the server once when the rejoin holds the rename and the
// domain join (fog-agent#84). Without it the hold shows only in this PC's
// log, and Agent Activity shows nothing (forum 18352). A hold is reported
// only when the same line holds two polls in a row, so a block that the next
// poll clears (directory_observation_required on the first poll) is not news.
type holdReporter struct {
	seen, reported string
}

// observe takes this poll's hold line ("" for no hold) and reports it when it
// held the previous poll too and has not been reported yet.
func (h *holdReporter) observe(ctx context.Context, c *enroll.Client, revision, line string, out *sayer) {
	if line == "" {
		h.seen, h.reported = "", ""
		return
	}
	if line != h.seen {
		h.seen = line
		return
	}
	if line == h.reported {
		return
	}
	// No item, so the server writes one Agent Activity line and nothing
	// else. A directory result with an item would stamp a join attempt and
	// start the join cooldown.
	_, err := c.Result(ctx, enroll.ResultRequest{Revision: revision, Capability: "directory",
		Status: provider.StatusFailed, Detail: "rename and domain join held: " + line})
	if err != nil {
		// Not marked reported, so the next poll tries again.
		out.say("directory rejoin: could not report the hold to the server: " + err.Error())
		return
	}
	h.reported = line
}

// identityUnconfirmed picks the line for a failed identity check: a
// conflict needs the operator to fix a host record, not the network.
func identityUnconfirmed(err error) string {
	if errors.Is(err, enroll.ErrIdentityConflict) {
		return msgIdentityConflict
	}
	return msgIdentityUnconfirmed
}

// Nothing cached may act until this process has checked its live identity.
// It reports one of three outcomes: on; off because the server does not offer
// the feature (retry false); or off because the server could not be asked or
// could not place this machine just now (retry true). Off outcomes touch no
// key: the caller settles the key as the agent did before the feature.
func prepareDirectoryIdentity(ctx context.Context, st *enroll.State, c *enroll.Client, out *sayer) (on, retry bool, err error) {
	if err := c.RequireDirectoryFeatures(ctx); err != nil {
		if errors.Is(err, enroll.ErrDirectoryFeaturesUnsupported) {
			out.say("directory rejoin: this FOG server does not offer it; the agent works as before")
			return false, false, nil
		}
		if errors.Is(err, enroll.ErrDirectoryFeaturesNeedHTTPS) {
			// Nothing was sent, so "check that the server is reachable" would
			// send the admin the wrong way (forum topic 18320). No retry: the
			// address comes from config and does not change while running.
			out.say("directory rejoin: off, because the server address " + c.ServerURL +
				" is not https:// and this check runs only over HTTPS. Set the server address to https://")
			return false, false, nil
		}
		out.say("directory rejoin: could not ask the server which features it offers; the agent asks again later. Check that the server is reachable")
		return false, true, nil
	}
	live := readIdentity()
	if len(st.Cert) > 0 {
		if err := c.UseCertificate(st.Cert, st.Key); err != nil {
			return false, false, err
		}
		a, err := c.CheckIdentity(ctx, live)
		if err != nil {
			out.say(identityUnconfirmed(err))
			return false, true, nil
		}
		if a.Identity.Status == "mismatch" {
			if err = st.RotateIdentity(live); err != nil {
				return false, false, err
			}
			out.say(msgClonedState)
			return true, false, nil
		}
		if st.Config.HostID != 0 && st.Config.HostID != a.Identity.HostID {
			// The server matched this certificate and this hardware to one
			// host, so the saved ID is the stale half (fog-agent#112).
			// Nothing else corrects it: a restart read the same file, and
			// every join result went out for the wrong host and got a 404.
			out.say(fmt.Sprintf("the saved host ID %d was wrong: the server confirmed this machine and its certificate as host %d; saved that ID and will send this machine's facts again",
				st.Config.HostID, a.Identity.HostID))
			st.ForgetReported()
		}
		st.Config.HostID = a.Identity.HostID
		if err = st.RememberIdentity(live); err != nil {
			return false, false, err
		}
		if err = st.SaveConfig(); err != nil {
			return false, false, err
		}
		return true, false, nil
	}
	// Certificate loss is not permission to enroll a copied key on another
	// physical host. Settle even an existing key against its local identity.
	trust := st.Config.SystemTrust
	if _, err := st.EnsureKey(live); err != nil {
		return false, false, err
	}
	st.Config.SystemTrust = trust
	if err := st.SaveConfig(); err != nil {
		return false, false, err
	}
	return true, false, nil
}

func attachDirectoryContext(st *enroll.State, r *enroll.PollRequest) {
	if !directoryOn {
		return
	}
	live := readIdentity()
	r.Features = []string{enroll.DirectoryJoinTargetFeature, enroll.DirectoryTaskOperationsFeature, enroll.DirectoryClearedFailureFeature}
	r.DirectoryObservation = st.DirectoryObservation
	r.Identity = &live
	r.DirectoryAttempt = localDirectoryAttempt(st.Dir)
}

func localDirectoryAttempt(dir string) *enroll.DirectoryAttempt {
	summary := &enroll.DirectoryAttempt{Phase: "none"}
	marker, err := directoryjoin.LoadAttempt(dir)
	if err != nil {
		summary.Phase = "unreadable"
	} else if marker != nil {
		summary = &enroll.DirectoryAttempt{Phase: marker.Phase,
			AttemptID: marker.Plan.AttemptID, HostID: marker.Plan.HostID, Fingerprint: marker.Fingerprint}
	}
	return summary
}

func rejoinReport(ctx context.Context, st *enroll.State, c *enroll.Client, a *directoryjoin.Attempt, phase string, o directoryjoin.RejoinObservation, boot bool) error {
	secure := "unknown"
	if o.SecureChannel == "true" {
		secure = "healthy"
	}
	if o.SecureChannel == "false" {
		secure = "broken"
	}
	task := a.Plan.TaskID
	_, err := c.Result(ctx, enroll.ResultRequest{Revision: st.Config.AppliedRevision, Capability: "directory", Status: provider.StatusApplied,
		Item: &enroll.ResultItem{ID: st.Config.HostID, AttemptID: a.Plan.AttemptID, ConfigRevision: a.Plan.ConfigRevision, TaskID: &task, Status: phase, NativeStatus: a.NativeStatus, SecureChannel: secure, BootChanged: boot, CurrentName: o.CurrentName, Domain: o.Domain, Netbios: o.Netbios}})
	return err
}

func processRejoin(ctx context.Context, st *enroll.State, c *enroll.Client, p *directoryjoin.RejoinPlan, out *sayer) error {
	a, err := directoryjoin.LoadAttempt(st.Dir)
	if err != nil {
		return err
	}
	// A successful, older identity's operation is history, not authority for
	// this key. This also handles hosts already re-enrolled before this fix,
	// without requiring another identity reset. Never retire uncertainty.
	if a != nil && a.Phase == "verified" {
		fp, e := st.KeyFingerprint()
		if e != nil {
			return e
		}
		if a.Fingerprint != fp || a.Plan.HostID != st.Config.HostID {
			if e = directoryjoin.ArchiveVerifiedAttempt(st.Dir, a); e != nil {
				return e
			}
			a = nil
		}
	}
	if p == nil {
		if a != nil && a.Phase != "verified" {
			return errors.New("directory rejoin requires server confirmation")
		}
		return nil
	}
	if p.Phase == "blocked" {
		// rejoinPoll says the blocked line, with this poll's observation
		// failure when there is one.
		return nil
	}
	// Validate also rejects any plan version other than 2.
	if e := p.Validate(st.Config.HostID); e != nil {
		return fmt.Errorf("directory rejoin plan invalid: %w", e)
	}
	if p.Operation == "rename" && p.Phase == "ready" {
		if err := directoryjoin.ValidateRenamePlan(*p); err != nil {
			return err
		}
	}
	fp, err := st.KeyFingerprint()
	if err != nil {
		return err
	}
	if a != nil && a.Plan.AttemptID != p.AttemptID {
		if p.Phase != "ready" || a.Plan.HostID != st.Config.HostID {
			return errors.New("previous directory rejoin unresolved")
		}
		if a.Phase == "verified" {
			err = directoryjoin.ArchiveVerifiedAttempt(st.Dir, a)
		} else if a.Phase == "failed" {
			// A failed attempt an operator cleared on the server is kept as
			// history, and the new plan runs (forum 18363).
			if err = directoryjoin.ValidateClearedFailure(a, *p, st.Config.HostID, fp); err != nil {
				return err
			}
			if err = directoryjoin.ArchiveClearedFailure(st.Dir, a, *p, st.Config.HostID, fp); err == nil {
				out.say("directory rejoin: an operator cleared the failed attempt " + a.Plan.AttemptID + "; kept it as history and starting the new plan")
			}
		} else {
			if err = directoryjoin.ValidateReservedRetry(a, *p, st.Config.HostID, fp); err != nil {
				return err
			}
			err = directoryjoin.RemoveAttemptForRetry(st.Dir, a, *p, st.Config.HostID, fp)
		}
		if err != nil {
			return err
		}
		a = nil
	}
	if a == nil {
		if p.Phase != "ready" {
			return errors.New("directory rejoin marker absent; automatic retry refused")
		}
		o, err := observeRejoin(p.DC)
		if err != nil {
			return err
		}
		if o.Role != "workstation" && o.Role != "member_server" && !(p.Operation == "join" && o.Role == "standalone_server") {
			return errors.New("directory rejoin does not support this machine role")
		}
		if (p.Operation == "join" && o.Domain != "") || (p.Operation != "join" && !strings.EqualFold(o.Domain, p.Domain)) {
			// Name the plan and the PC, so the log says which side is wrong
			// (forum 18352: a workgroup PC got a plan for a domain member).
			return errors.New(domainMismatch(p.Operation, p.Domain, o.Domain))
		}
		if !strings.EqualFold(o.CurrentName, p.ExpectedCurrent) || !strings.EqualFold(o.PendingName, p.ExpectedPending) {
			return errors.New("directory operation names changed before reservation")
		}
		if p.Operation != "rename" && !strings.EqualFold(o.PendingName, p.Name) {
			if !strings.EqualFold(o.PendingName, o.CurrentName) {
				return errors.New("directory rejoin conflicts with another pending rename")
			}
		}
		a = &directoryjoin.Attempt{Version: 2, Fingerprint: fp, Plan: *p, Phase: "reserved", BeforeBoot: o.Boot}
		// The clear belongs to the poll answer, not to the new attempt. An
		// older agent could not read a marker that stored it.
		a.Plan.ClearedAttempt = ""
		if err = directoryjoin.ReserveAttempt(st.Dir, a); err != nil {
			return err
		}
		policy, err := c.StartRejoin(ctx, *p)
		if err != nil {
			a.Phase = "unknown"
			_ = directoryjoin.SaveAttempt(st.Dir, a)
			return err
		}
		defer policy.Password.Zero()
		a.Phase = "may_have_run"
		if err = directoryjoin.SaveAttempt(st.Dir, a); err != nil {
			return err
		}
		// A pending-name update is already an OS mutation. Reserve and claim
		// first, then persist the uncertainty latch before either native call.
		if p.Operation != "rename" && !strings.EqualFold(o.PendingName, p.Name) {
			if err = setRejoinName(p.Name); err == nil {
				o, err = observeRejoin(p.DC)
				if err == nil && !strings.EqualFold(o.PendingName, p.Name) {
					err = errors.New("directory rejoin pending name mismatch")
				}
			}
			if err != nil {
				a.Phase = "unknown"
				if e := directoryjoin.SaveAttempt(st.Dir, a); e != nil {
					return e
				}
				_ = rejoinReport(ctx, st, c, a, "unknown", o, false)
				return errors.New("directory name mutation outcome requires review; automatic replay stopped")
			}
		}
		var code uint32
		var callErr error
		if p.Operation == "rename" {
			code, callErr = renameDirectory(ctx, *policy, *p)
		} else if p.Operation == "join" {
			code, callErr = joinDirectory(ctx, *policy, *p)
		} else {
			code, callErr = rebindDirectory(ctx, *policy, *p)
		}
		if callErr != nil {
			a.Phase = "unknown"
			if e := directoryjoin.SaveAttempt(st.Dir, a); e != nil {
				return e
			}
			_ = rejoinReport(ctx, st, c, a, "unknown", o, false)
			return errors.New("directory rejoin outcome unknown; manual review required")
		}
		a.NativeStatus = &code
		if code != 0 {
			a.Phase = "failed"
			out.say(fmt.Sprintf("directory rejoin: failed: %s (native 0x%08x)", p.FailureText(code, policy.OU), code))
			if err = directoryjoin.SaveAttempt(st.Dir, a); err != nil {
				return err
			}
			return rejoinReport(ctx, st, c, a, "failed", o, false)
		}
		a.Phase = "awaiting_reboot"
		out.say("directory rejoin: native success; Windows restart and verification pending")
		if err = directoryjoin.SaveAttempt(st.Dir, a); err != nil {
			return err
		}
		st.Config.PendingReboot = reboot.Merge(st.Config.PendingReboot, reboot.Reason{Source: reboot.SourceDirectoryRejoin, Detail: "directory rejoin needs a Windows restart", Force: policy.Reboot, Mode: reboot.ModeReboot})
		st.Config.FactsChecked = time.Time{}
		if err = st.SaveConfig(); err != nil {
			return err
		}
	}
	if a.Fingerprint != fp || a.Plan.HostID != st.Config.HostID {
		return errors.New("directory rejoin marker belongs to another identity")
	}
	switch a.Phase {
	case "reserved", "may_have_run", "unknown":
		_ = rejoinReport(ctx, st, c, a, "unknown", directoryjoin.RejoinObservation{}, false)
		return errors.New("directory rejoin outcome unknown; automatic replay stopped")
	case "failed":
		return rejoinReport(ctx, st, c, a, "failed", directoryjoin.RejoinObservation{}, false)
	case "verified":
		return st.SaveConfig()
	case "awaiting_reboot":
		o, err := observeRejoin(a.Plan.DC)
		if err != nil {
			return err
		}
		// Recover a lost pending-result acknowledgement before confirming the boot.
		if p.Phase != "verified" {
			if err = rejoinReport(ctx, st, c, a, "awaiting_reboot", o, false); err != nil {
				return err
			}
		}
		if directoryjoin.NewBoot(a.BeforeBoot, o.Boot) {
			if o.SecureChannel != "true" || !strings.EqualFold(o.CurrentName, a.Plan.Name) || !strings.EqualFold(o.PendingName, a.Plan.Name) || (!strings.EqualFold(o.Domain, a.Plan.Domain) && !strings.EqualFold(o.Netbios, a.Plan.Domain)) || (o.Role != "workstation" && o.Role != "member_server") {
				return errors.New("directory rejoin verification not healthy; read-only recheck pending")
			}
			if err = rejoinReport(ctx, st, c, a, "verified", o, true); err != nil {
				return err
			}
			a.Phase = "verified"
			out.say("directory rejoin: verified after Windows restart")
			if err = directoryjoin.SaveAttempt(st.Dir, a); err != nil {
				return err
			}
			st.Config.FactsChecked = time.Time{}
			st.Config.PendingReboot = reboot.Drop(st.Config.PendingReboot, reboot.SourceDirectoryRejoin)
			return st.SaveConfig()
		}
		if !a.RebootRequested && len(st.Config.PendingReboot) == 0 {
			return errors.New("directory rejoin restart not recorded; manual restart required")
		}
	}
	return nil
}
