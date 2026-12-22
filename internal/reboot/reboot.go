// Package reboot is the reboot coordinator (design 0001 section 6): the
// only thing in the agent that reboots. Providers and the task poll ask
// for one by recording a reason; the coordinator decides when, from who
// is logged in and the policy the server sent, and it is the one place
// that policy is applied.
package reboot

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/FOGProject/fog-agent/internal/winpe"
)

// SourceTask is the reason source for a FOG task waiting to boot the
// machine into imaging. Every other source is a capability name.
const SourceTask = "task"

// SourceDirectoryRejoin is the reason source for the restart a directory
// rejoin needs to finish.
const SourceDirectoryRejoin = "directory-rejoin"

// Modes: what the machine does when the coordinator acts.
const (
	ModeReboot   = "reboot"
	ModeShutdown = "shutdown"
)

// Reason is one outstanding request for a reboot. Force is the policy the
// server attached to it: for a task, FOG_TASK_FORCE_REBOOT; for a
// capability, the host's "Enforce Hostname | AD Join Reboots" flag. Both
// mean "even if someone is logged in".
type Reason struct {
	Source string    `json:"source"`
	Detail string    `json:"detail"`
	Force  bool      `json:"force"`
	Since  time.Time `json:"since"`
	// TaskID is set on a task reason: the FOG task the reboot is for.
	TaskID int `json:"task_id,omitempty"`
	// Mode is ModeReboot (the default, when empty) or ModeShutdown.
	Mode string `json:"mode,omitempty"`
}

// Task is the desired-state block for a waiting FOG task.
type Task struct {
	ID    int    `json:"id"`
	Type  string `json:"type"`
	Force bool   `json:"force"`
	// WinPE is the media of a WIM task that may boot from the local disk
	// (design 0022). A Partclone task and an older server send none.
	WinPE *winpe.Block `json:"winpe,omitempty"`
}

// Policy is the desired-state block that applies to every reboot.
type Policy struct {
	// Grace is FOG_GRACE_TIMEOUT: seconds of warning a logged-in user
	// gets before a forced reboot. Nobody logged in means no delay.
	Grace int `json:"grace"`
}

// Decision is what the coordinator concluded for this poll.
type Decision struct {
	Reboot bool
	// Mode is what to do: a reboot unless every reason asked for a
	// shutdown. A reboot satisfies a shutdown request's "power cycle" but
	// a shutdown leaves a machine that needed to come back (an imaging
	// task, a rename) sitting off, so reboot wins a mix.
	Mode string
	// Delay is the countdown to give users, zero when nobody is there.
	Delay time.Duration
	Why   string
}

// Decide applies the policy: a reason may reboot the machine now if nobody
// is logged in, or if it is forced. One qualifying reason is enough; the
// reboot satisfies all of them. Nothing here touches the OS.
func Decide(reasons []Reason, loggedIn int, p Policy) Decision {
	if len(reasons) == 0 {
		return Decision{}
	}
	details := make([]string, 0, len(reasons))
	allowed := false
	mode := ModeShutdown
	for _, r := range reasons {
		details = append(details, r.Source+": "+r.Detail)
		if loggedIn == 0 || r.Force {
			allowed = true
		}
		if r.Mode != ModeShutdown {
			mode = ModeReboot
		}
	}
	sort.Strings(details)
	why := strings.Join(details, "; ")
	if !allowed {
		return Decision{Why: fmt.Sprintf("waiting for %d logged-in user(s) to leave (%s)", loggedIn, why)}
	}
	d := Decision{Reboot: true, Mode: mode, Why: why}
	if loggedIn > 0 {
		d.Delay = time.Duration(p.Grace) * time.Second
		d.Why = fmt.Sprintf("%d user(s) logged in, %ds warning (%s)", loggedIn, p.Grace, why)
	}
	return d
}

// Merge records r, replacing any earlier reason from the same source: a
// source asks for one reboot, however many times it asks.
func Merge(reasons []Reason, r Reason) []Reason {
	out := Drop(reasons, r.Source)
	if r.Since.IsZero() {
		r.Since = time.Now()
	}
	return append(out, r)
}

// Drop withdraws a source's request: the task was cancelled, the
// provider no longer needs it.
func Drop(reasons []Reason, source string) []Reason {
	out := reasons[:0:0]
	for _, x := range reasons {
		if x.Source != source {
			out = append(out, x)
		}
	}
	return out
}

// loggedIn and execute are the OS-specific halves, replaced in tests.
var (
	loggedIn = osLoggedIn
	execute  = osReboot
)

// LoggedIn counts the users with a live session. Counting is deliberately
// coarse: any session, console or remote, is someone whose work a reboot
// would take away.
func LoggedIn() (int, error) {
	return loggedIn()
}

// Execute asks the OS to reboot or shut down (mode) after delay, showing
// message to whoever is logged in. It returns once the request is
// accepted; the action itself is asynchronous, so callers persist their
// state before calling this.
//
// A shutdown already in progress is success, not failure: the machine is
// going down and every reason is about to be satisfied. Reported as a
// failure, the caller would put the reasons back, and the machine would
// reboot a second time after it came up. Measured on the Windows lab host
// on 2026-10-09: a poll inside the 60-second warning asked again, got
// "A system shutdown is in progress.(1115)", and rebooted twice.
func Execute(mode string, delay time.Duration, message string) error {
	if mode == "" {
		mode = ModeReboot
	}
	if err := execute(mode, delay, message); err != nil && !errors.Is(err, ErrInProgress) {
		return err
	}
	return nil
}

// ErrInProgress is the OS saying a shutdown or reboot is already under way.
var ErrInProgress = errors.New("a shutdown is already in progress")
