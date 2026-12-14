// Package software is the software capability (design 0003): a desired set
// of packages the host is converged toward through a package manager,
// with detection done by the manager's own installed list. Chocolatey is
// the first Backend, then flatpak, snap and winget; the convergence logic
// knows nothing about any of them. The snapin backend (design 0020) has no
// installed list: each entry carries its own detection rule (Detector).
package software

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/FOGProject/fog-agent/internal/procs"
)

// Entry is one package the server wants held in a state on this host.
type Entry struct {
	ID      int    `json:"id"`
	Backend string `json:"backend"`
	Package string `json:"package"`
	// Version is "" for any version, "latest" to track the source, or an
	// exact version to pin.
	Version string `json:"version"`
	// State is present or absent.
	State   string `json:"state"`
	Source  string `json:"source"`
	Args    string `json:"args"`
	Timeout int    `json:"timeout"`
	// StopSnapins: when this entry does not succeed, the host's snapin queue
	// waits. An older server omits it, which reads false.
	StopSnapins bool `json:"stop_snapins"`
	// Cache is set only on a winget entry whose installer the FOG server
	// caches (fogproject#2236). An older server omits it, and the entry
	// installs from its source as before.
	Cache *Cache `json:"cache,omitempty"`
	// Snapin is set only on a snapin entry (design 0020): its detection
	// rule, its revision and the snapins that install and remove it. An
	// older server omits it.
	Snapin *SnapinSpec `json:"snapin,omitempty"`
}

// Cache is the FOG server's cached copy of a winget entry. A non-empty
// Manifest means install from it. Message never blocks an install: with a
// Manifest it is a warning (the server could not check for a newer
// version), and without one it is why the entry cannot run yet.
type Cache struct {
	Manifest string `json:"manifest"`
	Message  string `json:"message,omitempty"`
}

// Policy is the software block of the desired state.
type Policy struct {
	// DriftInterval is how often, in seconds, the host re-checks the set
	// without the revision having moved.
	DriftInterval int `json:"drift_interval"`
	// Bootstrap is what to do when the backend is missing.
	Bootstrap Bootstrap `json:"bootstrap"`
	Entries   []Entry   `json:"entries"`
	// Manage is the level: "exclusive" also removes every package a backend
	// lists that is neither assigned nor protected. Anything else, an older
	// server's missing field included, means assigned only.
	Manage string `json:"manage,omitempty"`
	// Retain lists the packages of disabled entries. An exclusive host keeps
	// them instead of removing them. An older server omits it.
	Retain []RetainItem `json:"retain,omitempty"`
}

// RetainItem names a package an exclusive host must keep although no
// enabled entry assigns it, the package of a disabled entry.
type RetainItem struct {
	Backend string `json:"backend"`
	Package string `json:"package"`
}

// The levels the server sends in Policy.Manage.
const (
	ManageAssigned  = "assigned"
	ManageExclusive = "exclusive"
)

// ExclusiveTimeout is the timeout, in seconds, of an exclusive removal. It
// matches the server's default entry timeout (swTimeout 900), since a
// removal has no entry of its own to carry one.
const ExclusiveTimeout = 900

// stateRetained marks an Entry built from a retain item. It is internal: it
// never comes from the server and is not a state a backend is asked to hold.
const stateRetained = "retain"

// BackendNames is every backend name the software inventory reports and a
// backend-less exclusive pass visits, in that order. BackendFor resolves
// each one. winget is not listed: its inventory source is a separate
// change, and exclusive removal never runs for it (Winget.Keep).
func BackendNames() []string {
	return []string{"choco", "flatpak", "snap"}
}

// The version policies and states the server sends.
const (
	VersionLatest = "latest"
	StatePresent  = "present"
	StateAbsent   = "absent"
)

// What the agent reports for one entry. The four action statuses carry
// the backend's exit code and the server reads it against the entry's
// return-code table; converged means nothing needed doing.
const (
	StatusConverged = "converged"
	StatusInstalled = "installed"
	StatusUpgraded  = "upgraded"
	StatusRemoved   = "removed"
	StatusTimeout   = "timeout"
	StatusCannotRun = "cannot_run"
)

// MaxDetails is how much of the backend's output tail is reported.
const MaxDetails = 4096

// Action is what convergence decided for one entry.
type Action int

// The actions.
const (
	None Action = iota
	Install
	Upgrade
	Uninstall
)

func (a Action) String() string {
	switch a {
	case Install:
		return "install"
	case Upgrade:
		return "upgrade"
	case Uninstall:
		return "uninstall"
	}
	return "none"
}

// Result is what a backend action came back with.
type Result struct {
	Status   string
	ExitCode int
	Details  string
}

// Backend is a package manager.
type Backend interface {
	// Available says whether the manager can be run here at all; the
	// detail names what is missing when it cannot.
	Available() (bool, string)
	// Installed maps package id to installed version.
	Installed(ctx context.Context) (map[string]string, error)
	Install(ctx context.Context, e Entry) Result
	Upgrade(ctx context.Context, e Entry) Result
	Uninstall(ctx context.Context, e Entry) Result
}

// Decide is the convergence rule for one entry against what is installed.
// It is pure so every row of the rule is a test case.
func Decide(e Entry, installed map[string]string) (Action, string) {
	have, present := installed[strings.ToLower(e.Package)]
	if e.State == StateAbsent {
		if present {
			return Uninstall, fmt.Sprintf("%s %s is installed and should not be", e.Package, have)
		}
		return None, e.Package + " is absent"
	}
	if !present {
		if e.Version != "" && e.Version != VersionLatest {
			return Install, fmt.Sprintf("%s is not installed; want %s", e.Package, e.Version)
		}
		return Install, e.Package + " is not installed"
	}
	switch e.Version {
	case "":
		return None, fmt.Sprintf("%s %s is installed", e.Package, have)
	case VersionLatest:
		return Upgrade, fmt.Sprintf("%s %s is installed; tracking latest", e.Package, have)
	}
	if sameVersion(have, e.Version) {
		return None, fmt.Sprintf("%s %s is installed as pinned", e.Package, have)
	}
	return Install, fmt.Sprintf("%s %s is installed; pinned to %s", e.Package, have, e.Version)
}

// sameVersion compares two versions without case and without trailing
// all-zero dot segments. winget export reports the ARP version padded with
// zeros (26.02.00.0) where the catalog and the pin say 26.02. The remaining
// segments compare as exact strings, so 26.02 and 26.2 stay different.
func sameVersion(a, b string) bool {
	trimZeroSegments := func(v string) []string {
		segs := strings.Split(strings.ToLower(strings.TrimSpace(v)), ".")
		for len(segs) > 1 && strings.Trim(segs[len(segs)-1], "0") == "" {
			segs = segs[:len(segs)-1]
		}
		return segs
	}
	return slices.Equal(trimZeroSegments(a), trimZeroSegments(b))
}

// Report is one entry's result, ready to post.
type Report struct {
	Entry            Entry
	Action           Action
	Status           string
	InstalledVersion string
	ExitCode         int
	Details          string
	// before is the version installed when the run started.
	before string
	// reapply marks an Upgrade that Reapplier asked for: a revision re-run,
	// reported as upgraded even when the version did not move.
	reapply bool
}

// Converge runs the set in order against one backend and returns a report
// per entry. One installed-list call before, one after when anything
// ran, so every report carries the version the host actually ended with.
// retained is the packages of disabled entries (RetainedEntries). An
// uninstall never removes them as orphans.
func Converge(ctx context.Context, b Backend, entries []Entry, retained ...Entry) []Report {
	reports := make([]Report, 0, len(entries))
	if ok, why := b.Available(); !ok {
		for _, e := range entries {
			reports = append(reports, Report{Entry: e, Status: StatusCannotRun, Details: why})
		}
		return reports
	}
	// refused[i] is why entries[i] cannot run, found before any action.
	// checked is the entries the installed map covers.
	refused := make([]string, len(entries))
	var installed map[string]string
	checked := entries
	if d, ok := b.(Detector); ok {
		installed, checked = detectEntries(ctx, b, d, entries, refused)
	} else {
		var err error
		if installed, err = b.Installed(ctx); err != nil {
			for _, e := range entries {
				reports = append(reports, Report{Entry: e, Status: StatusCannotRun, Details: "installed list: " + err.Error()})
			}
			return reports
		}
	}
	acted := false
	for i, e := range entries {
		if refused[i] != "" {
			reports = append(reports, Report{Entry: e, Status: StatusCannotRun, Details: refused[i]})
			continue
		}
		key := strings.ToLower(e.Package)
		action, why := Decide(e, installed)
		reapply := false
		if have, present := installed[key]; action == None && e.State == StatePresent && present {
			// The package is there as asked, but the backend can still
			// want it run again: a snapin whose revision moved.
			if ra, ok := b.(Reapplier); ok && ra.Reapply(e) {
				action, reapply = Upgrade, true
				why = fmt.Sprintf("%s %s is installed; its revision moved, so it runs again", e.Package, have)
			}
		}
		r := Report{Entry: e, Action: action, Status: StatusConverged, Details: why, before: installed[key], reapply: reapply}
		switch action {
		case Install:
			r.Status, r.ExitCode, r.Details = fill(StatusInstalled, b.Install(ctx, e))
		case Upgrade:
			r.Status, r.ExitCode, r.Details = fill(StatusUpgraded, b.Upgrade(ctx, e))
		case Uninstall:
			r.Status, r.ExitCode, r.Details = fill(StatusRemoved, uninstallWithOrphans(ctx, b, e, append(entries[:len(entries):len(entries)], retained...)))
		}
		if action != None {
			acted = true
		}
		reports = append(reports, r)
	}
	if acted {
		// Re-read rather than trust the exit code: the version the host
		// has now is the report's point.
		// Wait only on a list that read: an old list still holds every
		// package the pass removed.
		if after, err := readInstalled(ctx, b, checked, installed); err == nil {
			installed = waitForRemovals(ctx, b, checked, reports, after)
		}
	}
	for i := range reports {
		r := &reports[i]
		r.InstalledVersion = installed[strings.ToLower(r.Entry.Package)]
		// An upgrade that found nothing newer changed nothing: report
		// it as converged, the truth, not as an upgrade. The exit code
		// still travels so a non-zero one is classified as usual. A
		// revision re-run is an upgrade whatever the version says.
		if r.Action == Upgrade && !r.reapply && r.Status == StatusUpgraded && r.ExitCode == 0 && r.InstalledVersion == r.before {
			r.Status = StatusConverged
			r.Details = fmt.Sprintf("%s %s is the latest available\n%s", r.Entry.Package, r.before, r.Details)
		}
	}
	return reports
}

// Detector is the optional half of a Backend with no installed list, whose
// entries each say how to find their own package (design 0020). Converge
// and waitForRemovals call Detect per entry in place of Installed.
type Detector interface {
	// Detect says whether e's package is on this host, and its version
	// ("" when the rule has none). An error means the state is unknown.
	Detect(ctx context.Context, e Entry) (present bool, version string, err error)
}

// Reapplier is the optional half of a Backend that can ask for a present,
// converged entry to run again. Converge asks it only for an entry whose
// State is present, whose package is installed, and for which Decide chose
// no action. True turns the action into Upgrade.
type Reapplier interface {
	Reapply(e Entry) bool
}

// wirer is a backend whose fields the caller must fill before it can run
// (SnapinBackend).
type wirer interface{ Wired() bool }

// detectEntries builds the installed map for a Detector backend, keyed as
// Decide expects. The snapin backend is the only Detector, so the refusal
// texts name it.
//
// Each entry passes these checks in order, and the first
// that fails is written to refused and skips the rest: a duplicate package,
// version latest, a backend that is not wired, then Detect. It returns the
// map and the entries Detect read.
func detectEntries(ctx context.Context, b Backend, d Detector, entries []Entry, refused []string) (map[string]string, []Entry) {
	installed := map[string]string{}
	var checked []Entry
	seen := map[string]bool{}
	w, wirable := b.(wirer)
	for i, e := range entries {
		key := strings.ToLower(e.Package)
		switch {
		case seen[key]:
			// Both entries would share one key in the map. The server
			// refuses a duplicate; this covers old or hand-edited rows.
			refused[i] = "duplicate package id " + e.Package
		case e.Version == VersionLatest:
			refused[i] = msgSnapinLatest
		case wirable && !w.Wired():
			refused[i] = msgSnapinNotWired
		}
		seen[key] = true
		if refused[i] != "" {
			continue
		}
		present, version, err := d.Detect(ctx, e)
		if err != nil {
			refused[i] = err.Error()
			continue
		}
		checked = append(checked, e)
		if present {
			installed[key] = version
		}
	}
	return installed, checked
}

// readInstalled is the installed list after actions ran: the backend's own
// list, or for a Detector each entry's Detect. A Detect that fails now keeps
// the entry's value from prev, so an uninstall is never believed on an
// error: the package stays listed until a read says it is gone.
func readInstalled(ctx context.Context, b Backend, entries []Entry, prev map[string]string) (map[string]string, error) {
	d, ok := b.(Detector)
	if !ok {
		return b.Installed(ctx)
	}
	out := map[string]string{}
	for _, e := range entries {
		key := strings.ToLower(e.Package)
		present, version, err := d.Detect(ctx, e)
		if err != nil {
			if v, there := prev[key]; there {
				out[key] = v
			}
			continue
		}
		if present {
			out[key] = version
		}
	}
	return out, nil
}

// removalPoll is how often waitForRemovals reads the installed list again.
// A variable so the tests do not wait.
var removalPoll = 10 * time.Second

// MaxRemovalWait caps the wait for a package that an uninstall left listed.
// The whole software pass waits, and the snapins after it. A slower
// uninstaller gets one false timeout, and the next pass reports converged.
const MaxRemovalWait = 300

// waitForRemovals handles an uninstall that exited 0 while the package is
// still installed. Some uninstallers start a copy of themselves and exit at
// once. WinGet runs Steam's uninstall.exe without /S. The copy waits for a
// click that a service cannot give, and WinGet reports success (forum
// 18351). So the list is read again until the package goes or the limit
// passes. The limit is the entry's timeout, at most MaxRemovalWait seconds,
// counted from the end of the pass's actions. A package still listed is a
// timeout, which the server counts as a failure. A cancelled context ends
// the wait the same way. It returns the last list read. entries are what
// readInstalled reads for a Detector backend: a snapin uninstall that exits 0
// while its rule still detects the package times out the same way.
func waitForRemovals(ctx context.Context, b Backend, entries []Entry, reports []Report, installed map[string]string) map[string]string {
	start := time.Now()
	var waiting []*Report
	for i := range reports {
		r := &reports[i]
		if r.Action == Uninstall && r.Status == StatusRemoved && r.ExitCode == 0 {
			waiting = append(waiting, r)
		}
	}
	for {
		// Keep only the reports whose package is still listed and whose
		// limit has not passed. The rest of them become timeouts.
		still := waiting[:0]
		for _, r := range waiting {
			if _, there := installed[strings.ToLower(r.Entry.Package)]; !there {
				continue
			}
			limit := min(r.Entry.Timeout, MaxRemovalWait)
			if limit <= 0 {
				limit = MaxRemovalWait
			}
			if ctx.Err() != nil || time.Since(start) >= time.Duration(limit)*time.Second {
				r.Status = StatusTimeout
				waited := int(time.Since(start).Seconds())
				r.Details = procs.Clip(fmt.Sprintf("The uninstaller exited 0, but %s is still installed after %ds. "+
					"It can wait for a click that the service cannot give. Check the machine for a stuck uninstaller. "+
					"Then uninstall the package with a snapin that uses its silent switch.\n%s", r.Entry.Package, waited, r.Details), MaxDetails)
				continue
			}
			still = append(still, r)
		}
		waiting = still
		if len(waiting) == 0 {
			return installed
		}
		select {
		case <-ctx.Done():
		case <-time.After(removalPoll):
		}
		if ctx.Err() == nil {
			if after, err := readInstalled(ctx, b, entries, installed); err == nil {
				installed = after
			}
		}
	}
}

// Keeper is the optional half of a Backend that knows which installed
// packages are plumbing the backend or an assigned package needs (a
// runtime, a base, a dependency). A backend without it protects nothing
// beyond the assigned entries.
type Keeper interface {
	// Keep returns the lowercase ids that exclusive removal must never
	// touch. order, which may be nil, is the preferred removal order for
	// ids. An error means the protected set is unknown, and nothing is
	// removed.
	Keep(ctx context.Context, assigned []Entry, installed map[string]string) (keep map[string]bool, order []string, err error)
}

// Orphaner is the optional half of a Backend whose packages install other
// packages. A Chocolatey meta package such as putty only installs
// putty.portable, and that package holds the program (forum 18351).
type Orphaner interface {
	// Orphans returns, in removal order, the packages that id depends on
	// and that nothing else needs: no other installed package, no entry,
	// and no plumbing the backend keeps. Call it before id is removed. An
	// error means the set is unknown.
	Orphans(ctx context.Context, id string, entries []Entry, installed map[string]string) ([]string, error)
}

// uninstallWithOrphans removes the entry's package, then the orphans its
// removal leaves. Each orphan removal adds one line to the details. The
// result is the first failure, else the entry's own. A failed orphan counts:
// the program can still be installed, so success would be a false report.
// When the orphans are unknown, nothing is removed and the entry cannot
// run. The meta package stays, so the next pass tries again.
func uninstallWithOrphans(ctx context.Context, b Backend, e Entry, entries []Entry) Result {
	o, ok := b.(Orphaner)
	if !ok {
		return b.Uninstall(ctx, e)
	}
	// Read the list again: an earlier entry in this pass can have changed it.
	installed, err := b.Installed(ctx)
	if err != nil {
		return Result{Status: StatusCannotRun, Details: "not uninstalled: installed list: " + err.Error()}
	}
	if _, there := installed[strings.ToLower(e.Package)]; !there {
		// An earlier entry in this pass removed it with its own orphans.
		return Result{Details: e.Package + " was already removed in this pass"}
	}
	// Read the dependencies now: the uninstall deletes what they are read from.
	orphans, err := o.Orphans(ctx, strings.ToLower(e.Package), entries, installed)
	if err != nil {
		return Result{Status: StatusCannotRun, Details: "not uninstalled: the packages it installed are unknown: " + err.Error() + "; reinstall the package named there"}
	}
	r := b.Uninstall(ctx, e)
	if r.Status != "" || r.ExitCode != 0 {
		return r
	}
	for _, id := range orphans {
		u := b.Uninstall(ctx, Entry{Backend: e.Backend, Package: id, State: StateAbsent, Timeout: e.Timeout})
		_, code, detail := fill(StatusRemoved, u)
		r.Details += fmt.Sprintf("\ndependency %s: exit %d (%s)", id, code, firstLine(strings.TrimSpace(detail)))
		if r.Status == "" && r.ExitCode == 0 && (u.Status != "" || u.ExitCode != 0) {
			r.Status, r.ExitCode = u.Status, u.ExitCode
		}
	}
	r.Details = procs.Clip(r.Details, MaxDetails)
	return r
}

// Unwanted returns the installed ids exclusive removal should uninstall, in
// sorted order. It is nil for every level but exclusive.
//
// An id is wanted when ANY entry for the backend names it, present or
// absent: an absent entry is still managed by its entry, which already
// removed it or is about to. A blank id is never returned: there would be
// nothing to pass to the backend, and a remove-everything bug is exactly
// the shape this must not have.
func Unwanted(manage string, entries []Entry, installed map[string]string, keep map[string]bool) []string {
	if manage != ManageExclusive {
		return nil
	}
	assigned := make(map[string]bool, len(entries))
	for _, e := range entries {
		assigned[strings.ToLower(e.Package)] = true
	}
	var out []string
	for id := range installed {
		id = strings.ToLower(strings.TrimSpace(id))
		if id == "" || assigned[id] || keep[id] {
			continue
		}
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// ConvergeExclusive is the exclusive level's removal step for one backend.
// Call it after Converge so the installed list it reads already holds what
// the assigned entries did. It returns the ids it asked the backend to
// remove. It acts only when the backend is available, the list reads, and
// the protected set is known: any doubt removes nothing. Doubt includes a
// Converge report of cannot_run for the backend (reports), and an assigned
// present entry that is still not installed after the pass: a failed install
// can leave dependencies behind that must not be mistaken for strays. A
// Detector backend skips that second check: its installed list is empty,
// so the check says nothing, and its Keeper decides. Each
// removal is logged through logf and is not reported to the server, which
// has no row for a package it never assigned.
//
// The policy supplies the level and the retain list: packages of disabled
// entries, which an exclusive host keeps rather than removes.
func ConvergeExclusive(ctx context.Context, name string, b Backend, entries []Entry, reports []Report, policy Policy, logf func(string)) []string {
	if policy.Manage != ManageExclusive {
		return nil
	}
	manage := policy.Manage
	if ok, _ := b.Available(); !ok {
		return nil
	}
	for _, r := range reports {
		if r.Status == StatusCannotRun {
			logf(fmt.Sprintf("software %s: exclusive removal skipped, %q could not run", name, r.Entry.Package))
			return nil
		}
	}
	installed, err := b.Installed(ctx)
	if err != nil {
		logf(fmt.Sprintf("software %s: exclusive removal skipped, installed list: %s", name, err))
		return nil
	}
	// A Detector backend has no installed list, so its empty one says
	// nothing about the assigned entries. Keep decides for it.
	_, detects := b.(Detector)
	for _, e := range entries {
		if e.State == StateAbsent || detects {
			continue
		}
		if _, there := installed[strings.ToLower(e.Package)]; !there {
			logf(fmt.Sprintf("software %s: exclusive removal skipped, assigned %q is not installed", name, e.Package))
			return nil
		}
	}
	// A retained package is managed like an assigned one for protection
	// (Unwanted skips it, Keep follows its dependencies), but it is not an
	// entry the pass above had to install.
	entries = append(append([]Entry(nil), entries...), RetainedEntries(name, policy)...)
	var keep map[string]bool
	var order []string
	if k, ok := b.(Keeper); ok {
		keep, order, err = k.Keep(ctx, entries, installed)
		if err != nil {
			logf(fmt.Sprintf("software %s: exclusive removal skipped, protected set unknown: %s", name, err))
			return nil
		}
	}
	unwanted := Unwanted(manage, entries, installed, keep)
	var removed []string
	for _, id := range orderRemovals(unwanted, order) {
		r := b.Uninstall(ctx, Entry{Backend: name, Package: id, State: StateAbsent, Timeout: ExclusiveTimeout})
		_, code, detail := fill(StatusRemoved, r)
		logf(fmt.Sprintf("software %s: exclusive removal of %q, exit %d (%s)", name, id, code, firstLine(detail)))
		removed = append(removed, id)
	}
	return removed
}

// RetainedEntries turns the policy's retain items for backend name into
// entries. Exclusive removal and orphan removal both treat them as managed.
func RetainedEntries(name string, policy Policy) []Entry {
	var out []Entry
	for _, r := range policy.Retain {
		if strings.EqualFold(r.Backend, name) {
			out = append(out, Entry{Backend: name, Package: r.Package, State: stateRetained})
		}
	}
	return out
}

// orderRemovals puts ids in the preferred order: those named in order first,
// in that order, then the rest as given. An id in order that is not in ids
// is ignored, so a preference can never add a removal.
func orderRemovals(ids, order []string) []string {
	want := make(map[string]bool, len(ids))
	for _, id := range ids {
		want[id] = true
	}
	out := make([]string, 0, len(ids))
	for _, id := range order {
		if want[id] {
			out = append(out, id)
			delete(want, id)
		}
	}
	for _, id := range ids {
		if want[id] {
			out = append(out, id)
		}
	}
	return out
}

// IsPinned says whether the entry asks for an exact version.
func IsPinned(e Entry) bool {
	return e.Version != "" && e.Version != VersionLatest
}

// refusePin is what a backend that cannot hold an exact version answers to
// a pinned Install. The server refuses the pin at save; this covers old data.
func refusePin(name string, e Entry) Result {
	return Result{
		Status:  StatusCannotRun,
		Details: fmt.Sprintf("%s cannot hold an exact version (%s); set the version policy to any or latest", name, e.Version),
	}
}

// BackendFor returns the backend the server named, or nil when this agent
// has no such backend.
func BackendFor(name string) Backend {
	switch name {
	case "choco":
		return &Choco{}
	case "flatpak":
		return &Flatpak{}
	case "snap":
		return &Snap{}
	case "winget":
		return &Winget{}
	case BackendSnapin:
		// Not in BackendNames: it has no installed list for a backend-less
		// exclusive pass. runSoftware fills its fields.
		return &SnapinBackend{}
	}
	return nil
}

// Group splits the entries by backend. The names come back in order of
// first appearance, and each group keeps the entries' own order.
func Group(entries []Entry) (names []string, groups map[string][]Entry) {
	groups = map[string][]Entry{}
	for _, e := range entries {
		if _, seen := groups[e.Backend]; !seen {
			names = append(names, e.Backend)
		}
		groups[e.Backend] = append(groups[e.Backend], e)
	}
	return names, groups
}

// fill is an action's status unless the backend never ran it.
func fill(status string, r Result) (string, int, string) {
	if r.Status != "" {
		status = r.Status
	}
	return status, r.ExitCode, r.Details
}
