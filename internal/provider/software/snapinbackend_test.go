package software

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/FOGProject/fog-agent/internal/provider/snapin"
)

// snapinRig is a real SnapinBackend whose Fetch serves a real zip pack. The
// pack's scripts write and delete a marker file, and the entry's script rule
// detects the marker, so Converge runs end to end with /bin/sh.
type snapinRig struct {
	b       *SnapinBackend
	marker  string
	ran     string // a file the detection script touches each time it runs
	pack    []byte
	sum     string
	fetched []int
}

// The scripts in the pack. Each takes the marker path as $1.
var rigPack = map[string]string{
	"install.sh":   "printf '1.0\\n' > \"$1\"\n",
	"uninstall.sh": "rm -f \"$1\"\n",
	"noop.sh":      "exit 0\n",
	"fail.sh":      "exit 3\n",
}

func newSnapinRig(t *testing.T) *snapinRig {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the rig's scripts are /bin/sh")
	}
	dir := t.TempDir()
	r := &snapinRig{marker: filepath.Join(dir, "marker"), ran: filepath.Join(dir, "detected")}
	r.pack, r.sum = zipPack(t, rigPack)
	r.b = &SnapinBackend{
		Fetch: func(_ context.Context, id int, w io.Writer) error {
			r.fetched = append(r.fetched, id)
			_, err := w.Write(r.pack)
			return err
		},
		WorkDir:   filepath.Join(dir, "work"),
		Revisions: map[string]int{},
	}
	return r
}

// zipPack builds a zip of files and returns it with its sha512.
func zipPack(t *testing.T, files map[string]string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha512.Sum512(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

// payload is the pack run as script, with the marker as its argument.
func (r *snapinRig) payload(id int, script string) *SnapinPayload {
	return &SnapinPayload{
		ID: id, File: "acme-vpn.zip", Size: int64(len(r.pack)), SHA512: r.sum,
		RunWith: "/bin/sh", RunWithArgs: "[FOG_SNAPIN_PATH]/" + script + " " + r.marker, Pack: true,
	}
}

// entry is the issue's example entry, with a script rule on the marker.
func (r *snapinRig) entry(state string, revision int) Entry {
	rule := "touch " + r.ran + "\n[ -f " + r.marker + " ] || exit 1\ncat " + r.marker + "\n"
	return Entry{
		ID: 7, Backend: "snapin", Package: "acme-vpn", State: state, Timeout: 60,
		Snapin: &SnapinSpec{
			Revision:  revision,
			Detect:    DetectRule{Type: "script", Value: rule},
			Install:   r.payload(12, "install.sh"),
			Uninstall: r.payload(13, "uninstall.sh"),
		},
	}
}

func (r *snapinRig) install(t *testing.T) {
	t.Helper()
	if err := os.WriteFile(r.marker, []byte("1.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (r *snapinRig) converge(entries ...Entry) []Report {
	return Converge(context.Background(), r.b, entries)
}

func (r *snapinRig) detectRan() bool {
	_, err := os.Stat(r.ran)
	return err == nil
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// The issue's example: no record, the target missing. The install snapin
// runs through the stubbed fetch, and the report is installed with the
// version the rule reads afterwards.
func TestSnapinInstallsWhenNotDetected(t *testing.T) {
	r := newSnapinRig(t)
	rep := r.converge(r.entry(StatePresent, 3))[0]
	if rep.Status != StatusInstalled || rep.ExitCode != 0 || rep.InstalledVersion != "1.0" {
		t.Errorf("report %+v", rep)
	}
	if !slices.Equal(r.fetched, []int{12}) {
		t.Errorf("fetched %v, want [12]", r.fetched)
	}
	if !exists(r.marker) {
		t.Error("the install snapin did not run")
	}
}

// The program's exit code travels with the installed status.
func TestSnapinInstallReportsTheExitCode(t *testing.T) {
	r := newSnapinRig(t)
	e := r.entry(StatePresent, 3)
	e.Snapin.Install = r.payload(12, "fail.sh")
	rep := r.converge(e)[0]
	if rep.Status != StatusInstalled || rep.ExitCode != 3 {
		t.Errorf("report %+v", rep)
	}
}

// Detected, and the revision recorded: converged, nothing runs.
func TestSnapinDetectedAtItsRevisionConverges(t *testing.T) {
	r := newSnapinRig(t)
	r.install(t)
	r.b.Revisions["7"] = 3
	rep := r.converge(r.entry(StatePresent, 3))[0]
	if rep.Status != StatusConverged || rep.Action != None || rep.InstalledVersion != "1.0" {
		t.Errorf("report %+v", rep)
	}
	if len(r.fetched) != 0 {
		t.Errorf("fetched %v, want nothing", r.fetched)
	}
}

// Detected with a lower record: the install snapin runs again and reports
// upgraded, although the version did not move.
func TestSnapinLowerRevisionRunsAgainAsUpgraded(t *testing.T) {
	r := newSnapinRig(t)
	r.install(t)
	r.b.Revisions["7"] = 2
	rep := r.converge(r.entry(StatePresent, 3))[0]
	if rep.Status != StatusUpgraded || rep.Action != Upgrade || rep.InstalledVersion != "1.0" {
		t.Errorf("report %+v", rep)
	}
	if !slices.Equal(r.fetched, []int{12}) {
		t.Errorf("fetched %v, want [12]", r.fetched)
	}
}

// Detected with no record: adopted, nothing runs. runSoftware records the
// revision from the server's outcome (cmd/fog-agent).
func TestSnapinDetectedWithNoRecordIsAdopted(t *testing.T) {
	r := newSnapinRig(t)
	r.install(t)
	rep := r.converge(r.entry(StatePresent, 3))[0]
	if rep.Status != StatusConverged || len(r.fetched) != 0 {
		t.Errorf("report %+v, fetched %v", rep, r.fetched)
	}
}

// An exact version that differs from the detected one runs Install.
func TestSnapinPinnedVersionThatDiffersInstalls(t *testing.T) {
	r := newSnapinRig(t)
	r.install(t)
	r.b.Revisions["7"] = 3
	e := r.entry(StatePresent, 3)
	e.Version = "2.0"
	rep := r.converge(e)[0]
	if rep.Action != Install || rep.Status != StatusInstalled || !slices.Equal(r.fetched, []int{12}) {
		t.Errorf("report %+v, fetched %v", rep, r.fetched)
	}
}

// Absent and detected: the uninstall snapin runs, and the rule no longer
// detects the package.
func TestSnapinAbsentRunsTheUninstallSnapin(t *testing.T) {
	r := newSnapinRig(t)
	r.install(t)
	rep := r.converge(r.entry(StateAbsent, 3))[0]
	if rep.Status != StatusRemoved || rep.InstalledVersion != "" {
		t.Errorf("report %+v", rep)
	}
	if !slices.Equal(r.fetched, []int{13}) || exists(r.marker) {
		t.Errorf("fetched %v, marker left %t", r.fetched, exists(r.marker))
	}
}

// Absent and detected with no uninstall snapin: cannot_run, nothing runs.
func TestSnapinAbsentWithNoUninstallSnapin(t *testing.T) {
	r := newSnapinRig(t)
	r.install(t)
	e := r.entry(StateAbsent, 3)
	e.Snapin.Uninstall = nil
	rep := r.converge(e)[0]
	if rep.Status != StatusCannotRun || rep.Details != "this entry has no uninstall snapin" || len(r.fetched) != 0 {
		t.Errorf("report %+v, fetched %v", rep, r.fetched)
	}
}

// An install snapin the server no longer has: cannot_run.
func TestSnapinWithNoInstallSnapin(t *testing.T) {
	r := newSnapinRig(t)
	e := r.entry(StatePresent, 3)
	e.Snapin.Install = nil
	rep := r.converge(e)[0]
	if rep.Status != StatusCannotRun || rep.Details != "the install snapin no longer exists" {
		t.Errorf("report %+v", rep)
	}
}

// An uninstall that exits 0 while the rule still detects the package is a
// timeout at the limit, not removed.
func TestSnapinUninstallThatLeavesThePackageTimesOut(t *testing.T) {
	fastPoll(t)
	r := newSnapinRig(t)
	r.install(t)
	e := r.entry(StateAbsent, 3)
	e.Timeout = 1
	e.Snapin.Uninstall = r.payload(13, "noop.sh")
	rep := r.converge(e)[0]
	if rep.Status != StatusTimeout || rep.InstalledVersion != "1.0" || !strings.Contains(rep.Details, "acme-vpn is still installed after") {
		t.Errorf("report %+v", rep)
	}
}

// version latest: cannot_run, and nothing runs, detection included.
func TestSnapinLatestCannotRun(t *testing.T) {
	r := newSnapinRig(t)
	e := r.entry(StatePresent, 3)
	e.Version = VersionLatest
	rep := r.converge(e)[0]
	if rep.Status != StatusCannotRun || rep.Details != "a snapin entry cannot track latest" {
		t.Errorf("report %+v", rep)
	}
	if len(r.fetched) != 0 || r.detectRan() {
		t.Errorf("fetched %v, detection ran %t", r.fetched, r.detectRan())
	}
}

// latest is checked before the payload: an entry that is both reports latest.
func TestSnapinLatestIsCheckedBeforeTheNilPayload(t *testing.T) {
	r := newSnapinRig(t)
	rep := r.converge(Entry{ID: 7, Backend: "snapin", Package: "acme-vpn", State: StatePresent, Version: VersionLatest})[0]
	if rep.Status != StatusCannotRun || rep.Details != "a snapin entry cannot track latest" {
		t.Errorf("report %+v", rep)
	}
}

// A backend with no Fetch, or no WorkDir, is not wired, and says so before
// any detection runs.
func TestSnapinNotWired(t *testing.T) {
	for _, tc := range []struct {
		name  string
		unset func(*SnapinBackend)
	}{
		{"no fetch", func(b *SnapinBackend) { b.Fetch = nil }},
		{"no workdir", func(b *SnapinBackend) { b.WorkDir = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newSnapinRig(t)
			tc.unset(r.b)
			rep := r.converge(r.entry(StatePresent, 3))[0]
			if rep.Status != StatusCannotRun || rep.Details != "snapin backend not wired" {
				t.Errorf("report %+v", rep)
			}
			if r.detectRan() {
				t.Error("detection ran on a backend that is not wired")
			}
			// Called directly, the action refuses the same way.
			if res := r.b.Install(context.Background(), r.entry(StatePresent, 3)); res.Details != "snapin backend not wired" {
				t.Errorf("Install = %+v", res)
			}
		})
	}
}

// A nil payload reports cannot_run with its reason, and does not panic.
func TestSnapinNilPayload(t *testing.T) {
	r := newSnapinRig(t)
	e := Entry{ID: 7, Backend: "snapin", Package: "acme-vpn", State: StatePresent}
	rep := r.converge(e)[0]
	if rep.Status != StatusCannotRun || rep.Details != "the server sent no snapin payload" {
		t.Errorf("report %+v", rep)
	}
	if r.b.Reapply(e) {
		t.Error("Reapply is true for a nil payload")
	}
	if res := r.b.Install(context.Background(), e); res.Details != "the server sent no snapin payload" {
		t.Errorf("Install = %+v", res)
	}
}

// The second entry with a package reports cannot_run and skips detection;
// the first runs.
func TestSnapinDuplicatePackage(t *testing.T) {
	r := newSnapinRig(t)
	first := r.entry(StatePresent, 3)
	second := r.entry(StatePresent, 3)
	second.ID = 8
	second.Package = "ACME-VPN"
	second.Snapin.Detect.Value = "touch " + r.ran + ".second\nexit 1\n"
	reps := r.converge(first, second)
	if reps[0].Status != StatusInstalled {
		t.Errorf("first %+v", reps[0])
	}
	if reps[1].Status != StatusCannotRun || reps[1].Details != "duplicate package id ACME-VPN" {
		t.Errorf("second %+v", reps[1])
	}
	if exists(r.ran + ".second") {
		t.Error("the duplicate's rule ran")
	}
}

// A Detect error makes only that entry cannot_run; the next one runs.
func TestSnapinDetectErrorIsPerEntry(t *testing.T) {
	r := newSnapinRig(t)
	bad := r.entry(StatePresent, 3)
	bad.ID, bad.Package = 9, "other"
	bad.Snapin.Detect = DetectRule{Type: "nosuchtype", Value: "x"}
	reps := r.converge(bad, r.entry(StatePresent, 3))
	if reps[0].Status != StatusCannotRun || reps[0].Details != `unknown detection type "nosuchtype"` {
		t.Errorf("bad %+v", reps[0])
	}
	if reps[1].Status != StatusInstalled {
		t.Errorf("good %+v", reps[1])
	}
}

// Each snapin.Result maps as the design's table says.
func TestSnapinResultMapping(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   snapin.Result
		want Result
	}{
		{"not fetched", snapin.Result{Details: "fetch: 404"}, Result{Status: StatusCannotRun, Details: "download failed: fetch: 404"}},
		{"hash mismatch", snapin.Result{Fetched: true, Status: snapin.StatusHashMismatch, Details: "sha512 mismatch"}, Result{Status: StatusCannotRun, Details: "hash mismatch: sha512 mismatch"}},
		{"timeout", snapin.Result{Fetched: true, Status: snapin.StatusTimeout, Details: "timed out"}, Result{Status: StatusTimeout, Details: "timed out"}},
		{"cannot run", snapin.Result{Fetched: true, Status: snapin.StatusCannotRun, Details: "unzip: bad"}, Result{Status: StatusCannotRun, Details: "unzip: bad"}},
		{"ran", snapin.Result{Fetched: true, Status: snapin.StatusRan, ExitCode: 1641, Details: "out"}, Result{ExitCode: 1641, Details: "out"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := snapinResult(tc.in); got != tc.want {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

// The mapping through a real run: a fetch that fails and a pack whose hash
// is not the declared one.
func TestSnapinInstallFetchFailureAndHashMismatch(t *testing.T) {
	r := newSnapinRig(t)
	r.b.Fetch = func(context.Context, int, io.Writer) error { return errors.New("server said 404") }
	res := r.b.Install(context.Background(), r.entry(StatePresent, 3))
	if res.Status != StatusCannotRun || !strings.HasPrefix(res.Details, "download failed: ") {
		t.Errorf("failed fetch: %+v", res)
	}

	r = newSnapinRig(t)
	e := r.entry(StatePresent, 3)
	e.Snapin.Install.SHA512 = strings.Repeat("0", 128)
	res = r.b.Install(context.Background(), e)
	if res.Status != StatusCannotRun || !strings.HasPrefix(res.Details, "hash mismatch") || exists(r.marker) {
		t.Errorf("hash mismatch: %+v, ran %t", res, exists(r.marker))
	}
}

// Exclusive removal never removes through the snapin backend.
func TestSnapinKeepAlwaysFails(t *testing.T) {
	if _, _, err := (&SnapinBackend{}).Keep(context.Background(), nil, nil); err == nil {
		t.Error("Keep returned no error")
	}
}

// listingSnapin is a SnapinBackend whose Installed lists a package no entry
// assigns, so only Keep stands between ConvergeExclusive and an Uninstall.
type listingSnapin struct {
	*SnapinBackend
	uninstalled []string
}

func (l *listingSnapin) Installed(context.Context) (map[string]string, error) {
	return map[string]string{"stray": "1"}, nil
}

func (l *listingSnapin) Uninstall(_ context.Context, e Entry) Result {
	l.uninstalled = append(l.uninstalled, e.Package)
	return Result{}
}

func TestSnapinExclusiveRemovesNothing(t *testing.T) {
	l := &listingSnapin{SnapinBackend: &SnapinBackend{}}
	var log []string
	removed := ConvergeExclusive(context.Background(), "snapin", l, nil, nil, Policy{Manage: ManageExclusive}, func(s string) { log = append(log, s) })
	if len(removed) != 0 || len(l.uninstalled) != 0 {
		t.Errorf("removed %v, uninstalled %v", removed, l.uninstalled)
	}
	if len(log) != 1 || !strings.Contains(log[0], "protected set unknown") {
		t.Errorf("log %q, want the Keep refusal", log)
	}
}

// With an assigned, detected entry the exclusive pass stops at Keep. It must
// not log that the entry is not installed: the empty Installed list is not a
// statement about the entry.
func TestSnapinExclusiveWithAnAssignedEntry(t *testing.T) {
	r := newSnapinRig(t)
	r.install(t)
	r.b.Revisions["7"] = 3
	entries := []Entry{r.entry(StatePresent, 3)}
	reports := r.converge(entries...)
	var log []string
	removed := ConvergeExclusive(context.Background(), "snapin", r.b, entries, reports, Policy{Manage: ManageExclusive}, func(s string) { log = append(log, s) })
	if len(removed) != 0 {
		t.Errorf("removed %v", removed)
	}
	if len(log) != 1 || !strings.Contains(log[0], "protected set unknown") {
		t.Errorf("log %q, want the Keep refusal", log)
	}
}

// snapin resolves to the backend but is not one the backend-less exclusive
// pass visits.
func TestSnapinBackendForAndNames(t *testing.T) {
	if _, ok := BackendFor("snapin").(*SnapinBackend); !ok {
		t.Error("BackendFor(snapin) is not a *SnapinBackend")
	}
	if slices.Contains(BackendNames(), "snapin") {
		t.Error("BackendNames lists snapin")
	}
	if ok, _ := (&SnapinBackend{}).Available(); !ok {
		t.Error("Available is false")
	}
}

// The server's entry decodes into Snapin; an older server's omits it.
func TestSnapinEntryDecodes(t *testing.T) {
	js := `{"id": 7, "backend": "snapin", "package": "acme-vpn", "version": "", "state": "present",
	 "source": "", "args": "", "timeout": 900, "stop_snapins": false,
	 "snapin": {
	   "revision": 3,
	   "detect": {"type": "registry", "value": "HKLM\\SOFTWARE\\Acme\\VPN\\Version"},
	   "install":   {"id": 12, "file": "acme-vpn.zip", "size": 1048576, "sha512": "ab",
	                 "args": "", "run_with": "cmd.exe", "run_with_args": "/c", "pack": true},
	   "uninstall": null}}`
	var e Entry
	if err := json.Unmarshal([]byte(js), &e); err != nil {
		t.Fatal(err)
	}
	want := SnapinSpec{
		Revision: 3, Detect: DetectRule{Type: "registry", Value: `HKLM\SOFTWARE\Acme\VPN\Version`},
		Install: &SnapinPayload{ID: 12, File: "acme-vpn.zip", Size: 1048576, SHA512: "ab", RunWith: "cmd.exe", RunWithArgs: "/c", Pack: true},
	}
	if e.Snapin == nil || e.Snapin.Revision != want.Revision || e.Snapin.Detect != want.Detect || *e.Snapin.Install != *want.Install || e.Snapin.Uninstall != nil {
		t.Errorf("decoded %+v", e.Snapin)
	}
	var old Entry
	if err := json.Unmarshal([]byte(`{"id":3,"backend":"choco","package":"git"}`), &old); err != nil || old.Snapin != nil {
		t.Errorf("older server: %+v, %v", old.Snapin, err)
	}
}
