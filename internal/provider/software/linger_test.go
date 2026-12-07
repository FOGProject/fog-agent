package software

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// fastPoll makes waitForRemovals poll without waiting, for one test.
func fastPoll(t *testing.T) {
	t.Helper()
	old := removalPoll
	removalPoll = time.Millisecond
	t.Cleanup(func() { removalPoll = old })
}

// forum 18351, WinGet: the uninstaller exits 0 and the package stays. The
// report is a timeout, not a success, and keeps the version still there.
func TestConvergeUninstallThatLeavesThePackageTimesOut(t *testing.T) {
	fastPoll(t)
	b := &fake{available: true, installed: map[string]string{"valve.steam": "2.10"}, linger: map[string]int{"valve.steam": lingerForever}}
	r := Converge(context.Background(), b, []Entry{{Package: "valve.steam", State: StateAbsent, Timeout: 1}})[0]
	if r.Status != StatusTimeout || r.InstalledVersion == "" || !strings.Contains(r.Details, "valve.steam is still installed after") {
		t.Errorf("report %+v", r)
	}
}

// An uninstaller that finishes late is a success once the package goes.
func TestConvergeUninstallThatFinishesLateIsRemoved(t *testing.T) {
	fastPoll(t)
	b := &fake{available: true, installed: map[string]string{"valve.steam": "2.10"}, linger: map[string]int{"valve.steam": 3}}
	r := Converge(context.Background(), b, []Entry{{Package: "valve.steam", State: StateAbsent, Timeout: 60}})[0]
	if r.Status != StatusRemoved || r.ExitCode != 0 || r.InstalledVersion != "" {
		t.Errorf("report %+v", r)
	}
}

// A cancelled context stops the wait at once.
func TestConvergeUninstallWaitStopsOnCancel(t *testing.T) {
	fastPoll(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	b := &fake{available: true, installed: map[string]string{"valve.steam": "2.10"}, linger: map[string]int{"valve.steam": lingerForever}}
	start := time.Now()
	r := Converge(ctx, b, []Entry{{Package: "valve.steam", State: StateAbsent, Timeout: 60}})[0]
	if time.Since(start) > 5*time.Second {
		t.Error("the wait ignored the cancelled context")
	}
	if r.Status != StatusTimeout {
		t.Errorf("a cancelled wait must not report removed: %+v", r)
	}
}

// A post-action list that does not read is no evidence: no wait, and the
// report is not turned into a timeout on the list from before the pass.
func TestConvergeUninstallNoWaitOnUnreadableList(t *testing.T) {
	fastPoll(t)
	b := &failAfterFirstList{fake: fake{available: true, installed: map[string]string{"valve.steam": "2.10"}}}
	r := Converge(context.Background(), b, []Entry{{Package: "valve.steam", State: StateAbsent, Timeout: 1}})[0]
	if r.Status != StatusRemoved {
		t.Errorf("report %+v", r)
	}
}

// failAfterFirstList reads the list once, then fails every read.
type failAfterFirstList struct {
	fake
	reads int
}

func (f *failAfterFirstList) Installed(ctx context.Context) (map[string]string, error) {
	f.reads++
	if f.reads > 1 {
		return nil, errors.New("winget export failed")
	}
	return f.fake.Installed(ctx)
}
