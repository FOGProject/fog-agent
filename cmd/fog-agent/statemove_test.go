package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/FOGProject/fog-agent/internal/enroll"
	"github.com/FOGProject/fog-agent/internal/provider/snapin"
	"github.com/FOGProject/fog-agent/internal/provider/update"
	"github.com/FOGProject/fog-agent/internal/statedir"
)

// movedState is a state that this version copied from old, for an update
// that is still on probation.
func movedState(t *testing.T, armed bool) (st *enroll.State, old string, undone *bool) {
	t.Helper()
	st, old, undone = &enroll.State{Dir: t.TempDir()}, t.TempDir(), new(bool)
	if armed {
		p := `{"from":"0.1.51","to":"0.1.52","deadline":"2020-01-01T00:00:00Z"}`
		if err := os.WriteFile(filepath.Join(old, "update-probation.json"), []byte(p), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	u, m := unconfirmedState, undoMove
	t.Cleanup(func() { unconfirmedState, undoMove = u, m })
	unconfirmedState = func(dir string) (string, error) {
		if dir != st.Dir {
			t.Errorf("asked about %s", dir)
		}
		return old, nil
	}
	undoMove = func(revert func() error) error { *undone = true; return revert() }
	return st, old, undone
}

// The test binary has no .prev, so the revert itself fails. Which record it
// read shows which folder it worked on.
func TestARevertWorksOnTheFolderThePreviousVersionUses(t *testing.T) {
	st, _, undone := movedState(t, true)
	p, err := revertUpdate(st, "test")
	if err == nil || p == nil || p.From != "0.1.51" || !*undone {
		t.Fatalf("p=%+v err=%v undone=%v", p, err, *undone)
	}
}

func TestARevertOfALaterUpdateLeavesTheMoveAlone(t *testing.T) {
	st, _, undone := movedState(t, false)
	if err := update.Arm(update.Config{StateDir: st.Dir}, update.Probation{From: "0.1.52", To: "0.1.53", Deadline: time.Now()}); err != nil {
		t.Fatal(err)
	}
	p, err := revertUpdate(st, "test")
	if err == nil || p == nil || p.From != "0.1.52" || *undone {
		t.Fatalf("p=%+v err=%v undone=%v", p, err, *undone)
	}
}

func TestNoRevertToAVersionThatLostItsState(t *testing.T) {
	st, _, undone := movedState(t, true)
	gone := errors.New("gone")
	unconfirmedState = func(string) (string, error) { return "", gone }
	if err := update.Arm(update.Config{StateDir: st.Dir}, update.Probation{From: "0.1.51", To: "0.1.52", Deadline: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if _, err := revertUpdate(st, "test"); !errors.Is(err, gone) || *undone {
		t.Fatalf("err=%v undone=%v", err, *undone)
	}
}

func TestASuccessfulPollConfirmsTheMoveLast(t *testing.T) {
	c := confirmMove
	t.Cleanup(func() { confirmMove = c })
	for _, armed := range []bool{false, true} {
		st := &enroll.State{Dir: t.TempDir()}
		if armed {
			if err := update.Arm(update.Config{StateDir: st.Dir}, update.Probation{To: "0.1.52", Deadline: time.Now()}); err != nil {
				t.Fatal(err)
			}
		}
		var got string
		confirmMove = func(dir string) error {
			// A stop right after this must not leave a record that reverts to
			// a folder that is gone.
			if p, err := update.LoadProbation(dir); err != nil || p != nil {
				t.Errorf("the old state goes while the update is on probation: %v, %v", p, err)
			}
			got = dir
			return errors.New("said, not fatal")
		}
		passedProbation(st, &sayer{})
		if got != st.Dir {
			t.Fatalf("confirmed %q, want %q", got, st.Dir)
		}
	}
}

func TestAMoveThatFailsGoesBackAfterTheDeadline(t *testing.T) {
	p := prepareDir
	t.Cleanup(func() { prepareDir = p })
	st, old, _ := movedState(t, true)
	prepareDir = func(string, bool) ([]string, error) { return []string{"a note"}, statedir.ErrMove }
	var said strings.Builder
	before := logOut
	logOut = &said
	t.Cleanup(func() { logOut = before })
	var reverted bool
	undoMove = func(func() error) error { reverted = true; return nil }
	args := []string{"--dir", st.Dir}
	if err := startAgent(t.Context(), args); !errors.Is(err, errUpdated) || !reverted {
		t.Fatalf("err=%v reverted=%v", err, reverted)
	}
	if !strings.Contains(said.String(), "a note") {
		t.Errorf("the note was dropped: %q", said.String())
	}
	reverted = false
	prepareDir = func(string, bool) ([]string, error) { return nil, errors.New("refused") }
	if err := startAgent(t.Context(), args); err == nil || errors.Is(err, errUpdated) || reverted {
		t.Fatalf("a refusal was reverted: err=%v", err)
	}
	prepareDir = func(string, bool) ([]string, error) { return nil, statedir.ErrMove }
	early := `{"from":"0.1.51","to":"0.1.52","deadline":"2999-01-01T00:00:00Z"}`
	if err := os.WriteFile(filepath.Join(old, "update-probation.json"), []byte(early), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := startAgent(t.Context(), args); !errors.Is(err, statedir.ErrMove) || reverted {
		t.Fatalf("reverted before the deadline: err=%v", err)
	}
}

// The whole rollback on real files: what does the previous version find?
func TestARollbackGivesThePreviousVersionItsState(t *testing.T) {
	root := t.TempDir()
	place := statedir.Place{
		Dir: filepath.Join(root, "new", "agent"), Old: filepath.Join(root, "old", "agent"),
		Installed: func() bool { return true },
		Make:      func(p string) error { return os.MkdirAll(p, 0o700) },
		Name:      func(s string) string { return s },
		Read: func(p string) (statedir.Info, error) {
			fi, err := os.Lstat(p)
			return statedir.Info{Exists: err == nil, Dir: err == nil && fi.IsDir(), Owner: "S-1-5-18"}, nil
		},
	}
	exe := filepath.Join(root, "fog-agent.exe")
	write := func(path, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	has := func(path, want string) {
		t.Helper()
		if b, err := os.ReadFile(path); err != nil || string(b) != want {
			t.Fatalf("%s = %q, %v; want %q", path, b, err, want)
		}
	}
	write(filepath.Join(place.Old, "config.json"), "{}")
	write(filepath.Join(place.Old, "key.pem"), "key")
	if err := update.Arm(update.Config{StateDir: place.Old, ExePath: exe}, update.Probation{From: "0.1.51", To: "0.1.52", Deadline: time.Now()}); err != nil {
		t.Fatal(err)
	}
	write(exe+".prev", "0.1.51")
	write(exe, "0.1.52")
	if _, err := place.Prepare(false); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(place.Dir, "config.json"), "changed on probation")
	if err := place.Undo(func() error {
		_, err := update.Revert(update.Config{StateDir: place.Old, ExePath: exe}, "test")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	has(exe, "0.1.51")
	has(filepath.Join(place.Old, "config.json"), "{}")
	has(filepath.Join(place.Old, "key.pem"), "key")
	if p, err := update.LoadProbation(place.Old); err != nil || p != nil {
		t.Fatalf("it reverts again: %v, %v", p, err)
	}
	if r, err := update.LoadReverted(place.Old); err != nil || r == nil || r.To != "0.1.52" {
		t.Fatalf("it has nothing to report: %v, %v", r, err)
	}
	for _, gone := range []string{place.Dir, place.Dir + ".reverted"} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Errorf("%s is still there", gone)
		}
	}
}

func TestSetupSaysWhyItFailedInTheLog(t *testing.T) {
	p, l := prepareDir, openSetupLog
	t.Cleanup(func() { prepareDir, openSetupLog = p, l })
	path := filepath.Join(t.TempDir(), "fog-agent.log")
	openSetupLog = func(string) (*os.File, error) { return os.Create(path) }
	prepareDir = func(string, bool) ([]string, error) { return nil, errors.New("belongs to PC\\student") }
	before := logOut
	if err := cmdSetup([]string{"--dir", t.TempDir()}); err == nil {
		t.Fatal("no error")
	}
	if b, _ := os.ReadFile(path); !strings.Contains(string(b), "belongs to PC\\student") {
		t.Fatalf("log = %q", b)
	}
	if logOut != before {
		t.Error("the closed log is still in use")
	}
}

// Setup and the service stop at a refused folder before they open anything
// in it. Only setup, with a server, may start again from nothing.
func TestARefusedFolderIsNotOpened(t *testing.T) {
	p := prepareDir
	t.Cleanup(func() { prepareDir = p })
	refused := errors.New("refused")
	for name, tc := range map[string]struct {
		run       func([]string) error
		args      []string
		reinstall bool
	}{
		"setup":               {cmdSetup, nil, false},
		"setup with a server": {cmdSetup, []string{"--server", "https://fog.example.org/fog"}, true},
		"run":                 {cmdRun, nil, false},
		"enroll":              {cmdEnroll, []string{"--server", "https://fog.example.org/fog"}, false},
		"run with a server":   {cmdRun, []string{"--server", "https://fog.example.org/fog"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "agent")
			var asked string
			var reinstall bool
			prepareDir = func(d string, r bool) ([]string, error) { asked, reinstall = d, r; return nil, refused }
			if err := tc.run(append([]string{"--dir", dir}, tc.args...)); !errors.Is(err, refused) {
				t.Fatalf("err = %v", err)
			}
			if asked != dir || reinstall != tc.reinstall {
				t.Fatalf("asked about %q, reinstall=%v", asked, reinstall)
			}
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Fatalf("the folder was opened: %v", err)
			}
		})
	}
}

// A snapin runs from runDir, which has no space in its path on Windows.
func TestSnapinsRunInTheRunFolder(t *testing.T) {
	r := runDir
	t.Cleanup(func() { runDir = r })
	st := &enroll.State{Dir: t.TempDir()}
	run := t.TempDir()
	var asked string
	runDir = func(dir string) (string, error) { asked = dir; return run, nil }
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	client := &enroll.Client{ServerURL: srv.URL, HTTP: srv.Client()}
	queue := []snapin.Task{{ID: 7, File: "a.exe"}}
	runSnapins(t.Context(), st, client, queue, &sayer{})
	if _, err := os.Stat(filepath.Join(run, "snapins")); err != nil || asked != st.Dir {
		t.Fatalf("not run in %s (asked for %q): %v", run, asked, err)
	}
	runDir = func(string) (string, error) { return "", errors.New("no") }
	if ok, aborted := runSnapins(t.Context(), st, client, queue, &sayer{}); ok || aborted {
		t.Fatalf("ok=%v aborted=%v, want a retry at the next poll", ok, aborted)
	}
}
