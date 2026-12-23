package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/FOGProject/fog-agent/internal/enroll"
	"github.com/FOGProject/fog-agent/internal/provider/snapin"
	"github.com/FOGProject/fog-agent/internal/provider/update"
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
	unconfirmedState = func(dir string) string {
		if dir != st.Dir {
			t.Errorf("asked about %s", dir)
		}
		return old
	}
	undoMove = func(dir string, revert func() error) error { *undone = true; return revert() }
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

func TestASuccessfulPollConfirmsTheMove(t *testing.T) {
	c := confirmMove
	t.Cleanup(func() { confirmMove = c })
	var got string
	confirmMove = func(dir string) error { got = dir; return errors.New("said, not fatal") }
	st := &enroll.State{Dir: t.TempDir()}
	passedProbation(st, &sayer{})
	if got != st.Dir {
		t.Fatalf("confirmed %q, want %q", got, st.Dir)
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
