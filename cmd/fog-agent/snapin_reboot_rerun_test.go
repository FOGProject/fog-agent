package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/FOGProject/fog-agent/internal/enroll"
	"github.com/FOGProject/fog-agent/internal/provider/snapin"
	"github.com/FOGProject/fog-agent/internal/provider/software"
	"github.com/FOGProject/fog-agent/internal/reboot"
)

// rerunServer is a fake server for the reconcile-level reboot_rerun tests.
// A snapin payload fails its sha512, so nothing runs. answer gives the
// outcome for a snapin task id; software and everything else get success.
func rerunServer(t *testing.T, answer func(id int) string) (*enroll.Client, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var events []string
	note := func(s string) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, s)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/agent/v1/result":
			var req enroll.ResultRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			outcome := enroll.OutcomeSuccess
			if req.Item != nil {
				note(fmt.Sprintf("result %s %d", req.Capability, req.Item.ID))
				if req.Capability == "snapin" {
					outcome = answer(req.Item.ID)
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok", "outcome": outcome})
		case strings.HasPrefix(r.URL.Path, "/agent/v1/payload/snapin/"):
			id, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/agent/v1/payload/snapin/"))
			note(fmt.Sprintf("payload %d", id))
			_, _ = w.Write([]byte("not the declared bytes"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return &enroll.Client{ServerURL: srv.URL, HTTP: srv.Client()}, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(events)
	}
}

// In the post phase (software listed, plain snapins) a reboot_rerun answer
// stops the queue, leaves the revision unapplied and records the reason and
// the boot it waits on.
func TestReconcileRebootRerunInPostPhase(t *testing.T) {
	first := snapin.Task{ID: 8, SnapinID: 1, Name: "tia", File: "tia.exe", SHA512: "00"}
	second := snapin.Task{ID: 9, SnapinID: 2, Name: "next", File: "next.exe", SHA512: "00"}
	client, events := rerunServer(t, func(int) string { return enroll.OutcomeRebootRerun })
	st, err := enroll.Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st.Config.AppliedRevision = "old"
	const boot = "616"
	oldBoot := bootID
	bootID = func() (string, error) { return boot, nil }
	t.Cleanup(func() { bootID = oldBoot })
	captureLog(t)

	err = reconcile(t.Context(), st, client, &enroll.DesiredState{
		Revision:     "new",
		Capabilities: []string{"software", "snapin"},
		Software: &software.Policy{Entries: []software.Entry{
			{ID: 3, Backend: "nosuchbackend", Package: "avast", State: "present"},
		}},
		Snapins: []snapin.Task{first, second},
	}, &sayer{})

	if err == nil || st.Config.AppliedRevision != "old" {
		t.Errorf("err = %v, AppliedRevision = %q, want an error and \"old\"", err, st.Config.AppliedRevision)
	}
	if want := []string{"result software 3", "payload 8", "result snapin 8"}; !slices.Equal(events(), want) {
		t.Errorf("server saw %v, want %v", events(), want)
	}
	if len(st.Config.PendingReboot) != 1 || st.Config.PendingReboot[0].Source != "snapin" ||
		!st.Config.PendingReboot[0].Force || st.Config.PendingReboot[0].Mode != reboot.ModeReboot {
		t.Errorf("PendingReboot = %+v, want one forced snapin reboot", st.Config.PendingReboot)
	}
	if st.Config.RerunBoot != boot || st.Config.RerunTask != 8 {
		t.Errorf("RerunBoot, RerunTask = %q, %d, want %q, 8", st.Config.RerunBoot, st.Config.RerunTask, boot)
	}
	// The saved config keeps the wait across a restart of the agent.
	again, err := enroll.Load(st.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if again.Config.RerunBoot != boot {
		t.Errorf("saved RerunBoot = %q, want %q", again.Config.RerunBoot, boot)
	}
}

// A snapin-only host (no software) waiting for the reboot its snapin asked
// for: the revision stays unapplied, but the wait is not a failure
// (forum 18340). This is the post-phase site with nothing else failing.
func TestRebootRerunWaitIsNotAFailure(t *testing.T) {
	const boot = "616"
	post := snapin.Task{ID: 8, SnapinID: 2, Name: "post", File: "post.ps1", SHA512: "00"}
	client, events := rerunServer(t, func(int) string { return enroll.OutcomeSuccess })
	st, err := enroll.Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st.Config.AppliedRevision = "old"
	st.Config.RerunBoot, st.Config.RerunTask = boot, 8
	oldBoot := bootID
	bootID = func() (string, error) { return boot, nil }
	t.Cleanup(func() { bootID = oldBoot })
	log := captureLog(t)

	err = reconcile(t.Context(), st, client, &enroll.DesiredState{
		Revision:     "new",
		Capabilities: []string{"snapin"},
		Snapins:      []snapin.Task{post},
	}, &sayer{})

	if got := events(); len(got) != 0 {
		t.Errorf("server saw %v, want nothing\n%s", got, log.String())
	}
	if !strings.Contains(log.String(), "snapin: waiting for the reboot snapin task") {
		t.Errorf("no waiting line\n%s", log.String())
	}
	if err == nil {
		t.Fatal("reconcile returned nil; the revision must stay unapplied")
	}
	if strings.Contains(err.Error(), "provider failed") {
		t.Errorf("reconcile error = %q; a reboot wait must not say a provider failed", err)
	}
	if st.Config.AppliedRevision != "old" {
		t.Errorf("AppliedRevision = %q, want it unchanged", st.Config.AppliedRevision)
	}
}

// After a reboot_rerun answer the queue waits for a reboot: the same boot id
// holds it, without asking for the reboot again; a new boot id, one that
// cannot be read, or the asking task gone from the queue (canceled) lets it
// run and clears the wait.
func TestReconcileWaitsForTheRebootAfterRebootRerun(t *testing.T) {
	const boot = "616"
	pre := snapin.Task{ID: 7, SnapinID: 1, Name: "pre", File: "pre.ps1", SHA512: "00", BeforeSoftware: true}
	post := snapin.Task{ID: 8, SnapinID: 2, Name: "post", File: "post.ps1", SHA512: "00"}
	sw := &software.Policy{Entries: []software.Entry{
		{ID: 3, Backend: "nosuchbackend", Package: "avast", State: "present"},
	}}
	const waitLine = "snapin: waiting for the reboot snapin task"

	for _, tc := range []struct {
		name        string
		read        func() (string, error)
		rerunTask   int
		snapins     []snapin.Task
		wantEvents  []string
		wantWait    bool
		wantApplied bool
		wantCleared bool
	}{
		{"post phase, same boot: nothing runs",
			func() (string, error) { return boot, nil }, 8,
			[]snapin.Task{post},
			[]string{"result software 3"}, true, false, false},
		{"pre phase, same boot: software and post wait too",
			func() (string, error) { return boot, nil }, 7,
			[]snapin.Task{post, pre},
			nil, true, false, false},
		{"new boot id: clears and runs",
			func() (string, error) { return "617", nil }, 8,
			[]snapin.Task{post},
			[]string{"result software 3", "payload 8", "result snapin 8"}, false, true, true},
		{"boot id cannot be read: clears and runs",
			func() (string, error) { return "", errors.New("no boot id") }, 8,
			[]snapin.Task{post},
			[]string{"result software 3", "payload 8", "result snapin 8"}, false, true, true},
		{"asking task canceled, same boot: clears and the new snapin runs",
			func() (string, error) { return boot, nil }, 99,
			[]snapin.Task{post},
			[]string{"result software 3", "payload 8", "result snapin 8"}, false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, events := rerunServer(t, func(int) string { return enroll.OutcomeSuccess })
			st, err := enroll.Load(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			st.Config.AppliedRevision = "old"
			st.Config.RerunBoot, st.Config.RerunTask = boot, tc.rerunTask
			oldBoot := bootID
			bootID = tc.read
			t.Cleanup(func() { bootID = oldBoot })
			log := captureLog(t)

			err = reconcile(t.Context(), st, client, &enroll.DesiredState{
				Revision:     "new",
				Capabilities: []string{"software", "snapin"},
				Software:     sw,
				Snapins:      tc.snapins,
			}, &sayer{})

			if !slices.Equal(events(), tc.wantEvents) {
				t.Errorf("server saw %v, want %v\n%s", events(), tc.wantEvents, log.String())
			}
			if got := strings.Contains(log.String(), waitLine); got != tc.wantWait {
				t.Errorf("waiting line = %t, want %t\n%s", got, tc.wantWait, log.String())
			}
			if applied := err == nil; applied != tc.wantApplied {
				t.Errorf("revision applied = %t (err %v), want %t", applied, err, tc.wantApplied)
			}
			// When only the wait happened, the log must not report a
			// failure (forum 18340). The post-phase case also runs a
			// software entry that cannot run, which is a real failure.
			if tc.wantWait && len(tc.wantEvents) == 0 && err != nil && strings.Contains(err.Error(), "provider failed") {
				t.Errorf("reconcile error = %q; a reboot wait must not say a provider failed", err)
			}
			if cleared := st.Config.RerunBoot == ""; cleared != tc.wantCleared {
				t.Errorf("RerunBoot cleared = %t, want %t", cleared, tc.wantCleared)
			}
			// The wait never asks for the reboot again: a second request
			// during an accepted countdown would restart the countdown.
			if len(st.Config.PendingReboot) != 0 {
				t.Errorf("PendingReboot = %+v, want none", st.Config.PendingReboot)
			}
			if tc.wantCleared && st.Config.RerunTask != 0 {
				t.Errorf("RerunTask = %d, want 0 once the wait ends", st.Config.RerunTask)
			}
		})
	}
}

// A reboot_rerun answer records a forced reboot, stops the queue and leaves
// the task's own action out (forum 18343). The server has already queued the
// task again, so the reboot is all the agent adds. The payload does not match
// its sha512, so nothing is executed; the server's answer decides the rest.
func TestRunSnapinsRebootRerun(t *testing.T) {
	first := snapin.Task{ID: 7, SnapinID: 1, Name: "tia", File: "tia.exe", SHA512: "00"}
	shutdownFirst := first
	shutdownFirst.Action = reboot.ModeShutdown
	second := snapin.Task{ID: 8, SnapinID: 2, Name: "next", File: "next.exe", SHA512: "00"}

	for _, tc := range []struct {
		name  string
		queue []snapin.Task
	}{
		{"no action", []snapin.Task{first, second}},
		{"shutdown action is not applied", []snapin.Task{shutdownFirst, second}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var events []string
			note := func(s string) {
				mu.Lock()
				defer mu.Unlock()
				events = append(events, s)
			}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/agent/v1/result":
					var req enroll.ResultRequest
					_ = json.NewDecoder(r.Body).Decode(&req)
					if req.Item != nil {
						note(fmt.Sprintf("result snapin %d", req.Item.ID))
					}
					_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok", "outcome": enroll.OutcomeRebootRerun})
				case strings.HasPrefix(r.URL.Path, "/agent/v1/payload/snapin/"):
					id, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/agent/v1/payload/snapin/"))
					note(fmt.Sprintf("payload %d", id))
					_, _ = w.Write([]byte("not the declared bytes"))
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			client := &enroll.Client{ServerURL: srv.URL, HTTP: srv.Client()}
			st, err := enroll.Load(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}

			ok, aborted := runSnapins(t.Context(), st, client, tc.queue, &sayer{})

			if ok || aborted {
				t.Errorf("ok = %t, aborted = %t, want false, false", ok, aborted)
			}
			if want := []string{"payload 7", "result snapin 7"}; !slices.Equal(events, want) {
				t.Errorf("server saw %v, want %v", events, want)
			}
			if len(st.Config.PendingReboot) != 1 {
				t.Fatalf("PendingReboot = %+v, want one reason", st.Config.PendingReboot)
			}
			got := st.Config.PendingReboot[0]
			if got.Source != "snapin" || !got.Force || got.Mode != reboot.ModeReboot {
				t.Errorf("reason = %+v, want a forced snapin reboot", got)
			}
		})
	}
}
