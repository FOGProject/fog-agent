package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/FOGProject/fog-agent/internal/enroll"
	"github.com/FOGProject/fog-agent/internal/provider/directoryjoin"
	"github.com/FOGProject/fog-agent/internal/provider/snapin"
	"github.com/FOGProject/fog-agent/internal/provider/software"
	"github.com/FOGProject/fog-agent/internal/reboot"
)

// Only a rename or a join restart defers software.
func TestIdentityRestartPending(t *testing.T) {
	for _, tc := range []struct {
		name    string
		reasons []reboot.Reason
		want    bool
	}{
		{"hostname", []reboot.Reason{{Source: "hostname"}}, true},
		{"directory", []reboot.Reason{{Source: "directory"}}, true},
		{"directory rejoin", []reboot.Reason{{Source: reboot.SourceDirectoryRejoin}}, true},
		{"software", []reboot.Reason{{Source: "software"}}, false},
		{"task", []reboot.Reason{{Source: "task"}}, false},
		{"nil", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := identityRestartPending(tc.reasons); got != tc.want {
				t.Errorf("identityRestartPending = %t, want %t", got, tc.want)
			}
		})
	}
}

// A join runs before software, so its restart is queued before software
// decides whether to wait (forum 18340).
func TestCapabilityOrderRunsAJoinBeforeSoftware(t *testing.T) {
	join := &directoryjoin.Policy{Domain: "corp.example.com"}
	for _, tc := range []struct {
		name string
		caps []string
		want []string
	}{
		{"join after software is moved",
			[]string{"hostname", "software", "snapin", "directory"},
			[]string{"hostname", "directory", "software", "snapin"}},
		{"pre-18322 server order puts the join before software and snapin",
			[]string{"hostname", "taskreboot", "snapin", "software", "power", "directory"},
			[]string{"hostname", "taskreboot", "directory", "software", "snapin", "power"}},
		{"already correct is unchanged",
			[]string{"hostname", "directory", "software"},
			[]string{"hostname", "directory", "software"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := slices.Clone(tc.caps)
			got := capabilityOrder(&enroll.DesiredState{Capabilities: in, Directory: join})
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
			if !slices.Equal(in, tc.caps) {
				t.Errorf("the server's list was modified: %v", in)
			}
		})
	}
}

// reconcile does not run software, or the snapins around it, while a rename
// or join restart is pending. The revision stays unapplied. Any other pending
// reboot does not defer. The software entry names a backend this agent lacks,
// so a run reports a result on every platform.
func TestReconcileDefersSoftwareForAnIdentityRestart(t *testing.T) {
	for _, tc := range []struct {
		name      string
		pending   []reboot.Reason
		wantDefer bool
	}{
		{"rename pending defers", []reboot.Reason{{Source: "hostname", Detail: "rename"}}, true},
		{"software reboot does not defer", []reboot.Reason{{Source: "software"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var payloads, swResults int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/agent/v1/result":
					var req enroll.ResultRequest
					_ = json.NewDecoder(r.Body).Decode(&req)
					if req.Capability == "software" {
						atomic.AddInt32(&swResults, 1)
					}
					_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok", "outcome": enroll.OutcomeFailed})
				case strings.HasPrefix(r.URL.Path, "/agent/v1/payload/snapin/"):
					atomic.AddInt32(&payloads, 1)
					http.NotFound(w, r)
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
			st.Config.AppliedRevision = "old"
			st.Config.PendingReboot = tc.pending

			var log bytes.Buffer
			oldOut := logOut
			logOut = &log
			t.Cleanup(func() { logOut = oldOut })

			desired := &enroll.DesiredState{
				Revision:     "new",
				Capabilities: []string{"software", "snapin"},
				Software: &software.Policy{Entries: []software.Entry{
					{ID: 3, Backend: "nosuchbackend", Package: "git", State: "present"},
				}},
				Snapins: []snapin.Task{{ID: 7, SnapinID: 1, Name: "sysprep", File: "sysprep.exe"}},
			}
			err = reconcile(t.Context(), st, client, desired, &sayer{})

			deferred := strings.Contains(log.String(), "software: deferred")
			if deferred != tc.wantDefer {
				t.Errorf("log has \"software: deferred\" = %t, want %t\n%s", deferred, tc.wantDefer, log.String())
			}
			if tc.wantDefer {
				if err == nil {
					t.Error("reconcile returned nil; the revision must stay unapplied")
				}
				if st.Config.AppliedRevision != "old" {
					t.Errorf("AppliedRevision = %q, want it unchanged", st.Config.AppliedRevision)
				}
				if got := atomic.LoadInt32(&swResults); got != 0 {
					t.Errorf("software results posted = %d, want 0", got)
				}
				if got := atomic.LoadInt32(&payloads); got != 0 {
					t.Errorf("snapin payload requests = %d, want 0", got)
				}
			} else if atomic.LoadInt32(&swResults) == 0 {
				t.Error("no software result was posted; software should have run")
			}
		})
	}
}
