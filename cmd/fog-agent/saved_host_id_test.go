package main

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/FOGProject/fog-agent/internal/enroll"
	"github.com/FOGProject/fog-agent/internal/provider/directoryjoin"
)

// A saved host ID that is not the certificate's host used to turn directory
// rejoin off at every start, and join results got a 404 (fog-agent#112).
func TestPrepareDirectoryIdentityCorrectsSavedHostID(t *testing.T) {
	for _, tc := range []struct {
		name         string
		saved        int
		wantRevision string
	}{
		{name: "another host's ID", saved: 101},
		{name: "the right ID keeps its settings", saved: 202, wantRevision: "rev"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			st, err := enroll.Load(dir)
			if err != nil {
				t.Fatal(err)
			}
			live := machine("machine-A")
			stubIdentity(t, live)
			if _, err := st.EnsureKey(live); err != nil {
				t.Fatal(err)
			}
			tmpl := &x509.Certificate{
				SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "agent-test"},
				NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &st.Key.PublicKey, st.Key)
			if err != nil {
				t.Fatal(err)
			}
			certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/agent/v1/enroll" {
					w.Header().Set("X-FOG-Agent-Features", enroll.DirectoryJoinTargetFeature+", "+enroll.DirectoryTaskOperationsFeature)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"status":   "ok",
					"identity": map[string]any{"status": "matched", "host_id": 202, "principal_host_id": 202},
				})
			}))
			defer server.Close()
			st.Config.ServerURL = server.URL
			st.Config.SystemTrust = true
			st.Config.AppliedRevision = "rev"
			st.Config.DirectoryHash = "hash"
			st.Config.RerunBoot = "boot"
			st.Config.RebootedForTask = 7
			st.Config.SoftwareRevisions = map[string]int{"3": 2}
			if err := st.SaveIssued(certPEM, tc.saved); err != nil {
				t.Fatal(err)
			}
			fp, err := st.KeyFingerprint()
			if err != nil {
				t.Fatal(err)
			}
			client, err := enroll.NewClient(server.URL, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
			if err != nil {
				t.Fatal(err)
			}

			out := &sayer{}
			on, retry, err := prepareDirectoryIdentity(context.Background(), st, client, out)
			if err != nil || !on || retry {
				t.Fatalf("on=%t retry=%t err=%v; want on", on, retry, err)
			}
			if said := strings.Contains(out.last, "saved host ID 101 was wrong"); said != (tc.saved == 101) {
				t.Errorf("last line = %q", out.last)
			}
			// Read back from disk: a restart must not meet the old ID again.
			again, err := enroll.Load(dir)
			if err != nil {
				t.Fatal(err)
			}
			if again.Config.HostID != 202 {
				t.Errorf("saved host ID = %d, want 202", again.Config.HostID)
			}
			if again.Config.AppliedRevision != tc.wantRevision || (again.Config.DirectoryHash == "") != (tc.wantRevision == "") {
				t.Errorf("revision=%q directory hash=%q, want revision %q", again.Config.AppliedRevision, again.Config.DirectoryHash, tc.wantRevision)
			}
			if c := again.Config; c.RerunBoot != "boot" || c.RebootedForTask != 7 || c.SoftwareRevisions["3"] != 2 {
				t.Error("this machine's own queued work was lost")
			}
			if again.Config.ServerURL != server.URL || !again.Config.SystemTrust {
				t.Error("the way to reach the server was lost")
			}
			if got, _ := again.KeyFingerprint(); got != fp || string(again.Cert) != string(certPEM) {
				t.Error("the key or the certificate changed")
			}
		})
	}
}

// An unfinished operation of another host holds the rename and the join, and
// only deleting its file releases them. The hold line must name that file.
func TestForeignAttemptHint(t *testing.T) {
	for _, tc := range []struct {
		name, phase string
		saved       int
		want        bool
	}{
		{"another host, unfinished", "unknown", 202, true},
		{"another host, finished", "verified", 202, false},
		{"this host, unfinished", "unknown", 101, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, err := enroll.Load(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			st.Config.HostID = tc.saved
			if foreignAttemptHint(st) != "" {
				t.Fatal("a hint without a marker")
			}
			if err := directoryjoin.ReserveAttempt(st.Dir, &directoryjoin.Attempt{
				Version: 2, Fingerprint: strings.Repeat("a", 64), Phase: tc.phase,
				Plan: directoryjoin.RejoinPlan{
					TaskID: 71, Version: 2, Operation: "rebind",
					AttemptID: strings.Repeat("c", 32), HostID: 101,
					ConfigRevision: strings.Repeat("d", 32), Phase: "ready",
					Name: "B", Domain: "corp.example", Mode: "existing", DC: "dc.corp.example",
					ExpectedCurrent: "A", ExpectedPending: "A",
					Target: &directoryjoin.RejoinObject{GUID: "22222222-2222-2222-2222-222222222222", SID: "S-1-5-21-101-2", Account: "B$"},
				},
			}); err != nil {
				t.Fatal(err)
			}
			got := foreignAttemptHint(st)
			if strings.Contains(got, directoryjoin.AttemptPath(st.Dir)) != tc.want || (got != "") != tc.want {
				t.Errorf("hint = %q, want one: %t", got, tc.want)
			}
		})
	}
}
