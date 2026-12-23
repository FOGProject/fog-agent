package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/FOGProject/fog-agent/internal/enroll"
	"github.com/FOGProject/fog-agent/internal/provider/software"
)

// runSoftware records the snapin revision an entry applied from the server's
// outcome, deletes it on a successful removal, and drops the records of ids
// no longer in the set (design 0020). The entry is a real snapin entry: the
// server serves the pack at the software payload route, and a script rule
// detects the marker the pack writes or deletes.
func TestRunSoftwareRecordsSnapinRevisions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the pack's scripts are /bin/sh")
	}
	for _, tc := range []struct {
		name       string
		state      string
		installed  bool // the marker exists before the run
		prior      map[string]int
		outcome    string
		wantStatus string
		want       map[string]int
	}{
		{"success records", software.StatePresent, false, nil, enroll.OutcomeSuccess, software.StatusInstalled, map[string]int{"7": 3}},
		{"reboot records", software.StatePresent, false, nil, enroll.OutcomeReboot, software.StatusInstalled, map[string]int{"7": 3}},
		{"failed records nothing", software.StatePresent, false, nil, enroll.OutcomeFailed, software.StatusInstalled, nil},
		{"failed keeps an older record", software.StatePresent, true, map[string]int{"7": 2}, enroll.OutcomeFailed, software.StatusUpgraded, map[string]int{"7": 2}},
		{"upgrade records the new revision", software.StatePresent, true, map[string]int{"7": 2}, enroll.OutcomeSuccess, software.StatusUpgraded, map[string]int{"7": 3}},
		{"removed with success deletes", software.StateAbsent, true, map[string]int{"7": 3}, enroll.OutcomeSuccess, software.StatusRemoved, nil},
		{"converged with no record adopts", software.StatePresent, true, nil, enroll.OutcomeSuccess, software.StatusConverged, map[string]int{"7": 3}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			marker := filepath.Join(dir, "marker")
			if tc.installed {
				if err := os.WriteFile(marker, []byte("1.0\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			pack, sum := snapinPack(t)

			var mu sync.Mutex
			var reported []string
			var payloads []string
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				switch r.URL.Path {
				case "/agent/v1/result":
					var req enroll.ResultRequest
					_ = json.NewDecoder(r.Body).Decode(&req)
					if req.Item != nil {
						reported = append(reported, req.Item.Status)
					}
					_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok", "outcome": tc.outcome})
				case "/agent/v1/payload/software/12", "/agent/v1/payload/software/13":
					payloads = append(payloads, r.URL.Path)
					_, _ = w.Write(pack)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			client := &enroll.Client{ServerURL: srv.URL, HTTP: srv.Client()}
			st, err := enroll.Load(filepath.Join(dir, "state"))
			if err != nil {
				t.Fatal(err)
			}
			// 99 is not in the set, so its record goes.
			st.Config.SoftwareRevisions = map[string]int{"99": 1}
			maps.Copy(st.Config.SoftwareRevisions, tc.prior)

			var log bytes.Buffer
			oldOut := logOut
			logOut = &log
			t.Cleanup(func() { logOut = oldOut })

			// Not the state folder: its path has a space on Windows.
			run, oldRun := filepath.Join(dir, "run"), runDir
			runDir = func(string) (string, error) { return run, nil }
			t.Cleanup(func() { runDir = oldRun })

			payload := func(id int, script string) *software.SnapinPayload {
				return &software.SnapinPayload{ID: id, File: "acme-vpn.zip", Size: int64(len(pack)), SHA512: sum,
					RunWith: "/bin/sh", RunWithArgs: "[FOG_SNAPIN_PATH]/" + script + " " + marker, Pack: true}
			}
			policy := &software.Policy{Entries: []software.Entry{{
				ID: 7, Backend: "snapin", Package: "acme-vpn", State: tc.state, Timeout: 60,
				Snapin: &software.SnapinSpec{
					Revision:  3,
					Detect:    software.DetectRule{Type: "script", Value: "[ -f " + marker + " ] || exit 1\ncat " + marker + "\n"},
					Install:   payload(12, "install.sh"),
					Uninstall: payload(13, "uninstall.sh"),
				},
			}}}
			if ok, _ := runSoftware(t.Context(), st, client, "rev", policy, &sayer{}); !ok {
				t.Fatalf("runSoftware: a report did not land\n%s", log.String())
			}
			if len(reported) != 1 || reported[0] != tc.wantStatus {
				t.Fatalf("reported %v, want [%s]\n%s", reported, tc.wantStatus, log.String())
			}
			if _, err := os.Stat(filepath.Join(run, "software-snapins")); err != nil {
				t.Errorf("not run in the run folder: %v", err)
			}
			// The caller's save persists the map.
			if err := st.SaveConfig(); err != nil {
				t.Fatal(err)
			}
			back, err := enroll.Load(filepath.Join(dir, "state"))
			if err != nil {
				t.Fatal(err)
			}
			if got := back.Config.SoftwareRevisions; !maps.Equal(got, tc.want) {
				t.Errorf("revisions %v, want %v (payloads %v)", got, tc.want, payloads)
			}
		})
	}
}

// snapinPack is a zip with an install script that writes the marker ($1)
// and an uninstall script that deletes it, with its sha512.
func snapinPack(t *testing.T) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range map[string]string{
		"install.sh":   "printf '1.0\\n' > \"$1\"\n",
		"uninstall.sh": "rm -f \"$1\"\n",
	} {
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
	s := sha512.Sum512(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(s[:])
}
