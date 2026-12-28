package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/FOGProject/fog-agent/internal/enroll"
)

// Issue #110: the server accepted the request without the directory feature,
// and an admin approved it. The service then restarts with the network up.
// The request must stay without the feature, or the server wants a new key
// and the approval is lost.
func TestARestartKeepsTheRequestTheServerHolds(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		// first says whether the first request has the feature.
		first bool
		// want says whether the request after the restart has it.
		want bool
	}{
		{name: "accepted without the feature", reason: "unknown-host"},
		{name: "accepted with the feature", reason: "unknown-host", first: true, want: true},
		// The server never looks for the host of these again, so the agent
		// asks with the feature, and gets a new key (forum 18319).
		{name: "a conflict", reason: "identity-conflict", want: true},
		{name: "a request without a MAC", reason: "no-mac", want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubIdentity(t, machine("laptop"))
			oldOn, oldCapable := directoryOn, directoryCapable
			t.Cleanup(func() { directoryOn, directoryCapable = oldOn, oldCapable })
			directoryCapable = true

			issue := false
			var features [][]string
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req enroll.Request
				_ = json.NewDecoder(r.Body).Decode(&req)
				features = append(features, req.Features)
				if issue {
					_, _ = io.WriteString(w, `{"status":"issued","host_id":7,"certificate_pem":"x","not_after":"2027-12-28"}`)
					return
				}
				w.WriteHeader(http.StatusAccepted)
				_, _ = fmt.Fprintf(w, `{"status":"pending","reason":%q}`, tc.reason)
			}))
			t.Cleanup(srv.Close)
			dir := t.TempDir()
			// send starts the agent anew, as a restart does: the state comes
			// from the disk.
			send := func(on bool) *enroll.State {
				t.Helper()
				st, err := enroll.Load(dir)
				if err != nil {
					t.Fatal(err)
				}
				if st.Config.ServerURL == "" {
					st.Config.ServerURL = srv.URL
					if err := st.SaveCA(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})); err != nil {
						t.Fatal(err)
					}
				}
				directoryOn = on
				req, err := enrollRequest(st, "", &sayer{})
				if err != nil {
					t.Fatal(err)
				}
				client, err := st.Client()
				if err != nil {
					t.Fatal(err)
				}
				if _, err := enrollLoop(context.Background(), st, client, req, true, &sayer{}); err != nil {
					t.Fatal(err)
				}
				return st
			}
			send(tc.first)
			send(true)
			if got := len(features[1]) > 0; got != tc.want {
				t.Errorf("the request after the restart has the feature = %t, want %t", got, tc.want)
			}
			issue = true
			if st := send(true); st.Config.PlainRequest {
				t.Error("PlainRequest is still set after the certificate came")
			}
		})
	}
}
