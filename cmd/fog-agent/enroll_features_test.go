package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/FOGProject/fog-agent/internal/enroll"
)

// fogproject#4168: setup sent the request with the directory feature, and an
// admin approved it. The service then started before the network was up, so
// its feature check failed and its request left the feature out. The server
// refuses such a request, and the loop repeated it forever.
func TestEnrollLoopAsksForTheFeaturesAgain(t *testing.T) {
	for _, tc := range []struct {
		name string
		// retry is what the check at the start left behind: true when the
		// server could not be asked, false when it answered without the
		// features.
		retry bool
		// capable is false for a platform without the directory feature.
		capable bool
		// holds is true when the server holds this key's request with the
		// feature, and so refuses a request without it.
		holds bool
		// on is true when the feature is on, but the saved state says that the
		// server holds the request without it.
		on bool
		// down is how many feature checks fail first.
		down int
		// broken answers this enrollment (counted from 1) with a 500.
		broken int
		// want is one entry for each request of the loop: a feature check,
		// or an enrollment with or without the feature.
		want []string
	}{
		{name: "network was down at the start", retry: true, capable: true, holds: true,
			want: []string{"without", "check", "with"}},
		{name: "network stays down for a while", retry: true, capable: true, holds: true, down: 2,
			want: []string{"without", "check", "without", "check", "without", "check", "with"}},
		{name: "the check at the start said no", capable: true, holds: true,
			want: []string{"without", "check", "with"}},
		{name: "the saved state is wrong", on: true, capable: true, holds: true,
			want: []string{"without", "with"}},
		{name: "the server accepted the request without it", retry: true, capable: true,
			want: []string{"without", "without", "without"}},
		// The server holds the key without the feature. Asking again would
		// send the feature with that key, and the server then wants a new one.
		{name: "a server error after the request was accepted", retry: true, capable: true, broken: 2,
			want: []string{"without", "without", "without"}},
		{name: "a server error on the first request", retry: true, capable: true, broken: 1,
			want: []string{"without", "without", "without"}},
		{name: "a platform without the feature", holds: true,
			want: []string{"without", "without", "without"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubIdentity(t, machine("laptop"))
			oldOn, oldRetry, oldCapable, oldWait := directoryOn, directoryRetry, directoryCapable, enrollRetry
			t.Cleanup(func() {
				directoryOn, directoryRetry, directoryCapable, enrollRetry = oldOn, oldRetry, oldCapable, oldWait
			})
			directoryOn, directoryRetry, directoryCapable, enrollRetry = tc.on, tc.retry, tc.capable, time.Millisecond

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var got []string
			keys := map[string]bool{}
			down, enrolls := tc.down, 0
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if len(got) == len(tc.want) {
					return
				}
				defer func() {
					if len(got) == len(tc.want) {
						cancel()
					}
				}()
				if r.Method == http.MethodGet {
					got = append(got, "check")
					if down > 0 {
						down--
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					w.Header().Set("X-FOG-Agent-Features", enroll.DirectoryJoinTargetFeature+", "+enroll.DirectoryTaskOperationsFeature)
					return
				}
				var req enroll.Request
				_ = json.NewDecoder(r.Body).Decode(&req)
				// The key, not the text: each signature of a request differs.
				if block, _ := pem.Decode([]byte(req.CSRPEM)); block != nil {
					if csr, err := x509.ParseCertificateRequest(block.Bytes); err == nil {
						keys[string(csr.RawSubjectPublicKeyInfo)] = true
					}
				}
				if req.Token != "token" {
					t.Errorf("token = %q, want it on every request", req.Token)
				}
				enrolls++
				if len(req.Features) > 0 {
					got = append(got, "with")
				} else {
					got = append(got, "without")
					if tc.holds {
						w.WriteHeader(http.StatusConflict)
						_, _ = io.WriteString(w, `{"status":"error","reason":"enrollment_directory_target_feature_required"}`)
						return
					}
				}
				if enrolls == tc.broken {
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = io.WriteString(w, `{"status":"error"}`)
					return
				}
				w.WriteHeader(http.StatusAccepted)
				_, _ = io.WriteString(w, `{"status":"pending","reason":"unknown-host"}`)
			}))
			t.Cleanup(srv.Close)

			st, err := enroll.Load(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			st.Config.ServerURL = srv.URL
			if err := st.SaveCA(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})); err != nil {
				t.Fatal(err)
			}
			// The key first: a new key resets the saved state.
			if _, err := st.EnsureKey(readIdentity()); err != nil {
				t.Fatal(err)
			}
			st.Config.PlainRequest = tc.on
			if err := st.SaveConfig(); err != nil {
				t.Fatal(err)
			}
			req, err := enrollRequest(st, "token", &sayer{})
			if err != nil {
				t.Fatal(err)
			}
			client, err := st.Client()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := enrollLoop(ctx, st, client, req, false, &sayer{}); !errors.Is(err, context.Canceled) {
				t.Fatalf("enrollLoop() error = %v, want it to run until the test stops it", err)
			}
			srv.Close()
			if tc.on {
				saved, err := enroll.Load(st.Dir)
				if err != nil {
					t.Fatal(err)
				}
				if saved.Config.PlainRequest {
					t.Error("PlainRequest is still set on disk after the server refused it")
				}
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("requests = %v, want %v", got, tc.want)
			}
			if len(keys) != 1 {
				t.Errorf("the agent used %d keys, want the approved one only", len(keys))
			}
		})
	}
}
