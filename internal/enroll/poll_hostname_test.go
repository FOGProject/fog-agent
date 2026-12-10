package enroll

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// pollBody sends one poll and returns the JSON body the server received.
func pollBody(t *testing.T, req PollRequest) map[string]any {
	t.Helper()
	var body []byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","protocol":1}`))
	}))
	defer srv.Close()

	c := newClient(srv.URL, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test server
	if _, err := c.Poll(context.Background(), req); err != nil {
		t.Fatalf("poll: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("poll body is not JSON: %v", err)
	}
	return got
}

// TestPollRequestCarriesTheHostnameWhenSet: the server renames the host
// record from this field, so it must reach the wire under "hostname".
func TestPollRequestCarriesTheHostnameWhenSet(t *testing.T) {
	got := pollBody(t, PollRequest{AgentVersion: "t", Hostname: "LAB-PC-07"})
	if got["hostname"] != "LAB-PC-07" {
		t.Fatalf("hostname = %v, want LAB-PC-07 in %v", got["hostname"], got)
	}
}

// TestPollRequestOmitsTheHostnameWhenEmpty: a name that could not be read is
// absent, not an empty string the server would have to interpret.
func TestPollRequestOmitsTheHostnameWhenEmpty(t *testing.T) {
	got := pollBody(t, PollRequest{AgentVersion: "t"})
	if _, ok := got["hostname"]; ok {
		t.Fatalf("an empty hostname must be omitted, got %v", got)
	}
}
