package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/FOGProject/fog-agent/internal/enroll"
	"github.com/FOGProject/fog-agent/internal/provider/directoryjoin"
)

// resultRecorder is a FOG server that records each result request. fail makes
// it answer 500.
type resultRecorder struct {
	requests []map[string]json.RawMessage
	fail     bool
}

func (rr *resultRecorder) client(t *testing.T) *enroll.Client {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode result request: %v", err)
		}
		rr.requests = append(rr.requests, request)
		if rr.fail {
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "error", "error": "down"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
	}))
	t.Cleanup(server.Close)
	return &enroll.Client{ServerURL: server.URL, HTTP: server.Client()}
}

// Forum 18352: a workgroup PC refused the server's plan on every poll, and
// the hold on the rename and the join showed nowhere on the server. The hold
// is reported once, after it holds two polls in a row, as an item-less
// directory result: an item would stamp a join attempt and its cooldown.
func TestHoldReporterReportsOnceAfterTwoPolls(t *testing.T) {
	rr := &resultRecorder{}
	c := rr.client(t)
	h := &holdReporter{}
	line := rejoinHoldLine(nil, errors.New(domainMismatch("rename", "corp.example", "")))

	h.observe(context.Background(), c, "abc", line, &sayer{})
	if len(rr.requests) != 0 {
		t.Fatalf("first poll reported %d results, want 0", len(rr.requests))
	}
	for i := 0; i < 3; i++ {
		h.observe(context.Background(), c, "abc", line, &sayer{})
	}
	if len(rr.requests) != 1 {
		t.Fatalf("reported %d results over four polls, want 1", len(rr.requests))
	}
	got := rr.requests[0]
	if _, ok := got["item"]; ok {
		t.Fatalf("hold result carries an item, which starts the join cooldown: %v", got)
	}
	var capability, status, detail string
	_ = json.Unmarshal(got["capability"], &capability)
	_ = json.Unmarshal(got["status"], &status)
	_ = json.Unmarshal(got["detail"], &detail)
	if capability != "directory" || status != "failed" {
		t.Fatalf("capability %q status %q, want directory failed", capability, status)
	}
	if !strings.Contains(detail, "rename and domain join held") || !strings.Contains(detail, "this PC is in a workgroup") {
		t.Fatalf("detail does not say what holds and why: %q", detail)
	}
}

// A block that the next poll clears is not reported, and a hold that clears
// and comes back is reported again.
func TestHoldReporterSkipsTransientAndReportsRecurrence(t *testing.T) {
	rr := &resultRecorder{}
	c := rr.client(t)
	h := &holdReporter{}
	transient := rejoinHoldLine(&directoryjoin.RejoinPlan{Phase: "blocked", Reason: "directory_observation_required"}, nil)
	held := rejoinHoldLine(nil, errors.New("directory rejoin requires server confirmation"))

	for _, line := range []string{transient, "", held, held, "", held, held} {
		h.observe(context.Background(), c, "abc", line, &sayer{})
	}
	if len(rr.requests) != 2 {
		t.Fatalf("reported %d results, want 2 (the hold, then its recurrence)", len(rr.requests))
	}
}

// A report the server did not take is tried again on the next poll.
func TestHoldReporterRetriesFailedReport(t *testing.T) {
	rr := &resultRecorder{fail: true}
	c := rr.client(t)
	h := &holdReporter{}
	line := rejoinHoldLine(&directoryjoin.RejoinPlan{Phase: "blocked", Reason: "directory_dc_unreachable"}, nil)

	h.observe(context.Background(), c, "abc", line, &sayer{})
	h.observe(context.Background(), c, "abc", line, &sayer{})
	rr.fail = false
	h.observe(context.Background(), c, "abc", line, &sayer{})
	h.observe(context.Background(), c, "abc", line, &sayer{})
	if len(rr.requests) != 2 {
		t.Fatalf("sent %d results, want 2 (the failed one, then the retry)", len(rr.requests))
	}
}

func TestRejoinHoldLine(t *testing.T) {
	if got := rejoinHoldLine(nil, nil); got != "" {
		t.Fatalf("no plan and no error: %q, want empty", got)
	}
	if got := rejoinHoldLine(&directoryjoin.RejoinPlan{Phase: "ready"}, nil); got != "" {
		t.Fatalf("a ready plan holds nothing the server cannot see: %q", got)
	}
	got := rejoinHoldLine(&directoryjoin.RejoinPlan{Phase: "blocked", Reason: "directory_dc_unreachable"}, nil)
	if !strings.HasPrefix(got, "directory rejoin: blocked (directory_dc_unreachable): ") {
		t.Fatalf("blocked line: %q", got)
	}
}

func TestDomainMismatchNamesBothSides(t *testing.T) {
	cases := []struct {
		op, planned, observed, want string
	}{
		{"rename", "corp.example", "", "the server planned a rename in domain corp.example, and this PC is in a workgroup"},
		{"rebind", "corp.example", "old.example", "the server planned a rebind in domain corp.example, and this PC is in domain old.example"},
		{"join", "corp.example", "old.example", "the server planned a join, and this PC is in domain old.example"},
	}
	for _, c := range cases {
		got := domainMismatch(c.op, c.planned, c.observed)
		if !strings.HasPrefix(got, "directory rejoin domain mismatch: ") || !strings.Contains(got, c.want) {
			t.Fatalf("%s: %q does not contain %q", c.op, got, c.want)
		}
		if !strings.HasSuffix(got, "; check the host's Active Directory tab in FOG") {
			t.Fatalf("%s: %q does not say what to check", c.op, got)
		}
	}
}

// The poll loop's rejoin step reports the hold: two polls with the same
// blocked plan send one item-less directory result.
func TestRejoinPollReportsAHold(t *testing.T) {
	rr := &resultRecorder{}
	c := rr.client(t)
	st, err := enroll.Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st.Config.HostID = 177
	holds := &holdReporter{}
	plan := &directoryjoin.RejoinPlan{Phase: "blocked", Reason: "directory_dc_unreachable"}
	for i := 0; i < 2; i++ {
		if refused := rejoinPoll(context.Background(), st, c, plan, "abc", holds, &sayer{}); refused {
			t.Fatalf("poll %d: a blocked plan is not a refusal", i+1)
		}
	}
	if len(rr.requests) != 1 {
		t.Fatalf("two polls of a blocked plan sent %d results, want 1", len(rr.requests))
	}
	if _, ok := rr.requests[0]["item"]; ok {
		t.Fatalf("hold result carries an item: %v", rr.requests[0])
	}
}
