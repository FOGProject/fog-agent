package main

import (
	"slices"
	"testing"

	"github.com/FOGProject/fog-agent/internal/enroll"
	"github.com/FOGProject/fog-agent/internal/provider/hostname"
)

// The poll request carries the name the machine runs under now, with the
// directory context on or off: the server may rename the host record from
// it (protocol-v1.md poll).
func TestPollRequestCarriesTheHostname(t *testing.T) {
	want, err := hostname.Current()
	if err != nil || want == "" {
		t.Skipf("this machine has no readable hostname: %v", err)
	}
	st := &enroll.State{}
	for _, skip := range []bool{true, false} {
		if got := newPollRequest(st, skip).Hostname; got != want {
			t.Errorf("skipDirectory=%v: hostname %q, want %q", skip, got, want)
		}
	}
}

// The poll request declares the software-backends feature, with the
// directory context on or off, so the server may send non-choco entries.
func TestPollRequestDeclaresSoftwareBackends(t *testing.T) {
	st := &enroll.State{}
	for _, skip := range []bool{true, false} {
		req := newPollRequest(st, skip)
		if !slices.Contains(req.Features, enroll.SoftwareBackendsFeature) {
			t.Errorf("skipDirectory=%v: features %q lack %q", skip, req.Features, enroll.SoftwareBackendsFeature)
		}
	}
}
