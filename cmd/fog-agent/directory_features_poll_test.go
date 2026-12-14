package main

import (
	"slices"
	"testing"

	"github.com/FOGProject/fog-agent/internal/enroll"
	"github.com/FOGProject/fog-agent/internal/identity"
)

// The server lets a cleared failed marker through only for a poll that
// declares the feature (forum 18363). Without it, the clear never reaches
// the agent and the PC stays blocked.
func TestDirectoryPollDeclaresClearedFailureFeature(t *testing.T) {
	was, wasIdentity := directoryOn, readIdentity
	t.Cleanup(func() { directoryOn, readIdentity = was, wasIdentity })
	directoryOn = true
	readIdentity = func() identity.Host { return identity.Host{} }
	st, err := enroll.Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var r enroll.PollRequest
	attachDirectoryContext(st, &r)
	if !slices.Contains(r.Features, enroll.DirectoryClearedFailureFeature) {
		t.Fatalf("poll features %v lack %s", r.Features, enroll.DirectoryClearedFailureFeature)
	}
}
