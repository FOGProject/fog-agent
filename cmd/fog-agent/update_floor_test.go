package main

import (
	"context"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/FOGProject/fog-agent/internal/enroll"
	"github.com/FOGProject/fog-agent/internal/provider/update"
)

func TestProfileUpdateDoesNotInstallABinaryThatCanIgnoreProfiles(t *testing.T) {
	st, err := enroll.Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if got := updateConfig(st).MinDowngrade; got != downgradeFloor(runtime.GOOS, false) {
		t.Fatalf("single-server update floor changed: %q", got)
	}
	if err := st.EnableProfiles(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if got := updateConfig(st).MinDowngrade; got != downgradeFloor(runtime.GOOS, true) {
		t.Fatalf("profile update floor = %q, want %q", got, downgradeFloor(runtime.GOOS, true))
	}
}

// A Windows release from before the state moved finds no state, and obeys
// whoever puts one in ProgramData.
func TestTheDowngradeFloor(t *testing.T) {
	for _, c := range []struct {
		goos     string
		profiles bool
		want     string
	}{
		{"windows", false, firstMovedVersion}, {"windows", true, firstMovedVersion},
		{"linux", false, firstSelfUpdatingVersion}, {"linux", true, firstProfileVersion},
		{"darwin", false, firstSelfUpdatingVersion},
	} {
		if got := downgradeFloor(c.goos, c.profiles); got != c.want {
			t.Errorf("%s, profiles %v: %s, want %s", c.goos, c.profiles, got, c.want)
		}
	}
	if update.Compare(firstMovedVersion, firstProfileVersion) <= 0 {
		t.Error("the Windows floor is below the profile floor")
	}
}

// The downgrade floor must never sit above the oldest release that can
// actually carry a fleet forward, or it forbids the one recovery it exists
// to protect.
//
// A downgrade is the only way back from a build that installs, starts and
// polls perfectly well and then behaves badly (design 0015 sections 9 and
// 11) -- local rollback cannot catch that one, because by every local
// measure the agent is healthy. If the floor excludes every released
// self-updating version, that recovery has nowhere to land.
//
// This went wrong once: the constant read 0.2.0 while 0.2.0 was still the
// expected next release, and self-update then shipped in 0.1.2 -- putting
// the floor above the only version anyone could roll back to.
func TestTheFloorDoesNotExcludeTheFirstSelfUpdatingRelease(t *testing.T) {
	const firstReleaseWithSelfUpdate = "0.1.2"

	cfg := update.Config{
		Current:      "0.9.0", // anything later, so this is a downgrade
		MinDowngrade: firstSelfUpdatingVersion,
		Now:          time.Now, // Run calls this first thing

		// RootCount stays 0 on purpose: the floor is checked BEFORE the
		// signing root, so passing the floor lands on a different
		// refusal. That difference is what this asserts, and it means
		// the test needs no manifest, no network and no keys.
	}
	res, swapped := update.Run(context.Background(),
		update.Desired{Version: firstReleaseWithSelfUpdate}, cfg)

	if swapped {
		t.Fatal("nothing should have been swapped with no signing root")
	}
	if strings.Contains(res.Detail, update.DetailBelowFloor) {
		t.Fatalf("the floor (%s) refuses %s, the first release that shipped "+
			"self-update: rollback recovery has nowhere to land.\ngot: %s",
			firstSelfUpdatingVersion, firstReleaseWithSelfUpdate, res.Detail)
	}
	if !strings.Contains(res.Detail, update.DetailNoSigningRoot) {
		t.Fatalf("expected to get past the floor and stop at the signing-root "+
			"check; got %q", res.Detail)
	}
}

// A build between two releases, or one with no version, counts as older than
// the last release. The floor holds for it too.
func TestTheFloorHoldsForABuildThatIsNotARelease(t *testing.T) {
	for _, current := range []string{"dev", "0.1.51-3-gabc", "0.1.52", "0.1.52-lab1"} {
		res, _ := update.Run(context.Background(), update.Desired{Version: "0.1.51"},
			update.Config{Current: current, MinDowngrade: firstMovedVersion, Now: time.Now})
		if !strings.Contains(res.Detail, update.DetailBelowFloor) {
			t.Errorf("%s may become 0.1.51: %s", current, res.Detail)
		}
	}
}
