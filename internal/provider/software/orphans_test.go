package software

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// The forum 18351 shape: removing the putty meta package must also remove
// putty.portable, which holds the program, and nothing anything else needs.
func TestChocoOrphans(t *testing.T) {
	lib := t.TempDir()
	writeNuspec(t, lib, "putty", "putty.portable", "chocolatey-core.extension")
	writeNuspec(t, lib, "putty.portable", "vcredist")
	writeNuspec(t, lib, "vcredist")
	writeNuspec(t, lib, "chocolatey-core.extension")
	writeNuspec(t, lib, "chocolatey")
	writeNuspec(t, lib, "other", "vcredist")
	installed := map[string]string{"putty": "1", "putty.portable": "1", "vcredist": "1", "chocolatey-core.extension": "1", "chocolatey": "2"}
	entries := []Entry{{Package: "putty", State: StateAbsent}}
	c := &Choco{libDir: lib}

	got, err := c.Orphans(context.Background(), "putty", entries, installed)
	if want := []string{"putty.portable", "vcredist"}; err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v %v, want %v (dependent before its dependency, extension kept)", got, err, want)
	}

	// Another installed package still needs vcredist.
	installed["other"] = "1"
	got, _ = c.Orphans(context.Background(), "putty", entries, installed)
	if want := []string{"putty.portable"}; !reflect.DeepEqual(got, want) {
		t.Errorf("shared dependency: got %v, want %v", got, want)
	}
	delete(installed, "other")

	// An entry that names a dependency manages it, present or absent.
	for _, state := range []string{StatePresent, StateAbsent} {
		named := append(entries, Entry{Package: "Putty.Portable", State: state})
		got, _ = c.Orphans(context.Background(), "putty", named, installed)
		if want := []string{"vcredist"}; state == StateAbsent && !reflect.DeepEqual(got, want) {
			t.Errorf("absent entry names it: got %v, want %v", got, want)
		}
		if state == StatePresent && len(got) != 0 {
			t.Errorf("present entry names it: got %v, want nothing (its closure is kept)", got)
		}
	}

	// A retained (disabled) entry's package is managed, so not an orphan.
	retained := append(entries, RetainedEntries("choco", Policy{Retain: []RetainItem{{Backend: "choco", Package: "putty.portable"}}})...)
	if got, _ = c.Orphans(context.Background(), "putty", retained, installed); len(got) != 0 {
		t.Errorf("retained: got %v, want nothing", got)
	}

	// A nuspec that cannot be read means the set is unknown.
	if _, err := c.Orphans(context.Background(), "missing", entries, map[string]string{"missing": "1"}); err == nil {
		t.Error("an unreadable nuspec must be an error")
	}
	// An unrelated broken package: the set is unknown when there are
	// dependencies, and does not matter when there are none.
	installed["broken"] = "1"
	if _, err := c.Orphans(context.Background(), "putty", entries, installed); err == nil {
		t.Error("an unreadable nuspec of another package must be an error")
	}
	writeNuspec(t, lib, "plain")
	installed["plain"] = "1"
	if got, err := c.Orphans(context.Background(), "plain", entries, installed); err != nil || got != nil {
		t.Errorf("no dependencies: got %v %v, want nil nil", got, err)
	}
}

// orphanFake is the fake backend with an Orphaner.
type orphanFake struct {
	fake
	orphans []string
	err     error
}

func (o *orphanFake) Orphans(context.Context, string, []Entry, map[string]string) ([]string, error) {
	o.calls = append(o.calls, "orphans")
	return o.orphans, o.err
}

func TestConvergeRemovesOrphans(t *testing.T) {
	o := &orphanFake{fake: fake{available: true, installed: map[string]string{"putty": "1", "putty.portable": "1"}}, orphans: []string{"putty.portable"}}
	reps := Converge(context.Background(), o, []Entry{{Package: "putty", State: StateAbsent}})
	if want := []string{"list", "list", "orphans", "uninstall:putty", "uninstall:putty.portable", "list"}; !reflect.DeepEqual(o.calls, want) {
		t.Fatalf("calls %q, want %q", o.calls, want)
	}
	r := reps[0]
	if r.Status != StatusRemoved || r.ExitCode != 0 || !strings.Contains(r.Details, "dependency putty.portable: exit 0") {
		t.Errorf("report %+v", r)
	}
}

func TestConvergeOrphanFailureIsTheResult(t *testing.T) {
	o := &orphanFake{fake: fake{available: true, installed: map[string]string{"putty": "1", "putty.portable": "1"}, exit: map[string]int{"putty.portable": 1}}, orphans: []string{"putty.portable"}}
	r := Converge(context.Background(), o, []Entry{{Package: "putty", State: StateAbsent}})[0]
	if r.ExitCode != 1 {
		t.Errorf("a failed dependency removal must fail the entry, got exit %d", r.ExitCode)
	}
}

func TestConvergeOrphansNotRemovedWhenEntryFailsOrSetUnknown(t *testing.T) {
	o := &orphanFake{fake: fake{available: true, installed: map[string]string{"putty": "1", "putty.portable": "1"}, exit: map[string]int{"putty": 1603}}, orphans: []string{"putty.portable"}}
	Converge(context.Background(), o, []Entry{{Package: "putty", State: StateAbsent}})
	if got := uninstalls(&o.fake); !reflect.DeepEqual(got, []string{"putty"}) {
		t.Errorf("failed entry: uninstalled %v", got)
	}
	// An unknown set removes nothing: a success there would be the false
	// report of forum 18351.
	o = &orphanFake{fake: fake{available: true, installed: map[string]string{"putty": "1", "putty.portable": "1"}}, orphans: []string{"putty.portable"}, err: errors.New("nuspec missing")}
	r := Converge(context.Background(), o, []Entry{{Package: "putty", State: StateAbsent}})[0]
	if got := uninstalls(&o.fake); len(got) != 0 || r.Status != StatusCannotRun || !strings.Contains(r.Details, "nuspec missing") {
		t.Errorf("unknown set: uninstalled %v, report %+v", got, r)
	}
}

// Converge hands the retained entries to Orphans with the assigned ones.
func TestConvergePassesRetainedToOrphans(t *testing.T) {
	o := &recordingOrphaner{orphanFake: orphanFake{fake: fake{available: true, installed: map[string]string{"putty": "1"}}}}
	Converge(context.Background(), o, []Entry{{Package: "putty", State: StateAbsent}}, Entry{Package: "putty.portable", State: stateRetained})
	if len(o.got) != 2 || o.got[1].Package != "putty.portable" {
		t.Errorf("Orphans saw %+v", o.got)
	}
}

type recordingOrphaner struct {
	orphanFake
	got []Entry
}

func (r *recordingOrphaner) Orphans(_ context.Context, _ string, entries []Entry, _ map[string]string) ([]string, error) {
	r.got = entries
	return nil, nil
}

// An earlier entry in the pass already took the package as an orphan.
func TestConvergeOrphanAlreadyRemovedIsANoOp(t *testing.T) {
	o := &orphanFake{fake: fake{available: true, installed: map[string]string{"putty": "1", "putty.portable": "1"}}, orphans: []string{"putty.portable"}}
	reps := Converge(context.Background(), o, []Entry{{Package: "putty", State: StateAbsent}, {Package: "putty.portable", State: StateAbsent}})
	if got := uninstalls(&o.fake); !reflect.DeepEqual(got, []string{"putty", "putty.portable"}) {
		t.Errorf("uninstalled %v", got)
	}
	if r := reps[1]; r.Status != StatusRemoved || r.ExitCode != 0 || !strings.Contains(r.Details, "already removed") {
		t.Errorf("report %+v", r)
	}
}
