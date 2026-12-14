package enroll

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The snapin revisions an agent applied survive SaveConfig and Load, keyed
// by entry id (design 0020). A config with none writes no key.
func TestSoftwareRevisionsRoundTrip(t *testing.T) {
	dir := t.TempDir()
	st, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveConfig(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, configFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "software_revisions") {
		t.Errorf("an empty config wrote software_revisions: %s", raw)
	}

	want := map[string]int{"7": 3, "12": 1}
	st.Config.SoftwareRevisions = maps.Clone(want)
	if err := st.SaveConfig(); err != nil {
		t.Fatal(err)
	}
	back, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(back.Config.SoftwareRevisions, want) {
		t.Errorf("loaded %v, want %v", back.Config.SoftwareRevisions, want)
	}
}
