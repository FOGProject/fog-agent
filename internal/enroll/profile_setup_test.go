package enroll

import (
	"slices"
	"strings"
	"testing"
)

func TestParseProfileSPKIs(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	got, err := ParseProfileSPKIs(b + ", " + a + "\t," + b)
	if err != nil || !slices.Equal(got, []string{a, b}) {
		t.Fatalf("valid list = %v, %v", got, err)
	}
	for _, invalid := range []string{"", strings.ToUpper(a), a[:63], b + "b", "sha256/" + a, a + "\r\n", `"quoted"`, "bad"} {
		if got, err := ParseProfileSPKIs(a + "," + invalid); err == nil || got != nil || !strings.Contains(err.Error(), "entry 2") {
			t.Errorf("invalid second entry %q returned %v, %v", invalid, got, err)
		}
	}
}
