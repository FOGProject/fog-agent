package boot

import "testing"

// The reading is not empty, and two readings in one boot agree.
func TestID(t *testing.T) {
	a, err := ID()
	if err != nil {
		t.Fatal(err)
	}
	if a == "" {
		t.Fatal("boot id is empty")
	}
	b, err := ID()
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Errorf("two readings in one boot differ: %q, %q", a, b)
	}
}
