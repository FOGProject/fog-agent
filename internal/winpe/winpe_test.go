package winpe

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// The header bytes follow WIMHEADER_V1_PACKED: ImageTag at 0, dwBootIndex
// at 0x78.
func TestBootIndex(t *testing.T) {
	header := func(magic string, index uint32) []byte {
		b := make([]byte, 208)
		copy(b, magic)
		binary.LittleEndian.PutUint32(b[0x78:], index)
		return b
	}
	for _, c := range []struct {
		name  string
		bytes []byte
		want  uint32
	}{
		{"bootable", header("MSWIM\x00\x00\x00", 2), 2},
		{"no boot image", header("MSWIM\x00\x00\x00", 0), 0},
		{"bad magic", header("MSWIX\x00\x00\x00", 1), 0},
		{"cut short", header("MSWIM\x00\x00\x00", 1)[:0x79], 0},
	} {
		path := filepath.Join(t.TempDir(), "boot.wim")
		if err := os.WriteFile(path, c.bytes, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := bootIndex(path)
		if got != c.want || (err != nil) != (c.want == 0) {
			t.Errorf("%s: index %d, error %v; want %d", c.name, got, err, c.want)
		}
	}
}
