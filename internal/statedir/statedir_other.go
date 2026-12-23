//go:build !windows

package statedir

import (
	"os"
	"path/filepath"
)

// Only root can make the state folder's parent here, so there is nothing to
// check and nothing to move.

func Prepare(string, bool) ([]string, error) { return nil, nil }

func Unconfirmed(string) (string, error) { return "", nil }

func Confirm(string) error { return nil }

func Undo(_ string, revert func() error) error { return revert() }

func Make(path string) error { return os.MkdirAll(path, 0o700) }

func RunDir(dir string) (string, error) { return dir, nil }

func LogDir(dir string) string { return filepath.Dir(filepath.Clean(dir)) }
