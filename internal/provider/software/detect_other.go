//go:build !windows

package software

import (
	"context"
	"os/exec"
)

// scriptExt and scriptPrefix make a detection script a shell file.
const (
	scriptExt    = ".sh"
	scriptPrefix = ""
)

// scriptCommand runs a detection script with /bin/sh.
func scriptCommand(ctx context.Context, path string) (*exec.Cmd, error) {
	return exec.CommandContext(ctx, "/bin/sh", path), nil
}

// The registry, file version and MSI rules read Windows-only sources.

func readRegistryValue(string, string) (bool, string, error) {
	return false, "", needsWindows(ruleRegistry)
}

func readFileVersion(string) (bool, string, error) {
	return false, "", needsWindows(ruleFileVersion)
}

func readMSI(string) (bool, string, error) {
	return false, "", needsWindows(ruleMSI)
}
