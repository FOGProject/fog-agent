//go:build linux

package boot

import (
	"os"
	"strings"
)

// ID is the kernel's random boot id, new at every boot.
func ID() (string, error) {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}
