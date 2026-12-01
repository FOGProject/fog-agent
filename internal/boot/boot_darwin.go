//go:build darwin

package boot

import "golang.org/x/sys/unix"

// ID is the kernel's boot session UUID, new at every boot.
func ID() (string, error) {
	return unix.Sysctl("kern.bootsessionuuid")
}
