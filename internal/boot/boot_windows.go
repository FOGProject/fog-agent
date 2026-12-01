//go:build windows

package boot

import (
	"strconv"

	"golang.org/x/sys/windows/registry"
)

// ID is the boot counter Windows keeps in the registry: it goes up by one
// at every boot, a restart under Fast Startup included.
func ID() (string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters`,
		registry.QUERY_VALUE)
	if err != nil {
		return "", err
	}
	defer k.Close()
	n, _, err := k.GetIntegerValue("BootId")
	if err != nil {
		return "", err
	}
	return strconv.FormatUint(n, 10), nil
}
