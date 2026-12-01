//go:build !linux && !windows && !darwin

package boot

import "errors"

// ID is not supported on this OS.
func ID() (string, error) {
	return "", errors.New("boot id is not available on this OS")
}
