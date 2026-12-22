//go:build !windows

package winpe

import "context"

// OS is the real system. Only Windows has one.
func OS() System { return unsupported{} }

type unsupported struct{}

func (unsupported) NativeArch() (string, error)             { return "", ErrUnsupported }
func (unsupported) UEFI() (bool, error)                     { return false, ErrUnsupported }
func (unsupported) Security(string) (Security, error)       { return Security{}, ErrUnsupported }
func (unsupported) VolumeOf(string) (string, string, error) { return "", "", ErrUnsupported }
func (unsupported) FreeSpace(string) (uint64, error)        { return 0, ErrUnsupported }
func (unsupported) Protected(context.Context, string) (bool, error) {
	return false, ErrUnsupported
}
func (unsupported) Restrict(string) error                              { return ErrUnsupported }
func (unsupported) DISM(context.Context, ...string) error              { return ErrUnsupported }
func (unsupported) BCDEdit(context.Context, ...string) ([]byte, error) { return nil, ErrUnsupported }
