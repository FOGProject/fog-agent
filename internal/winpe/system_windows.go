//go:build windows

package winpe

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/FOGProject/fog-agent/internal/procs"
)

// OS is the real system.
func OS() System { return windowsSystem{} }

type windowsSystem struct{}

// command is a tool from the system directory, never from PATH, with its
// arguments as they are: no shell reads them.
func command(ctx context.Context, tool string, args ...string) (*exec.Cmd, error) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, filepath.Join(sys, tool), args...)
	procs.Attach(cmd)
	cmd.WaitDelay = 2 * time.Second
	return cmd, nil
}

// run is a tool's whole output, stderr included.
func run(ctx context.Context, tool string, args ...string) ([]byte, error) {
	cmd, err := command(ctx, tool, args...)
	if err != nil {
		return nil, err
	}
	return cmd.CombinedOutput()
}

func (windowsSystem) DISM(ctx context.Context, args ...string) error {
	_, err := run(ctx, "Dism.exe", args...)
	return err
}

func (windowsSystem) BCDEdit(ctx context.Context, args ...string) ([]byte, error) {
	return run(ctx, "bcdedit.exe", args...)
}

// Security reads the owner and every access entry of path. It opens a link
// itself: a read by name would answer for the folder it points to.
func (windowsSystem) Security(path string) (Security, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return Security{}, err
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return Security{}, err
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return Security{}, err
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return Security{}, err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return Security{}, errors.New("no readable owner")
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return Security{}, errors.New("no readable access list")
	}
	s := Security{Owner: owner.String(), Link: info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0}
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return Security{}, err
		}
		entry := ACE{Type: ace.Header.AceType, Flags: ace.Header.AceFlags, Mask: uint32(ace.Mask)}
		// Only these two types have the SID at SidStart.
		if entry.Type == aceAllowed || entry.Type == aceDenied {
			entry.SID = (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		}
		s.ACEs = append(s.ACEs, entry)
	}
	return s, nil
}

// Restrict grants by SID, as restrictDir does, so the names need no
// localizing.
func (windowsSystem) Restrict(dir string) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, err := run(ctx, "icacls.exe", dir, "/inheritance:r",
		"/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)RX")
	return err
}

// NativeArch asks IsWow64Process2: the older calls answer x64 to an x64
// process emulated on ARM64.
func (windowsSystem) NativeArch() (string, error) {
	var process, native uint16
	if err := windows.IsWow64Process2(windows.CurrentProcess(), &process, &native); err != nil {
		return "", err
	}
	switch native {
	case 0x8664: // IMAGE_FILE_MACHINE_AMD64
		return "amd64", nil
	case 0xaa64: // IMAGE_FILE_MACHINE_ARM64
		return "arm64", nil
	}
	return "x86", nil
}

var getFirmwareType = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetFirmwareType")

func (windowsSystem) UEFI() (bool, error) {
	if err := getFirmwareType.Find(); err != nil {
		return false, err
	}
	var kind uint32
	r, _, err := getFirmwareType.Call(uintptr(unsafe.Pointer(&kind)))
	if r == 0 {
		return false, err
	}
	switch kind {
	case 1: // FirmwareTypeBios
		return false, nil
	case 2: // FirmwareTypeUefi
		return true, nil
	}
	return false, errors.New("unknown firmware type")
}

var driveLetter = regexp.MustCompile(`^[A-Za-z]:$`)

// VolumeOf follows mount points. A volume with no letter of its own cannot
// be named as [C:] in the BCD, so it is an error.
func (windowsSystem) VolumeOf(path string) (string, string, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", "", err
	}
	buf := make([]uint16, windows.MAX_PATH+1)
	if err := windows.GetVolumePathName(p, &buf[0], uint32(len(buf))); err != nil {
		return "", "", err
	}
	root := windows.UTF16ToString(buf)
	drive := strings.TrimSuffix(root, `\`)
	if !driveLetter.MatchString(drive) || len(path) < len(root) || !strings.EqualFold(path[:len(root)], root) {
		return "", "", errors.New("not on a lettered volume")
	}
	return drive, `\` + path[len(root):], nil
}

func (windowsSystem) FreeSpace(dir string) (uint64, error) {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, err
	}
	var free uint64
	if err := windows.GetDiskFreeSpaceEx(p, &free, nil, nil); err != nil {
		return 0, err
	}
	return free, nil
}

// protectedScript prints "off" only for a volume that is not protected and
// fully decrypted, or on a machine with no BitLocker WMI namespace. It
// reads numbers, never localized text.
const protectedScript = `$ErrorActionPreference = 'Stop'
try {
  if (-not (Get-CimInstance -Namespace 'root\cimv2\Security' -ClassName __NAMESPACE -Filter "Name='MicrosoftVolumeEncryption'")) { 'off'; exit 0 }
  $v = Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -Filter "DriveLetter='DRIVE'"
  if (-not $v) { exit 1 }
  $c = Invoke-CimMethod -InputObject $v -MethodName GetConversionStatus
  if ($c.ReturnValue -ne 0) { exit 1 }
  if ($v.ProtectionStatus -eq 0 -and $c.ConversionStatus -eq 0) { 'off' } else { 'on' }
} catch { exit 1 }`

func (windowsSystem) Protected(ctx context.Context, drive string) (bool, error) {
	if !driveLetter.MatchString(drive) {
		return false, errors.New("not a drive letter")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd, err := command(ctx, `WindowsPowerShell\v1.0\powershell.exe`, "-NoProfile", "-NonInteractive", "-Command",
		strings.Replace(protectedScript, "DRIVE", drive, 1))
	if err != nil {
		return false, err
	}
	// Stdout only: a warning on stderr must not spoil the answer.
	out, err := cmd.Output()
	if err != nil {
		return false, err
	}
	switch strings.TrimSpace(string(out)) {
	case "off":
		return false, nil
	case "on":
		return true, nil
	}
	return false, errors.New("unexpected answer")
}
