//go:build windows

package software

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// scriptExt and scriptPrefix make a detection script a PowerShell file.
// Windows PowerShell 5.1 reads a .ps1 without a byte order mark in the ANSI
// code page, so the BOM keeps non-ASCII text intact.
const (
	scriptExt    = ".ps1"
	scriptPrefix = "\xef\xbb\xbf"
)

// scriptCommand runs a detection script with the system's Windows
// PowerShell, found in the system directory rather than on PATH.
func scriptCommand(ctx context.Context, path string) (*exec.Cmd, error) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	exe := filepath.Join(sys, "WindowsPowerShell", "v1.0", "powershell.exe")
	return exec.CommandContext(ctx, exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path), nil
}

// uninstallKey is where Windows Installer registers a product, under its
// product code. internal/software walks the same key for the inventory.
const uninstallKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`

// views are the two HKLM views, in the order a rule reads them: 64-bit,
// then 32-bit. internal/software/list_windows.go says why both exist.
var views = []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY}

// readRegistryValue reads HKLM\key\name, 64-bit view first.
func readRegistryValue(key, name string) (bool, string, error) {
	for _, view := range views {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, key, registry.QUERY_VALUE|view)
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, "", fmt.Errorf(`registry HKLM\%s: %w`, key, err)
		}
		present, version, err := readValue(k, name)
		k.Close()
		if err != nil {
			return false, "", fmt.Errorf(`registry HKLM\%s\%s: %w`, key, name, err)
		}
		if present {
			return true, version, nil
		}
	}
	return false, "", nil
}

// readValue reads one value of an open key. A string is the version as it
// is; a DWORD or QWORD is the version in decimal; any other type is present
// with no version.
func readValue(k registry.Key, name string) (bool, string, error) {
	_, typ, err := k.GetValue(name, nil)
	if errors.Is(err, registry.ErrNotExist) {
		return false, "", nil
	}
	if err != nil {
		return false, "", err
	}
	switch typ {
	case registry.SZ, registry.EXPAND_SZ:
		s, _, err := k.GetStringValue(name)
		return err == nil, s, err
	case registry.DWORD, registry.QWORD:
		n, _, err := k.GetIntegerValue(name)
		return err == nil, strconv.FormatUint(n, 10), err
	}
	return true, "", nil
}

// readMSI looks for the product code's Uninstall key, 64-bit view first.
// The version is its DisplayVersion, "" when it has none.
func readMSI(code string) (bool, string, error) {
	for _, view := range views {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, uninstallKey+`\`+code, registry.QUERY_VALUE|view)
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, "", fmt.Errorf(`msi %s: %w`, code, err)
		}
		version, _, _ := k.GetStringValue("DisplayVersion")
		k.Close()
		return true, version, nil
	}
	return false, "", nil
}

// readFileVersion expands the environment variables in raw, and reads the
// file's version resource. The path must be absolute after the expansion.
func readFileVersion(raw string) (bool, string, error) {
	path, err := registry.ExpandString(raw)
	if err != nil {
		return false, "", fmt.Errorf("fileversion rule %q: %w", raw, err)
	}
	if !filepath.IsAbs(path) {
		return false, "", fmt.Errorf("fileversion rule %q: the path is not absolute", raw)
	}
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, "", nil
	}
	if err != nil {
		return false, "", fmt.Errorf("fileversion rule %q: %w", raw, err)
	}
	if fi.IsDir() {
		return false, "", fmt.Errorf("fileversion rule %q: %s is a folder, not a file", raw, path)
	}
	return true, fileVersion(path), nil
}

// fileVersion is the file version resource as a.b.c.d, "" when the file has
// none or it cannot be read.
func fileVersion(path string) string {
	size, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil || size == 0 {
		return ""
	}
	buf := make([]byte, size)
	if err := windows.GetFileVersionInfo(path, 0, size, unsafe.Pointer(&buf[0])); err != nil {
		return ""
	}
	var fixed *windows.VS_FIXEDFILEINFO
	var n uint32
	if err := windows.VerQueryValue(unsafe.Pointer(&buf[0]), `\`, unsafe.Pointer(&fixed), &n); err != nil || fixed == nil || n == 0 {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.%d", fixed.FileVersionMS>>16, fixed.FileVersionMS&0xffff, fixed.FileVersionLS>>16, fixed.FileVersionLS&0xffff)
}
