package software

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func skipOnWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("these scripts are /bin/sh")
	}
}

// runScript runs text as a script rule in a fresh folder and returns what
// Detect said and whether the script file was left behind.
func runScript(t *testing.T, text string) (bool, string, error, bool) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "work")
	present, version, err := detect(context.Background(), DetectRule{Type: "script", Value: text}, dir, 7)
	left, _ := filepath.Glob(filepath.Join(dir, "detect-*"))
	return present, version, err, len(left) > 0
}

// Exit 0 is present, and the version is the first non-empty stdout line,
// trimmed, at most 64 characters. The script file is gone afterwards.
func TestDetectScriptExitZeroWithVersion(t *testing.T) {
	skipOnWindows(t)
	present, version, err, left := runScript(t, "echo\necho '  4.2.1  '\necho second\n")
	if !present || version != "4.2.1" || err != nil || left {
		t.Errorf("present %t, version %q, err %v, file left %t", present, version, err, left)
	}
	long := strings.Repeat("v", 100)
	_, version, _, _ = runScript(t, "echo "+long+"\n")
	if version != long[:64] {
		t.Errorf("long version %q, want 64 characters", version)
	}
}

// A non-zero exit is absent, not an error.
func TestDetectScriptExitOneIsAbsent(t *testing.T) {
	skipOnWindows(t)
	present, version, err, left := runScript(t, "echo 1.0\nexit 1\n")
	if present || version != "" || err != nil || left {
		t.Errorf("present %t, version %q, err %v, file left %t", present, version, err, left)
	}
}

// A script past the limit is an error, and its file is still deleted.
func TestDetectScriptTimeout(t *testing.T) {
	skipOnWindows(t)
	old := detectScriptTimeout
	detectScriptTimeout = 200 * time.Millisecond
	t.Cleanup(func() { detectScriptTimeout = old })
	start := time.Now()
	present, _, err, left := runScript(t, "sleep 30\n")
	if present || err == nil || !strings.Contains(err.Error(), "timed out") || left {
		t.Errorf("present %t, err %v, file left %t", present, err, left)
	}
	if time.Since(start) > 10*time.Second {
		t.Errorf("the timeout took %s", time.Since(start))
	}
}

// A script that cannot be written or started is an error, not absent.
func TestDetectScriptCannotRun(t *testing.T) {
	skipOnWindows(t)
	file := filepath.Join(t.TempDir(), "afile")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// The work folder's path is a file, so the script cannot be written.
	if _, _, err := detect(context.Background(), DetectRule{Type: "script", Value: "exit 0"}, file, 7); err == nil {
		t.Error("no error for a work folder that is a file")
	}
	if _, _, err, _ := runScript(t, "  \n"); err == nil {
		t.Error("no error for an empty script")
	}
}

// On a non-Windows OS the Windows rules say they need Windows.
func TestDetectWindowsRulesNeedWindows(t *testing.T) {
	skipOnWindows(t)
	for typ, value := range map[string]string{
		"registry":    `HKLM\SOFTWARE\Acme\VPN\Version`,
		"fileversion": `%ProgramFiles%\Acme\vpn.exe`,
		"msi":         "{12345678-90AB-CDEF-1234-567890ABCDEF}",
	} {
		_, _, err := detect(context.Background(), DetectRule{Type: typ, Value: value}, t.TempDir(), 7)
		if err == nil || err.Error() != "detection type "+typ+" needs Windows" {
			t.Errorf("%s: err %v", typ, err)
		}
	}
}

func TestDetectUnknownType(t *testing.T) {
	if _, _, err := detect(context.Background(), DetectRule{Type: "wmi"}, t.TempDir(), 7); err == nil {
		t.Error("no error for an unknown type")
	}
}

func TestParseRegistryValue(t *testing.T) {
	for _, tc := range []struct {
		in, key, name string
		ok            bool
	}{
		{`HKLM\SOFTWARE\Acme\VPN\Version`, `SOFTWARE\Acme\VPN`, "Version", true},
		{`hklm\SOFTWARE\Acme\Version`, `SOFTWARE\Acme`, "Version", true},
		{`HKEY_LOCAL_MACHINE\SOFTWARE\Acme\Version`, `SOFTWARE\Acme`, "Version", true},
		{`HKLM\SOFTWARE\Acme\`, `SOFTWARE\Acme`, "", true}, // the default value
		{`HKCU\SOFTWARE\Acme\Version`, "", "", false},
		{`HKEY_CURRENT_USER\SOFTWARE\Acme\Version`, "", "", false},
		{`SOFTWARE\Acme\Version`, "", "", false},
		{`HKLM\Version`, "", "", false},
		{`HKLM`, "", "", false},
		{``, "", "", false},
	} {
		key, name, err := parseRegistryValue(tc.in)
		if (err == nil) != tc.ok || key != tc.key || name != tc.name {
			t.Errorf("%q: key %q, name %q, err %v", tc.in, key, name, err)
		}
	}
}

func TestParseProductCode(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		ok       bool
	}{
		{"{12345678-90AB-CDEF-1234-567890ABCDEF}", "{12345678-90AB-CDEF-1234-567890ABCDEF}", true},
		{" {12345678-90ab-cdef-1234-567890abcdef} ", "{12345678-90AB-CDEF-1234-567890ABCDEF}", true},
		{"12345678-90AB-CDEF-1234-567890ABCDEF", "", false},
		{"{12345678-90AB-CDEF-1234-567890ABCDE}", "", false},
		{"{1234567G-90AB-CDEF-1234-567890ABCDEF}", "", false},
		{"{12345678-90AB-CDEF-1234-567890ABCDEF}x", "", false},
		{"", "", false},
	} {
		got, err := parseProductCode(tc.in)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("%q: got %q, err %v", tc.in, got, err)
		}
	}
}

// A malformed rule is an error on every OS, before any Windows read.
func TestDetectMalformedRulesAreErrors(t *testing.T) {
	for _, rule := range []DetectRule{
		{Type: "registry", Value: `HKCU\SOFTWARE\Acme\Version`},
		{Type: "msi", Value: "not-a-guid"},
		{Type: "fileversion", Value: "  "},
	} {
		if _, _, err := detect(context.Background(), rule, t.TempDir(), 7); err == nil || strings.Contains(err.Error(), "needs Windows") {
			t.Errorf("%+v: err %v", rule, err)
		}
	}
}
