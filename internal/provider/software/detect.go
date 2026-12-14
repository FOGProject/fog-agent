package software

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/FOGProject/fog-agent/internal/procs"
)

// The detection rule types a snapin entry can carry (design 0020).
//
//	registry     HKLM\<key>\<value name>: present when the value exists in
//	             the 64-bit view, else the 32-bit view. The version is the
//	             string data, or a DWORD or QWORD in decimal.
//	fileversion  an absolute path, environment variables expanded: present
//	             when the file exists. The version is its file version
//	             resource as a.b.c.d, "" when it has none.
//	msi          a product code {GUID}: present when the Uninstall key of
//	             that name exists, 64-bit view then 32-bit. The version is
//	             its DisplayVersion.
//	script       script text: present when it exits 0. The version is the
//	             first non-empty stdout line, trimmed, at most 64 characters.
const (
	ruleRegistry    = "registry"
	ruleFileVersion = "fileversion"
	ruleMSI         = "msi"
	ruleScript      = "script"
)

// detectScriptTimeout limits one detection script. A variable so the tests
// do not wait.
var detectScriptTimeout = 60 * time.Second

// maxScriptVersion is the most characters a script's version line keeps.
const maxScriptVersion = 64

// detect runs one rule. id names the entry's script file under workDir.
func detect(ctx context.Context, rule DetectRule, workDir string, id int) (bool, string, error) {
	switch rule.Type {
	case ruleRegistry:
		key, name, err := parseRegistryValue(rule.Value)
		if err != nil {
			return false, "", err
		}
		return readRegistryValue(key, name)
	case ruleFileVersion:
		if strings.TrimSpace(rule.Value) == "" {
			return false, "", errors.New("fileversion rule: the path is empty")
		}
		return readFileVersion(strings.TrimSpace(rule.Value))
	case ruleMSI:
		code, err := parseProductCode(rule.Value)
		if err != nil {
			return false, "", err
		}
		return readMSI(code)
	case ruleScript:
		return detectScript(ctx, rule.Value, workDir, id)
	}
	return false, "", fmt.Errorf("unknown detection type %q", rule.Type)
}

// needsWindows is the error for a Windows-only rule on another OS.
func needsWindows(typ string) error {
	return fmt.Errorf("detection type %s needs Windows", typ)
}

// parseRegistryValue splits HKLM\<key>\<value name> into the key under HKLM
// and the value name. HKEY_LOCAL_MACHINE is the same hive spelled long. An
// empty value name (a trailing backslash) is the key's default value.
func parseRegistryValue(v string) (key, name string, err error) {
	hive, rest, _ := strings.Cut(strings.TrimSpace(v), `\`)
	if !strings.EqualFold(hive, "HKLM") && !strings.EqualFold(hive, "HKEY_LOCAL_MACHINE") {
		return "", "", fmt.Errorf("registry rule %q: the hive must be HKLM", v)
	}
	i := strings.LastIndex(rest, `\`)
	if i <= 0 {
		return "", "", fmt.Errorf(`registry rule %q: write it as HKLM\<key>\<value name>`, v)
	}
	return rest[:i], rest[i+1:], nil
}

// productCode is an MSI product code: a GUID in braces.
var productCode = regexp.MustCompile(`^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$`)

// parseProductCode checks an msi rule's value and returns it upper case, as
// Windows Installer names the Uninstall key.
func parseProductCode(v string) (string, error) {
	v = strings.TrimSpace(v)
	if !productCode.MatchString(v) {
		return "", fmt.Errorf("msi rule %q: the value must be a product code such as {12345678-90AB-CDEF-1234-567890ABCDEF}", v)
	}
	return strings.ToUpper(v), nil
}

// detectScript writes the script under workDir, runs it under
// detectScriptTimeout, and deletes it. Exit 0 is present, with the first
// stdout line as the version. Any other exit code is absent. A timeout, a
// cancelled context, or a script that could not run is an error.
func detectScript(ctx context.Context, text, workDir string, id int) (bool, string, error) {
	if strings.TrimSpace(text) == "" {
		return false, "", errors.New("script rule: the script is empty")
	}
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return false, "", fmt.Errorf("detection script: %w", err)
	}
	path := filepath.Join(workDir, fmt.Sprintf("detect-%d%s", id, scriptExt))
	// Deleted on every path, a failed write included.
	defer os.Remove(path)
	if err := os.WriteFile(path, append([]byte(scriptPrefix), text...), 0o600); err != nil {
		return false, "", fmt.Errorf("detection script: %w", err)
	}
	runCtx, cancel := context.WithTimeout(ctx, detectScriptTimeout)
	defer cancel()
	cmd, err := scriptCommand(runCtx, path)
	if err != nil {
		return false, "", fmt.Errorf("detection script: %w", err)
	}
	out := &headBuffer{max: MaxDetails}
	cmd.Stdout = out
	procs.Attach(cmd)
	cmd.WaitDelay = 2 * time.Second
	err = cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return true, scriptVersion(out.String()), nil
	case errors.Is(runCtx.Err(), context.DeadlineExceeded):
		return false, "", fmt.Errorf("detection script timed out after %s", detectScriptTimeout)
	case runCtx.Err() != nil:
		// Killed because the pass was cancelled: the exit code says
		// nothing about the package.
		return false, "", fmt.Errorf("detection script: %w", runCtx.Err())
	case errors.As(err, &exit):
		return false, "", nil
	}
	return false, "", fmt.Errorf("detection script: %w", err)
}

// scriptVersion is the first non-empty line of out, trimmed, cut to
// maxScriptVersion characters.
func scriptVersion(out string) string {
	for line := range strings.Lines(out) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if utf8.RuneCountInString(line) > maxScriptVersion {
			line = string([]rune(line)[:maxScriptVersion])
		}
		return line
	}
	return ""
}

// headBuffer keeps the first max bytes written: the version is the first
// line, and a script that prints without end must not grow the agent.
type headBuffer struct {
	buf []byte
	max int
}

func (h *headBuffer) Write(p []byte) (int, error) {
	if room := h.max - len(h.buf); room > 0 {
		h.buf = append(h.buf, p[:min(room, len(p))]...)
	}
	return len(p), nil
}

func (h *headBuffer) String() string { return string(h.buf) }
