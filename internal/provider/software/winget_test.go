package software

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestBackendForWinget(t *testing.T) {
	if _, ok := BackendFor("winget").(*Winget); !ok {
		t.Errorf("BackendFor(winget) = %T, want *Winget", BackendFor("winget"))
	}
}

// The highest version wins numerically, so 1.10 beats 1.9 although it
// sorts lower as a string, and the order of the matches does not matter.
func TestPickWinget(t *testing.T) {
	const (
		v19  = `C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.9.25200.0_x64__8wekyb3d8bbwe\winget.exe`
		v110 = `C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.10.1.0_x64__8wekyb3d8bbwe\winget.exe`
		v12  = `C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.2.10691.0_arm64__8wekyb3d8bbwe\winget.exe`
	)
	for _, matches := range [][]string{{v19, v110, v12}, {v110, v12, v19}, {v12, v19, v110}} {
		if got := PickWinget(matches); got != v110 {
			t.Errorf("PickWinget(%q) = %q, want %q", matches, got, v110)
		}
	}
}

func TestPickWingetNone(t *testing.T) {
	if got := PickWinget(nil); got != "" {
		t.Errorf("PickWinget(nil) = %q, want empty", got)
	}
}

// Two sources and mixed-case ids, in the shape winget export writes.
const wingetExportJSON = `{
  "$schema": "https://aka.ms/winget-packages.schema.2.0.json",
  "CreationDate": "2026-11-25T10:00:00.000-00:00",
  "Sources": [
    {
      "Packages": [
        {"PackageIdentifier": "Mozilla.Firefox", "Version": "133.0"},
        {"PackageIdentifier": "7zip.7zip", "Version": "24.08"}
      ],
      "SourceDetails": {"Argument": "https://cdn.winget.microsoft.com/cache", "Identifier": "Microsoft.Winget.Source_8wekyb3d8bbwe", "Name": "winget", "Type": "Microsoft.PreIndexed.Package"}
    },
    {
      "Packages": [
        {"PackageIdentifier": "Contoso.InternalTool", "Version": "2.1.0"}
      ],
      "SourceDetails": {"Argument": "https://packages.contoso.example/api", "Identifier": "contoso", "Name": "contoso", "Type": "Microsoft.Rest"}
    }
  ],
  "WinGetVersion": "1.10.1"
}`

func TestParseWingetExport(t *testing.T) {
	got, err := ParseWingetExport([]byte(wingetExportJSON))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"mozilla.firefox": "133.0", "7zip.7zip": "24.08", "contoso.internaltool": "2.1.0"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestParseWingetExportInvalid(t *testing.T) {
	if _, err := ParseWingetExport([]byte(`{"Sources": [`)); err == nil {
		t.Error("invalid JSON: got no error")
	}
}

func TestWingetExportArgs(t *testing.T) {
	want := []string{"export", "-o", `C:\Temp\x.json`, "--include-versions", "--accept-source-agreements", "--disable-interactivity"}
	got := WingetExportArgs(`C:\Temp\x.json`)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	for _, a := range got {
		if a == "--source" {
			t.Error("export has --source; it must cover every source")
		}
	}
}

func TestWingetArgs(t *testing.T) {
	common := []string{"--scope", "machine", "--silent", "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity"}
	with := func(head []string, tail ...string) []string {
		return append(append(append([]string{}, head...), common...), tail...)
	}
	cases := []struct {
		name string
		e    Entry
		inst []string
		upg  []string
		rm   []string
	}{
		{
			name: "default source",
			e:    Entry{Package: "Mozilla.Firefox", Version: VersionLatest},
			inst: with([]string{"install", "--id", "Mozilla.Firefox", "--exact", "--source", "winget"}),
			upg:  with([]string{"upgrade", "--id", "Mozilla.Firefox", "--exact", "--source", "winget"}),
			rm:   []string{"uninstall", "--id", "Mozilla.Firefox", "--exact", "--source", "winget", "--scope", "machine", "--silent", "--accept-source-agreements", "--disable-interactivity"},
		},
		{
			name: "custom source",
			e:    Entry{Package: "Contoso.Tool", Source: "contoso"},
			inst: with([]string{"install", "--id", "Contoso.Tool", "--exact", "--source", "contoso"}),
			upg:  with([]string{"upgrade", "--id", "Contoso.Tool", "--exact", "--source", "contoso"}),
			rm:   []string{"uninstall", "--id", "Contoso.Tool", "--exact", "--source", "contoso", "--scope", "machine", "--silent", "--accept-source-agreements", "--disable-interactivity"},
		},
		{
			name: "pinned with extra args",
			e:    Entry{Package: "Mozilla.Firefox", Version: "132.0", Args: `--override "/S /x"`},
			inst: with([]string{"install", "--id", "Mozilla.Firefox", "--exact", "--source", "winget"}, "--version", "132.0", "--override", "/S /x"),
			upg:  with([]string{"upgrade", "--id", "Mozilla.Firefox", "--exact", "--source", "winget"}, "--override", "/S /x"),
			rm:   []string{"uninstall", "--id", "Mozilla.Firefox", "--exact", "--source", "winget", "--scope", "machine", "--silent", "--accept-source-agreements", "--disable-interactivity"},
		},
	}
	for _, c := range cases {
		if got := WingetInstallArgs(c.e); !reflect.DeepEqual(got, c.inst) {
			t.Errorf("%s install: got %q, want %q", c.name, got, c.inst)
		}
		if got := WingetUpgradeArgs(c.e); !reflect.DeepEqual(got, c.upg) {
			t.Errorf("%s upgrade: got %q, want %q", c.name, got, c.upg)
		}
		if got := WingetUninstallArgs(c.e); !reflect.DeepEqual(got, c.rm) {
			t.Errorf("%s uninstall: got %q, want %q", c.name, got, c.rm)
		}
	}
}

// msstore is refused before anything runs: the path does not exist, so a
// run would say something else.
func TestWingetRefusesMsstore(t *testing.T) {
	w := &Winget{Path: "/nonexistent/winget.exe"}
	ctx := context.Background()
	want := "winget cannot use the msstore source from the service; use the winget source or a private REST source"
	for _, src := range []string{"msstore", "MSStore"} {
		e := Entry{Package: "9NBLGGH4NNS1", Source: src}
		for name, r := range map[string]Result{"install": w.Install(ctx, e), "upgrade": w.Upgrade(ctx, e), "uninstall": w.Uninstall(ctx, e)} {
			if r.Status != StatusCannotRun || r.Details != want {
				t.Errorf("%s %s: got %s %q, want cannot_run %q", name, src, r.Status, r.Details, want)
			}
		}
	}
}

func TestWingetUpgradeExit(t *testing.T) {
	// The uint32 forms overflow a 32-bit int as constants (windows/386), so
	// they convert at run time, where 386 wraps them as ExitCode() would.
	notApplicable, next := int64(2316632107), int64(2316632108)
	for _, c := range []struct{ in, want int }{
		{int(notApplicable), 0},
		{-1978335189, 0},
		{0, 0},
		{1, 1},
		{int(next), int(next)},
	} {
		if got := wingetUpgradeExit(c.in); got != c.want {
			t.Errorf("wingetUpgradeExit(%d) = %d, want %d", c.in, got, c.want)
		}
	}
}

// A pinned install that winget turns into a no-op upgrade is recognized.
// Nothing else is.
func TestWingetPinRefused(t *testing.T) {
	pinned := Entry{Package: "7zip.7zip", Version: "25.01"}
	cases := []struct {
		name string
		e    Entry
		r    Result
		want bool
	}{
		{"pinned, amd64 code", pinned, Result{ExitCode: 2316632107}, true},
		{"pinned, 386 code", pinned, Result{ExitCode: -1978335189}, true},
		{"unpinned", Entry{Package: "7zip.7zip"}, Result{ExitCode: 2316632107}, false},
		{"latest", Entry{Package: "7zip.7zip", Version: VersionLatest}, Result{ExitCode: 2316632107}, false},
		{"exit 0", pinned, Result{}, false},
		{"exit 1", pinned, Result{ExitCode: 1}, false},
		{"cannot_run", pinned, Result{Status: StatusCannotRun, ExitCode: 2316632107}, false},
		{"timeout", pinned, Result{Status: StatusTimeout, ExitCode: 2316632107}, false},
	}
	for _, c := range cases {
		if got := wingetPinRefused(c.e, c.r); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// The uninstall-and-retry runs only when another version is installed: not
// when nothing is installed, and not when the pin already is.
func TestWingetOtherVersionInstalled(t *testing.T) {
	pinned := Entry{Package: "7zip.7zip", Version: "26.02"}
	cases := []struct {
		name      string
		installed map[string]string
		want      bool
	}{
		{"newer installed", map[string]string{"7zip.7zip": "26.06.00.0"}, true},
		{"pin installed, zero-padded", map[string]string{"7zip.7zip": "26.02.00.0"}, false},
		{"nothing installed", map[string]string{}, false},
		{"other package only", map[string]string{"mozilla.firefox": "133.0"}, false},
	}
	for _, c := range cases {
		if got := wingetOtherVersionInstalled(pinned, c.installed); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestWingetRoot(t *testing.T) {
	if got := wingetRoot(`C:\Program Files`, `C:\Program Files (x86)`); got != `C:\Program Files` {
		t.Errorf("both set: got %q", got)
	}
	if got := wingetRoot("", `C:\Program Files`); got != `C:\Program Files` {
		t.Errorf("no ProgramW6432: got %q", got)
	}
}

func TestWingetAvailableOffWindows(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has winget")
	}
	ok, why := (&Winget{}).Available()
	if ok || why != "winget runs only on Windows" {
		t.Errorf("got %v %q", ok, why)
	}
}

// Exclusive removal never runs for winget: Keep fails, so nothing goes.
func TestWingetExclusiveRemovesNothing(t *testing.T) {
	if _, _, err := (&Winget{}).Keep(context.Background(), nil, nil); err == nil {
		t.Error("Keep: got no error; exclusive removal would run for winget")
	}
}

// Installed runs the export in winget's own folder, reads the file it
// wrote, and removes it. A shell shim stands in for winget.exe.
func TestWingetInstalledShim(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the shim is a shell script")
	}
	dir := t.TempDir()
	shim := filepath.Join(dir, "winget")
	log := filepath.Join(t.TempDir(), "log")
	// $3 is the -o path. pwd proves the run directory.
	script := "#!/bin/sh\npwd > " + log + "\necho \"$3\" >> " + log + "\ncat > \"$3\" <<'EOF'\n" + wingetExportJSON + "\nEOF\n"
	if err := os.WriteFile(shim, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := (&Winget{Path: shim}).Installed(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got["contoso.internaltool"] != "2.1.0" || len(got) != 3 {
		t.Errorf("got %v", got)
	}
	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("shim log %q", data)
	}
	if want, _ := filepath.EvalSymlinks(dir); lines[0] != dir && lines[0] != want {
		t.Errorf("ran in %q, want %q", lines[0], dir)
	}
	if _, err := os.Stat(lines[1]); !os.IsNotExist(err) {
		t.Errorf("export file %q left behind: %v", lines[1], err)
	}
}

func TestWingetManifestArgs(t *testing.T) {
	e := Entry{Package: "PuTTY.PuTTY", Args: "--override x"}
	got := WingetManifestArgs("upgrade", `C:\state\winget-manifest\entry-7.yaml`, e)
	want := []string{"upgrade", "--manifest", `C:\state\winget-manifest\entry-7.yaml`, "--scope", "machine", "--silent", "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity", "--override", "x"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// A cached entry with no manifest never runs winget and never falls back to
// the internet: it reports cannot_run with the server's reason.
func TestWingetCacheNotReady(t *testing.T) {
	w := &Winget{Path: "/nonexistent/winget.exe", ManifestDir: t.TempDir()}
	ctx := context.Background()
	for msg, want := range map[string]string{
		"index unreachable": "FOG server cache: index unreachable",
		"":                  "FOG server cache: the FOG server has not cached this package yet",
	} {
		e := Entry{Package: "PuTTY.PuTTY", Cache: &Cache{Message: msg}}
		for name, r := range map[string]Result{"install": w.Install(ctx, e), "upgrade": w.Upgrade(ctx, e)} {
			if r.Status != StatusCannotRun || r.Details != want {
				t.Errorf("%s %q: got %s %q, want cannot_run %q", name, msg, r.Status, r.Details, want)
			}
		}
	}
}

func TestParseLocalManifestSetting(t *testing.T) {
	on := `{"$schema":"x","adminSettings":{"LocalManifestFiles":true,"InstallerHashOverride":false}}`
	off := "\xef\xbb\xbf" + `{"adminSettings":{"LocalManifestFiles":false}}`
	if got, err := ParseLocalManifestSetting([]byte(on)); err != nil || !got {
		t.Errorf("on: %v %v", got, err)
	}
	if got, err := ParseLocalManifestSetting([]byte(off)); err != nil || got {
		t.Errorf("off: %v %v", got, err)
	}
	for _, bad := range []string{"not json", `{"userSettingsFile":"x"}`} {
		if _, err := ParseLocalManifestSetting([]byte(bad)); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
}

// wingetCacheShim writes a shell winget that logs each call, answers
// `settings export` with LocalManifestFiles set to the value of on, and logs
// the manifest it is handed so the test sees what winget read.
func wingetCacheShim(t *testing.T, on bool) (shim, log string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the shim is a shell script")
	}
	shim = filepath.Join(t.TempDir(), "winget")
	log = filepath.Join(t.TempDir(), "log")
	state := "false"
	if on {
		state = "true"
	}
	script := "#!/bin/sh\necho \"$*\" >> " + log + "\n" +
		"if [ \"$1 $2\" = \"settings export\" ]; then echo '{\"adminSettings\":{\"LocalManifestFiles\":" + state + "}}'; fi\n" +
		"if [ \"$2\" = \"--manifest\" ]; then echo \"manifest: $(cat \"$3\")\" >> " + log + "; echo installed; fi\n"
	if err := os.WriteFile(shim, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return shim, log
}

// A cached install turns LocalManifestFiles on, installs from the manifest
// file (never the folder), removes the file, and turns the setting back off.
// The server's warning leads the details.
func TestWingetCachedInstallShim(t *testing.T) {
	shim, log := wingetCacheShim(t, false)
	dir := t.TempDir()
	w := &Winget{Path: shim, ManifestDir: filepath.Join(dir, WingetManifestDir)}
	e := Entry{ID: 7, Package: "PuTTY.PuTTY", Cache: &Cache{Manifest: "PackageIdentifier: PuTTY.PuTTY", Message: "could not check for a newer version"}}
	r := w.Install(context.Background(), e)
	if r.Status != "" || r.ExitCode != 0 {
		t.Fatalf("got %s %d %q", r.Status, r.ExitCode, r.Details)
	}
	if !strings.HasPrefix(r.Details, "FOG server cache: could not check for a newer version\n") {
		t.Errorf("the warning does not lead the details: %q", r.Details)
	}
	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, WingetManifestDir, "entry-7.yaml")
	want := []string{
		"settings export",
		"settings --enable LocalManifestFiles",
		"install --manifest " + file + " --scope machine --silent --accept-package-agreements --accept-source-agreements --disable-interactivity",
		"manifest: PackageIdentifier: PuTTY.PuTTY",
		"settings --disable LocalManifestFiles",
	}
	if got := strings.Split(strings.TrimSpace(string(data)), "\n"); !reflect.DeepEqual(got, want) {
		t.Errorf("calls\n got %q\nwant %q", got, want)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Errorf("manifest %q left behind: %v", file, err)
	}
}

// When an admin already turned LocalManifestFiles on, the agent leaves it
// on: no enable, no disable. An upgrade uses upgrade --manifest.
func TestWingetCachedUpgradeKeepsSettingOn(t *testing.T) {
	shim, log := wingetCacheShim(t, true)
	w := &Winget{Path: shim, ManifestDir: t.TempDir()}
	e := Entry{ID: 3, Package: "PuTTY.PuTTY", Version: VersionLatest, Cache: &Cache{Manifest: "m"}}
	if r := w.Upgrade(context.Background(), e); r.Status != "" || strings.HasPrefix(r.Details, "FOG server cache") {
		t.Fatalf("got %s %q", r.Status, r.Details)
	}
	data, _ := os.ReadFile(log)
	got := string(data)
	if strings.Contains(got, "settings --enable") || strings.Contains(got, "settings --disable") {
		t.Errorf("touched a setting the admin keeps on:\n%s", got)
	}
	if !strings.Contains(got, "upgrade --manifest ") {
		t.Errorf("no upgrade --manifest:\n%s", got)
	}
}

// Without a protected folder a cached entry refuses: the manifest must
// never land where a user could place or swap it.
func TestWingetCachedNeedsManifestDir(t *testing.T) {
	w := &Winget{Path: "/nonexistent/winget.exe"}
	r := w.Install(context.Background(), Entry{ID: 1, Package: "PuTTY.PuTTY", Cache: &Cache{Manifest: "m"}})
	if r.Status != StatusCannotRun || r.Details != "FOG server cache: no protected folder for the manifest" {
		t.Errorf("got %s %q", r.Status, r.Details)
	}
}

// An older server sends no cache key, and the entry keeps the source path.
func TestEntryCacheJSON(t *testing.T) {
	var with, without Entry
	if err := json.Unmarshal([]byte(`{"package":"a","cache":{"manifest":"m","message":"w"}}`), &with); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"package":"a"}`), &without); err != nil {
		t.Fatal(err)
	}
	if with.Cache == nil || with.Cache.Manifest != "m" || with.Cache.Message != "w" || without.Cache != nil {
		t.Errorf("with %+v, without %+v", with.Cache, without.Cache)
	}
}

// The server's warning survives a refusal: a host that cannot install from
// the cache still says the cache is stale.
func TestWingetCachedRefusalKeepsWarning(t *testing.T) {
	w := &Winget{Path: "/nonexistent/winget.exe"}
	r := w.Install(context.Background(), Entry{ID: 1, Package: "PuTTY.PuTTY", Cache: &Cache{Manifest: "m", Message: "index unreachable"}})
	want := "FOG server cache: index unreachable\nFOG server cache: no protected folder for the manifest"
	if r.Status != StatusCannotRun || r.Details != want {
		t.Errorf("got %s %q, want cannot_run %q", r.Status, r.Details, want)
	}
}

// A reset that fails is reported, not dropped: the setting stays on, and the
// admin must be able to see that.
func TestWingetCachedReportsFailedReset(t *testing.T) {
	shim, _ := wingetCacheShim(t, false)
	data, err := os.ReadFile(shim)
	if err != nil {
		t.Fatal(err)
	}
	script := strings.Replace(string(data), "#!/bin/sh\n", "#!/bin/sh\nif [ \"$2\" = \"--disable\" ]; then echo 'access denied'; exit 1; fi\n", 1)
	if err := os.WriteFile(shim, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	w := &Winget{Path: shim, ManifestDir: t.TempDir()}
	r := w.Install(context.Background(), Entry{ID: 2, Package: "PuTTY.PuTTY", Cache: &Cache{Manifest: "m"}})
	if !strings.HasSuffix(r.Details, "\nFOG server cache: could not turn LocalManifestFiles back off: access denied") {
		t.Errorf("details %q", r.Details)
	}
}

// A settings export that fails refuses the entry with winget's own stderr
// line, and the manifest never runs.
func TestWingetCachedExportFails(t *testing.T) {
	shim, log := wingetCacheShim(t, false)
	data, err := os.ReadFile(shim)
	if err != nil {
		t.Fatal(err)
	}
	script := strings.Replace(string(data), "#!/bin/sh\n", "#!/bin/sh\nif [ \"$2\" = \"export\" ]; then echo 'settings store locked' >&2; exit 1; fi\n", 1)
	if err := os.WriteFile(shim, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	w := &Winget{Path: shim, ManifestDir: t.TempDir()}
	r := w.Install(context.Background(), Entry{ID: 4, Package: "PuTTY.PuTTY", Cache: &Cache{Manifest: "m"}})
	if r.Status != StatusCannotRun || !strings.HasSuffix(r.Details, ": settings store locked") {
		t.Errorf("got %s %q", r.Status, r.Details)
	}
	if calls, _ := os.ReadFile(log); strings.Contains(string(calls), "--manifest") {
		t.Errorf("the manifest ran after a failed export:\n%s", calls)
	}
}
