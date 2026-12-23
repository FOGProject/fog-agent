package statedir

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	local  = "S-1-5-18"
	admins = "S-1-5-32-544"
	users  = "S-1-5-32-545"
	user   = "S-1-5-21-1-2-3-1007"
	full   = 0x1f01ff
)

// machine is a Place on real files. says overrides who owns a path.
type machine struct {
	Place
	t         *testing.T
	says      map[string]Info
	installed bool
	made      []string
}

func newMachine(t *testing.T) *machine {
	root := t.TempDir()
	m := &machine{t: t, says: map[string]Info{}, installed: true}
	m.Place = Place{
		Dir:       filepath.Join(root, "Program Files", "FOG", "agent"),
		Old:       filepath.Join(root, "ProgramData", "FOG", "agent"),
		Installed: func() bool { return m.installed },
		Make: func(p string) error {
			m.made = append(m.made, filepath.Base(p))
			return os.MkdirAll(p, 0o700)
		},
		Read: func(p string) (Info, error) {
			if i, ok := m.says[p]; ok {
				return i, nil
			}
			fi, err := os.Lstat(p)
			if err != nil {
				return Info{}, nil
			}
			return Info{Exists: true, Dir: fi.IsDir(), Owner: local, ACEs: inherited}, nil
		},
		Name: func(sid string) string { return sid },
	}
	return m
}

// inherited is what ProgramData gives a new folder, less the part that lets
// users add files: SYSTEM, Administrators, and Users who may read.
var inherited = []ACE{{Mask: full, SID: local}, {Mask: full, SID: admins}, {Mask: 0x1200a9, SID: users}, {Flags: 0x0b, Mask: 0x10000000, SID: creatorOwner}}

func (m *machine) write(path, text string) {
	m.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		m.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		m.t.Fatal(err)
	}
}

func (m *machine) oldState() {
	m.write(filepath.Join(m.Old, configFile), "server A")
	m.write(filepath.Join(m.Old, "key.pem"), "key")
	m.write(filepath.Join(m.Old, "profiles", "pin", "cert.pem"), "cert")
	m.write(filepath.Join(m.Old, "snapins", "3", "big.exe"), "payload")
	m.write(filepath.Join(m.Old, "winget-manifest", "m.yaml"), "download")
}

func (m *machine) prepare(reinstall bool) []string {
	m.t.Helper()
	notes, err := m.Prepare(reinstall)
	if err != nil {
		m.t.Fatal(err)
	}
	return notes
}

// unconfirmed is Unconfirmed, with "error" for an error.
func (m *machine) unconfirmed() string {
	old, err := m.Unconfirmed()
	if err != nil {
		return "error"
	}
	return old
}

func (m *machine) has(dir, name, want string) {
	m.t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil && want != "" || string(b) != want {
		m.t.Fatalf("%s in %s = %q, %v; want %q", name, dir, b, err, want)
	}
}

func TestAHealthyStateMovesOnce(t *testing.T) {
	m := newMachine(t)
	m.oldState()
	if notes := m.prepare(false); len(notes) != 1 || !strings.Contains(notes[0], "moved from") {
		t.Fatalf("notes = %q", notes)
	}
	m.has(m.Dir, configFile, "server A")
	m.has(m.Dir, "key.pem", "key")
	m.has(m.Dir, "profiles/pin/cert.pem", "cert")
	if exists(filepath.Join(m.Dir, "snapins")) || exists(filepath.Join(m.Dir, "winget-manifest")) {
		t.Error("a download folder was copied")
	}
	m.has(m.Old, configFile, "server A")
	if !slices.Equal(m.made, []string{"agent.new"}) {
		t.Errorf("made %q, want the copy in a folder of its own first", m.made)
	}
	m.write(filepath.Join(m.Dir, configFile), "changed since")
	if notes := m.prepare(true); len(notes) != 0 {
		t.Errorf("a second start said %q", notes)
	}
	m.has(m.Dir, configFile, "changed since")
}

func TestAFirstInstallNeverReadsTheOldFolder(t *testing.T) {
	m := newMachine(t)
	m.installed = false
	m.oldState()
	m.Read = func(p string) (Info, error) { t.Fatalf("read %s", p); return Info{}, nil }
	if notes := m.prepare(true); len(notes) != 1 || !strings.Contains(notes[0], "is not used") {
		t.Errorf("notes = %q", notes)
	}
	m.has(m.Dir, configFile, "")
	if !slices.Equal(m.made, []string{"agent"}) {
		t.Errorf("made %q", m.made)
	}
}

func TestAnOldFolderThatSomebodyCouldChangeIsRefused(t *testing.T) {
	dir := func(owner string, aces ...ACE) Info {
		return Info{Exists: true, Dir: true, Owner: owner, ACEs: append(slices.Clone(inherited), aces...)}
	}
	file := func(owner string, aces ...ACE) Info { i := dir(owner, aces...); i.Dir = false; return i }
	link := dir(local)
	link.Link = true
	grant := func(mask uint32) ACE { return ACE{Mask: mask, SID: users} }
	for name, tc := range map[string]struct {
		path string
		info Info
	}{
		"a user owns FOG":                   {"..", dir(user)},
		"a user owns agent":                 {".", dir(user)},
		"a user owns config.json":           {configFile, file(user)},
		"a user owns a file further down":   {"profiles/pin/cert.pem", file(user)},
		"a user owns a folder further down": {"profiles", dir(user)},
		"no owner":                          {".", dir("")},
		"FOG is a link":                     {"..", link},
		"agent is a link":                   {".", link},
		"a file is a link":                  {configFile, func() Info { i := file(local); i.Link = true; return i }()},
		"FOG is a file":                     {"..", file(local)},
		"users may delete in FOG":           {"..", dir(local, grant(0x40))},
		"users may delete FOG":              {"..", dir(local, grant(0x10000))},
		"users may change FOG's list":       {"..", dir(local, grant(0x40000))},
		"users may take FOG":                {"..", dir(local, grant(0x80000))},
		"users have everything on FOG":      {"..", dir(local, grant(0x10000000))},
		"users may add files to agent":      {".", dir(admins, grant(0x2))},
		"users may add folders to agent":    {".", dir(admins, grant(0x4))},
		"users may write agent":             {".", dir(admins, grant(0x40000000))},
		"users may write new files":         {".", dir(admins, ACE{Flags: aceInheritOnly | 3, Mask: 0x2, SID: users})},
		"users may write config.json":       {configFile, file(local, grant(0x2))},
		"an entry of an unknown type":       {".", dir(admins, ACE{Type: 9})},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			m.oldState()
			m.says[filepath.Join(m.Old, tc.path)] = tc.info
			_, err := m.Prepare(false)
			if err == nil || !strings.Contains(err.Error(), "SERVER") {
				t.Fatalf("err = %v, want a refusal that names SERVER", err)
			}
			if exists(m.Dir) {
				t.Fatal("a refusal left a state folder")
			}
			// The administrator installs again and names the server.
			if notes := m.prepare(true); len(notes) != 1 || !strings.Contains(notes[0], "enrolls again") {
				t.Fatalf("notes = %q", notes)
			}
			m.has(m.Dir, configFile, "")
			m.has(m.Dir, "key.pem", "")
			m.has(m.Old, configFile, "server A")
		})
	}
}

// A power loss during the DISM mount leaves files of TrustedInstaller there.
func TestALeftoverWinPEMountDoesNotStopTheStart(t *testing.T) {
	m := newMachine(t)
	m.oldState()
	left := filepath.Join(m.Old, "winpe", "default", "mount", "ntdll.dll")
	m.write(left, "dll")
	m.says[left] = Info{Exists: true, Owner: "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"}
	if err := m.CheckOld(); err != nil {
		t.Error(err)
	}
	m.prepare(false)
	m.has(m.Dir, configFile, "server A")
	if exists(filepath.Join(m.Dir, "winpe")) {
		t.Error("the staged WinPE was copied")
	}
}

func TestWhatDoesNotMakeAFolderUnsafe(t *testing.T) {
	for name, ace := range map[string]ACE{
		"users may add files next to agent": {Mask: 0x116, SID: users},
		"a denial":                          {Type: aceDenied, Mask: full, SID: users},
		"an object denial":                  {Type: aceDeniedObject, Mask: full},
		"a callback denial":                 {Type: aceDeniedCallback, Mask: full},
		"a callback object denial":          {Type: aceDeniedCallbackObject, Mask: full},
		"only for new files":                {Flags: aceInheritOnly, Mask: full, SID: users},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			m.oldState()
			m.says[filepath.Dir(m.Old)] = Info{Exists: true, Dir: true, Owner: admins, ACEs: []ACE{ace}}
			m.prepare(false)
			m.has(m.Dir, configFile, "server A")
		})
	}
}

func TestAnUnreadableOldFolderIsRefused(t *testing.T) {
	m := newMachine(t)
	m.oldState()
	read := m.Read
	m.Read = func(p string) (Info, error) {
		if p == filepath.Join(m.Old, "key.pem") {
			return Info{}, errors.New("access denied")
		}
		return read(p)
	}
	if _, err := m.Prepare(false); err == nil || exists(m.Dir) {
		t.Fatalf("err = %v", err)
	}
	// A user who owns the folder can lock SYSTEM out. That must not stop the
	// install that repairs the machine.
	m.Read = func(string) (Info, error) { return Info{}, errors.New("access denied") }
	if _, err := m.Prepare(false); err == nil || exists(m.Dir) {
		t.Fatalf("err = %v", err)
	}
	if notes := m.prepare(true); len(notes) != 1 || !strings.Contains(notes[0], "enrolls again") {
		t.Fatalf("notes = %q", notes)
	}
	m.has(m.Dir, configFile, "")
}

// The clock was ahead when the old version wrote its files. That does not
// make them newer than the copy.
func TestAClockThatWasWrong(t *testing.T) {
	m := newMachine(t)
	m.oldState()
	ahead := time.Now().Add(5 * time.Hour)
	if err := os.Chtimes(filepath.Join(m.Old, configFile), ahead, ahead); err != nil {
		t.Fatal(err)
	}
	m.prepare(false)
	m.write(filepath.Join(m.Dir, configFile), "changed since")
	m.prepare(false)
	m.has(m.Dir, configFile, "changed since")
	// And one that is set back after the copy does not keep the old state.
	m.age(-5 * time.Hour)
	if err := m.Confirm(); err != nil || exists(m.Old) {
		t.Fatalf("the old state stays until the clock catches up: %v", err)
	}
}

// The next update can come while the old folder is still kept. Its rollback
// needs nothing from there.
func TestTheNextUpdateInTheMeantime(t *testing.T) {
	m := newMachine(t)
	m.oldState()
	m.prepare(false)
	if err := m.Confirm(); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(m.Old); err != nil {
		t.Fatal(err)
	}
	if got := m.unconfirmed(); got != "" {
		t.Fatalf("unconfirmed = %q: that update cannot be rolled back", got)
	}
}

// The MSI fails after the server answered, the old version goes on and
// updates itself, and then the state cannot be moved. That update goes back.
func TestAFailedMoveAfterAnAnswer(t *testing.T) {
	m := newMachine(t)
	m.oldState()
	m.prepare(false)
	if err := m.Confirm(); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Minute)
	if err := os.Chtimes(filepath.Join(m.Old, configFile), later, later); err != nil {
		t.Fatal(err)
	}
	// Before the first copy is deleted, so its marker is still there.
	m.Make = func(string) error { return errors.New("no space") }
	if _, err := m.Prepare(false); !errors.Is(err, ErrMove) {
		t.Fatalf("err = %v, want ErrMove", err)
	}
	if m.unconfirmed() != m.Old {
		t.Error("a rollback does not find the old state")
	}
	// The same when the new folder is only half deleted.
	m = newMachine(t)
	m.oldState()
	m.prepare(false)
	if err := m.Confirm(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(m.Dir, configFile)); err != nil {
		t.Fatal(err)
	}
	if m.unconfirmed() != m.Old {
		t.Error("a rollback does not find the old state after half a delete")
	}
}

func TestADamagedMarker(t *testing.T) {
	m := newMachine(t)
	m.oldState()
	m.prepare(false)
	m.write(filepath.Join(m.Dir, movedFile), "")
	m.write(filepath.Join(m.Dir, configFile), "changed since")
	m.prepare(false)
	m.has(m.Dir, configFile, "changed since")
	if got := m.unconfirmed(); got != "" {
		t.Errorf("unconfirmed = %q: it stops the rollback of a later update", got)
	}
	if err := m.Confirm(); err != nil || exists(m.Old) || exists(filepath.Join(m.Dir, movedFile)) {
		t.Errorf("the move never ends: %v", err)
	}
}

func TestNothingToMove(t *testing.T) {
	m := newMachine(t)
	m.prepare(false)
	if !slices.Equal(m.made, []string{"agent"}) {
		t.Errorf("made %q with no old folder", m.made)
	}
	m = newMachine(t)
	m.write(filepath.Join(m.Old, "key.pem"), "key")
	m.prepare(false)
	m.has(m.Dir, "key.pem", "")
}

func TestACopyCutShortIsNotUsed(t *testing.T) {
	m := newMachine(t)
	m.oldState()
	m.says[filepath.Join(m.Old, "snapins")] = Info{Exists: true, Dir: true, Owner: user} // not looked at
	m.write(filepath.Join(m.Dir+".new", configFile), "half")
	m.write(filepath.Join(m.Dir+".new", "left over"), "half")
	m.prepare(false)
	m.has(m.Dir, configFile, "server A")
	m.has(m.Dir, "left over", "")
}

// An install that fails after the move is rolled back to the old version,
// which goes on in the old folder. The next update takes that state.
func TestTheOldVersionRanAgain(t *testing.T) {
	m := newMachine(t)
	m.oldState()
	m.prepare(false)
	m.write(filepath.Join(m.Old, configFile), "server B")
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(filepath.Join(m.Old, configFile), later, later); err != nil {
		t.Fatal(err)
	}
	m.says[m.Old] = Info{Exists: true, Dir: true, Owner: user}
	if notes := m.prepare(false); len(notes) != 1 || !strings.Contains(notes[0], "is used") {
		t.Fatalf("notes = %q", notes)
	}
	m.has(m.Dir, configFile, "server A")
	delete(m.says, m.Old)
	m.prepare(false)
	m.has(m.Dir, configFile, "server B")
}

// age makes the copy look d older.
func (m *machine) age(d time.Duration) {
	m.t.Helper()
	was, err := m.loadMoved()
	if err != nil || was == nil {
		m.t.Fatal(was, err)
	}
	was.At = time.Now().Add(-d)
	b, err := json.Marshal(was)
	if err != nil {
		m.t.Fatal(err)
	}
	m.write(filepath.Join(m.Dir, movedFile), string(b))
}

func TestConfirmDeletesTheOldState(t *testing.T) {
	m := newMachine(t)
	m.oldState()
	m.write(filepath.Join(filepath.Dir(m.Old), "fog-agent.log"), "log")
	m.write(filepath.Join(m.Old, "update-probation.json"), "{}")
	if err := m.Confirm(); err != nil || !exists(m.Old) {
		t.Fatalf("Confirm with nothing moved: %v", err)
	}
	m.prepare(false)
	if m.unconfirmed() != m.Old {
		t.Fatal("the move counts as confirmed at once")
	}
	// The first poll can come before the MSI is done.
	if err := m.Confirm(); err != nil {
		t.Fatal(err)
	}
	m.has(m.Old, configFile, "server A")
	if m.unconfirmed() != "" {
		t.Fatal("a rollback of the next update goes to the old folder")
	}
	m.write(filepath.Join(m.Dir, configFile), "changed since")
	m.prepare(false)
	m.has(m.Dir, configFile, "changed since")
	m.write(filepath.Join(m.Dir, configFile), "server A")
	if exists(filepath.Join(m.Old, "update-probation.json")) {
		t.Error("the old version would revert an update that worked")
	}
	m.write(filepath.Join(m.Old, "update-probation.json"), "{}")
	m.age(keepOld)
	r := osRemoveAll
	t.Cleanup(func() { osRemoveAll = r })
	osRemoveAll = func(p string) error {
		if exists(filepath.Join(p, "update-probation.json")) {
			t.Error("a stop in here leaves a record that reverts to half a state")
		}
		return r(p)
	}
	if err := m.Confirm(); err != nil {
		t.Fatal(err)
	}
	if exists(m.Old) || m.unconfirmed() != "" {
		t.Fatal("the old state is still there")
	}
	m.has(filepath.Dir(m.Old), "fog-agent.log", "log")
	m.has(m.Dir, configFile, "server A")
	// Somebody makes the folder again. It is no longer of interest.
	m.oldState()
	m.prepare(false)
	if err := m.Confirm(); err != nil || !exists(m.Old) {
		t.Fatalf("Confirm touched a folder it did not move: %v", err)
	}
}

func TestConfirmLeavesAFolderThatIsNoLongerTrusted(t *testing.T) {
	m := newMachine(t)
	m.oldState()
	m.prepare(false)
	m.says[m.Old] = Info{Exists: true, Dir: true, Owner: user}
	if err := m.Confirm(); err == nil || !exists(m.Old) {
		t.Fatalf("err = %v", err)
	}
	if err := m.Confirm(); err != nil {
		t.Fatalf("it says so at every poll: %v", err)
	}
}

func TestUndo(t *testing.T) {
	m := newMachine(t)
	m.oldState()
	m.prepare(false)
	m.write(filepath.Join(m.Dir, configFile), "changed on probation")
	if err := m.Undo(func() error { return errors.New("the previous binary is gone") }); err == nil {
		t.Fatal("no error")
	}
	m.has(m.Dir, configFile, "changed on probation")
	if err := m.Undo(func() error {
		if exists(m.Dir) {
			t.Error("the new folder is still in place while the binary goes back")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	m.prepare(false)
	m.has(m.Dir, configFile, "server A")
}

func TestARenameThatFailsForAWhile(t *testing.T) {
	r, p := osRename, pause
	t.Cleanup(func() { osRename, pause = r, p })
	pause = 0
	m := newMachine(t)
	m.oldState()
	tries := 0
	osRename = func(from, to string) error {
		tries++
		if !exists(filepath.Join(from, movedFile)) {
			t.Error("the copy has no marker before it is in place")
		}
		if tries < 3 {
			return errors.New("in use")
		}
		return r(from, to)
	}
	m.prepare(false)
	m.has(m.Dir, configFile, "server A")

	m = newMachine(t)
	m.oldState()
	osRename = func(string, string) error { return errors.New("in use") }
	if _, err := m.Prepare(false); !errors.Is(err, ErrMove) {
		t.Fatalf("err = %v, want ErrMove", err)
	}
	if m.unconfirmed() != m.Old {
		t.Fatal("a rollback does not find the old state after a failed move")
	}
	m.says[m.Old] = Info{Exists: true, Dir: true, Owner: user}
	if m.unconfirmed() != "" {
		t.Fatal("a rollback works in a folder that a user owns")
	}
	delete(m.says, m.Old)
	m.installed = false
	if m.unconfirmed() != "" {
		t.Fatal("a rollback works in a folder that no agent made")
	}
}

func TestARefusalIsNotAFailedMove(t *testing.T) {
	m := newMachine(t)
	m.oldState()
	m.says[m.Old] = Info{Exists: true, Dir: true, Owner: user}
	if _, err := m.Prepare(false); err == nil || errors.Is(err, ErrMove) {
		t.Fatalf("err = %v", err)
	}
	if err := m.CheckOld(); err == nil || !strings.Contains(err.Error(), "--dir") {
		t.Fatalf("err = %v", err)
	}
	delete(m.says, m.Old)
	if err := m.CheckOld(); err != nil {
		t.Fatal(err)
	}
}

func TestUndoWithNothingInPlace(t *testing.T) {
	m := newMachine(t)
	ran := false
	if err := m.Undo(func() error { ran = true; return nil }); err != nil || !ran {
		t.Fatalf("ran=%v err=%v", ran, err)
	}
	m.write(filepath.Join(m.Dir, configFile), "state")
	m.write(filepath.Join(m.Dir+".reverted", "left"), "older")
	ran = false
	if err := m.Undo(func() error {
		ran = true
		// The profile monitor loads the state in between.
		if err := os.MkdirAll(m.Dir, 0o700); err != nil {
			t.Fatal(err)
		}
		return errors.New("no")
	}); err == nil || !ran {
		t.Fatalf("ran=%v err=%v", ran, err)
	}
	m.has(m.Dir, configFile, "state")
	m.has(m.Dir, "left", "")
}

func TestNoWayBackToAnOldFolderThatIsGoneOrNotTrusted(t *testing.T) {
	m := newMachine(t)
	m.oldState()
	m.prepare(false)
	m.says[m.Old] = Info{Exists: true, Dir: true, Owner: user}
	if got := m.unconfirmed(); got != "error" {
		t.Errorf("not trusted: %q", got)
	}
	delete(m.says, m.Old)
	if err := os.RemoveAll(m.Old); err != nil {
		t.Fatal(err)
	}
	if got := m.unconfirmed(); got != "error" {
		t.Errorf("gone: %q", got)
	}
}

func TestClosed(t *testing.T) {
	m := newMachine(t)
	run := filepath.Join(t.TempDir(), "FOGAgentCache")
	left := filepath.Join(run, "snapins", "3", "left.exe")
	if err := m.Closed(run); err != nil || !exists(run) {
		t.Fatal(err)
	}
	m.write(left, "x")
	if err := m.Closed(run); err != nil || !exists(left) {
		t.Fatalf("a trusted folder was emptied: %v", err)
	}
	m.says[run] = Info{Exists: true, Dir: true, Owner: local, ACEs: []ACE{{Mask: 0x2, SID: users}}}
	if err := m.Closed(run); err != nil || exists(left) || !exists(run) {
		t.Fatalf("a folder that users can write to was kept: %v", err)
	}
}
