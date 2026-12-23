// Package statedir puts the agent's state in a folder that only an
// administrator can make, and moves it there from the old one.
//
// Up to 0.1.51 the state was in ProgramData on Windows. Every user may
// create folders there, and the creator of a folder owns it: an owner can
// always change the access list. So a user who made the folder before the
// install could later choose the server that the SYSTEM service obeys. No
// check of a folder there can prove who wrote its content, so the state is
// under Program Files now (design 0005, decision 13).
package statedir

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/FOGProject/fog-agent/internal/provider/update"
)

const (
	configFile = "config.json"
	// movedFile marks a state that was copied from the old folder while
	// that folder is still there, for a rollback to the version that uses
	// it. It holds a moved.
	movedFile = "moved-from-programdata"
	// keepOld is how long the old folder stays after the copy, also when
	// the server answers at once. The MSI starts the service before it is
	// done: an install that fails after the first poll puts the old version
	// back, and that one needs its state.
	keepOld = 15 * time.Minute
)

// ErrMove is a move that failed for a reason that has nothing to do with
// trust: a full disk, or a scanner that holds a file.
var ErrMove = errors.New("the state could not be moved")

// Variables so a test can fail a rename without waiting, and see what is
// there when the old state goes.
var (
	osRename    = os.Rename
	osRemoveAll = os.RemoveAll
	pause       = time.Second
)

// rename tries for a few seconds: on Windows a scanner that has a file open
// makes the rename of its folder fail.
func rename(from, to string) error {
	err := osRename(from, to)
	for try := 1; err != nil && try < 5; try++ {
		time.Sleep(pause)
		err = osRename(from, to)
	}
	return err
}

// workDirs hold downloads. They are fetched again, not moved, and not checked
// at the start: what uses a download checks it. A DISM mount that a power loss
// left in winpe holds files of TrustedInstaller, and the agent has to start to
// remove it.
var workDirs = []string{"snapins", "software-snapins", "winget-manifest", "winpe"}

// Info is what one file or folder says about itself, not about what a link
// points to.
type Info struct {
	Exists bool
	Dir    bool
	Link   bool // a junction or a symbolic link
	Owner  string
	ACEs   []ACE
}

// ACE is one entry of an access list, as Windows stores it.
type ACE struct {
	Type, Flags byte
	Mask        uint32
	SID         string
}

const (
	aceAllowed = 0 // ACCESS_ALLOWED_ACE_TYPE
	// Everything that denies: plain, object, callback, callback object.
	aceDenied, aceDeniedObject, aceDeniedCallback, aceDeniedCallbackObject = 1, 6, 10, 12

	aceInheritOnly = 0x08

	// takeRights let their holder replace the folder or change who may:
	// DELETE, FILE_DELETE_CHILD, WRITE_DAC, WRITE_OWNER, GENERIC_ALL.
	takeRights = 0x00010000 | 0x00000040 | 0x00040000 | 0x00080000 | 0x10000000
	// writeRights add what changes the content: FILE_ADD_FILE,
	// FILE_ADD_SUBDIRECTORY, GENERIC_WRITE.
	writeRights = takeRights | 0x00000002 | 0x00000004 | 0x40000000

	creatorOwner = "S-1-3-0"
)

// Place is the state folder and the one it replaces.
type Place struct {
	Dir, Old string
	// Installed says whether an agent was installed here before, from a
	// source that only an administrator can write.
	Installed func() bool
	// Make creates a folder that only SYSTEM and Administrators can open,
	// with its owner and access list in one step.
	Make func(path string) error
	Read func(path string) (Info, error)
	// Name is the account of a SID, for a message.
	Name func(sid string) string
}

// Prepare leaves a state folder that is safe to read, and returns what it
// did. It runs before anything in the folder is opened.
//
// The state of an older agent is copied when nobody but an administrator can
// have changed it. Otherwise it is refused, unless reinstall says that an
// administrator is naming the server again: then the agent starts empty. A
// first install never looks at the old folder.
func (p Place) Prepare(reinstall bool) ([]string, error) {
	inUse := exists(filepath.Join(p.Dir, configFile))
	if inUse && !p.oldIsNewer() {
		return nil, nil
	}
	if !p.Installed() {
		var notes []string
		if exists(p.Old) {
			notes = []string{p.Old + " was there before this install and is not used; delete it if no agent needs it"}
		}
		return notes, p.makeDir()
	}
	// An error here is trustOld's to report.
	if old, err := p.Read(p.Old); err == nil && !old.Exists {
		return nil, p.makeDir()
	}
	if err := p.trustOld(); err != nil {
		if inUse {
			// The copy was made when the old folder could be trusted.
			return []string{fmt.Sprintf("%v. The state in %s is used", err, p.Dir)}, nil
		}
		if !reinstall {
			return nil, fmt.Errorf("%w. A user could have changed the server this agent obeys, so it does not start. Install the agent again with the SERVER option", err)
		}
		return []string{fmt.Sprintf("%v. Nothing in it is used and this host enrolls again; delete %s", err, p.Old)}, p.makeDir()
	}
	if !exists(filepath.Join(p.Old, configFile)) {
		return nil, p.makeDir()
	}
	if err := p.move(); err != nil {
		return nil, fmt.Errorf("%w from %s to %s: %w; check the free space, the permissions of %s and which program holds a file open", ErrMove, p.Old, p.Dir, err, filepath.Dir(p.Dir))
	}
	return []string{fmt.Sprintf("the state moved from %s to %s", p.Old, p.Dir)}, nil
}

// moved is what movedFile says about the copy.
type moved struct {
	At time.Time `json:"at"`
	// Answered: the server answered this version, so its own rollback no
	// longer goes to the old folder. Only a failed MSI still does.
	Answered bool `json:"answered"`
	// Files are the old folder's files and their times at the copy.
	Files map[string]time.Time `json:"files"`
}

// loadMoved is nil when there is no old folder to look after.
func (p Place) loadMoved() (*moved, error) {
	b, err := os.ReadFile(filepath.Join(p.Dir, movedFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var m moved
	if json.Unmarshal(b, &m) != nil {
		// Damaged. The state beside it is in use, so the next answer of the
		// server ends the move. An error here would stop every rollback.
		return &moved{Answered: true}, nil
	}
	return &m, nil
}

// answered records the first answer of the server.
func (p Place) answered(m *moved) error {
	m.Answered = true
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	path := filepath.Join(p.Dir, movedFile)
	if err := os.Remove(path + ".new"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := writeSync(path+".new", b); err != nil {
		return err
	}
	return rename(path+".new", path)
}

func fileTimes(dir string) (map[string]time.Time, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	times := map[string]time.Time{}
	for _, e := range entries {
		if fi, err := e.Info(); err != nil {
			return nil, err
		} else if fi.Mode().IsRegular() {
			times[e.Name()] = fi.ModTime()
		}
	}
	return times, nil
}

// oldIsNewer says whether the old version ran again after the copy: an
// install that failed later was rolled back to it. Its state counts then.
// It compares with the times of the copy and not with the clock, which may
// have been wrong.
func (p Place) oldIsNewer() bool {
	m, err := p.loadMoved()
	if err != nil || m == nil || m.Files == nil {
		return false
	}
	times, err := fileTimes(p.Old)
	if err != nil {
		return false
	}
	for name, at := range times {
		if was, ok := m.Files[name]; !ok || !was.Equal(at) {
			return true
		}
	}
	return false
}

// trustOld reports why the old folder cannot be trusted: another account
// owns it, FOG's folder above it, or something in it, or may change them.
func (p Place) trustOld() error {
	parent := filepath.Dir(p.Old)
	// ProgramData lets every user add files next to the state folder. That
	// alone does not reach the state.
	if err := p.trust(parent, true, takeRights, false); err != nil {
		return err
	}
	return p.trustTree(p.Old)
}

func (p Place) trustTree(dir string) error {
	if err := p.trust(dir, true, writeRights, true); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return unreadable(dir, err)
	}
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		switch {
		case slices.Contains(workDirs, e.Name()):
		case e.IsDir():
			if err := p.trustTree(path); err != nil {
				return err
			}
		default:
			if err := p.trust(path, false, writeRights, true); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p Place) trust(path string, dir bool, rights uint32, inheritOnly bool) error {
	i, err := p.Read(path)
	switch {
	case err != nil:
		return unreadable(path, err)
	case !i.Exists || i.Link || i.Dir != dir:
		return fmt.Errorf("%s is a link or not what the agent made", path)
	case !trusted(i.Owner):
		return fmt.Errorf("%s belongs to %s, not to SYSTEM or Administrators", path, p.Name(i.Owner))
	case open(i, rights, inheritOnly):
		return fmt.Errorf("%s can be changed by an account that is not an administrator", path)
	}
	return nil
}

func trusted(sid string) bool {
	return sid == "S-1-5-18" || sid == "S-1-5-32-544" // SYSTEM, Administrators
}

// open says whether the access list gives another account one of rights. An
// entry of a type this does not read counts as one, unless it only denies.
func open(i Info, rights uint32, inheritOnly bool) bool {
	return slices.ContainsFunc(i.ACEs, func(a ACE) bool {
		if a.Flags&aceInheritOnly != 0 && (!inheritOnly || a.SID == creatorOwner) {
			return false
		}
		switch a.Type {
		case aceDenied, aceDeniedObject, aceDeniedCallback, aceDeniedCallbackObject:
			return false
		case aceAllowed:
			return a.Mask&rights != 0 && !trusted(a.SID)
		}
		return true
	})
}

// move copies the old state beside the new folder and then renames it, so a
// copy that was cut short is never used.
func (p Place) move() error {
	part := p.Dir + ".new"
	if err := os.RemoveAll(part); err != nil {
		return err
	}
	if err := p.Make(part); err != nil {
		return err
	}
	// The times first: a file that changes during the copy is newer.
	times, err := fileTimes(p.Old)
	if err != nil {
		return err
	}
	if err := copyTree(p.Old, part); err != nil {
		return err
	}
	b, err := json.Marshal(moved{At: time.Now(), Files: times})
	if err != nil {
		return err
	}
	if err := writeSync(filepath.Join(part, movedFile), b); err != nil {
		return err
	}
	if err := os.RemoveAll(p.Dir); err != nil {
		return err
	}
	return rename(part, p.Dir)
}

func copyTree(from, to string) error {
	entries, err := os.ReadDir(from)
	if err != nil {
		return err
	}
	for _, e := range entries {
		src, dst := filepath.Join(from, e.Name()), filepath.Join(to, e.Name())
		if slices.Contains(workDirs, e.Name()) {
			continue
		}
		if e.IsDir() {
			if err := os.Mkdir(dst, 0o700); err != nil {
				return err
			}
			if err := copyTree(src, dst); err != nil {
				return err
			}
			continue
		}
		b, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		if err := writeSync(dst, b); err != nil {
			return err
		}
	}
	return nil
}

// writeSync puts the bytes on the disk before it returns: a machine that
// loses power after the rename must not find empty files.
func writeSync(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	return errors.Join(err, f.Sync(), f.Close())
}

// Unconfirmed is the old folder while a rollback of this version's own
// update goes back to it, or "". The first answer of the server ends that,
// until the old version runs again.
// That is also so when the move itself failed. It is an error when the state
// was moved and the old folder is gone or no longer to be trusted: the
// version that uses it must not come back.
func (p Place) Unconfirmed() (string, error) {
	m, err := p.loadMoved()
	switch {
	case err != nil:
		return "", err
	case m != nil && m.Answered && !p.oldIsNewer() && exists(filepath.Join(p.Dir, configFile)):
		return "", nil
	case m != nil:
		if err := p.trustOld(); err != nil {
			return "", fmt.Errorf("the previous version has no state to go back to: %w", err)
		}
		return p.Old, nil
	case !exists(filepath.Join(p.Dir, configFile)) && p.Installed() && p.trustOld() == nil:
		return p.Old, nil
	}
	return "", nil
}

// Closed leaves an empty or a trusted folder at path. The one that is there
// stays only if no other account could have changed it.
func (p Place) Closed(path string) error {
	if p.trust(path, true, writeRights, true) == nil {
		return nil
	}
	if err := os.RemoveAll(path); err != nil {
		return err
	}
	return p.Make(path)
}

// CheckOld is for a service that was registered with --dir and the old
// folder: it stays there, under the same check.
func (p Place) CheckOld() error {
	if err := p.trustOld(); err != nil {
		return fmt.Errorf("%w. A user could have changed the server this agent obeys, so it does not start. Install the agent again without --dir and with the SERVER option", err)
	}
	return nil
}

// Confirm ends the move after this version reached the server: the old
// folder holds a copy of the key and nothing needs it any more. A poll less
// than keepOld after the copy leaves the folder for a later one.
func (p Place) Confirm() error {
	m, err := p.loadMoved()
	if err != nil || m == nil {
		return err
	}
	if exists(p.Old) {
		if err := p.trustOld(); err != nil {
			return errors.Join(fmt.Errorf("%w; it was left in place", err), p.unmark())
		}
		// The record first. Without it no revert goes back to a folder that
		// is half deleted.
		if err := update.ClearProbation(p.Old); err != nil && !errors.Is(err, os.ErrNotExist) {
			return p.notDeleted(err)
		}
		if !m.Answered {
			if err := p.answered(m); err != nil {
				return fmt.Errorf("writing %s in %s: %w; check the free space and the permissions of the folder", movedFile, p.Dir, err)
			}
		}
		// A time in the future is a clock that was set back.
		if age := time.Since(m.At); age >= 0 && age < keepOld {
			return nil
		}
		if err := osRemoveAll(p.Old); err != nil {
			return p.notDeleted(err)
		}
	}
	return p.unmark()
}

func (p Place) unmark() error {
	if err := os.Remove(filepath.Join(p.Dir, movedFile)); err != nil {
		return fmt.Errorf("deleting %s in %s: %w; check the permissions of the folder", movedFile, p.Dir, err)
	}
	return nil
}

func (p Place) notDeleted(err error) error {
	return fmt.Errorf("deleting the old state %s: %w; check which program holds a file there. The next poll tries again", p.Old, err)
}

func (p Place) makeDir() error {
	if err := p.Make(p.Dir); err != nil {
		return fmt.Errorf("creating %s: %w; run this as an administrator and check the permissions of %s", p.Dir, err, filepath.Dir(p.Dir))
	}
	return nil
}

// Undo runs revert, which puts back the version that uses the old folder,
// and drops the new one, so that a later update copies the state again. The
// new folder goes out of the way first: a stop in between then leaves this
// version to copy it once more.
func (p Place) Undo(revert func() error) error {
	aside := p.Dir + ".reverted"
	if err := os.RemoveAll(aside); err != nil {
		return fmt.Errorf("deleting %s: %w; check which program holds a file there", aside, err)
	}
	if !exists(p.Dir) {
		return revert()
	}
	if err := rename(p.Dir, aside); err != nil {
		return fmt.Errorf("renaming %s: %w; check which program holds a file there", p.Dir, err)
	}
	if err := revert(); err != nil {
		// Another part of this process may have made an empty one.
		_ = os.Remove(p.Dir)
		return errors.Join(err, rename(aside, p.Dir))
	}
	_ = os.RemoveAll(aside)
	return nil
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func unreadable(path string, err error) error {
	return fmt.Errorf("the owner and permissions of %s could not be read (%w); check them with icacls", path, err)
}
