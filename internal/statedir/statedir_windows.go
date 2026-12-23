package statedir

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// stateSDDL gives SYSTEM and Administrators everything and nobody else
// anything. It is protected: Program Files lets every user read.
const stateSDDL = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// eventSource is written by every setup since 0.1.0 and stays after the MSI
// removes the agent.
const eventSource = `SYSTEM\CurrentControlSet\Services\EventLog\Application\fog-agent`

// Default is the state folder: agent, beside fog-agent.exe in the 64-bit
// Program Files. The path comes from the registry, not from the
// environment, which a user can change for programs they start.
func Default() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion`,
		registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err == nil {
		defer k.Close()
		if pf, _, err := k.GetStringValue("ProgramFilesDir"); err == nil && filepath.IsAbs(pf) {
			return filepath.Join(pf, "FOG", "agent")
		}
	}
	return `C:\Program Files\FOG\agent`
}

func place() Place {
	pd, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		pd = `C:\ProgramData`
	}
	return Place{
		Dir: Default(), Old: filepath.Join(pd, "FOG", "agent"),
		Installed: installed, Make: makeClosed, Read: read, Name: name,
	}
}

// ours says whether dir is the default folder. A --dir that somebody chose
// is theirs to protect.
func ours(dir string) bool {
	return strings.EqualFold(filepath.Clean(dir), Default())
}

func Prepare(dir string, reinstall bool) ([]string, error) {
	p := place()
	if strings.EqualFold(filepath.Clean(dir), p.Old) {
		return nil, p.CheckOld()
	}
	if !ours(dir) {
		return nil, nil
	}
	return p.Prepare(reinstall)
}

func Unconfirmed(dir string) (string, error) {
	if !ours(dir) {
		return "", nil
	}
	return place().Unconfirmed()
}

func Confirm(dir string) error {
	if !ours(dir) {
		return nil
	}
	return place().Confirm()
}

func Undo(revert func() error) error { return place().Undo(revert) }

// RunDir is the folder to run payloads of the state in dir from. It is not
// the state folder: "Program Files" has a space, and a snapin's arguments
// may use the path without quotes. Only an administrator can create folders
// in the Windows folder either.
func RunDir(dir string) (string, error) {
	rel, err := filepath.Rel(Default(), dir)
	if err != nil || !filepath.IsLocal(rel) {
		return dir, nil
	}
	win, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		return "", err
	}
	run := filepath.Join(win, "FOGAgentCache")
	if err := place().Closed(run); err != nil {
		return "", fmt.Errorf("preparing %s: %w; check its permissions and which program holds a file there", run, err)
	}
	if rel != "." {
		// A credential profile. Task ids are per server.
		run = filepath.Join(run, fmt.Sprintf("%x", sha256.Sum256([]byte(rel)))[:8])
	}
	return run, nil
}

// LogDir is the folder for the log of the state in dir: the one above it. A
// service that stays in the old folder logs beside the new one, because
// every user can put a link in ProgramData\FOG.
func LogDir(dir string) string {
	if strings.EqualFold(filepath.Clean(dir), place().Old) {
		dir = Default()
	}
	return filepath.Dir(filepath.Clean(dir))
}

func installed() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, eventSource, registry.QUERY_VALUE)
	if err == nil {
		k.Close()
		return true
	}
	// "service uninstall" removes the source and leaves the binary. In an
	// install by the MSI that binary is this one, and proves nothing.
	exe, err := os.Stat(filepath.Join(filepath.Dir(Default()), "fog-agent.exe"))
	if err != nil {
		return false
	}
	self, err := os.Executable()
	if err != nil {
		return false
	}
	me, err := os.Stat(self)
	return err == nil && !os.SameFile(exe, me)
}

// Make creates the folder, or leaves one that is there. A --dir that
// somebody chose is made with the permissions of the folder above it.
func Make(path string) error {
	if !strings.EqualFold(filepath.Dir(filepath.Clean(path)), filepath.Dir(Default())) {
		return os.MkdirAll(path, 0o700)
	}
	return makeClosed(path)
}

// makeClosed creates a folder that only SYSTEM and Administrators can open,
// or leaves one that is there.
func makeClosed(path string) error {
	if fi, err := os.Stat(path); err == nil && fi.IsDir() {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(stateSDDL)
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	if err := windows.CreateDirectory(p, &sa); err != nil {
		return &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	return nil
}

func read(path string) (Info, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return Info{}, err
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		return Info{}, nil
	}
	if err != nil {
		return Info{}, err
	}
	defer windows.CloseHandle(h)
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return Info{}, err
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return Info{}, err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return Info{}, errors.New("no readable owner")
	}
	i := Info{
		Exists: true,
		Dir:    fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0,
		Link:   fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0,
		Owner:  owner.String(),
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		// No list at all lets everybody do everything.
		i.ACEs = []ACE{{Type: aceAllowed, Mask: 0x10000000, SID: "S-1-1-0"}}
		return i, nil
	}
	for n := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, n, &ace); err != nil {
			return Info{}, err
		}
		e := ACE{Type: ace.Header.AceType, Flags: ace.Header.AceFlags, Mask: uint32(ace.Mask)}
		// Only these two types have the SID at SidStart.
		if e.Type == aceAllowed || e.Type == aceDenied {
			e.SID = (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		}
		i.ACEs = append(i.ACEs, e)
	}
	return i, nil
}

func name(sid string) string {
	s, err := windows.StringToSid(sid)
	if err != nil {
		return sid
	}
	account, domain, _, err := s.LookupAccount("")
	if err != nil {
		return sid
	}
	return domain + `\` + account
}
