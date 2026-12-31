// Package winpe boots a WIM task's WinPE from the local disk (design 0022):
// it stages the media, arms one boot of it through Windows Boot Manager and
// removes it again. PXE is the fallback for every failure, so an error here
// is a sentence for the agent log: what failed and what to check.
package winpe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ErrUnsupported is every platform call anywhere but on Windows.
var ErrUnsupported = errors.New("local WinPE boot needs Windows")

// System is the outside world: everything that needs Windows.
type System interface {
	// NativeArch is the hardware's architecture, "amd64" for x64, even
	// when the process runs under emulation.
	NativeArch() (string, error)
	// UEFI says whether this boot is UEFI; false is BIOS.
	UEFI() (bool, error)
	// Security is the owner and access list of a folder. A folder with no
	// access list at all, which lets everyone do anything, is an error.
	Security(path string) (Security, error)
	// VolumeOf splits path into its drive ("C:") and the path on it.
	VolumeOf(path string) (drive, rest string, err error)
	// FreeSpace is the free bytes on the volume that holds dir.
	FreeSpace(dir string) (uint64, error)
	// Protected says whether BitLocker protects the drive.
	Protected(ctx context.Context, drive string) (bool, error)
	// Restrict gives SYSTEM full control of dir, Administrators read, and
	// nobody else anything.
	Restrict(dir string) error
	DISM(ctx context.Context, args ...string) error
	BCDEdit(ctx context.Context, args ...string) ([]byte, error)
}

// Fetcher streams a file under the FOG web root over the agent's pinned
// channel.
type Fetcher interface {
	File(ctx context.Context, path string, w io.Writer) error
}

// Record is what the agent keeps about a staging, in config.json.
type Record struct {
	TaskID int `json:"task_id,omitempty"`
	// Block is the task reply's block the staging was made from. boot.sdi
	// is checked against its values.
	Block  *Block `json:"block,omitempty"`
	Folder string `json:"folder,omitempty"`
	// WIMSHA256 and WIMSize are the finished WIM, hashed by the agent.
	WIMSHA256 string `json:"wim_sha256,omitempty"`
	WIMSize   int64  `json:"wim_size,omitempty"`
	// Device and Loader are the two BCD objects.
	Device string `json:"bcd_device,omitempty"`
	Loader string `json:"bcd_loader,omitempty"`
	Staged bool   `json:"staged,omitempty"`
	// BootID is the OS boot the loader was armed in.
	BootID string `json:"boot_id,omitempty"`
	// Removing is a removal that failed and is still owed.
	Removing bool `json:"removing,omitempty"`
}

// FolderName is the folder inside the root state directory that holds every
// staging. The FOG capture script excludes this one path from an image.
const FolderName = "winpe"

var errFirmware = errors.New("Windows did not say whether this machine boots UEFI or BIOS; check BIOS Mode in msinfo32")

// Names inside the staging folder.
const (
	wimName    = "boot.wim"
	sdiName    = "boot.sdi"
	scriptName = "fogwinpe.ps1"
	shellName  = "winpeshl.ini"
	iniName    = "fog.ini"
	mountName  = "mount"
)

const (
	// stageLimit bounds one whole staging (design 0022 section 6).
	stageLimit = 45 * time.Minute
	// toolTime bounds the BCD calls and the cleanup calls, which must
	// still run when the staging context is already canceled.
	toolTime = 10 * time.Minute
	// spare is the free space needed on top of twice the WIM.
	spare = uint64(2) << 30
)

// Preflight is the conditions of design 0022 section 5 that the media and
// the machine decide, for a staging under the root state directory dir. Any
// error means PXE.
func Preflight(ctx context.Context, b *Block, dir string, sys System) error {
	if err := b.Validate(); err != nil {
		return err
	}
	arch, err := sys.NativeArch()
	if err != nil {
		return errors.New("Windows did not say what processor this is; check that Windows is version 1709 or later")
	}
	if arch != "amd64" {
		return fmt.Errorf("local WinPE needs x64 Windows on x64 hardware and this is %s; check System Type in msinfo32", arch)
	}
	if _, err := sys.UEFI(); err != nil {
		return errFirmware
	}
	// FolderName itself may not exist yet; Arm checks it too.
	if err := trustedParents(filepath.Join(dir, FolderName), sys); err != nil {
		return err
	}
	drive, _, err := sys.VolumeOf(dir)
	if err != nil {
		return errors.New("the agent's state directory is not on a lettered volume; check the --dir setting")
	}
	// Only the volume that holds the staging counts. A status that cannot
	// be read counts as protected.
	if on, err := sys.Protected(ctx, drive); err != nil || on {
		return protectedError(drive)
	}
	need := 2*uint64(b.Files.WIM.Size) + spare
	if free, err := sys.FreeSpace(dir); err != nil || free < need {
		return fmt.Errorf("volume %s does not have %d MiB free; free some space", drive, need>>20)
	}
	return nil
}

func protectedError(drive string) error {
	return fmt.Errorf("BitLocker protects volume %s, or its status could not be read; check manage-bde -status", drive)
}

// Stage downloads, checks and prepares the media of rec.Block in rec.Folder,
// and makes its two BCD objects. It arms nothing. save persists rec. On an
// error the caller removes what is left with Remove.
func Stage(ctx context.Context, rec *Record, f Fetcher, sys System, save func() error) error {
	ctx, cancel := context.WithTimeout(ctx, stageLimit)
	defer cancel()
	b := rec.Block
	if err := b.Validate(); err != nil {
		return err
	}
	// Deleted and created again every time, so an older ACL or file never
	// survives.
	mount := filepath.Join(rec.Folder, mountName)
	discard(sys, mount)
	if err := os.RemoveAll(rec.Folder); err != nil {
		return fmt.Errorf("the old staging could not be deleted; check %s", rec.Folder)
	}
	if err := os.MkdirAll(rec.Folder, 0o700); err != nil {
		return fmt.Errorf("the staging folder could not be created; check %s", rec.Folder)
	}
	if err := sys.Restrict(rec.Folder); err != nil {
		return fmt.Errorf("the access list of %s could not be set; check that the agent runs as SYSTEM", rec.Folder)
	}

	// The address the downloads connect to goes into fog.ini as ip=.
	ip := ""
	traced := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(i httptrace.GotConnInfo) {
			if host, _, err := net.SplitHostPort(i.Conn.RemoteAddr().String()); err == nil {
				ip = host
			}
		},
	})
	// All four are checked before DISM opens the WIM.
	for _, d := range []struct {
		name string
		file File
	}{
		{wimName, b.Files.WIM}, {sdiName, b.Files.SDI},
		{scriptName, b.Files.Script}, {shellName, b.Files.Shell},
	} {
		if err := download(traced, f, d.file, filepath.Join(rec.Folder, d.name)); err != nil {
			return err
		}
	}
	if ip == "" {
		return errors.New("the address of the FOG server is not known; check that the agent reaches the server with no proxy between them")
	}
	if err := os.WriteFile(filepath.Join(rec.Folder, iniName), fogINI(b.Config, ip), 0o600); err != nil {
		return fmt.Errorf("%s could not be written; check the disk", iniName)
	}

	wim := filepath.Join(rec.Folder, wimName)
	index, err := bootIndex(wim)
	if err != nil {
		return err
	}
	if err := addFiles(ctx, sys, rec.Folder, wim, mount, index); err != nil {
		discard(sys, mount)
		return err
	}
	// Gone after a clean commit, so a mount folder that is still there
	// means a leftover mount.
	_ = os.Remove(mount)

	sum, size, err := hashFile(wim)
	if err != nil || syncFile(wim) != nil || ctx.Err() != nil {
		return errors.New("the finished boot.wim could not be hashed and saved in time; check the disk")
	}
	rec.WIMSHA256, rec.WIMSize = sum, size
	if err := save(); err != nil {
		return errors.New("the staging record could not be saved; check the agent's state directory")
	}
	if err := createEntries(ctx, rec, sys, save); err != nil {
		return err
	}
	rec.Staged = true
	if err := save(); err != nil {
		rec.Staged = false
		return errors.New("the staging record could not be saved; check the agent's state directory")
	}
	return nil
}

// capped takes at most max bytes of a download and counts them. ReadFrom
// limits the read itself, so a server cannot fill the disk.
type capped struct {
	w      io.Writer
	max, n int64
}

func (c *capped) ReadFrom(r io.Reader) (int64, error) {
	n, err := io.Copy(c.w, io.LimitReader(r, c.max-c.n))
	c.n += n
	return n, err
}

func (c *capped) Write(p []byte) (int, error) {
	if int64(len(p)) > c.max-c.n {
		return 0, errors.New("download larger than expected")
	}
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func download(ctx context.Context, f Fetcher, file File, dst string) error {
	name := filepath.Base(dst)
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("%s could not be created; check the disk", name)
	}
	defer out.Close()
	h := sha256.New()
	disk := &diskWriter{f: out}
	w := &capped{w: io.MultiWriter(disk, h), max: file.Size + 1}
	err = f.File(ctx, file.Path, w)
	switch {
	case disk.err != nil:
		return fmt.Errorf("%s could not be written; check the free space and the disk that holds %s", name, filepath.Dir(dst))
	case err != nil:
		// The client's own message says what the server or network did.
		return fmt.Errorf("%s could not be downloaded (%v); check the network, and that %s is served under the FOG web root", name, err, file.Path)
	case w.n != file.Size || hex.EncodeToString(h.Sum(nil)) != file.SHA256:
		return fmt.Errorf("the downloaded %s does not match the size and hash of the task; check %s on the FOG server", name, file.Path)
	}
	if err := out.Close(); err != nil {
		return fmt.Errorf("%s could not be written; check the free space and the disk that holds %s", name, filepath.Dir(dst))
	}
	return nil
}

// diskWriter keeps a write error apart from a download error.
type diskWriter struct {
	f   *os.File
	err error
}

func (d *diskWriter) Write(p []byte) (int, error) {
	n, err := d.f.Write(p)
	if err != nil {
		d.err = err
	}
	return n, err
}

// fogINI is what the FOG script reads. boot=local says that no boot menu
// chose a storage node. Without a host from the server, the script asks with
// the MACs of the network cards.
func fogINI(c Config, ip string) []byte {
	host := ""
	if c.MAC != "" {
		host = "fogmac=" + c.MAC + "\nfogtaskid=" + c.TaskID + "\n"
	}
	return []byte("[fog]\nweb=" + c.Web + "\npin=" + c.Pin + "\nprotocol=" + c.Protocol +
		"\nip=" + ip + "\n" + host + "boot=local\n")
}

// bootIndex is dwBootIndex of WIMHEADER_V1_PACKED, the image WinPE boots.
func bootIndex(wim string) (uint32, error) {
	bad := errors.New("boot.wim is not a bootable WIM; check the WinPE media on the FOG server")
	f, err := os.Open(wim)
	if err != nil {
		return 0, bad
	}
	defer f.Close()
	head := make([]byte, 0x7c)
	if _, err := io.ReadFull(f, head); err != nil || !bytes.Equal(head[:8], []byte("MSWIM\x00\x00\x00")) {
		return 0, bad
	}
	index := binary.LittleEndian.Uint32(head[0x78:])
	if index == 0 {
		return 0, bad
	}
	return index, nil
}

// addFiles puts the files wimboot injects on the PXE path into the boot
// image.
func addFiles(ctx context.Context, sys System, folder, wim, mount string, index uint32) error {
	scratch := filepath.Join(folder, "scratch")
	for _, dir := range []string{mount, scratch} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			return fmt.Errorf("%s could not be created; check the disk", dir)
		}
	}
	failed := func(step string) error {
		return fmt.Errorf(`DISM could not %s boot.wim; check C:\Windows\Logs\DISM\dism.log`, step)
	}
	if err := sys.DISM(ctx, "/Mount-Image", "/ImageFile:"+wim, "/Index:"+strconv.FormatUint(uint64(index), 10),
		"/MountDir:"+mount, "/ScratchDir:"+scratch); err != nil {
		return failed("mount")
	}
	for _, name := range []string{scriptName, shellName, iniName} {
		b, err := os.ReadFile(filepath.Join(folder, name))
		if err == nil {
			err = os.WriteFile(filepath.Join(mount, "Windows", "System32", name), b, 0o600)
		}
		if err != nil {
			return fmt.Errorf("%s could not be copied into boot.wim; check the WinPE media", name)
		}
	}
	if err := sys.DISM(ctx, "/Unmount-Image", "/MountDir:"+mount, "/Commit", "/ScratchDir:"+scratch); err != nil {
		return failed("save")
	}
	return nil
}

// discard drops a DISM mount that did not finish. Its errors are ignored:
// there may be nothing mounted, and a folder DISM still holds then fails to
// delete, which is reported.
func discard(sys System, mount string) {
	if _, err := os.Stat(mount); err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), toolTime)
	defer cancel()
	_ = sys.DISM(ctx, "/Unmount-Image", "/MountDir:"+mount, "/Discard")
	_ = sys.DISM(ctx, "/Cleanup-Mountpoints")
}

var guidPattern = regexp.MustCompile(`\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}`)

var errBCD = errors.New("bcdedit could not make the boot entry; run bcdedit /enum all as administrator to check the BCD store")

// createEntries makes the ramdisk device object and the loader object of
// design 0022 section 7. Neither is on the boot menu, and neither is the
// shared {ramdiskoptions}.
func createEntries(ctx context.Context, rec *Record, sys System, save func() error) error {
	drive, rest, err := sys.VolumeOf(rec.Folder)
	if err != nil {
		return errors.New("the staging folder is not on a lettered volume; check the --dir setting")
	}
	uefi, err := sys.UEFI()
	if err != nil {
		return errFirmware
	}
	// The GUID is saved before it is used, so a crash leaves nothing the
	// agent cannot find again. bcdedit's sentence is localized; the GUID
	// is not.
	create := func(into *string, args ...string) error {
		out, err := sys.BCDEdit(ctx, append([]string{"/create"}, args...)...)
		ids := guidPattern.FindAllString(string(out), -1)
		if err != nil || len(ids) != 1 {
			return errBCD
		}
		*into = ids[0]
		if err := save(); err != nil {
			return errors.New("the staging record could not be saved; check the agent's state directory")
		}
		return nil
	}
	set := func(object, key, value string) error {
		if _, err := sys.BCDEdit(ctx, "/set", object, key, value); err != nil {
			return errBCD
		}
		return nil
	}
	// Windows paths, whatever platform builds them.
	onDisk := strings.TrimRight(rest, `\`) + `\`
	if err := create(&rec.Device, "/d", "FOG WinPE ramdisk", "/device"); err != nil {
		return err
	}
	if err := set(rec.Device, "ramdisksdidevice", "partition="+drive); err != nil {
		return err
	}
	if err := set(rec.Device, "ramdisksdipath", onDisk+sdiName); err != nil {
		return err
	}
	if err := create(&rec.Loader, "/d", "FOG WinPE", "/application", "osloader"); err != nil {
		return err
	}
	ramdisk := "ramdisk=[" + drive + "]" + onDisk + wimName + "," + rec.Device
	loader := `\Windows\System32\Boot\winload.exe`
	if uefi {
		loader = `\Windows\System32\Boot\winload.efi`
	}
	for _, v := range [][2]string{
		{"device", ramdisk}, {"osdevice", ramdisk}, {"path", loader},
		{"systemroot", `\Windows`}, {"winpe", "yes"}, {"detecthal", "yes"},
	} {
		if err := set(rec.Loader, v[0], v[1]); err != nil {
			return err
		}
	}
	return nil
}

func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func syncFile(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// check is one file against the size and hash it must have. A record with
// no hash or no size passes nothing.
func check(path, sum string, size int64) error {
	changed := fmt.Errorf("%s is missing or changed since it was staged; check who writes to %s", filepath.Base(path), filepath.Dir(path))
	if !isSHA256(sum) || size < 1 {
		return changed
	}
	got, n, err := hashFile(path)
	if err != nil || n != size || got != sum {
		return changed
	}
	return nil
}

// Arm selects the staged WinPE for one boot. It is the only code that sets a
// boot sequence to the FOG loader, and it checks the files itself first: it
// takes nobody's word that they were verified. An error can leave the boot
// half armed, so the caller cleans up with Remove and the record's BootID.
func Arm(rec *Record, sys System) error {
	if rec == nil || !rec.Staged || rec.Block == nil || !guidPattern.MatchString(rec.Loader) {
		return errors.New("there is no finished staging to boot; check the earlier winpe lines of this log")
	}
	// The hashes prove nothing if the folder can be swapped after them.
	if err := trustedParents(rec.Folder, sys); err != nil {
		return err
	}
	if err := check(filepath.Join(rec.Folder, wimName), rec.WIMSHA256, rec.WIMSize); err != nil {
		return err
	}
	sdi := rec.Block.Files.SDI
	if err := check(filepath.Join(rec.Folder, sdiName), sdi.SHA256, sdi.Size); err != nil {
		return err
	}
	uefi, err := sys.UEFI()
	if err != nil {
		return errFirmware
	}
	ctx, cancel := context.WithTimeout(context.Background(), toolTime)
	defer cancel()
	// BitLocker can be turned on between the staging and a late reboot. A
	// status that cannot be read counts as protected.
	drive, _, err := sys.VolumeOf(rec.Folder)
	if err != nil {
		return errors.New("the staging folder is not on a lettered volume; check the --dir setting")
	}
	if on, err := sys.Protected(ctx, drive); err != nil || on {
		return protectedError(drive)
	}
	if _, err := sys.BCDEdit(ctx, "/bootsequence", rec.Loader); err != nil {
		return errBCD
	}
	if !uefi {
		return nil
	}
	// A network-first firmware order would otherwise never reach Boot
	// Manager.
	if _, err := sys.BCDEdit(ctx, "/set", "{fwbootmgr}", "bootsequence", "{bootmgr}"); err != nil {
		return errors.New("bcdedit could not point the firmware at Windows Boot Manager; run bcdedit /enum firmware to check")
	}
	return nil
}

// Disarm removes both boot sequences, for a reboot that did not happen.
func Disarm(sys System) error {
	ctx, cancel := context.WithTimeout(context.Background(), toolTime)
	defer cancel()
	gone := func(object string) bool {
		if _, err := sys.BCDEdit(ctx, "/deletevalue", object, "bootsequence"); err == nil {
			return true
		}
		// A value that is not there also fails to delete, as after the
		// boot that used it. The element names are not localized.
		out, err := sys.BCDEdit(ctx, "/enum", object)
		return err == nil && !strings.Contains(strings.ToLower(string(out)), "bootsequence")
	}
	boot := gone("{bootmgr}")
	// The firmware's one-time boot is also where netboot arms PXE. Arm only
	// ever points it at Boot Manager, so any other target is not ours, and
	// deleting it would lose the task's PXE attempt.
	firmware := firmwareBootsOther(ctx, sys) || gone("{fwbootmgr}")
	// A BIOS machine has no {fwbootmgr} to fail on.
	if uefi, err := sys.UEFI(); err == nil && !uefi {
		firmware = true
	}
	if !boot || !firmware {
		return errors.New("bcdedit could not remove the one-time boot; run bcdedit /enum all to check")
	}
	return nil
}

// firmwareBootsOther reports whether the firmware's one-time boot is set, and
// to something other than Windows Boot Manager. When it cannot tell, it says
// false, so Disarm still removes the value.
func firmwareBootsOther(ctx context.Context, sys System) bool {
	out, err := sys.BCDEdit(ctx, "/enum", "{fwbootmgr}")
	if err != nil {
		return false
	}
	for line := range strings.Lines(strings.ToLower(string(out))) {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "bootsequence" {
			return f[1] != "{bootmgr}"
		}
	}
	return false
}

// Remove deletes the BCD objects and the folder. An armed record is disarmed
// first. What it removed is cleared from rec, so a later call retries only
// the rest.
func Remove(rec *Record, sys System) error {
	if rec.BootID != "" {
		if err := Disarm(sys); err != nil {
			return err
		}
		rec.BootID = ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), toolTime)
	defer cancel()
	for _, id := range []*string{&rec.Loader, &rec.Device} {
		if *id == "" {
			continue
		}
		if _, err := sys.BCDEdit(ctx, "/delete", *id); err != nil {
			// An object that is already gone also fails, with localized
			// text. The list says which it is.
			out, lerr := sys.BCDEdit(ctx, "/enum", "all")
			if lerr != nil || strings.Contains(strings.ToLower(string(out)), strings.ToLower(*id)) {
				return errors.New("a BCD entry of the local WinPE could not be deleted; run bcdedit /enum all as administrator")
			}
		}
		*id = ""
	}
	if rec.Folder == "" {
		return nil
	}
	discard(sys, filepath.Join(rec.Folder, mountName))
	if err := os.RemoveAll(rec.Folder); err != nil {
		return fmt.Errorf("the local WinPE files could not be deleted; check %s", rec.Folder)
	}
	// The folder above goes with the last staging. This fails, as it should,
	// while another profile has one.
	if parent := filepath.Dir(rec.Folder); filepath.Base(parent) == FolderName {
		_ = os.Remove(parent)
	}
	rec.Folder = ""
	return nil
}
