package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FOGProject/fog-agent/internal/enroll"
	"github.com/FOGProject/fog-agent/internal/netboot"
	"github.com/FOGProject/fog-agent/internal/reboot"
	"github.com/FOGProject/fog-agent/internal/winpe"
)

// fakeWindows is the outside world of a local WinPE boot: bcdedit, DISM and
// the facts about the machine.
type fakeWindows struct {
	uefi        bool
	arch        string
	protected   bool
	statusErr   error
	free        uint64
	calls       int
	bcd, dism   []string
	objects     []string
	failDelete  bool
	image, ini  string
	copiedNames []string
	// sequences holds the one-time boot of {bootmgr} and {fwbootmgr}.
	sequences       map[string]string
	failDisarm      bool
	failFirmwareSet bool
	failDISM        string
	dismArgs        []string
	restricted      []string
	wroteFirst      bool
	security        func(path string) winpe.Security
	onProtected     func()
}

func (f *fakeWindows) Security(path string) (winpe.Security, error) {
	f.calls++
	if f.security != nil {
		return f.security(path), nil
	}
	return winpe.Security{Owner: "S-1-5-18"}, nil
}

func (f *fakeWindows) NativeArch() (string, error) { f.calls++; return f.arch, nil }
func (f *fakeWindows) UEFI() (bool, error)         { f.calls++; return f.uefi, nil }
func (f *fakeWindows) VolumeOf(string) (string, string, error) {
	f.calls++
	return "C:", `\Program Files\FOG\agent\winpe`, nil
}
func (f *fakeWindows) FreeSpace(string) (uint64, error) { f.calls++; return f.free, nil }
func (f *fakeWindows) Protected(context.Context, string) (bool, error) {
	f.calls++
	if f.onProtected != nil {
		f.onProtected()
	}
	return f.protected, f.statusErr
}

func (f *fakeWindows) Restrict(dir string) error {
	f.calls++
	f.restricted = append(f.restricted, dir)
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		f.wroteFirst = true
	}
	return nil
}

func (f *fakeWindows) DISM(_ context.Context, args ...string) error {
	f.calls++
	f.dism = append(f.dism, args[0])
	f.dismArgs = append(f.dismArgs, strings.Join(args, " "))
	if args[0] == f.failDISM {
		return errors.New("exit status 50")
	}
	mount := ""
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, "/ImageFile:"); ok {
			f.image = v
		}
		if v, ok := strings.CutPrefix(a, "/MountDir:"); ok {
			mount = v
		}
	}
	system32 := filepath.Join(mount, "Windows", "System32")
	switch {
	case args[0] == "/Mount-Image":
		return os.MkdirAll(system32, 0o700)
	case args[0] == "/Unmount-Image" && slices.Contains(args, "/Commit"):
		entries, err := os.ReadDir(system32)
		if err != nil {
			return err
		}
		for _, e := range entries {
			f.copiedNames = append(f.copiedNames, e.Name())
		}
		ini, err := os.ReadFile(filepath.Join(system32, "fog.ini"))
		if err != nil {
			return err
		}
		f.ini = string(ini)
		// The commit changes the WIM, as DISM does.
		w, err := os.OpenFile(f.image, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			return err
		}
		defer w.Close()
		if _, err := w.WriteString("fog files"); err != nil {
			return err
		}
		return os.RemoveAll(filepath.Join(mount, "Windows"))
	}
	return nil
}

func (f *fakeWindows) BCDEdit(_ context.Context, args ...string) ([]byte, error) {
	f.calls++
	f.bcd = append(f.bcd, strings.Join(args, " "))
	switch args[0] {
	case "/create":
		id := fmt.Sprintf("{00000000-0000-0000-0000-%012d}", len(f.bcd))
		f.objects = append(f.objects, id)
		return []byte("Der Eintrag " + id + " wurde erstellt."), nil
	case "/delete":
		if f.failDelete {
			return nil, errors.New("exit status 1")
		}
		f.objects = slices.DeleteFunc(f.objects, func(s string) bool { return s == args[1] })
	case "/bootsequence":
		f.sequences["{bootmgr}"] = args[1]
	case "/set":
		if args[2] == "bootsequence" {
			if f.failFirmwareSet {
				return nil, errors.New("exit status 1")
			}
			f.sequences[args[1]] = args[3]
		}
	case "/deletevalue":
		// bcdedit also fails on a value that is not there.
		if f.failDisarm || f.sequences[args[1]] == "" {
			return nil, errors.New("exit status 1")
		}
		delete(f.sequences, args[1])
	case "/enum":
		if args[1] == "{fwbootmgr}" && !f.uefi {
			return nil, errors.New("exit status 1")
		}
		if args[1] == "all" {
			return []byte(strings.Join(f.objects, "\n")), nil
		}
		if f.sequences[args[1]] != "" {
			return []byte("Bezeichner " + args[1] + "\nbootsequence " + f.sequences[args[1]]), nil
		}
		return []byte("Bezeichner " + args[1]), nil
	}
	return nil, nil
}

// bootSequences are the bcdedit calls that set a boot sequence.
func bootSequences(calls []string) (out []string) {
	for _, c := range calls {
		if strings.Contains(c, "bootsequence") && !strings.HasPrefix(c, "/deletevalue ") {
			out = append(out, c)
		}
	}
	return out
}

type winpeRig struct {
	t       *testing.T
	st      *enroll.State
	client  *enroll.Client
	win     *fakeWindows
	files   map[string][]byte
	gets    []string
	results []enroll.ResultRequest
	onGet   func()
	out     *sayer
	server  *httptest.Server
	onPoll  func(http.ResponseWriter, *http.Request)

	boot                       string
	finds, netArms, netDisarms int
	reboots                    int
	findErr, rebootErr         error
}

func newWinPERig(t *testing.T) *winpeRig {
	t.Helper()
	r := &winpeRig{t: t, boot: "7", out: &sayer{},
		win: &fakeWindows{uefi: true, arch: "amd64", free: 1 << 40, sequences: map[string]string{}}}
	wim := make([]byte, 4096)
	copy(wim, "MSWIM\x00\x00\x00")
	binary.LittleEndian.PutUint32(wim[0x78:], 2)
	r.files = map[string][]byte{
		"service/ipxe/winpe/1/boot.wim": wim,
		"service/ipxe/winpe/1/boot.sdi": []byte("the ramdisk image"),
		"service/winpe/fogwinpe.ps1":    []byte("the FOG script"),
		"service/winpe/winpeshl.ini":    []byte("[LaunchApps]"),
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		// Both the files and the agent routes sit under the web root.
		name := strings.TrimPrefix(strings.TrimPrefix(q.URL.Path, "/fog"), "/")
		if name == "agent/v1/result" {
			var res enroll.ResultRequest
			_ = json.NewDecoder(q.Body).Decode(&res)
			r.results = append(r.results, res)
			_, _ = io.WriteString(w, `{"status":"ok"}`)
			return
		}
		if name == "agent/v1/poll" && r.onPoll != nil {
			r.onPoll(w, q)
			return
		}
		r.gets = append(r.gets, name)
		if r.onGet != nil {
			r.onGet()
		}
		b, ok := r.files[name]
		if !ok {
			http.NotFound(w, q)
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(server.Close)
	r.server = server
	r.client = &enroll.Client{ServerURL: server.URL + "/fog", HTTP: server.Client()}
	var err error
	if r.st, err = enroll.Load(t.TempDir()); err != nil {
		t.Fatal(err)
	}

	oldSystem, oldWindows, oldUsers, oldReboot := winpeSystem, coordinateWindows, rebootUsers, requestReboot
	oldFind, oldArm, oldDisarm, oldBoot := findNetboot, armNetboot, disarmNetboot, bootID
	t.Cleanup(func() {
		winpeSystem, coordinateWindows, rebootUsers, requestReboot = oldSystem, oldWindows, oldUsers, oldReboot
		findNetboot, armNetboot, disarmNetboot, bootID = oldFind, oldArm, oldDisarm, oldBoot
	})
	winpeSystem, coordinateWindows = r.win, true
	rebootUsers = func() (int, error) { return 0, nil }
	requestReboot = func(string, time.Duration, string) error { r.reboots++; return r.rebootErr }
	findNetboot = func() (netboot.Option, error) { r.finds++; return netboot.Option{Number: 3}, r.findErr }
	armNetboot = func(netboot.Option) error { r.netArms++; return nil }
	disarmNetboot = func() error { r.netDisarms++; return nil }
	bootID = func() (string, error) { return r.boot, nil }
	return r
}

func (r *winpeRig) block() *winpe.Block {
	file := func(path string) winpe.File {
		sum := sha256.Sum256(r.files[path])
		return winpe.File{Path: path, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(r.files[path]))}
	}
	return &winpe.Block{
		ID: 1,
		Files: winpe.Files{
			WIM:    file("service/ipxe/winpe/1/boot.wim"),
			SDI:    file("service/ipxe/winpe/1/boot.sdi"),
			BCD:    winpe.File{Path: "service/ipxe/winpe/1/bcd", SHA256: strings.Repeat("a", 64), Size: 16384},
			Script: file("service/winpe/fogwinpe.ps1"),
			Shell:  file("service/winpe/winpeshl.ini"),
		},
		Config: winpe.Config{Web: "https://fog.example/fog/", Pin: base64.StdEncoding.EncodeToString(make([]byte, 32)), Protocol: "1"},
	}
}

func (r *winpeRig) task(block *winpe.Block) *reboot.Task {
	return &reboot.Task{ID: 41, Type: "Deploy", WinPE: block}
}

// reconcile is a poll that carried the state.
func (r *winpeRig) reconcile(task *reboot.Task) {
	r.t.Helper()
	r.st.HoldTaskReboot = false
	desired := &enroll.DesiredState{Revision: "rev", Capabilities: []string{"taskreboot"}, Task: task}
	if err := reconcile(context.Background(), r.st, r.client, desired, r.out); err != nil {
		r.t.Log("reconcile:", err)
	}
}

func (r *winpeRig) coordinate() {
	r.t.Helper()
	if err := coordinateForPlatform(context.Background(), r.st, r.client, r.out, true); err != nil {
		r.t.Log("coordinate:", err)
	}
}

// nextBoot is a restart: a new boot id, and the one-time boots used up.
func (r *winpeRig) nextBoot(id string) {
	r.boot = id
	clear(r.win.sequences)
}

// laterPoll is the next poll, with no state.
func (r *winpeRig) laterPoll() {
	r.t.Helper()
	r.st.HoldTaskReboot = false
	r.coordinate()
}

// stage runs the poll that first sees the task: it stages and does not
// reboot.
func (r *winpeRig) stage(block *winpe.Block) {
	r.t.Helper()
	r.reconcile(r.task(block))
	r.coordinate()
	rec := r.st.Config.WinPE
	if rec == nil || !rec.Staged {
		r.t.Fatalf("not staged: %+v", rec)
	}
	if r.reboots != 0 || r.netArms != 0 || len(bootSequences(r.win.bcd)) != 0 {
		r.t.Fatalf("armed in the poll that staged: reboots=%d netArms=%d bcd=%q", r.reboots, r.netArms, r.win.bcd)
	}
}

func (r *winpeRig) wantPXE() {
	r.t.Helper()
	r.laterPoll()
	if r.netArms != 1 || r.reboots != 1 {
		r.t.Fatalf("netArms=%d reboots=%d, want one PXE reboot", r.netArms, r.reboots)
	}
	if s := bootSequences(r.win.bcd); len(s) != 0 {
		r.t.Fatalf("a boot sequence was set: %q", s)
	}
}

func TestAChangedStagingIsRefusedAndTheNextPollUsesPXE(t *testing.T) {
	flip := func(t *testing.T, path string) {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		b[len(b)-1] ^= 1
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, tamper := range map[string]func(*testing.T, *winpe.Record){
		"changed boot.wim": func(t *testing.T, rec *winpe.Record) { flip(t, filepath.Join(rec.Folder, "boot.wim")) },
		"changed boot.sdi": func(t *testing.T, rec *winpe.Record) { flip(t, filepath.Join(rec.Folder, "boot.sdi")) },
		"truncated boot.wim": func(t *testing.T, rec *winpe.Record) {
			if err := os.Truncate(filepath.Join(rec.Folder, "boot.wim"), 100); err != nil {
				t.Fatal(err)
			}
		},
		"empty recorded hash": func(_ *testing.T, rec *winpe.Record) { rec.WIMSHA256 = "" },
		"missing boot.wim": func(t *testing.T, rec *winpe.Record) {
			if err := os.Remove(filepath.Join(rec.Folder, "boot.wim")); err != nil {
				t.Fatal(err)
			}
		},
		"missing boot.sdi": func(t *testing.T, rec *winpe.Record) {
			if err := os.Remove(filepath.Join(rec.Folder, "boot.sdi")); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newWinPERig(t)
			r.stage(r.block())
			tamper(t, r.st.Config.WinPE)
			r.laterPoll()
			if s := bootSequences(r.win.bcd); len(s) != 0 {
				t.Fatalf("bcdedit set a boot sequence for a refused staging: %q", s)
			}
			if r.reboots != 0 || r.netArms != 0 {
				t.Fatalf("reboots=%d netArms=%d, want neither in the refusing poll", r.reboots, r.netArms)
			}
			if rec := r.st.Config.WinPE; rec != nil || r.st.Config.LocalBootTask != 41 {
				t.Fatalf("record=%+v local boot task=%d, want no record and task 41", rec, r.st.Config.LocalBootTask)
			}
			if last := r.results[len(r.results)-1]; last.Capability != "reboot" || last.Status != "failed" {
				t.Fatalf("last result = %+v, want a failed reboot", last)
			}
			r.wantPXE()
		})
	}
}

// BitLocker can be turned on while a staged task waits for its reboot.
func TestBitLockerAfterStagingIsRefusedAtArming(t *testing.T) {
	for name, change := range map[string]func(*fakeWindows){
		"protection turned on": func(f *fakeWindows) { f.protected = true },
		"status unreadable":    func(f *fakeWindows) { f.statusErr = errors.New("WMI failed") },
	} {
		t.Run(name, func(t *testing.T) {
			r := newWinPERig(t)
			r.stage(r.block())
			change(r.win)
			r.laterPoll()
			if s := bootSequences(r.win.bcd); len(s) != 0 {
				t.Fatalf("bcdedit set a boot sequence on a protected volume: %q", s)
			}
			if r.reboots != 0 || r.netArms != 0 {
				t.Fatalf("reboots=%d netArms=%d, want neither in the refusing poll", r.reboots, r.netArms)
			}
			if rec := r.st.Config.WinPE; rec != nil || r.st.Config.LocalBootTask != 41 {
				t.Fatalf("record=%+v local boot task=%d, want no record and task 41", rec, r.st.Config.LocalBootTask)
			}
			r.wantPXE()
		})
	}
}

func TestAChangedBlockRestagesAndTheOldStagingIsNeverArmed(t *testing.T) {
	for name, change := range map[string]func(*winpeRig){
		"wim hash":    func(r *winpeRig) { r.files["service/ipxe/winpe/1/boot.wim"][200] ^= 1 },
		"script hash": func(r *winpeRig) { r.files["service/winpe/fogwinpe.ps1"] = []byte("a newer FOG script") },
		"config pin":  nil,
	} {
		t.Run(name, func(t *testing.T) {
			r := newWinPERig(t)
			r.stage(r.block())
			old := *r.st.Config.WinPE
			var block *winpe.Block
			if change != nil {
				change(r)
				block = r.block()
			} else {
				block = r.block()
				pin := make([]byte, 32)
				pin[0] = 1
				block.Config.Pin = base64.StdEncoding.EncodeToString(pin)
			}
			r.reconcile(r.task(block))
			r.coordinate()
			rec := r.st.Config.WinPE
			if rec == nil || !rec.Staged || *rec.Block != *block || rec.Loader == old.Loader {
				t.Fatalf("not staged from the new block: %+v", rec)
			}
			if slices.Contains(r.win.objects, old.Loader) || slices.Contains(r.win.objects, old.Device) {
				t.Fatalf("the old BCD objects are still there: %q", r.win.objects)
			}
			if s := bootSequences(r.win.bcd); len(s) != 0 || r.reboots != 0 || r.netArms != 0 {
				t.Fatalf("armed in the poll that restaged: %q reboots=%d netArms=%d", s, r.reboots, r.netArms)
			}
			r.laterPoll()
			want := []string{"/bootsequence " + rec.Loader, "/set {fwbootmgr} bootsequence {bootmgr}"}
			if s := bootSequences(r.win.bcd); !slices.Equal(s, want) {
				t.Fatalf("boot sequences = %q, want only the new loader %q", s, want)
			}
		})
	}
}

func TestAnIdenticalBlockDoesNotRestage(t *testing.T) {
	r := newWinPERig(t)
	r.stage(r.block())
	loader, gets := r.st.Config.WinPE.Loader, len(r.gets)
	r.reconcile(r.task(r.block()))
	if len(r.gets) != gets || r.st.Config.WinPE.Loader != loader || r.st.HoldTaskReboot {
		t.Fatalf("restaged: gets=%q record=%+v", r.gets, r.st.Config.WinPE)
	}
}

func TestAFailedRemovalBeforeARestageUsesPXE(t *testing.T) {
	r := newWinPERig(t)
	r.stage(r.block())
	r.files["service/winpe/fogwinpe.ps1"] = []byte("a newer FOG script")
	r.win.failDelete = true
	r.reconcile(r.task(r.block()))
	r.coordinate()
	rec := r.st.Config.WinPE
	if rec == nil || !rec.Removing || rec.Staged || r.st.Config.LocalBootTask != 41 {
		t.Fatalf("record = %+v, want a failed local boot with the removal owed", rec)
	}
	if r.netArms != 1 || r.reboots != 1 || len(bootSequences(r.win.bcd)) != 0 {
		t.Fatalf("netArms=%d reboots=%d bcd=%q, want PXE and nothing old armed", r.netArms, r.reboots, bootSequences(r.win.bcd))
	}
	r.win.failDelete = false
	r.laterPoll()
	if rec = r.st.Config.WinPE; rec != nil || len(r.win.objects) != 0 {
		t.Fatalf("the removal was not retried: record=%+v objects=%q", rec, r.win.objects)
	}
}

// armed stages a task and lets it arm its local boot and ask for the reboot.
func (r *winpeRig) armed() {
	r.t.Helper()
	r.stage(r.block())
	r.laterPoll()
	if r.reboots != 1 || len(r.win.sequences) != 2 || r.st.Config.RebootedForTask != 41 {
		r.t.Fatalf("not armed: reboots=%d sequences=%v", r.reboots, r.win.sequences)
	}
}

// afterPXE is a task the server sent with no block, back from its PXE attempt.
func (r *winpeRig) afterPXE() {
	r.t.Helper()
	r.reconcile(r.task(nil))
	r.coordinate()
	if r.netArms != 1 || r.reboots != 1 || r.st.Config.RebootedForTask != 41 {
		r.t.Fatalf("netArms=%d reboots=%d, want the PXE attempt", r.netArms, r.reboots)
	}
	r.nextBoot("boot-after-pxe")
}

func TestABlockThatAppearsAfterThePXEAttemptGetsOneLocalAttempt(t *testing.T) {
	poll := func(r *winpeRig, block *winpe.Block) {
		r.reconcile(r.task(block))
		r.coordinate()
		r.reconcile(r.task(block))
		r.coordinate()
	}
	t.Run("local boot", func(t *testing.T) {
		r := newWinPERig(t)
		r.afterPXE()
		poll(r, r.block())
		if r.reboots != 2 || r.netArms != 1 || len(r.win.sequences) != 2 {
			t.Fatalf("reboots=%d netArms=%d sequences=%v, want one local boot", r.reboots, r.netArms, r.win.sequences)
		}
		// It fails too: one more PXE attempt, then nothing.
		for _, id := range []string{"boot-3", "boot-4", "boot-5"} {
			r.nextBoot(id)
			poll(r, r.block())
		}
		if r.reboots != 3 || r.netArms != 2 {
			t.Fatalf("reboots=%d netArms=%d, want one last PXE attempt", r.reboots, r.netArms)
		}
	})
	t.Run("staging fails", func(t *testing.T) {
		r := newWinPERig(t)
		r.afterPXE()
		block := r.block()
		r.files["service/ipxe/winpe/1/boot.wim"][200] ^= 1
		poll(r, block)
		poll(r, block)
		if r.reboots != 1 || r.netArms != 1 {
			t.Fatalf("reboots=%d netArms=%d, want no second PXE attempt", r.reboots, r.netArms)
		}
	})
	t.Run("a block that goes before it is armed gives nothing more", func(t *testing.T) {
		r := newWinPERig(t)
		r.afterPXE()
		for range 5 {
			r.reconcile(r.task(r.block()))
			r.coordinate()
			poll(r, nil)
			r.nextBoot(r.boot + "x")
		}
		if r.reboots != 1 || r.netArms != 1 {
			t.Fatalf("reboots=%d netArms=%d, want only the first PXE attempt", r.reboots, r.netArms)
		}
	})
	t.Run("a poll without the task gives nothing more", func(t *testing.T) {
		r := newWinPERig(t)
		r.afterPXE()
		for range 5 {
			poll(r, r.block())
			r.nextBoot(r.boot + "x")
			poll(r, r.block())
			r.nextBoot(r.boot + "x")
			r.reconcile(nil)
			r.coordinate()
		}
		if r.reboots != 3 || r.netArms != 2 {
			t.Fatalf("reboots=%d netArms=%d, want PXE, local, PXE and no more", r.reboots, r.netArms)
		}
	})
	t.Run("a task that goes while armed", func(t *testing.T) {
		r := newWinPERig(t)
		r.afterPXE()
		for range 5 {
			poll(r, r.block())
			r.reconcile(nil)
			r.coordinate()
			r.nextBoot(r.boot + "x")
		}
		if r.reboots != 3 || r.netArms != 2 {
			t.Fatalf("reboots=%d netArms=%d, want PXE, local, PXE and no more", r.reboots, r.netArms)
		}
	})
	t.Run("a service stop during the staging", func(t *testing.T) {
		r := newWinPERig(t)
		r.afterPXE()
		ctx, cancel := context.WithCancel(context.Background())
		r.onGet = cancel
		desired := &enroll.DesiredState{Revision: "rev", Capabilities: []string{"taskreboot"}, Task: r.task(r.block())}
		_ = reconcile(ctx, r.st, r.client, desired, r.out)
		r.onGet = nil
		if rec := r.st.Config.WinPE; rec == nil || rec.Staged {
			t.Fatalf("record = %+v, want an unfinished staging", rec)
		}
		poll(r, r.block())
		if r.reboots != 2 || r.netArms != 1 || len(r.win.sequences) != 2 {
			t.Fatalf("reboots=%d netArms=%d sequences=%v, want the local boot", r.reboots, r.netArms, r.win.sequences)
		}
	})
	t.Run("refused reboots do not count, and give nothing more", func(t *testing.T) {
		r := newWinPERig(t)
		r.afterPXE()
		refused := 0
		for range 3 {
			r.rebootErr = errors.New("refused")
			poll(r, r.block())
			refused = r.reboots
			r.rebootErr = nil
			poll(r, nil)
		}
		if r.reboots != refused || r.netArms != 1 {
			t.Fatalf("%d reboots after %d refusals, netArms=%d, want no second PXE attempt", r.reboots-refused, refused, r.netArms)
		}
		poll(r, r.block())
		if r.reboots != refused+1 || len(r.win.sequences) != 2 {
			t.Fatalf("reboots=%d sequences=%v, want the local boot still allowed", r.reboots, r.win.sequences)
		}
	})
	t.Run("a refused reboot for something else", func(t *testing.T) {
		r := newWinPERig(t)
		r.afterPXE()
		r.st.Config.PendingReboot = []reboot.Reason{{Source: "power", Detail: "on demand", Force: true}}
		r.rebootErr = errors.New("refused")
		r.coordinate()
		if got := r.st.Config.RebootedForTask; got != 41 {
			t.Fatalf("rebooted for task %d, want 41 kept", got)
		}
	})
	t.Run("a failed local boot is remembered on disk", func(t *testing.T) {
		r := newWinPERig(t)
		r.win.protected = true
		r.reconcile(r.task(r.block()))
		saved, err := enroll.Load(r.st.Dir)
		if err != nil || saved.Config.LocalBootTask != 41 {
			t.Fatalf("saved local boot task = %+v, %v", saved, err)
		}
	})
	t.Run("a staging cut short does not reboot", func(t *testing.T) {
		r := newWinPERig(t)
		r.afterPXE()
		r.st.Config.WinPE = &winpe.Record{TaskID: 41}
		if !taskRebootDone(r.st, 41) {
			t.Fatal("an unfinished staging counts as a local attempt")
		}
	})
	t.Run("task reboots turned off after the staging", func(t *testing.T) {
		r := newWinPERig(t)
		r.afterPXE()
		for range 3 {
			r.reconcile(r.task(r.block()))
			r.coordinate()
			r.taskRebootOff(r.task(r.block()))
			r.laterPoll()
		}
		if r.reboots != 1 || r.netArms != 1 {
			t.Fatalf("reboots=%d netArms=%d, want none while task reboots are off", r.reboots, r.netArms)
		}
	})
	t.Run("a block that comes and goes ends", func(t *testing.T) {
		r := newWinPERig(t)
		r.afterPXE()
		for range 5 {
			poll(r, r.block())
			poll(r, nil)
			r.nextBoot(r.boot + "x")
		}
		if r.reboots != 3 || r.netArms != 2 {
			t.Fatalf("reboots=%d netArms=%d, want PXE, local, PXE and no more", r.reboots, r.netArms)
		}
	})
}

// taskRebootOff is a poll whose state has task reboots turned off.
func (r *winpeRig) taskRebootOff(task *reboot.Task) {
	r.t.Helper()
	desired := &enroll.DesiredState{Revision: "off", Capabilities: []string{}, Task: task}
	if err := reconcile(context.Background(), r.st, r.client, desired, r.out); err != nil {
		r.t.Fatal(err)
	}
}

func TestAStagingDroppedWhileArmedStillGetsItsPXEAttempt(t *testing.T) {
	t.Run("the block is gone", func(t *testing.T) {
		r := newWinPERig(t)
		r.armed()
		r.reconcile(r.task(nil))
		r.coordinate()
		if len(r.win.sequences) != 0 || r.netArms != 1 || r.reboots != 2 {
			t.Fatalf("sequences=%v netArms=%d reboots=%d, want disarmed and one PXE attempt", r.win.sequences, r.netArms, r.reboots)
		}
	})
	t.Run("task reboots are off", func(t *testing.T) {
		r := newWinPERig(t)
		r.armed()
		r.taskRebootOff(r.task(r.block()))
		if len(r.win.sequences) != 0 || r.st.Config.RebootedForTask != 0 {
			t.Fatalf("sequences=%v rebooted for %d", r.win.sequences, r.st.Config.RebootedForTask)
		}
		r.reconcile(r.task(nil))
		r.coordinate()
		if r.netArms != 1 || r.reboots != 2 {
			t.Fatalf("netArms=%d reboots=%d, want one PXE attempt", r.netArms, r.reboots)
		}
	})
}

func TestCleanupWhenTaskRebootsAreOff(t *testing.T) {
	r := newWinPERig(t)
	r.stage(r.block())
	folder := r.st.Config.WinPE.Folder
	r.taskRebootOff(nil)
	if r.st.Config.WinPE != nil || len(r.win.objects) != 0 {
		t.Fatalf("not removed: record=%+v objects=%q", r.st.Config.WinPE, r.win.objects)
	}
	if _, err := os.Stat(folder); !os.IsNotExist(err) {
		t.Fatalf("the folder is still there: %v", err)
	}
}

func TestNothingIsArmedWithoutABootID(t *testing.T) {
	for name, id := range map[string]func() (string, error){
		"error": func() (string, error) { return "", errors.New("no such value") },
		"empty": func() (string, error) { return "", nil },
	} {
		t.Run(name, func(t *testing.T) {
			r := newWinPERig(t)
			r.stage(r.block())
			bootID = id
			r.laterPoll()
			if s := bootSequences(r.win.bcd); len(s) != 0 || r.reboots != 0 {
				t.Fatalf("armed with no boot id: %q reboots=%d", s, r.reboots)
			}
			if rec := r.st.Config.WinPE; rec != nil || r.st.Config.LocalBootTask != 41 {
				t.Fatalf("record = %+v", rec)
			}
			r.wantPXE()
		})
	}
}

func TestAnArmedStagingIsDisarmedBeforeItIsRemoved(t *testing.T) {
	r := newWinPERig(t)
	r.armed()
	r.win.failDisarm = true
	r.reconcile(nil)
	r.coordinate()
	rec := r.st.Config.WinPE
	if rec == nil || !rec.Removing || rec.BootID == "" || len(r.win.objects) != 2 {
		t.Fatalf("a failed disarm was forgotten: record=%+v objects=%q", rec, r.win.objects)
	}
	r.win.failDisarm = false
	from := len(r.win.bcd)
	r.laterPoll()
	calls := r.win.bcd[from:]
	disarm := slices.Index(calls, "/deletevalue {bootmgr} bootsequence")
	remove := slices.IndexFunc(calls, func(c string) bool { return strings.HasPrefix(c, "/delete {0") })
	if disarm < 0 || remove < disarm {
		t.Fatalf("calls = %q, want the disarm before the delete", calls)
	}
	if r.st.Config.WinPE != nil || len(r.win.objects) != 0 {
		t.Fatalf("not removed: record=%+v", r.st.Config.WinPE)
	}
}

// A removal that keeps failing must not give a second PXE attempt, neither
// for a block that is gone nor for a machine that came back.
func TestAFailingRemovalGivesOnlyOnePXEAttempt(t *testing.T) {
	for name, block := range map[string]bool{"the block is gone": false, "came back": true} {
		t.Run(name, func(t *testing.T) {
			r := newWinPERig(t)
			r.armed()
			task := r.task(nil)
			if block {
				task.WinPE = r.block()
				r.boot = "8"
			}
			r.win.failDisarm = true
			// The one-time boots are still listed, so the disarm really fails.
			for range 3 {
				r.reconcile(task)
				r.coordinate()
			}
			if r.netArms != 1 || r.reboots != 2 {
				t.Fatalf("netArms=%d reboots=%d, want one PXE attempt", r.netArms, r.reboots)
			}
		})
	}
}

// PXE is armed in the firmware value that a local boot also used. A removal
// retried after that must leave the PXE one-time boot alone.
func TestARetriedRemovalKeepsTheArmedPXEBoot(t *testing.T) {
	const network = "{11111111-2222-3333-4444-555555555555}"
	r := newWinPERig(t)
	r.armed()
	r.win.failDisarm = true
	armNetboot = func(netboot.Option) error {
		r.netArms++
		r.win.sequences["{fwbootmgr}"] = network
		return nil
	}
	r.reconcile(r.task(nil))
	r.coordinate()
	if r.netArms != 1 {
		t.Fatalf("netArms=%d, want the PXE attempt", r.netArms)
	}
	r.win.failDisarm = false
	r.laterPoll()
	if got := r.win.sequences["{fwbootmgr}"]; got != network {
		t.Fatalf("the firmware one-time boot is %q, want the PXE entry kept", got)
	}
	if got := r.win.sequences["{bootmgr}"]; got != "" || r.st.Config.WinPE != nil {
		t.Fatalf("the local boot was not removed: sequence=%q record=%+v", got, r.st.Config.WinPE)
	}
}

// The PXE attempt also came back, and the old removal is still owed. That is
// not a second failed local boot.
func TestAnOwedRemovalDoesNotRepeatThePXEAttempt(t *testing.T) {
	r := newWinPERig(t)
	r.armed()
	r.win.failDisarm = true
	r.reconcile(r.task(nil))
	r.coordinate()
	r.boot = "8"
	for range 3 {
		r.reconcile(r.task(nil))
		r.coordinate()
	}
	if r.netArms != 1 || r.reboots != 2 {
		t.Fatalf("netArms=%d reboots=%d, want one PXE attempt", r.netArms, r.reboots)
	}
}

// A one-time boot that could not be taken back stays on record, so a later
// cleanup takes it back.
func TestAFailedDisarmIsRetriedByTheCleanup(t *testing.T) {
	for name, fail := range map[string]func(*winpeRig){
		"the reboot was refused": func(r *winpeRig) { r.rebootErr = errors.New("refused") },
		"only half was armed":    func(r *winpeRig) { r.win.failFirmwareSet = true },
	} {
		t.Run(name, func(t *testing.T) {
			r := newWinPERig(t)
			r.stage(r.block())
			fail(r)
			r.win.failDisarm = true
			r.laterPoll()
			if r.win.sequences["{bootmgr}"] == "" {
				t.Fatal("the rig disarmed, so this proves nothing")
			}
			r.win.failDisarm = false
			r.reconcile(nil)
			r.coordinate()
			if len(r.win.sequences) != 0 || r.st.Config.WinPE != nil {
				t.Fatalf("sequences=%v record=%+v, want both gone", r.win.sequences, r.st.Config.WinPE)
			}
		})
	}
}

// A leftover one-time boot is still on record after a later try that could not
// save its own boot id.
func TestAFailedSaveKeepsTheOlderBootID(t *testing.T) {
	r := newWinPERig(t)
	r.stage(r.block())
	r.rebootErr = errors.New("refused")
	r.win.failDisarm = true
	r.laterPoll()
	if got := r.st.Config.WinPE.BootID; got != "7" {
		t.Fatalf("boot id = %q after a failed disarm, want 7", got)
	}
	r.boot = "8"
	r.st.Dir = filepath.Join(r.st.Dir, "missing")
	r.laterPoll()
	if got := r.st.Config.WinPE.BootID; got != "7" || r.reboots != 1 {
		t.Fatalf("boot id = %q reboots=%d, want the older id kept and no reboot", got, r.reboots)
	}
}

// A record that cannot be saved asks for no reboot, so it uses nothing up.
func TestAFailedSaveUsesNoAttempt(t *testing.T) {
	r := newWinPERig(t)
	r.stage(r.block())
	dir := r.st.Dir
	r.st.Dir = filepath.Join(dir, "missing")
	r.laterPoll()
	if r.reboots != 0 || r.st.Config.LocalBootTask != 0 || r.st.Config.RebootedForTask != 0 {
		t.Fatalf("reboots=%d local=%d rebooted=%d, want nothing used", r.reboots, r.st.Config.LocalBootTask, r.st.Config.RebootedForTask)
	}
	r.st.Dir = dir
	r.laterPoll()
	if r.reboots != 1 || len(r.win.sequences) != 2 {
		t.Fatalf("reboots=%d sequences=%v, want the local boot", r.reboots, r.win.sequences)
	}
}

// BIOS has no {fwbootmgr}, so bcdedit fails on it. That must not keep the
// removal owed for ever.
func TestAnArmedBIOSStagingIsRemoved(t *testing.T) {
	r := newWinPERig(t)
	r.win.uefi = false
	r.stage(r.block())
	r.laterPoll()
	if r.win.sequences["{bootmgr}"] == "" || r.reboots != 1 {
		t.Fatalf("not armed: %v reboots=%d", r.win.sequences, r.reboots)
	}
	r.reconcile(nil)
	r.coordinate()
	if len(r.win.sequences) != 0 || r.st.Config.WinPE != nil {
		t.Fatalf("sequences=%v record=%+v, want both gone", r.win.sequences, r.st.Config.WinPE)
	}
}

// The capture script excludes <root state dir>\winpe, so a credential
// profile stages there too.
func TestAProfileStagesInTheRootStateDirectory(t *testing.T) {
	r := newWinPERig(t)
	root := r.st
	root.Config.ServerURL = "https://fog.test"
	if err := root.SaveConfig(); err != nil {
		t.Fatal(err)
	}
	if err := root.EnableProfiles(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	pin := strings.Repeat("a", 64)
	r.st = openTestProfile(t, root, pin)
	if r.st.Dir == root.Dir {
		t.Fatal("not a profile of its own")
	}
	r.stage(r.block())
	if got, want := r.st.Config.WinPE.Folder, filepath.Join(root.Dir, "winpe", pin); got != want {
		t.Fatalf("folder = %q, want %q", got, want)
	}

	// The other server's staging must not replace what this one armed.
	armed := filepath.Join(r.st.Config.WinPE.Folder, "boot.wim")
	before, err := os.ReadFile(armed)
	if err != nil {
		t.Fatal(err)
	}
	r.st = root
	r.files["service/ipxe/winpe/1/boot.wim"] = append(r.files["service/ipxe/winpe/1/boot.wim"], "of server B"...)
	r.stage(r.block())
	if after, err := os.ReadFile(armed); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("the first profile's boot.wim changed: %v", err)
	}
}

func TestAReplaceableParentFolderRefuses(t *testing.T) {
	const users = "S-1-5-32-545"
	// What ProgramData itself grants: Users may create in it.
	normal := func(string) winpe.Security {
		return winpe.Security{Owner: "S-1-5-18", ACEs: []winpe.ACE{
			{SID: users, Mask: 0x0116, Flags: 0x02},
			{SID: "S-1-3-0", Mask: 0x001f01ff, Flags: 0x0b},
		}}
	}
	for name, bad := range map[string]func(r *winpeRig) func(string) winpe.Security{
		"owned by a user": func(*winpeRig) func(string) winpe.Security {
			return func(string) winpe.Security { return winpe.Security{Owner: users} }
		},
		"a parent is a link": func(*winpeRig) func(string) winpe.Security {
			return func(path string) winpe.Security {
				s := normal(path)
				s.Link = path != filepath.Dir(path)
				return s
			}
		},
		"the volume root lets Users delete children": func(*winpeRig) func(string) winpe.Security {
			return func(path string) winpe.Security {
				s := normal(path)
				if path == filepath.Dir(path) {
					s.ACEs = append(s.ACEs, winpe.ACE{SID: users, Mask: 0x40})
				}
				return s
			}
		},
	} {
		t.Run(name+", at staging", func(t *testing.T) {
			r := newWinPERig(t)
			r.win.security = bad(r)
			r.reconcile(r.task(r.block()))
			r.coordinate()
			if len(r.gets) != 0 || r.netArms != 1 || r.reboots != 1 {
				t.Fatalf("gets=%q netArms=%d reboots=%d, want PXE with no staging", r.gets, r.netArms, r.reboots)
			}
		})
		t.Run(name+", at arming", func(t *testing.T) {
			r := newWinPERig(t)
			r.win.security = normal
			r.stage(r.block())
			r.win.security = bad(r)
			r.laterPoll()
			if s := bootSequences(r.win.bcd); len(s) != 0 || r.reboots != 0 {
				t.Fatalf("armed: %q reboots=%d", s, r.reboots)
			}
			r.wantPXE()
		})
	}
}

// A service stop during the checks before a staging holds the task for the
// rest of that poll.
func TestAServiceStopDuringTheChecksDoesNotRebootThroughPXE(t *testing.T) {
	r := newWinPERig(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.win.onProtected, r.win.statusErr = cancel, context.Canceled
	desired := &enroll.DesiredState{Revision: "rev", Capabilities: []string{"taskreboot"}, Task: r.task(r.block())}
	_ = reconcile(ctx, r.st, r.client, desired, r.out)
	r.coordinate()
	if !r.st.HoldTaskReboot || r.netArms != 0 || r.reboots != 0 {
		t.Fatalf("hold=%t netArms=%d reboots=%d, want the task held", r.st.HoldTaskReboot, r.netArms, r.reboots)
	}
}

// The staging itself: the folder is new and restricted before anything is
// in it, and DISM mounts the header's boot image.
func TestStagingStartsWithAnEmptyRestrictedFolder(t *testing.T) {
	r := newWinPERig(t)
	binary.LittleEndian.PutUint32(r.files["service/ipxe/winpe/1/boot.wim"][0x78:], 3)
	stray := filepath.Join(r.st.Dir, "winpe", "default", "planted.dll")
	if err := os.MkdirAll(filepath.Dir(stray), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stray, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.stage(r.block())
	if _, err := os.Stat(stray); !os.IsNotExist(err) {
		t.Errorf("an older file survived the staging: %v", err)
	}
	if folder := r.st.Config.WinPE.Folder; !slices.Equal(r.win.restricted, []string{folder}) || r.win.wroteFirst {
		t.Errorf("restricted=%q wroteFirst=%t, want the empty folder restricted", r.win.restricted, r.win.wroteFirst)
	}
	if !strings.Contains(r.win.dismArgs[0], " /Index:3 ") {
		t.Errorf("mount = %q, want the header's index", r.win.dismArgs[0])
	}
}

func TestEveryDownloadIsChecked(t *testing.T) {
	for _, path := range []string{
		"service/ipxe/winpe/1/boot.wim", "service/ipxe/winpe/1/boot.sdi",
		"service/winpe/fogwinpe.ps1", "service/winpe/winpeshl.ini",
	} {
		for name, change := range map[string]func([]byte) []byte{
			"hash": func(b []byte) []byte { b = slices.Clone(b); b[len(b)-1] ^= 1; return b },
			"size": func(b []byte) []byte { return append(slices.Clone(b), 0) },
		} {
			t.Run(filepath.Base(path)+" "+name, func(t *testing.T) {
				r := newWinPERig(t)
				block := r.block()
				if name == "size" {
					// The hash of the longer body, so only the size is wrong.
					longer := sha256.Sum256(change(r.files[path]))
					for _, f := range []*winpe.File{&block.Files.WIM, &block.Files.SDI, &block.Files.Script, &block.Files.Shell} {
						if f.Path == path {
							f.SHA256 = hex.EncodeToString(longer[:])
						}
					}
				}
				r.files[path] = change(r.files[path])
				r.reconcile(r.task(block))
				if len(r.win.dism) != 0 {
					t.Fatalf("DISM ran on an unchecked file: %q", r.win.dism)
				}
				if rec := r.st.Config.WinPE; rec != nil || r.st.Config.LocalBootTask != 41 {
					t.Fatalf("record = %+v", rec)
				}
			})
		}
	}
}

// Stage itself discards the mount; the later removal is a second chance,
// not the only one.
func TestAFailedDISMStepDiscardsTheMount(t *testing.T) {
	for _, step := range []string{"/Mount-Image", "/Unmount-Image"} {
		t.Run(step, func(t *testing.T) {
			r := newWinPERig(t)
			r.win.failDISM = step
			rec := &winpe.Record{TaskID: 41, Block: r.block(), Folder: filepath.Join(r.st.Dir, "winpe", "default")}
			if err := winpe.Stage(context.Background(), rec, r.client, r.win, func() error { return nil }); err == nil {
				t.Fatal("staged although DISM failed")
			}
			n := len(r.win.dismArgs)
			if n < 2 || !strings.HasPrefix(r.win.dismArgs[n-2], "/Unmount-Image ") ||
				!strings.HasSuffix(r.win.dismArgs[n-2], " /Discard") || r.win.dismArgs[n-1] != "/Cleanup-Mountpoints" {
				t.Fatalf("dism calls = %q, want a discard and a cleanup", r.win.dismArgs)
			}
		})
	}
}

func TestAHalfArmedBootIsDisarmed(t *testing.T) {
	r := newWinPERig(t)
	r.stage(r.block())
	r.win.failFirmwareSet = true
	r.laterPoll()
	if len(r.win.sequences) != 0 || r.reboots != 0 {
		t.Fatalf("sequences=%v reboots=%d, want the loader's one-time boot removed", r.win.sequences, r.reboots)
	}
}

// The three parts of the poll loop, driven by the loop itself: the next poll
// comes at once after a staging, it releases the task, and a machine back
// from WinPE asks for the state again although the revision has not moved.
func TestTheRunLoopStagesArmsAndFallsBackToPXE(t *testing.T) {
	r := newWinPERig(t)
	task := r.task(r.block())
	dir, _ := capturedState(t, &agentServer{Server: r.server,
		ca: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.server.Certificate().Raw})})
	stubIdentity(t, machine("golden"))
	st, err := enroll.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	polls := 0
	r.onPoll = func(w http.ResponseWriter, q *http.Request) {
		var req enroll.PollRequest
		_ = json.NewDecoder(q.Body).Decode(&req)
		if polls++; polls > 5 {
			cancel()
		}
		// Only the first answer asks for a long wait.
		interval := 3600
		if polls > 1 {
			interval = 1
		}
		answer := map[string]any{"status": "ok", "protocol": 1, "host": map[string]any{"id": 105, "name": "pc"},
			"revision": "r1", "poll_interval": interval}
		if req.AppliedRevision != "r1" {
			answer["state"] = &enroll.DesiredState{Revision: "r1", Capabilities: []string{"taskreboot"}, Task: task}
		}
		_ = json.NewEncoder(w).Encode(answer)
	}
	requestReboot = func(string, time.Duration, string) error {
		r.reboots++
		r.nextBoot("8")
		return nil
	}
	armNetboot = func(netboot.Option) error { r.netArms++; cancel(); return nil }
	once := false
	err = runAgentSession(ctx, addCommonFlags(flag.NewFlagSet("t", flag.ContinueOnError)), &once, st)
	if r.netArms != 1 || r.reboots != 2 || polls != 3 {
		t.Fatalf("netArms=%d reboots=%d polls=%d (%v), want stage, local boot, then PXE", r.netArms, r.reboots, polls, err)
	}
}

func TestABadDownloadMountsNothingAndUsesPXE(t *testing.T) {
	const wim = "service/ipxe/winpe/1/boot.wim"
	for name, change := range map[string]func([]byte) []byte{
		"hash mismatch": func(b []byte) []byte { b = slices.Clone(b); b[9] ^= 1; return b },
		"short body":    func(b []byte) []byte { return b[:len(b)-1] },
		"oversized":     func(b []byte) []byte { return append(slices.Clone(b), make([]byte, 1<<20)...) },
	} {
		t.Run(name, func(t *testing.T) {
			r := newWinPERig(t)
			block := r.block()
			r.files[wim] = change(r.files[wim])
			r.reconcile(r.task(block))
			if len(r.win.dism) != 0 {
				t.Fatalf("DISM ran on an unchecked file: %q", r.win.dism)
			}
			if rec := r.st.Config.WinPE; rec != nil || r.st.Config.LocalBootTask != 41 {
				t.Fatalf("record = %+v", rec)
			}
			if _, err := os.Stat(filepath.Join(r.st.Dir, "winpe", "default")); !os.IsNotExist(err) {
				t.Fatalf("the staging folder is still there: %v", err)
			}
			r.wantPXE()
		})
	}
}

func TestAMalformedBlockIsNotUsed(t *testing.T) {
	for name, change := range map[string]func(*winpe.Block){
		"dot dot":             func(b *winpe.Block) { b.Files.WIM.Path = "service/ipxe/winpe/1/../../boot.wim" },
		"absolute URL":        func(b *winpe.Block) { b.Files.Script.Path = "https://evil/fogwinpe.ps1" },
		"another media id":    func(b *winpe.Block) { b.Files.SDI.Path = "service/ipxe/winpe/2/boot.sdi" },
		"bad bcd path":        func(b *winpe.Block) { b.Files.BCD.Path = "" },
		"uppercase hex":       func(b *winpe.Block) { b.Files.WIM.SHA256 = strings.ToUpper(b.Files.WIM.SHA256) },
		"short hash":          func(b *winpe.Block) { b.Files.Shell.SHA256 = "ab" },
		"zero size":           func(b *winpe.Block) { b.Files.SDI.Size = 0 },
		"huge wim":            func(b *winpe.Block) { b.Files.WIM.Size = 4<<30 + 1 },
		"huge sdi":            func(b *winpe.Block) { b.Files.SDI.Size = 64<<20 + 1 },
		"huge script":         func(b *winpe.Block) { b.Files.Script.Size = 4<<20 + 1 },
		"http web":            func(b *winpe.Block) { b.Config.Web = "http://fog.example/fog/" },
		"bad pin":             func(b *winpe.Block) { b.Config.Pin = "c2hvcnQ=" },
		"newline in web":      func(b *winpe.Block) { b.Config.Web += "\nboot=x" },
		"newline in protocol": func(b *winpe.Block) { b.Config.Protocol = "1\n" },
	} {
		t.Run(name, func(t *testing.T) {
			r := newWinPERig(t)
			block := r.block()
			change(block)
			r.reconcile(r.task(block))
			if len(r.gets) != 0 || len(r.win.dism) != 0 || len(r.win.bcd) != 0 {
				t.Fatalf("used a bad block: gets=%q dism=%q bcd=%q", r.gets, r.win.dism, r.win.bcd)
			}
			r.coordinate()
			if r.netArms != 1 || r.reboots != 1 {
				t.Fatalf("netArms=%d reboots=%d, want the PXE path", r.netArms, r.reboots)
			}
		})
	}
}

// A block of the wrong JSON shape must not fail the poll answer: the task
// still needs its PXE path.
func TestABlockOfTheWrongShapeStillDecodes(t *testing.T) {
	var task reboot.Task
	if err := json.Unmarshal([]byte(`{"id":41,"winpe":{"id":"1","files":[]}}`), &task); err != nil {
		t.Fatal(err)
	}
	if task.ID != 41 || task.WinPE == nil || task.WinPE.Validate() == nil {
		t.Fatalf("task = %+v, want the task and a block that is refused", task)
	}
}

// blockWith is the block of a poll answer that has more config values. It goes
// through the JSON, as the answer of the server does.
func (r *winpeRig) blockWith(config map[string]any) *winpe.Block {
	r.t.Helper()
	var wire map[string]any
	b, err := json.Marshal(r.block())
	if err == nil {
		err = json.Unmarshal(b, &wire)
	}
	if err != nil {
		r.t.Fatal(err)
	}
	maps.Copy(wire["config"].(map[string]any), config)
	var task reboot.Task
	if b, err = json.Marshal(map[string]any{"id": 41, "winpe": wire}); err == nil {
		err = json.Unmarshal(b, &task)
	}
	if err != nil {
		r.t.Fatal(err)
	}
	return task.WinPE
}

// WinPE asks for the task of this host only. By its network cards it could get
// the task of the host that owns a shared adapter (fogproject#4563).
func TestFogININamesTheHostAndTheTask(t *testing.T) {
	want := func(lines string) string {
		return "[fog]\nweb=https://fog.example/fog/\npin=" + base64.StdEncoding.EncodeToString(make([]byte, 32)) +
			"\nprotocol=1\nip=127.0.0.1\n" + lines + "boot=local\n"
	}
	for name, c := range map[string]struct {
		config map[string]any
		lines  string
	}{
		"both":             {map[string]any{"fogmac": "02:46:00:00:33:8a", "fogtaskid": "41"}, "fogmac=02:46:00:00:33:8a\nfogtaskid=41\n"},
		"an older server":  {nil, ""},
		"an unknown value": {map[string]any{"later": "x\nweb=y"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			r := newWinPERig(t)
			r.stage(r.blockWith(c.config))
			if r.win.ini != want(c.lines) {
				t.Errorf("fog.ini = %q, want %q", r.win.ini, want(c.lines))
			}
		})
	}
}

func TestABadHostOrTaskIsNotUsed(t *testing.T) {
	const mac, task = "02:46:00:00:33:8a", "41"
	for name, config := range map[string]map[string]any{
		"no task":             {"fogmac": mac},
		"no MAC":              {"fogtaskid": task},
		"two MACs":            {"fogmac": mac + "|02:46:00:00:33:01", "fogtaskid": task},
		"uppercase MAC":       {"fogmac": strings.ToUpper(mac), "fogtaskid": task},
		"short MAC":           {"fogmac": mac[:14], "fogtaskid": task},
		"newline after MAC":   {"fogmac": mac + "\n", "fogtaskid": task},
		"key after MAC":       {"fogmac": mac + "\nweb=https://evil/", "fogtaskid": task},
		"newline after task":  {"fogmac": mac, "fogtaskid": task + "\n"},
		"key after task":      {"fogmac": mac, "fogtaskid": task + "\r\nboot=x"},
		"task zero":           {"fogmac": mac, "fogtaskid": "0"},
		"negative task":       {"fogmac": mac, "fogtaskid": "-41"},
		"task with fraction":  {"fogmac": mac, "fogtaskid": "4.1"},
		"task of 11 digits":   {"fogmac": mac, "fogtaskid": "41414141414"},
		"task of JSON number": {"fogmac": mac, "fogtaskid": 41},
		"MAC of JSON list":    {"fogmac": []string{mac}, "fogtaskid": task},
	} {
		t.Run(name, func(t *testing.T) {
			r := newWinPERig(t)
			r.reconcile(r.task(r.blockWith(config)))
			if len(r.gets) != 0 || len(r.win.dism) != 0 || len(r.win.bcd) != 0 {
				t.Fatalf("used a bad block: gets=%q dism=%q bcd=%q", r.gets, r.win.dism, r.win.bcd)
			}
			r.coordinate()
			if r.netArms != 1 || r.reboots != 1 {
				t.Fatalf("netArms=%d reboots=%d, want the PXE path", r.netArms, r.reboots)
			}
		})
	}
}

// A staging that names no host, from before the server or the agent knew how,
// is not armed once the answer names one.
func TestAStagingThatNamesNoHostIsMadeAgain(t *testing.T) {
	r := newWinPERig(t)
	r.stage(r.block())
	old := r.st.Config.WinPE.Loader
	r.stage(r.blockWith(map[string]any{"fogmac": "02:46:00:00:33:8a", "fogtaskid": "41"}))
	if rec := r.st.Config.WinPE; rec.Loader == old || !strings.Contains(r.win.ini, "\nfogmac=02:46:00:00:33:8a\n") {
		t.Fatalf("the old staging is still used: %+v fog.ini = %q", rec, r.win.ini)
	}
}

func TestAMachineThatCannotStageUsesPXE(t *testing.T) {
	for name, change := range map[string]func(*fakeWindows){
		"arm64":     func(f *fakeWindows) { f.arch = "arm64" },
		"BitLocker": func(f *fakeWindows) { f.protected = true },
		"no space":  func(f *fakeWindows) { f.free = 2 << 30 },
	} {
		t.Run(name, func(t *testing.T) {
			r := newWinPERig(t)
			change(r.win)
			r.reconcile(r.task(r.block()))
			r.coordinate()
			if len(r.gets) != 0 || r.netArms != 1 || r.reboots != 1 {
				t.Fatalf("gets=%q netArms=%d reboots=%d, want PXE in this poll", r.gets, r.netArms, r.reboots)
			}
		})
	}
}

func TestAStagedTaskBootsLocallyWithNoNetworkEntry(t *testing.T) {
	for _, uefi := range []bool{true, false} {
		t.Run(fmt.Sprintf("uefi %t", uefi), func(t *testing.T) {
			r := newWinPERig(t)
			r.win.uefi, r.findErr = uefi, netboot.ErrNoOption
			r.stage(r.block())
			if updateYieldsFor(r.st) {
				t.Error("an update yields to a task reboot held for one poll")
			}

			wantINI := "[fog]\nweb=https://fog.example/fog/\npin=" + base64.StdEncoding.EncodeToString(make([]byte, 32)) +
				"\nprotocol=1\nip=127.0.0.1\nboot=local\n"
			if r.win.ini != wantINI {
				t.Errorf("fog.ini = %q, want %q", r.win.ini, wantINI)
			}
			slices.Sort(r.win.copiedNames)
			if want := []string{"fog.ini", "fogwinpe.ps1", "winpeshl.ini"}; !slices.Equal(r.win.copiedNames, want) {
				t.Errorf("copied %q, want %q", r.win.copiedNames, want)
			}

			r.st.HoldTaskReboot = false
			if !updateYieldsFor(r.st) {
				t.Error("the update gate disagrees with a coordinator that reboots")
			}
			r.coordinate()
			rec := r.st.Config.WinPE
			want := []string{"/bootsequence " + rec.Loader}
			if uefi {
				want = append(want, "/set {fwbootmgr} bootsequence {bootmgr}")
			}
			if got := bootSequences(r.win.bcd); !slices.Equal(got, want) {
				t.Errorf("boot sequences = %q, want %q", got, want)
			}
			if r.reboots != 1 || r.netArms != 0 || r.finds != 0 {
				t.Errorf("reboots=%d netArms=%d finds=%d, want a local boot only", r.reboots, r.netArms, r.finds)
			}
			loader := `winload.exe`
			if uefi {
				loader = `winload.efi`
			}
			wantSet := "/set " + rec.Loader + ` path \Windows\System32\Boot\` + loader
			ramdisk := "/set " + rec.Loader + ` device ramdisk=[C:]\Program Files\FOG\agent\winpe\boot.wim,` + rec.Device
			if !slices.Contains(r.win.bcd, wantSet) || !slices.Contains(r.win.bcd, ramdisk) {
				t.Errorf("bcd calls = %q", r.win.bcd)
			}
			if rec.BootID != "7" {
				t.Errorf("boot id = %q, want the boot it was armed in", rec.BootID)
			}
		})
	}
}

func TestAMachineBackFromWinPEMakesOnePXEAttempt(t *testing.T) {
	r := newWinPERig(t)
	block := r.block()
	r.stage(block)
	r.laterPoll()
	if r.reboots != 1 {
		t.Fatalf("reboots = %d", r.reboots)
	}

	// The countdown: same boot, nothing changes.
	r.reconcile(r.task(block))
	r.coordinate()
	if rec := r.st.Config.WinPE; r.reboots != 1 || r.netArms != 0 || rec == nil || !rec.Staged {
		t.Fatalf("same boot id changed something: reboots=%d netArms=%d record=%+v", r.reboots, r.netArms, rec)
	}
	r.boot = ""
	if winpeReturned(r.st.Config.WinPE) {
		t.Fatal("an unknown boot id reads as a new boot")
	}

	r.nextBoot("8")
	if !winpeReturned(r.st.Config.WinPE) {
		t.Fatal("a new boot id is not noticed")
	}
	r.reconcile(r.task(block))
	r.coordinate()
	if r.netArms != 1 || r.reboots != 2 {
		t.Fatalf("netArms=%d reboots=%d, want one PXE attempt", r.netArms, r.reboots)
	}
	if rec := r.st.Config.WinPE; rec != nil || r.st.Config.LocalBootTask != 41 || len(r.win.objects) != 0 {
		t.Fatalf("not cleaned up: record=%+v objects=%q", rec, r.win.objects)
	}

	// Back again from the PXE attempt: nothing more.
	r.boot = "9"
	r.reconcile(r.task(block))
	r.coordinate()
	if r.netArms != 1 || r.reboots != 2 {
		t.Fatalf("netArms=%d reboots=%d after the PXE attempt", r.netArms, r.reboots)
	}
}

func TestARefusedRebootDisarmsAndACanceledTaskIsCleanedUp(t *testing.T) {
	var log strings.Builder
	saved := logOut
	logOut = &log
	t.Cleanup(func() { logOut = saved })
	r := newWinPERig(t)
	r.stage(r.block())
	r.rebootErr = errors.New("refused")
	r.laterPoll()
	got := r.win.bcd
	for _, want := range []string{"/deletevalue {bootmgr} bootsequence", "/deletevalue {fwbootmgr} bootsequence"} {
		if !slices.Contains(got, want) {
			t.Errorf("not disarmed: %q lacks %q", got, want)
		}
	}
	rec := r.st.Config.WinPE
	if rec == nil || !rec.Staged || rec.BootID != "" || r.st.Config.RebootedForTask != 0 {
		t.Fatalf("the staging was not kept for another try: %+v", rec)
	}
	if last := r.results[len(r.results)-1]; last.Capability != "reboot" || last.Status != "failed" || !strings.Contains(last.Detail, "refused") {
		t.Fatalf("last result = %+v, want the refused reboot reported as failed", last)
	}

	folder := rec.Folder
	r.win.failDelete = true
	r.reconcile(nil)
	r.coordinate()
	if rec = r.st.Config.WinPE; rec == nil || !rec.Removing || len(r.win.objects) != 2 {
		t.Fatalf("a failed delete was forgotten: record=%+v objects=%q", rec, r.win.objects)
	}
	r.win.failDelete = false
	r.laterPoll()
	if r.st.Config.WinPE != nil || len(r.win.objects) != 0 {
		t.Fatalf("not removed: record=%+v objects=%q", r.st.Config.WinPE, r.win.objects)
	}
	if _, err := os.Stat(folder); !os.IsNotExist(err) {
		t.Fatalf("the folder is still there: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(folder)); !os.IsNotExist(err) {
		t.Errorf("an empty folder stays: %v", err)
	}
	if n := strings.Count(log.String(), "winpe: removing the staged WinPE of task 41"); n != 1 {
		t.Errorf("the removal is in the log %d times, want 1:\n%s", n, log.String())
	}
	if strings.Contains(log.String(), "reboot: applied") || !strings.Contains(log.String(), "reboot: preparing") {
		t.Errorf("the log calls a refused reboot applied:\n%s", log.String())
	}
	onDisk, err := enroll.Load(r.st.Dir)
	if err != nil || onDisk.Config.WinPE != nil {
		t.Fatalf("saved record = %+v, %v", onDisk.Config.WinPE, err)
	}
}

// A service stop during the download is not a failure of local boot: the
// revision stays unapplied, so the staging runs again.
func TestAServiceStopDuringStagingTriesAgain(t *testing.T) {
	r := newWinPERig(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.onGet = cancel
	desired := &enroll.DesiredState{Revision: "rev", Capabilities: []string{"taskreboot"}, Task: r.task(r.block())}
	_ = reconcile(ctx, r.st, r.client, desired, r.out)
	if r.st.Config.AppliedRevision != "" {
		t.Error("the revision was marked applied")
	}
	if rec := r.st.Config.WinPE; rec == nil || r.st.Config.LocalBootTask != 0 || rec.Staged {
		t.Errorf("record = %+v, want an unfinished staging", rec)
	}
	r.onGet = nil
	r.reconcile(desired.Task)
	if rec := r.st.Config.WinPE; rec == nil || !rec.Staged {
		t.Errorf("not staged on the next try: %+v", rec)
	}
}

func TestAPartcloneTaskAndANonWindowsMachineAreAsBefore(t *testing.T) {
	for name, windows := range map[string]bool{"partclone": true, "not windows": false} {
		t.Run(name, func(t *testing.T) {
			r := newWinPERig(t)
			coordinateWindows = windows
			task := r.task(nil)
			if !windows {
				task.WinPE = r.block()
			}
			r.reconcile(task)
			if err := coordinateForPlatform(context.Background(), r.st, r.client, r.out, windows); err != nil {
				t.Fatal(err)
			}
			if r.win.calls != 0 || len(r.gets) != 0 || r.st.Config.WinPE != nil {
				t.Fatalf("winpe ran: calls=%d gets=%q record=%+v", r.win.calls, r.gets, r.st.Config.WinPE)
			}
			if r.netArms != 1 || r.reboots != 1 {
				t.Fatalf("netArms=%d reboots=%d, want the PXE path", r.netArms, r.reboots)
			}
		})
	}
}
