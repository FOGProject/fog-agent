package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/FOGProject/fog-agent/internal/enroll"
	"github.com/FOGProject/fog-agent/internal/reboot"
	"github.com/FOGProject/fog-agent/internal/winpe"
)

// winpeSystem is the outside world of a local WinPE boot, swappable for
// tests.
var winpeSystem = winpe.OS()

// winpeReturned says whether the machine has booted since the local WinPE
// was armed. An unknown boot id says nothing. A record whose removal is still
// owed is not news again: its task already got the one PXE attempt.
func winpeReturned(rec *winpe.Record) bool {
	if rec == nil || rec.BootID == "" || rec.Removing {
		return false
	}
	id, err := bootID()
	return err == nil && id != "" && id != rec.BootID
}

// winpeSave persists the record. A failed save is only said: every step that
// must not go on without one saves for itself.
func winpeSave(st *enroll.State, out *sayer) {
	if err := st.SaveConfig(); err != nil {
		out.say("winpe: the record could not be saved; check the state directory " + st.Dir)
	}
}

// winpeDrop removes the BCD objects, the folder and the record. A removal
// that fails stays in the record and is tried again on the next poll.
func winpeDrop(st *enroll.State, out *sayer) {
	rec := st.Config.WinPE
	if rec == nil {
		return
	}
	// Dropped while armed: the reboot that may be counting down now boots
	// Windows, so the task still needs its one PXE attempt. Only the first
	// time, or a retried removal would give a second one.
	if rec.BootID != "" && !rec.Removing && rec.TaskID == st.Config.RebootedForTask {
		st.Config.RebootedForTask = 0
	}
	if rec.Folder != "" || rec.Loader != "" || rec.Device != "" || rec.BootID != "" {
		// BootID stays until Remove has disarmed.
		rec.Staged, rec.Removing = false, true
		if err := winpe.Remove(rec, winpeSystem); err != nil {
			out.say("winpe: " + err.Error() + "; trying again on the next poll")
			winpeSave(st, out)
			return
		}
	}
	if rec.LocalFailedTask == 0 {
		st.Config.WinPE = nil
	} else {
		*rec = winpe.Record{LocalFailedTask: rec.LocalFailedTask}
	}
	winpeSave(st, out)
}

// winpeFail gives a task to PXE: local boot is not tried for it again, and
// the staging goes. The reason is said here, once.
func winpeFail(st *enroll.State, out *sayer, taskID int, reason error) {
	out.say(fmt.Sprintf("winpe: task %d uses PXE: %s", taskID, reason))
	if st.Config.WinPE == nil {
		st.Config.WinPE = &winpe.Record{}
	}
	st.Config.WinPE.LocalFailedTask = taskID
	winpeDrop(st, out)
}

// winpeSync keeps the local staging in step with the waiting task (design
// 0022 sections 5, 6, 8 and 9). It reports true when a service stop cut a
// staging short, so the revision stays unapplied and the staging runs again.
func winpeSync(ctx context.Context, st *enroll.State, client *enroll.Client, task *reboot.Task, out *sayer) bool {
	if !coordinateWindows {
		return false
	}
	id := 0
	if task != nil {
		id = task.ID
	}
	if rec := st.Config.WinPE; rec != nil {
		if rec.LocalFailedTask != id {
			rec.LocalFailedTask = 0
		}
		switch {
		case id != 0 && rec.TaskID == id && winpeReturned(rec):
			// One PXE attempt follows; the once-per-task rule then
			// applies to it as it does to any task.
			st.Config.RebootedForTask = 0
			winpeFail(st, out, id, errors.New("Windows started again and the task still waits, so WinPE did not run; watch the screen at the next boot, and check Secure Boot and the WinPE media"))
		case id == 0 || rec.TaskID != id || task.WinPE == nil:
			// The task still waits: the arming was its one local attempt, or
			// a block that comes and goes would reboot the machine for ever.
			if id != 0 && rec.TaskID == id && rec.BootID != "" {
				rec.LocalFailedTask = id
			}
			winpeDrop(st, out)
		}
	}
	if task == nil || task.WinPE == nil {
		return false
	}
	// The task had its PXE attempt. With no record, local boot was never
	// tried: the server sent no block then, for example while it verified a
	// new capture. So the task gets its one local attempt now.
	afterPXE := id == st.Config.RebootedForTask
	if afterPXE && st.Config.WinPE != nil {
		return false
	}
	if rec := st.Config.WinPE; rec != nil {
		if rec.LocalFailedTask == id {
			return false
		}
		if rec.Staged && rec.TaskID == id && rec.Block != nil && *rec.Block == *task.WinPE {
			return false
		}
		// A staging from a block the server no longer sends, or one a crash
		// or a service stop left unfinished. Either way it is never armed.
		winpeDrop(st, out)
		if rec := st.Config.WinPE; rec != nil && rec.Removing {
			winpeFail(st, out, id, errors.New("an older staging could not be removed; check the line above"))
			return false
		}
	}

	// Under the root state directory, never a credential profile's own: the
	// capture script excludes that one path. Each profile has its own folder
	// in it, so no server's staging replaces a file another one armed.
	dir, err := filepath.Abs(st.DeviceDir())
	if err != nil {
		winpeFail(st, out, id, errors.New("the state directory has no full path; check the --dir setting"))
		return false
	}
	profile := "default"
	if st.Dir != st.DeviceDir() {
		profile = filepath.Base(st.Dir)
	}
	folder := filepath.Join(dir, winpe.FolderName, profile)
	// No task reboot in this poll: the next one shows whether the task was
	// canceled while the media downloaded. Held from here, so a service stop
	// during the checks does not reboot through PXE either.
	st.HoldTaskReboot = true
	if err := winpe.Preflight(ctx, task.WinPE, dir, winpeSystem); err != nil {
		if ctx.Err() != nil {
			return true
		}
		// Nothing was staged, so PXE goes ahead in this poll.
		st.HoldTaskReboot = false
		winpeFail(st, out, id, err)
		return false
	}
	rec := &winpe.Record{TaskID: id, Block: task.WinPE, Folder: folder}
	st.Config.WinPE = rec
	if err := st.SaveConfig(); err != nil {
		winpeFail(st, out, id, errors.New("the staging record could not be saved; check the state directory"))
		return false
	}
	out.say(fmt.Sprintf("winpe: task %d: staging WinPE on the local disk", id))
	err = winpe.Stage(ctx, rec, client, winpeSystem, st.SaveConfig)
	switch {
	case ctx.Err() != nil:
		return true
	case err != nil:
		winpeFail(st, out, id, err)
	default:
		if afterPXE {
			// Only now: a failed staging gives no second PXE attempt.
			st.Config.RebootedForTask = 0
		}
		out.say(fmt.Sprintf("winpe: task %d: WinPE is staged", id))
	}
	return false
}

// localBootPlan is the staging that serves a pending task reason, or nil.
// With one, the task boots from the local disk: the firmware's network
// entry is neither looked for nor armed. The coordinator and the update
// gate both ask here.
func localBootPlan(st *enroll.State, pending []reboot.Reason, windows bool) *winpe.Record {
	rec := st.Config.WinPE
	if !windows || rec == nil || !rec.Staged {
		return nil
	}
	for _, r := range pending {
		if r.Source == reboot.SourceTask && r.TaskID == rec.TaskID {
			return rec
		}
	}
	return nil
}
