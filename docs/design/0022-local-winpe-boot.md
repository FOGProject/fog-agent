# 0022: Boot a WIM task's WinPE from the local disk

Status: design agreed 2026-12-22. Extends [0013](0013-netboot-arming.md).
Agent half of #102. The server half is FOGProject/fogproject#3388.

## 1. Problem

A WIM task runs in WinPE. Today WinPE starts only through firmware PXE,
iPXE and `wimboot`. iPXE downloads about 500 MB over HTTPS on every boot. The
path also needs PXE and DHCP on the client's network.

## 2. The shape of the answer

The agent downloads WinPE while Windows runs, checks it, and boots it once
through Windows Boot Manager. PXE stays the fallback for every failure.

A Boot Manager ramdisk boot loads one WIM as it is. `wimboot` also injects
three files on the PXE path: `fogwinpe.ps1` (the FOG script), `winpeshl.ini`
(starts it) and `fog.ini` (the server address and TLS pin). Without them WinPE
starts and does nothing. So the agent adds them to its copy of `boot.wim` with
DISM.

## 3. The task block

The `task` block of a WIM task carries `winpe`. A Partclone task does not. An
older server never sends it, and the agent then uses PXE.

```json
"task": {"id": 41, "type": "Deploy", "force": false,
  "winpe": {
    "id": 1,
    "files": {
      "wim":    {"path": "service/ipxe/winpe/1/boot.wim", "sha256": "<hex>", "size": 501038740},
      "sdi":    {"path": "service/ipxe/winpe/1/boot.sdi", "sha256": "<hex>", "size": 3170304},
      "bcd":    {"path": "service/ipxe/winpe/1/bcd", "sha256": "<hex>", "size": 16384},
      "script": {"path": "service/winpe/fogwinpe.ps1", "sha256": "<hex>", "size": 70000},
      "shell":  {"path": "service/winpe/winpeshl.ini", "sha256": "<hex>", "size": 180}
    },
    "config": {"web": "https://fog.example/fog/", "pin": "<base64>", "protocol": "1",
               "fogmac": "02:00:00:00:00:0a", "fogtaskid": "41"}
  }}
```

Paths are relative to the FOG web root. The agent does not use `bcd`: it makes
its own entry in the machine's BCD store. The agent refuses the whole block,
and uses PXE, when any of these is wrong:

- a path that is not exactly one of the forms above, with the block's own `id`
- a `sha256` that is not 64 lowercase hex characters
- a size below 1, or above 4 GiB for `wim`, 64 MiB for `sdi`, 4 MiB for the rest
- a `web` that is not `https://`, a `pin` that is not a base64 SHA-256, or a
  control character in any `config` value
- a `fogmac` that is not one lowercase MAC with colons, a `fogtaskid` that is
  not a whole number above 0 of 10 digits or fewer, or only one of the two

## 4. Trust

A staged WIM runs with full control of the machine at the next boot. Tom
approved the approach on 2026-12-22: the hashes come from the task reply, only
SYSTEM can write the files, the check runs immediately before arming, and the
agent may change its own copy of the WIM. The review of the code added the
BitLocker check in rule 4, the folder names in rule 6, and rule 7.

1. **Hashes and config come only from the task reply.** That channel is
   authenticated and pinned. The file download never supplies a hash.
2. **Every input is checked before use.** `boot.wim`, `boot.sdi` and the two
   script files must match the size and SHA-256 of the reply before DISM opens
   the WIM. `fog.ini` is written from `config`, not downloaded.
3. **The agent records the SHA-256 and size of the finished WIM.** So the hash
   of the armed file comes from the agent, not the server. The record is in
   `config.json`, in the agent's restricted state directory.
4. **The last step before arming is a second check.** It hashes the finished
   WIM against the record, and `boot.sdi` against the reply's value. It then
   reads the BitLocker state of the volume again.
5. **One function arms.** It takes no "verified" flag. It runs check 4 itself
   and creates the boot sequence only after the check passes. No other code
   sets a boot sequence to the FOG entry.
6. **The files are in `winpe\<profile>` under the agent's root state
   directory.** `<profile>` is `default`, or the name of the server credential
   profile ([0021](0021-server-credential-profiles.md)). So the staging of one
   server never replaces a file that another server's task armed. SYSTEM has
   full control.
   Administrators can read. Nobody else has access. The folder is deleted and
   created again for each staging, so an older ACL or file never survives.
   On Windows that is `C:\Program Files\FOG\agent\winpe`, where only an
   administrator can create a folder ([0005](0005-packaging.md), decision 13).
7. **The parent folders are checked too, at staging and at arming.** The BCD
   entry holds a path. So the agent refuses when an account other than SYSTEM,
   Administrators or TrustedInstaller owns a parent folder, or can delete,
   rename or change the rights of one. It also refuses a parent folder that is
   a link, because the owner of the link can point it elsewhere after the
   check. The right to delete the volume root is ignored: a root cannot be
   deleted, and a newly formatted volume gives that right to every user.

What these rules do not cover:

- An administrator can take ownership of the folder and change the record too.
  An administrator already controls the agent and the machine.
- The disk can change between check 4 and the boot. Only SYSTEM can do that
  while Windows runs. Someone with the disk in another machine can do it, and
  can equally change Windows itself.
- The fallback is the PXE path with its existing trust. This design does not
  change it.

## 5. When it runs

All of these must hold. Otherwise the task uses PXE, as today, and the agent
logs the reason once per task.

- The `taskreboot` capability is on for the host.
- The task block carries a valid `winpe`. The server sends it only when a
  complete media has "Use for WIM imaging", the server has an https address
  with a pin, and the task is one WinPE can run.
- The task has not checked in to run. The server leaves `winpe` out for a task
  in progress: its WinPE or FOS may have changed the disk already.
- At least one storage node of the image can serve the task over HTTPS, and
  the host's primary MAC is not set to ignore imaging. The host has an approved
  MAC that WinPE can use. Otherwise the server leaves `winpe` out.
- The machine is x64 Windows on x64 hardware.
- The parent folders pass section 4 rule 7.
- The volume with the staged files is not encrypted by BitLocker. Boot Manager
  reads them before Windows starts. A suspended volume, an encrypted volume
  with no protector yet (Windows 11 device encryption) and a state that
  cannot be read all count as encrypted.
- The volume has free space for twice the WIM plus 2 GiB.
- Local boot has not already failed for this task.

## 6. Staging

Staging runs in the poll that first sees the task, whether or not a user is
signed in. The reboot itself still waits for the 0001 section 6 policy.

1. Create the folder with its ACL.
2. Download the four files with the agent's pinned client. Read at most the
   expected size plus one byte. Check size and SHA-256.
3. Read the boot index from the WIM header (`dwBootIndex`, offset 0x78). Zero
   means the media cannot boot: use PXE.
4. Mount that index with DISM, copy the three files into
   `Windows\System32`, and commit. On any error, unmount with `/Discard` and
   run `/Cleanup-Mountpoints`.
5. Hash the finished WIM, sync it to disk, and save the record.

The whole step has a 45 minute limit. After staging the agent polls again
before it arms, so a task that was canceled during the download is not booted.

When a later reply for the same task carries a different `winpe`, the agent
deletes the staging and stages again. An old staging is never armed after the
server changed the media, the script or the pin.

`fog.ini` has a `[fog]` section with `web`, `pin` and `protocol` from
`config`, plus these lines:

- `fogmac=` and `fogtaskid=` from `config` name this host and its task. WinPE
  asks for that task only, and stops when the server answers for another one.
  With the MACs of its network cards it could run the task of the host that
  owns a shared adapter (fogproject#4563). Tom approved the MAC in the task
  reply on 2026-12-31. The two lines are absent when the server sends neither.
- `ip=` is the server address the agent is connected to. WinPE uses it when it
  cannot resolve the name in `web`. The pin authenticates the server.
- `boot=local` tells the script that no boot menu chose a storage node. The
  script then leaves out `taskinfo`. `hostinfo.php` chooses the node with the
  boot menu's own code, plugins included, and saves it on the task before it
  gives a token. Tom approved this on 2026-12-22.

## 7. Arming

The agent makes two BCD objects under GUIDs that Windows assigns:

- a device object with `ramdisksdidevice` and `ramdisksdipath` for `boot.sdi`
- an OS loader object with `device` and `osdevice` set to the ramdisk,
  `winpe yes`, `detecthal yes`, and `winload.efi` or `winload.exe`

It makes them at the end of staging, so arming only sets the boot sequence.
It does not use the shared `{ramdiskoptions}` object, because another tool can
own it. It does not add an entry to the boot menu. It saves both GUIDs before
it uses them, so a crash leaves nothing it cannot find again.

`bcdedit /bootsequence` then selects the loader for one boot. Boot Manager
clears it before the boot.

On UEFI the agent also points `BootNext` at **Windows Boot Manager**
(`bcdedit /set {fwbootmgr} bootsequence {bootmgr}`). Many FOG sites put the
network first in the firmware order. Without this step those machines would go
to PXE and never reach the staged WinPE. The network entry is never armed
together with a local boot. A BIOS machine has no `BootNext`, so a
network-first BIOS machine still uses PXE. The task runs either way.

If the reboot request is refused, the agent removes both boot sequences. It
leaves the firmware one when that points at something other than Windows Boot
Manager, because then it is the PXE attempt of 0013. When a removal fails, the
agent keeps the boot id in the record, so the next cleanup tries again.

## 8. Failure and fallback

| What happens | What the agent does |
|---|---|
| A download, hash, DISM or space failure | Delete the staging, mark local boot failed for this task, use PXE |
| Check 4 fails at arming | The same. The reboot does not happen in that poll. The next poll takes the PXE path |
| WinPE does not start, or the script stops before its check-in | The machine returns to Windows. The task is still queued. The agent marks local boot failed for this task and makes **one** PXE attempt |
| WinPE stops after its check-in and the machine returns to Windows, for example after a power cut in a capture | The same one PXE attempt. A deploy that had changed the disk leaves no Windows to return to |
| The server stops sending `winpe` after the agent armed | The agent disarms and removes the staging. If the task still waits, PXE gets its one attempt |
| The boot id cannot be read at arming | The agent does not arm, because it could not tell later that the boot failed. PXE |
| An old staging cannot be deleted | It can no longer be armed. The task uses PXE, and the agent tries the removal again on later polls |
| The PXE attempt also returns to Windows | Nothing more |
| The first poll of a task has no `winpe`, and a later one has it, for example when the server finishes the check of a new capture | The task uses its PXE attempt at once. When `winpe` appears, the task gets its one local attempt, and one more PXE attempt if that fails |
| No network boot entry and a good staging | The task boots locally. 0013 withholds a task only when PXE is the path it needs |

Both limits are one saved task id each, `rebooted_for_task` and
`local_boot_task`. Another task replaces them. Besides that, only two things
change them:

- A local boot that failed, or that was withdrawn after it was armed, clears
  `rebooted_for_task`. That gives the one PXE attempt.
- A reboot that Windows refused, or that could not be saved, puts both back to
  what they were. It does not count.

So a poll without the task, or a `winpe` that comes and goes, gives no extra
reboot. A task gets no more than three, PXE, local, PXE, until the server sends
another task in between.

A boot sequence can outlive its task: a network-first BIOS machine goes to PXE
and Boot Manager never reads it. The next disk boot then starts WinPE with no
task. With `boot=local` and no check-in yet, the script waits 30 seconds and
reboots, so the machine returns to Windows. Nothing is written to a disk
before the check-in.

The agent tells "came back" from "did not reboot yet" with the boot id
(`internal/boot`), not with a clock.

## 9. Cleanup

The agent removes the BCD objects, the folder and the record when the task is
gone, is another task, no longer carries `winpe`, or fails locally. It
clears the boot sequences first if it had armed, with the exception in
section 7, and discards a leftover DISM mount. A failed removal is logged and
tried again on the next poll. The `winpe` folder goes with the last
staging in it.

When `config.json` is lost, the record of the two GUIDs is lost too. The BCD
objects then stay. They are not in the boot menu and nothing selects them.

A deploy replaces the disk, so nothing is left to clean. A capture runs from
RAM. The FOG script excludes `\Program Files\FOG\agent\winpe` from the image.
An agent with another `--dir` stages there, and that folder is captured.

## 10. Compatibility

- An older agent ignores `winpe` and uses PXE.
- An older server does not send `winpe`, so the agent uses PXE.
- An agent from before `fogmac` and `fogtaskid` ignores them, and stages as
  before. Its WinPE then still asks with the MACs of the network cards. So does
  a WinPE that a newer agent stages from a server that does not send them.
- There is no new setting and no feature string.

## 11. Proof

Unit tests run on every platform. DISM, `bcdedit` and the ACL sit behind
seams. They pin: a changed WIM, a changed `boot.sdi` and a missing record are
refused with no `bcdedit` boot sequence call; the refusal leads to the PXE
path; each malformed block; the order of section 6; the one PXE attempt; and
cleanup.

The lab proof comes before the merge, on a temporary Windows VM:

- UEFI and BIOS: a queued WIM deploy boots WinPE with no PXE and completes.
- A changed `boot.wim` is refused, and the deploy completes through PXE.
- After a canceled task, the BCD objects and the folder are gone.

## 12. Decisions taken here

| # | Decision | Why |
|---|---|---|
| 1 | Local WinPE boot through BCD, PXE as fallback | Tom, 2026-12-22 |
| 2 | The agent adds the FOG files to its own copy of the WIM | Tom, 2026-12-22. A server-built WIM needs `wimlib` on every server and a rebuild after each script or certificate change |
| 3 | `BootNext` points at Windows Boot Manager on UEFI | A network-first machine would never use the staged WinPE |
| 4 | One PXE attempt after a failed local boot | The once-per-task rule would otherwise end the task with no PXE attempt |
| 5 | BitLocker on the volume with the staged files means PXE | Boot Manager would have to unlock the volume for a changed boot |
| 6 | Administrators read, SYSTEM writes | The staged file runs with full control of the machine |
| 7 | `hostinfo.php` chooses the storage node as the boot menu does | Tom, 2026-12-22. A local boot never visits the boot menu, so a group deploy would read only from the main node |
