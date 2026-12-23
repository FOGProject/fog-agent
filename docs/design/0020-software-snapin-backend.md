# 0020: A snapin as a software payload, with detection rules

Status: agreed 2026-12-14. Extends [0003](0003-software.md). Requested in
fogproject#2793. The server half is the fogproject brief
`2026-12-14-software-snapin-backend-server.md`.

## 1. Problem

A snapin runs once. It has no detection and no desired state. A custom
package, for example a PSAppDeployToolkit pack, has no package manager to
say whether it is installed. So nothing puts it back when a user removes it,
and nothing installs it on a PC that missed the task.

## 2. The shape of the answer

A software entry can name the backend `snapin`. The payload is a FOG snapin.
The entry carries its own detection rule. The rule decides whether the
package is present. A revision number forces a re-run. The entry then holds
its state at every drift check, like any other software entry.

Snapins stay the payload. The new part is detection plus desired state.

## 3. The entry

An entry with `"backend": "snapin"` carries a `snapin` object. An older
server omits the key.

```json
{"id": 7, "backend": "snapin", "package": "acme-vpn", "version": "", "state": "present",
 "source": "", "args": "", "timeout": 900, "stop_snapins": false,
 "snapin": {
   "revision": 3,
   "detect": {"type": "registry", "value": "HKLM\\SOFTWARE\\Acme\\VPN\\Version"},
   "install":   {"id": 12, "file": "acme-vpn.zip", "size": 1048576, "sha512": "<lowercase hex>",
                 "args": "", "run_with": "cmd.exe", "run_with_args": "/c", "pack": true},
   "uninstall": null}}
```

`install` and `uninstall` have the fields of a snapin task. The agent fetches
each one from `GET /agent/v1/payload/software/<snapin id>`. It checks the
sha512, then runs it as it runs a snapin task (`snapin.Run`), under the
entry's timeout. `uninstall` is `null` when the entry has none. `install` is
`null` when its snapin no longer exists on the server.

`version` `""` means any version. An exact version is compared with the
detected version by `sameVersion`. A difference runs the install snapin.
`latest` is refused: a snapin has no source to track.

## 4. Detection

| `type` | `value` | Present when | Version |
|---|---|---|---|
| `registry` | `HKLM\<key>\<value name>` | the value exists, in the 64-bit view, else the 32-bit view | the string data, or a DWORD/QWORD in decimal |
| `fileversion` | an absolute path; environment variables are expanded | the file exists | the file version resource as `a.b.c.d`; `""` when it has none |
| `msi` | a product code `{GUID}` | `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{GUID}` exists, in the 64-bit view, else the 32-bit view | that key's `DisplayVersion` |
| `script` | script text | the script exits 0 | the first non-empty stdout line, trimmed, at most 64 characters |

- A hive other than `HKLM` is an error. `HKEY_LOCAL_MACHINE` is the same hive.
  A trailing backslash names the key's default value.
- A malformed GUID is an error. An unknown type is an error.
- `registry`, `fileversion` and `msi` on another OS give the error
  "detection type <type> needs Windows".
- A `script` rule runs with a limit of 60 seconds. A timeout is an error. A
  non-zero exit means absent. A script that cannot start is an error. The
  agent writes the script to `software-snapins/detect-<entry id>.ps1` under
  `C:\Windows\FOGAgentCache` on Windows (0005 decision 14), or `.sh` under its
  state directory elsewhere, and deletes it after the run. On Windows it runs
  `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File <file>`,
  from the system directory. The file starts with a UTF-8 byte order mark, so
  Windows PowerShell 5.1 reads non-ASCII text correctly. Elsewhere it runs
  `/bin/sh <file>`.
- `msi` reads the Uninstall key only. It does not call `msi.dll`.
- There is no `HKCU` rule. The agent runs as SYSTEM.

## 5. Converge

The convergence rule in 0003 does not change. Two optional interfaces join
`Keeper` and `Orphaner`:

- `Detector`: `Detect(ctx, Entry) (present, version, err)`. For a backend
  that implements it, `Converge` builds the installed map from `Detect` per
  entry, in place of `Installed()`. The re-read after the actions and the
  wait for a removal (`waitForRemovals`) use `Detect` too, through one
  helper. So an uninstall that exits 0 while the rule still detects the
  package is reported `timeout` at the limit, never `removed`. A `Detect`
  that fails during that re-read keeps the last value, so a removal is
  never believed on an error.
- `Reapplier`: `Reapply(Entry) bool`. `Converge` asks it only when the
  entry's state is `present`, the package is detected, and `Decide` chose no
  action. True turns the action into `Upgrade`.

For a `Detector` backend, each entry passes these checks in order. The
first that fails decides the report, `cannot_run`, and nothing runs:

| Check | Details |
|---|---|
| A second entry with the same package | `duplicate package id <package>` |
| `version` `latest` | `a snapin entry cannot track latest` |
| The backend is not wired (no fetch, or no work folder) | `snapin backend not wired` |
| `Detect` fails; a missing `snapin` object fails first | the error, for example `the server sent no snapin payload` |

The server refuses a duplicate package and `latest`. These checks cover an
old or hand-edited row. A `Detect` error affects only its own entry.

The snapin result maps to the software report:

| snapin result | software report |
|---|---|
| the payload never arrived | `cannot_run`, `download failed: …` |
| `hash_mismatch` | `cannot_run`, `hash mismatch: …` |
| `timeout` | `timeout` |
| `cannot_run` | `cannot_run`, with the snapin details |
| `ran` | `installed`, `upgraded` or `removed`, with the program's exit code |

A missing `install` snapin reports `cannot_run` "the install snapin no longer
exists". `state` `absent` with no `uninstall` snapin reports `cannot_run`
"this entry has no uninstall snapin".

0003's rule that an upgrade with an unchanged version reports `converged`
does not apply to a revision re-run. A re-run reports `upgraded`.

## 6. Revision

The agent keeps the revision each snapin entry applied in `config.json`, as
`software_revisions`: a map from the entry id in decimal to the revision.

- A detected entry whose record is below `snapin.revision` runs the install
  snapin again and reports `upgraded`.
- A detected entry with no record runs nothing and reports `converged`. The
  agent then records the current revision. This is the adoption rule.
- After the server answers, the agent sets the record to `snapin.revision`
  when the outcome is `success` or `reboot` and the status is `installed`,
  `upgraded` or `converged`. It deletes the record on a `removed` report
  with the outcome `success`. A failed outcome changes nothing, so the next
  check runs the snapin again.
- The agent drops the record of an id that is not a snapin entry in the
  current set.

**Why the revision lives on the agent.** The server could store an applied
revision per host instead. But the agent's status write would then change
it, and the desired-state revision includes it. 0003 forbids a status write
that moves the desired-state revision: a reporting host would wake itself.

**Why a missing record adopts.** The detection rule is the truth about the
PC. A re-imaged PC, an agent reinstall, or a PC that already has the app
would otherwise run every installer once, all at the same time. An admin who
needs a re-imaged PC to apply a new configuration puts that configuration in
the detection rule, for example a registry value that the package script
writes.

## 7. The backend

`software.SnapinBackend` is returned by `BackendFor("snapin")`, with its
fields empty. `runSoftware` fills them: `Fetch` calls
`client.Payload(ctx, "software", id, w)`, `WorkDir` is `software-snapins`
under the state directory, or under `C:\Windows\FOGAgentCache` on Windows, and `Revisions` is the config map.

- `Available()` is true on every OS. `Installed()` is an empty map.
- It is not in `BackendNames()`, so the exclusive pass for a backend with no
  entries never visits it.
- It implements `Keeper` and always returns an error, as winget does. So
  exclusive removal never removes a snapin package. There is no list of
  installed snapin packages to compare against.
- For a `Detector` backend, `ConvergeExclusive` skips its check that each
  assigned entry is in the installed list. That list is empty, so the check
  would log a false "is not installed". `Keep` refuses instead, and the log
  says the protected set is unknown.

## 8. Compatibility

There is no new feature string. An older agent reports `cannot_run` "this
agent has no snapin backend" for a snapin entry. The admin can see it.

## 9. Proof

- `internal/provider/software/snapinbackend_test.go` runs `Converge` on a real
  `SnapinBackend`: a stub fetch serves a real zip pack, and a `script` rule
  detects a marker file that the pack writes and deletes.
- `cmd/fog-agent/software_snapin_revision_test.go` runs `runSoftware` against
  a TLS test server, for each outcome that records, keeps or deletes a
  revision.
- The `registry`, `fileversion` and `msi` readers run only on Windows. The
  tests prove that their values parse and that the readers compile. A
  session checks them on a Windows 11 lab machine after the merge, in both
  registry views.

## 10. Decisions taken here

| # | Decision | Why |
|---|---|---|
| 1 | Snapins are the payload; the new part is detection plus desired state | Tom, 2026-12-14 |
| 2 | The revision is tracked on the agent, in `config.json` | 0003: a status write must not move the desired-state revision |
| 3 | A detected package with no record adopts the current revision and runs nothing | The rule is the truth about the PC; a re-image must not run every installer at once |
| 4 | No new feature string | An older agent reports `cannot_run` "this agent has no snapin backend", which the admin can see |
| 5 | Exclusive removal never touches snapin entries | There is no list of installed snapin packages to compare against |
