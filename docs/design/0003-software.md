# 0003: Software management, Chocolatey first

Status: agreed 2026-09-03 (desired state, no bootstrap in v1, Chocolatey first);
proven 2026-09-03 on the Linux lab with a shim and on `telliottwin11` with real
Chocolatey under the Windows service (pinned, re-pinned, latest, absent,
uninstall, missing backend). Follows the software row in
[0001](0001-architecture.md) section 7: "detection rule, install action,
optional uninstall action; prefer native managers; existing snapins map onto
payload with no detection rule".

## 1. Problem

FOG installs software by running a blob once. A snapin has no idea whether
the thing it installs is already there, whether it is still there a month
later, or what version the host ended up with. Reporting is "the blob exited
0", and drift is invisible. Admins who want "every lab machine has Chrome,
7-Zip and VLC, kept current" script it themselves around `choco`, and 1.6
already ships two snapin templates that call `choco.exe` for exactly that
reason (`SnapinManagement.php`, documented in fog-docs
`kb/how-tos/chocolatey-snapins.md`).

Those templates are the right instinct and the wrong shape: a package
manager already knows what is installed and at what version, so wrapping it
in a run-once task throws away the one thing that makes it better than an
installer blob.

## 2. The shape of the answer

**Software is desired state, not a task.** A software entry says "package X
from backend B should be present (at this version policy) on this host", the
agent converges the host toward it and reports the truth. That is the same
model as the hostname capability, and the opposite of a snapin.

| | Snapin (today) | Software (this design) |
|---|---|---|
| Unit | a file plus args, run once per task | a package id plus a version policy, held continuously |
| Detection | none | the backend's own installed list |
| Drift | invisible | corrected at the next drift check, reported either way |
| Reporting | exit code of one run | installed version, desired version, last outcome, when checked |
| Upgrade | a new snapin task | `version=latest` upgrades at the drift check |
| Remove | a second snapin that uninstalls | `state=absent` |

Snapins stay. They are the escape hatch for anything a package manager
cannot express, and nothing here touches them.

**Chocolatey is the first backend, not the design.** The agent talks to a
`software.Backend` interface (list installed, install, uninstall) and the
server stores a `backend` column. Chocolatey ships in v1 because Tom asked
for it and because it is the one that already has a foothold in FOG. winget,
apt/dnf/zypper and brew are later backends behind the same interface and the
same tables; nothing in the schema is Chocolatey-specific.

**Why Chocolatey before winget.** The agent runs as a Windows service under
SYSTEM. winget ships as an MSIX app, and MSIX packages cannot be registered
for the SYSTEM account, so winget in service context is unsupported by
Microsoft and works only through binary-extraction workarounds (winget-cli
issue 4422, winget-pkgs issue 346975, as of 2025). Chocolatey is a plain
executable built for unattended admin use and runs as SYSTEM by design. It
also has the simpler self-hosting story: a folder or share is a valid
source, which is what offline labs, FOG's home turf, need. Its costs are
real and named: it must be installed on the host (follow-on), and the
community feed rate-limits fleets, which the per-entry `source` answers.
The winget backend ships in section 5, "winget". It runs in the service as
SYSTEM. It does not use the per-user helper from 0001 section 6.1.

**The backend is the `choco` CLI, not "Windows".** The provider execs a
`choco` binary at a configured path (default
`%ProgramData%\chocolatey\bin\choco.exe` on Windows, `choco` on PATH
elsewhere). That is how the fog-docs templates already call it, for the
reason the docs give (the service's PATH predates Chocolatey's entry). It
also means the whole agent-side pipeline can be proven on the Linux lab VM
with a shim `choco` that speaks the same two commands, before the real run
on `telliottwin11`.

## 3. Server model

Four tables and one module row, one schema version.

| Table | Purpose | Columns (beyond id, name, description, created) |
|---|---|---|
| `software` | the package entry | `backend` (`choco`), `package` (the id the backend knows), `version` (`''` any, `latest`, or an exact version), `state` (`present`/`absent`), `source` (optional, passed to the backend verbatim), `args` (extra backend switches), `timeout`, `returnCodes` (same `code=class` table as snapins), `enabled` |
| `softwareAssoc` | host assignment | `hostID`, `softwareID` |
| `softwareGroupAssoc` | group assignment | `groupID`, `softwareID` |
| `softwareStatus` | what the host reported, one row per host and entry | `hostID`, `softwareID`, `installedVersion`, `status` (`converged`/`installed`/`upgraded`/`removed`/`failed`/`retry`/`reboot`/`cannot_run`), `returnCode`, `details` TEXT, `checked` datetime |
| `modules` | one new row, short name `software` | so per-host and per-group module toggles gate it like every other capability |

Desired set for a host = the host's direct entries, then each group's
entries in group order, deduplicated by software id, the same rule Tom set
for snapins. An entry assigned twice with different version policies is not
a conflict the server resolves: first assignment wins, and the UI says so on
the host's Software tab.

`version` semantics:

| Value | Meaning | What the agent does when the package is present |
|---|---|---|
| `''` | present, any version | nothing |
| `latest` | track the source | `upgrade` at each drift check |
| `1.2.3` | pinned | `install --version 1.2.3 --force` only if the installed version differs |

`state=absent` with the package present runs `uninstall`; with it absent
does nothing and reports `converged`.

An uninstall that exits 0 is not trusted alone. Some uninstallers start a
copy of themselves and exit at once. WinGet runs Steam's `uninstall.exe`
without `/S`. The copy waits for a click that a service cannot give (forum
18351). So the agent reads the installed list again every 10 seconds, until
the package goes or the limit passes.

- The limit is the entry's timeout, at most `MaxRemovalWait` (300 seconds).
  It counts from the end of the pass's actions. The whole software pass
  waits, and the snapins after it, so the cap keeps a stuck uninstaller from
  holding them for the full entry timeout on every pass.
- A package still listed at the limit is reported as `timeout`. The server
  counts that as a failure. A cancelled context ends the wait the same way.
- The agent waits only when the list after the actions reads. The list from
  before the pass still holds every package the pass removed.
- An install that exits 0 is not checked this way. `winget export` lists
  only the packages it matches to a source, so a missing package is not
  proof of a failed install.

## 4. Protocol

One new capability, `software`, alongside `hostname`, `taskreboot` and
`snapin` in `FOG\Agent\State::CAPABILITIES`. The desired state carries:

```json
"software": {
  "drift_interval": 21600,
  "entries": [
    {"id": 3, "backend": "choco", "package": "googlechrome", "version": "latest",
     "state": "present", "source": "", "args": "", "timeout": 900}
  ]
}
```

Results go to `POST /agent/v1/result` with an `item` carrying
`{status, installed_version, exit_code, details}`. The server reads the exit
code against the entry's return-code table exactly as `Snapins::outcome()`
does for snapins (Intune defaults plus Chocolatey's `350` pending-reboot
code mapped to `reboot`), writes the `softwareStatus` row, audits it, and
answers `{"status":"ok","outcome":…}`. `reboot` feeds the reboot coordinator
as a normal (non-forced) reason; `retry` is reported and, for an unflagged entry,
tried again at the next drift check rather than the next poll, because 1618
here usually means another installer holds the MSI mutex and a minute is not
long enough. A `stop_snapins` entry that fails or retries, while snapins that run
after software are queued, holds the revision, so it runs again at the next poll.

The revision changes when the desired set changes. It does **not** change
when a status row is written, so a reporting host does not wake itself.

## 5. Agent

`internal/provider/software/`:

- `Backend` interface: `Installed(ctx) (map[string]string, error)` (package
  id to version), `Install(ctx, Entry) Result`, `Uninstall(ctx, Entry) Result`.
- `choco.go`: `choco list --limit-output --local-only` for detection (one
  call per converge, parsed as `id|version` lines); `choco install <pkg> -y
  -r --no-progress [--version V --force] [--source S] <args>`; `choco
  upgrade` for `latest`; `choco uninstall <pkg> -y -r`. A meta package such
  as `putty` only installs `putty.portable`, which holds the program. So an
  uninstall also removes the orphans the package leaves (`Orphaner`, forum
  18351).
  - The orphans are the installed dependency closure of the package. The
    agent reads it from the nuspecs before the uninstall, against a fresh
    installed list.
  - `Keep` protects what other installed packages and present entries need.
    It also protects Chocolatey and its extensions.
  - A package that any entry names is left to that entry. A disabled
    entry's package (the `retain` list) is also left alone.
  - The agent does not use `choco uninstall --remove-dependencies`. That
    flag removes a dependency that an entry assigns. It can also remove
    Chocolatey itself.
  - A failed orphan removal is the entry's result.
  - When the orphans are unknown (a nuspec does not read), the agent
    removes nothing. The entry is `cannot_run`, and the details name the
    package. That includes the package's own nuspec. A package with no
    installed dependencies skips the check of the other packages. A package
    an earlier entry already removed in the same pass is a no-op.

  The process group, kill and timeout handling are the same as in the
  snapin runner. Binary missing or not
  executable is `cannot_run` with the path in the details, which is what the
  docs today tell admins to look for.
- Convergence runs when the revision changes and at a drift interval (server
  setting `FOG_SOFTWARE_DRIFT_INTERVAL`, default 6 hours, sent in the
  `software` block so the server owns the cadence). One `Installed()` call,
  then each entry in order, serially, with snapins and software sharing the
  agent's single run loop so two installers never overlap from our side.
  Software runs before snapins in each reconcile, except a snapin marked
  `before_software`, which runs first: the reconcile has three phases
  (those snapins, software, the remaining snapins), and an unfinished first
  phase holds the software and the rest (protocol-v1 "Software"). An entry marked
  `stop_snapins` that fails holds the snapin queue until it succeeds
  (protocol-v1 "Software").
  Software and the snapins around it wait while a pending reboot reason is
  from `hostname`, `directory` or directory-rejoin: the revision stays
  unapplied, so the first poll after the restart runs them. A join listed
  after software runs before it, so its restart is known first. A failed
  join adds no restart reason, so software runs (forum 18340).
  They also wait while the server holds a directory rejoin and the machine's
  name differs from the host's name: no restart reason exists yet, but the
  rename is still to come. A host whose name already matches is never held
  this way.
- Reports only on change: a host that is converged and stays converged
  posts once per drift check with `status=converged`, which is also the
  "checked" heartbeat the UI shows.

Chocolatey specifics that shape the code:

- Community source rate limits. `source` is per entry so shops with an
  internal feed set it; the agent adds nothing. FOG hosting a NuGet feed is
  a follow-on (section 8).
- Chocolatey is not bootstrapped unless the server says so. A host without
  it reports `cannot_run` for every entry and the Software tab says
  "Chocolatey is not installed" once, not per row. The agent then looks for
  the binary every poll (a stat) and converges as soon as it appears, rather
  than at the next drift check: installing Chocolatey is the admin's next
  move. With `FOG_SOFTWARE_CHOCO_BOOTSTRAP_URL` set (built after the Windows
  proof; off by default because the fetched script runs as SYSTEM), the
  agent fetches that install script, runs it, reports the attempt on the
  capability, and converges in the same run. `FOG_SOFTWARE_CHOCO_NUPKG_URL`
  points the script at a package the admin hosts, for hosts with no route
  to the community feed. FOG serving the package itself is still section 8. Installing it is a follow-on with a real
  decision in it (community install script over the network, or a nupkg
  the FOG server ships), so it is not decided here.
- `choco` holds its own lock and returns 1618-style codes when it collides
  with a running installer, which the retry outcome already handles.

### winget

`winget.go` is the winget backend for Windows. It installs, upgrades, pins
and removes packages at machine scope.

- **It runs in the service as SYSTEM.** Machine scope is what a fleet
  wants. The per-user helper does not exist.
- **Microsoft does not support winget as SYSTEM** (section 2). The path
  glob below is the mitigation:
  `<root>\WindowsApps\Microsoft.DesktopAppInstaller_*__8wekyb3d8bbwe\winget.exe`.
  A winget update moves the folder. So each `Available()` call globs again.
- `<root>` is `ProgramW6432` when it is set, else `ProgramFiles`. The
  `windows/386` build runs under WOW64. There, `ProgramFiles` is
  `Program Files (x86)`, and winget is not in it.
- When more than one folder matches, the highest version wins. The agent
  compares the versions numerically, one dotted part at a time.
- `Winget.Path` overrides the glob. No match is `cannot_run`. The agent
  never installs App Installer.
- **The run directory is the folder that holds winget.exe.** winget as
  SYSTEM loads its DLLs from there.
- **The installed list is `winget export`**, not `winget list`, which
  truncates long ids. The export has no `--source`, so it covers every
  configured source, a private REST source included.
- **The commands** are `install`, `upgrade` and `uninstall` with
  `--id <pkg> --exact --source <src> --scope machine --silent` and the
  agreement flags. The default source is `winget`. A pinned entry adds
  `--version`, so winget holds an exact version. `--exact` matches the
  id's case, so enter the id as winget shows it.
- **The msstore source is refused** with `cannot_run`, and nothing runs.
  The Microsoft Store source does not work under SYSTEM.
- **An upgrade with nothing newer** exits with
  `APPINSTALLER_CLI_ERROR_UPDATE_NOT_APPLICABLE` (0x8A15002B). The agent
  maps that code to 0, so the entry reports `converged`. Every other code
  goes to the return-code table.
- **A pinned entry can downgrade.** `winget install` never moves to an
  older version. It falls back to an upgrade and exits with 0x8A15002B.
  For a pinned entry, the agent then reads the installed list. Only when the
  package is installed at a version other than the pin does it run
  `uninstall` and `install --version` again. With nothing installed, or with
  the pin already installed, it reports winget's own result, so a pass never
  uninstalls a package for nothing. A failed uninstall is reported with its own
  status and exit code. The details carry the output of every step.
- **Versions compare without trailing zero segments.** `winget export`
  reports the installed version padded with zeros (`26.02.00.0`), and the
  pin says `26.02`. So `26.02.00.0` equals `26.02`, and `26.02` differs from
  `26.2`. This applies to every backend.
- **The exclusive level never removes winget packages** (below).

#### Installers cached on the FOG server

An entry can carry a `cache` key (fogproject#2236, fog-agent#62). The
server sends it only for an entry on the public winget source with
**Cache on this server** set. An older server sends no key, and the entry
uses the source path above.

| `cache` | Meaning | The agent |
|---|---|---|
| `{"manifest": "<yaml>"}` | Cached and current | Installs from the manifest |
| `{"manifest": "<yaml>", "message": "<text>"}` | The server's last check failed. This is the last good version. | Installs from the manifest. The message is in the details. This includes a refusal |
| `{"manifest": "", "message": "<text>"}` | Not cached yet | `cannot_run` with the message. It never falls back to the internet |

- **The commands** are `install --manifest <file>` for Install and
  `upgrade --manifest <file>` for Upgrade, with `--scope machine --silent`
  and the agreement flags. A lab probe as SYSTEM found that
  `install --manifest` reinstalls the same version, and `upgrade --manifest`
  answers "No available upgrade" (0x8A15002B), which already maps to
  `converged`. Uninstall and the installed list do not change: winget
  matches the installed package to the `winget` source by its uninstall
  entry.
- **The manifest names installers on the FOG server, over plain HTTP.**
  winget checks each installer's `InstallerSha256` before it runs it, and
  the manifest itself comes over the agent's authenticated channel. So a
  changed file on the wire is refused.
- **The manifest file lives in the state directory** (`winget-manifest`
  under `st.Dir`), which only SYSTEM and Administrators can write. winget
  installs what the manifest names as SYSTEM, so a user must not be able to
  place or swap the file. The agent passes the file, not the folder: winget
  reads every YAML file in a folder it is given. The file is removed after
  the command.
- **`--manifest` needs the `LocalManifestFiles` admin setting.** The agent
  reads it with `winget settings export`. When it is off, the agent turns it
  on for the one command and off again after. When an admin keeps it on, the
  agent leaves it on. A reset that fails is reported in the details.

### Exclusive level

The software policy carries an optional `manage` field. `"exclusive"` adds a
step after the assigned entries of a backend converge: the agent uninstalls
every package that backend lists as installed and that is neither assigned
nor protected. Any other value (`""`, `"assigned"`, a missing field from an
older server) is the behavior above, with no removal.

- `Unwanted(manage, entries, installed, keep)` is pure. It returns nil unless
  the level is exclusive. A package is assigned when ANY entry for the
  backend names it, present or absent. Ids compare in lowercase, as `Decide`
  does. A blank id is never returned.
- `ConvergeExclusive` runs after `Converge`, so it reads the installed list
  the assigned entries left. It does nothing when the backend is unavailable
  or the list fails. A backend that implements `Keeper` returns the ids it
  protects and an optional removal order. When `Keep` fails, nothing is
  removed for that backend.
- A backend with no entries is also cleaned when the level is exclusive, if
  it is available. The Chocolatey bootstrap does not run for it.
- A disabled entry is not removed. The server sends its package in the
  policy's `retain` list (`{backend, package}`). The agent treats a retained
  package as assigned for protection: it is never unwanted, and for choco its
  dependency closure is kept too.
- The agent skips exclusive removal for a backend, and logs why, when any
  `Converge` report for it is `cannot_run`, or when an assigned `present`
  entry is still not installed after the pass. A failed install can leave its
  dependencies behind, and those must not be taken for strays. An `absent`
  entry that is not installed is the goal and does not skip.
- Removals are not reported per item, because the server has no row for a
  package it did not assign. The agent logs each one.
- Protection, per backend:
  - choco keeps `chocolatey`, every `chocolatey-*.extension`, and the
    dependency closure of each installed assigned `present` package, read
    from `lib\<id>\<id>.nuspec`. A missing or unreadable nuspec in the
    closure is an error, except for `chocolatey` and its extensions, which
    are kept by name. A package is removed before its own dependencies.
  - snap keeps every snap whose `snap list` Notes include base, core, snapd,
    kernel or gadget, and the providers of the slots that `snap connections`
    shows for an assigned present snap (content snaps). It also keeps every
    snap named in the snapd seed, `/var/lib/snapd/seed/seed.yaml`: built in
    snaps the OS shipped, such as firefox, snap-store and firmware-updater on
    Ubuntu Desktop, are left alone. A missing seed file means no seeded
    snaps. A seed file that cannot be read or parsed is an error, so nothing
    is removed.
  - flatpak keeps every app id named by a `[Flatpak Preinstall <app-id>]`
    group in a `*.preinstall` file in `/usr/share/flatpak/preinstall.d` or
    `/etc/flatpak/preinstall.d` (built in apps). Ids compare in lowercase. A
    missing directory is fine. A file that cannot be read is an error, so
    nothing is removed. A flatpak that a distro bakes into its image without
    a preinstall.d entry is not recognized, so the admin must check the
    server's preview of the removals. Runtimes are never candidates: the
    installed list is `--app` only. The Flatpak uninstall resolves the real
    case of an application id, because the installed map is lowercase.
  - choco has no built in protection: Windows does not preinstall
    Chocolatey packages.
  - winget has no protected set yet. Its `Keep` always fails, so exclusive
    removal skips winget. The reasons:
    - The export lists packages that Windows ships. App Installer (winget
      itself) is one of them.
    - The installed map is lowercase. `--exact` matches the id's case.
  - winget is not in `BackendNames`. So winget is not in the software facts
    below.
- The agent also reports each available backend's installed packages in the
  software facts (design 0006), with the backend name as `source`, so the
  server can preview what an exclusive set would remove.

## 6. UI

- **Software** node: list, add, edit, delete, with the same permission
  shape as snapins. Add form: name, backend (one option for now, the field
  exists so the second backend is a row not a redesign), package, version
  policy, state, source, extra args, timeout, return codes.
- **Host** and **Group** pages: a Software tab with assign and remove,
  ordering by assignment like snapins. On the host tab, each row shows the
  reported status, installed version, and when it was checked.
- **Report**: Software status across hosts, filterable by entry and status,
  the "which machines are not on the latest Chrome" view.

## 7. Proof

1. Unit: backend parsing, convergence decisions (present/absent × any,
   latest, pinned × installed/missing/wrong version), outcome handling.
   Each decision table row is a case, and each is made to fail first.
2. Linux VM (`fog-agent-test`): a shim `choco` script that keeps a fake
   installed list in a file and honors `list`, `install`, `upgrade`,
   `uninstall` with configurable exit codes. Proves the whole pipeline end
   to end: desired set order and dedupe, drift interval, status rows,
   outcomes including `reboot` into the coordinator and `retry`, `cannot_run`
   when the binary is missing.
3. Windows VM (`telliottwin11`, host 105): real Chocolatey, one package
   pinned, one `latest`, one `absent`, with the agent running as the
   service. This is the arm only Windows can prove: the ProgramData path,
   the service PATH problem, and real Chocolatey exit codes.

## 8. Follow-ons, deliberately not in this slice

- FOG hosting the Chocolatey package and install script itself, so the
  bootstrap needs no internet (the URL settings already accept any host).
- FOG as a package source (host `.nupkg` files and serve a NuGet v2 feed
  from the storage node), which also gives an offline path.
- flatpak and snap shipped in [0018](0018-software-linux-backends.md), and
  winget shipped in section 5. A FOG snapin as the payload, with a detection
  rule per entry in place of an installed list, shipped in
  [0020](0020-software-snapin-backend.md). The rest remain follow-ons behind the same
  interface: apt/dnf/zypper for Linux, brew for macOS.
- Migrate the two Chocolatey snapin templates: they keep working, and the
  docs page gains a "prefer Software for this" pointer once this ships.

## 9. Decisions taken here

| # | Decision | Why |
|---|---|---|
| 1 | Desired state, not a task type | Detection and drift are the whole value over a snapin; a task type would rebuild the templates with more moving parts |
| 2 | Backend interface with `choco` as the only v1 implementation | Second backend is a file, not a schema change |
| 3 | The backend is the `choco` binary at a path, not Windows | Provable on the Linux lab first; matches how FOG already calls it |
| 4 | Reuse the snapin return-code pipeline | One outcome model for everything that runs an installer |
| 5 | No bootstrap, no FOG-hosted feed in v1 | Both are real designs of their own; neither blocks the core |
