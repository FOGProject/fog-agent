# Installing the agent on Windows

The agent runs as a Windows service named `fog-agent` (display name "FOG
Agent") under the SYSTEM account. The supported install is the MSI; the
binary can also install itself from an administrator prompt.

## The MSI, by double-click

Double-click `fog-agent-1.2.3-x64.msi`. The wizard asks for the server
address and an optional enrollment token. Then it asks the server what to
trust and shows you the answer.

| The wizard asks | Example |
|---|---|
| Server address | `https://fog.example.org/fog` |
| Enrollment token (optional) | leave empty to approve the machine by hand |

The server address is the FOG web UI address with `/fog` on the end — the
same thing you type to reach the management pages. If you reach the UI at
`https://fog.example.org/fog/management/`, the address to give the agent is
`https://fog.example.org/fog`.

The agent talks to the server only over HTTPS. The server knows each
machine by the agent's certificate, and that certificate travels only over
HTTPS. You can give an `http://` address with no port or with port 80. The
agent then uses the `https://` address on the same host, and its log says
so. A FOG server serves HTTPS even when it does not redirect HTTP.

### What the agent trusts

The agent does not trust whatever a browser would accept. The wizard's
second page is one of two, and your server's certificate decides which.

**Your server uses FOG's own certificates.** This is the default. The page
shows the certificate authority the server publishes:

```
Issued to:  CN=FOG Server CA
Expires:    2035-05-28
SHA-256 fingerprint:
50:02:7A:40:9A:B0:F4:B9:57:CE:BF:94:26:21:31:E1:38:42:F1:8E:A6:0F:24:D8:64:D3:F5:5D:0F:EB:C5:C4
```

**Check that fingerprint against your own server before clicking Next.**
Sign in to the FOG web UI, open **FOG Configuration**, then the
**Certificates** tab: the **Root** row's **SHA-256** column holds the same
value. If the two do not match character for character, something other
than your server answered — click Cancel.

This is the whole point of the step. Downloading the certificate over the
connection it is meant to verify proves nothing on its own; you comparing it
against a value you fetched a different way is what makes it trustworthy.
The old fog-client downloaded the certificate and simply trusted it.

The wizard appears only on a first install. An upgrade keeps the state
directory, so it has nothing to ask.

**Your web UI uses a public or corporate certificate** (Let's Encrypt, a
commercial CA, your own AD CS). The page says this computer already trusts
the certificate, and shows who issued it. There is no fingerprint to
compare. The agent checks the server the way a browser does: against this
computer's trust store, for the server name in the address. A renewed
certificate keeps working. Two things follow:

- Put the name on the certificate in the server address. An IP address
  fails, because a public certificate does not carry one.
- The computer must trust the issuer. Windows trusts the public CAs. A
  corporate CA has to be in the machine's store, which Group Policy
  normally does.

If neither page fits, such as an offline corporate CA the computer does not
trust, give the CA file on the command line as the `CA` property (below).
The wizard has no box for it. FOG's own copy is at
`http://your-fog-server/fog/management/other/ca.cert.pem`; `ca.cert.der`
sits beside it and the installer takes either.

## The MSI, from a script

`/qn` skips the wizard entirely, so a deployment tool behaves exactly as it
always did. `ca probe`, run on any machine, tells you which of the two cases
your server is:

```
fog-agent.exe ca probe --server https://fog.example.org/fog
```

For a server on FOG's own certificates, give the install the fingerprint.
There is then nothing to copy to each machine. Read the fingerprint once,
from `ca probe` or from the Certificates tab of the web UI:

```
msiexec /i fog-agent-1.2.3-x64.msi /qn SERVER=https://fog.example.org/fog CAFINGERPRINT=50:02:7A:... TOKEN=... /l*v C:\fog-agent-install.log
```

For a web UI on a public or corporate certificate the machines already
trust, the server address is enough:

```
msiexec /i fog-agent-1.2.3-x64.msi /qn SERVER=https://fog.example.org/fog TOKEN=... /l*v C:\fog-agent-install.log
```

| Property | Meaning |
|---|---|
| `SERVER` | base URL of the FOG server, the same one the web UI uses plus `/fog` |
| `CAFINGERPRINT` | SHA-256 of the certificate the server publishes, for a server on FOG's own certificates. The agent fetches that certificate itself and refuses anything whose fingerprint is not this one. Colons, spaces and case do not matter. Given for a server on a machine-trusted certificate, the install fails rather than ignore it |
| `CA` | path to a saved CA certificate to pin, PEM or DER, instead of asking the server. It is for a CA the machine does not trust |
| `TOKEN` | enrollment token minted by an admin. Optional: without one the host is pending until an admin approves it in Host Management |
| `PROFILESPKIS` | optional comma-separated list of approved Web SPKIs for credential profiles |
| `WEBADDRESS`, `WEBROOT` | the legacy client's names, honored when `SERVER` is absent: `SERVER` becomes `https://WEBADDRESS` + `WEBROOT` |

A silent install for a server on FOG's own certificates, with no `CA` and no
`CAFINGERPRINT`, fails, and it should: nothing says which certificate to
trust, and nobody is there to ask. The reason is in the msiexec log (`/l*v`)
and in `C:\Program Files\FOG\fog-agent.log`.

Give msiexec the bare file name or the full path of the MSI. Do not give it
a `.\` prefix. PowerShell tab completion adds one. With `.\`, msiexec stops
before it opens the package: it exits `1619`, installs nothing, and with
`/qn` shows nothing. The log has the line `Note: 1: 1324 2: . 3: 1`. This is
how msiexec reads the path, not something in the MSI (forum 18346).

msiexec also returns to a PowerShell prompt at once, before the install
ends. To wait for it and read its exit code, run it through `Start-Process`:

```
(Start-Process msiexec.exe -Wait -PassThru -ArgumentList '/i', "$PWD\fog-agent-1.2.3-x64.msi", '/qn', 'SERVER=https://fog.example.org/fog', 'CAFINGERPRINT=50:02:7A:...', '/l*v', 'C:\fog-agent-install.log').ExitCode
```

`0` is success. `3010` is success that needs a reboot.

### Provision credential profiles in a silent install

Pass `PROFILESPKIS` to approve the Web certificate keys of independent
FOG servers that serve the same agent hostname. Get each server's
**Web certificate SPKI (SHA-256)** from its Certificates page or installer
summary over a trusted channel. Give each server a distinct Web key.
Use the usual `CA` or `CAFINGERPRINT` property when the Web certificates
need a configured trust anchor.

The following values are synthetic. Replace both with your own approved
64-character lowercase hexadecimal fingerprints.

```powershell
$pins = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
msiexec /i fog-agent-1.2.3-x64.msi /qn SERVER=https://fog.example.org/fog "PROFILESPKIS=$pins" /l*v C:\fog-agent-install.log
```

Setup rejects the whole list if any entry is invalid, reports the bad entry
and prints the resulting approvals on success. A repeated fingerprint has
the same effect as one entry. A provided list adds approvals while
preserving each server's existing credential. Omitting `PROFILESPKIS` on
upgrade keeps the mode and approval set.

The agent still validates the HTTPS chain, hostname and Web SPKI. Each
server applies its own enrollment policy. Leave `TOKEN` empty in profile
mode. For an already enrolled single-server agent, stop the service and run
`fog-agent profiles enable --spki <verified-web-spki>` against its existing
server before provisioning more pins. If that agent is older than the
`profiles` command, upgrade it without `PROFILESPKIS` first.

An installed agent takes more approvals from an upgrade to a newer MSI with
`PROFILESPKIS`, or from an administrator prompt as below. A repair or a
reinstall of the same MSI with `PROFILESPKIS` stops with an error, because
a user without administrator rights can start a repair.

```powershell
Stop-Service fog-agent
& "$env:ProgramFiles\FOG\fog-agent.exe" setup --profile-spkis $pins
Start-Service fog-agent
```

A computer that still waits for approval sends a new request when the
list turns credential profiles on. Approve the new one in Host Management.

## What the installer does, in order

- removes the legacy client ("FOG Service", fog-client 0.x) if it is
  installed, as a related product: two agents on one host consume the same
  server rows, and the legacy power module was seen taking an on-demand
  shutdown before the agent could
  - an install that then fails puts the legacy client back, but not the
    certificates and scheduled tasks that its own uninstall deleted. Install
    the agent again, or repair the legacy client
- puts `fog-agent.exe` in `%ProgramFiles%\FOG`
- runs `fog-agent setup` as SYSTEM, which settles the server URL and what
  to trust in `%ProgramFiles%\FOG\agent`, which only SYSTEM and
  Administrators can open, and makes the first enrollment request (with
  credential profiles, the service makes it). Where a
  fingerprint was confirmed rather than a file given, this step fetches the certificate again itself and refuses anything that does
  not match: the wizard runs unelevated and hands across the fingerprint
  only, never the certificate. For a certificate the computer already
  trusts, this step makes that check again itself. A server that does not answer at install
  time is not an install failure: the token is kept and the service keeps
  trying. A bad CA path, a fingerprint that does not match, or an
  unwritable directory fails the install, with the reason in
  `C:\Program Files\FOG\fog-agent.log`
- registers the service (automatic start) and starts it

A newer MSI installed over an older one replaces the binary in place and
keeps the state directory, so the host keeps its identity and does not
re-enroll. On an upgrade the properties are optional. Uninstalling removes
the service and the binary and leaves the state directory (this machine's
key and certificate) in place, so a reinstall picks the same identity up
while the stored trust still verifies the server. If it no longer does (the
server was rebuilt, for example), setup settles trust again like a first
install and the host enrolls again with the token.

## Capturing an image with the agent installed

Capture the machine as it is. Sysprep is not needed, and it changes nothing
the agent uses.

If you do run Sysprep, leave the service as it is. From v0.1.23 the agent
does nothing until Windows setup has finished: it reads
`HKLM\SYSTEM\Setup\State\ImageState` every 30 seconds. It starts when the
value is `IMAGE_STATE_COMPLETE` or absent. This matters because Windows runs OOBE with nobody
logged in. With nobody logged in, the agent reboots at once for a rename or
a join. A reboot during OOBE stops Windows setup. Audit mode counts as unfinished, so a reference
machine in audit mode never enrolls. An agent older than v0.1.23 needs the
service disabled before Sysprep and started from `SetupComplete.cmd`.

The agent opens no listening port, so it needs no inbound firewall rule.

The image carries the state directory: the key, the certificate, and the
host they were issued to. On every start the agent compares the machine's
SMBIOS identity (UUID, system serial, board serial, asset tag) with the
identity the key was made for. On another machine they differ. The agent
then discards the key, the certificate and that host's settings, and
enrolls as itself. The server finds the host by SMBIOS, then by MAC. If this
server deployed to that host in the last `FOG_AGENT_ENROLL_DEPLOY_WINDOW`
hours (24 by default), the request is approved with no click. Otherwise it
waits under Hosts > Pending Agents.

Before v0.1.7 the agent made this check only when it had no certificate. So
every clone polled as the captured machine and took its name.

The check cannot separate machines whose firmware has no UUID or serial of
its own: all empty, or all the same placeholder. For those, stop the
service and delete `key.pem` and `cert.pem` from `%ProgramFiles%\FOG\agent`
immediately before capture.

The MSI is built on Linux with `build/msi.sh` (needs `wixl` from
msitools); no Windows is needed to produce it.

## Hand install

From an administrator prompt:

```
fog-agent.exe service install --server https://fog.example.org/fog [--token T]
```

For credential profiles, pass `--profile-spkis` in place of `--token`.

Run it with no flags and it asks the same questions the wizard asks, so this
works too:

```
fog-agent.exe service install
```

Either way, the agent then asks the server what to trust, as the wizard
does. For FOG's own certificates it shows the fingerprint for you to
confirm. For a certificate this computer already trusts, it needs nothing
more.

Unattended, `--ca-fingerprint` does what `CAFINGERPRINT` does in the MSI,
and `--ca FILE` does what `CA` does. Naming a `--server` on the command line turns the
questions off: a script that gets asked a question hangs, so anything
missing becomes an error instead — except the certificate confirmation,
which is a decision and is still put to whoever is at the terminal.

This does what the MSI does with the binary itself: the `setup` step above,
a copy to `%ProgramFiles%\FOG\fog-agent.exe`, the service registration with
restart on failure (10 s, 1 min, 5 min), an event log source, and start.
`fog-agent setup` alone prepares the state directory without registering
anything, for a service registered some other way.

Other commands: `service status`, `service stop`, `service start`,
`service uninstall`.

## The move out of ProgramData

Up to v0.1.51 the state directory was `%ProgramData%\FOG\agent` and the log
was beside it. Every user may create folders in ProgramData, so a user could
make that one first and stay its owner. Only an administrator can create
folders under Program Files.

The first start of a newer version, or its install, copies the state. The host
keeps its identity. The old directory is deleted at the first poll that the
server answers 15 minutes or more after the copy. Before that, a rollback to
the older version still finds its state. The old log stays where it is.

The agent does not use an old directory that a user could have changed. That is
one where an account other than SYSTEM or Administrators owns the directory,
`%ProgramData%\FOG` above it, or a file in it, or may replace or change them. A
link counts too. That users may add other files to `%ProgramData%\FOG` does not
matter. The service then does not start. Its log and the Application event log
say which path is the cause. An install without `SERVER` fails for the same
reason, and the older version stays. An update that the agent installed itself
stays in place and does not go back: the older version would trust that
directory. The server saw the update as applied, and then hears nothing from
the host. Install the agent again with `SERVER`. It starts empty, and the
host enrolls again. Delete the old directory by hand.

An administrator's own account can own a file there, for example after
`takeown`. The agent refuses that file too. If you are sure of the content, give
it to Administrators, and the next start moves it:

    icacls "%ProgramData%\FOG" /setowner *S-1-5-32-544 /T

After `fog-agent service uninstall` with an older version, an install by the
MSI does not use the old directory either, and the host enrolls again.

The server cannot set a Windows host back to a version before v0.1.52. An older
version finds no state. Only the automatic rollback of the update that moved the
state can do that.

Snapins run from `C:\Windows\FOGAgentCache`, which only SYSTEM and
Administrators can open. Its path has no space, so a snapin that uses
`[FOG_SNAPIN_PATH]` without quotes works as before.

With `--dir`, choose a directory that only administrators can change, and whose
parent directories only administrators can change. The agent does not check it,
unless it is the old one in ProgramData.

## The log

The service writes `C:\Program Files\FOG\fog-agent.log`, rolled to
`fog-agent.log.1` past 1 MB. This is the file to post on the forums when
something is wrong: it is deliberately outside the locked state directory
so any user of the machine can read and attach it, and it carries no
key, certificate or token. Start, stop and fatal errors also go to the
Application event log under the source `fog-agent`. Install problems are
in the msiexec log (`/l*v`), and `setup`'s own lines appear in
`fog-agent.log` as well.

## Software

A host with software assigned but no Chocolatey reports every entry as
"cannot run" and checks for it at each poll. Set
`FOG_SOFTWARE_CHOCO_BOOTSTRAP_URL` on the server (FOG Configuration, FOG
Client) to have the agent install Chocolatey itself from that script.
