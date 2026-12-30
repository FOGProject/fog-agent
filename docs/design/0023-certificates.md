# 0023: Certificates

Status: proposed 2026-12-30, for FOG 1.10. Request: FOGProject/fogproject#4440.
The server decisions are in fogproject ADR 0073.

## 1. Problem

An admin wants every computer to trust the CA of the organization, for example the
CA behind a reverse proxy. Today that is a snapin with a script. A snapin runs once.
It does not see that the certificate is gone, that it ended, or that it was replaced.

## 2. The shape of the answer

FOG keeps a list of certificates. An admin assigns them to hosts, groups or bundles.
The agent holds the computer to that set, as it does with printers (0010), and
reports a result for each certificate.

| Step | What | Section |
|---|---|---|
| 1 | Certificates without a key, on Windows and Linux | 3 to 8 |
| 2 | macOS | 9 |
| 3 | Certificates with a private key (802.1X, client sign-in) | 10, its own design |

All steps are for 1.10. Each step ships alone.

## 3. What an entry is

One entry is one X.509 certificate. The server reads everything from the
certificate. The admin gives only a name and a description.

| The certificate is | Kind | Accepted |
|---|---|---|
| signed by its own key | `root` | yes, also when it is the certificate of one server and not a CA |
| a CA signed by another one | `intermediate` | yes |
| not a CA, signed by another one | none | no: the computers need the CA that signed it |

- A self-signed certificate of one server is allowed. It vouches for less than a CA
  does, and many devices have only that.
- An upload with a private key, with more than one certificate, or with an ended
  certificate is refused. The text says which.
- The SHA-256 of the DER bytes is the identity. An entry never changes its
  certificate. A renewed CA is a new entry. Assign the new one before you remove the
  old one, so the computers trust both for a time.

## 4. The state block

Capability `certificates`, with a module of its own, `certificates`. The module is on by
default and does nothing without an assignment. The server needs three parts for it: the
`modules` row, the setting `FOG_CLIENT_CERTIFICATES_ENABLED`, and the line in
`getGlobalModuleStatus()`. That function pairs names and values by position, so the
schema step comes first.

```json
"certificates": {
  "certificates": [
    {"id": 4, "name": "Office proxy CA", "kind": "root",
     "sha256": "9f86d0…", "der": "MIIB…"}
  ]
}
```

- **Order:** `certificates` comes before `software` and `snapin`. A package source behind
  the CA then works in the same pass.
- **No block means "do nothing".** That is a module that is off, an older server, a list
  that is too large, or an error on the server.
- **A block with an empty list means "nothing is assigned".** The agent then removes what it
  installed.
- **The list is complete or it is not sent.** The server never sends a shorter list because
  one certificate could not be read.
- **Limits:** 16 KiB for a certificate, 256 KiB of DER for all of one host. The agent reads
  1 MiB of an answer, and a larger one would cost the host its tasks too. The server checks
  this when it builds the state, because a host also gets certificates from a group, a bundle
  or a model. Over the limit it sends no block, and the page of the host shows the reason.
- **The agent checks an entry:** the hash fits, it is one certificate, and a `root` has the same
  issuer and subject. For an `intermediate` it does not compare them, because a CA that changes
  its key can issue one with the same name. It checks no signature, because Go refuses some
  valid old roots. The server decides the kind. A refused entry is `failed` and still counts as
  assigned. When an entry has no readable `sha256`, the agent removes nothing in that pass.

## 5. Convergence

The agent compares the set on each new state and once each hour, as for printers. The
capability joins `supportedCapabilities`, so an upgraded agent asks for the state once.

For each entry, the agent looks in the store of the computer:

| In the store | Ours | Action | Status |
|---|---|---|---|
| no | any | install | `installed` |
| yes | yes | none | `converged` |
| yes | no | none. It was there before FOG | `converged` |

Then, for each certificate that is ours and not assigned: remove it, and report `removed`.

- **Installs run first.** When one is `failed`, the agent removes nothing in that pass. A
  renewal that fails then leaves the old CA in place. The removals are `held`. An `unsupported`
  entry holds nothing: on Linux an intermediate is always `unsupported`, and it would block
  every removal for good.
- **The record** is a file in the state directory. For each certificate it has the ID that the
  FOG server gave it, the SHA-256, the store, and "will install" or "installed". A report sends
  the ID and the SHA-256. The agent sends `held` only when it starts or when its reason changes.
- **"Ours" needs a proof on the computer, not only the record.** Without it, this goes wrong:
  the agent writes "will install" and stops, an admin installs the same CA by hand, and FOG
  later removes the certificate of the admin.
  - Linux: the file `fog-<sha256>.crt`. The agent removes only that file.
  - Windows: a property of FOG on the certificate, which the agent sets when it adds it. It
    adds with "only when new". When the certificate exists already, it is not ours.
- **Ours means both:** a line in the record, also "will install", and the proof on the computer.
  A line without the proof is not ours. When that certificate is not assigned, the agent deletes
  the line, touches nothing in the store, and reports `removed`.
- **What stays open on Windows:** an admin who adds the same certificate later to the same
  store is not visible. A removal then takes it away. The docs say so.
- **A lost record removes nothing.** That is the safe side: a removed CA can cut a computer off.
- **After an install,** the agent reads the store and reports `installed` only when it sees the
  certificate. **After a removal,** it checks only its own part. Group Policy can still supply
  the same certificate.
- **A cloned disk** has the store and the record together, so they agree.
- **An uninstall leaves the certificates and the record,** as it does with printers.
- **A new start with an empty list:** a host that was deleted and approved again, or an agent
  that moves to another FOG server, can get an empty list first. It then removes the
  certificates. The docs say: assign the certificates before you approve the host.

Statuses: `converged`, `installed`, `removed`, `held`, `unsupported`, `failed`. The last three
have a reason. No status makes the state fail, as for printers. Only a report that does not
reach the server does. The hourly check tries a `failed` or `held` certificate again.

An assigned certificate that has ended stays installed. It has no effect any more, and the
list on the server shows it.

## 6. Windows

The agent calls the certificate API of Windows. It starts no `certutil`.

- `root` goes to `LocalMachine\Root`, `intermediate` to `LocalMachine\CA`.
- "Is it there" reads the whole store, with what Group Policy put there. An install and a
  removal open only the registry part, so they never touch a certificate of Group Policy.
- Edge and Chrome use this store. Firefox does too in current versions, or when
  `security.enterprise_roots.enabled` is on. The VM test checks this.

## 7. Linux

| Family | Folder | Command | List to read |
|---|---|---|---|
| Debian, Ubuntu, Alpine | `/usr/local/share/ca-certificates` | `update-ca-certificates` | `/etc/ssl/certs/ca-certificates.crt` |
| Red Hat, Fedora | `/etc/pki/ca-trust/source/anchors` | `update-ca-trust extract` | `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem` |
| SUSE | `/etc/pki/trust/anchors` | `update-ca-certificates` | `/etc/ssl/ca-bundle.pem` |
| Arch | `/etc/ca-certificates/trust-source/anchors` | `update-ca-trust extract` | `/etc/ca-certificates/extracted/tls-ca-bundle.pem` |

- The agent chooses by the folder and the command that exist, not by the name of the
  distribution. When none fits, it reports `unsupported`. The container test confirms each row.
- The file is `fog-<sha256>.crt`, in PEM, owned by root, mode 0644. The agent writes it under
  another name and renames it.
- "Is it there" reads the list that the command makes. A file alone proves nothing.
  When the certificate is not in the list after an install, the agent deletes its file, runs the
  command again and reports `failed`. On a p11-kit family it checks for a root that is not a CA
  first, and writes no file.
- **`intermediate` is `unsupported` on Linux.** These folders make every certificate in them a
  trust anchor. An intermediate would then be trusted by itself, which is more than the admin
  asked for. Servers send their intermediate, so a computer rarely needs it.
- **A root that is not a CA** (section 3) is left out of the list on the families that use
  p11-kit: Red Hat, Fedora, SUSE and Arch. There it is `unsupported`, unless the container test
  shows it in the list.
- Firefox, Chrome and Java can keep a list of their own on Linux. The docs say so. The agent
  does not change them.

## 8. The agent's own connection

An agent with a pinned CA (0002) does not read the store of the computer for its connection
to FOG. Its downloads of updates and of package tools do read it.

An agent that uses the trust of the computer reads it for FOG too. Two results follow:

- **A removal can cut the agent off from its server.** So before a removal, such an agent
  builds a list of the trusted certificates without this one, and makes one connection to its
  server with it. Any failure holds the removal, also a server that does not answer. The
  status is `held`, and the hourly check tries again.
- **An assigned root can vouch for a computer that poses as the FOG server.** So the right for
  certificates is a right of its own (ADR 0073), and the docs say what it allows.

On Linux, a running program reads the list of the system once. The agent builds its server
client again after a change.

## 9. macOS (step 2)

- The agent needs a package for macOS first (0005).
- An intermediate goes into the System keychain without a question.
- A root needs a trust setting. Current macOS asks a person for that, also when the
  caller is root. Only an MDM can do it silently.
- So the agent reports `unsupported` for a root until a run on a real Mac shows a way
  that is honest. It never reports `installed` for a certificate that is in the
  keychain and not trusted.

## 10. Certificates with a private key (step 3)

This step gets a design of its own before any code. What is fixed now:

- The key is made on the computer and never leaves it, as the agent's own key (0002).
- FOG sends no `.pfx` file. One key on many computers means that one stolen laptop
  opens the network for all, and nobody can lock out only that one.
- The organization's CA signs. FOG carries the request and the answer.
- Open: the way to reach that CA (SCEP, EST or AD Certificate Services), renewal, and
  what happens to a cloned or deleted host.

## 11. Tests

- `Decide` is pure, as in 0010: each row of section 5 is a test.
- The record: a stop after "will install", the same stop with an install by hand in between, a
  lost file, a file from another version.
- A renewal whose new certificate fails: the old one stays.
- A list with one entry that cannot be read: nothing is removed.
- A state at the size limit, and one above it.
- Each Linux family in a container: install, report, remove, one certificate that was there
  before, and a self-signed certificate that is not a CA.
- Windows on a VM: the same, plus one certificate that Group Policy put there.
- An agent on the trust of the computer: the removal of its own CA is held.
- An agent before this design ignores the block. An older server sends none.

## 12. Rejected

- **A snapin with a script.** It has no state, and each system needs its own script.
- **Accept any file and let the admin choose the store.** A server certificate in the
  root store is a common mistake, and FOG can read the right answer.
- **Remove every root that FOG did not assign.** A wrong list would cut computers off.
- **Send `.pfx` files.** See section 10.
