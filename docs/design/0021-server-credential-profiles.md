# Server credential profiles

Independent FOG servers can share a DNS name and Web trust chain while
issuing their own Agent certificates. Opt-in credential profiles let the
agent keep using each previously approved certificate after a DNS change.
Protocol v1 and the server's own enrollment policy stay in place.

## Trust and selection

The agent opens an anonymous TLS connection to the configured HTTPS
origin and verifies the certificate chain and name using its configured
trust. It identifies the server by the SHA-256 hash of the verified
leaf's DER SubjectPublicKeyInfo. Servers that share a Web key share a
profile identity. Renewal with the same Web key keeps the profile.

Every connection used to poll, renew, enroll or report for a profile
verifies both HTTPS and the selected SPKI again before presenting a
client certificate or sending HTTP data. The API continues to refuse
redirects. A missing profile, key change or failed HTTPS check prevents
credential use. The operator adds a verified fingerprint explicitly.

The running service checks the origin on a separate TLS connection. It
does not do this on a short timer: at 1,000 agents a ten-second check is
100 handshakes a second on each server. It checks when the service name
resolves to a different set of addresses (looked up every ten seconds,
the rate at which the old check also looked it up; Go's own resolver on
Linux without systemd-resolved caches nothing, so each lookup is a DNS
query), when a poll fails, and otherwise every 15 minutes with random
jitter. An address change or a failed poll starts at most one check
every ten seconds, so a DNS answer that flaps costs no more than the old
check. The system resolver, including its DNS cache and TTL, still
selects the address. When the verified peer changes, the session is
canceled and its idle connections are closed before another profile
runs. A failed check keeps the session, because its connections still
accept only the selected SPKI. While no profile can be selected (the
server is unreachable or its SPKI is not approved) the agent retries
from ten seconds, doubling to five minutes, with jitter. A temporary
outage does not delete credentials.

## Enrollment and state

Use the profiles commands on a stopped agent when enabling the mode and
binding existing credentials. Fresh state can be initialized with
`profiles enable --server URL --ca FILE`. For an existing enrollment,
use `profiles enable --spki SHA256` after independently confirming the
fingerprint against the intended server. The legacy state stays in its
original directory and is selected only by that binding. Use
`profiles probe` to display the verified peer fingerprint and
`profiles allow --spki SHA256` to approve the currently reachable peer.
For unattended deployments, `setup --profile-spkis` accepts a
comma-separated list of independently confirmed lowercase Web SPKIs. The
Windows MSI forwards `PROFILESPKIS` to the same setup command used by
systemd and launchd deployments. Setup validates the whole list before
writing, adds approvals to the existing store and reports the resulting
set. A nonempty list explicitly enables profiles on an agent that holds no
certificate. An earlier enrollment request that still waits is not used
any more: setup says so, and each approved server gets a new request.
If setup fails after it wrote an approval, that approval stays; all of
them came from the administrator's list, and the next run completes it.
The MSI takes the list on an install or an upgrade only, not on a repair,
because a user without administrator rights can start a repair.
An enrolled single-server agent must first use `profiles enable --spki`
to verify and bind its existing credential. Upgrades without a list keep
the current mode, approvals and credentials.

The server still issues its own client certificate. No enrollment tokens
are sent in profile mode. An existing server can also authorize a recent
local deployment under its native policy. Approval stays on the server:
the agent does not ask the server to relax or skip it.

New profiles inherit the device key and its hardware identity record.
Credentials and operational state are stored separately. An authenticated
seat removal drops that profile's certificate and prompts an enrollment
using that profile's current key. Windows negotiates Directory Identity
against the selected server. If a legacy enrollment there requires a new
key for Directory Identity, the agent makes one new key for that profile
only, once per enrollment loop, and leaves other profiles untouched. An
explicit reset can affect the selected Windows profile. The native
hardware and server clone checks still run before reusing a credential.

Signed binary updates and their manifest sequence floor are device-wide.
Probation is device-wide: a successful authenticated poll from any
profile clears it. The initiating profile only receives the rollback
report. Profile mode is enabled after any outstanding probation completes.
Its update path rejects a downgrade below the first release that carries
profiles, because an older binary could ignore the profile configuration.
A downgrade to any profile-capable release is allowed. Rollback of an update
started in profile mode retains the previous binary's profile support.
With profiles disabled, the original single-server path and data
formats continue to work. A binary older than this feature can reuse the
original single-server state only when directed to its original server.
