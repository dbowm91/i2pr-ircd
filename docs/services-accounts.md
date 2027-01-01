# Integrated account and NickServ foundations

The `ircd-services` crate provides an offline, bounded single-owner account
credential table, independent of the server's guest listener and wire parser.
It is not yet connected to NickServ commands, SASL, account tags, session
registration, nickname ownership, HostServ or federation.

## Identity boundaries

An account name is a distinct type: ASCII, case-insensitive within the
implemented subset, 1–24 bytes, starts with a letter, and contains letters,
digits, hyphens or underscores only. Registration allocates a random nonzero
128-bit `ircd_network::PrincipalId` using the operating system CSPRNG and
fails closed on collision rather than recycling. A stable principal persists
through account credential changes and canonical snapshot restoration. Account
registration never claims an IRC nickname, changes a nick, or authorizes an
I2P transport destination. An authenticated principal is merely an internal
credential result, not a bearer proof accepted by the existing network
authority. A future single-server owner must bind it to the current live
connection, revoke it on logout or credential changes, and use separate
authorization for registered nicknames, channels and vhost presentation.

## Password verifier

Profile 1 is RustCrypto Argon2id v19 (0x13), 64 MiB, three iterations, one lane,
16-byte OS CSPRNG salt and a 32-byte output. It is a fixed profile, not an
untrusted PHC parameter parser. Input passwords are 12–1024 bytes, borrowed
from the caller and never stored as plaintext. Imported records have exactly
the known profile, salt and output lengths; unknown or malformed profiles
fail closed without invoking a KDF. Constant-time comparison is provided by
`subtle`; derived buffers and stored credential/snapshot allocations are
zeroized on ordinary drop. Callers must separately protect and clear their
password buffers; this is not a guarantee of total process-memory erasure.
Distinct account registrations generate separate random salts, even for the
same credential.

The owner API requires exclusive mutable access for authentication and
registration. Each authentication does at most one fixed-work derivation;
password replacement performs at most two serial derivations, checks the
old credential and only replaces it after successful generation. For a valid
length candidate an unknown account performs the same fixed-profile KDF
and rejects; wrong and missing credentials return the same error. This is
not a guaranteed timing or user-enumeration defense. Before wire integration,
the server must add bounded rate-limited blocking work outside its I/O
loop, global and per-client admission budgets, generic public replies,
session revocation and privacy-safe logging. Registration conflict is an
internal owner result. No external user registration or login is enabled.

## Snapshot format and remaining durable owner work

An owner selects capacity 1–4096 accounts. The private v1 binary snapshot
contains magic `IRCDACCT\0`, version byte 1, big-endian u16 count, and
strictly sorted canonical account records. Each record has one byte name
length, exact name bytes, 16 principal bytes, credential profile byte 1,
16 salt bytes and 32 hash bytes. Unknown version/profile, noncanonical
or duplicate names, duplicate or zero principals, invalid verifier shape,
excess count, truncated or trailing bytes are refused atomically during
restore. No record is silently evicted and the reconstituted principal
is unchanged. The representation is bounded to under 512 KiB and
credential work never follows imported cost parameters.

## Private durable owner (Linux and macOS)

`ircd_services::durable::DurableAccountOwner` owns a local account store.
Initialize a new directory exactly once, then reopen it after shutdown:

```rust
use ircd_services::durable::DurableAccountOwner;
use std::path::Path;

let path = Path::new("/private/operator-owned/accounts");
let mut owner = DurableAccountOwner::initialize(path, 128)?;
// On later starts use DurableAccountOwner::open(path, 128).
# Ok::<(), ircd_services::durable::DurableError>(())
```

Use a trusted local filesystem and a stable parent directory controlled by
the service operator. The new directory is mode 0700; the owner lock and
snapshot are mode 0600, regular files, single links and the same UID as the
directory. Existing unsafe modes, direct symlinks and file hardlinks are
refused. Equivalent paths to one directory share its exclusive nonblocking
OS file lock, which is held for the owner's lifetime. Never remove or replace
the lock file while any owner can be running. The private parent and UID are
trust boundaries, not a sandbox against another process with that UID, root,
filesystem ACL grants or concurrent malicious path modification.

Registration and rotation stage a bounded copy, write the private snapshot
and SHA-256 checksum to an exclusive same-directory pending file, synchronize
it, rename it over the committed snapshot and synchronize the directory.
Initialization also synchronizes the parent. The checksum detects accidental
corruption; it is not authentication, encryption at rest or rollback protection.
A failed write poisons that owner rather than acknowledging a partial
transaction. Reopen never creates missing state, accepts a malformed snapshot,
or promotes a pending file. If a crash leaves a pending file, startup refuses;
with all owners stopped, an operator must independently validate the committed
snapshot and preserve the pending file for recovery before moving it aside.
If an error occurs after rename, the persisted operation may have succeeded;
reopen and check rather than retrying blindly.

This API is available on Linux and macOS only. Tests cover local restart and
ownership, not power-loss, network filesystems, ACLs, hostile same-UID peers
or physical media failures. Windows durable storage remains unsupported until
private ACL and replacement semantics are qualified; the portable in-memory
account core remains available. The existing snapshot bytes are private,
never log or publish them.

Next: bounded blocking credential admission, credential revision/session
revocation; registered nick alias ownership independent of account name,
NickServ commands, SASL, integrated ChanServ/HostServ and other services.
No separate federation service is required for the single-server target.

## Bounded credential owner

`CredentialWorker` moves an initialized in-memory account table, or supported Linux/macOS durable owner, into one dedicated OS thread. The socket layer can submit typed operations with `try_register`, `try_authenticate`, `try_rotate`, `try_validate`, or `try_rotate_authorized` and poll each ticket with `try_result`. The queue is configurable from 1 to 16 pending requests, with one active operation; the authentication proof table allows 1 to 256 live proofs. Password size is checked before a bounded zeroizing copy enters the queue; no request-supplied KDF cost or generic closure is exposed. Saturation returns Busy rather than blocking the caller.

Canceling a queued ticket prevents its operation. Once started, an operation may finish even if the caller cancels or drops its ticket; a lost mutation receipt therefore leaves the result uncertain. Do not retry a mutation automatically. Only the supervisor should call blocking `shutdown`; it cancels queued work and waits for the active KDF or persistence operation, which cannot be forcibly interrupted inside the process. Dropping the worker stops admission and invalidates proofs immediately without joining from the caller. A severe backend failure invalidates every proof and seals that worker; reopening a durable owner is a separate explicit operator operation, not automatic reset or recovery.

An authentication result is an opaque, nonserializable `SessionProof`. It is not a public token or permanent authorization; dropping it releases its slot, and password rotation revokes all proofs for that principal before returning successful completion. Proofs from another owner are denied, even if its account snapshot has the same principal. `is_current` exposes immediate revocation status, and owner validation is serialized with credential work. A delayed success may already be revoked. The future IRC session owner must bind proof ownership to the actual connection and fence use at the authorization/action boundary; neither a cached principal nor an earlier validation result authorizes future commands. This crate does not yet expose SASL, NickServ wire commands, or account-based privilege to connected clients. Windows still supports only the in-memory backend.

## SASL protocol qualification boundary

The default listener does not advertise SASL or accept credentials. The current TCP listener is loopback-only but is not encrypted. [RFC 4616](https://www.rfc-editor.org/rfc/rfc4616) PLAIN must not be offered on an unprotected channel. A test-only account mode, compiled solely for the server crate's unit qualification, accepts disposable synthetic credentials over a private loopback fixture. It has no executable option or public constructor and is not a deployment feature.

The fixture exercises [IRCv3 SASL 3.1](https://ircv3.net/specs/extensions/sasl-3.1), [SASL 3.2](https://ircv3.net/specs/extensions/sasl-3.2), and [CAP negotiation](https://ircv3.net/specs/extensions/capability-negotiation): capability enablement, mechanism selection, 400-byte base64 chunks and final marker, bounded strict PLAIN identity/password decoding, nonblocking credential-owner tickets, success/failure/abort numerics, early CAP END and connection drop fencing, and immediate proof revocation on rotation. Account identity is disclosed only to the authenticating client; no account-based privilege, NickServ command, public credential prompt, protected I2P ingress or TLS claim is made. Credential-owner health is available for capability withdrawal and denial of subsequent requests. Future production activation requires independently qualified confidential ingress, account-command authorization at the session/action boundary, and actual protected client interoperability.

### Protected transport qualification

The server crate's separate test-only sealed TLS 1.3 ingress fixture accepts a concrete TCP socket only after a completed rustls handshake, with a newly generated private identity parsed by released eggnet-tls 0.2.7, using its strict hybrid TLS 1.3 client/server builders. Both peers must negotiate X25519MLKEM768, without resumption or early data. The independent client validates the explicit certificate trust anchor and server name. The transport owns the socket and applies one absolute deadline and cancellation to handshake and application I/O; plaintext, invalid trust/name, stalled and canceled handshakes cannot produce a protected stream. This does not expose SASL, accept real credentials, change the public listener, qualify a production TLS endpoint or claim full PQ certificate/signature or CNSA compliance. The server-side certificate is not a client identity proof; separate account authorization remains necessary.

The I2PR managed app SDK is not currently available from crates.io. The supplied generic router stream API requires caller trust, not cryptographic proof of client-channel confidentiality. An independently qualified private router-owned ingress may later provide a separate sealed protection type without requiring TLS inside I2P. Ordinary loopback and generic Read/Write cannot confer that authority.

### Protected SASL ownership fixture

The protected client fixture also drives the same test-only SASL state
machine and real IRC CAP/AUTHENTICATE lines over the sealed TLS stream.
One fixture session owns that concrete stream, its registration state and
its nonserializable proof. No generic I/O object, nickname, TLS server
certificate or cached account principal is accepted as an account proof.

A deliberately read-only fixture observation uses a registered connection's
`PRIVMSG NickServ :STATUS` to request a synthetic current/denied NOTICE.
This is not an implementation of NickServ STATUS or a supported wire API.
The observer submits the actual connection's proof to the bounded credential
owner for serialized membership validation, checks the current proof and
owner health after result receipt, and refuses missing, stopped, timed-out
or revoked proofs. It returns no reusable principal or authorization token.
The observation is not a lock or a transaction spanning future mutations;
real state-changing services must validate and commit in one appropriate
owner boundary. This test driver waits within a bounded deadline for its
synthetic observations; the deployed listener has not acquired such a
blocking path.

The test uses a one-proof budget, actual TLS and registration/authentication
frames, another independently protected connection with no proof, password
rotation before the notification poll, repeated denial and new authentication
after close. Its independent sessions deliberately allow the same fixture
nickname to demonstrate that a nickname is not the account credential;
global nickname ownership is not tested by this driver. No real credentials,
public listener options, production account-changing wire services, I2P traffic or
production authorization are added. The default listener still refuses SASL.

### Proof-bound password change

The credential owner exposes a typed password-change operation that takes its
own nonserializable connection proof, target account and current/replacement
credentials. It validates proof membership and owner health inside the
serialized worker job, verifies the target account's principal and current
credential, and rechecks proof liveness after the replacement KDF before
admitting the mutation. The durable backend stages the replacement and
rechecks again before beginning its existing atomic file replacement. Other
owner operations cannot interleave with this action. A completed change
revokes every proof for that account and leaves unrelated accounts unchanged.

A lost or timed-out result after mutation admission can be uncertain, as can
a durable replacement failure. A queued canceled request does not run.
Disconnect or revocation before the guarded mutation is refused; a disconnect
after admission does not establish rollback. Do not automatically replay an
uncertain mutation.

A protected synthetic fixture exercises the actual IRC line parser and owner
operation through its independently verified TLS stream, using the internal
test grammar `PRIVMSG NickServ :SET PASSWORD <account> <current> <replacement>`.
This grammar is not an advertised NickServ wire API. A registered anonymous
connection, a different account even with the correct target password,
malformed input, and a stale proof are denied. A fresh same-account proof can
change the credential, receives an explicit result, and is logged out by
revocation. The fixture uses disposable synthetic passwords only, with no
credential reflection. The Unix durable fixture reopens the store and verifies
that old credentials are refused, the replacement authenticates, and another
account remains intact. A deterministic queued rotation/revocation test covers
stale proof admission, and durable staging refusal preserves the prior snapshot.

This adds no production credential parser, command routing, supported
NickServ service syntax, public TLS mode, or SASL enablement. The normal server
still depends only on the wire crate and does not use the credential owner.
