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
