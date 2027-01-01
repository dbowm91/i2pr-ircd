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

This is a private snapshot serialization/validation boundary, not a disk
store or authenticated backup format. The owner must trust the source of
the snapshot; verifier replacement by an untrusted actor is not a supported
import or migration path. No file I/O, encryption at rest, atomic replace,
fsync, restrictive file mode, locking, multi-process fencing, rollback
protection, recovery or cross-version credential migration is implemented.
Do not log or publish snapshot bytes; the explicit private-byte accessor
exists only for the future durable owner. A failed restore gives no partial
table. Tests construct a fresh owner via snapshot/restore and verify account
authentication, not a process-crash or durable storage guarantee.

Next: a single canonical server-owned durable store with private permissions,
atomic transaction and restart recovery; credential revision/session
revocation; registered nick alias ownership independent of account name,
NickServ commands, SASL, integrated ChanServ/HostServ and other services.
No separate federation service is required for the single-server target.
