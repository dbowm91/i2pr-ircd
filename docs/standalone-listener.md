# Standalone guest listener

The experimental listener binds IPv4 loopback only, with a default port of 6667. Pass 0 for an OS-assigned port. It is not a public or I2P-facing daemon.

An ordinary loopback connection receives no verified peer binding. USER and socket addresses are not authenticated identity. Standard SAM and private AppHost prefaces are adapter-specific, not IRC inputs.

One accept owner supervises at most 64 client threads by default (hard maximum 256). Each connection has a bounded frame buffer, registration deadline, partial-frame deadline, idle deadline, and write deadline. Excess clients are disconnected without allocating a client worker. The byte/frame and parser limits remain those of the wire crate. The registration deadline cannot be extended by CAP negotiation or trickle traffic. A completed nickname reservation stays exclusive until a successful nickname change or connection termination, with RFC1459 casemapping for collision detection. A failed registration releases its reservation; a rejected nickname can be replaced on the same connection.

Client replies use a fixed logical name, irc.local, and generic registration text rather than hostnames, IP-derived masks, peer destinations, software version or machine creation/uptime. This does not make the implementation un-fingerprintable. The listener does not log client input or peer addresses.

Guest registration, PING/PONG, empty CAP negotiation, QUIT, NICK, AWAY, single-nickname WHOIS, single-target PRIVMSG/NOTICE, single-channel JOIN/PART, and the bounded member-facing TOPIC, NAMES and channel MODE query subset work. Unsupported credential-bearing commands close the connection. There is no account or server-operator command dispatch.

Channels use RFC1459 casemapping, preserve the first join's spelling, and accept a single printable ASCII #name up to 50 bytes; multi-target and keyed join are not implemented. A guest can join at most 16 channels and the listener owns at most 128 channels. The last member leaving removes the channel. JOIN returns the current topic (332 or 331) and bounded NAMES numerics; sending to a channel requires membership. Channel messages exclude the sender; direct messages use the recipient's registered nickname. Invalid PRIVMSG targets receive numerics; NOTICE errors are silent.

The fixed channel policy is `+ns` (no external messages and member-only channel metadata). The first member creating a channel is its operator. Existing operators can grant or revoke operator status for one joined nickname with `MODE #channel +o nick` or `-o`, and toggle operator-only topic changes with `+t` or `-t`, invite-only admission with `+i` or `-i`, and moderated speech with `+m` or `-m`. A single joined channel MODE query returns 324 with its current flags; nonoperators cannot alter modes. Fixed `n` and `s` cannot be changed, and multi-mode commands are not implemented. TOPIC queries return 331 or 332; members may set at most 200 topic bytes or clear the topic with an explicit empty argument, unless `+t` restricts changes to operators. Updates broadcast TOPIC to every member including its author. A rejected oversized topic is never truncated or committed. Topic state is transient and disappears with the last member; no setter timestamp is exposed or 333 advertised. Operators can `KICK` one joined nickname, with an optional reason (defaults to the operator nickname); both the target and the remaining members receive the event before membership and privilege are removed. No automatic reop when the last operator departs; an operatorless channel persists only while it has members, and a newly created channel starts fresh. This is local channel moderation, not account/server operator authorization or a ban. Kicked guests may join again if ordinary admission permits. An invite-only channel denies uninvited JOIN with 473. A channel operator can use `INVITE nick #channel` for a connected nonmember, with 341 to the inviter and a masked INVITE frame only to the recipient. Members of open channels may issue an informational INVITE, without an admission grant. One grant per active guest/channel is retained in the existing bounded guest state, follows that connection's nickname changes, and is consumed only on a successful JOIN. It confers no operator status; a subsequent PART or KICK requires a fresh invitation. Disconnect, `-i`, or channel deletion discard the corresponding grants. On moderated channels, only joined operators or voiced members may send channel PRIVMSG or NOTICE. Operators grant or revoke voice with `MODE #channel +v nick` or `-v`; voice follows the same joined nickname on rename, is removed when the member parts, is kicked or quits, and does not confer operator powers. A refused PRIVMSG receives 404; NOTICE errors stay silent. Direct messages and unmoderated channel messages retain their existing policy. Offline invitations, inviting to nonexistent channels, invitation masks, the IRCv3 [`invite-notify`](https://ircv3.net/specs/extensions/invite-notify) capability, bans, user modes and persistent channel services remain unsupported. The 341 parameter order follows [RFC 2812 verified erratum 2821](https://www.rfc-editor.org/errata/eid2821).

NAMES on a joined channel uses the same bounded membership snapshot as JOIN (353 with the secret-channel `@` indicator and the highest membership prefix (`@` for operators, `+` for voiced nonoperators), 366 terminator). A single unknown or unjoined channel yields only 366, with no membership exposure. NAMES without a target lists only joined channels, ends with 366 `*`, and refuses an oversized aggregate before sending any names. Channel-mode and topic queries for unjoined channels return the same 403 as unknown channels. This does not establish anonymity or conceal guessed channel existence through every other IRC error. WHO, wildcard or multi-target WHOIS, remote-server queries, global channel discovery, server-operator privileges and services remain unimplemented. See [RFC 2812](https://www.rfc-editor.org/rfc/rfc2812.html), [RFC 2811](https://www.rfc-editor.org/rfc/rfc2811.html) and the [IRC client protocol](https://modern.ircdocs.horse/) for the relevant wire vocabulary.

A valid NICK change atomically rekeys the local reservation and all joined memberships, preserving channel spelling, topic and any operator or voice status. Same-fold spelling changes are allowed, competing nicknames receive 433, and exact repeats do nothing. The author and each shared-channel peer receive a single NICK notification with the old generic mask; unrelated clients receive none. No nickname history or account binding is introduced. The IRCv3 [`multi-prefix`](https://ircv3.net/specs/extensions/multi-prefix) capability is not advertised.

WHOIS accepts one exact local nickname and returns a fixed generic user, host, realname and logical server (311/312), shared channels only (319, with the highest prefix `@` or `+` for operator or voice), optional away text (301), and a 318 terminator. It never exposes registration user/realname, socket or verified I2P destination, account, idle time, or sign-on time. Nonmembers learn no secret channel membership; exact nickname presence is still discoverable. Unknown names receive 401 and 318. AWAY accepts at most 200 bytes, clears with no text or an empty string, and returns 305/306. Direct PRIVMSG to an away user returns 301; NOTICE and channel messages do not. Away text is explicitly user-supplied and visible to anyone querying that nickname or sending it direct PRIVMSG, so do not include private information. Away state is transient and preserved through nickname changes until cleared or disconnected. No protected account/TLS fixture behavior changes.

Routed messages use `nickname!guest@irc.local` and never the registration USER, realname, socket address, or I2P destination. No client tags are forwarded. All frames must fit the existing 512-byte outbound limit; an oversized PRIVMSG is refused, not truncated. A disconnected member releases nickname and channel membership atomically and each shared-channel peer receives at most one generic QUIT.

Each connection has a 64-frame outbound routing queue (at most 512 bytes per frame). Queue saturation marks only that connection for closure; no write occurs under the shared state lock. The worker drains at most 64 frames per pass, subject to the write deadline. A blocked worker closes on the write deadline or queue saturation and cannot hold the shared state. Messages are transient: no history, delivery receipts, or retries.

This is a local development milestone, not production readiness, authentication or a privacy guarantee.

## Typed SAM guest dispatch

The library exposes a separate `SamGuestDispatcher` for guest traffic already
admitted by one exact live `StockSamIngress` owner. It refuses guests from
other owners, retains the original Destination quota lease, and dispatches
through the same IRC registration and channel implementation. Each complete
frame is authorized before it can affect registration, chat, or replies. A
refusal closes that guest. Bounded registration starts at verified router
acceptance, not when a caller later starts its worker.

The caller owns SAM acceptance, bounded worker creation and joining after
shutdown; the dispatcher additionally caps its active workers. Owner
cancellation or control loss fences guest I/O. IRC replies retain the generic
guest mask and never render the private Destination identity. No command-line
SAM activation, account credentials or service authentication is enabled; the
default loopback server is unchanged.

### Explicit transient session owner

`SamListener::start_transient` accepts explicit local SAM endpoint, session ID,
startup/accept deadlines, admission limits and IRC guest limits. It creates a
single transient STREAM owner, then supervises one pending ACCEPT and a
bounded set of guest workers. Destination admission always precedes worker
allocation. Individual data-side aborts, refused destinations and bounded
accept deadlines can retry on the same still-live owner, with backoff. Owner
control loss or ambiguous router rejection terminates the listener; there is
no automatic replacement identity. Shutdown cancels the pending ACCEPT,
closes the owner, fences guest I/O and joins all workers. The CLI and default
ordinary loopback listener are unchanged.

A durable listening Destination needs a separate protected host key provider:
generate once, persist atomically with exclusive ownership and private
permissions outside any guest-accessible directory, reopen only with the
explicit validated key, and independently verify the public Destination
associated with the session. Missing/malformed key or mismatch must fail
closed, not silently create a different identity. Private key material must
not enter logs, IRC messages, command-line arguments or general configuration
exports. The transient library listener is not a deployment configuration for
stable public I2P service; explicit imported identity is described below,
while key persistence, router authentication/keepalive and reconnect policy
remain separate. No service credentials or actual public
router operation are qualified by the local mock.

### Explicit imported stable identity

The separate `SamListener::start_stable(config, &key)` accepts a
`StableDestinationKey::import(owned_base64_bytes)` from a trusted host owner.
It is an opaque, nonserializable, nonclonable in-memory private key with
redacted debug output and zeroizing owned secret buffers. The accepted format
is deliberately narrow: canonical I2P Base64 of the online private key file
with signing type 7 and crypto type 0, exactly 391 bytes of Destination
(including the four-byte key certificate), the 256-byte private field, and a
nonzero 32-byte signing private key. The complete supplied bytes are preserved.
Public-only, offline-signature and other key profiles (including unqualified
PQC types) are refused rather than guessed.

Following [SAM V3](https://www.i2p.net/en/docs/api/samv3/) and
[Common Structures](https://www.i2p.net/en/docs/specs/common-structures/),
the stable request sends the imported private Destination without a transient
signature option. The listener requires the successful status echo to match
its public Destination digest and a separate NAME=ME lookup to report the
same concrete public identity before accepting guests. This is structural
validation and confirmation from the explicitly trusted router, not local
cryptographic proof of possession or router authentication.

No automatic generation, fallback or rotation is available on this API; an
operator may explicitly restart with the same key. No private-key file,
generation, OS keystore, secret export or CLI persistence is provided.
Protected per-owner key custody, exclusive filesystem ownership and
atomic creation/import, and router authentication/keepalive interoperability
remain deployment prerequisites. Zeroizing owned Rust buffers is not a
guarantee about caller copies, OS memory, swaps or crash dumps.
