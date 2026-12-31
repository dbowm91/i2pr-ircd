# Standalone guest listener

The experimental listener binds IPv4 loopback only, with a default port of 6667. Pass 0 for an OS-assigned port. It is not a public or I2P-facing daemon.

A connection receives no verified peer binding. USER and socket addresses are not authenticated identity. The typed private ingress boundary has no public verified-binding constructor; a future separately qualified transport adapter must supply verified metadata without exposing it in client or federation records. Standard SAM and private AppHost prefaces are adapter-specific, not IRC inputs.

One accept owner supervises at most 64 client threads by default (hard maximum 256). Each connection has a bounded frame buffer, registration deadline, partial-frame deadline, idle deadline, and write deadline. Excess clients are disconnected without allocating a client worker. The byte/frame and parser limits remain those of the wire crate. The registration deadline cannot be extended by CAP negotiation or trickle traffic. A completed nickname reservation is held until the connection terminates, with RFC1459 casemapping for collision detection. A failed registration releases its reservation; a rejected nickname can be replaced on the same connection.

Client replies use a fixed logical name, irc.local, and generic registration text rather than hostnames, IP-derived masks, peer destinations, software version or machine creation/uptime. This does not make the implementation un-fingerprintable. The listener does not log client input or peer addresses.

Guest registration, PING/PONG, empty CAP negotiation, QUIT, single-target PRIVMSG/NOTICE, and single-channel JOIN/PART work. Unsupported credential-bearing commands close the connection. There is no nick-change, account or privileged command dispatch.

Channels use RFC1459 casemapping, preserve the first join's spelling, and accept a single printable ASCII #name up to 50 bytes; multi-target, keyed join and channel modes are not implemented. A guest can join at most 16 channels and the listener owns at most 128 channels. The last member leaving removes the channel. JOIN returns no-topic and bounded NAMES numerics; sending to a channel requires membership. Channel messages exclude the sender; direct messages use the recipient's registered nickname. Invalid PRIVMSG targets receive numerics; NOTICE errors are silent.

Routed messages use `nickname!guest@irc.local` and never the registration USER, realname, socket address, or I2P destination. No client tags are forwarded. All frames must fit the existing 512-byte outbound limit; an oversized PRIVMSG is refused, not truncated. A disconnected member releases nickname and channel membership atomically and each shared-channel peer receives at most one generic QUIT.

Each connection has a 64-frame outbound routing queue (at most 512 bytes per frame). Queue saturation marks only that connection for closure; no write occurs under the shared state lock. The worker drains at most 64 frames per pass, subject to the write deadline. A blocked worker closes on the write deadline or queue saturation and cannot hold the shared state. Messages are transient: no history, delivery receipts, or retries.

This is a local development milestone, not production readiness, authentication or a privacy guarantee.
