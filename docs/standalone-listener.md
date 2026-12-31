# Standalone guest listener

The experimental listener binds IPv4 loopback only, with a default port of 6667. Pass 0 for an OS-assigned port. It is not a public or I2P-facing daemon.

A connection receives no verified peer binding. USER and socket addresses are not authenticated identity. The typed private ingress boundary has no public verified-binding constructor; a future separately qualified transport adapter must supply verified metadata without exposing it in client or federation records. Standard SAM and private AppHost prefaces are adapter-specific, not IRC inputs.

One accept owner supervises at most 64 client threads by default (hard maximum 256). Each connection has a bounded frame buffer, registration deadline, partial-frame deadline, idle deadline, and write deadline. Excess clients are disconnected without allocating a client worker. The byte/frame and parser limits remain those of the wire crate. The registration deadline cannot be extended by CAP negotiation or trickle traffic. A completed nickname reservation is held until the connection terminates, with RFC1459 casemapping for collision detection. A failed registration releases its reservation; a rejected nickname can be replaced on the same connection.

Client replies use a fixed logical name, irc.local, and generic registration text rather than hostnames, IP-derived masks, peer destinations, software version or machine creation/uptime. This does not make the implementation un-fingerprintable. The listener does not log client input or peer addresses.

Guest registration, PING/PONG, empty CAP negotiation and QUIT work. Unsupported credential-bearing commands close the connection. There is no channel, nick-change, account or privileged command dispatch. This is a local development milestone, not production readiness, authentication or a privacy guarantee.
