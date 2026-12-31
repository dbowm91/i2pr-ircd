# Node roles and service authority

This crate models the first **offline** federation boundary. It does not open sockets, run a server, deliver IRC messages, implement a federation wire format, authenticate a live transport or persist state. The code is dependency-free; a trusted local runtime must supply transport observations and a request verifier.

## Roles

| Role | Client listener | Server links | Service writes |
| --- | --- | --- | --- |
| Standalone | Yes | None | Local authority only |
| Edge | Yes | Configured inbound/outbound | Request only |
| Hub | No | Configured inbound/outbound | Relay only |
| Services | No | Outbound only | Sole configured authority |

A federated configuration must exactly identify one services authority and have no standalone nodes; the standalone configuration consists of one node. Roles do not provide automatic failover. Server identity is an opaque stable ID independent of IP addresses or I2P destinations. The configured peer map has unique transport pins and direction policies. I2P and TLS pin types are distinct: an I2P path does not need an X.509 certificate, and TLS authentication belongs to the conventional TCP adapter.

The caller supplies the **already authenticated** peer transport pin; it must obtain this from a trusted adapter, never from the protocol's claimed remote name or an unauthenticated header. Link tokens are local, generation-scoped handles, invalid after disconnect; they are not credentials or valid wire tokens. A process-local link table is single-owner. Recreating a table under the same node+epoch is not a durable generation fence.

## Service mutation boundary

A fixed authority admits a claim or release for an account principal only through an authorized route and a successful external request-proof verifier. An edge cannot originate for another edge. A hub may carry an edge request, but the verifier must independently establish its true origin, principal authentication/authorization, network binding, epoch, sequence, and entire operation payload; trusting hub-provided fields is insufficient. The authority owns the injected verifier for its lifetime; callers cannot substitute one on individual requests. There is deliberately **no production verifier**. The synthetic equality verifier under tests is not cryptographic authentication.

The service authority consumes strictly increasing (origin node, principal) sequence numbers after authentication, including business-level rejection, before changing ownership. Duplicate or older sequences are rejected across reconnects and alternate hubs; rejected business requests must be reissued with a fresh sequence. A stale epoch or disconnected route cannot mutate state. Resource claims are tied to principals, not mutable IRC nicknames. Names currently use a deliberately conservative ASCII subset, case-insensitive within that subset: nicknames at most 24 bytes, starting with an ASCII letter, and channels at most 64 bytes including the leading #. Labels allow ASCII letters, digits, hyphens and underscores. Full IRC casemapping remains separate.

All ownership and replay maps are bounded and refuse new state rather than silently evicting authority or replay evidence. Releasing a resource does not erase its actor's replay watermark. A partitioned edge cannot independently grant a name because it cannot construct the authority from its network configuration. A services process with no active links keeps existing ownership in memory while refusing disconnected routes. The offline direct-edge and alternate-hub link-loss witness covers this behavior, not actual network partitions or durable failover.

## Required production gates

Before any live federation: define and qualify the authenticated link protocol and independent proof verifier, durable authority/store and atomic idempotent receipts; bind every request to the intended network and use a durable monotonically fenced authority epoch across restart. Persist replay state with ownership updates and prevent concurrent processes with the same authority identity. The model cannot enforce operator-supplied epoch monotonicity or uniqueness between separate processes: no promotion, automatic election or multi-writer behavior is implemented. Add bounded resynchronization, explicit presence and disconnect handling, client membership and message replication, registration and authentication, operational logging privacy, and real contained authenticated STREAM/SAM fixtures. Do not interpret this foundation as I2P or IRC federation interoperability.

The initial authority model intentionally refuses writes when unavailable rather than claiming partition-safe distributed consensus. Protocol and persistence design must support failure and retry without silently allocating a duplicate ownership claim.

## Future HostServ policy

Vhosts may optionally bind to an explicitly enrolled, authenticated I2P destination. Proposed configurable defaults are ten vhosts per destination and five registered nicks per vhost; enforce both in the single durable authority. Destination possession is not account authentication. Require principal authorization and explicit destination enrollment through the qualified transport adapter before making mappings. Store destination-to-vhost mappings privately at the services authority; public IRC responses expose only the chosen vhost, not the destination, enrollment proof, limits or mapping metadata. Reusing a vhost knowingly links its nicks; distinct vhosts do not imply anonymity or defeat correlation. Destination keys and opaque stable principal IDs are distinct, and any enrollment or revocation must be replay- and partition-safe. This is a proposed policy, not implemented functionality.
