# i2pr-ircd

An I2P-first, general-purpose federated IRC server in Rust with integrated services.

## Current status

Early development workspace:

- `i2pr-ircd-wire`: bounded IRC framing and parsing, ordinary message encoding, and guest-mode registration.
- `i2pr-ircd-server`: experimental standalone IPv4-loopback guest listener with bounded admission, deadlines, exclusive nickname ownership, local messaging and channels.
- `ircd-network`: offline node-role, peer-link and single-authority ownership models.

All crates forbid unsafe Rust. No I2P stream, TLS listener, account authentication, persistent store, services daemon, federation wire protocol or live interoperability is implemented yet. Do not expose the experimental listener through an external tunnel.

## Run locally

Rust 1.89 or newer:

```sh
cargo run --locked -p i2pr-ircd-server -- 6667
```

Connect a local IRC client to `127.0.0.1:6667` without a password or SASL. CAP negotiation, guest registration, PING/PONG, QUIT, single-target PRIVMSG/NOTICE and single-channel JOIN/PART are supported. Local guest messages are transient. Other registered commands currently receive an unknown-command reply. No federation or external I2P transport is available.

## Build and test

```sh
cargo test --workspace --locked
cargo clippy --workspace --locked --all-targets -- -D warnings
```

## Documentation

- [Client wire and registration](docs/client-wire.md)
- [Standalone listener](docs/standalone-listener.md)
- [Node roles and service authority](docs/network-authority.md)

Apache-2.0; see [LICENSE](LICENSE).
