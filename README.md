# i2pr-ircd

An I2P-first, general-purpose federated IRC server in Rust with integrated services.

## Current status

Early development workspace containing two transport-independent, dependency-free foundations:

- `i2pr-ircd-wire`: bounded IRC client framing and parsing, an ordinary message encoder, and a guest-mode registration state machine with explicit external nickname admission.
- `ircd-network`: offline node-role, peer-link and single-authority ownership models with bounded state and request-verifier interfaces.

Both crates forbid unsafe Rust. Neither is a deployable daemon. No client socket, I2P stream, TLS listener, account authentication, persistent store, channel service, federation wire protocol or live interoperability is implemented yet.

## Build and test

Rust 1.89 or newer:

```sh
cargo test --workspace --locked
cargo clippy --workspace --locked --all-targets -- -D warnings
```

## Documentation

- [Client wire and registration](docs/client-wire.md)
- [Node roles and service authority](docs/network-authority.md)

Apache-2.0; see [LICENSE](LICENSE).
