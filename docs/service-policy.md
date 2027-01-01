# Integrated service policy

The standalone loopback listener currently runs **without services**. It does
not advertise SASL or reserve service nicknames. A guest using a conventional
name such as NickServ is an ordinary user, not an authenticated account service.
Do not send service credentials on this listener. All five names are
registerable as ordinary guest nicknames when not reserved by an enabled,
available service. An absent nickname has the ordinary 401 behavior.

The Rust offline configuration and route registry define these independent
service identities. Each module has an optional configured nickname. Disabling
a module removes its configured nickname and routing reservation; changing the
name does not also reserve the old conventional name. Disabling all modules
explicitly resets protected SASL to off. Names obey the registration grammar
(ASCII, at most 30 characters) and must be distinct under the server's RFC1459
casemapping, including bracket and backslash aliases.

| Module | Conventional name | Owner required in addition to protected account-session ownership |
| --- | --- | --- |
| Account management | NickServ | Account/credential owner and authorized account actions |
| Registered channels | ChanServ | Registered-channel ownership, access and mode policy |
| Virtual hosts | HostServ | Verified destination binding and authorized vhost ownership |
| Operator services | OperServ | Explicit operator authorization and bounded moderation owner |
| Offline messages | MemoServ | Durable mailbox ownership and quotas |

The only currently qualified confidential account-session path is a test
fixture with protected SASL. For this offline model any enabled module therefore
requires an explicitly enabled NickServ and protected SASL; SASL alone also
requires NickServ. There is no implicit decision to enable NickServ, SASL,
another module, an insecure credential path, or an alternative owner. Every
enabled module must have its own reported owner availability. A missing
dependency or unavailable enabled service rejects the entire configuration;
the caller must resolve it explicitly rather than admitting a guest at the
configured service identity. A later independently qualified protected
authentication mechanism could change this dependency through a reviewed
contract. These availability reports model configuration prerequisites;
they do not instantiate owners or establish authority.

The bounded route table has at most five entries. Only a registered client's
single-target, nonempty PRIVMSG to a reserved service identity can return a
typed service request. A NOTICE, malformed/multi-target message or unregistered
attempt involving a reserved name is refused instead of becoming ordinary chat.
A typed route is not authentication or authorization. The actual protected
NickServ fixture still requires the existing connection-bound, owner-validated
proof for observing or changing an account. The fixture tests a custom
casemapped NickServ name and reserves only that name. Its STATUS and
SET PASSWORD grammar is a qualification harness, not a published service
protocol. Other service owners, runtime config parsing, permissions, state
management, hot reload and real service activation remain unimplemented.
The ordinary server constructor has not changed and no service can be enabled
through the production listener or executable yet.

## Optional private recovery

An email recovery integration is not required for account use and is disabled
by design at this stage. A future optional adapter for I2P-only deployments
may use an explicitly configured trusted local SAM/SMTP tunnel to
`smtp.postman.i2p`. The
[I2P mail documentation](https://www.i2p.net/en/docs/applications/i2p-mail/)
describes Postman's SMTP/POP3 services and its gateway; the I2P-only profile
must enforce exact `@mail.i2p` envelope recipients and refuse alternate
SMTP hosts, clearnet delivery, system DNS resolution, and gateway fallback.
A configured Postman route is not a promise of end-to-end encryption or
provider confidentiality.

A future recovery owner requires a private verified account recovery address,
explicit enrollment and consent, generic non-enumerating responses, expiring
hashed single-use codes, bounded attempts and queue, atomic consumption and
account preservation when delivery fails. No address or raw code belongs in
logs or public service metadata. No SMTP client, recovery account mutation,
mail delivery, service activation, public I2P or federation is exercised here.
