//! Offline service naming and dispatch policy. Routing is not authorization.

use crate::fold_nick;
use i2pr_ircd_wire::{Direction, Message, valid_nick};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceKind {
    NickServ,
    ChanServ,
    HostServ,
    OperServ,
    MemoServ,
}

impl ServiceKind {
    pub const ALL: [Self; 5] = [
        Self::NickServ,
        Self::ChanServ,
        Self::HostServ,
        Self::OperServ,
        Self::MemoServ,
    ];

    pub const fn conventional_name(self) -> &'static str {
        match self {
            Self::NickServ => "NickServ",
            Self::ChanServ => "ChanServ",
            Self::HostServ => "HostServ",
            Self::OperServ => "OperServ",
            Self::MemoServ => "MemoServ",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::NickServ => 0,
            Self::ChanServ => 1,
            Self::HostServ => 2,
            Self::OperServ => 3,
            Self::MemoServ => 4,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ServiceConfig {
    names: [Option<String>; 5],
    protected_sasl: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    InvalidName(ServiceKind),
    NameCollision(ServiceKind, ServiceKind),
    AuthenticationRequired,
    MissingAccountService,
    ProtectedOwnerUnavailable,
    ServiceOwnerUnavailable(ServiceKind),
}

impl ServiceConfig {
    pub fn enable(&mut self, service: ServiceKind, name: &str) -> Result<(), ConfigError> {
        if !valid_nick(name.as_bytes()) {
            return Err(ConfigError::InvalidName(service));
        }
        self.names[service.index()] = Some(name.to_owned());
        Ok(())
    }

    pub fn disable(&mut self, service: ServiceKind) {
        self.names[service.index()] = None;
    }

    pub fn disable_all(&mut self) {
        *self = Self::default();
    }

    pub fn set_protected_sasl(&mut self, enabled: bool) {
        self.protected_sasl = enabled;
    }

    pub fn name(&self, service: ServiceKind) -> Option<&str> {
        self.names[service.index()].as_deref()
    }
}

/// Availability supplied by the caller's owner-composition checks.
/// These flags alone are not evidence of a trusted ingress or service authority.
#[derive(Clone, Copy, Debug, Default)]
pub struct OwnerAvailability {
    protected_accounts: bool,
    services: [bool; 5],
}

impl OwnerAvailability {
    pub fn report_protected_accounts(&mut self, available: bool) {
        self.protected_accounts = available;
    }

    pub fn report_service(&mut self, service: ServiceKind, available: bool) {
        self.services[service.index()] = available;
    }
}

#[derive(Clone, Debug)]
struct Entry {
    kind: ServiceKind,
    name: String,
    key: String,
}

/// A validated route table for at most five enabled service identities.
/// No server constructor accepts this table until the actual owners are qualified.
#[derive(Clone, Debug)]
pub struct ServiceRegistry {
    entries: Vec<Entry>,
    protected_sasl: bool,
}

/// A reserved service request still requires the service owner's authorization.
/// Deliberately has no Debug implementation: the body may contain a credential.
pub enum ServiceRoute<'a> {
    Ordinary,
    Refused,
    Request {
        service: ServiceKind,
        body: &'a [u8],
    },
}

impl ServiceRegistry {
    pub fn resolve(
        config: &ServiceConfig,
        availability: OwnerAvailability,
    ) -> Result<Self, ConfigError> {
        let mut entries: Vec<Entry> = Vec::with_capacity(ServiceKind::ALL.len());
        for kind in ServiceKind::ALL {
            let Some(name) = config.name(kind) else {
                continue;
            };
            let key = fold_nick(name);
            if let Some(old) = entries.iter().find(|entry| entry.key == key) {
                return Err(ConfigError::NameCollision(old.kind, kind));
            }
            entries.push(Entry {
                kind,
                name: name.to_owned(),
                key,
            });
        }

        // The only qualified authentication path is the protected fixture.
        // Do not silently switch to plaintext or enable NickServ/SASL as a side effect.
        if (config.protected_sasl || !entries.is_empty())
            && config.name(ServiceKind::NickServ).is_none()
        {
            return Err(ConfigError::MissingAccountService);
        }
        if !entries.is_empty() && !config.protected_sasl {
            return Err(ConfigError::AuthenticationRequired);
        }
        if config.protected_sasl && !availability.protected_accounts {
            return Err(ConfigError::ProtectedOwnerUnavailable);
        }
        for entry in &entries {
            if !availability.services[entry.kind.index()] {
                return Err(ConfigError::ServiceOwnerUnavailable(entry.kind));
            }
        }
        Ok(Self {
            entries,
            protected_sasl: config.protected_sasl,
        })
    }

    pub fn name(&self, service: ServiceKind) -> Option<&str> {
        self.entries
            .iter()
            .find(|entry| entry.kind == service)
            .map(|entry| entry.name.as_str())
    }

    pub fn protected_sasl(&self) -> bool {
        self.protected_sasl
    }

    fn target(&self, raw: &[u8]) -> Option<ServiceKind> {
        if raw.is_empty() || raw.len() > 30 || !raw.is_ascii() {
            return None;
        }
        let key = fold_nick(std::str::from_utf8(raw).ok()?);
        self.entries
            .iter()
            .find(|entry| entry.key == key)
            .map(|entry| entry.kind)
    }

    pub fn is_reserved_nick(&self, nickname: &str) -> bool {
        self.target(nickname.as_bytes()).is_some()
    }

    pub fn route<'a>(&self, message: &Message<'a>, registered: bool) -> ServiceRoute<'a> {
        if message.direction() != Direction::Client
            || !(message.is_command(b"PRIVMSG") || message.is_command(b"NOTICE"))
        {
            return ServiceRoute::Ordinary;
        }
        let params = message.params();
        let Some(target) = params.first() else {
            return ServiceRoute::Ordinary;
        };
        let Some(service) = target
            .split(|byte| *byte == b',')
            .find_map(|piece| self.target(piece))
        else {
            return ServiceRoute::Ordinary;
        };
        if !registered
            || !message.is_command(b"PRIVMSG")
            || params.len() != 2
            || params[1].is_empty()
            || self.target(target) != Some(service)
        {
            return ServiceRoute::Refused;
        }
        ServiceRoute::Request {
            service,
            body: params[1],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use i2pr_ircd_wire::parse_line;

    fn all_available() -> OwnerAvailability {
        let mut availability = OwnerAvailability::default();
        availability.report_protected_accounts(true);
        for kind in ServiceKind::ALL {
            availability.report_service(kind, true);
        }
        availability
    }

    fn complete_config() -> ServiceConfig {
        let mut config = ServiceConfig::default();
        config.set_protected_sasl(true);
        for kind in ServiceKind::ALL {
            config.enable(kind, kind.conventional_name()).unwrap();
        }
        config
    }

    #[test]
    fn default_and_all_disabled_have_no_names_or_auth() {
        let mut config = complete_config();
        config.disable_all();
        for config in [config, ServiceConfig::default()] {
            let registry = ServiceRegistry::resolve(&config, OwnerAvailability::default()).unwrap();
            assert!(!registry.protected_sasl());
            for kind in ServiceKind::ALL {
                assert_eq!(registry.name(kind), None);
                assert!(!registry.is_reserved_nick(kind.conventional_name()));
            }
            let line = parse_line(b"PRIVMSG NickServ :plain text\r\n", Direction::Client)
                .unwrap()
                .unwrap();
            assert!(matches!(
                registry.route(&line, true),
                ServiceRoute::Ordinary
            ));
        }
    }

    #[test]
    fn each_optional_module_can_be_disabled_without_reserving_its_name() {
        for disabled in [
            ServiceKind::ChanServ,
            ServiceKind::HostServ,
            ServiceKind::OperServ,
            ServiceKind::MemoServ,
        ] {
            let mut config = complete_config();
            config.disable(disabled);
            let mut owners = all_available();
            owners.report_service(disabled, false);
            let registry = ServiceRegistry::resolve(&config, owners).unwrap();
            assert_eq!(registry.name(disabled), None);
            assert!(!registry.is_reserved_nick(disabled.conventional_name()));
            for kind in ServiceKind::ALL
                .into_iter()
                .filter(|kind| *kind != disabled)
            {
                assert_eq!(registry.name(kind), Some(kind.conventional_name()));
            }
        }
        let mut config = ServiceConfig::default();
        config.enable(ServiceKind::NickServ, "Accounts").unwrap();
        config.set_protected_sasl(true);
        let mut owners = OwnerAvailability::default();
        owners.report_service(ServiceKind::NickServ, true);
        owners.report_protected_accounts(true);
        let registry = ServiceRegistry::resolve(&config, owners).unwrap();
        assert_eq!(registry.name(ServiceKind::NickServ), Some("Accounts"));
        assert!(!registry.is_reserved_nick("NickServ"));
    }

    #[test]
    fn missing_named_owner_or_protected_auth_refuses_entire_configuration() {
        let mut config = complete_config();
        config.disable(ServiceKind::NickServ);
        assert_eq!(
            ServiceRegistry::resolve(&config, all_available()).unwrap_err(),
            ConfigError::MissingAccountService
        );
        config.enable(ServiceKind::NickServ, "Accounts").unwrap();
        config.set_protected_sasl(false);
        assert_eq!(
            ServiceRegistry::resolve(&config, all_available()).unwrap_err(),
            ConfigError::AuthenticationRequired
        );
        config.set_protected_sasl(true);
        assert_eq!(
            ServiceRegistry::resolve(&config, OwnerAvailability::default()).unwrap_err(),
            ConfigError::ProtectedOwnerUnavailable
        );
        for missing in ServiceKind::ALL {
            let mut owners = all_available();
            owners.report_service(missing, false);
            assert_eq!(
                ServiceRegistry::resolve(&config, owners).unwrap_err(),
                ConfigError::ServiceOwnerUnavailable(missing)
            );
        }
        let mut sasl_only = ServiceConfig::default();
        sasl_only.set_protected_sasl(true);
        assert_eq!(
            ServiceRegistry::resolve(&sasl_only, all_available()).unwrap_err(),
            ConfigError::MissingAccountService
        );
    }

    #[test]
    fn names_share_registration_grammar_and_rfc1459_collision_rules() {
        let mut config = complete_config();
        for invalid in [
            "",
            "1Account",
            "#Account",
            "Account Name",
            "Acc:ount",
            "Acc,ount",
            "Account\n",
            "é",
            "abcdefghijklmnopqrstuvwxyzABCDE",
        ] {
            assert_eq!(
                config.enable(ServiceKind::NickServ, invalid),
                Err(ConfigError::InvalidName(ServiceKind::NickServ))
            );
        }
        for (left, right) in [
            ("Account", "aCCOUNT"),
            ("Account[", "account{"),
            ("Account]", "account}"),
            ("Account\\", "account|"),
        ] {
            config.enable(ServiceKind::NickServ, left).unwrap();
            config.enable(ServiceKind::ChanServ, right).unwrap();
            assert_eq!(
                ServiceRegistry::resolve(&config, all_available()).unwrap_err(),
                ConfigError::NameCollision(ServiceKind::NickServ, ServiceKind::ChanServ)
            );
        }
        config.enable(ServiceKind::NickServ, "Account^").unwrap();
        config.enable(ServiceKind::ChanServ, "ChanServ").unwrap();
        let registry = ServiceRegistry::resolve(&config, all_available()).unwrap();
        assert!(registry.is_reserved_nick("account~"));
        assert!(!registry.is_reserved_nick("NickServ"));
    }

    #[test]
    fn typed_dispatch_is_not_authorization_and_reserved_invalid_routes_never_fall_back() {
        let mut config = complete_config();
        config.enable(ServiceKind::NickServ, "Account[").unwrap();
        config.disable(ServiceKind::HostServ);
        let registry = ServiceRegistry::resolve(&config, all_available()).unwrap();
        for (target, kind) in [
            ("account{", ServiceKind::NickServ),
            ("cHANSERV", ServiceKind::ChanServ),
            ("operserv", ServiceKind::OperServ),
            ("MEMOSERV", ServiceKind::MemoServ),
        ] {
            let raw = format!("PRIVMSG {target} :probe\r\n");
            let msg = parse_line(raw.as_bytes(), Direction::Client)
                .unwrap()
                .unwrap();
            assert!(
                matches!(registry.route(&msg, true), ServiceRoute::Request {service, body} if service == kind && body == b"probe")
            );
            assert!(matches!(registry.route(&msg, false), ServiceRoute::Refused));
        }
        for raw in [
            b"PRIVMSG Account[\r\n".as_slice(),
            b"PRIVMSG Account[ :\r\n",
            b"NOTICE Account[ :secret\r\n",
            b"PRIVMSG Account[,Other :secret\r\n",
            b"PRIVMSG Other,account{ :secret\r\n",
            b"PRIVMSG Account[ extra :secret\r\n",
        ] {
            let msg = parse_line(raw, Direction::Client).unwrap().unwrap();
            assert!(matches!(registry.route(&msg, true), ServiceRoute::Refused));
        }
        for raw in [
            b"PRIVMSG NickServ :ordinary\r\n".as_slice(),
            b"PRIVMSG HostServ :ordinary\r\n",
            b"PRIVMSG #channel :ordinary\r\n",
            b"PING Account[\r\n",
        ] {
            let msg = parse_line(raw, Direction::Client).unwrap().unwrap();
            assert!(matches!(registry.route(&msg, true), ServiceRoute::Ordinary));
        }
    }
}
