use std::collections::BTreeMap;
use std::fmt;

use crate::{
    Authority, ConfigError, Epoch, Limits, NetworkConfig, NodeId, Path, PrincipalId, Reject,
    RequestVerifier, Resource, ResourceKind, Route,
};

const MAX_HOSTS: usize = 4096;
const MAX_ASSIGNMENTS: usize = 4096;
const MAX_HOSTS_PER_DESTINATION: usize = 100;
const MAX_NICKS_PER_HOST: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DestinationId([u8; 32]);

impl DestinationId {
    pub fn new(digest: [u8; 32]) -> Result<Self, ConfigError> {
        if digest == [0; 32] {
            return Err(ConfigError::InvalidIdentity);
        }
        Ok(Self(digest))
    }
}

impl fmt::Debug for DestinationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DestinationId([redacted])")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Vhost(String);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidVhost;

impl Vhost {
    pub fn new(input: &str) -> Result<Self, InvalidVhost> {
        if input.is_empty() || input.len() > 63 {
            return Err(InvalidVhost);
        }
        if input.split('.').any(|label| {
            label.is_empty()
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        }) {
            return Err(InvalidVhost);
        }
        let canonical = input.to_ascii_lowercase();
        if canonical.ends_with(".b32.i2p") {
            return Err(InvalidVhost);
        }
        Ok(Self(canonical))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostLimits {
    hosts_per_destination: usize,
    nicks_per_host: usize,
    hosts: usize,
    assignments: usize,
}

impl HostLimits {
    pub fn new(
        hosts_per_destination: usize,
        nicks_per_host: usize,
        hosts: usize,
        assignments: usize,
    ) -> Result<Self, ConfigError> {
        if !(1..=MAX_HOSTS_PER_DESTINATION).contains(&hosts_per_destination)
            || !(1..=MAX_NICKS_PER_HOST).contains(&nicks_per_host)
            || !(1..=MAX_HOSTS).contains(&hosts)
            || !(1..=MAX_ASSIGNMENTS).contains(&assignments)
        {
            return Err(ConfigError::Bounds);
        }
        Ok(Self {
            hosts_per_destination,
            nicks_per_host,
            hosts,
            assignments,
        })
    }
}

impl Default for HostLimits {
    fn default() -> Self {
        Self {
            hosts_per_destination: 10,
            nicks_per_host: 5,
            hosts: MAX_HOSTS,
            assignments: MAX_ASSIGNMENTS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostOperation {
    Register(Vhost),
    Unregister(Vhost),
    Attach { host: Vhost, nick: Resource },
    Detach { host: Vhost, nick: Resource },
}

#[derive(Clone, PartialEq, Eq)]
pub struct HostRequest {
    pub epoch: Epoch,
    pub origin: NodeId,
    pub principal: PrincipalId,
    pub sequence: u64,
    pub destination: DestinationId,
    pub operation: HostOperation,
}

impl fmt::Debug for HostRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostRequest").finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct HostPresentation {
    pub epoch: Epoch,
    pub origin: NodeId,
    pub principal: PrincipalId,
    pub destination: DestinationId,
    pub nick: Resource,
}

impl fmt::Debug for HostPresentation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostPresentation").finish_non_exhaustive()
    }
}

pub trait HostRequestVerifier {
    type AccountProof: ?Sized;
    type DestinationProof: ?Sized;
    type PresentationProof: ?Sized;

    fn verify_account(&self, path: Path, request: &HostRequest, proof: &Self::AccountProof)
    -> bool;

    fn verify_destination(
        &self,
        path: Path,
        request: &HostRequest,
        proof: &Self::DestinationProof,
    ) -> bool;

    fn verify_presentation(
        &self,
        path: Path,
        request: &HostPresentation,
        proof: &Self::PresentationProof,
    ) -> bool;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostOutcome {
    Registered,
    AlreadyRegistered,
    Unregistered,
    Attached,
    AlreadyAttached,
    Detached,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostReject {
    Authority(Reject),
    Unavailable,
    Conflict,
    NotAuthorized,
    InvalidNick,
    Quota,
    AttachedNicks,
}

struct HostRecord {
    destination: DestinationId,
    principal: PrincipalId,
    nicks: usize,
}

pub(super) struct HostServ {
    limits: HostLimits,
    hosts: BTreeMap<Vhost, HostRecord>,
    destinations: BTreeMap<DestinationId, usize>,
    nick_hosts: BTreeMap<Resource, Vhost>,
}

impl HostServ {
    fn new(limits: HostLimits) -> Self {
        Self {
            limits,
            hosts: BTreeMap::new(),
            destinations: BTreeMap::new(),
            nick_hosts: BTreeMap::new(),
        }
    }

    fn owns(record: &HostRecord, request: &HostRequest) -> bool {
        record.destination == request.destination && record.principal == request.principal
    }

    fn apply(
        &mut self,
        owners: &BTreeMap<Resource, PrincipalId>,
        request: &HostRequest,
    ) -> Result<HostOutcome, HostReject> {
        match &request.operation {
            HostOperation::Register(host) => {
                if let Some(record) = self.hosts.get(host) {
                    return if Self::owns(record, request) {
                        Ok(HostOutcome::AlreadyRegistered)
                    } else {
                        Err(HostReject::Conflict)
                    };
                }
                let count = self
                    .destinations
                    .get(&request.destination)
                    .copied()
                    .unwrap_or(0);
                if self.hosts.len() >= self.limits.hosts
                    || count >= self.limits.hosts_per_destination
                {
                    return Err(HostReject::Quota);
                }
                self.hosts.insert(
                    host.clone(),
                    HostRecord {
                        destination: request.destination,
                        principal: request.principal,
                        nicks: 0,
                    },
                );
                self.destinations.insert(request.destination, count + 1);
                Ok(HostOutcome::Registered)
            }
            HostOperation::Unregister(host) => {
                let record = self
                    .hosts
                    .get(host)
                    .filter(|record| Self::owns(record, request))
                    .ok_or(HostReject::NotAuthorized)?;
                if record.nicks != 0 {
                    return Err(HostReject::AttachedNicks);
                }
                self.hosts.remove(host);
                let count = self
                    .destinations
                    .get_mut(&request.destination)
                    .expect("host destination");
                *count -= 1;
                if *count == 0 {
                    self.destinations.remove(&request.destination);
                }
                Ok(HostOutcome::Unregistered)
            }
            HostOperation::Attach { host, nick } => {
                Self::authorize_nick(owners, request, nick)?;
                let record = self
                    .hosts
                    .get_mut(host)
                    .filter(|record| Self::owns(record, request))
                    .ok_or(HostReject::NotAuthorized)?;
                if let Some(current) = self.nick_hosts.get(nick) {
                    return if current == host {
                        Ok(HostOutcome::AlreadyAttached)
                    } else {
                        Err(HostReject::Conflict)
                    };
                }
                if record.nicks >= self.limits.nicks_per_host
                    || self.nick_hosts.len() >= self.limits.assignments
                {
                    return Err(HostReject::Quota);
                }
                self.nick_hosts.insert(nick.clone(), host.clone());
                record.nicks += 1;
                Ok(HostOutcome::Attached)
            }
            HostOperation::Detach { host, nick } => {
                Self::authorize_nick(owners, request, nick)?;
                if self
                    .hosts
                    .get(host)
                    .is_none_or(|record| !Self::owns(record, request))
                    || self.nick_hosts.get(nick) != Some(host)
                {
                    return Err(HostReject::NotAuthorized);
                }
                self.remove_nick(nick);
                Ok(HostOutcome::Detached)
            }
        }
    }

    fn authorize_nick(
        owners: &BTreeMap<Resource, PrincipalId>,
        request: &HostRequest,
        nick: &Resource,
    ) -> Result<(), HostReject> {
        if nick.kind() != ResourceKind::Nickname {
            return Err(HostReject::InvalidNick);
        }
        if owners.get(nick) != Some(&request.principal) {
            return Err(HostReject::NotAuthorized);
        }
        Ok(())
    }

    pub(super) fn remove_nick(&mut self, nick: &Resource) {
        if let Some(host) = self.nick_hosts.remove(nick) {
            self.hosts.get_mut(&host).expect("nick host").nicks -= 1;
        }
    }

    fn presentation(
        &self,
        nick: &Resource,
        principal: PrincipalId,
        destination: DestinationId,
    ) -> Option<&Vhost> {
        let host = self.nick_hosts.get(nick)?;
        let record = self.hosts.get(host)?;
        (record.principal == principal && record.destination == destination).then_some(host)
    }
}

impl<V: RequestVerifier + HostRequestVerifier> Authority<V> {
    pub fn new_with_hostserv(
        config: NetworkConfig,
        epoch: Epoch,
        limits: Limits,
        host_limits: HostLimits,
        verifier: V,
    ) -> Result<Self, ConfigError> {
        let mut authority = Self::new(config, epoch, limits, verifier)?;
        authority.hostserv = Some(HostServ::new(host_limits));
        Ok(authority)
    }

    pub fn apply_hostserv(
        &mut self,
        route: Route,
        request: &HostRequest,
        account_proof: &V::AccountProof,
        destination_proof: &V::DestinationProof,
    ) -> Result<HostOutcome, HostReject> {
        let path = self
            .authorize_path(route, request.origin)
            .map_err(HostReject::Authority)?;
        if request.epoch != self.links.epoch {
            return Err(HostReject::Authority(Reject::WrongEpoch));
        }
        if request.sequence == 0 {
            return Err(HostReject::Authority(Reject::InvalidSequence));
        }
        if self.hostserv.is_none() {
            return Err(HostReject::Unavailable);
        }
        if !self.verifier.verify_account(path, request, account_proof)
            || !self
                .verifier
                .verify_destination(path, request, destination_proof)
        {
            return Err(HostReject::Authority(Reject::Unverified));
        }

        self.record_sequence(request.origin, request.principal, request.sequence)
            .map_err(HostReject::Authority)?;
        self.hostserv
            .as_mut()
            .ok_or(HostReject::Unavailable)?
            .apply(&self.owners, request)
    }

    pub fn presentation_vhost(
        &self,
        route: Route,
        request: &HostPresentation,
        proof: &V::PresentationProof,
    ) -> Option<&Vhost> {
        let path = self.authorize_path(route, request.origin).ok()?;
        if request.epoch != self.links.epoch
            || self.owner(&request.nick) != Some(request.principal)
            || !self.verifier.verify_presentation(path, request, proof)
        {
            return None;
        }
        self.hostserv
            .as_ref()?
            .presentation(&request.nick, request.principal, request.destination)
    }
}
