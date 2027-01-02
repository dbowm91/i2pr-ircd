#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub mod client_admission;
pub mod hostserv;
pub mod i2p;
pub mod sam_ingress;

const MAX_NODES: usize = 64;
const MAX_CLAIMS: usize = 4096;
const MAX_ACTORS: usize = 4096;

macro_rules! identity {
    ($name:ident) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $name([u8; 16]);

        impl $name {
            pub fn new(bytes: [u8; 16]) -> Result<Self, ConfigError> {
                if bytes == [0; 16] {
                    return Err(ConfigError::InvalidIdentity);
                }
                Ok(Self(bytes))
            }

            pub fn bytes(self) -> [u8; 16] {
                self.0
            }
        }
    };
}

identity!(NodeId);
identity!(PrincipalId);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Epoch(u64);

impl Epoch {
    pub fn new(value: u64) -> Result<Self, ConfigError> {
        if value == 0 {
            return Err(ConfigError::InvalidEpoch);
        }
        Ok(Self(value))
    }

    pub fn get(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Standalone,
    Edge,
    Hub,
    Services,
}

impl Role {
    pub fn accepts_clients(self) -> bool {
        matches!(self, Self::Standalone | Self::Edge)
    }

    pub fn allows_link(self, direction: Direction) -> bool {
        match self {
            Self::Standalone => false,
            Self::Edge | Self::Hub => true,
            Self::Services => direction == Direction::Outbound,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Inbound,
    Outbound,
}

impl Direction {
    fn opposite(self) -> Self {
        match self {
            Self::Inbound => Self::Outbound,
            Self::Outbound => Self::Inbound,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkPolicy {
    Inbound,
    Outbound,
    Both,
}

impl LinkPolicy {
    fn allows(self, direction: Direction) -> bool {
        matches!(
            (self, direction),
            (Self::Both, _)
                | (Self::Inbound, Direction::Inbound)
                | (Self::Outbound, Direction::Outbound)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum TransportKind {
    I2pDestination,
    TlsSpki,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TransportPin {
    kind: TransportKind,
    digest: [u8; 32],
}

impl TransportPin {
    pub fn i2p_destination(digest: [u8; 32]) -> Result<Self, ConfigError> {
        Self::new(TransportKind::I2pDestination, digest)
    }

    pub fn tls_spki(digest: [u8; 32]) -> Result<Self, ConfigError> {
        Self::new(TransportKind::TlsSpki, digest)
    }

    fn new(kind: TransportKind, digest: [u8; 32]) -> Result<Self, ConfigError> {
        if digest == [0; 32] {
            return Err(ConfigError::InvalidPin);
        }
        Ok(Self { kind, digest })
    }
}

impl fmt::Debug for TransportPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportPin")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    pub node: NodeId,
    pub pin: TransportPin,
    pub policy: LinkPolicy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    InvalidIdentity,
    InvalidEpoch,
    InvalidPin,
    Bounds,
    DuplicateNode,
    MissingNode,
    InvalidAuthority,
    InvalidRole,
    DuplicatePeer,
    DuplicatePin,
    InvalidDirection,
}

#[derive(Debug)]
pub struct NetworkConfig {
    local: NodeId,
    authority: NodeId,
    nodes: BTreeMap<NodeId, Role>,
    peers: BTreeMap<NodeId, Peer>,
}

impl NetworkConfig {
    pub fn new(
        local: NodeId,
        authority: NodeId,
        nodes: &[(NodeId, Role)],
        peers: &[Peer],
    ) -> Result<Self, ConfigError> {
        if nodes.is_empty() || nodes.len() > MAX_NODES || peers.len() >= MAX_NODES {
            return Err(ConfigError::Bounds);
        }
        let mut roles = BTreeMap::new();
        for &(id, role) in nodes {
            if roles.insert(id, role).is_some() {
                return Err(ConfigError::DuplicateNode);
            }
        }
        let local_role = *roles.get(&local).ok_or(ConfigError::MissingNode)?;
        let authority_role = *roles.get(&authority).ok_or(ConfigError::MissingNode)?;
        if local_role == Role::Standalone {
            if nodes.len() != 1 || local != authority || !peers.is_empty() {
                return Err(ConfigError::InvalidRole);
            }
        } else if authority_role != Role::Services
            || roles.values().filter(|&&r| r == Role::Services).count() != 1
            || roles.values().any(|&r| r == Role::Standalone)
        {
            return Err(ConfigError::InvalidAuthority);
        }

        let mut configured_peers = BTreeMap::new();
        let mut pins = BTreeSet::new();
        for &peer in peers {
            let remote = *roles.get(&peer.node).ok_or(ConfigError::MissingNode)?;
            if peer.node == local {
                return Err(ConfigError::InvalidRole);
            }
            for direction in [Direction::Inbound, Direction::Outbound] {
                if peer.policy.allows(direction)
                    && (!local_role.allows_link(direction)
                        || !remote.allows_link(direction.opposite()))
                {
                    return Err(ConfigError::InvalidDirection);
                }
            }
            if configured_peers.insert(peer.node, peer).is_some() {
                return Err(ConfigError::DuplicatePeer);
            }
            if !pins.insert(peer.pin) {
                return Err(ConfigError::DuplicatePin);
            }
        }
        Ok(Self {
            local,
            authority,
            nodes: roles,
            peers: configured_peers,
        })
    }

    pub fn local_role(&self) -> Role {
        self.nodes[&self.local]
    }

    pub fn authority(&self) -> NodeId {
        self.authority
    }

    pub fn role(&self, id: NodeId) -> Option<Role> {
        self.nodes.get(&id).copied()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkError {
    UnknownPeer,
    InvalidDirection,
    InvalidPin,
    AlreadyConnected,
    Exhausted,
    StaleLink,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkToken {
    local: NodeId,
    peer: NodeId,
    epoch: Epoch,
    generation: u64,
}

impl LinkToken {
    pub fn peer(self) -> NodeId {
        self.peer
    }
}

pub struct LinkTable {
    config: NetworkConfig,
    epoch: Epoch,
    generation: u64,
    active: BTreeMap<NodeId, LinkToken>,
}

impl LinkTable {
    pub fn new(config: NetworkConfig, epoch: Epoch) -> Self {
        Self {
            config,
            epoch,
            generation: 0,
            active: BTreeMap::new(),
        }
    }

    pub fn connect(
        &mut self,
        peer_id: NodeId,
        direction: Direction,
        observed: TransportPin,
    ) -> Result<LinkToken, LinkError> {
        let peer = self
            .config
            .peers
            .get(&peer_id)
            .ok_or(LinkError::UnknownPeer)?;
        if !peer.policy.allows(direction) {
            return Err(LinkError::InvalidDirection);
        }
        if peer.pin != observed {
            return Err(LinkError::InvalidPin);
        }
        if self.active.contains_key(&peer_id) {
            return Err(LinkError::AlreadyConnected);
        }
        self.generation = self.generation.checked_add(1).ok_or(LinkError::Exhausted)?;
        let token = LinkToken {
            local: self.config.local,
            peer: peer_id,
            epoch: self.epoch,
            generation: self.generation,
        };
        self.active.insert(peer_id, token);
        Ok(token)
    }

    pub fn disconnect(&mut self, token: LinkToken) -> Result<(), LinkError> {
        self.check(token)?;
        self.active.remove(&token.peer);
        Ok(())
    }

    pub fn check(&self, token: LinkToken) -> Result<(), LinkError> {
        if self.active.get(&token.peer) == Some(&token) {
            Ok(())
        } else {
            Err(LinkError::StaleLink)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ResourceKind {
    Nickname,
    Channel,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Resource {
    kind: ResourceKind,
    name: String,
}

impl Resource {
    pub fn nickname(input: &str) -> Result<Self, NameError> {
        if input.is_empty()
            || input.len() > 24
            || !input.as_bytes()[0].is_ascii_alphabetic()
            || !valid_label(input)
        {
            return Err(NameError);
        }
        Ok(Self {
            kind: ResourceKind::Nickname,
            name: input.to_ascii_lowercase(),
        })
    }

    pub fn channel(input: &str) -> Result<Self, NameError> {
        let label = input.strip_prefix('#').ok_or(NameError)?;
        if input.len() > 64 || label.is_empty() || !valid_label(label) {
            return Err(NameError);
        }
        Ok(Self {
            kind: ResourceKind::Channel,
            name: input.to_ascii_lowercase(),
        })
    }

    pub fn kind(&self) -> ResourceKind {
        self.kind
    }

    pub fn canonical(&self) -> &str {
        &self.name
    }
}

fn valid_label(label: &str) -> bool {
    label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NameError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operation {
    Claim(Resource),
    Release(Resource),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mutation {
    pub epoch: Epoch,
    pub origin: NodeId,
    pub principal: PrincipalId,
    pub sequence: u64,
    pub operation: Operation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Path {
    Local,
    Peer(NodeId),
}

pub trait RequestVerifier {
    type Proof: ?Sized;

    fn verify(&self, path: Path, request: &Mutation, proof: &Self::Proof) -> bool;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Local,
    Link(LinkToken),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    claims: usize,
    actors: usize,
}

impl Limits {
    pub fn new(claims: usize, actors: usize) -> Result<Self, ConfigError> {
        if claims == 0 || claims > MAX_CLAIMS || actors == 0 || actors > MAX_ACTORS {
            return Err(ConfigError::Bounds);
        }
        Ok(Self { claims, actors })
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            claims: MAX_CLAIMS,
            actors: MAX_ACTORS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Claimed,
    AlreadyOwned,
    Released,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    InvalidRoute,
    WrongEpoch,
    InvalidSequence,
    Unverified,
    Replay,
    Capacity,
    Owned,
    NotOwner,
}

pub struct Authority<V: RequestVerifier> {
    verifier: V,
    links: LinkTable,
    limits: Limits,
    owners: BTreeMap<Resource, PrincipalId>,
    seen: BTreeMap<(NodeId, PrincipalId), u64>,
    hostserv: Option<hostserv::HostServ>,
}

impl<V: RequestVerifier> Authority<V> {
    pub fn new(
        config: NetworkConfig,
        epoch: Epoch,
        limits: Limits,
        verifier: V,
    ) -> Result<Self, ConfigError> {
        if config.local != config.authority {
            return Err(ConfigError::InvalidAuthority);
        }
        Ok(Self {
            verifier,
            links: LinkTable::new(config, epoch),
            limits,
            owners: BTreeMap::new(),
            seen: BTreeMap::new(),
            hostserv: None,
        })
    }

    pub fn connect_peer(
        &mut self,
        peer: NodeId,
        direction: Direction,
        observed: TransportPin,
    ) -> Result<LinkToken, LinkError> {
        self.links.connect(peer, direction, observed)
    }

    pub fn disconnect_peer(&mut self, token: LinkToken) -> Result<(), LinkError> {
        self.links.disconnect(token)
    }

    pub fn owner(&self, resource: &Resource) -> Option<PrincipalId> {
        self.owners.get(resource).copied()
    }

    pub fn apply(
        &mut self,
        route: Route,
        request: &Mutation,
        proof: &V::Proof,
    ) -> Result<Outcome, Reject> {
        let path = self.authorize_path(route, request.origin)?;
        if request.epoch != self.links.epoch {
            return Err(Reject::WrongEpoch);
        }
        if request.sequence == 0 {
            return Err(Reject::InvalidSequence);
        }
        if !self.verifier.verify(path, request, proof) {
            return Err(Reject::Unverified);
        }

        self.record_sequence(request.origin, request.principal, request.sequence)?;

        match &request.operation {
            Operation::Claim(resource) => match self.owner(resource) {
                Some(owner) if owner == request.principal => Ok(Outcome::AlreadyOwned),
                Some(_) => Err(Reject::Owned),
                None if self.owners.len() >= self.limits.claims => Err(Reject::Capacity),
                None => {
                    self.owners.insert(resource.clone(), request.principal);
                    Ok(Outcome::Claimed)
                }
            },
            Operation::Release(resource) => {
                if self.owner(resource) != Some(request.principal) {
                    return Err(Reject::NotOwner);
                }
                self.owners.remove(resource);
                if let Some(hostserv) = &mut self.hostserv {
                    hostserv.remove_nick(resource);
                }
                Ok(Outcome::Released)
            }
        }
    }

    fn record_sequence(
        &mut self,
        origin: NodeId,
        principal: PrincipalId,
        sequence: u64,
    ) -> Result<(), Reject> {
        let actor = (origin, principal);
        if let Some(previous) = self.seen.get(&actor) {
            if sequence <= *previous {
                return Err(Reject::Replay);
            }
        } else if self.seen.len() >= self.limits.actors {
            return Err(Reject::Capacity);
        }
        self.seen.insert(actor, sequence);
        Ok(())
    }

    fn authorize_path(&self, route: Route, origin: NodeId) -> Result<Path, Reject> {
        let config = &self.links.config;
        match route {
            Route::Local if config.local_role() == Role::Standalone && origin == config.local => {
                Ok(Path::Local)
            }
            Route::Link(token) if config.role(origin) == Some(Role::Edge) => {
                self.links.check(token).map_err(|_| Reject::InvalidRoute)?;
                match config.role(token.peer) {
                    Some(Role::Hub) => Ok(Path::Peer(token.peer)),
                    Some(Role::Edge) if token.peer == origin => Ok(Path::Peer(token.peer)),
                    _ => Err(Reject::InvalidRoute),
                }
            }
            _ => Err(Reject::InvalidRoute),
        }
    }
}
