use ircd_network::{
    Authority, ConfigError, Direction, Epoch, Limits, LinkError, LinkPolicy, LinkTable, Mutation,
    NetworkConfig, NodeId, Operation, Outcome, Path, Peer, PrincipalId, Reject, RequestVerifier,
    Resource, Role, Route, TransportPin,
};

fn node(id: u8) -> NodeId {
    NodeId::new([id; 16]).unwrap()
}

fn principal(id: u8) -> PrincipalId {
    PrincipalId::new([id; 16]).unwrap()
}

fn epoch(value: u64) -> Epoch {
    Epoch::new(value).unwrap()
}

fn pin(id: u8) -> TransportPin {
    TransportPin::i2p_destination([id; 32]).unwrap()
}

fn roles() -> [(NodeId, Role); 5] {
    [
        (node(1), Role::Services),
        (node(2), Role::Hub),
        (node(3), Role::Hub),
        (node(4), Role::Edge),
        (node(5), Role::Edge),
    ]
}

fn peers() -> [Peer; 3] {
    [
        Peer {
            node: node(2),
            pin: pin(2),
            policy: LinkPolicy::Outbound,
        },
        Peer {
            node: node(3),
            pin: pin(3),
            policy: LinkPolicy::Outbound,
        },
        Peer {
            node: node(4),
            pin: pin(4),
            policy: LinkPolicy::Outbound,
        },
    ]
}

fn service(limits: Limits) -> Authority<FixtureVerifier> {
    let config = NetworkConfig::new(node(1), node(1), &roles(), &peers()).unwrap();
    Authority::new(config, epoch(7), limits, FixtureVerifier).unwrap()
}

struct FixtureVerifier;

impl RequestVerifier for FixtureVerifier {
    type Proof = (Path, Mutation);

    fn verify(&self, path: Path, request: &Mutation, proof: &Self::Proof) -> bool {
        path == proof.0 && request == &proof.1
    }
}

fn request(origin: u8, user: u8, sequence: u64, operation: Operation) -> Mutation {
    Mutation {
        epoch: epoch(7),
        origin: node(origin),
        principal: principal(user),
        sequence,
        operation,
    }
}

fn apply(
    service: &mut Authority<FixtureVerifier>,
    route: Route,
    path: Path,
    request: &Mutation,
) -> Result<Outcome, Reject> {
    service.apply(route, request, &(path, request.clone()))
}

#[test]
fn roles_and_config_refuse_ambiguous_authority_or_listeners() {
    assert!(Role::Standalone.accepts_clients());
    assert!(Role::Edge.accepts_clients());
    assert!(!Role::Hub.accepts_clients());
    assert!(!Role::Services.accepts_clients());
    assert!(!Role::Services.allows_link(Direction::Inbound));
    assert!(Role::Services.allows_link(Direction::Outbound));
    assert!(!Role::Standalone.allows_link(Direction::Outbound));
    assert!(NodeId::new([0; 16]).is_err());
    assert!(PrincipalId::new([0; 16]).is_err());
    assert!(Epoch::new(0).is_err());
    assert!(TransportPin::i2p_destination([0; 32]).is_err());

    let mut invalid = peers();
    invalid[0].policy = LinkPolicy::Both;
    assert_eq!(
        NetworkConfig::new(node(1), node(1), &roles(), &invalid).unwrap_err(),
        ConfigError::InvalidDirection
    );
    invalid = peers();
    invalid[1].pin = invalid[0].pin;
    assert_eq!(
        NetworkConfig::new(node(1), node(1), &roles(), &invalid).unwrap_err(),
        ConfigError::DuplicatePin
    );
    let mut duplicate_service = roles();
    duplicate_service[3].1 = Role::Services;
    assert_eq!(
        NetworkConfig::new(node(1), node(1), &duplicate_service, &peers()).unwrap_err(),
        ConfigError::InvalidAuthority
    );
}

#[test]
fn link_tokens_are_bound_to_peer_transport_direction_and_generation() {
    let config = NetworkConfig::new(node(1), node(1), &roles(), &peers()).unwrap();
    let mut links = LinkTable::new(config, epoch(7));
    assert_eq!(
        links.connect(node(2), Direction::Inbound, pin(2)),
        Err(LinkError::InvalidDirection)
    );
    assert_eq!(
        links.connect(node(2), Direction::Outbound, pin(3)),
        Err(LinkError::InvalidPin)
    );
    assert_eq!(
        links.connect(
            node(2),
            Direction::Outbound,
            TransportPin::tls_spki([2; 32]).unwrap()
        ),
        Err(LinkError::InvalidPin)
    );
    assert_eq!(
        links.connect(node(5), Direction::Outbound, pin(5)),
        Err(LinkError::UnknownPeer)
    );
    let old = links.connect(node(2), Direction::Outbound, pin(2)).unwrap();
    assert_eq!(
        links.connect(node(2), Direction::Outbound, pin(2)),
        Err(LinkError::AlreadyConnected)
    );
    links.disconnect(old).unwrap();
    let new = links.connect(node(2), Direction::Outbound, pin(2)).unwrap();
    assert_eq!(links.disconnect(old), Err(LinkError::StaleLink));
    assert_eq!(links.check(new), Ok(()));
}

#[test]
fn alternate_hub_keeps_authoritative_ownership_after_link_outages() {
    let mut service = service(Limits::default());
    let a = service
        .connect_peer(node(2), Direction::Outbound, pin(2))
        .unwrap();
    let b = service
        .connect_peer(node(3), Direction::Outbound, pin(3))
        .unwrap();
    let direct = service
        .connect_peer(node(4), Direction::Outbound, pin(4))
        .unwrap();
    let nick = Resource::nickname("Alice").unwrap();
    let channel = Resource::channel("#Room").unwrap();
    let first = request(4, 8, 1, Operation::Claim(nick.clone()));
    assert_eq!(
        apply(
            &mut service,
            Route::Link(direct),
            Path::Peer(node(4)),
            &first
        ),
        Ok(Outcome::Claimed)
    );
    service.disconnect_peer(direct).unwrap();
    let next = request(4, 8, 2, Operation::Claim(channel.clone()));
    assert_eq!(
        apply(
            &mut service,
            Route::Link(direct),
            Path::Peer(node(4)),
            &next
        ),
        Err(Reject::InvalidRoute)
    );
    assert_eq!(service.owner(&nick), Some(principal(8)));
    assert_eq!(
        apply(&mut service, Route::Link(a), Path::Peer(node(2)), &next),
        Ok(Outcome::Claimed)
    );
    service.disconnect_peer(a).unwrap();
    let same = request(4, 8, 3, Operation::Claim(channel.clone()));
    assert_eq!(
        apply(&mut service, Route::Link(a), Path::Peer(node(2)), &same),
        Err(Reject::InvalidRoute)
    );
    assert_eq!(
        apply(&mut service, Route::Link(b), Path::Peer(node(3)), &same),
        Ok(Outcome::AlreadyOwned)
    );

    let conflict = request(
        5,
        9,
        1,
        Operation::Claim(Resource::nickname("ALICE").unwrap()),
    );
    assert_eq!(
        apply(&mut service, Route::Link(b), Path::Peer(node(3)), &conflict),
        Err(Reject::Owned)
    );
    service.disconnect_peer(b).unwrap();
    assert_eq!(service.owner(&nick), Some(principal(8)));
    assert_eq!(service.owner(&channel), Some(principal(8)));
}

#[test]
fn edge_cannot_construct_authority_or_claim_origin_of_another_edge() {
    let config = NetworkConfig::new(node(4), node(1), &roles(), &[]).unwrap();
    assert!(matches!(
        Authority::new(config, epoch(7), Limits::default(), FixtureVerifier),
        Err(ConfigError::InvalidAuthority)
    ));
    let mut service = service(Limits::default());
    let edge = service
        .connect_peer(node(4), Direction::Outbound, pin(4))
        .unwrap();
    let nick = Resource::nickname("alice").unwrap();
    let spoof = request(5, 8, 1, Operation::Claim(nick.clone()));
    assert_eq!(
        apply(&mut service, Route::Link(edge), Path::Peer(node(4)), &spoof),
        Err(Reject::InvalidRoute)
    );
    assert_eq!(
        apply(&mut service, Route::Local, Path::Local, &spoof),
        Err(Reject::InvalidRoute)
    );
    assert_eq!(service.owner(&nick), None);
}

#[test]
fn hub_relay_requires_independent_verifier_and_bound_payload() {
    let mut service = service(Limits::default());
    let hub = service
        .connect_peer(node(2), Direction::Outbound, pin(2))
        .unwrap();
    let nick = Resource::nickname("alice").unwrap();
    let original = request(4, 8, 1, Operation::Claim(nick.clone()));
    let proof = (Path::Peer(node(2)), original.clone());
    let mut tampered = original.clone();
    tampered.principal = principal(9);
    assert_eq!(
        service.apply(Route::Link(hub), &tampered, &proof),
        Err(Reject::Unverified)
    );
    tampered = original.clone();
    tampered.operation = Operation::Release(nick.clone());
    assert_eq!(
        service.apply(Route::Link(hub), &tampered, &proof),
        Err(Reject::Unverified)
    );
    assert_eq!(service.owner(&nick), None);
    assert_eq!(
        service.apply(Route::Link(hub), &original, &proof),
        Ok(Outcome::Claimed)
    );
}

#[test]
fn replay_watermark_survives_path_change_and_business_rejection() {
    let mut service = service(Limits::new(1, 3).unwrap());
    let a = service
        .connect_peer(node(2), Direction::Outbound, pin(2))
        .unwrap();
    let b = service
        .connect_peer(node(3), Direction::Outbound, pin(3))
        .unwrap();
    let nick = Resource::nickname("alice").unwrap();
    let claim = request(4, 8, 1, Operation::Claim(nick.clone()));
    assert_eq!(
        apply(&mut service, Route::Link(a), Path::Peer(node(2)), &claim),
        Ok(Outcome::Claimed)
    );
    assert_eq!(
        apply(&mut service, Route::Link(b), Path::Peer(node(3)), &claim),
        Err(Reject::Replay)
    );
    let mut wrong = request(4, 8, 2, Operation::Release(nick.clone()));
    wrong.epoch = epoch(6);
    assert_eq!(
        apply(&mut service, Route::Link(b), Path::Peer(node(3)), &wrong),
        Err(Reject::WrongEpoch)
    );
    wrong.epoch = epoch(7);
    wrong.sequence = 0;
    assert_eq!(
        apply(&mut service, Route::Link(b), Path::Peer(node(3)), &wrong),
        Err(Reject::InvalidSequence)
    );

    let unauthorized = request(5, 9, 1, Operation::Release(nick.clone()));
    assert_eq!(
        apply(
            &mut service,
            Route::Link(b),
            Path::Peer(node(3)),
            &unauthorized
        ),
        Err(Reject::NotOwner)
    );
    let release = request(4, 8, 2, Operation::Release(nick.clone()));
    assert_eq!(
        apply(&mut service, Route::Link(b), Path::Peer(node(3)), &release),
        Ok(Outcome::Released)
    );
    let expired = request(5, 9, 1, Operation::Claim(nick.clone()));
    assert_eq!(
        apply(&mut service, Route::Link(b), Path::Peer(node(3)), &expired),
        Err(Reject::Replay)
    );
    assert_eq!(service.owner(&nick), None);
}

#[test]
fn capacity_refuses_new_state_without_evicting_authority_or_replay_history() {
    let mut service = service(Limits::new(1, 1).unwrap());
    let hub = service
        .connect_peer(node(2), Direction::Outbound, pin(2))
        .unwrap();
    let origin = Route::Link(hub);
    let path = Path::Peer(node(2));
    let nick = Resource::nickname("alice").unwrap();
    let channel = Resource::channel("#other").unwrap();
    let first = request(4, 8, 1, Operation::Claim(nick.clone()));
    let full = request(4, 8, 2, Operation::Claim(channel.clone()));
    let unknown = request(5, 9, 1, Operation::Claim(channel.clone()));
    assert_eq!(
        apply(&mut service, origin, path, &first),
        Ok(Outcome::Claimed)
    );
    assert_eq!(
        apply(&mut service, origin, path, &full),
        Err(Reject::Capacity)
    );
    assert_eq!(
        apply(&mut service, origin, path, &unknown),
        Err(Reject::Capacity)
    );
    assert_eq!(service.owner(&nick), Some(principal(8)));
    assert_eq!(service.owner(&channel), None);
    assert_eq!(
        apply(&mut service, origin, path, &full),
        Err(Reject::Replay)
    );
    assert_eq!(
        apply(&mut service, origin, path, &first),
        Err(Reject::Replay)
    );
}

#[test]
fn standalone_authority_uses_same_validation_without_links() {
    let config = NetworkConfig::new(node(1), node(1), &[(node(1), Role::Standalone)], &[]).unwrap();
    let mut authority =
        Authority::new(config, epoch(7), Limits::default(), FixtureVerifier).unwrap();
    let nick = Resource::nickname("Alice").unwrap();
    assert_eq!(nick.canonical(), "alice");
    assert!(Resource::nickname("alice[").is_err());
    assert!(Resource::channel("#").is_err());
    assert!(Resource::channel("room").is_err());
    let claim = request(1, 8, 1, Operation::Claim(nick.clone()));
    assert_eq!(
        apply(&mut authority, Route::Local, Path::Local, &claim),
        Ok(Outcome::Claimed)
    );
    assert_eq!(authority.owner(&nick), Some(principal(8)));
}
