use ircd_network::hostserv::{
    DestinationId, HostLimits, HostOperation, HostOutcome, HostPresentation, HostReject,
    HostRequest, HostRequestVerifier, Vhost,
};
use ircd_network::{
    Authority, ConfigError, Direction, Epoch, Limits, LinkPolicy, Mutation, NetworkConfig, NodeId,
    Operation, Path, Peer, PrincipalId, Reject, RequestVerifier, Resource, Role, Route,
    TransportPin,
};

fn node(id: u8) -> NodeId {
    NodeId::new([id; 16]).unwrap()
}

fn principal(id: u8) -> PrincipalId {
    PrincipalId::new([id; 16]).unwrap()
}

fn destination(id: u8) -> DestinationId {
    DestinationId::new([id; 32]).unwrap()
}

fn pin(id: u8) -> TransportPin {
    TransportPin::i2p_destination([id; 32]).unwrap()
}

fn epoch(value: u64) -> Epoch {
    Epoch::new(value).unwrap()
}

fn nick(name: &str) -> Resource {
    Resource::nickname(name).unwrap()
}

fn host(name: &str) -> Vhost {
    Vhost::new(name).unwrap()
}

struct FixtureVerifier;

impl RequestVerifier for FixtureVerifier {
    type Proof = (Path, Mutation);

    fn verify(&self, path: Path, request: &Mutation, proof: &Self::Proof) -> bool {
        path == proof.0 && request == &proof.1
    }
}

impl HostRequestVerifier for FixtureVerifier {
    type AccountProof = (Path, HostRequest);
    type DestinationProof = (Path, HostRequest);
    type PresentationProof = (Path, HostPresentation);

    fn verify_account(
        &self,
        path: Path,
        request: &HostRequest,
        proof: &Self::AccountProof,
    ) -> bool {
        path == proof.0 && request == &proof.1
    }

    fn verify_destination(
        &self,
        path: Path,
        request: &HostRequest,
        proof: &Self::DestinationProof,
    ) -> bool {
        path == proof.0 && request == &proof.1
    }

    fn verify_presentation(
        &self,
        path: Path,
        request: &HostPresentation,
        proof: &Self::PresentationProof,
    ) -> bool {
        path == proof.0 && request == &proof.1
    }
}

fn presentation<'a>(
    authority: &'a Authority<FixtureVerifier>,
    nick: &Resource,
    principal: PrincipalId,
    destination: DestinationId,
) -> Option<&'a Vhost> {
    let request = HostPresentation {
        epoch: epoch(7),
        origin: node(1),
        principal,
        destination,
        nick: nick.clone(),
    };
    authority.presentation_vhost(Route::Local, &request, &(Path::Local, request.clone()))
}

fn standalone() -> NetworkConfig {
    NetworkConfig::new(node(1), node(1), &[(node(1), Role::Standalone)], &[]).unwrap()
}

fn local(limits: HostLimits) -> Authority<FixtureVerifier> {
    Authority::new_with_hostserv(
        standalone(),
        epoch(7),
        Limits::default(),
        limits,
        FixtureVerifier,
    )
    .unwrap()
}

fn request(user: u8, dest: u8, sequence: u64, operation: HostOperation) -> HostRequest {
    HostRequest {
        epoch: epoch(7),
        origin: node(1),
        principal: principal(user),
        sequence,
        destination: destination(dest),
        operation,
    }
}

fn apply(
    authority: &mut Authority<FixtureVerifier>,
    request: &HostRequest,
) -> Result<HostOutcome, HostReject> {
    let proof = (Path::Local, request.clone());
    authority.apply_hostserv(Route::Local, request, &proof, &proof)
}

fn mutate(
    authority: &mut Authority<FixtureVerifier>,
    user: u8,
    sequence: u64,
    operation: Operation,
) -> Result<ircd_network::Outcome, Reject> {
    let request = Mutation {
        epoch: epoch(7),
        origin: node(1),
        principal: principal(user),
        sequence,
        operation,
    };
    authority.apply(Route::Local, &request, &(Path::Local, request.clone()))
}

#[test]
fn default_opt_out_and_safe_public_names() {
    let mut disabled =
        Authority::new(standalone(), epoch(7), Limits::default(), FixtureVerifier).unwrap();
    let req = request(1, 2, 1, HostOperation::Register(host("Example.VHOST")));
    assert_eq!(apply(&mut disabled, &req), Err(HostReject::Unavailable));
    assert_eq!(host("Example.VHOST").as_str(), "example.vhost");
    for invalid in [
        "",
        "a..b",
        ".x",
        "x.",
        "-a",
        "a-",
        "a b",
        "a\r\n",
        "a:b",
        "a_b",
        "é",
        "test.B32.I2P",
        &"a".repeat(64),
    ] {
        assert!(Vhost::new(invalid).is_err());
    }
    assert!(DestinationId::new([0; 32]).is_err());
    assert!(HostLimits::new(0, 5, 10, 10).is_err());
    assert!(HostLimits::new(10, 65, 10, 10).is_err());
    assert!(HostLimits::new(10, 5, 4097, 10).is_err());
    assert_eq!(
        format!("{:?}", destination(99)),
        "DestinationId([redacted])"
    );
    assert_eq!(format!("{req:?}"), "HostRequest { .. }");
}

#[test]
fn enrollment_requires_both_independent_proofs_and_bound_payload() {
    let mut authority = local(HostLimits::default());
    let req = request(1, 2, 1, HostOperation::Register(host("alpha")));
    let proof = (Path::Local, req.clone());
    let wrong_account = (Path::Local, request(3, 2, 1, req.operation.clone()));
    let wrong_dest = (Path::Local, request(1, 4, 1, req.operation.clone()));
    let wrong_operation = (
        Path::Local,
        request(1, 2, 1, HostOperation::Register(host("other"))),
    );
    for (account, dest) in [
        (&wrong_account, &proof),
        (&proof, &wrong_dest),
        (&proof, &wrong_operation),
    ] {
        assert_eq!(
            authority.apply_hostserv(Route::Local, &req, account, dest),
            Err(HostReject::Authority(Reject::Unverified))
        );
    }
    assert_eq!(apply(&mut authority, &req), Ok(HostOutcome::Registered));
    assert_eq!(
        apply(&mut authority, &req),
        Err(HostReject::Authority(Reject::Replay))
    );
    let conflict = request(3, 2, 1, HostOperation::Register(host("ALPHA")));
    assert_eq!(apply(&mut authority, &conflict), Err(HostReject::Conflict));
    let conflict = request(1, 4, 2, HostOperation::Register(host("alpha")));
    assert_eq!(apply(&mut authority, &conflict), Err(HostReject::Conflict));
    let repeat = request(1, 2, 3, HostOperation::Register(host("alpha")));
    assert_eq!(
        apply(&mut authority, &repeat),
        Ok(HostOutcome::AlreadyRegistered)
    );
}

#[test]
fn default_destination_limit_shared_across_accounts_is_atomic() {
    let mut authority = local(HostLimits::default());
    for i in 1..=10 {
        let req = request(1, 2, i, HostOperation::Register(host(&format!("h{i}"))));
        assert_eq!(apply(&mut authority, &req), Ok(HostOutcome::Registered));
    }
    let overflow = request(3, 2, 1, HostOperation::Register(host("extra")));
    assert_eq!(apply(&mut authority, &overflow), Err(HostReject::Quota));
    let independent = request(3, 4, 2, HostOperation::Register(host("extra")));
    assert_eq!(
        apply(&mut authority, &independent),
        Ok(HostOutcome::Registered)
    );
    let remove = request(1, 2, 11, HostOperation::Unregister(host("h1")));
    assert_eq!(
        apply(&mut authority, &remove),
        Ok(HostOutcome::Unregistered)
    );
    let reclaimed = request(3, 2, 3, HostOperation::Register(host("h1")));
    assert_eq!(
        apply(&mut authority, &reclaimed),
        Ok(HostOutcome::Registered)
    );
    let overflow = request(1, 2, 12, HostOperation::Register(host("new")));
    assert_eq!(apply(&mut authority, &overflow), Err(HostReject::Quota));
}

#[test]
fn five_owned_nicks_and_public_presentation_require_current_binding() {
    let mut authority = local(HostLimits::default());
    let registered = host("shared.example");
    assert_eq!(
        apply(
            &mut authority,
            &request(1, 2, 1, HostOperation::Register(registered.clone()))
        ),
        Ok(HostOutcome::Registered)
    );
    for i in 0..6 {
        let name = nick(&format!("nick{i}"));
        mutate(&mut authority, 1, 2 + i * 2, Operation::Claim(name.clone())).unwrap();
        let attach = request(
            1,
            2,
            3 + i * 2,
            HostOperation::Attach {
                host: registered.clone(),
                nick: name.clone(),
            },
        );
        let expected = if i < 5 {
            Ok(HostOutcome::Attached)
        } else {
            Err(HostReject::Quota)
        };
        assert_eq!(apply(&mut authority, &attach), expected);
        assert_eq!(
            presentation(&authority, &name, principal(1), destination(2)),
            if i < 5 { Some(&registered) } else { None }
        );
        assert_eq!(
            presentation(&authority, &name, principal(3), destination(2)),
            None
        );
        assert_eq!(
            presentation(&authority, &name, principal(1), destination(4)),
            None
        );
    }
    let view = HostPresentation {
        epoch: epoch(7),
        origin: node(1),
        principal: principal(1),
        destination: destination(2),
        nick: nick("nick0"),
    };
    let mut forged = view.clone();
    forged.destination = destination(4);
    assert_eq!(
        authority.presentation_vhost(Route::Local, &view, &(Path::Local, forged)),
        None
    );
    assert_eq!(format!("{view:?}"), "HostPresentation { .. }");
    let remove = request(1, 2, 14, HostOperation::Unregister(registered.clone()));
    assert_eq!(
        apply(&mut authority, &remove),
        Err(HostReject::AttachedNicks)
    );
    let duplicate = request(
        1,
        2,
        15,
        HostOperation::Attach {
            host: registered.clone(),
            nick: nick("NICK0"),
        },
    );
    assert_eq!(
        apply(&mut authority, &duplicate),
        Ok(HostOutcome::AlreadyAttached)
    );
    let detach = request(
        1,
        2,
        16,
        HostOperation::Detach {
            host: registered.clone(),
            nick: nick("nick0"),
        },
    );
    assert_eq!(apply(&mut authority, &detach), Ok(HostOutcome::Detached));
    assert_eq!(
        presentation(&authority, &nick("nick0"), principal(1), destination(2)),
        None
    );
    let attach = request(
        1,
        2,
        17,
        HostOperation::Attach {
            host: registered.clone(),
            nick: nick("nick5"),
        },
    );
    assert_eq!(apply(&mut authority, &attach), Ok(HostOutcome::Attached));
}

#[test]
fn nickname_release_reclaim_does_not_restore_previous_mapping() {
    let mut authority = local(HostLimits::new(10, 1, 2, 1).unwrap());
    let registered = host("owner.example");
    let name = nick("nick");
    mutate(&mut authority, 1, 1, Operation::Claim(name.clone())).unwrap();
    assert_eq!(
        apply(
            &mut authority,
            &request(1, 2, 2, HostOperation::Register(registered.clone()))
        ),
        Ok(HostOutcome::Registered)
    );
    assert_eq!(
        apply(
            &mut authority,
            &request(
                1,
                2,
                3,
                HostOperation::Attach {
                    host: registered.clone(),
                    nick: name.clone(),
                }
            )
        ),
        Ok(HostOutcome::Attached)
    );
    mutate(&mut authority, 1, 4, Operation::Release(name.clone())).unwrap();
    mutate(&mut authority, 3, 1, Operation::Claim(name.clone())).unwrap();
    assert_eq!(
        presentation(&authority, &name, principal(3), destination(2)),
        None
    );
    assert_eq!(
        presentation(&authority, &name, principal(1), destination(2)),
        None
    );
    let steal = request(
        3,
        2,
        2,
        HostOperation::Attach {
            host: registered.clone(),
            nick: name.clone(),
        },
    );
    assert_eq!(
        apply(&mut authority, &steal),
        Err(HostReject::NotAuthorized)
    );
    let other = nick("other");
    mutate(&mut authority, 1, 5, Operation::Claim(other.clone())).unwrap();
    let reuse = request(
        1,
        2,
        6,
        HostOperation::Attach {
            host: registered,
            nick: other,
        },
    );
    assert_eq!(apply(&mut authority, &reuse), Ok(HostOutcome::Attached));
}

#[test]
fn global_caps_and_conflicts_do_not_evict_other_assignments() {
    let mut authority = local(HostLimits::new(10, 5, 2, 1).unwrap());
    let a = host("a");
    let b = host("b");
    let n = nick("nick");
    let other = nick("other");
    for (sequence, op) in [
        (1, HostOperation::Register(a.clone())),
        (2, HostOperation::Register(b.clone())),
    ] {
        assert_eq!(
            apply(&mut authority, &request(1, 2, sequence, op)),
            Ok(HostOutcome::Registered)
        );
    }
    assert_eq!(
        apply(
            &mut authority,
            &request(3, 4, 1, HostOperation::Register(host("c")))
        ),
        Err(HostReject::Quota)
    );
    mutate(&mut authority, 1, 3, Operation::Claim(n.clone())).unwrap();
    mutate(&mut authority, 1, 4, Operation::Claim(other.clone())).unwrap();
    assert_eq!(
        apply(
            &mut authority,
            &request(
                1,
                2,
                5,
                HostOperation::Attach {
                    host: a.clone(),
                    nick: n.clone()
                }
            )
        ),
        Ok(HostOutcome::Attached)
    );
    assert_eq!(
        apply(
            &mut authority,
            &request(
                1,
                2,
                6,
                HostOperation::Attach {
                    host: b.clone(),
                    nick: n.clone()
                }
            )
        ),
        Err(HostReject::Conflict)
    );
    assert_eq!(
        apply(
            &mut authority,
            &request(
                1,
                2,
                7,
                HostOperation::Attach {
                    host: b,
                    nick: other
                }
            )
        ),
        Err(HostReject::Quota)
    );
    assert_eq!(
        presentation(&authority, &n, principal(1), destination(2)),
        Some(&a)
    );
    assert_eq!(
        apply(
            &mut authority,
            &request(
                1,
                2,
                8,
                HostOperation::Attach {
                    host: a,
                    nick: Resource::channel("#room").unwrap(),
                }
            )
        ),
        Err(HostReject::InvalidNick)
    );
}

#[test]
fn partition_and_alternate_hub_preserve_host_ownership_and_shared_replay() {
    let roles = [
        (node(1), Role::Services),
        (node(2), Role::Hub),
        (node(3), Role::Hub),
        (node(4), Role::Edge),
    ];
    let peers = [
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
    ];
    let cfg = NetworkConfig::new(node(1), node(1), &roles, &peers).unwrap();
    let mut authority = Authority::new_with_hostserv(
        cfg,
        epoch(7),
        Limits::default(),
        HostLimits::default(),
        FixtureVerifier,
    )
    .unwrap();
    let edge = NetworkConfig::new(node(4), node(1), &roles, &[]).unwrap();
    assert!(matches!(
        Authority::new_with_hostserv(
            edge,
            epoch(7),
            Limits::default(),
            HostLimits::default(),
            FixtureVerifier
        ),
        Err(ConfigError::InvalidAuthority)
    ));
    let link_a = authority
        .connect_peer(node(2), Direction::Outbound, pin(2))
        .unwrap();
    let link_b = authority
        .connect_peer(node(3), Direction::Outbound, pin(3))
        .unwrap();
    let mut req = request(1, 2, 1, HostOperation::Register(host("stable")));
    req.origin = node(4);
    let proof_a = (Path::Peer(node(2)), req.clone());
    assert_eq!(
        authority.apply_hostserv(Route::Link(link_a), &req, &proof_a, &proof_a),
        Ok(HostOutcome::Registered)
    );
    authority.disconnect_peer(link_a).unwrap();
    let proof_b = (Path::Peer(node(3)), req.clone());
    assert_eq!(
        authority.apply_hostserv(Route::Link(link_b), &req, &proof_b, &proof_b),
        Err(HostReject::Authority(Reject::Replay))
    );
    let same_sequence = Mutation {
        epoch: epoch(7),
        origin: node(4),
        principal: principal(1),
        sequence: 1,
        operation: Operation::Claim(nick("nick")),
    };
    assert_eq!(
        authority.apply(
            Route::Link(link_b),
            &same_sequence,
            &(Path::Peer(node(3)), same_sequence.clone())
        ),
        Err(Reject::Replay)
    );
    req.sequence = 2;
    req.epoch = epoch(6);
    let stale = (Path::Peer(node(3)), req.clone());
    assert_eq!(
        authority.apply_hostserv(Route::Link(link_b), &req, &stale, &stale),
        Err(HostReject::Authority(Reject::WrongEpoch))
    );
    req.epoch = epoch(7);
    req.operation = HostOperation::Unregister(host("stable"));
    let proof_b = (Path::Peer(node(3)), req.clone());
    authority.disconnect_peer(link_b).unwrap();
    assert_eq!(
        authority.apply_hostserv(Route::Link(link_b), &req, &proof_b, &proof_b),
        Err(HostReject::Authority(Reject::InvalidRoute))
    );
    let reconnected = authority
        .connect_peer(node(2), Direction::Outbound, pin(2))
        .unwrap();
    req.operation = HostOperation::Register(host("stable"));
    let proof_a = (Path::Peer(node(2)), req.clone());
    assert_eq!(
        authority.apply_hostserv(Route::Link(reconnected), &req, &proof_a, &proof_a),
        Ok(HostOutcome::AlreadyRegistered)
    );
}
