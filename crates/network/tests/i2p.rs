use std::io::{self, Cursor, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use base64ct::{Base64, Encoding};
use ircd_network::i2p::{I2pDestination, StreamError, TrustedRouterStream};
use ircd_network::{
    Epoch, LinkError, LinkPolicy, LinkTable, NetworkConfig, NodeId, Peer, Role, TransportPin,
};

fn node(byte: u8) -> NodeId {
    NodeId::new([byte; 16]).unwrap()
}

fn encoded(bytes: &[u8]) -> String {
    Base64::encode_string(bytes)
        .replace('+', "-")
        .replace('/', "~")
}

fn destination(byte: u8) -> I2pDestination {
    let mut raw = vec![byte; 384];
    raw.extend([0, 0, 0]);
    I2pDestination::parse(&encoded(&raw)).unwrap()
}

fn table(local: Role, pin: TransportPin, policy: LinkPolicy) -> LinkTable {
    let (local_id, remote_id) = if local == Role::Services {
        (node(3), node(1))
    } else {
        (node(1), node(2))
    };
    let config = NetworkConfig::new(
        local_id,
        node(3),
        &[
            (node(1), Role::Hub),
            (node(2), Role::Edge),
            (node(3), Role::Services),
        ],
        &[Peer {
            node: remote_id,
            pin,
            policy,
        }],
    )
    .unwrap();
    LinkTable::new(config, Epoch::new(1).unwrap())
}

struct Duplex {
    read: Cursor<Vec<u8>>,
    written: Arc<Mutex<Vec<u8>>>,
    chunk: usize,
}

impl Read for Duplex {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let length = output.len().min(self.chunk);
        self.read.read(&mut output[..length])
    }
}

impl Write for Duplex {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.written.lock().unwrap().extend(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn duplex(input: String, chunk: usize) -> (Duplex, Arc<Mutex<Vec<u8>>>) {
    let written = Arc::new(Mutex::new(Vec::new()));
    (
        Duplex {
            read: Cursor::new(input.into_bytes()),
            written: written.clone(),
            chunk,
        },
        written,
    )
}

const STATUS: &str = "STREAM STATUS RESULT=OK\n";

#[test]
fn canonical_full_destination_hash_and_bounds() {
    let dest = destination(255);
    assert!(dest.as_router_target().contains('~'));
    assert_eq!(
        dest.pin(),
        TransportPin::i2p_destination([
            0xad, 0xae, 0x2d, 0x87, 0xd2, 0xb5, 0x27, 0x21, 0x8b, 0xe3, 0x15, 0x68, 0x8a, 0xf5,
            0xd3, 0x63, 0xa3, 0xf0, 0xf7, 0x2b, 0x57, 0xd1, 0x03, 0x27, 0x45, 0x32, 0xd7, 0x88,
            0x9a, 0xfe, 0x62, 0x67,
        ])
        .unwrap()
    );
    assert!(!format!("{dest:?}").contains(dest.as_router_target()));
    let mut raw = vec![0u8; 387];
    raw[384] = 5;
    raw[386] = 1;
    raw.push(9);
    let padded = encoded(&raw);
    assert!(padded.ends_with("=="));
    assert!(I2pDestination::parse(&padded).is_ok());
    for invalid in [
        "localhost".to_owned(),
        "example.i2p".to_owned(),
        "a".repeat(52) + ".b32.i2p",
        "127.0.0.1".to_owned(),
        dest.as_router_target().replace('~', "/"),
        format!("{}=", dest.as_router_target()),
        padded.trim_end_matches('=').to_owned(),
        encoded(&raw[..387]),
        encoded(&[0; 386]),
        "A".repeat(16 * 1024 + 1),
    ] {
        assert_eq!(
            I2pDestination::parse(&invalid),
            Err(StreamError::InvalidDestination)
        );
    }
}

#[test]
fn stock_and_private_dialects_preserve_split_and_coalesced_payload() {
    let dest = destination(1);
    for chunk in [1, 3, 8192] {
        for private in [false, true] {
            let preface = if private {
                format!("DESTINATION={}\n", dest.as_router_target())
            } else {
                format!("{} FROM_PORT=0 TO_PORT=65535\r\n", dest.as_router_target())
            };
            let (stream, written) = duplex(format!("{STATUS}{preface}PING :wire\r\n"), chunk);
            let router = if private {
                TrustedRouterStream::from_trusted_private_apphost(stream)
            } else {
                TrustedRouterStream::from_trusted_stock_sam(stream)
            };
            let mut links = table(Role::Hub, dest.pin(), LinkPolicy::Both);
            let mut link = links.accept_i2p(router).unwrap();
            assert_eq!(link.token().peer(), node(2));
            let mut payload = String::new();
            link.read_to_string(&mut payload).unwrap();
            assert_eq!(payload, "PING :wire\r\n");
            link.write_all(b"PONG :wire\r\n").unwrap();
            link.flush().unwrap();
            assert_eq!(&*written.lock().unwrap(), b"PONG :wire\r\n");
            links.disconnect(link.token()).unwrap();
        }
    }
}

#[test]
fn stock_bare_destination_and_reconnect() {
    let dest = destination(2);
    let mut links = table(Role::Hub, dest.pin(), LinkPolicy::Both);
    let make = || {
        let (stream, _) = duplex(format!("{STATUS}{}\n", dest.as_router_target()), 8192);
        TrustedRouterStream::from_trusted_stock_sam(stream)
    };
    let first = links.accept_i2p(make()).unwrap();
    assert_eq!(
        links.accept_i2p(make()).err(),
        Some(StreamError::Link(LinkError::AlreadyConnected))
    );
    links.disconnect(first.token()).unwrap();
    let second = links.accept_i2p(make()).unwrap();
    assert_ne!(first.token(), second.token());
    assert_eq!(links.check(first.token()), Err(LinkError::StaleLink));
}

#[test]
fn errors_and_dialect_confusion_never_allocate_a_link() {
    let dest = destination(3);
    let d = dest.as_router_target();
    let mut links = table(Role::Hub, dest.pin(), LinkPolicy::Both);
    for (private, input) in [
        (false, format!("{STATUS}DESTINATION={d}\n")),
        (true, format!("{STATUS}{d}\n")),
        (false, format!("{STATUS}{d} FROM_PORT=65536\n")),
        (false, format!("{STATUS}{d} TO_PORT=2 TO_PORT=3\n")),
        (false, format!("{STATUS}{d} PORT=2\n")),
        (false, format!("{STATUS}{d} FROM_PORT=+1\n")),
        (false, format!("{STATUS}{d}\0\n")),
        (false, format!("{STATUS}{d}")),
        (false, format!("{STATUS}{}\n", "A".repeat(16 * 1024 + 1))),
        (
            false,
            format!("STREAM STATUS RESULT=I2P_ERROR MESSAGE=private\n{d}\n"),
        ),
        (
            false,
            format!("STREAM STATUS RESULT=OK RESULT=I2P_ERROR\n{d}\n"),
        ),
        (false, format!("{STATUS}STREAM STATUS RESULT=I2P_ERROR\n")),
        (
            false,
            format!("{STATUS}{}\n", destination(4).as_router_target()),
        ),
        (false, format!("NICK attacker\r\nUSER a 0 * :a\r\n{d}\n")),
    ] {
        let (stream, _) = duplex(input, 8192);
        let router = if private {
            TrustedRouterStream::from_trusted_private_apphost(stream)
        } else {
            TrustedRouterStream::from_trusted_stock_sam(stream)
        };
        assert!(links.accept_i2p(router).is_err());
    }
    let (stream, _) = duplex(format!("{STATUS}{d}\n"), 8192);
    assert!(
        links
            .accept_i2p(TrustedRouterStream::from_trusted_stock_sam(stream))
            .is_ok()
    );
}

#[test]
fn outbound_admission_never_opens_unknown_wrong_tls_or_duplicate_peer() {
    let dest = destination(5);
    let mut links = table(Role::Services, dest.pin(), LinkPolicy::Outbound);
    let forbidden = |_: &I2pDestination| -> io::Result<TrustedRouterStream<Duplex>> {
        panic!("must not open unauthorized link")
    };
    assert_eq!(
        links.connect_i2p(node(2), &dest, forbidden).err(),
        Some(StreamError::Link(LinkError::UnknownPeer))
    );
    assert_eq!(
        links.connect_i2p(node(1), &destination(6), forbidden).err(),
        Some(StreamError::Link(LinkError::InvalidPin))
    );
    let mut tls = table(
        Role::Services,
        TransportPin::tls_spki([7; 32]).unwrap(),
        LinkPolicy::Outbound,
    );
    assert_eq!(
        tls.connect_i2p(node(1), &dest, forbidden).err(),
        Some(StreamError::Link(LinkError::InvalidPin))
    );

    let (stream, _) = duplex(STATUS.to_owned(), 1);
    assert_eq!(
        links
            .accept_i2p(TrustedRouterStream::from_trusted_private_apphost(stream))
            .err(),
        Some(StreamError::Link(LinkError::InvalidDirection))
    );
    let mut link = links
        .connect_i2p(node(1), &dest, |target| {
            assert_eq!(target, &dest);
            let (stream, _) = duplex(format!("{STATUS}SERVER hub\r\n"), 8192);
            Ok(TrustedRouterStream::from_trusted_private_apphost(stream))
        })
        .unwrap();
    let mut payload = String::new();
    link.read_to_string(&mut payload).unwrap();
    assert_eq!(payload, "SERVER hub\r\n");
    assert_eq!(
        links.connect_i2p(node(1), &dest, forbidden).err(),
        Some(StreamError::Link(LinkError::AlreadyConnected))
    );
    links.disconnect(link.token()).unwrap();
}

#[test]
fn outbound_failure_does_not_create_token_and_policy_blocks_open() {
    let dest = destination(8);
    let mut links = table(Role::Hub, dest.pin(), LinkPolicy::Inbound);
    let result = links.connect_i2p(
        node(2),
        &dest,
        |_| -> io::Result<TrustedRouterStream<Duplex>> {
            panic!("inbound-only peer must not dial")
        },
    );
    assert_eq!(
        result.err(),
        Some(StreamError::Link(LinkError::InvalidDirection))
    );
    let mut links = table(Role::Services, dest.pin(), LinkPolicy::Outbound);
    let bad = links.connect_i2p(node(1), &dest, |_| {
        let (stream, _) = duplex("STREAM STATUS RESULT=CANT_REACH_PEER\n".to_owned(), 2);
        Ok(TrustedRouterStream::from_trusted_stock_sam(stream))
    });
    assert_eq!(bad.err(), Some(StreamError::RouterRejected));
    let good = links.connect_i2p(node(1), &dest, |_| {
        let (stream, _) = duplex(STATUS.to_owned(), 2);
        Ok(TrustedRouterStream::from_trusted_stock_sam(stream))
    });
    assert!(good.is_ok());
}

#[test]
fn private_router_fixture_over_real_loopback_duplex() {
    let dest = destination(9);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let preface = format!(
        "{STATUS}DESTINATION={}\nPING :real\r\n",
        dest.as_router_target()
    );
    let worker = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        socket.write_all(preface.as_bytes()).unwrap();
        let mut pong = [0; 12];
        socket.read_exact(&mut pong).unwrap();
        assert_eq!(&pong, b"PONG :real\r\n");
    });
    let socket = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut links = table(Role::Hub, dest.pin(), LinkPolicy::Both);
    let mut link = links
        .accept_i2p(TrustedRouterStream::from_trusted_private_apphost(socket))
        .unwrap();
    let mut ping = [0; 12];
    link.read_exact(&mut ping).unwrap();
    assert_eq!(&ping, b"PING :real\r\n");
    link.write_all(b"PONG :real\r\n").unwrap();
    worker.join().unwrap();
    links.disconnect(link.token()).unwrap();
}

#[test]
fn inbound_policy_and_tls_pin_reject_without_admission() {
    let dest = destination(10);
    let make = || {
        let (stream, _) = duplex(format!("{STATUS}{}\n", dest.as_router_target()), 1);
        TrustedRouterStream::from_trusted_stock_sam(stream)
    };
    let mut outbound = table(Role::Hub, dest.pin(), LinkPolicy::Outbound);
    assert_eq!(
        outbound.accept_i2p(make()).err(),
        Some(StreamError::Link(LinkError::InvalidDirection))
    );
    let mut tls = table(
        Role::Hub,
        TransportPin::tls_spki([10; 32]).unwrap(),
        LinkPolicy::Both,
    );
    assert_eq!(
        tls.accept_i2p(make()).err(),
        Some(StreamError::Link(LinkError::UnknownPeer))
    );
}

struct NoProof;

impl ircd_network::RequestVerifier for NoProof {
    type Proof = ();
    fn verify(&self, _: ircd_network::Path, _: &ircd_network::Mutation, _: &()) -> bool {
        false
    }
}

#[test]
fn services_authority_uses_same_outbound_link_table() {
    use ircd_network::{Authority, Limits};
    let dest = destination(11);
    let config = NetworkConfig::new(
        node(3),
        node(3),
        &[(node(1), Role::Hub), (node(3), Role::Services)],
        &[Peer {
            node: node(1),
            pin: dest.pin(),
            policy: LinkPolicy::Outbound,
        }],
    )
    .unwrap();
    let mut authority =
        Authority::new(config, Epoch::new(1).unwrap(), Limits::default(), NoProof).unwrap();
    let link = authority
        .connect_i2p(node(1), &dest, |_| {
            let (stream, _) = duplex(STATUS.to_owned(), 2);
            Ok(TrustedRouterStream::from_trusted_stock_sam(stream))
        })
        .unwrap();
    authority.disconnect_peer(link.token()).unwrap();
    assert_eq!(
        authority.disconnect_peer(link.token()),
        Err(LinkError::StaleLink)
    );
}
