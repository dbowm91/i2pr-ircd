use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    sync::{Arc, atomic::AtomicBool},
    thread,
    time::{Duration, Instant},
};

use base64ct::{Base64, Encoding};
use i2pr_ircd_server::{
    Limits, SamGuestDispatcher, SamListener, SamListenerConfig, SamListenerError,
};
use ircd_network::{
    client_admission::{Limits as AdmissionLimits, Rate, Refusal},
    sam_ingress::{IngressError, SamGuest, StableDestinationKey, StockSamIngress},
};

const WAIT: Duration = Duration::from_secs(3);

type Wire = BufReader<TcpStream>;

fn line(socket: &mut Wire) -> String {
    let mut value = String::new();
    assert_ne!(socket.read_line(&mut value).unwrap(), 0);
    assert!(!value.contains(".b32.i2p"));
    value
}

fn send(socket: &mut Wire, bytes: &[u8]) {
    socket.get_mut().write_all(bytes).unwrap();
}

fn closed(socket: &mut Wire) {
    match socket.read(&mut [0; 1]) {
        Ok(0) => {}
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
            ) => {}
        other => panic!("expected EOF, got {other:?}"),
    }
}

fn hello(listener: &TcpListener) -> Wire {
    let deadline = Instant::now() + WAIT;
    let socket = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("mock accept failed: {e:?}"),
        }
    };
    socket.set_nonblocking(false).unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    socket.set_write_timeout(Some(WAIT)).unwrap();
    let mut socket = BufReader::new(socket);
    assert_eq!(line(&mut socket), "HELLO VERSION MIN=3.1 MAX=3.3\n");
    send(&mut socket, b"HELLO REPLY RESULT=OK VERSION=3.3\n");
    socket
}

fn mock_owner(listener: &TcpListener) -> Wire {
    let mut wire = hello(listener);
    assert_eq!(
        line(&mut wire),
        "SESSION CREATE STYLE=STREAM ID=irc DESTINATION=TRANSIENT SIGNATURE_TYPE=7\n"
    );
    send(
        &mut wire,
        b"SESSION STATUS RESULT=OK DESTINATION=synthetic\n",
    );
    wire
}

fn mock_accept(listener: &TcpListener) -> Wire {
    let mut wire = hello(listener);
    assert_eq!(line(&mut wire), "STREAM ACCEPT ID=irc SILENT=false\n");
    wire
}

fn mock_guest(listener: &TcpListener, byte: u8, payload: &str) -> Wire {
    let mut wire = mock_accept(listener);
    let mut dest = vec![byte; 384];
    dest.extend([0, 0, 0]);
    let encoded = Base64::encode_string(&dest)
        .replace('+', "-")
        .replace('/', "~");
    send(
        &mut wire,
        format!("STREAM STATUS RESULT=OK\n{encoded} FROM_PORT=100 TO_PORT=6667\n{payload}")
            .as_bytes(),
    );
    wire
}

fn open() -> (TcpListener, StockSamIngress, Wire) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let (owner, wire) = thread::scope(|scope| {
        let mock = scope.spawn(|| mock_owner(&listener));
        let owner = StockSamIngress::open(
            listener.local_addr().unwrap(),
            "irc",
            AdmissionLimits {
                destination_live: 1,
                destination_command_rate: Rate {
                    count: 4,
                    seconds: 3600,
                },
                ..AdmissionLimits::default()
            },
            Arc::new(AtomicBool::new(false)),
            WAIT,
        )
        .unwrap();
        (owner, mock.join().unwrap())
    });
    (listener, owner, wire)
}

fn incoming(
    listener: &TcpListener,
    owner: &mut StockSamIngress,
    byte: u8,
    payload: &str,
) -> (Result<SamGuest, IngressError>, Wire) {
    thread::scope(|scope| {
        let mock = scope.spawn(move || mock_guest(listener, byte, payload));
        let guest = owner.accept(WAIT);
        (guest, mock.join().unwrap())
    })
}

fn run(
    dispatcher: &Arc<SamGuestDispatcher>,
    guest: SamGuest,
) -> thread::JoinHandle<io::Result<()>> {
    let dispatcher = dispatcher.clone();
    thread::spawn(move || dispatcher.serve(guest))
}

fn welcomed(wire: &mut Wire, nick: &str) {
    for code in ["001", "002", "003", "004", "005", "422"] {
        assert!(line(wire).starts_with(&format!(":irc.local {code} {nick} ")));
    }
}

fn joined(wire: &mut Wire, nick: &str) {
    assert_eq!(
        line(wire),
        format!(":{nick}!guest@irc.local JOIN #room\r\n")
    );
    for code in ["331", "353", "366"] {
        assert!(line(wire).starts_with(&format!(":irc.local {code} {nick} ")));
    }
}

#[test]
fn typed_sam_dispatch_preserves_guest_behavior_and_owner_admission() {
    let (listener, mut owner, mut control) = open();
    let dispatcher = Arc::new(
        SamGuestDispatcher::new(
            &owner,
            Limits {
                max_clients: 2,
                ..Limits::default()
            },
        )
        .unwrap(),
    );

    let (foreign_listener, mut foreign_owner, mut foreign_control) = open();
    let (foreign, mut foreign_wire) = incoming(
        &foreign_listener,
        &mut foreign_owner,
        1,
        "NICK Alice\r\nUSER a 0 * :A\r\n",
    );
    assert_eq!(
        dispatcher.serve(foreign.unwrap()).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    closed(&mut foreign_wire);
    drop(foreign_owner);
    closed(&mut foreign_control);

    let (alice, mut a) = incoming(&listener, &mut owner, 1, "NICK Alice\r\nUSER a 0 * :A\r\n");
    let alice = run(&dispatcher, alice.unwrap());
    welcomed(&mut a, "Alice");
    send(&mut a, b"JOIN #room\r\n");
    joined(&mut a, "Alice");

    let (duplicate, mut duplicate_wire) = incoming(&listener, &mut owner, 1, "");
    assert_eq!(
        duplicate.err(),
        Some(IngressError::Admission(Refusal::DestinationLive))
    );
    closed(&mut duplicate_wire);

    let (bob, mut b) = incoming(&listener, &mut owner, 2, "NICK Bob\r\nUSER b 0 * :B\r\n");
    let bob = run(&dispatcher, bob.unwrap());
    welcomed(&mut b, "Bob");
    send(&mut b, b"JOIN #room\r\n");
    joined(&mut b, "Bob");
    assert_eq!(line(&mut a), ":Bob!guest@irc.local JOIN #room\r\n");

    let (extra, mut extra_wire) = incoming(&listener, &mut owner, 3, "");
    assert_eq!(
        dispatcher.serve(extra.unwrap()).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    closed(&mut extra_wire);

    // Alice's fourth permitted frame is delivered, then a coalesced attempt
    // to mutate the nick and send another message must not reach dispatch.
    send(
        &mut a,
        b"PRIVMSG #room :hello\r\nNICK Stolen\r\nPRIVMSG #room :forbidden\r\n",
    );
    assert_eq!(
        line(&mut b),
        ":Alice!guest@irc.local PRIVMSG #room hello\r\n"
    );
    assert_eq!(
        line(&mut b),
        ":Alice!guest@irc.local QUIT :Client disconnected\r\n"
    );
    closed(&mut a);
    alice.join().unwrap().unwrap();

    // A reconnect with the original destination cannot evade its command rate.
    let (reconnect, mut reconnected_wire) = incoming(&listener, &mut owner, 1, "");
    let reconnect = run(&dispatcher, reconnect.unwrap());
    send(&mut reconnected_wire, b"NICK Alice\r\nUSER a 0 * :A\r\n");
    closed(&mut reconnected_wire);
    reconnect.join().unwrap().unwrap();

    // A distinct destination can use the released nick and worker slot.
    let (reuse, mut reused_wire) =
        incoming(&listener, &mut owner, 3, "NICK Alice\r\nUSER a 0 * :A\r\n");
    let reuse = run(&dispatcher, reuse.unwrap());
    welcomed(&mut reused_wire, "Alice");
    send(&mut reused_wire, b"JOIN #room\r\n");
    joined(&mut reused_wire, "Alice");
    assert_eq!(line(&mut b), ":Alice!guest@irc.local JOIN #room\r\n");

    // Dropping the real owner fences both active sessions and releases their sockets.
    let start = Instant::now();
    drop(owner);
    closed(&mut control);
    closed(&mut b);
    closed(&mut reused_wire);
    let _ = bob.join().unwrap();
    let _ = reuse.join().unwrap();
    assert!(start.elapsed() < Duration::from_secs(2));
}

fn listener_config(listener: &TcpListener) -> SamListenerConfig {
    SamListenerConfig {
        trusted_endpoint: listener.local_addr().unwrap(),
        session_id: "irc".into(),
        startup_timeout: WAIT,
        accept_timeout: Duration::from_secs(1),
        guest_limits: Limits {
            max_clients: 2,
            ..Limits::default()
        },
        admission_limits: AdmissionLimits {
            destination_live: 1,
            ..AdmissionLimits::default()
        },
    }
}

fn start_listener() -> (TcpListener, SamListener, Wire) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let (server, wire) = thread::scope(|scope| {
        let mock = scope.spawn(|| mock_owner(&listener));
        let server = SamListener::start_transient(listener_config(&listener)).unwrap();
        (server, mock.join().unwrap())
    });
    (listener, server, wire)
}

#[test]
fn listener_recovers_accept_timeout_limits_and_joins_active_workers() {
    let (listener, server, mut control) = start_listener();
    let mut stalled = mock_accept(&listener);
    send(&mut stalled, b"STREAM STATUS RESULT=OK\n");
    closed(&mut stalled);
    assert!(!server.is_finished());
    // A data-side accept socket disappearing is not owner/control loss.
    drop(mock_accept(&listener));

    let mut a = mock_guest(&listener, 1, "NICK Alice\r\nUSER a 0 * :A\r\n");
    welcomed(&mut a, "Alice");
    send(&mut a, b"JOIN #room\r\n");
    joined(&mut a, "Alice");
    let mut duplicate = mock_guest(&listener, 1, "");
    closed(&mut duplicate);

    let mut b = mock_guest(&listener, 2, "NICK Bob\r\nUSER b 0 * :B\r\n");
    welcomed(&mut b, "Bob");
    send(&mut b, b"JOIN #room\r\n");
    joined(&mut b, "Bob");
    assert_eq!(line(&mut a), ":Bob!guest@irc.local JOIN #room\r\n");
    send(&mut a, b"PRIVMSG #room :hello\r\n");
    assert_eq!(
        line(&mut b),
        ":Alice!guest@irc.local PRIVMSG #room hello\r\n"
    );

    let mut extra = mock_guest(&listener, 3, "");
    closed(&mut extra);
    send(&mut a, b"QUIT\r\n");
    closed(&mut a);
    assert_eq!(
        line(&mut b),
        ":Alice!guest@irc.local QUIT :Client disconnected\r\n"
    );

    // The completed worker and admission lease release both capacities.
    let mut reuse = mock_guest(&listener, 1, "NICK Alice\r\nUSER a 0 * :A\r\n");
    welcomed(&mut reuse, "Alice");
    send(&mut reuse, b"JOIN #room\r\n");
    joined(&mut reuse, "Alice");
    assert_eq!(line(&mut b), ":Alice!guest@irc.local JOIN #room\r\n");

    let mut pending = mock_accept(&listener);
    send(&mut pending, b"STREAM STATUS RESULT=OK\n");
    let start = Instant::now();
    server.shutdown().unwrap();
    assert!(start.elapsed() < Duration::from_secs(2));
    closed(&mut pending);
    closed(&mut control);
    closed(&mut b);
    closed(&mut reuse);
}

#[test]
fn listener_fails_closed_on_router_owner_loss() {
    let (listener, server, control) = start_listener();
    let mut guest = mock_guest(&listener, 1, "NICK Alice\r\nUSER a 0 * :A\r\n");
    welcomed(&mut guest, "Alice");
    let mut pending = mock_accept(&listener);
    send(&mut pending, b"STREAM STATUS RESULT=OK\n");
    drop(control);
    closed(&mut pending);
    closed(&mut guest);
    let end = Instant::now() + WAIT;
    while !server.is_finished() {
        assert!(Instant::now() < end);
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        server.shutdown(),
        Err(SamListenerError::Ingress(IngressError::Closed))
    );
    assert!(matches!(listener.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
}

fn i2p_base64(bytes: &[u8]) -> String {
    Base64::encode_string(bytes)
        .replace('+', "-")
        .replace('/', "~")
}

fn synthetic_private_destination(byte: u8) -> Vec<u8> {
    let mut bytes = vec![byte; 384];
    bytes.extend([5, 0, 4, 0, 7, 0, 0]);
    bytes.extend([0; 256]);
    bytes.extend([0x37; 32]);
    bytes
}

enum StableReply {
    Good,
    Refused,
    WrongEcho,
    WrongPublic,
}

fn stable_attempt(
    listener: &TcpListener,
    key: &StableDestinationKey,
    encoded: &str,
    public: &str,
    reply: StableReply,
) -> (Result<SamListener, SamListenerError>, Wire) {
    thread::scope(|scope| {
        let mock = scope.spawn(move || {
            let mut wire = hello(listener);
            assert!(
                line(&mut wire)
                    == format!("SESSION CREATE STYLE=STREAM ID=irc DESTINATION={encoded}\n")
            );
            if matches!(reply, StableReply::Refused) {
                send(
                    &mut wire,
                    b"SESSION STATUS RESULT=INVALID_KEY MESSAGE=synthetic_refusal\n",
                );
                return wire;
            }
            let wrong = synthetic_private_destination(0x59);
            let echo = if matches!(reply, StableReply::WrongEcho) {
                i2p_base64(&wrong)
            } else {
                encoded.to_owned()
            };
            send(
                &mut wire,
                format!("SESSION STATUS RESULT=OK DESTINATION={echo}\n").as_bytes(),
            );
            if matches!(reply, StableReply::WrongEcho) {
                return wire;
            }
            assert_eq!(line(&mut wire), "NAMING LOOKUP NAME=ME\n");
            let me = if matches!(reply, StableReply::WrongPublic) {
                i2p_base64(&wrong[..391])
            } else {
                public.to_owned()
            };
            send(
                &mut wire,
                format!("NAMING REPLY RESULT=OK NAME=ME VALUE={me}\n").as_bytes(),
            );
            wire
        });
        let server = SamListener::start_stable(listener_config(listener), key);
        (server, mock.join().unwrap())
    })
}

#[test]
fn explicit_stable_destination_restarts_and_never_falls_back() {
    // These are structural test bytes, not a generated or usable keypair.
    let raw = synthetic_private_destination(0xf8);
    let public = i2p_base64(&raw[..391]);
    let encoded = i2p_base64(&raw);
    let key = StableDestinationKey::import(encoded.clone().into_bytes()).unwrap();
    assert_eq!(format!("{key:?}"), "StableDestinationKey(<redacted>)");
    let mut offline = raw.clone();
    offline[647..].fill(0);
    let mut unsupported = raw.clone();
    unsupported[388] = 11;
    let mut injection = encoded.clone().into_bytes();
    injection[10] = b'\n';
    let mut trailing = raw;
    trailing.push(1);
    let mut noncanonical = encoded.clone().into_bytes();
    let padding_bit = noncanonical.len() - 3;
    assert_eq!(noncanonical[padding_bit], b'w');
    noncanonical[padding_bit] = b'x';
    for invalid in [
        b"TRANSIENT".to_vec(),
        public.clone().into_bytes(),
        injection,
        noncanonical,
        i2p_base64(&offline).into_bytes(),
        i2p_base64(&unsupported).into_bytes(),
        i2p_base64(&trailing).into_bytes(),
        encoded.replace('-', "+").replace('~', "/").into_bytes(),
    ] {
        assert_eq!(
            StableDestinationKey::import(invalid).err(),
            Some(IngressError::Invalid)
        );
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();

    for _ in 0..2 {
        let (server, mut control) =
            stable_attempt(&listener, &key, &encoded, &public, StableReply::Good);
        let server = server.unwrap();
        let mut guest = mock_guest(&listener, 1, "NICK Alice\r\nUSER a 0 * :A\r\n");
        welcomed(&mut guest, "Alice");
        let mut pending = mock_accept(&listener);
        server.shutdown().unwrap();
        closed(&mut control);
        closed(&mut guest);
        closed(&mut pending);
    }
    for reply in [
        StableReply::Refused,
        StableReply::WrongEcho,
        StableReply::WrongPublic,
    ] {
        let (server, mut control) = stable_attempt(&listener, &key, &encoded, &public, reply);
        assert_eq!(
            server.err(),
            Some(SamListenerError::Ingress(IngressError::RouterRejected))
        );
        closed(&mut control);
        assert!(matches!(listener.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
    }
}
