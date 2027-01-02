use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    sync::{Arc, atomic::AtomicBool},
    thread,
    time::{Duration, Instant},
};

use base64ct::{Base64, Encoding};
use i2pr_ircd_server::{Limits, SamGuestDispatcher};
use ircd_network::{
    client_admission::{Limits as AdmissionLimits, Rate, Refusal},
    sam_ingress::{IngressError, SamGuest, StockSamIngress},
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

fn open() -> (TcpListener, StockSamIngress, Wire) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let (owner, wire) = thread::scope(|scope| {
        let mock = scope.spawn(|| {
            let mut wire = hello(&listener);
            assert_eq!(
                line(&mut wire),
                "SESSION CREATE STYLE=STREAM ID=irc DESTINATION=TRANSIENT SIGNATURE_TYPE=7\n"
            );
            send(
                &mut wire,
                b"SESSION STATUS RESULT=OK DESTINATION=synthetic\n",
            );
            wire
        });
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
        let mock = scope.spawn(move || {
            let mut wire = hello(listener);
            assert_eq!(line(&mut wire), "STREAM ACCEPT ID=irc SILENT=false\n");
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
        });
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
