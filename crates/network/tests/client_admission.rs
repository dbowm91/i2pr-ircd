use std::io::{self, Cursor, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use base64ct::{Base64, Encoding};
use ircd_network::client_admission::{Admission, Limits, ModeratorDestination, Rate, Refusal};
use ircd_network::i2p::TrustedRouterStream;

const STATUS: &str = "STREAM STATUS RESULT=OK\n";
const EXPECTED_ONE: &str = "a3db5skljcfejdbjyhwa3uq4v2tugpmeu24uvftv2kfd6wxgyxdq.b32.i2p";

fn destination(byte: u8) -> String {
    let mut raw = vec![byte; 384];
    raw.extend([0, 0, 0]);
    Base64::encode_string(&raw)
        .replace('+', "-")
        .replace('/', "~")
}

#[derive(Default)]
struct Duplex {
    input: Cursor<Vec<u8>>,
    written: Vec<u8>,
}
impl Read for Duplex {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.input.read(output)
    }
}
impl Write for Duplex {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.written.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn stock(input: String) -> TrustedRouterStream<Duplex> {
    TrustedRouterStream::from_trusted_stock_sam(Duplex {
        input: Cursor::new(input.into_bytes()),
        ..Default::default()
    })
}
fn private(input: String) -> TrustedRouterStream<Duplex> {
    TrustedRouterStream::from_trusted_private_apphost(Duplex {
        input: Cursor::new(input.into_bytes()),
        ..Default::default()
    })
}
fn accept(byte: u8) -> TrustedRouterStream<Duplex> {
    stock(format!("{STATUS}{}\n", destination(byte)))
}
fn rate(count: u32, seconds: u64) -> Rate {
    Rate { count, seconds }
}

#[test]
fn same_full_destination_across_ports_and_trusted_dialects_shares_quota() {
    let owner = Admission::new(Limits {
        destination_live: 1,
        global_live: 2,
        ..Default::default()
    })
    .unwrap();
    let other = Admission::new(Limits::default()).unwrap();
    let d = destination(1);
    let mut first = owner
        .accept(
            stock(format!(
                "{STATUS}{d} FROM_PORT=1 TO_PORT=2\nPING :payload\r\n"
            )),
            || 1,
        )
        .unwrap();
    let label = owner.operator_destination(&first).unwrap();
    assert_eq!(label.as_b32(), EXPECTED_ONE);
    assert_eq!(ModeratorDestination::parse(EXPECTED_ONE).unwrap(), label);
    assert!(!format!("{label:?}").contains(EXPECTED_ONE));
    assert_eq!(
        other.operator_destination(&first),
        Err(Refusal::ForeignOwner)
    );
    assert_eq!(
        owner
            .accept(
                stock(format!("{STATUS}{d} FROM_PORT=65535 TO_PORT=0\n")),
                || 1
            )
            .err(),
        Some(Refusal::DestinationLive)
    );
    assert_eq!(
        owner
            .accept(private(format!("{STATUS}DESTINATION={d}\n")), || 1)
            .err(),
        Some(Refusal::DestinationLive)
    );
    let second = owner.accept(accept(2), || 1).unwrap();
    assert_ne!(owner.operator_destination(&second).unwrap(), label);
    assert_eq!(
        owner.accept(accept(3), || 1).err(),
        Some(Refusal::GlobalLive)
    );
    let mut payload = String::new();
    first.read_to_string(&mut payload).unwrap();
    assert_eq!(payload, "PING :payload\r\n");
    drop(first);
    let third = owner
        .accept(private(format!("{STATUS}DESTINATION={d}\n")), || 2)
        .unwrap();
    assert_eq!(owner.operator_destination(&third).unwrap(), label);
}

#[test]
fn invalid_metadata_claims_and_noncanonical_operator_aliases_are_refused() {
    let owner = Admission::new(Limits {
        keys: 1,
        ..Default::default()
    })
    .unwrap();
    let d = destination(1);
    for malformed in [
        format!("NICK client\r\nUSER x 0 * :x\r\n{d}\n"),
        format!("{STATUS}{EXPECTED_ONE}\n"),
        format!("{STATUS}DESTINATION={d}\n"),
        format!("{STATUS}{d} FROM_PORT=65536\n"),
        format!("{STATUS}{d} TO_PORT=1 TO_PORT=2\n"),
        format!("{STATUS}{d}\0\n"),
        format!("{STATUS}{d}"),
        format!("{STATUS}{}\n", "A".repeat(16 * 1024 + 1)),
        format!("STREAM STATUS RESULT=I2P_ERROR MESSAGE=hidden\n{d}\n"),
    ] {
        assert!(matches!(
            owner.accept(stock(malformed), || 1).err(),
            Some(Refusal::Stream(_))
        ));
    }
    assert!(matches!(
        owner.accept(private(format!("{STATUS}{d}\n")), || 1).err(),
        Some(Refusal::Stream(_))
    ));
    for bad in [
        EXPECTED_ONE.to_uppercase(),
        EXPECTED_ONE.replace("xdq.", "xdr."),
        format!("{EXPECTED_ONE}.i2p"),
        "a".repeat(52) + ".b32.i2p",
        "a".repeat(56) + ".b32.i2p",
    ] {
        assert_eq!(
            ModeratorDestination::parse(&bad),
            Err(Refusal::InvalidLabel)
        );
    }
    let client = owner.accept(accept(1), || 1).unwrap();
    assert_eq!(
        owner.operator_destination(&client).unwrap().as_b32(),
        EXPECTED_ONE
    );
}

#[test]
fn bans_fence_old_sessions_even_after_unban_or_expiry_and_keep_other_keys() {
    let owner = Admission::new(Limits::default()).unwrap();
    let first = owner.accept(accept(1), || 1).unwrap();
    let peer = owner.accept(accept(2), || 1).unwrap();
    let same = owner.accept(accept(1), || 1).unwrap();
    let label = owner.operator_destination(&first).unwrap();
    owner.operator_ban(label, 2, 10).unwrap();
    owner.operator_ban(label, 3, 1).unwrap(); // no accidental shorter ban
    assert_eq!(first.authorize_command(3), Err(Refusal::Revoked));
    assert_eq!(same.authorize_command(4), Err(Refusal::Revoked));
    assert_eq!(owner.accept(accept(1), || 4).err(), Some(Refusal::Banned));
    peer.authorize_command(4).unwrap();
    assert_eq!(owner.accept(accept(1), || 11).err(), Some(Refusal::Banned));
    let fresh = owner.accept(accept(1), || 12).unwrap();
    fresh.authorize_command(12).unwrap();
    assert_eq!(first.authorize_command(12), Err(Refusal::Revoked));
    owner.operator_ban(label, 13, 10).unwrap();
    owner.operator_unban(label, 14).unwrap();
    assert_eq!(fresh.authorize_command(14), Err(Refusal::Revoked));
    let after_unban = owner.accept(accept(1), || 14).unwrap();
    after_unban.authorize_command(14).unwrap();
    assert_eq!(owner.operator_ban(label, 13, 1), Err(Refusal::Clock));
    assert_eq!(owner.operator_ban(label, 14, 0), Err(Refusal::Bounds));
}

#[test]
fn full_map_keeps_live_rate_and_ban_records_until_safe_expiry() {
    let owner = Admission::new(Limits {
        keys: 2,
        destination_connect_rate: rate(2, 10),
        destination_command_rate: rate(2, 20),
        ..Default::default()
    })
    .unwrap();
    let first = owner.accept(accept(1), || 1).unwrap();
    first.authorize_command(1).unwrap();
    let peer = owner.accept(accept(2), || 1).unwrap();
    let label = owner.operator_destination(&peer).unwrap();
    owner.operator_ban(label, 1, 30).unwrap();
    drop(peer);
    assert_eq!(
        owner.accept(accept(3), || 11).err(),
        Some(Refusal::KeyCapacity)
    );
    drop(first);
    assert_eq!(
        owner.accept(accept(3), || 20).err(),
        Some(Refusal::KeyCapacity)
    );
    // The command window of the dropped destination has now expired.
    let replacement = owner.accept(accept(3), || 21).unwrap();
    assert_eq!(owner.accept(accept(2), || 21).err(), Some(Refusal::Banned));
    assert_eq!(
        owner.accept(accept(4), || 30).err(),
        Some(Refusal::KeyCapacity)
    );
    let fourth = owner.accept(accept(4), || 31).unwrap();
    assert_ne!(
        owner.operator_destination(&fourth).unwrap(),
        owner.operator_destination(&replacement).unwrap()
    );
}

#[test]
fn fixed_rate_windows_do_not_reset_on_reconnect_and_global_commands_are_bounded() {
    let owner = Admission::new(Limits {
        destination_connect_rate: rate(2, 10),
        destination_command_rate: rate(2, 10),
        global_command_rate: rate(3, 10),
        ..Default::default()
    })
    .unwrap();
    let first = owner.accept(accept(1), || 1).unwrap();
    first.authorize_command(1).unwrap();
    drop(first);
    let same = owner.accept(accept(1), || 2).unwrap();
    same.authorize_command(2).unwrap();
    assert_eq!(
        same.authorize_command(2),
        Err(Refusal::DestinationCommandRate)
    );
    assert_eq!(
        owner.accept(accept(1), || 2).err(),
        Some(Refusal::DestinationConnectRate)
    );
    let other = owner.accept(accept(2), || 2).unwrap();
    other.authorize_command(2).unwrap(); // per-key rejection did not consume the global budget
    assert_eq!(other.authorize_command(2), Err(Refusal::GlobalCommandRate));
    assert_eq!(other.authorize_command(1), Err(Refusal::Clock));
    let fresh = owner.accept(accept(1), || 11).unwrap();
    fresh.authorize_command(11).unwrap();
}

#[test]
fn preface_rate_counts_malformed_and_failed_pending_releases() {
    let owner = Admission::new(Limits {
        preface_rate: rate(1, 10),
        pending: 1,
        ..Default::default()
    })
    .unwrap();
    assert!(matches!(
        owner.accept(stock("NICK x\n".to_owned()), || 1).err(),
        Some(Refusal::Stream(_))
    ));
    assert_eq!(
        owner.accept(accept(1), || 2).err(),
        Some(Refusal::PrefaceRate)
    );
    let fresh = owner.accept(accept(1), || 11).unwrap();
    fresh.authorize_command(11).unwrap();
}

#[test]
fn actual_loopback_supplied_stream_keeps_irc_bytes_and_operator_identity_private() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap();
    let writer = thread::spawn(move || {
        let mut s = TcpStream::connect(endpoint).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(
            format!(
                "{STATUS}{} FROM_PORT=23 TO_PORT=456\nPING :local\r\n",
                destination(1)
            )
            .as_bytes(),
        )
        .unwrap();
        let mut reply = [0u8; 13];
        s.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"PONG :local\r\n");
    });
    let (socket, _) = listener.accept().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let owner = Admission::new(Limits::default()).unwrap();
    let mut session = owner
        .accept(TrustedRouterStream::from_trusted_stock_sam(socket), || 1)
        .unwrap();
    let mut bytes = [0u8; 13];
    session.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"PING :local\r\n");
    assert_eq!(
        owner.operator_destination(&session).unwrap().as_b32(),
        EXPECTED_ONE
    );
    session.authorize_command(1).unwrap();
    session.write_all(b"PONG :local\r\n").unwrap();
    session.flush().unwrap();
    writer.join().unwrap();
}

struct Blocking {
    gate: Arc<(Mutex<(bool, bool)>, Condvar)>,
    inner: Duplex,
}
impl Read for Blocking {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let (lock, cv) = &*self.gate;
        let mut state = lock.lock().unwrap();
        state.0 = true;
        cv.notify_all();
        let (s, timeout) = cv
            .wait_timeout_while(state, Duration::from_secs(3), |s| !s.1)
            .unwrap();
        if timeout.timed_out() && !s.1 {
            return Err(io::ErrorKind::TimedOut.into());
        }
        drop(s);
        self.inner.read(output)
    }
}
impl Write for Blocking {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.inner.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[test]
fn pending_cap_does_not_hold_owner_lock_and_ban_applies_after_metadata() {
    let owner = Arc::new(
        Admission::new(Limits {
            pending: 1,
            ..Default::default()
        })
        .unwrap(),
    );
    let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let worker_owner = owner.clone();
    let worker_gate = gate.clone();
    let worker = thread::spawn(move || {
        let stream = Blocking {
            gate: worker_gate,
            inner: Duplex {
                input: Cursor::new(format!("{STATUS}{}\n", destination(1)).into_bytes()),
                ..Default::default()
            },
        };
        worker_owner
            .accept(TrustedRouterStream::from_trusted_stock_sam(stream), || 1)
            .err()
    });
    let (lock, cv) = &*gate;
    let (mut state, _) = cv
        .wait_timeout_while(lock.lock().unwrap(), Duration::from_secs(3), |s| !s.0)
        .unwrap();
    assert!(state.0);
    assert_eq!(owner.accept(accept(2), || 2).err(), Some(Refusal::Pending));
    owner
        .operator_ban(ModeratorDestination::parse(EXPECTED_ONE).unwrap(), 2, 10)
        .unwrap();
    state.1 = true;
    cv.notify_all();
    drop(state);
    assert_eq!(worker.join().unwrap(), Some(Refusal::Banned));
    assert!(owner.accept(accept(2), || 2).is_ok());
    let mut samples = [3, 2].into_iter();
    assert_eq!(
        owner.accept(accept(3), || samples.next().unwrap()).err(),
        Some(Refusal::Clock)
    );
    assert!(owner.accept(accept(3), || 3).is_ok());
}
