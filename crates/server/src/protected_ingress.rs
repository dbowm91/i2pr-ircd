//! Test-only protected client ingress qualification.

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const POLL: Duration = Duration::from_millis(50);

struct DeadlineSocket {
    stream: TcpStream,
    deadline: Instant,
    stop: Arc<AtomicBool>,
}

impl DeadlineSocket {
    fn remaining(&self) -> io::Result<Duration> {
        if self.stop.load(Ordering::Acquire) {
            return Err(io::Error::other("transport canceled"));
        }
        let wait = self.deadline.saturating_duration_since(Instant::now());
        if wait.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(wait.min(POLL))
    }
}

fn retry(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

impl Read for DeadlineSocket {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            self.stream.set_read_timeout(Some(self.remaining()?))?;
            match self.stream.read(out) {
                Err(error) if retry(&error) => continue,
                result => return result,
            }
        }
    }
}

impl Write for DeadlineSocket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        loop {
            self.stream.set_write_timeout(Some(self.remaining()?))?;
            match self.stream.write(bytes) {
                Err(error) if retry(&error) => continue,
                result => return result,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.remaining()?;
        self.stream.flush()
    }
}

struct FixtureAcceptor {
    config: Arc<ServerConfig>,
}

/// Only the completed TLS handshake below constructs this type.
struct ProtectedClient {
    stream: StreamOwned<ServerConnection, DeadlineSocket>,
}

impl FixtureAcceptor {
    fn new(certificate: &[u8], private_key: &[u8]) -> io::Result<Self> {
        let (certs, key) = eggnet_tls::parse_identity_pem(certificate, private_key)
            .map_err(|_| io::Error::other("fixture identity rejected"))?;
        let config = eggnet_tls::pqc::require_hybrid_server_config(
            certs,
            key,
            eggnet_tls::ClientAuthMode::Disabled,
            &[],
            Vec::new(),
        )
        .map_err(|_| io::Error::other("fixture identity rejected"))?;
        Ok(Self {
            config: Arc::new(config),
        })
    }

    fn accept(
        &self,
        stream: TcpStream,
        deadline: Instant,
        stop: Arc<AtomicBool>,
    ) -> io::Result<ProtectedClient> {
        if !stream.local_addr()?.ip().is_loopback() || !stream.peer_addr()?.ip().is_loopback() {
            return Err(io::Error::other("fixture loopback only"));
        }
        stream.set_nonblocking(false)?;
        let mut socket = DeadlineSocket {
            stream,
            deadline,
            stop,
        };
        let mut conn = ServerConnection::new(self.config.clone())
            .map_err(|_| io::Error::other("fixture handshake failed"))?;
        while conn.is_handshaking() {
            socket.remaining()?;
            conn.complete_io(&mut socket)?;
        }
        socket.remaining()?;
        if conn.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
            || conn
                .negotiated_key_exchange_group()
                .map(|group| group.name())
                != Some(rustls::NamedGroup::X25519MLKEM768)
        {
            return Err(io::Error::other("fixture requires TLS 1.3"));
        }
        Ok(ProtectedClient {
            stream: StreamOwned::new(conn, socket),
        })
    }
}

impl Read for ProtectedClient {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.stream.sock.remaining()?;
        self.stream.read(output)
    }
}

impl Write for ProtectedClient {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.stream.sock.remaining()?;
        self.stream.write(input)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.sock.remaining()?;
        self.stream.flush()
    }
}

fn fixture() -> (FixtureAcceptor, CertificateDer<'static>) {
    let identity =
        rcgen::generate_simple_self_signed(vec!["irc.fixture.invalid".to_owned()]).unwrap();
    let acceptor = FixtureAcceptor::new(
        identity.cert.pem().as_bytes(),
        identity.signing_key.serialize_pem().as_bytes(),
    )
    .unwrap();
    (acceptor, identity.cert.der().clone())
}

fn listener() -> TcpListener {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap()
}

fn client(
    stream: TcpStream,
    trust: Option<CertificateDer<'static>>,
    name: &'static str,
) -> io::Result<StreamOwned<ClientConnection, DeadlineSocket>> {
    let mut roots = RootCertStore::empty();
    if let Some(cert) = trust {
        roots.add(cert).unwrap();
    }
    let config = eggnet_tls::pqc::require_hybrid_client_config(roots, None).unwrap();
    let mut conn =
        ClientConnection::new(Arc::new(config), ServerName::try_from(name).unwrap()).unwrap();
    let mut socket = DeadlineSocket {
        stream,
        deadline: Instant::now() + Duration::from_secs(5),
        stop: Arc::new(AtomicBool::new(false)),
    };
    while conn.is_handshaking() {
        conn.complete_io(&mut socket)?;
    }
    assert_eq!(
        conn.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(
        conn.negotiated_key_exchange_group()
            .map(|group| group.name()),
        Some(rustls::NamedGroup::X25519MLKEM768)
    );
    Ok(StreamOwned::new(conn, socket))
}

#[test]
fn independently_verified_tls13_transports_real_irc_bytes() {
    let (acceptor, cert) = fixture();
    let listener = listener();
    let address = listener.local_addr().unwrap();
    let owner = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        let mut protected = acceptor
            .accept(
                socket,
                Instant::now() + Duration::from_secs(5),
                Arc::new(AtomicBool::new(false)),
            )
            .unwrap();
        let mut wire = [0; 15];
        protected.read_exact(&mut wire).unwrap();
        let parsed = i2pr_ircd_wire::parse_line(&wire, i2pr_ircd_wire::Direction::Client)
            .unwrap()
            .unwrap();
        assert!(parsed.is_command(b"PING"));
        assert_eq!(parsed.params(), &[b"fixture".as_slice()]);
        protected.write_all(b"PONG fixture\r\n").unwrap();
        protected.flush().unwrap();
    });
    let mut verified = client(
        TcpStream::connect(address).unwrap(),
        Some(cert),
        "irc.fixture.invalid",
    )
    .unwrap();
    verified.write_all(b"PING :fixture\r\n").unwrap();
    verified.flush().unwrap();
    let mut reply = [0; 14];
    verified.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"PONG fixture\r\n");
    owner.join().unwrap();
}

#[test]
fn wrong_root_and_hostname_cannot_construct_protected_ingress() {
    for wrong_name in [false, true] {
        let (acceptor, cert) = fixture();
        let listener = listener();
        let address = listener.local_addr().unwrap();
        let owner = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            assert!(
                acceptor
                    .accept(
                        socket,
                        Instant::now() + Duration::from_secs(5),
                        Arc::new(AtomicBool::new(false))
                    )
                    .is_err()
            );
        });
        let trust = if wrong_name { Some(cert) } else { None };
        let name = if wrong_name {
            "other.fixture.invalid"
        } else {
            "irc.fixture.invalid"
        };
        assert!(client(TcpStream::connect(address).unwrap(), trust, name).is_err());
        owner.join().unwrap();
    }
}

#[test]
fn plaintext_stall_and_cancellation_never_create_protected_ingress() {
    for mode in 0..3 {
        let (acceptor, _) = fixture();
        let listener = listener();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let (ready, entered) = std::sync::mpsc::sync_channel(1);
        let owner = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            ready.send(()).unwrap();
            let result = acceptor.accept(socket, Instant::now() + Duration::from_millis(350), flag);
            assert!(result.is_err());
        });
        let mut attempted = TcpStream::connect(address).unwrap();
        entered.recv_timeout(Duration::from_secs(3)).unwrap();
        if mode == 0 {
            attempted
                .write_all(b"NICK fixture\r\nUSER x 0 * :x\r\n")
                .unwrap();
        } else if mode == 2 {
            stop.store(true, Ordering::Release);
        }
        owner.join().unwrap();
    }
}

#[test]
fn canceled_completed_transport_refuses_buffered_application_io() {
    let (acceptor, cert) = fixture();
    let listener = listener();
    let address = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let (ready, entered) = std::sync::mpsc::sync_channel(1);
    let (release, released) = std::sync::mpsc::sync_channel(1);
    let owner = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        let mut protected = acceptor
            .accept(socket, Instant::now() + Duration::from_secs(5), flag)
            .unwrap();
        ready.send(()).unwrap();
        released.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(protected.read(&mut [0u8; 1]).is_err());
        assert!(protected.write(b"refused").is_err());
    });
    let mut verified = client(
        TcpStream::connect(address).unwrap(),
        Some(cert),
        "irc.fixture.invalid",
    )
    .unwrap();
    entered.recv_timeout(Duration::from_secs(3)).unwrap();
    verified.write_all(b"PING fixture\r\n").unwrap();
    verified.flush().unwrap();
    stop.store(true, Ordering::Release);
    release.send(()).unwrap();
    owner.join().unwrap();
}

#[test]
fn trusted_classical_only_client_cannot_downgrade_hybrid_ingress() {
    let (acceptor, cert) = fixture();
    let listener = listener();
    let address = listener.local_addr().unwrap();
    let owner = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        assert!(
            acceptor
                .accept(
                    socket,
                    Instant::now() + Duration::from_secs(5),
                    Arc::new(AtomicBool::new(false))
                )
                .is_err()
        );
    });
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() == rustls::NamedGroup::X25519);
    assert_eq!(provider.kx_groups.len(), 1);
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut conn = ClientConnection::new(
        Arc::new(config),
        ServerName::try_from("irc.fixture.invalid").unwrap(),
    )
    .unwrap();
    let mut socket = DeadlineSocket {
        stream: TcpStream::connect(address).unwrap(),
        deadline: Instant::now() + Duration::from_secs(5),
        stop: Arc::new(AtomicBool::new(false)),
    };
    assert!(conn.complete_io(&mut socket).is_err());
    owner.join().unwrap();
}
