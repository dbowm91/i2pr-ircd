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
pub(super) struct ProtectedClient {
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

impl ProtectedClient {
    pub(super) fn send_bounded(
        &mut self,
        bytes: &[u8],
        limit: Duration,
        stop: &AtomicBool,
    ) -> io::Result<()> {
        if stop.load(Ordering::Acquire) {
            return Err(io::Error::other("transport canceled"));
        }
        let original = self.stream.sock.deadline;
        self.stream.sock.deadline = original.min(Instant::now() + limit);
        let result = self.write_all(bytes).and_then(|_| self.flush());
        self.stream.sock.deadline = original;
        result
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

use crate::sasl::{RotationOutcome, SaslOutput, SaslSession};
use crate::{Limits, SERVER};
use i2pr_ircd_wire::{Action, Direction, Framer, RegistrationOutcome, Session, parse_line};
use ircd_services::worker::{CredentialWorker, Ticket};
use ircd_services::{AccountName, AccountStore};

use crate::service_policy::{
    OwnerAvailability, ServiceConfig, ServiceKind, ServiceRegistry, ServiceRoute,
};

/// Isolated test driver owns the completed transport and its one SASL state.
/// The fixture exercises proof-bound credential mutation without enabling production services.
struct ProtectedSession {
    registry: ServiceRegistry,
    stream: ProtectedClient,
    sasl: SaslSession,
    registration: Session,
    limits: Limits,
}

impl ProtectedSession {
    fn new(
        stream: ProtectedClient,
        owner: Arc<CredentialWorker>,
        registry: ServiceRegistry,
    ) -> Self {
        assert!(registry.protected_sasl());
        Self {
            registry,
            stream,
            sasl: SaslSession::new(owner),
            registration: Session::new(),
            limits: Limits::default(),
        }
    }

    fn serve(mut self) -> io::Result<()> {
        let stop = self.stream.stream.sock.stop.clone();
        let mut framer = Framer::new(Direction::Client);
        let mut byte = [0; 1];
        loop {
            let count = self.stream.read(&mut byte)?;
            if count == 0 {
                return Ok(());
            }
            let Some(line) = framer
                .push(byte[0])
                .map_err(|_| io::Error::other("invalid input"))?
            else {
                continue;
            };
            let line = zeroize::Zeroizing::new(line);
            let Some(message) = parse_line(&line, Direction::Client)
                .map_err(|_| io::Error::other("invalid input"))?
            else {
                continue;
            };
            let service_body = match self
                .registry
                .route(&message, self.registration.is_registered())
            {
                ServiceRoute::Request {
                    service: ServiceKind::NickServ,
                    body,
                } => Some(body),
                ServiceRoute::Ordinary => None,
                ServiceRoute::Request { .. } | ServiceRoute::Refused => {
                    return Err(io::Error::other("unsupported service route"));
                }
            };
            // Observe before polling health, including before a pending 901.
            if service_body == Some(b"STATUS".as_slice()) {
                self.stream.stream.sock.remaining()?;
                let current = self.sasl.observe_current(
                    (Instant::now() + Duration::from_secs(5)).min(self.stream.stream.sock.deadline),
                    &stop,
                );
                self.stream.stream.sock.remaining()?;
                let response = i2pr_ircd_wire::encode_server_line(
                    Some(SERVER.as_bytes()),
                    b"NOTICE",
                    &[
                        self.registration.nickname().unwrap().as_bytes(),
                        if current {
                            b"fixture current"
                        } else {
                            b"fixture denied"
                        },
                    ],
                )
                .map_err(|_| io::Error::other("invalid reply"))?;
                self.stream
                    .send_bounded(&response, self.limits.write_timeout, &stop)?;
                self.sasl.poll(
                    &mut SaslOutput::Protected(&mut self.stream),
                    &self.registration,
                    self.limits,
                    &stop,
                )?;
                continue;
            }
            if let Some(body) = service_body {
                let mut words = body.split(|byte| *byte == b' ');
                if words
                    .next()
                    .is_some_and(|word| word.eq_ignore_ascii_case(b"SET"))
                {
                    let outcome = match (
                        words.next(),
                        words.next(),
                        words.next(),
                        words.next(),
                        words.next(),
                    ) {
                        (Some(action), Some(name), Some(current), Some(replacement), None)
                            if action.eq_ignore_ascii_case(b"PASSWORD")
                                && current.iter().all(u8::is_ascii_graphic)
                                && replacement.iter().all(u8::is_ascii_graphic) =>
                        {
                            match std::str::from_utf8(name)
                                .ok()
                                .and_then(|name| AccountName::new(name).ok())
                            {
                                Some(name) => self.sasl.rotate_current(
                                    name,
                                    current,
                                    replacement,
                                    (Instant::now() + Duration::from_secs(15))
                                        .min(self.stream.stream.sock.deadline),
                                    &stop,
                                ),
                                None => RotationOutcome::Denied,
                            }
                        }
                        _ => RotationOutcome::Denied,
                    };
                    self.stream.stream.sock.remaining()?;
                    let text = match outcome {
                        RotationOutcome::Applied => b"fixture password changed".as_slice(),
                        RotationOutcome::Denied => b"fixture password change denied".as_slice(),
                        RotationOutcome::Unknown => {
                            b"fixture password change outcome unknown".as_slice()
                        }
                    };
                    let response = i2pr_ircd_wire::encode_server_line(
                        Some(SERVER.as_bytes()),
                        b"NOTICE",
                        &[self.registration.nickname().unwrap().as_bytes(), text],
                    )
                    .map_err(|_| io::Error::other("invalid reply"))?;
                    self.stream
                        .send_bounded(&response, self.limits.write_timeout, &stop)?;
                    self.sasl.poll(
                        &mut SaslOutput::Protected(&mut self.stream),
                        &self.registration,
                        self.limits,
                        &stop,
                    )?;
                    continue;
                }
                return Err(io::Error::other("unsupported service command"));
            }
            self.sasl.poll(
                &mut SaslOutput::Protected(&mut self.stream),
                &self.registration,
                self.limits,
                &stop,
            )?;
            if self.sasl.handle(
                &mut SaslOutput::Protected(&mut self.stream),
                &mut self.registration,
                &message,
                self.limits,
                &stop,
            )? {
                while self.sasl.pending() {
                    self.stream.stream.sock.remaining()?;
                    self.sasl.poll(
                        &mut SaslOutput::Protected(&mut self.stream),
                        &self.registration,
                        self.limits,
                        &stop,
                    )?;
                    if self.sasl.pending() {
                        thread::sleep(Duration::from_millis(5));
                    }
                }
                continue;
            }
            match self.registration.handle(&message) {
                Action::None => {}
                Action::Close => {
                    self.stream.stream.conn.send_close_notify();
                    self.stream.flush()?;
                    return Ok(());
                }
                Action::Register(request) => {
                    let permitted = !self.registry.is_reserved_nick(request.nickname());
                    match self
                        .registration
                        .resolve_registration(request.attempt(), permitted)
                        .unwrap()
                    {
                        RegistrationOutcome::Accepted => {
                            let line = format!(
                                ":irc.local 001 {} :fixture registered\r\n",
                                request.nickname()
                            );
                            self.stream.send_bounded(
                                line.as_bytes(),
                                self.limits.write_timeout,
                                &stop,
                            )?;
                        }
                        RegistrationOutcome::Rejected(reply) => {
                            let line = reply
                                .encode(SERVER, self.registration.nickname())
                                .map_err(|_| io::Error::other("invalid reply"))?;
                            self.stream
                                .send_bounded(&line, self.limits.write_timeout, &stop)?;
                        }
                    }
                }
                Action::Reply(reply) => {
                    let line = reply
                        .encode(SERVER, self.registration.nickname())
                        .map_err(|_| io::Error::other("invalid reply"))?;
                    self.stream
                        .send_bounded(&line, self.limits.write_timeout, &stop)?;
                }
                Action::Dispatch => return Err(io::Error::other("unexpected fixture command")),
            }
        }
    }
}

const FIXTURE_PASSWORD: &[u8] = b"synthetic-protected-password";
const ROTATED_PASSWORD: &[u8] = b"synthetic-protected-replacement";
const FINAL_PASSWORD: &[u8] = b"synthetic-protected-final-password";

fn wait_for_fixture<T>(ticket: Ticket<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(result) = ticket.try_result().unwrap() {
            return result.unwrap();
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(5));
    }
}

type FixtureClient = std::io::BufReader<StreamOwned<ClientConnection, DeadlineSocket>>;

fn start_protected_session(
    owner: Arc<CredentialWorker>,
) -> (FixtureClient, thread::JoinHandle<io::Result<()>>) {
    start_protected_session_named(owner, ServiceKind::NickServ.conventional_name())
}

fn start_protected_session_named(
    owner: Arc<CredentialWorker>,
    name: &str,
) -> (FixtureClient, thread::JoinHandle<io::Result<()>>) {
    let mut config = ServiceConfig::default();
    config.enable(ServiceKind::NickServ, name).unwrap();
    config.set_protected_sasl(true);
    let mut availability = OwnerAvailability::default();
    availability.report_protected_accounts(true);
    availability.report_service(ServiceKind::NickServ, true);
    let registry = ServiceRegistry::resolve(&config, availability).unwrap();
    let (acceptor, cert) = fixture();
    let listener = listener();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (socket, _) = listener.accept()?;
        let stream = acceptor.accept(
            socket,
            Instant::now() + Duration::from_secs(60),
            Arc::new(AtomicBool::new(false)),
        )?;
        ProtectedSession::new(stream, owner, registry).serve()
    });
    let mut stream = client(
        TcpStream::connect(address).unwrap(),
        Some(cert),
        "irc.fixture.invalid",
    )
    .unwrap();
    stream.sock.deadline = Instant::now() + Duration::from_secs(60);
    (std::io::BufReader::new(stream), server)
}

fn send_fixture(client: &mut FixtureClient, bytes: &[u8]) {
    client.get_mut().write_all(bytes).unwrap();
    client.get_mut().flush().unwrap();
}

fn line_fixture(client: &mut FixtureClient) -> String {
    use std::io::BufRead;
    let mut line = String::new();
    assert!(client.read_line(&mut line).unwrap() > 0);
    assert!(line.ends_with("\r\n"));
    assert!(!line.contains(std::str::from_utf8(FIXTURE_PASSWORD).unwrap()));
    assert!(!line.contains(std::str::from_utf8(ROTATED_PASSWORD).unwrap()));
    assert!(!line.contains(std::str::from_utf8(FINAL_PASSWORD).unwrap()));
    line
}

fn fixture_login(client: &mut FixtureClient, password: &[u8]) {
    fixture_login_account(client, "alice", password);
}

fn fixture_login_account(client: &mut FixtureClient, account: &str, password: &[u8]) {
    use base64ct::{Base64, Encoding};
    send_fixture(client, b"CAP LS 302\r\n");
    assert_eq!(
        line_fixture(client),
        ":irc.local CAP * LS :sasl=PLAIN cap-notify\r\n"
    );
    send_fixture(
        client,
        b"NICK Owner\r\nUSER user 0 * :fixture\r\nCAP REQ :sasl\r\n",
    );
    assert_eq!(line_fixture(client), ":irc.local CAP Owner ACK sasl\r\n");
    send_fixture(client, b"AUTHENTICATE PLAIN\r\n");
    assert_eq!(line_fixture(client), ":irc.local AUTHENTICATE +\r\n");
    let mut plain = zeroize::Zeroizing::new(vec![0]);
    plain.extend_from_slice(account.as_bytes());
    plain.push(0);
    plain.extend_from_slice(password);
    let mut encoded = zeroize::Zeroizing::new([0u8; 400]);
    let encoded = Base64::encode(&plain, &mut *encoded).unwrap();
    let mut payload = zeroize::Zeroizing::new(b"AUTHENTICATE ".to_vec());
    payload.extend_from_slice(encoded.as_bytes());
    payload.extend_from_slice(b"\r\n");
    send_fixture(client, &payload);
    assert_eq!(
        line_fixture(client),
        format!(":irc.local 900 Owner Owner!guest@irc.local {account} :You are now logged in\r\n")
    );
    assert_eq!(
        line_fixture(client),
        ":irc.local 903 Owner :SASL authentication successful\r\n"
    );
    send_fixture(client, b"CAP END\r\n");
    assert_eq!(
        line_fixture(client),
        ":irc.local 001 Owner :fixture registered\r\n"
    );
}

fn observe_fixture(client: &mut FixtureClient, expected: &str) {
    send_fixture(client, b"PRIVMSG NickServ :STATUS\r\n");
    assert_eq!(line_fixture(client), expected);
}

fn close_fixture(mut client: FixtureClient, server: thread::JoinHandle<io::Result<()>>) {
    send_fixture(&mut client, b"QUIT\r\n");
    server.join().unwrap().unwrap();
}

#[test]
fn protected_sasl_action_checks_connection_and_rotation_before_notification() {
    let _credential_fixture = crate::credential_fixture_guard();
    let owner = Arc::new(CredentialWorker::memory(AccountStore::new(1).unwrap(), 4, 1).unwrap());
    wait_for_fixture(
        owner
            .try_register(AccountName::new("alice").unwrap(), FIXTURE_PASSWORD)
            .unwrap(),
    );
    let (mut first, first_server) = start_protected_session(owner.clone());
    fixture_login(&mut first, FIXTURE_PASSWORD);
    observe_fixture(&mut first, ":irc.local NOTICE Owner :fixture current\r\n");

    // A different protected transport sharing the fixture nickname has no
    // account proof. This driver deliberately does not test nick reservation.
    let (mut anonymous, anonymous_server) = start_protected_session(owner.clone());
    send_fixture(&mut anonymous, b"NICK Owner\r\nUSER user 0 * :fixture\r\n");
    assert_eq!(
        line_fixture(&mut anonymous),
        ":irc.local 001 Owner :fixture registered\r\n"
    );
    observe_fixture(
        &mut anonymous,
        ":irc.local NOTICE Owner :fixture denied\r\n",
    );
    close_fixture(anonymous, anonymous_server);

    // Rotation completes in the actual owner before the old client can ask
    // again. The observation precedes poll_health, not a cached login result.
    wait_for_fixture(
        owner
            .try_rotate(
                AccountName::new("alice").unwrap(),
                FIXTURE_PASSWORD,
                ROTATED_PASSWORD,
            )
            .unwrap(),
    );
    observe_fixture(&mut first, ":irc.local NOTICE Owner :fixture denied\r\n");
    assert_eq!(
        line_fixture(&mut first),
        ":irc.local 901 Owner Owner!guest@irc.local :You are now logged out\r\n"
    );
    observe_fixture(&mut first, ":irc.local NOTICE Owner :fixture denied\r\n");
    close_fixture(first, first_server);

    let (mut second, second_server) = start_protected_session(owner.clone());
    fixture_login(&mut second, ROTATED_PASSWORD);
    observe_fixture(&mut second, ":irc.local NOTICE Owner :fixture current\r\n");
    close_fixture(second, second_server);

    // Closing an authenticated connection drops its sole proof slot. A new
    // connection must perform authentication again, even with identical nick.
    let (mut third, third_server) = start_protected_session(owner);
    fixture_login(&mut third, ROTATED_PASSWORD);
    observe_fixture(&mut third, ":irc.local NOTICE Owner :fixture current\r\n");
    close_fixture(third, third_server);
}

fn rotate_fixture(
    client: &mut FixtureClient,
    account: &str,
    current: &[u8],
    replacement: &[u8],
    expected: &str,
) {
    let mut wire = zeroize::Zeroizing::new(b"PRIVMSG NickServ :SET PASSWORD ".to_vec());
    wire.extend_from_slice(account.as_bytes());
    wire.push(b' ');
    wire.extend_from_slice(current);
    wire.push(b' ');
    wire.extend_from_slice(replacement);
    wire.extend_from_slice(b"\r\n");
    send_fixture(client, &wire);
    assert_eq!(line_fixture(client), expected);
}

fn exercise_password_change(owner: Arc<CredentialWorker>) {
    let denied = ":irc.local NOTICE Owner :fixture password change denied\r\n";
    let changed = ":irc.local NOTICE Owner :fixture password changed\r\n";
    let logout = ":irc.local 901 Owner Owner!guest@irc.local :You are now logged out\r\n";
    for name in ["alice", "bob"] {
        wait_for_fixture(
            owner
                .try_register(AccountName::new(name).unwrap(), FIXTURE_PASSWORD)
                .unwrap(),
        );
    }
    let (mut anonymous, anonymous_server) = start_protected_session(owner.clone());
    send_fixture(&mut anonymous, b"NICK Owner\r\nUSER user 0 * :fixture\r\n");
    assert_eq!(
        line_fixture(&mut anonymous),
        ":irc.local 001 Owner :fixture registered\r\n"
    );
    rotate_fixture(
        &mut anonymous,
        "alice",
        FIXTURE_PASSWORD,
        FINAL_PASSWORD,
        denied,
    );
    close_fixture(anonymous, anonymous_server);

    let (mut first, first_server) = start_protected_session(owner.clone());
    fixture_login(&mut first, FIXTURE_PASSWORD);
    rotate_fixture(&mut first, "bob", FIXTURE_PASSWORD, FINAL_PASSWORD, denied);
    send_fixture(&mut first, b"PRIVMSG NickServ :SET PASSWORD alice\r\n");
    assert_eq!(line_fixture(&mut first), denied);
    wait_for_fixture(
        owner
            .try_rotate(
                AccountName::new("alice").unwrap(),
                FIXTURE_PASSWORD,
                ROTATED_PASSWORD,
            )
            .unwrap(),
    );
    // Current credentials are correct, but connection proof was revoked.
    rotate_fixture(
        &mut first,
        "alice",
        ROTATED_PASSWORD,
        FINAL_PASSWORD,
        denied,
    );
    assert_eq!(line_fixture(&mut first), logout);
    close_fixture(first, first_server);

    let (mut other, other_server) = start_protected_session(owner.clone());
    fixture_login_account(&mut other, "bob", FIXTURE_PASSWORD);
    let (mut fresh, fresh_server) = start_protected_session(owner.clone());
    fixture_login(&mut fresh, ROTATED_PASSWORD);
    rotate_fixture(
        &mut fresh,
        "ALICE",
        ROTATED_PASSWORD,
        FINAL_PASSWORD,
        changed,
    );
    assert_eq!(line_fixture(&mut fresh), logout);
    rotate_fixture(
        &mut fresh,
        "alice",
        FINAL_PASSWORD,
        FIXTURE_PASSWORD,
        denied,
    );
    close_fixture(fresh, fresh_server);
    observe_fixture(&mut other, ":irc.local NOTICE Owner :fixture current\r\n");
    close_fixture(other, other_server);

    let (mut returned, returned_server) = start_protected_session(owner);
    fixture_login(&mut returned, FINAL_PASSWORD);
    observe_fixture(
        &mut returned,
        ":irc.local NOTICE Owner :fixture current\r\n",
    );
    close_fixture(returned, returned_server);
}

#[test]
fn protected_password_change_requires_current_same_account_proof() {
    let _credential_fixture = crate::credential_fixture_guard();
    let owner = Arc::new(CredentialWorker::memory(AccountStore::new(2).unwrap(), 4, 2).unwrap());
    exercise_password_change(owner.clone());
    Arc::try_unwrap(owner).ok().unwrap().shutdown().unwrap();
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn protected_password_change_is_durable_after_reopen() {
    use ircd_services::durable::DurableAccountOwner;
    use std::os::unix::fs::DirBuilderExt;
    static NONCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    struct Fixture(std::path::PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _credential_fixture = crate::credential_fixture_guard();
    let base = std::env::temp_dir().join(format!(
        "ircd-password-fixture-{}-{}",
        std::process::id(),
        NONCE.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&base)
        .unwrap();
    let fixture = Fixture(base);
    let path = fixture.0.join("private");
    let owner = Arc::new(
        CredentialWorker::durable(DurableAccountOwner::initialize(&path, 2).unwrap(), 4, 2)
            .unwrap(),
    );
    exercise_password_change(owner.clone());
    Arc::try_unwrap(owner).ok().unwrap().shutdown().unwrap();
    let mut reopened = DurableAccountOwner::open(&path, 2).unwrap();
    let alice = AccountName::new("alice").unwrap();
    assert!(reopened.authenticate(&alice, FIXTURE_PASSWORD).is_err());
    assert!(reopened.authenticate(&alice, ROTATED_PASSWORD).is_err());
    assert!(reopened.authenticate(&alice, FINAL_PASSWORD).is_ok());
    assert!(
        reopened
            .authenticate(&AccountName::new("bob").unwrap(), FIXTURE_PASSWORD)
            .is_ok()
    );
}

#[test]
fn named_service_reserves_only_its_alias_and_keeps_owner_authorization() {
    let _credential_fixture = crate::credential_fixture_guard();
    let owner = Arc::new(CredentialWorker::memory(AccountStore::new(1).unwrap(), 4, 1).unwrap());
    wait_for_fixture(
        owner
            .try_register(AccountName::new("alice").unwrap(), FIXTURE_PASSWORD)
            .unwrap(),
    );

    let (mut guest, guest_server) = start_protected_session_named(owner.clone(), "Accounts[");
    send_fixture(&mut guest, b"NICK accounts{\r\nUSER user 0 * :fixture\r\n");
    assert_eq!(
        line_fixture(&mut guest),
        ":irc.local 433 * accounts{ :Nickname is already in use\r\n"
    );
    send_fixture(&mut guest, b"NICK NickServ\r\n");
    assert_eq!(
        line_fixture(&mut guest),
        ":irc.local 001 NickServ :fixture registered\r\n"
    );
    send_fixture(&mut guest, b"PRIVMSG ACCOUNTS{ :STATUS\r\n");
    assert_eq!(
        line_fixture(&mut guest),
        ":irc.local NOTICE NickServ :fixture denied\r\n"
    );
    close_fixture(guest, guest_server);

    let (mut authenticated, authenticated_server) =
        start_protected_session_named(owner.clone(), "Accounts[");
    fixture_login(&mut authenticated, FIXTURE_PASSWORD);
    send_fixture(&mut authenticated, b"PRIVMSG accounts{ :STATUS\r\n");
    assert_eq!(
        line_fixture(&mut authenticated),
        ":irc.local NOTICE Owner :fixture current\r\n"
    );
    close_fixture(authenticated, authenticated_server);

    let (mut malformed, malformed_server) = start_protected_session_named(owner, "Accounts[");
    send_fixture(&mut malformed, b"NICK Owner\r\nUSER user 0 * :fixture\r\n");
    assert_eq!(
        line_fixture(&mut malformed),
        ":irc.local 001 Owner :fixture registered\r\n"
    );
    send_fixture(&mut malformed, b"PRIVMSG Other,accounts{ :STATUS\r\n");
    let error = malformed_server.join().unwrap().unwrap_err();
    assert_eq!(error.to_string(), "unsupported service route");
    assert!(malformed.get_mut().read(&mut [0]).is_err());
}
