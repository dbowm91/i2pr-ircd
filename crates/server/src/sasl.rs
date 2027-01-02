//! Synthetic loopback qualification only; PLAIN needs a protected transport.

use super::protected_ingress::ProtectedClient;
use super::{Limits, SERVER};
use base64ct::{Base64, Encoding};
use i2pr_ircd_wire::{Action, Message, Reply, Session};
use ircd_services::worker::{
    CancelDisposition, CredentialWorker, SessionProof, Ticket, WorkerError,
};
use ircd_services::{AccountError, AccountName};
use std::io;
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Explicit concrete fixture transports; the plaintext arm retains only the
/// existing synthetic protocol tests and confers no protected authority.
pub(super) enum SaslOutput<'a> {
    PlainFixture(&'a mut TcpStream),
    Protected(&'a mut ProtectedClient),
}

impl SaslOutput<'_> {
    pub(super) fn send(
        &mut self,
        bytes: &[u8],
        limit: Duration,
        stop: &AtomicBool,
    ) -> io::Result<()> {
        match self {
            Self::PlainFixture(stream) => super::send(&mut **stream, bytes, limit, stop),
            Self::Protected(stream) => stream.send_bounded(bytes, limit, stop),
        }
    }
}

fn numeric(
    stream: &mut SaslOutput<'_>,
    code: &[u8],
    args: &[&[u8]],
    limits: Limits,
    stop: &AtomicBool,
) -> io::Result<()> {
    let bytes = i2pr_ircd_wire::encode_server_line(Some(SERVER.as_bytes()), code, args)
        .map_err(|_| io::Error::other("invalid output"))?;
    stream.send(&bytes, limits.write_timeout, stop)
}

const MAX_ENCODED: usize = 1440;
const CHUNK_MAX: usize = 400;
const MAX_ATTEMPTS: usize = 3;

enum Exchange {
    Idle,
    Reading(Zeroizing<Vec<u8>>),
    Pending(AccountName, Ticket<SessionProof>),
}

pub(super) enum RotationOutcome {
    Applied,
    Denied,
    Unknown,
}

fn rotation_failure(error: WorkerError) -> RotationOutcome {
    match error {
        WorkerError::Account(
            AccountError::Denied | AccountError::InvalidPassword | AccountError::InvalidName,
        )
        | WorkerError::Canceled => RotationOutcome::Denied,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        WorkerError::Durable(ircd_services::durable::DurableError::Account(
            AccountError::Denied | AccountError::InvalidPassword | AccountError::InvalidName,
        )) => RotationOutcome::Denied,
        _ => RotationOutcome::Unknown,
    }
}

pub(super) struct SaslSession {
    owner: Arc<CredentialWorker>,
    exchange: Exchange,
    proof: Option<(AccountName, SessionProof)>,
    sasl: bool,
    cap302: bool,
    notify: bool,
    available: bool,
    attempts: usize,
}

impl SaslSession {
    pub(super) fn new(owner: Arc<CredentialWorker>) -> Self {
        let available = owner.is_available();
        Self {
            owner,
            exchange: Exchange::Idle,
            proof: None,
            sasl: false,
            cap302: false,
            notify: false,
            available,
            attempts: 0,
        }
    }

    pub(super) fn pending(&self) -> bool {
        matches!(self.exchange, Exchange::Pending(..))
    }

    /// A bounded read-only ownership observation; success is not a reusable
    /// authorization token or permission to mutate later.
    pub(super) fn observe_current(&self, deadline: Instant, stop: &AtomicBool) -> bool {
        let Some((_, proof)) = &self.proof else {
            return false;
        };
        if !self.available || !proof.is_current() {
            return false;
        }
        let Ok(ticket) = self.owner.try_validate(proof) else {
            return false;
        };
        loop {
            if stop.load(Ordering::Acquire) || Instant::now() >= deadline || !proof.is_current() {
                return false;
            }
            match ticket.try_result() {
                Ok(None) => std::thread::sleep(Duration::from_millis(5)),
                Ok(Some(Ok(_))) => {
                    return proof.is_current()
                        && self.owner.is_available()
                        && !stop.load(Ordering::Acquire)
                        && Instant::now() < deadline;
                }
                _ => return false,
            }
        }
    }

    pub(super) fn rotate_current(
        &self,
        name: AccountName,
        current: &[u8],
        replacement: &[u8],
        deadline: Instant,
        stop: &AtomicBool,
    ) -> RotationOutcome {
        let Some((_, proof)) = &self.proof else {
            return RotationOutcome::Denied;
        };
        if !self.available
            || !proof.is_current()
            || stop.load(Ordering::Acquire)
            || Instant::now() >= deadline
        {
            return RotationOutcome::Denied;
        }
        let Ok(ticket) = self
            .owner
            .try_rotate_authorized(proof, name, current, replacement)
        else {
            return RotationOutcome::Denied;
        };
        loop {
            if stop.load(Ordering::Acquire) || Instant::now() >= deadline {
                return match ticket.cancel() {
                    CancelDisposition::NotStarted => RotationOutcome::Denied,
                    CancelDisposition::InFlightOrComplete => RotationOutcome::Unknown,
                };
            }
            match ticket.try_result() {
                Ok(None) => std::thread::sleep(Duration::from_millis(5)),
                Ok(Some(Ok(()))) => return RotationOutcome::Applied,
                Ok(Some(Err(error))) => return rotation_failure(error),
                Err(_) => return RotationOutcome::Unknown,
            }
        }
    }

    fn nick(session: &Session) -> &[u8] {
        session.nickname().unwrap_or("*").as_bytes()
    }

    fn reply(
        stream: &mut SaslOutput<'_>,
        session: &Session,
        code: &[u8],
        text: &[u8],
        limits: Limits,
        stop: &AtomicBool,
    ) -> io::Result<()> {
        numeric(stream, code, &[Self::nick(session), text], limits, stop)
    }

    fn cap(
        stream: &mut SaslOutput<'_>,
        session: &Session,
        sub: &[u8],
        value: &[u8],
        limits: Limits,
        stop: &AtomicBool,
    ) -> io::Result<()> {
        numeric(
            stream,
            b"CAP",
            &[Self::nick(session), sub, value],
            limits,
            stop,
        )
    }

    fn abort(
        &mut self,
        stream: &mut SaslOutput<'_>,
        session: &Session,
        limits: Limits,
        stop: &AtomicBool,
    ) -> io::Result<()> {
        let exchange = std::mem::replace(&mut self.exchange, Exchange::Idle);
        if !matches!(exchange, Exchange::Idle) {
            drop(exchange);
            Self::reply(
                stream,
                session,
                b"906",
                b"SASL authentication aborted",
                limits,
                stop,
            )?;
        }
        Ok(())
    }

    pub(super) fn poll(
        &mut self,
        stream: &mut SaslOutput<'_>,
        session: &Session,
        limits: Limits,
        stop: &AtomicBool,
    ) -> io::Result<()> {
        self.poll_health(self.owner.is_available(), stream, session, limits, stop)?;
        let outcome = match &self.exchange {
            Exchange::Pending(_, ticket) => match ticket.try_result() {
                Ok(None) => return Ok(()),
                Ok(Some(result)) => Some(result),
                Err(error) => Some(Err(error)),
            },
            _ => None,
        };
        if let Some(outcome) = outcome {
            let Exchange::Pending(name, _) = std::mem::replace(&mut self.exchange, Exchange::Idle)
            else {
                unreachable!()
            };
            if let Ok(proof) = outcome
                && proof.is_current()
                && self.available
                && self.sasl
                && !session.is_registered()
            {
                let mask = format!("{}!guest@{SERVER}", session.nickname().unwrap_or("*"));
                numeric(
                    stream,
                    b"900",
                    &[
                        Self::nick(session),
                        mask.as_bytes(),
                        name.canonical().as_bytes(),
                        b"You are now logged in",
                    ],
                    limits,
                    stop,
                )?;
                if proof.is_current() {
                    Self::reply(
                        stream,
                        session,
                        b"903",
                        b"SASL authentication successful",
                        limits,
                        stop,
                    )?;
                    self.proof = Some((name, proof));
                    return Ok(());
                }
                numeric(
                    stream,
                    b"901",
                    &[
                        Self::nick(session),
                        mask.as_bytes(),
                        b"You are now logged out",
                    ],
                    limits,
                    stop,
                )?;
            }
            Self::reply(
                stream,
                session,
                b"904",
                b"SASL authentication failed",
                limits,
                stop,
            )?;
        }
        Ok(())
    }

    fn poll_health(
        &mut self,
        observed_available: bool,
        stream: &mut SaslOutput<'_>,
        session: &Session,
        limits: Limits,
        stop: &AtomicBool,
    ) -> io::Result<()> {
        let sealed = self.available && !observed_available;
        if self
            .proof
            .as_ref()
            .is_some_and(|(_, p)| sealed || !p.is_current())
        {
            self.proof = None;
            let mask = format!("{}!guest@{SERVER}", session.nickname().unwrap_or("*"));
            numeric(
                stream,
                b"901",
                &[
                    Self::nick(session),
                    mask.as_bytes(),
                    b"You are now logged out",
                ],
                limits,
                stop,
            )?;
        }
        if sealed {
            self.available = false;
            self.sasl = false;
            self.abort(stream, session, limits, stop)?;
            if self.notify {
                Self::cap(stream, session, b"DEL", b"sasl", limits, stop)?;
            }
        }
        Ok(())
    }

    pub(super) fn handle(
        &mut self,
        stream: &mut SaslOutput<'_>,
        session: &mut Session,
        message: &Message<'_>,
        limits: Limits,
        stop: &AtomicBool,
    ) -> io::Result<bool> {
        if message.is_command(b"AUTHENTICATE") {
            self.authenticate(stream, session, message.params(), limits, stop)?;
            return Ok(true);
        }
        if message.is_command(b"NICK")
            && !session.is_registered()
            && message
                .params()
                .first()
                .is_some_and(|n| Some(*n) != session.nickname().map(str::as_bytes))
        {
            self.abort(stream, session, limits, stop)?;
        }
        if !message.is_command(b"CAP") {
            return Ok(false);
        }
        let params = message.params();
        if params.len() == 1 && params[0].eq_ignore_ascii_case(b"END") && !session.is_registered() {
            self.abort(stream, session, limits, stop)?;
            return Ok(false);
        }
        let Some(sub) = params.first() else {
            return Ok(false);
        };
        if ![b"LS".as_slice(), b"REQ", b"LIST"]
            .iter()
            .any(|command| sub.eq_ignore_ascii_case(command))
        {
            return Ok(false);
        }
        match session.handle(message) {
            Action::Reply(Reply::CapLs) => {
                if params.get(1).is_some_and(|version| {
                    std::str::from_utf8(version)
                        .ok()
                        .and_then(|v| v.parse::<u32>().ok())
                        .unwrap_or(u32::MAX)
                        >= 302
                }) {
                    self.cap302 = true;
                    self.notify = true;
                }
                let caps: &[u8] = match (self.available && self.owner.is_available(), self.cap302) {
                    (true, true) => b"sasl=PLAIN cap-notify",
                    (true, false) => b"sasl cap-notify",
                    _ => b"cap-notify",
                };
                Self::cap(stream, session, b"LS", caps, limits, stop)?;
            }
            Action::Reply(Reply::CapList) => {
                let caps: &[u8] = match (self.sasl, self.notify) {
                    (true, true) => b"sasl cap-notify",
                    (true, false) => b"sasl",
                    (false, true) => b"cap-notify",
                    _ => b"",
                };
                Self::cap(stream, session, b"LIST", caps, limits, stop)?;
            }
            Action::Reply(Reply::CapNak(caps)) => {
                let mut sasl = self.sasl;
                let mut notify = self.notify;
                let mut valid = false;
                for cap in caps
                    .split(|byte| *byte == b' ')
                    .filter(|cap| !cap.is_empty())
                {
                    valid = true;
                    match cap {
                        b"sasl" if self.available && self.owner.is_available() => sasl = true,
                        b"-sasl" => sasl = false,
                        b"cap-notify" => notify = true,
                        b"-cap-notify" if !self.cap302 => notify = false,
                        _ => {
                            valid = false;
                            break;
                        }
                    }
                }
                if valid {
                    if self.sasl && !sasl {
                        self.abort(stream, session, limits, stop)?;
                    }
                    self.sasl = sasl;
                    self.notify = notify;
                    Self::cap(stream, session, b"ACK", &caps, limits, stop)?;
                } else {
                    Self::cap(stream, session, b"NAK", &caps, limits, stop)?;
                }
            }
            Action::Reply(reply) => {
                let bytes = reply
                    .encode(SERVER, session.nickname())
                    .map_err(|_| io::Error::other("invalid output"))?;
                stream.send(&bytes, limits.write_timeout, stop)?;
            }
            _ => return Err(io::Error::other("unexpected CAP state")),
        }
        Ok(true)
    }

    fn authenticate(
        &mut self,
        stream: &mut SaslOutput<'_>,
        session: &Session,
        params: &[&[u8]],
        limits: Limits,
        stop: &AtomicBool,
    ) -> io::Result<()> {
        if self.proof.is_some() {
            return Self::reply(
                stream,
                session,
                b"907",
                b"You have already authenticated",
                limits,
                stop,
            );
        }
        if !self.sasl || !self.available || !self.owner.is_available() || session.is_registered() {
            return Self::reply(
                stream,
                session,
                b"904",
                b"SASL authentication unavailable",
                limits,
                stop,
            );
        }
        let [data] = params else {
            self.exchange = Exchange::Idle;
            return Self::reply(
                stream,
                session,
                b"904",
                b"SASL authentication failed",
                limits,
                stop,
            );
        };
        if *data == b"*" {
            if matches!(self.exchange, Exchange::Idle) {
                return Self::reply(
                    stream,
                    session,
                    b"906",
                    b"SASL authentication aborted",
                    limits,
                    stop,
                );
            }
            return self.abort(stream, session, limits, stop);
        }
        let old = std::mem::replace(&mut self.exchange, Exchange::Idle);
        match old {
            Exchange::Idle => {
                if self.attempts >= MAX_ATTEMPTS {
                    return Self::reply(
                        stream,
                        session,
                        b"904",
                        b"SASL attempts exhausted",
                        limits,
                        stop,
                    );
                }
                self.attempts += 1;
                if *data != b"PLAIN" {
                    return Self::reply(
                        stream,
                        session,
                        b"904",
                        b"SASL mechanism unavailable",
                        limits,
                        stop,
                    );
                }
                self.exchange = Exchange::Reading(Zeroizing::new(Vec::with_capacity(MAX_ENCODED)));
                numeric(stream, b"AUTHENTICATE", &[b"+"], limits, stop)
            }
            Exchange::Reading(mut encoded) => {
                if data.len() > CHUNK_MAX
                    || (*data != b"+" && encoded.len() + data.len() > MAX_ENCODED)
                {
                    return Self::reply(
                        stream,
                        session,
                        b"905",
                        b"SASL message too long",
                        limits,
                        stop,
                    );
                }
                if data.is_empty() {
                    return Self::reply(
                        stream,
                        session,
                        b"904",
                        b"SASL authentication failed",
                        limits,
                        stop,
                    );
                }
                if *data != b"+" {
                    encoded.extend_from_slice(data);
                }
                if data.len() == CHUNK_MAX {
                    self.exchange = Exchange::Reading(encoded);
                    return Ok(());
                }
                if let Some((name, password)) = decode_plain(&encoded)
                    && let Ok(ticket) = self.owner.try_authenticate(name.clone(), &password)
                {
                    self.exchange = Exchange::Pending(name, ticket);
                    return Ok(());
                }
                Self::reply(
                    stream,
                    session,
                    b"904",
                    b"SASL authentication failed",
                    limits,
                    stop,
                )
            }
            Exchange::Pending(_, ticket) => {
                drop(ticket);
                Self::reply(
                    stream,
                    session,
                    b"904",
                    b"SASL authentication failed",
                    limits,
                    stop,
                )
            }
        }
    }
}

fn decode_plain(encoded: &[u8]) -> Option<(AccountName, Zeroizing<Vec<u8>>)> {
    if encoded.len() > MAX_ENCODED {
        return None;
    }
    let mut buffer = Zeroizing::new(vec![0; MAX_ENCODED]);
    let bytes = Base64::decode(encoded, &mut buffer).ok()?;
    let mut fields = bytes.split(|b| *b == 0);
    let authorization = fields.next()?;
    let authenticating = fields.next()?;
    let password = fields.next()?;
    if fields.next().is_some()
        || std::str::from_utf8(password).is_err()
        || !(12..=1024).contains(&password.len())
    {
        return None;
    }
    let name = AccountName::new(std::str::from_utf8(authenticating).ok()?).ok()?;
    if !authorization.is_empty()
        && AccountName::new(std::str::from_utf8(authorization).ok()?).ok()? != name
    {
        return None;
    }
    Some((name, Zeroizing::new(password.to_vec())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AccountMode, Server};
    use ircd_services::AccountStore;
    use std::io::{BufRead, BufReader, Write};
    use std::net::SocketAddr;
    use std::thread;
    use std::time::{Duration, Instant};

    const PASS: &[u8] = b"synthetic-fixture-password";
    const REPLACEMENT: &[u8] = b"synthetic-replacement-password";

    fn wait<T>(ticket: Ticket<T>) -> T {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(value) = ticket.try_result().unwrap() {
                return value.unwrap();
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn owner(password: &[u8]) -> Arc<CredentialWorker> {
        let owner =
            Arc::new(CredentialWorker::memory(AccountStore::new(2).unwrap(), 4, 8).unwrap());
        wait(
            owner
                .try_register(AccountName::new("alice").unwrap(), password)
                .unwrap(),
        );
        owner
    }

    fn server(owner: Arc<CredentialWorker>) -> Server {
        Server::bind_inner(
            0,
            Limits {
                registration_timeout: Duration::from_secs(60),
                ..Limits::default()
            },
            AccountMode { owner: Some(owner) },
        )
        .unwrap()
    }

    fn connect(address: SocketAddr) -> BufReader<TcpStream> {
        let socket = TcpStream::connect(address).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        BufReader::new(socket)
    }

    fn send(client: &mut BufReader<TcpStream>, data: &[u8]) {
        client.get_mut().write_all(data).unwrap();
    }

    fn line(client: &mut BufReader<TcpStream>) -> String {
        let mut line = String::new();
        assert!(client.read_line(&mut line).unwrap() > 0);
        assert!(line.ends_with("\r\n"));
        assert!(!line.contains("synthetic-fixture-password"));
        line
    }

    fn plain(authz: &[u8], authc: &[u8], password: &[u8]) -> Vec<u8> {
        let mut raw = authz.to_vec();
        raw.push(0);
        raw.extend_from_slice(authc);
        raw.push(0);
        raw.extend_from_slice(password);
        let mut out = vec![0; MAX_ENCODED];
        let size = Base64::encode(&raw, &mut out).unwrap().len();
        out.truncate(size);
        out
    }

    fn auth_data(client: &mut BufReader<TcpStream>, data: &[u8]) {
        let mut wire = b"AUTHENTICATE ".to_vec();
        wire.extend_from_slice(data);
        wire.extend_from_slice(b"\r\n");
        send(client, &wire);
    }

    fn start(client: &mut BufReader<TcpStream>, nick: &str) {
        send(client, b"CAP LS 302\r\n");
        assert_eq!(
            line(client),
            ":irc.local CAP * LS :sasl=PLAIN cap-notify\r\n"
        );
        send(
            client,
            format!("NICK {nick}\r\nUSER user 0 * :fixture\r\nCAP REQ :sasl\r\n").as_bytes(),
        );
        assert_eq!(line(client), format!(":irc.local CAP {nick} ACK sasl\r\n"));
        send(client, b"AUTHENTICATE PLAIN\r\n");
        assert_eq!(line(client), ":irc.local AUTHENTICATE +\r\n");
    }

    fn login(client: &mut BufReader<TcpStream>, nick: &str, password: &[u8]) {
        start(client, nick);
        auth_data(client, &plain(b"", b"alice", password));
        assert_eq!(
            line(client),
            format!(
                ":irc.local 900 {nick} {nick}!guest@irc.local alice :You are now logged in\r\n"
            )
        );
        assert_eq!(
            line(client),
            format!(":irc.local 903 {nick} :SASL authentication successful\r\n")
        );
    }

    fn welcome(client: &mut BufReader<TcpStream>, nick: &str) {
        for code in ["001", "002", "003", "004", "005", "422"] {
            assert!(line(client).starts_with(&format!(":irc.local {code} {nick} ")));
        }
    }

    #[test]
    fn real_cap_and_sasl_success_then_rotation_revokes_only_connection() {
        let _credential_fixture = crate::credential_fixture_guard();
        let owner = owner(PASS);
        let server = server(owner.clone());
        let mut client = connect(server.local_addr());
        login(&mut client, "First", PASS);
        send(
            &mut client,
            b"AUTHENTICATE PLAIN\r\nCAP LIST\r\nCAP END\r\n",
        );
        assert!(line(&mut client).starts_with(":irc.local 907 First "));
        assert_eq!(
            line(&mut client),
            ":irc.local CAP First LIST :sasl cap-notify\r\n"
        );
        welcome(&mut client, "First");
        wait(
            owner
                .try_rotate(AccountName::new("alice").unwrap(), PASS, REPLACEMENT)
                .unwrap(),
        );
        assert!(line(&mut client).starts_with(":irc.local 901 First First!guest@irc.local "));
        send(&mut client, b"AUTHENTICATE PLAIN\r\nPING after\r\n");
        assert!(line(&mut client).starts_with(":irc.local 904 First "));
        assert_eq!(line(&mut client), "PONG irc.local after\r\n");
        let mut denied = connect(server.local_addr());
        start(&mut denied, "Denied");
        auth_data(&mut denied, &plain(b"", b"alice", PASS));
        assert!(line(&mut denied).starts_with(":irc.local 904 Denied "));
        let mut next = connect(server.local_addr());
        login(&mut next, "Next", REPLACEMENT);
        server.shutdown().unwrap();
    }

    #[test]
    fn exact_400_chunk_waits_for_plus_and_cap_req_is_atomic() {
        let _credential_fixture = crate::credential_fixture_guard();
        let password = vec![b'x'; 293];
        let owner = owner(&password);
        let server = server(owner);
        let mut client = connect(server.local_addr());
        send(
            &mut client,
            b"CAP LS\r\nCAP REQ :sasl unknown\r\nCAP LIST\r\n",
        );
        assert_eq!(
            line(&mut client),
            ":irc.local CAP * LS :sasl cap-notify\r\n"
        );
        assert_eq!(line(&mut client), ":irc.local CAP * NAK :sasl unknown\r\n");
        assert_eq!(line(&mut client), ":irc.local CAP * LIST :\r\n");
        send(
            &mut client,
            b"CAP REQ :sasl\r\nNICK Chunk\r\nUSER u 0 * :fixture\r\nAUTHENTICATE PLAIN\r\n",
        );
        assert_eq!(line(&mut client), ":irc.local CAP * ACK sasl\r\n");
        assert_eq!(line(&mut client), ":irc.local AUTHENTICATE +\r\n");
        let data = plain(b"", b"alice", &password);
        assert_eq!(data.len(), CHUNK_MAX);
        auth_data(&mut client, &data);
        send(&mut client, b"PING pending\r\n");
        assert_eq!(line(&mut client), "PONG irc.local pending\r\n");
        auth_data(&mut client, b"+");
        assert!(line(&mut client).starts_with(":irc.local 900 Chunk "));
        assert!(line(&mut client).starts_with(":irc.local 903 Chunk "));
        send(&mut client, b"CAP END\r\n");
        welcome(&mut client, "Chunk");
        server.shutdown().unwrap();
    }

    #[test]
    fn wrong_authzid_malformed_oversize_and_attempt_bounds() {
        let _credential_fixture = crate::credential_fixture_guard();
        let server = server(owner(PASS));
        let mut client = connect(server.local_addr());
        start(&mut client, "Bad");
        auth_data(&mut client, &plain(b"bob", b"alice", PASS));
        assert!(line(&mut client).starts_with(":irc.local 904 Bad "));
        send(&mut client, b"AUTHENTICATE PLAIN\r\n");
        assert_eq!(line(&mut client), ":irc.local AUTHENTICATE +\r\n");
        auth_data(&mut client, b"not!base64");
        assert!(line(&mut client).starts_with(":irc.local 904 Bad "));
        send(&mut client, b"AUTHENTICATE PLAIN\r\n");
        assert_eq!(line(&mut client), ":irc.local AUTHENTICATE +\r\n");
        auth_data(&mut client, &vec![b'A'; 401]);
        assert!(line(&mut client).starts_with(":irc.local 905 Bad "));
        send(&mut client, b"AUTHENTICATE PLAIN\r\n");
        assert!(line(&mut client).contains("SASL attempts exhausted"));
        send(&mut client, b"CAP END\r\n");
        welcome(&mut client, "Bad");
        server.shutdown().unwrap();
    }

    #[test]
    fn early_cap_end_and_abort_fence_pending_success_and_reconnect() {
        let _credential_fixture = crate::credential_fixture_guard();
        let owner = owner(PASS);
        let server = server(owner);
        let mut client = connect(server.local_addr());
        start(&mut client, "Abort");
        auth_data(&mut client, b"*");
        assert!(line(&mut client).starts_with(":irc.local 906 Abort "));
        send(&mut client, b"AUTHENTICATE PLAIN\r\n");
        assert_eq!(line(&mut client), ":irc.local AUTHENTICATE +\r\n");
        let mut payload = b"AUTHENTICATE ".to_vec();
        payload.extend(plain(b"", b"alice", PASS));
        payload.extend(b"\r\nCAP END\r\nPING guard\r\n");
        send(&mut client, &payload);
        assert!(line(&mut client).starts_with(":irc.local 906 Abort "));
        welcome(&mut client, "Abort");
        assert_eq!(line(&mut client), "PONG irc.local guard\r\n");
        send(&mut client, b"QUIT\r\n");
        drop(client);
        let mut other = connect(server.local_addr());
        login(&mut other, "Fresh", PASS);
        server.shutdown().unwrap();
    }

    #[test]
    fn default_listener_does_not_advertise_or_allow_sasl() {
        let server = Server::bind(0, Limits::default()).unwrap();
        let mut client = connect(server.local_addr());
        send(&mut client, b"CAP LS 302\r\nCAP REQ :sasl\r\n");
        assert_eq!(line(&mut client), ":irc.local CAP * LS :\r\n");
        assert_eq!(line(&mut client), ":irc.local CAP * NAK sasl\r\n");
        send(&mut client, b"AUTHENTICATE PLAIN\r\n");
        let mut output = String::new();
        match client.read_line(&mut output) {
            Ok(0) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                ) => {}
            other => panic!("expected closed connection: {other:?}"),
        }
        assert!(output.is_empty());
        server.shutdown().unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn sealed_durable_owner_withdraws_sasl_and_refuses_new_requests() {
        let _credential_fixture = crate::credential_fixture_guard();
        use ircd_services::durable::DurableAccountOwner;
        use std::fs::{self, DirBuilder};
        use std::os::unix::fs::DirBuilderExt;
        use std::time::{SystemTime, UNIX_EPOCH};
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let parent =
            std::env::temp_dir().join(format!("ircd-sasl-fixture-{}-{nonce}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&parent).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(parent.clone());
        let path = parent.join("state");
        let durable = DurableAccountOwner::initialize(&path, 1).unwrap();
        let owner = Arc::new(CredentialWorker::durable(durable, 4, 4).unwrap());
        wait(
            owner
                .try_register(AccountName::new("alice").unwrap(), PASS)
                .unwrap(),
        );
        let server = server(owner.clone());
        let mut client = connect(server.local_addr());
        login(&mut client, "Sealed", PASS);
        fs::rename(path.join("owner.lock"), path.join("removed.lock")).unwrap();
        let ticket = owner
            .try_authenticate(AccountName::new("alice").unwrap(), PASS)
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(result) = ticket.try_result().unwrap() {
                assert!(result.is_err());
                break;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }
        assert!(!owner.is_available());
        assert!(line(&mut client).starts_with(":irc.local 901 Sealed "));
        assert_eq!(line(&mut client), ":irc.local CAP Sealed DEL sasl\r\n");
        send(&mut client, b"CAP LS 302\r\nCAP REQ :sasl\r\n");
        assert_eq!(line(&mut client), ":irc.local CAP Sealed LS cap-notify\r\n");
        assert_eq!(line(&mut client), ":irc.local CAP Sealed NAK sasl\r\n");
        let mut fresh = connect(server.local_addr());
        send(&mut fresh, b"CAP LS 302\r\nCAP REQ :sasl\r\n");
        assert_eq!(line(&mut fresh), ":irc.local CAP * LS cap-notify\r\n");
        assert_eq!(line(&mut fresh), ":irc.local CAP * NAK sasl\r\n");
        server.shutdown().unwrap();
    }

    #[test]
    fn sealed_health_observation_logs_out_even_before_proof_bit_changes() {
        let _credential_fixture = crate::credential_fixture_guard();
        let owner = owner(PASS);
        let proof = wait(
            owner
                .try_authenticate(AccountName::new("alice").unwrap(), PASS)
                .unwrap(),
        );
        assert!(proof.is_current());
        let mut state = SaslSession::new(owner.clone());
        state.proof = Some((AccountName::new("alice").unwrap(), proof));
        state.sasl = true;
        state.notify = true;
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mut client = connect(listener.local_addr().unwrap());
        let (mut stream, _) = listener.accept().unwrap();
        let session = Session::new();
        // Simulate the stale local proof observation without scheduling races.
        state
            .poll_health(
                false,
                &mut SaslOutput::PlainFixture(&mut stream),
                &session,
                Limits::default(),
                &AtomicBool::new(false),
            )
            .unwrap();
        assert_eq!(
            line(&mut client),
            ":irc.local 901 * *!guest@irc.local :You are now logged out\r\n"
        );
        assert_eq!(line(&mut client), ":irc.local CAP * DEL sasl\r\n");
        assert!(state.proof.is_none());
        assert!(!state.sasl);
        assert!(!state.available);
    }
}
