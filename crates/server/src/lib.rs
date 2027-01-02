#![forbid(unsafe_code)]

use i2pr_ircd_wire::{
    Action, Direction, Framer, RegistrationOutcome, Session, encode_server_line, parse_line,
};
mod chat;
#[cfg(test)]
mod protected_ingress;
#[cfg(test)]
mod sasl;
pub mod service_policy;

#[cfg(test)]
fn credential_fixture_guard() -> std::sync::MutexGuard<'static, ()> {
    // Avoid resource contention between independent fixed-cost KDF fixtures.
    static GATE: Mutex<()> = Mutex::new(());
    GATE.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

use chat::{ChatPool, ChatState, MAX_CHANNEL_NAME, MAX_TOPIC_LEN, NickLease, QUEUE_CAPACITY};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const SERVER: &str = "irc.local";
const POLL: Duration = Duration::from_millis(20);
const MAX_CLIENTS: usize = 256;

pub struct VerifiedPeerBinding {
    opaque: [u8; 32],
}

impl VerifiedPeerBinding {
    pub fn opaque(&self) -> &[u8; 32] {
        &self.opaque
    }
}

#[derive(Default)]
pub struct IngressMetadata {
    verified_peer: Option<VerifiedPeerBinding>,
}

impl IngressMetadata {
    pub fn verified_peer(&self) -> Option<&VerifiedPeerBinding> {
        self.verified_peer.as_ref()
    }
}

#[derive(Clone, Copy)]
pub struct Limits {
    pub max_clients: usize,
    pub registration_timeout: Duration,
    pub frame_timeout: Duration,
    pub idle_timeout: Duration,
    pub write_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_clients: 64,
            registration_timeout: Duration::from_secs(30),
            frame_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(120),
            write_timeout: Duration::from_secs(5),
        }
    }
}

impl Limits {
    fn validate(self) -> io::Result<Self> {
        let valid = |time: Duration| !time.is_zero() && time <= Duration::from_secs(3600);
        if !(1..=MAX_CLIENTS).contains(&self.max_clients)
            || !valid(self.registration_timeout)
            || !valid(self.frame_timeout)
            || !valid(self.idle_timeout)
            || !valid(self.write_timeout)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid limits",
            ));
        }
        Ok(self)
    }
}

#[derive(Clone, Default)]
struct AccountMode {
    #[cfg(test)]
    owner: Option<Arc<ircd_services::worker::CredentialWorker>>,
}

pub struct Server {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<io::Result<()>>>,
}

impl Server {
    pub fn bind(port: u16, limits: Limits) -> io::Result<Self> {
        Self::bind_inner(port, limits, AccountMode::default())
    }

    fn bind_inner(port: u16, limits: Limits, accounts: AccountMode) -> io::Result<Self> {
        let limits = limits.validate()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = stop.clone();
        let worker = thread::Builder::new()
            .name("irc-listener".into())
            .spawn(move || accept_loop(listener, limits, worker_stop, accounts))?;
        Ok(Self {
            address,
            stop,
            worker: Some(worker),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    pub fn is_finished(&self) -> bool {
        self.worker.as_ref().is_none_or(JoinHandle::is_finished)
    }

    pub fn shutdown(mut self) -> io::Result<()> {
        self.stop_and_join()
    }

    fn stop_and_join(&mut self) -> io::Result<()> {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| io::Error::other("listener failed"))?
        } else {
            Ok(())
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.stop_and_join();
    }
}

fn accept_loop(
    listener: TcpListener,
    limits: Limits,
    stop: Arc<AtomicBool>,
    accounts: AccountMode,
) -> io::Result<()> {
    let nicks = Arc::new(Mutex::new(ChatState::default()));
    let mut workers: Vec<JoinHandle<()>> = Vec::with_capacity(limits.max_clients);
    let outcome = loop {
        if stop.load(Ordering::Acquire) {
            break Ok(());
        }
        let mut index = 0;
        while index < workers.len() {
            if workers[index].is_finished() {
                let _ = workers.swap_remove(index).join();
            } else {
                index += 1;
            }
        }
        match listener.accept() {
            Ok((stream, _)) => {
                if workers.len() >= limits.max_clients {
                    drop(stream);
                    thread::sleep(POLL);
                    continue;
                }
                let accepted = Instant::now();
                let pool = nicks.clone();
                let halt = stop.clone();
                let accounts = accounts.clone();
                if let Ok(worker) =
                    thread::Builder::new()
                        .name("irc-client".into())
                        .spawn(move || {
                            let _ = serve(
                                stream,
                                IngressMetadata::default(),
                                limits,
                                pool,
                                halt,
                                accepted,
                                accounts,
                            );
                        })
                {
                    workers.push(worker);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => thread::sleep(POLL),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => break Err(error),
        }
    };
    drop(listener);
    stop.store(true, Ordering::Release);
    for worker in workers {
        let _ = worker.join();
    }
    outcome
}

fn fold_nick(nick: &str) -> String {
    nick.bytes()
        .map(|byte| match byte {
            b'[' => '{',
            b']' => '}',
            b'\\' => '|',
            b'^' => '~',
            other => char::from(other.to_ascii_lowercase()),
        })
        .collect()
}

fn send(
    stream: &mut TcpStream,
    bytes: &[u8],
    limit: Duration,
    stop: &AtomicBool,
) -> io::Result<()> {
    let deadline = Instant::now() + limit;
    let mut remaining = bytes;
    while !remaining.is_empty() {
        let wait = deadline.saturating_duration_since(Instant::now());
        if wait.is_zero() || stop.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "write deadline"));
        }
        stream.set_write_timeout(Some(wait.min(POLL)))?;
        match stream.write(remaining) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(size) => remaining = &remaining[size..],
            Err(error) if retryable(&error) => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn drain(
    stream: &mut TcpStream,
    received: &Receiver<Vec<u8>>,
    limits: Limits,
    stop: &AtomicBool,
    closed: &AtomicBool,
) -> io::Result<()> {
    let deadline = Instant::now() + limits.write_timeout;
    for _ in 0..QUEUE_CAPACITY {
        if closed.load(Ordering::Acquire) {
            break;
        }
        match received.try_recv() {
            Ok(line) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "output drain deadline",
                    ));
                }
                send(stream, &line, remaining, stop)?;
            }
            Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
        }
    }
    Ok(())
}

fn retryable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

fn numeric(
    stream: &mut TcpStream,
    code: &[u8],
    args: &[&[u8]],
    limits: Limits,
    stop: &AtomicBool,
) -> io::Result<()> {
    let bytes = encode_server_line(Some(SERVER.as_bytes()), code, args)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid output"))?;
    send(stream, &bytes, limits.write_timeout, stop)
}

fn welcome(
    stream: &mut TcpStream,
    nickname: &str,
    limits: Limits,
    stop: &AtomicBool,
) -> io::Result<()> {
    let nick = nickname.as_bytes();
    numeric(stream, b"001", &[nick, b"Welcome to IRC"], limits, stop)?;
    numeric(
        stream,
        b"002",
        &[nick, b"Your host is irc.local"],
        limits,
        stop,
    )?;
    numeric(
        stream,
        b"003",
        &[nick, b"This service is ready"],
        limits,
        stop,
    )?;
    numeric(
        stream,
        b"004",
        &[nick, SERVER.as_bytes(), b"IRC", b"-", b"nostimv"],
        limits,
        stop,
    )?;
    let topic_len = format!("TOPICLEN={MAX_TOPIC_LEN}");
    let channel_len = format!("CHANNELLEN={MAX_CHANNEL_NAME}");
    numeric(
        stream,
        b"005",
        &[
            nick,
            b"CASEMAPPING=rfc1459",
            b"NICKLEN=30",
            b"CHANTYPES=#",
            b"PREFIX=(ov)@+",
            b"CHANMODES=,,,nstim",
            channel_len.as_bytes(),
            topic_len.as_bytes(),
            b"are supported",
        ],
        limits,
        stop,
    )?;
    numeric(
        stream,
        b"422",
        &[nick, b"MOTD file is missing"],
        limits,
        stop,
    )
}

fn serve(
    mut stream: TcpStream,
    _ingress: IngressMetadata,
    limits: Limits,
    pool: ChatPool,
    stop: Arc<AtomicBool>,
    accepted: Instant,
    _accounts: AccountMode,
) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_nodelay(true)?;
    let mut session = Session::new();
    let mut framer = Framer::new(Direction::Client);
    let mut lease: Option<NickLease> = None;
    let (out, received) = sync_channel(QUEUE_CAPACITY);
    let closed = Arc::new(AtomicBool::new(false));
    #[cfg(test)]
    let mut sasl = _accounts.owner.map(sasl::SaslSession::new);
    #[cfg(test)]
    let mut input = zeroize::Zeroizing::new([0u8; 4096]);
    #[cfg(not(test))]
    let mut input = [0u8; 4096];
    let mut last_read = accepted;
    let registration_deadline = accepted + limits.registration_timeout;
    let mut frame_start: Option<Instant> = None;
    loop {
        drain(&mut stream, &received, limits, &stop, &closed)?;
        if closed.load(Ordering::Acquire) {
            return Ok(());
        }
        let now = Instant::now();
        let mut deadline = last_read + limits.idle_timeout;
        if !session.is_registered() {
            deadline = deadline.min(registration_deadline);
        }
        if let Some(start) = frame_start {
            deadline = deadline.min(start + limits.frame_timeout);
        }
        let wait = deadline.saturating_duration_since(now);
        if wait.is_zero() || stop.load(Ordering::Acquire) {
            return Ok(());
        }
        #[cfg(test)]
        if let Some(sasl) = &mut sasl {
            sasl.poll(
                &mut sasl::SaslOutput::PlainFixture(&mut stream),
                &session,
                limits,
                &stop,
            )?;
        }
        stream.set_read_timeout(Some(wait.min(POLL)))?;
        let count = match stream.read(&mut input[..]) {
            Ok(0) => return Ok(()),
            Ok(count) => count,
            Err(error) if retryable(&error) => continue,
            Err(error) => return Err(error),
        };
        last_read = Instant::now();
        if last_read >= deadline {
            return Ok(());
        }
        for &byte in &input[..count] {
            let now = Instant::now();
            if closed.load(Ordering::Acquire)
                || stop.load(Ordering::Acquire)
                || (!session.is_registered() && now >= registration_deadline)
                || frame_start.is_some_and(|start| now >= start + limits.frame_timeout)
            {
                return Ok(());
            }
            if frame_start.is_none() {
                frame_start = Some(now);
            }
            let line = match framer.push(byte) {
                Ok(Some(line)) => line,
                Ok(None) => continue,
                Err(_) => return Ok(()),
            };
            frame_start = None;
            #[cfg(test)]
            let line = zeroize::Zeroizing::new(line);
            let message = match parse_line(&line, Direction::Client) {
                Ok(Some(message)) => message,
                Ok(None) => continue,
                Err(_) => return Ok(()),
            };
            #[cfg(test)]
            if let Some(sasl) = &mut sasl
                && sasl.handle(
                    &mut sasl::SaslOutput::PlainFixture(&mut stream),
                    &mut session,
                    &message,
                    limits,
                    &stop,
                )?
            {
                continue;
            }
            match session.handle(&message) {
                Action::None => {}
                Action::Close => return Ok(()),
                Action::Reply(reply) => {
                    let bytes = reply.encode(SERVER, session.nickname()).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "invalid output")
                    })?;
                    send(&mut stream, &bytes, limits.write_timeout, &stop)?;
                }
                Action::Register(request) => {
                    let reservation =
                        NickLease::acquire(&pool, request.nickname(), out.clone(), closed.clone())?;
                    match session
                        .resolve_registration(request.attempt(), reservation.is_some())
                        .map_err(|_| io::Error::other("stale registration"))?
                    {
                        RegistrationOutcome::Accepted => {
                            lease = reservation;
                            welcome(&mut stream, request.nickname(), limits, &stop)?;
                        }
                        RegistrationOutcome::Rejected(reply) => {
                            let bytes = reply.encode(SERVER, session.nickname()).map_err(|_| {
                                io::Error::new(io::ErrorKind::InvalidData, "invalid output")
                            })?;
                            send(&mut stream, &bytes, limits.write_timeout, &stop)?;
                        }
                    }
                }
                Action::Dispatch => {
                    let owner = lease
                        .as_mut()
                        .ok_or_else(|| io::Error::other("missing nickname ownership"))?;
                    if message.is_command(b"NICK") {
                        if let Some(nick) = owner.rename(message.params())? {
                            session
                                .commit_nickname(&nick)
                                .map_err(|_| io::Error::other("nickname commit failed"))?;
                        }
                        drain(&mut stream, &received, limits, &stop, &closed)?;
                        continue;
                    }
                    if owner.dispatch(&message)? {
                        drain(&mut stream, &received, limits, &stop, &closed)?;
                        continue;
                    }
                    let nick = session.nickname().unwrap_or("*").as_bytes();
                    let command = message.command();
                    if command.len() <= 64 {
                        numeric(
                            &mut stream,
                            b"421",
                            &[nick, command, b"Unknown command"],
                            limits,
                            &stop,
                        )?;
                    } else {
                        return Ok(());
                    }
                }
            }
            drain(&mut stream, &received, limits, &stop, &closed)?;
            if session.is_registered() && lease.is_none() {
                return Err(io::Error::other("missing nickname ownership"));
            }
        }
    }
}
