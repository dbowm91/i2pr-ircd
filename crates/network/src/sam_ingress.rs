//! Owner-managed stock SAM client ingress. The caller must trust the configured local bridge.

use std::{
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpStream},
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use crate::{
    client_admission::{Admission, Client, Limits, ModeratorDestination, Refusal},
    i2p::TrustedRouterStream,
};

const POLL: Duration = Duration::from_millis(100);
const MAX_WAIT: Duration = Duration::from_secs(120);
const MAX_CONTROL_LINE: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngressError {
    Invalid,
    Closed,
    Deadline,
    Io(io::ErrorKind),
    RouterRejected,
    Admission(Refusal),
}

impl From<io::Error> for IngressError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::TimedOut => Self::Deadline,
            io::ErrorKind::BrokenPipe | io::ErrorKind::Interrupted => Self::Closed,
            kind => Self::Io(kind),
        }
    }
}

struct Owner {
    socket: TcpStream,
    stop: Arc<AtomicBool>,
    live: AtomicBool,
}

impl Owner {
    fn check(&self) -> io::Result<()> {
        if self.stop.load(Ordering::Acquire) {
            self.close();
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if !self.live.load(Ordering::Acquire) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        // No commands are pending on the session owner. EOF or unexpected
        // control data invalidates the session rather than silently trusting it.
        match self.socket.peek(&mut [0u8; 1]) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
            _ => {
                self.close();
                Err(io::ErrorKind::BrokenPipe.into())
            }
        }
    }

    fn close(&self) {
        self.live.store(false, Ordering::Release);
        let _ = self.socket.shutdown(Shutdown::Both);
    }
}

struct DeadlineSocket {
    socket: TcpStream,
    stop: Arc<AtomicBool>,
    owner: Option<Arc<Owner>>,
    preface: Arc<AtomicBool>,
    deadline: Instant,
    active_poll: Duration,
}

impl DeadlineSocket {
    fn open(
        endpoint: SocketAddr,
        stop: Arc<AtomicBool>,
        owner: Option<Arc<Owner>>,
        deadline: Instant,
    ) -> Result<Self, IngressError> {
        if stop.load(Ordering::Acquire) {
            return Err(IngressError::Closed);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(IngressError::Deadline);
        }
        let socket = TcpStream::connect_timeout(&endpoint, remaining.min(POLL))?;
        socket.set_nodelay(true)?;
        Ok(Self {
            socket,
            stop,
            owner,
            preface: Arc::new(AtomicBool::new(true)),
            deadline,
            active_poll: POLL,
        })
    }

    fn wait(&self) -> io::Result<Duration> {
        if let Some(owner) = &self.owner {
            owner.check()?;
        } else if self.stop.load(Ordering::Acquire) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if self.preface.load(Ordering::Acquire) {
            let wait = self.deadline.saturating_duration_since(Instant::now());
            if wait.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Ok(wait.min(POLL))
        } else {
            Ok(self.active_poll)
        }
    }

    fn retry(&self, error: &io::Error) -> bool {
        self.preface.load(Ordering::Acquire)
            && matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
            )
    }
}

impl Read for DeadlineSocket {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        loop {
            self.socket.set_read_timeout(Some(self.wait()?))?;
            match self.socket.read(bytes) {
                Err(e) if self.retry(&e) => continue,
                other => return other,
            }
        }
    }
}

impl Write for DeadlineSocket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        loop {
            self.socket.set_write_timeout(Some(self.wait()?))?;
            match self.socket.write(bytes) {
                Err(e) if self.retry(&e) => continue,
                other => return other,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.wait()?;
        self.socket.flush()
    }
}

fn line(socket: &mut DeadlineSocket) -> Result<Vec<u8>, IngressError> {
    let mut result = Vec::new();
    for _ in 0..=MAX_CONTROL_LINE {
        let mut byte = [0];
        socket.read_exact(&mut byte)?;
        if byte[0] == b'\n' {
            if result.last() == Some(&b'\r') {
                result.pop();
            }
            if !result.iter().all(|b| (b' '..=b'~').contains(b)) {
                return Err(IngressError::RouterRejected);
            }
            return Ok(result);
        }
        result.push(byte[0]);
    }
    Err(IngressError::RouterRejected)
}

fn accepted(response: &[u8], prefix: &[u8], hello: bool) -> bool {
    let Some(fields) = response.strip_prefix(prefix) else {
        return false;
    };
    let mut result = false;
    let mut version = false;
    for field in fields.split(|&byte| byte == b' ') {
        if let Some(value) = field.strip_prefix(b"RESULT=") {
            if result || value != b"OK" {
                return false;
            }
            result = true;
        } else if let Some(value) = field.strip_prefix(b"VERSION=") {
            if !hello || version || !matches!(value, b"3.1" | b"3.2" | b"3.3") {
                return false;
            }
            version = true;
        } else {
            let Some(equal) = field.iter().position(|&b| b == b'=') else {
                return false;
            };
            if equal == 0
                || equal + 1 == field.len()
                || !field[..equal]
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
                || !field[equal + 1..].iter().all(|b| b.is_ascii_graphic())
            {
                return false;
            }
        }
    }
    result && (!hello || version)
}

fn hello(socket: &mut DeadlineSocket) -> Result<(), IngressError> {
    socket.write_all(b"HELLO VERSION MIN=3.1 MAX=3.3\n")?;
    if accepted(&line(socket)?, b"HELLO REPLY ", true) {
        Ok(())
    } else {
        Err(IngressError::RouterRejected)
    }
}

fn deadline(wait: Duration) -> Result<Instant, IngressError> {
    if wait.is_zero() || wait > MAX_WAIT {
        return Err(IngressError::Invalid);
    }
    Instant::now()
        .checked_add(wait)
        .ok_or(IngressError::Invalid)
}

/// One transient STREAM session, owned by its dedicated SAM control socket.
/// No ordinary IRC socket can enter this path; a trusted operator must choose
/// the local router endpoint. A loopback address alone does not authenticate it.
pub struct StockSamIngress {
    endpoint: SocketAddr,
    id: String,
    owner: Arc<Owner>,
    admission: Admission,
    clock: Instant,
}

/// Opaque reference to exactly one live stock SAM owner.
pub struct SamOwnerBinding(Weak<Owner>);

impl SamOwnerBinding {
    pub fn admits(&self, guest: &SamGuest) -> bool {
        self.0
            .upgrade()
            .is_some_and(|owner| Arc::ptr_eq(&owner, &guest.owner) && owner.check().is_ok())
    }
}

impl StockSamIngress {
    pub fn is_open(&self) -> bool {
        self.owner.check().is_ok()
    }

    pub fn binding(&self) -> SamOwnerBinding {
        SamOwnerBinding(Arc::downgrade(&self.owner))
    }

    pub fn open(
        trusted_endpoint: SocketAddr,
        id: &str,
        limits: Limits,
        stop: Arc<AtomicBool>,
        wait: Duration,
    ) -> Result<Self, IngressError> {
        if !trusted_endpoint.ip().is_loopback()
            || trusted_endpoint.port() == 0
            || id.is_empty()
            || id.len() > 32
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(IngressError::Invalid);
        }
        let deadline = deadline(wait)?;
        let admission = Admission::new(limits).map_err(IngressError::Admission)?;
        let mut socket = DeadlineSocket::open(trusted_endpoint, stop.clone(), None, deadline)?;
        hello(&mut socket)?;
        socket.write_all(
            format!("SESSION CREATE STYLE=STREAM ID={id} DESTINATION=TRANSIENT SIGNATURE_TYPE=7\n")
                .as_bytes(),
        )?;
        // The router may include a private Destination in this reply. Never
        // expose the line, retain it in the session, or use it as peer identity.
        if !accepted(&line(&mut socket)?, b"SESSION STATUS ", false) {
            return Err(IngressError::RouterRejected);
        }
        socket.socket.set_nonblocking(true)?;
        let owner = Arc::new(Owner {
            socket: socket.socket,
            stop,
            live: AtomicBool::new(true),
        });
        owner.check()?;
        Ok(Self {
            endpoint: trusted_endpoint,
            id: id.to_owned(),
            owner,
            admission,
            clock: Instant::now(),
        })
    }

    /// Only one pending ACCEPT per owner. The accepted connection owns its
    /// own socket and destination-specific admission lease.
    pub fn accept(&mut self, wait: Duration) -> Result<SamGuest, IngressError> {
        self.owner.check()?;
        let deadline = deadline(wait)?;
        let mut socket = DeadlineSocket::open(
            self.endpoint,
            self.owner.stop.clone(),
            Some(self.owner.clone()),
            deadline,
        )?;
        hello(&mut socket)?;
        socket.write_all(format!("STREAM ACCEPT ID={} SILENT=false\n", self.id).as_bytes())?;
        let preface = socket.preface.clone();
        let client = self
            .admission
            .accept(TrustedRouterStream::from_trusted_stock_sam(socket), || {
                self.clock.elapsed().as_secs()
            })
            .map_err(|error| match error {
                Refusal::Stream(crate::i2p::StreamError::Io(io::ErrorKind::TimedOut)) => {
                    IngressError::Deadline
                }
                Refusal::Stream(crate::i2p::StreamError::Io(io::ErrorKind::BrokenPipe)) => {
                    IngressError::Closed
                }
                other => IngressError::Admission(other),
            })?;
        self.owner.check()?;
        if Instant::now() >= deadline {
            return Err(IngressError::Deadline);
        }
        preface.store(false, Ordering::Release);
        Ok(SamGuest {
            client,
            accepted: Instant::now(),
            clock: self.clock,
            owner: self.owner.clone(),
        })
    }

    /// Private operator identity only, not a value for IRC messages or logs.
    pub fn operator_destination(&self, guest: &SamGuest) -> Result<ModeratorDestination, Refusal> {
        self.admission.operator_destination(&guest.client)
    }
}

impl Drop for StockSamIngress {
    fn drop(&mut self) {
        self.owner.close();
    }
}

/// Actual router stream and private admission lease. Dispatchers must invoke
/// authorize_command on each complete IRC command before handling it.
pub struct SamGuest {
    client: Client<DeadlineSocket>,
    accepted: Instant,
    clock: Instant,
    owner: Arc<Owner>,
}

impl SamGuest {
    /// The instant the verified router admission completed.
    pub fn accepted_at(&self) -> Instant {
        self.accepted
    }

    /// Cap the next data socket operation without exposing its descriptor.
    pub fn set_poll_timeout(&mut self, wait: Duration) -> io::Result<()> {
        if wait.is_zero() || wait > POLL {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.owner.check()?;
        self.client.transport_mut().active_poll = wait;
        Ok(())
    }

    pub fn authorize_command(&self) -> Result<(), Refusal> {
        self.owner.check().map_err(|_| Refusal::Revoked)?;
        self.client
            .authorize_command(self.clock.elapsed().as_secs())
    }
}

impl Read for SamGuest {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.owner.check()?;
        self.client.read(bytes)
    }
}

impl Write for SamGuest {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.owner.check()?;
        self.client.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.owner.check()?;
        self.client.flush()
    }
}
