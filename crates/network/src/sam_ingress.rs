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

use base64ct::{Base64, Encoding};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    client_admission::{Admission, Client, Limits, ModeratorDestination, Refusal},
    i2p::{I2pDestination, TrustedRouterStream},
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

fn line(socket: &mut DeadlineSocket) -> Result<Zeroizing<Vec<u8>>, IngressError> {
    let mut result = Zeroizing::new(Vec::with_capacity(MAX_CONTROL_LINE + 1));
    let mut byte = Zeroizing::new([0u8; 1]);
    for _ in 0..=MAX_CONTROL_LINE {
        socket.read_exact(byte.as_mut_slice())?;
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

// SAM V3 PrivateKeyFile online Ed25519 / crypto type 0 profile.
const DESTINATION_LEN: usize = 391;
const PRIVATE_LEN: usize = DESTINATION_LEN + 256 + 32;
const ENCODED_LEN: usize = PRIVATE_LEN.div_ceil(3) * 4;

/// Imported host-owned SAM private Destination. Only the online signature
/// type 7 / crypto type 0 profile is accepted here. No public-key-only,
/// offline-signature, alternate certificate or unknown private format.
pub struct StableDestinationKey {
    encoded: Zeroizing<Vec<u8>>,
    destination_hash: [u8; 32],
}

impl std::fmt::Debug for StableDestinationKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StableDestinationKey(<redacted>)")
    }
}

impl StableDestinationKey {
    /// Consumes the caller's I2P Base64 private key buffer. Protected storage
    /// and authorization are the caller's responsibility. Cryptographic key
    /// validity is checked by the trusted SAM router during session creation.
    pub fn import(encoded: Vec<u8>) -> Result<Self, IngressError> {
        let encoded = Zeroizing::new(encoded);
        let destination_hash = private_destination_hash(&encoded)?;
        Ok(Self {
            encoded,
            destination_hash,
        })
    }
}

fn private_destination_hash(encoded: &[u8]) -> Result<[u8; 32], IngressError> {
    if encoded.len() != ENCODED_LEN {
        return Err(IngressError::Invalid);
    }
    let mut canonical = Zeroizing::new([0u8; ENCODED_LEN]);
    for (out, byte) in canonical.iter_mut().zip(encoded) {
        *out = match *byte {
            b'-' => b'+',
            b'~' => b'/',
            b if b.is_ascii_alphanumeric() || b == b'=' => b,
            _ => return Err(IngressError::Invalid),
        };
    }
    let mut decoded = Zeroizing::new([0u8; PRIVATE_LEN]);
    let bytes = Base64::decode(canonical.as_slice(), decoded.as_mut_slice())
        .map_err(|_| IngressError::Invalid)?;
    let mut reencoded = Zeroizing::new([0u8; ENCODED_LEN]);
    if bytes.len() != PRIVATE_LEN
        || Base64::encode(bytes, reencoded.as_mut_slice())
            .map_err(|_| IngressError::Invalid)?
            .as_bytes()
            != canonical.as_slice()
        || bytes[384..391] != [5, 0, 4, 0, 7, 0, 0]
        || bytes[DESTINATION_LEN + 256..].iter().all(|&byte| byte == 0)
    {
        return Err(IngressError::Invalid);
    }
    Ok(Sha256::digest(&bytes[..DESTINATION_LEN]).into())
}

/// Find exactly one field. Never render a returned value in an error.
fn field<'a>(line: &'a [u8], prefix: &[u8], key: &[u8]) -> Option<&'a [u8]> {
    let mut matches = line
        .strip_prefix(prefix)?
        .split(|&b| b == b' ')
        .filter_map(|field| field.strip_prefix(key));
    let value = matches.next()?;
    if matches.next().is_some() {
        None
    } else {
        Some(value)
    }
}

fn verify_stable(
    socket: &mut DeadlineSocket,
    status: &[u8],
    key: &StableDestinationKey,
) -> Result<(), IngressError> {
    let echoed =
        field(status, b"SESSION STATUS ", b"DESTINATION=").ok_or(IngressError::RouterRejected)?;
    if private_destination_hash(echoed).map_err(|_| IngressError::RouterRejected)?
        != key.destination_hash
    {
        return Err(IngressError::RouterRejected);
    }
    socket.write_all(b"NAMING LOOKUP NAME=ME\n")?;
    let reply = line(socket)?;
    let prefix = b"NAMING REPLY ";
    if !accepted(&reply, prefix, false) || field(&reply, prefix, b"NAME=") != Some(b"ME") {
        return Err(IngressError::RouterRejected);
    }
    let value = field(&reply, prefix, b"VALUE=").ok_or(IngressError::RouterRejected)?;
    let public = std::str::from_utf8(value).map_err(|_| IngressError::RouterRejected)?;
    let destination = I2pDestination::parse(public).map_err(|_| IngressError::RouterRejected)?;
    if destination.pin().digest != key.destination_hash {
        return Err(IngressError::RouterRejected);
    }
    Ok(())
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
        Self::open_inner(trusted_endpoint, id, limits, stop, wait, None)
    }

    /// Opens exactly the explicitly imported stable Destination. Failure
    /// closes the attempted owner; no generated/transient fallback.
    pub fn open_stable(
        trusted_endpoint: SocketAddr,
        id: &str,
        limits: Limits,
        stop: Arc<AtomicBool>,
        wait: Duration,
        key: &StableDestinationKey,
    ) -> Result<Self, IngressError> {
        Self::open_inner(trusted_endpoint, id, limits, stop, wait, Some(key))
    }

    fn open_inner(
        trusted_endpoint: SocketAddr,
        id: &str,
        limits: Limits,
        stop: Arc<AtomicBool>,
        wait: Duration,
        stable: Option<&StableDestinationKey>,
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
        socket.write_all(format!("SESSION CREATE STYLE=STREAM ID={id} DESTINATION=").as_bytes())?;
        if let Some(key) = stable {
            // Do not format the secret into an extra command allocation.
            socket.write_all(&key.encoded)?;
            socket.write_all(b"\n")?;
        } else {
            socket.write_all(b"TRANSIENT SIGNATURE_TYPE=7\n")?;
        }
        // The router may echo private material. The bounded response is
        // zeroized on drop, and never exposed in an error or returned guest.
        let status = line(&mut socket)?;
        if !accepted(&status, b"SESSION STATUS ", false) {
            return Err(IngressError::RouterRejected);
        }
        if let Some(key) = stable {
            verify_stable(&mut socket, &status, key)?;
        }
        drop(status);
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
