//! Private I2P federation stream boundary. Router session ownership is external.
use std::fmt;
use std::io::{self, BufReader, Read, Write};

use base64ct::{Base64, Encoding};
use sha2::{Digest, Sha256};

use crate::{
    Authority, Direction, LinkError, LinkTable, LinkToken, NodeId, RequestVerifier, TransportPin,
};

const MAX_PREFACE: usize = 16 * 1024;
const MAX_STATUS: usize = 1024;
const MIN_DESTINATION_BYTES: usize = 387;

#[derive(Clone, PartialEq, Eq)]
pub struct I2pDestination {
    canonical: String,
    pin: TransportPin,
}

impl I2pDestination {
    /// Full public Destination only: no hostname, b32 alias, or private key.
    pub fn parse(input: &str) -> Result<Self, StreamError> {
        if input.len() > MAX_PREFACE
            || !input
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'~' | b'='))
        {
            return Err(StreamError::InvalidDestination);
        }
        let standard = input.replace('-', "+").replace('~', "/");
        let decoded = Base64::decode_vec(&standard).map_err(|_| StreamError::InvalidDestination)?;
        if decoded.len() < MIN_DESTINATION_BYTES || Base64::encode_string(&decoded) != standard {
            return Err(StreamError::InvalidDestination);
        }
        let certificate_len = usize::from(u16::from_be_bytes([decoded[385], decoded[386]]));
        if decoded.len() != MIN_DESTINATION_BYTES + certificate_len {
            return Err(StreamError::InvalidDestination);
        }
        let digest: [u8; 32] = Sha256::digest(&decoded).into();
        let pin =
            TransportPin::i2p_destination(digest).map_err(|_| StreamError::InvalidDestination)?;
        Ok(Self {
            canonical: input.to_owned(),
            pin,
        })
    }

    pub fn as_router_target(&self) -> &str {
        &self.canonical
    }

    pub fn pin(&self) -> TransportPin {
        self.pin
    }
}

impl fmt::Debug for I2pDestination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("I2pDestination(<redacted>)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamError {
    Io(io::ErrorKind),
    Truncated,
    PrefaceTooLong,
    InvalidStatus,
    RouterRejected,
    InvalidDestination,
    InvalidPreface,
    Link(LinkError),
}

impl From<io::Error> for StreamError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

impl From<LinkError> for StreamError {
    fn from(error: LinkError) -> Self {
        Self::Link(error)
    }
}

#[derive(Clone, Copy)]
enum Dialect {
    StockSam,
    PrivateAppHost,
}

/// The supplied stream must be obtained from a locally trusted router channel
/// after sending the appropriate non-silent STREAM ACCEPT/CONNECT request.
/// This is an explicit caller trust boundary, not proof that arbitrary bytes
/// or ordinary TCP originated at an I2P router. Apply router wait deadlines
/// before passing a blocking stream to these adapters.
pub struct TrustedRouterStream<S> {
    stream: S,
    dialect: Dialect,
}

impl<S: Read + Write> TrustedRouterStream<S> {
    pub fn from_trusted_stock_sam(stream: S) -> Self {
        Self {
            stream,
            dialect: Dialect::StockSam,
        }
    }

    pub fn from_trusted_private_apphost(stream: S) -> Self {
        Self {
            stream,
            dialect: Dialect::PrivateAppHost,
        }
    }
}

/// An admitted federation link. Reading it preserves any bytes coalesced
/// with router metadata; writing goes straight to the same supplied stream.
/// The owner must disconnect its token when the link terminates.
pub struct I2pLink<S> {
    stream: BufReader<S>,
    token: LinkToken,
}

impl<S: Read> I2pLink<S> {
    pub fn token(&self) -> LinkToken {
        self.token
    }
}

impl<S: Read> Read for I2pLink<S> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.stream.read(output)
    }
}

impl<S: Read + Write> Write for I2pLink<S> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream.get_mut().write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.get_mut().flush()
    }
}

fn read_line<S: Read>(stream: &mut BufReader<S>, limit: usize) -> Result<String, StreamError> {
    let mut line = Vec::new();
    loop {
        let mut byte = [0];
        if stream.read(&mut byte)? == 0 {
            return Err(StreamError::Truncated);
        }
        if byte[0] == b'\n' {
            break;
        }
        if line.len() == limit {
            return Err(StreamError::PrefaceTooLong);
        }
        line.push(byte[0]);
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    if !line.iter().all(|b| (b' '..=b'~').contains(b)) {
        return Err(StreamError::InvalidPreface);
    }
    String::from_utf8(line).map_err(|_| StreamError::InvalidPreface)
}

fn read_status<S: Read>(stream: &mut BufReader<S>) -> Result<(), StreamError> {
    let line = read_line(stream, MAX_STATUS)?;
    let result = line
        .strip_prefix("STREAM STATUS RESULT=")
        .ok_or(StreamError::InvalidStatus)?;
    // Success must be unambiguous; failures never expose router text.
    if result == "OK" {
        Ok(())
    } else if result.starts_with("OK ") {
        Err(StreamError::InvalidStatus)
    } else {
        Err(StreamError::RouterRejected)
    }
}

fn stock_destination(line: &str) -> Result<I2pDestination, StreamError> {
    let mut fields = line.split(' ');
    let destination = I2pDestination::parse(fields.next().unwrap_or_default())?;
    let mut from_port = false;
    let mut to_port = false;
    for field in fields {
        let (seen, value) = if let Some(value) = field.strip_prefix("FROM_PORT=") {
            (&mut from_port, value)
        } else if let Some(value) = field.strip_prefix("TO_PORT=") {
            (&mut to_port, value)
        } else {
            return Err(StreamError::InvalidPreface);
        };
        if *seen
            || value.is_empty()
            || !value.bytes().all(|b| b.is_ascii_digit())
            || value.parse::<u16>().is_err()
        {
            return Err(StreamError::InvalidPreface);
        }
        *seen = true;
    }
    Ok(destination)
}

fn read_destination<S: Read>(
    stream: &mut BufReader<S>,
    dialect: Dialect,
) -> Result<I2pDestination, StreamError> {
    let line = read_line(stream, MAX_PREFACE)?;
    match dialect {
        Dialect::StockSam => stock_destination(&line),
        Dialect::PrivateAppHost => {
            let destination = line
                .strip_prefix("DESTINATION=")
                .ok_or(StreamError::InvalidPreface)?;
            I2pDestination::parse(destination)
        }
    }
}

pub(crate) fn accept_metadata<S: Read + Write>(
    router: TrustedRouterStream<S>,
) -> Result<(BufReader<S>, I2pDestination), StreamError> {
    let mut stream = BufReader::new(router.stream);
    read_status(&mut stream)?;
    let destination = read_destination(&mut stream, router.dialect)?;
    Ok((stream, destination))
}

impl LinkTable {
    /// Admits an inbound I2P stream only if its verified router metadata
    /// matches an explicitly authorized I2P destination pin.
    pub fn accept_i2p<S: Read + Write>(
        &mut self,
        router: TrustedRouterStream<S>,
    ) -> Result<I2pLink<S>, StreamError> {
        if !self.config.local_role().allows_link(Direction::Inbound) {
            return Err(LinkError::InvalidDirection.into());
        }
        let (stream, destination) = accept_metadata(router)?;
        let pin = destination.pin();
        let peer = self
            .config
            .peers
            .values()
            .find(|peer| peer.pin == pin)
            .ok_or(LinkError::UnknownPeer)?;
        let token = self.connect(peer.node, Direction::Inbound, pin)?;
        Ok(I2pLink { stream, token })
    }

    /// The trusted opener is called only for a configured matching I2P
    /// Destination. It must request STREAM CONNECT to that exact full
    /// Destination and return its non-silent reply stream. This method has no
    /// resolver or direct TCP fallback. Router status is consumed before
    /// allocating a link token.
    pub fn connect_i2p<S: Read + Write>(
        &mut self,
        peer: NodeId,
        destination: &I2pDestination,
        open: impl FnOnce(&I2pDestination) -> io::Result<TrustedRouterStream<S>>,
    ) -> Result<I2pLink<S>, StreamError> {
        let configured = self.config.peers.get(&peer).ok_or(LinkError::UnknownPeer)?;
        if !configured.policy.allows(Direction::Outbound) {
            return Err(LinkError::InvalidDirection.into());
        }
        if configured.pin != destination.pin() {
            return Err(LinkError::InvalidPin.into());
        }
        if self.active.contains_key(&peer) {
            return Err(LinkError::AlreadyConnected.into());
        }
        if self.generation == u64::MAX {
            return Err(LinkError::Exhausted.into());
        }
        let router = open(destination)?;
        let mut stream = BufReader::new(router.stream);
        read_status(&mut stream)?;
        let token = self.connect(peer, Direction::Outbound, destination.pin())?;
        Ok(I2pLink { stream, token })
    }
}

impl<V: RequestVerifier> Authority<V> {
    pub fn accept_i2p<S: Read + Write>(
        &mut self,
        router: TrustedRouterStream<S>,
    ) -> Result<I2pLink<S>, StreamError> {
        self.links.accept_i2p(router)
    }

    pub fn connect_i2p<S: Read + Write>(
        &mut self,
        peer: NodeId,
        destination: &I2pDestination,
        open: impl FnOnce(&I2pDestination) -> io::Result<TrustedRouterStream<S>>,
    ) -> Result<I2pLink<S>, StreamError> {
        self.links.connect_i2p(peer, destination, open)
    }
}
