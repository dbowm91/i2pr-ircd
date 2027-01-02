//! Private, owner-scoped I2P client admission and moderation model.
use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, BufReader, Read, Write};
use std::sync::{Arc, Mutex};

use crate::i2p::{StreamError, TrustedRouterStream, accept_metadata};

const MAX_KEYS: usize = 4096;
const MAX_LIVE: usize = 256;
const MAX_PENDING: usize = 32;
const MAX_RATE: u32 = 65_536;
const MAX_WINDOW: u64 = 3600;
const MAX_BAN: u64 = 30 * 24 * 3600;
const B32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    pub count: u32,
    pub seconds: u64,
}

impl Rate {
    fn valid(self) -> bool {
        (1..=MAX_RATE).contains(&self.count) && (1..=MAX_WINDOW).contains(&self.seconds)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub keys: usize,
    pub global_live: usize,
    pub destination_live: usize,
    pub pending: usize,
    pub preface_rate: Rate,
    pub destination_connect_rate: Rate,
    pub global_command_rate: Rate,
    pub destination_command_rate: Rate,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            keys: MAX_KEYS,
            global_live: 64,
            destination_live: 4,
            pending: 16,
            preface_rate: Rate {
                count: 128,
                seconds: 60,
            },
            destination_connect_rate: Rate {
                count: 10,
                seconds: 60,
            },
            global_command_rate: Rate {
                count: 1024,
                seconds: 1,
            },
            destination_command_rate: Rate {
                count: 10,
                seconds: 1,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Bounds,
    Clock,
    Poisoned,
    PrefaceRate,
    Pending,
    Stream(StreamError),
    KeyCapacity,
    GlobalLive,
    DestinationLive,
    DestinationConnectRate,
    GlobalCommandRate,
    DestinationCommandRate,
    Banned,
    Revoked,
    ForeignOwner,
    InvalidLabel,
    Exhausted,
}

/// Selector for an explicitly authorized operator, never an ingress proof.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModeratorDestination([u8; 32]);

impl fmt::Debug for ModeratorDestination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ModeratorDestination(<redacted>)")
    }
}

impl ModeratorDestination {
    /// Only canonical unblinded normal b32.i2p names are accepted.
    pub fn parse(label: &str) -> Result<Self, Refusal> {
        let encoded = label
            .strip_suffix(".b32.i2p")
            .ok_or(Refusal::InvalidLabel)?;
        if encoded.len() != 52 {
            return Err(Refusal::InvalidLabel);
        }
        let mut data = [0u8; 32];
        let mut accumulator = 0u16;
        let mut bits = 0u32;
        let mut index = 0;
        for byte in encoded.bytes() {
            let value = B32
                .iter()
                .position(|&x| x == byte)
                .ok_or(Refusal::InvalidLabel)?;
            accumulator = (accumulator << 5) | value as u16;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                data[index] = (accumulator >> bits) as u8;
                index += 1;
                accumulator &= (1 << bits) - 1;
            }
        }
        if index != 32 || accumulator != 0 || data == [0; 32] {
            return Err(Refusal::InvalidLabel);
        }
        Ok(Self(data))
    }

    /// Private operator representation. Never include in IRC output or logs.
    pub fn as_b32(self) -> String {
        let mut label = String::with_capacity(60);
        let mut accumulator = 0u16;
        let mut bits = 0u32;
        for byte in self.0 {
            accumulator = (accumulator << 8) | u16::from(byte);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                label.push(B32[((accumulator >> bits) & 31) as usize] as char);
            }
            accumulator &= (1 << bits) - 1;
        }
        if bits != 0 {
            label.push(B32[(accumulator << (5 - bits)) as usize] as char);
        }
        label.push_str(".b32.i2p");
        label
    }
}

#[derive(Default)]
struct Window {
    start: u64,
    used: u32,
}

impl Window {
    fn expired(&self, now: u64, rate: Rate) -> bool {
        self.used == 0 || now - self.start >= rate.seconds
    }

    fn consume(&mut self, now: u64, rate: Rate) -> bool {
        if self.expired(now, rate) {
            self.start = now;
            self.used = 0;
        }
        if self.used == rate.count {
            return false;
        }
        self.used += 1;
        true
    }
}

#[derive(Default)]
struct Entry {
    live: usize,
    connect: Window,
    command: Window,
    banned_until: u64,
    epoch: u64,
}

struct State {
    limits: Limits,
    now: u64,
    keys: BTreeMap<ModeratorDestination, Entry>,
    live: usize,
    pending: usize,
    prefaces: Window,
    commands: Window,
}

impl State {
    fn advance(&mut self, now: u64) -> Result<(), Refusal> {
        if now < self.now {
            return Err(Refusal::Clock);
        }
        self.now = now;
        Ok(())
    }

    fn entry(&mut self, key: ModeratorDestination) -> Result<&mut Entry, Refusal> {
        if !self.keys.contains_key(&key) && self.keys.len() == self.limits.keys {
            self.keys.retain(|_, entry| {
                entry.live != 0
                    || entry.banned_until > self.now
                    || !entry
                        .connect
                        .expired(self.now, self.limits.destination_connect_rate)
                    || !entry
                        .command
                        .expired(self.now, self.limits.destination_command_rate)
            });
            if self.keys.len() == self.limits.keys {
                return Err(Refusal::KeyCapacity);
            }
        }
        Ok(self.keys.entry(key).or_default())
    }
}

/// Model owner. Caller must authenticate the local router and authorized
/// operator configuration; neither ordinary IRC nor a destination selector
/// can mint a session. Time is monotonic seconds from one owner clock.
pub struct Admission {
    state: Arc<Mutex<State>>,
}

impl Admission {
    pub fn new(limits: Limits) -> Result<Self, Refusal> {
        if !(1..=MAX_KEYS).contains(&limits.keys)
            || !(1..=MAX_LIVE).contains(&limits.global_live)
            || !(1..=limits.global_live).contains(&limits.destination_live)
            || !(1..=MAX_PENDING).contains(&limits.pending)
            || !limits.preface_rate.valid()
            || !limits.destination_connect_rate.valid()
            || !limits.global_command_rate.valid()
            || !limits.destination_command_rate.valid()
        {
            return Err(Refusal::Bounds);
        }
        Ok(Self {
            state: Arc::new(Mutex::new(State {
                limits,
                now: 0,
                keys: BTreeMap::new(),
                live: 0,
                pending: 0,
                prefaces: Window::default(),
                commands: Window::default(),
            })),
        })
    }

    /// Consumes a trusted non-silent ACCEPT reply. The caller must enforce
    /// a socket deadline. No state lock is held while reading router metadata.
    pub fn accept<S: Read + Write>(
        &self,
        router: TrustedRouterStream<S>,
        mut clock: impl FnMut() -> u64,
    ) -> Result<Client<S>, Refusal> {
        let started = clock();
        let pending = {
            let mut state = self.state.lock().map_err(|_| Refusal::Poisoned)?;
            state.advance(started)?;
            let limits = state.limits;
            if !state.prefaces.consume(started, limits.preface_rate) {
                return Err(Refusal::PrefaceRate);
            }
            if state.pending == limits.pending {
                return Err(Refusal::Pending);
            }
            state.pending += 1;
            Pending(self.state.clone())
        };
        let (stream, destination) = accept_metadata(router).map_err(Refusal::Stream)?;
        let key = ModeratorDestination(destination.pin().digest);
        let finished = clock();
        if finished < started {
            return Err(Refusal::Clock);
        }
        let epoch = {
            let mut state = self.state.lock().map_err(|_| Refusal::Poisoned)?;
            // The admission began at `now`; a slower read may have been
            // overtaken by another event. Apply the current owner time.
            let now = state.now.max(finished);
            state.advance(now)?;
            let limits = state.limits;
            let global_full = state.live == limits.global_live;
            let entry = state.entry(key)?;
            if entry.banned_until > now {
                return Err(Refusal::Banned);
            }
            if !entry.connect.consume(now, limits.destination_connect_rate) {
                return Err(Refusal::DestinationConnectRate);
            }
            if global_full {
                return Err(Refusal::GlobalLive);
            }
            if entry.live == limits.destination_live {
                return Err(Refusal::DestinationLive);
            }
            entry.live += 1;
            let epoch = entry.epoch;
            state.live += 1;
            epoch
        };
        drop(pending);
        Ok(Client {
            state: self.state.clone(),
            stream: Some(stream),
            key,
            epoch,
        })
    }

    /// Trusted operator access only; the owner must implement oper auth
    /// before exposing this to a command handler.
    pub fn operator_destination<S>(
        &self,
        client: &Client<S>,
    ) -> Result<ModeratorDestination, Refusal> {
        if Arc::ptr_eq(&self.state, &client.state) {
            Ok(client.key)
        } else {
            Err(Refusal::ForeignOwner)
        }
    }

    /// Bans an operator-selected destination and fences every existing
    /// session; expiry or an explicit unban cannot restore an old session.
    pub fn operator_ban(
        &self,
        key: ModeratorDestination,
        now: u64,
        seconds: u64,
    ) -> Result<(), Refusal> {
        if !(1..=MAX_BAN).contains(&seconds) {
            return Err(Refusal::Bounds);
        }
        let until = now.checked_add(seconds).ok_or(Refusal::Bounds)?;
        let mut state = self.state.lock().map_err(|_| Refusal::Poisoned)?;
        state.advance(now)?;
        let entry = state.entry(key)?;
        entry.epoch = entry.epoch.checked_add(1).ok_or(Refusal::Exhausted)?;
        entry.banned_until = entry.banned_until.max(until);
        Ok(())
    }

    pub fn operator_unban(&self, key: ModeratorDestination, now: u64) -> Result<(), Refusal> {
        let mut state = self.state.lock().map_err(|_| Refusal::Poisoned)?;
        state.advance(now)?;
        if let Some(entry) = state.keys.get_mut(&key) {
            entry.banned_until = 0;
        }
        Ok(())
    }
}

struct Pending(Arc<Mutex<State>>);
impl Drop for Pending {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.lock() {
            state.pending -= 1;
        }
    }
}

/// The admitted stream retains application bytes read with router metadata.
/// The owner must call `authorize_command` before dispatching every command
/// and close on revocation. This is not a production IRC listener.
pub struct Client<S> {
    state: Arc<Mutex<State>>,
    stream: Option<BufReader<S>>,
    key: ModeratorDestination,
    epoch: u64,
}

impl<S> Client<S> {
    pub(crate) fn transport_mut(&mut self) -> &mut S {
        self.stream.as_mut().expect("owned stream").get_mut()
    }

    pub fn authorize_command(&self, now: u64) -> Result<(), Refusal> {
        let mut state = self.state.lock().map_err(|_| Refusal::Poisoned)?;
        state.advance(now)?;
        let limits = state.limits;
        let entry = state.keys.get_mut(&self.key).ok_or(Refusal::Revoked)?;
        if entry.epoch != self.epoch || entry.banned_until > now {
            return Err(Refusal::Revoked);
        }
        if !entry.command.consume(now, limits.destination_command_rate) {
            return Err(Refusal::DestinationCommandRate);
        }
        if !state.commands.consume(now, limits.global_command_rate) {
            return Err(Refusal::GlobalCommandRate);
        }
        Ok(())
    }
}

impl<S> Drop for Client<S> {
    fn drop(&mut self) {
        drop(self.stream.take());
        if let Ok(mut state) = self.state.lock() {
            if let Some(entry) = state.keys.get_mut(&self.key) {
                entry.live -= 1;
            }
            state.live -= 1;
        }
    }
}

impl<S: Read> Read for Client<S> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.stream.as_mut().expect("owned stream").read(output)
    }
}

impl<S: Read + Write> Write for Client<S> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream
            .as_mut()
            .expect("owned stream")
            .get_mut()
            .write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream
            .as_mut()
            .expect("owned stream")
            .get_mut()
            .flush()
    }
}
