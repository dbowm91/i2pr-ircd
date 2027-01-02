//! Typed guest ingress; router metadata is never parsed by the IRC dispatcher.

use std::{
    io::{self, Read, Write},
    net::TcpStream,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use ircd_network::sam_ingress::{SamGuest, SamOwnerBinding, StockSamIngress};

use super::{AccountMode, ChatPool, ChatState, Limits, serve};

pub(super) trait GuestTransport: Read + Write {
    fn prepare(&mut self) -> io::Result<()>;
    fn set_read_poll(&mut self, wait: Duration) -> io::Result<()>;
    fn set_write_poll(&mut self, wait: Duration) -> io::Result<()>;
    fn authorize_frame(&self) -> bool;

    #[cfg(test)]
    fn plain_fixture(&mut self) -> io::Result<&mut TcpStream> {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

impl GuestTransport for TcpStream {
    fn prepare(&mut self) -> io::Result<()> {
        self.set_nonblocking(false)?;
        self.set_nodelay(true)
    }

    fn set_read_poll(&mut self, wait: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(wait))
    }

    fn set_write_poll(&mut self, wait: Duration) -> io::Result<()> {
        self.set_write_timeout(Some(wait))
    }

    fn authorize_frame(&self) -> bool {
        true
    }

    #[cfg(test)]
    fn plain_fixture(&mut self) -> io::Result<&mut TcpStream> {
        Ok(self)
    }
}

impl GuestTransport for SamGuest {
    fn prepare(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn set_read_poll(&mut self, wait: Duration) -> io::Result<()> {
        self.set_poll_timeout(wait)
    }

    fn set_write_poll(&mut self, wait: Duration) -> io::Result<()> {
        self.set_poll_timeout(wait)
    }

    fn authorize_frame(&self) -> bool {
        self.authorize_command().is_ok()
    }
}

/// One standalone IRC guest domain behind a trusted SAM session owner.
/// The caller owns admission/accept workers and must join them after shutdown.
/// This API cannot accept ordinary sockets or asserted destination strings.
pub struct SamGuestDispatcher {
    limits: Limits,
    owner: SamOwnerBinding,
    pool: ChatPool,
    stop: Arc<AtomicBool>,
    active: AtomicUsize,
}

impl SamGuestDispatcher {
    pub fn new(owner: &StockSamIngress, limits: Limits) -> io::Result<Self> {
        Ok(Self {
            limits: limits.validate()?,
            owner: owner.binding(),
            pool: Arc::new(Mutex::new(ChatState::default())),
            stop: Arc::new(AtomicBool::new(false)),
            active: AtomicUsize::new(0),
        })
    }

    /// Runs one admitted guest synchronously until disconnect/refusal.
    /// A bounded owner may run concurrent guests in its own workers.
    pub fn serve(&self, guest: SamGuest) -> io::Result<()> {
        if !self.owner.admits(&guest) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if self.stop.load(Ordering::Acquire) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.active
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                (active < self.limits.max_clients).then_some(active + 1)
            })
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        let _active = DispatchLease(&self.active);
        let accepted = guest.accepted_at();
        serve(
            guest,
            self.limits,
            self.pool.clone(),
            self.stop.clone(),
            accepted,
            AccountMode::default(),
        )
    }

    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::Release);
    }
}

struct DispatchLease<'a>(&'a AtomicUsize);

impl Drop for DispatchLease<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}
