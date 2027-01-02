//! Explicit stock SAM guest listener with one session and one accept owner.

use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use ircd_network::{
    client_admission::{Limits as AdmissionLimits, Refusal},
    i2p::StreamError,
    sam_ingress::{IngressError, StableDestinationKey, StockSamIngress},
};

use super::{Limits, POLL, SamGuestDispatcher};

pub struct SamListenerConfig {
    pub trusted_endpoint: SocketAddr,
    pub session_id: String,
    pub startup_timeout: Duration,
    pub accept_timeout: Duration,
    pub guest_limits: Limits,
    pub admission_limits: AdmissionLimits,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SamListenerError {
    Invalid,
    Ingress(IngressError),
    Io(io::ErrorKind),
    Worker,
}

/// Explicitly constructed SAM guest listener. No CLI or direct
/// TCP ingress is selected by this API; the configured local bridge must be
/// trusted by the caller.
pub struct SamListener {
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<Result<(), SamListenerError>>>,
}

impl SamListener {
    pub fn start_transient(config: SamListenerConfig) -> Result<Self, SamListenerError> {
        Self::start(config, None)
    }

    /// Starts one explicitly imported stable Destination, without generation
    /// or transient fallback. The caller retains protected key custody.
    pub fn start_stable(
        config: SamListenerConfig,
        key: &StableDestinationKey,
    ) -> Result<Self, SamListenerError> {
        Self::start(config, Some(key))
    }

    fn start(
        config: SamListenerConfig,
        stable: Option<&StableDestinationKey>,
    ) -> Result<Self, SamListenerError> {
        let guest_limits = config
            .guest_limits
            .validate()
            .map_err(|_| SamListenerError::Invalid)?;
        if config.accept_timeout < Duration::from_millis(100)
            || config.accept_timeout > Duration::from_secs(120)
        {
            return Err(SamListenerError::Invalid);
        }
        let stop = Arc::new(AtomicBool::new(false));
        let ingress = match stable {
            Some(key) => StockSamIngress::open_stable(
                config.trusted_endpoint,
                &config.session_id,
                config.admission_limits,
                stop.clone(),
                config.startup_timeout,
                key,
            ),
            None => StockSamIngress::open(
                config.trusted_endpoint,
                &config.session_id,
                config.admission_limits,
                stop.clone(),
                config.startup_timeout,
            ),
        }
        .map_err(SamListenerError::Ingress)?;
        let dispatcher = Arc::new(
            SamGuestDispatcher::new(&ingress, guest_limits)
                .map_err(|_| SamListenerError::Invalid)?,
        );
        let worker_stop = stop.clone();
        let worker = thread::Builder::new()
            .name("irc-sam-listener".into())
            .spawn(move || {
                run(
                    ingress,
                    dispatcher,
                    guest_limits.max_clients,
                    config.accept_timeout,
                    worker_stop,
                )
            })
            .map_err(|e| SamListenerError::Io(e.kind()))?;
        Ok(Self {
            stop,
            worker: Some(worker),
        })
    }

    pub fn is_finished(&self) -> bool {
        self.worker.as_ref().is_none_or(JoinHandle::is_finished)
    }

    pub fn shutdown(mut self) -> Result<(), SamListenerError> {
        self.stop_and_join()
    }

    fn stop_and_join(&mut self) -> Result<(), SamListenerError> {
        self.stop.store(true, Ordering::Release);
        match self.worker.take() {
            Some(worker) => worker.join().map_err(|_| SamListenerError::Worker)?,
            None => Ok(()),
        }
    }
}

impl Drop for SamListener {
    fn drop(&mut self) {
        let _ = self.stop_and_join();
    }
}

fn reap(workers: &mut Vec<JoinHandle<()>>) -> Result<(), SamListenerError> {
    let mut index = 0;
    while index < workers.len() {
        if workers[index].is_finished() {
            workers
                .swap_remove(index)
                .join()
                .map_err(|_| SamListenerError::Worker)?;
        } else {
            index += 1;
        }
    }
    Ok(())
}

fn pause(stop: &AtomicBool, duration: Duration) {
    let end = Instant::now() + duration;
    while !stop.load(Ordering::Acquire) {
        let remaining = end.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return;
        }
        thread::sleep(remaining.min(POLL));
    }
}

fn retry_delay(error: IngressError) -> Option<Duration> {
    match error {
        IngressError::Deadline => Some(POLL),
        // An individual accepted socket can disappear independently of
        // the still-live owner. The supervisor separately checks that owner.
        IngressError::Closed
        | IngressError::Io(
            io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::UnexpectedEof,
        )
        | IngressError::Admission(Refusal::Stream(StreamError::Io(
            io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::UnexpectedEof,
        ))) => Some(Duration::from_millis(100)),
        IngressError::Admission(Refusal::PrefaceRate) => Some(Duration::from_secs(1)),
        IngressError::Admission(
            Refusal::Pending
            | Refusal::KeyCapacity
            | Refusal::GlobalLive
            | Refusal::DestinationLive
            | Refusal::DestinationConnectRate
            | Refusal::Banned
            | Refusal::Stream(
                StreamError::Truncated
                | StreamError::PrefaceTooLong
                | StreamError::InvalidDestination
                | StreamError::InvalidPreface,
            ),
        ) => Some(Duration::from_millis(100)),
        _ => None,
    }
}

fn run(
    mut ingress: StockSamIngress,
    dispatcher: Arc<SamGuestDispatcher>,
    max_clients: usize,
    accept_timeout: Duration,
    stop: Arc<AtomicBool>,
) -> Result<(), SamListenerError> {
    let mut workers = Vec::with_capacity(max_clients);
    let outcome = loop {
        if stop.load(Ordering::Acquire) {
            break Ok(());
        }
        if let Err(error) = reap(&mut workers) {
            break Err(error);
        }
        match ingress.accept(accept_timeout) {
            Ok(guest) => {
                if stop.load(Ordering::Acquire) {
                    break Ok(());
                }
                if let Err(error) = reap(&mut workers) {
                    break Err(error);
                }
                if workers.len() >= max_clients {
                    drop(guest);
                    pause(&stop, POLL);
                    continue;
                }
                let dispatcher = dispatcher.clone();
                match thread::Builder::new()
                    .name("irc-sam-client".into())
                    .spawn(move || {
                        let _ = dispatcher.serve(guest);
                    }) {
                    Ok(worker) => workers.push(worker),
                    Err(error) => break Err(SamListenerError::Io(error.kind())),
                }
            }
            Err(error) => {
                if stop.load(Ordering::Acquire) {
                    break Ok(());
                }
                if !ingress.is_open() {
                    break Err(SamListenerError::Ingress(IngressError::Closed));
                }
                if let Some(delay) = retry_delay(error) {
                    pause(&stop, delay);
                } else {
                    break Err(SamListenerError::Ingress(error));
                }
            }
        }
    };
    stop.store(true, Ordering::Release);
    dispatcher.shutdown();
    drop(ingress);
    let mut result = outcome;
    for worker in workers {
        if worker.join().is_err() {
            result = Err(SamListenerError::Worker);
        }
    }
    result
}
