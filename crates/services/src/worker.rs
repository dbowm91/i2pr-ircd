//! Bounded credential ownership, independent of socket reactor work.

#[cfg(any(target_os = "linux", target_os = "macos"))]
use super::durable::{DurableAccountOwner, DurableError};
use super::{AccountError, AccountName, AccountStore, PrincipalId, valid_password};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Weak};
use std::thread::{self, JoinHandle};
use zeroize::Zeroizing;

const MAX_QUEUE: usize = 16;
const MAX_SESSIONS: usize = 256;
const QUEUED: u8 = 0;
const STARTED: u8 = 1;
const CANCELED: u8 = 2;
const FINISHED: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerError {
    Account(AccountError),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Durable(DurableError),
    Busy,
    Closed,
    Canceled,
    InvalidCapacity,
}

impl From<AccountError> for WorkerError {
    fn from(value: AccountError) -> Self {
        Self::Account(value)
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl From<DurableError> for WorkerError {
    fn from(value: DurableError) -> Self {
        Self::Durable(value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelDisposition {
    NotStarted,
    InFlightOrComplete,
}

/// One bounded, nonblocking result slot. Dropping a queued ticket cancels it.
pub struct Ticket<T> {
    receiver: Receiver<Result<T, WorkerError>>,
    state: Arc<AtomicU8>,
}

impl<T> Ticket<T> {
    pub fn try_result(&self) -> Result<Option<Result<T, WorkerError>>, WorkerError> {
        match self.receiver.try_recv() {
            Ok(result) => Ok(Some(result)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err(WorkerError::Closed),
        }
    }

    /// An operation already started may finish; mutation outcome may be unknown.
    pub fn cancel(&self) -> CancelDisposition {
        match self
            .state
            .compare_exchange(QUEUED, CANCELED, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) | Err(CANCELED) => CancelDisposition::NotStarted,
            Err(_) => CancelDisposition::InFlightOrComplete,
        }
    }
}

impl<T> Drop for Ticket<T> {
    fn drop(&mut self) {
        let _ = self.cancel();
    }
}

struct SessionState {
    principal: PrincipalId,
    current: AtomicBool,
    stopping: Arc<AtomicBool>,
}

/// Local, nonserializable proof of one completed authentication.
/// It must not be copied into a cached authorization or sent to a client.
pub struct SessionProof(Arc<SessionState>);

impl SessionProof {
    pub fn is_current(&self) -> bool {
        self.0.current.load(Ordering::Acquire) && !self.0.stopping.load(Ordering::Acquire)
    }
}

impl fmt::Debug for SessionProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionProof([redacted])")
    }
}

impl Drop for SessionProof {
    fn drop(&mut self) {
        self.0.current.store(false, Ordering::Release);
    }
}

enum Backend {
    Memory(AccountStore),
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Durable(DurableAccountOwner),
}

impl Backend {
    fn check(&mut self) -> Result<(), WorkerError> {
        match self {
            Self::Memory(_) => Ok(()),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::Durable(owner) => owner.check().map_err(Into::into),
        }
    }
    fn register(&mut self, name: AccountName, password: &[u8]) -> Result<PrincipalId, WorkerError> {
        match self {
            Self::Memory(owner) => owner.register(name, password).map_err(Into::into),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::Durable(owner) => owner.register(name, password).map_err(Into::into),
        }
    }

    fn authenticate(
        &mut self,
        name: &AccountName,
        password: &[u8],
    ) -> Result<PrincipalId, WorkerError> {
        match self {
            Self::Memory(owner) => owner.authenticate(name, password).map_err(Into::into),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::Durable(owner) => owner.authenticate(name, password).map_err(Into::into),
        }
    }

    fn rotate(
        &mut self,
        name: &AccountName,
        current: &[u8],
        replacement: &[u8],
    ) -> Result<PrincipalId, WorkerError> {
        match self {
            Self::Memory(owner) => owner
                .change_password_with_principal(name, current, replacement)
                .map_err(Into::into),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::Durable(owner) => owner
                .change_password_with_principal(name, current, replacement)
                .map_err(Into::into),
        }
    }

    fn rotate_authorized(
        &mut self,
        name: &AccountName,
        principal: PrincipalId,
        current: &[u8],
        replacement: &[u8],
        still_authorized: impl Fn() -> bool,
    ) -> Result<PrincipalId, WorkerError> {
        match self {
            Self::Memory(owner) => owner
                .change_password_authorized(name, principal, current, replacement, still_authorized)
                .map_err(Into::into),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Self::Durable(owner) => owner
                .change_password_authorized(name, principal, current, replacement, still_authorized)
                .map_err(Into::into),
        }
    }
}

struct State {
    backend: Backend,
    proofs: Vec<Weak<SessionState>>,
    session_limit: usize,
    unavailable: bool,
    available: Arc<AtomicBool>,
    stopping: Arc<AtomicBool>,
}

impl State {
    fn check(&self) -> Result<(), WorkerError> {
        if self.unavailable {
            Err(WorkerError::Closed)
        } else {
            Ok(())
        }
    }

    fn invalidate(&mut self, principal: Option<PrincipalId>) {
        self.proofs.retain(|entry| {
            if let Some(proof) = entry.upgrade() {
                if principal.is_none() || Some(proof.principal) == principal {
                    proof.current.store(false, Ordering::Release);
                }
                proof.current.load(Ordering::Acquire)
            } else {
                false
            }
        });
    }

    fn inspect<T>(&mut self, result: Result<T, WorkerError>) -> Result<T, WorkerError> {
        let severe = match &result {
            Err(WorkerError::Account(
                AccountError::Unavailable | AccountError::InvalidSnapshot,
            )) => true,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Err(WorkerError::Durable(error)) => !matches!(
                error,
                DurableError::Account(
                    AccountError::InvalidName
                        | AccountError::InvalidPassword
                        | AccountError::Capacity
                        | AccountError::AlreadyRegistered
                        | AccountError::Denied
                )
            ),
            _ => false,
        };
        if severe {
            self.unavailable = true;
            self.invalidate(None);
            self.available.store(false, Ordering::Release);
        }
        result
    }

    fn authenticate(
        &mut self,
        name: &AccountName,
        password: &[u8],
    ) -> Result<SessionProof, WorkerError> {
        self.check()?;
        self.proofs.retain(|entry| {
            entry
                .upgrade()
                .is_some_and(|p| p.current.load(Ordering::Acquire))
        });
        if self.proofs.len() >= self.session_limit {
            return Err(WorkerError::Busy);
        }
        let result = self.backend.authenticate(name, password);
        let principal = self.inspect(result)?;
        let proof = Arc::new(SessionState {
            principal,
            current: AtomicBool::new(true),
            stopping: self.stopping.clone(),
        });
        self.proofs.push(Arc::downgrade(&proof));
        Ok(SessionProof(proof))
    }

    fn register(&mut self, name: AccountName, password: &[u8]) -> Result<PrincipalId, WorkerError> {
        self.check()?;
        let result = self.backend.register(name, password);
        self.inspect(result)
    }

    fn rotate(
        &mut self,
        name: &AccountName,
        current: &[u8],
        replacement: &[u8],
    ) -> Result<(), WorkerError> {
        self.check()?;
        let result = self.backend.rotate(name, current, replacement);
        let principal = self.inspect(result)?;
        self.invalidate(Some(principal));
        Ok(())
    }

    fn rotate_authorized(
        &mut self,
        proof: &Arc<SessionState>,
        name: &AccountName,
        current: &[u8],
        replacement: &[u8],
    ) -> Result<(), WorkerError> {
        let principal = self.validate(proof)?;
        let still_authorized =
            || proof.current.load(Ordering::Acquire) && !proof.stopping.load(Ordering::Acquire);
        let result =
            self.backend
                .rotate_authorized(name, principal, current, replacement, still_authorized);
        let principal = self.inspect(result)?;
        self.invalidate(Some(principal));
        Ok(())
    }

    fn validate(&mut self, proof: &Arc<SessionState>) -> Result<PrincipalId, WorkerError> {
        self.check()?;
        let result = self.backend.check();
        self.inspect(result)?;
        if !proof.current.load(Ordering::Acquire)
            || !self
                .proofs
                .iter()
                .any(|entry| entry.ptr_eq(&Arc::downgrade(proof)))
        {
            return Err(AccountError::Denied.into());
        }
        Ok(proof.principal)
    }
}

impl Drop for State {
    fn drop(&mut self) {
        self.invalidate(None);
        self.available.store(false, Ordering::Release);
    }
}

type Job = Box<dyn FnOnce(&mut State, bool) + Send>;

/// Single credential worker with fixed queue and session limits.
/// Only the supervisor should wait for shutdown.
pub struct CredentialWorker {
    sender: Option<SyncSender<Job>>,
    stopping: Arc<AtomicBool>,
    available: Arc<AtomicBool>,
    owner: Option<JoinHandle<()>>,
}

impl CredentialWorker {
    pub fn memory(store: AccountStore, queue: usize, sessions: usize) -> Result<Self, WorkerError> {
        Self::spawn(Backend::Memory(store), queue, sessions)
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn durable(
        owner: DurableAccountOwner,
        queue: usize,
        sessions: usize,
    ) -> Result<Self, WorkerError> {
        Self::spawn(Backend::Durable(owner), queue, sessions)
    }

    fn spawn(backend: Backend, queue: usize, sessions: usize) -> Result<Self, WorkerError> {
        if !(1..=MAX_QUEUE).contains(&queue) || !(1..=MAX_SESSIONS).contains(&sessions) {
            return Err(WorkerError::InvalidCapacity);
        }
        let (sender, receiver) = mpsc::sync_channel::<Job>(queue);
        let stopping = Arc::new(AtomicBool::new(false));
        let flag = stopping.clone();
        let available = Arc::new(AtomicBool::new(true));
        let health = available.clone();
        let owner = thread::Builder::new()
            .name("ircd-credentials".to_owned())
            .spawn(move || {
                let mut state = State {
                    backend,
                    proofs: Vec::with_capacity(sessions),
                    session_limit: sessions,
                    unavailable: false,
                    available: health,
                    stopping: flag.clone(),
                };
                while let Ok(job) = receiver.recv() {
                    job(&mut state, flag.load(Ordering::Acquire));
                }
            })
            .map_err(|_| WorkerError::Closed)?;
        Ok(Self {
            sender: Some(sender),
            stopping,
            available,
            owner: Some(owner),
        })
    }

    /// Current owner health; admission can still race a later failure.
    pub fn is_available(&self) -> bool {
        self.available.load(Ordering::Acquire) && !self.stopping.load(Ordering::Acquire)
    }

    fn submit<T: Send + 'static>(
        &self,
        action: impl FnOnce(&mut State) -> Result<T, WorkerError> + Send + 'static,
    ) -> Result<Ticket<T>, WorkerError> {
        if self.stopping.load(Ordering::Acquire) {
            return Err(WorkerError::Closed);
        }
        let (sender, receiver) = mpsc::sync_channel(1);
        let state = Arc::new(AtomicU8::new(QUEUED));
        let flag = state.clone();
        let job: Job = Box::new(move |owner, stopping| {
            if stopping
                || flag
                    .compare_exchange(QUEUED, STARTED, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
            {
                flag.store(CANCELED, Ordering::Release);
                let _ = sender.try_send(Err(WorkerError::Canceled));
                return;
            }
            let result = action(owner);
            flag.store(FINISHED, Ordering::Release);
            let _ = sender.try_send(result);
        });
        match self
            .sender
            .as_ref()
            .ok_or(WorkerError::Closed)?
            .try_send(job)
        {
            Ok(()) => Ok(Ticket { receiver, state }),
            Err(TrySendError::Full(_)) => Err(WorkerError::Busy),
            Err(TrySendError::Disconnected(_)) => Err(WorkerError::Closed),
        }
    }

    pub fn try_register(
        &self,
        name: AccountName,
        password: &[u8],
    ) -> Result<Ticket<PrincipalId>, WorkerError> {
        if !valid_password(password) {
            return Err(AccountError::InvalidPassword.into());
        }
        let password = Zeroizing::new(password.to_vec());
        self.submit(move |owner| owner.register(name, &password))
    }

    pub fn try_authenticate(
        &self,
        name: AccountName,
        password: &[u8],
    ) -> Result<Ticket<SessionProof>, WorkerError> {
        if !valid_password(password) {
            return Err(AccountError::Denied.into());
        }
        let password = Zeroizing::new(password.to_vec());
        self.submit(move |owner| owner.authenticate(&name, &password))
    }

    pub fn try_rotate(
        &self,
        name: AccountName,
        current: &[u8],
        replacement: &[u8],
    ) -> Result<Ticket<()>, WorkerError> {
        if !valid_password(current) {
            return Err(AccountError::Denied.into());
        }
        if !valid_password(replacement) {
            return Err(AccountError::InvalidPassword.into());
        }
        let current = Zeroizing::new(current.to_vec());
        let replacement = Zeroizing::new(replacement.to_vec());
        self.submit(move |owner| owner.rotate(&name, &current, &replacement))
    }

    /// Authorize and change only the proof's own account in the same owner job.
    /// A canceled in-flight ticket does not establish rollback after mutation admission.
    pub fn try_rotate_authorized(
        &self,
        proof: &SessionProof,
        name: AccountName,
        current: &[u8],
        replacement: &[u8],
    ) -> Result<Ticket<()>, WorkerError> {
        if !valid_password(current) {
            return Err(AccountError::Denied.into());
        }
        if !valid_password(replacement) {
            return Err(AccountError::InvalidPassword.into());
        }
        let proof = proof.0.clone();
        let current = Zeroizing::new(current.to_vec());
        let replacement = Zeroizing::new(replacement.to_vec());
        self.submit(move |owner| owner.rotate_authorized(&proof, &name, &current, &replacement))
    }

    /// Checks owner membership; a delayed result is not a bearer authorization.
    pub fn try_validate(&self, proof: &SessionProof) -> Result<Ticket<PrincipalId>, WorkerError> {
        let proof = proof.0.clone();
        self.submit(move |owner| owner.validate(&proof))
    }

    /// Stops accepting work, cancels queued requests, and waits for the current operation.
    pub fn shutdown(mut self) -> Result<(), WorkerError> {
        self.stop();
        self.owner
            .take()
            .ok_or(WorkerError::Closed)?
            .join()
            .map_err(|_| WorkerError::Closed)
    }

    fn stop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        self.sender.take();
    }
}

impl Drop for CredentialWorker {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const FIRST: &[u8] = b"fixture-password-001";
    const SECOND: &[u8] = b"fixture-password-002";

    fn name(value: &str) -> AccountName {
        AccountName::new(value).unwrap()
    }

    fn wait<T>(ticket: Ticket<T>) -> Result<T, WorkerError> {
        ticket
            .receiver
            .recv_timeout(Duration::from_secs(30))
            .expect("credential owner stalled")
    }

    #[test]
    fn queue_is_bounded_and_queued_cancel_never_runs() {
        let worker = CredentialWorker::memory(AccountStore::new(2).unwrap(), 1, 2).unwrap();
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        let held = worker
            .submit(move |_| {
                entered_tx.send(()).unwrap();
                release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                Ok(())
            })
            .unwrap();
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let queued = worker.try_register(name("alice"), FIRST).unwrap();
        assert!(matches!(
            worker.try_register(name("bob"), FIRST),
            Err(WorkerError::Busy)
        ));
        assert_eq!(queued.cancel(), CancelDisposition::NotStarted);
        assert_eq!(held.cancel(), CancelDisposition::InFlightOrComplete);
        assert!(held.try_result().unwrap().is_none());
        release_tx.send(()).unwrap();
        wait(held).unwrap();
        assert!(matches!(wait(queued), Err(WorkerError::Canceled)));
        assert!(matches!(
            wait(worker.try_authenticate(name("alice"), FIRST).unwrap()),
            Err(WorkerError::Account(AccountError::Denied))
        ));
        wait(worker.try_register(name("alice"), FIRST).unwrap()).unwrap();
        worker.shutdown().unwrap();
    }

    #[test]
    fn rotation_revokes_delayed_and_active_proofs_for_only_one_principal() {
        let worker = CredentialWorker::memory(AccountStore::new(2).unwrap(), 4, 4).unwrap();
        let alice = wait(worker.try_register(name("alice"), FIRST).unwrap()).unwrap();
        let bob = wait(worker.try_register(name("bob"), FIRST).unwrap()).unwrap();
        let active = wait(worker.try_authenticate(name("alice"), FIRST).unwrap()).unwrap();
        let delayed = worker.try_authenticate(name("alice"), FIRST).unwrap();
        let unrelated = wait(worker.try_authenticate(name("bob"), FIRST).unwrap()).unwrap();
        assert_eq!(wait(worker.try_validate(&active).unwrap()), Ok(alice));
        assert!(matches!(
            wait(worker.try_rotate(name("alice"), SECOND, FIRST).unwrap()),
            Err(WorkerError::Account(AccountError::Denied))
        ));
        assert!(active.is_current());
        wait(worker.try_rotate(name("alice"), FIRST, SECOND).unwrap()).unwrap();
        let delayed = wait(delayed).unwrap();
        assert!(!active.is_current());
        assert!(!delayed.is_current());
        assert!(unrelated.is_current());
        assert_eq!(
            wait(worker.try_validate(&active).unwrap()),
            Err(AccountError::Denied.into())
        );
        assert_eq!(
            wait(worker.try_validate(&delayed).unwrap()),
            Err(AccountError::Denied.into())
        );
        assert_eq!(wait(worker.try_validate(&unrelated).unwrap()), Ok(bob));
        assert!(matches!(
            wait(worker.try_authenticate(name("alice"), FIRST).unwrap()),
            Err(WorkerError::Account(AccountError::Denied))
        ));
        let new = wait(worker.try_authenticate(name("alice"), SECOND).unwrap()).unwrap();
        assert_eq!(wait(worker.try_validate(&new).unwrap()), Ok(alice));
        assert!(!format!("{new:?}").contains("alice"));
        worker.shutdown().unwrap();
        assert!(!new.is_current());
        assert!(!unrelated.is_current());
    }

    #[test]
    fn proof_capacity_drop_and_foreign_owner_denial() {
        let mut store = AccountStore::new(1).unwrap();
        let principal = store.register(name("alice"), FIRST).unwrap();
        let copy = AccountStore::restore(1, store.snapshot().as_bytes()).unwrap();
        let worker = CredentialWorker::memory(store, 2, 1).unwrap();
        let other = CredentialWorker::memory(copy, 2, 1).unwrap();
        let proof = wait(worker.try_authenticate(name("alice"), FIRST).unwrap()).unwrap();
        assert_eq!(
            wait(other.try_validate(&proof).unwrap()),
            Err(AccountError::Denied.into())
        );
        assert_eq!(
            wait(
                other
                    .try_rotate_authorized(&proof, name("alice"), FIRST, SECOND)
                    .unwrap()
            ),
            Err(AccountError::Denied.into())
        );
        assert!(matches!(
            wait(worker.try_authenticate(name("alice"), FIRST).unwrap()),
            Err(WorkerError::Busy)
        ));
        drop(proof);
        let next = wait(worker.try_authenticate(name("alice"), FIRST).unwrap()).unwrap();
        assert_eq!(wait(worker.try_validate(&next).unwrap()), Ok(principal));
        drop(next);
        let abandoned = worker.try_authenticate(name("alice"), FIRST).unwrap();
        drop(abandoned);
        let proof = wait(worker.try_authenticate(name("alice"), FIRST).unwrap()).unwrap();
        assert!(proof.is_current());
        drop(worker);
        assert!(!proof.is_current());
        other.shutdown().unwrap();
    }

    #[test]
    fn queued_proof_bound_rotation_rechecks_owner_after_revocation() {
        const THIRD: &[u8] = b"fixture-password-003";
        let worker = CredentialWorker::memory(AccountStore::new(1).unwrap(), 2, 1).unwrap();
        wait(worker.try_register(name("alice"), FIRST).unwrap()).unwrap();
        let proof = wait(worker.try_authenticate(name("alice"), FIRST).unwrap()).unwrap();
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        let held = worker
            .submit(move |_| {
                entered_tx.send(()).unwrap();
                release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                Ok(())
            })
            .unwrap();
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let admin_rotation = worker.try_rotate(name("alice"), FIRST, SECOND).unwrap();
        // The old proof still appears current while both jobs wait.
        assert!(proof.is_current());
        let queued = worker
            .try_rotate_authorized(&proof, name("alice"), SECOND, THIRD)
            .unwrap();
        assert!(matches!(
            worker.try_rotate_authorized(&proof, name("alice"), SECOND, THIRD),
            Err(WorkerError::Busy)
        ));
        release_tx.send(()).unwrap();
        wait(held).unwrap();
        wait(admin_rotation).unwrap();
        assert_eq!(wait(queued), Err(AccountError::Denied.into()));
        assert!(!proof.is_current());
        let fresh = wait(worker.try_authenticate(name("alice"), SECOND).unwrap()).unwrap();
        assert!(wait(worker.try_validate(&fresh).unwrap()).is_ok());

        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        let held = worker
            .submit(move |_| {
                entered_tx.send(()).unwrap();
                release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                Ok(())
            })
            .unwrap();
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let queued = worker
            .try_rotate_authorized(&fresh, name("alice"), SECOND, THIRD)
            .unwrap();
        drop(fresh);
        release_tx.send(()).unwrap();
        wait(held).unwrap();
        assert_eq!(wait(queued), Err(AccountError::Denied.into()));
        let fresh = wait(worker.try_authenticate(name("alice"), SECOND).unwrap()).unwrap();
        wait(
            worker
                .try_rotate_authorized(&fresh, name("alice"), SECOND, THIRD)
                .unwrap(),
        )
        .unwrap();
        assert!(!fresh.is_current());
        assert!(wait(worker.try_authenticate(name("alice"), THIRD).unwrap()).is_ok());
        worker.shutdown().unwrap();
    }

    #[test]
    fn shutdown_cancels_waiting_mutation_and_rejects_bad_capacity() {
        assert!(matches!(
            CredentialWorker::memory(AccountStore::new(1).unwrap(), 0, 1),
            Err(WorkerError::InvalidCapacity)
        ));
        assert!(matches!(
            CredentialWorker::memory(AccountStore::new(1).unwrap(), 1, MAX_SESSIONS + 1),
            Err(WorkerError::InvalidCapacity)
        ));
        let worker = CredentialWorker::memory(AccountStore::new(1).unwrap(), 1, 1).unwrap();
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        let held = worker
            .submit(move |_| {
                entered_tx.send(()).unwrap();
                release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                Ok(())
            })
            .unwrap();
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let queued = worker.try_register(name("alice"), FIRST).unwrap();
        let stopping = worker.stopping.clone();
        let shutdown = thread::spawn(move || worker.shutdown());
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !stopping.load(Ordering::Acquire) {
            assert!(std::time::Instant::now() < deadline);
            thread::yield_now();
        }
        release_tx.send(()).unwrap();
        wait(held).unwrap();
        assert!(matches!(wait(queued), Err(WorkerError::Canceled)));
        shutdown.join().unwrap().unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn durable_rotation_restart_and_poison_revoke_proofs() {
        use std::fs;
        use std::os::unix::fs::DirBuilderExt;
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let parent = std::env::temp_dir().join(format!(
            "ircd-credential-worker-{:032x}",
            u128::from_be_bytes(nonce)
        ));
        fs::DirBuilder::new().mode(0o700).create(&parent).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(parent.clone());
        let path = parent.join("state");
        let owner = DurableAccountOwner::initialize(&path, 2).unwrap();
        let worker = CredentialWorker::durable(owner, 2, 2).unwrap();
        let principal = wait(worker.try_register(name("alice"), FIRST).unwrap()).unwrap();
        let old = wait(worker.try_authenticate(name("alice"), FIRST).unwrap()).unwrap();
        wait(worker.try_rotate(name("alice"), FIRST, SECOND).unwrap()).unwrap();
        assert!(!old.is_current());
        worker.shutdown().unwrap();
        let owner = DurableAccountOwner::open(&path, 2).unwrap();
        let worker = CredentialWorker::durable(owner, 2, 2).unwrap();
        assert!(matches!(
            wait(worker.try_authenticate(name("alice"), FIRST).unwrap()),
            Err(WorkerError::Durable(DurableError::Account(
                AccountError::Denied
            )))
        ));
        let proof = wait(worker.try_authenticate(name("alice"), SECOND).unwrap()).unwrap();
        assert_eq!(wait(worker.try_validate(&proof).unwrap()), Ok(principal));
        fs::rename(path.join("owner.lock"), path.join("wrong-owner")).unwrap();
        assert!(matches!(
            wait(worker.try_validate(&proof).unwrap()),
            Err(WorkerError::Durable(_))
        ));
        assert!(!proof.is_current());
        assert!(matches!(
            wait(worker.try_authenticate(name("alice"), SECOND).unwrap()),
            Err(WorkerError::Closed)
        ));
        worker.shutdown().unwrap();

        let interrupted = parent.join("interrupted");
        let owner = DurableAccountOwner::initialize(&interrupted, 1).unwrap();
        let worker = CredentialWorker::durable(owner, 2, 2).unwrap();
        wait(worker.try_register(name("alice"), FIRST).unwrap()).unwrap();
        let proof = wait(worker.try_authenticate(name("alice"), FIRST).unwrap()).unwrap();
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(interrupted.join("accounts.pending"))
            .unwrap();
        assert!(matches!(
            wait(worker.try_rotate(name("alice"), FIRST, SECOND).unwrap()),
            Err(WorkerError::Durable(DurableError::Interrupted))
        ));
        assert!(!proof.is_current());
        assert!(!worker.is_available());
        assert!(matches!(
            wait(worker.try_validate(&proof).unwrap()),
            Err(WorkerError::Closed)
        ));
        worker.shutdown().unwrap();
        assert!(matches!(
            DurableAccountOwner::open(&interrupted, 1),
            Err(DurableError::Interrupted)
        ));
    }
}
