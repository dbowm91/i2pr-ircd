use super::{AccountError, AccountName, AccountStore, PrincipalId, SNAPSHOT_MAX};
use sha2::{Digest, Sha256};
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions, TryLockError};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const STATE: &str = "accounts";
const LOCK: &str = "owner.lock";
const PENDING: &str = "accounts.pending";
const DIGEST_LEN: usize = 32;
const FILE_MAX: usize = SNAPSHOT_MAX + DIGEST_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurableError {
    Account(AccountError),
    UnsafePath,
    Busy,
    InvalidState,
    Interrupted,
    Io,
    Poisoned,
}

impl From<AccountError> for DurableError {
    fn from(error: AccountError) -> Self {
        Self::Account(error)
    }
}

fn io<T>(result: std::io::Result<T>) -> Result<T, DurableError> {
    result.map_err(|_| DurableError::Io)
}

fn same_object(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

fn validate_file(meta: &Metadata, uid: u32) -> Result<(), DurableError> {
    if !meta.is_file() || meta.mode() & 0o7777 != 0o600 || meta.uid() != uid || meta.nlink() != 1 {
        return Err(DurableError::UnsafePath);
    }
    Ok(())
}

struct PrivateDir {
    path: PathBuf,
    directory: File,
    uid: u32,
}

impl PrivateDir {
    fn open(path: &Path) -> Result<Self, DurableError> {
        let path: PathBuf = path.components().collect();
        let meta = io(fs::symlink_metadata(&path))?;
        if !meta.is_dir() || meta.mode() & 0o7777 != 0o700 {
            return Err(DurableError::UnsafePath);
        }
        let canonical = io(fs::canonicalize(&path))?;
        let directory = io(File::open(&canonical))?;
        if !same_object(&meta, &io(directory.metadata())?) {
            return Err(DurableError::UnsafePath);
        }
        Ok(Self {
            path: canonical,
            directory,
            uid: meta.uid(),
        })
    }

    fn check(&self) -> Result<(), DurableError> {
        let named = io(fs::symlink_metadata(&self.path))?;
        if !named.is_dir()
            || named.mode() & 0o7777 != 0o700
            || named.uid() != self.uid
            || !same_object(&named, &io(self.directory.metadata())?)
        {
            return Err(DurableError::UnsafePath);
        }
        Ok(())
    }

    fn existing(&self, name: &str, write: bool) -> Result<File, DurableError> {
        self.check()?;
        let path = self.path.join(name);
        let meta = io(fs::symlink_metadata(&path))?;
        validate_file(&meta, self.uid)?;
        let file = io(OpenOptions::new().read(true).write(write).open(&path))?;
        let actual = io(file.metadata())?;
        validate_file(&actual, self.uid)?;
        if !same_object(&meta, &actual) {
            return Err(DurableError::UnsafePath);
        }
        Ok(file)
    }

    fn create(&self, name: &str) -> Result<File, DurableError> {
        self.check()?;
        let file = io(OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.path.join(name)))?;
        validate_file(&io(file.metadata())?, self.uid)?;
        Ok(file)
    }

    fn absent(&self, name: &str) -> Result<bool, DurableError> {
        self.check()?;
        match fs::symlink_metadata(self.path.join(name)) {
            Ok(_) => Ok(false),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(_) => Err(DurableError::Io),
        }
    }

    fn sync(&self) -> Result<(), DurableError> {
        self.check()?;
        io(self.directory.sync_all())
    }
}

fn lock(file: &File) -> Result<(), DurableError> {
    match file.try_lock() {
        Ok(()) => Ok(()),
        Err(TryLockError::WouldBlock) => Err(DurableError::Busy),
        Err(TryLockError::Error(_)) => Err(DurableError::Io),
    }
}

fn read_state(dir: &PrivateDir, limit: usize) -> Result<AccountStore, DurableError> {
    let file = dir.existing(STATE, false)?;
    let mut bytes = Zeroizing::new(Vec::new());
    io(file.take((FILE_MAX + 1) as u64).read_to_end(&mut bytes))?;
    if bytes.len() <= DIGEST_LEN || bytes.len() > FILE_MAX {
        return Err(DurableError::InvalidState);
    }
    let (payload, digest) = bytes.split_at(bytes.len() - DIGEST_LEN);
    if &Sha256::digest(payload)[..] != digest {
        return Err(DurableError::InvalidState);
    }
    AccountStore::restore(limit, payload).map_err(|_| DurableError::InvalidState)
}

fn replace(dir: &PrivateDir, store: &AccountStore, initial: bool) -> Result<(), DurableError> {
    if !dir.absent(PENDING)? {
        return Err(DurableError::Interrupted);
    }
    if initial {
        if !dir.absent(STATE)? {
            return Err(DurableError::InvalidState);
        }
    } else {
        dir.existing(STATE, false)?;
    }
    let snapshot = store.snapshot();
    let mut pending = dir.create(PENDING)?;
    io(pending.write_all(snapshot.as_bytes()))?;
    io(pending.write_all(&Sha256::digest(snapshot.as_bytes())))?;
    io(pending.sync_all())?;
    drop(pending);
    dir.check()?;
    io(fs::rename(dir.path.join(PENDING), dir.path.join(STATE)))?;
    dir.sync()
}

/// Single-owner private account persistence on local Linux/macOS filesystems.
pub struct DurableAccountOwner {
    dir: PrivateDir,
    lock: File,
    store: AccountStore,
    limit: usize,
    poisoned: bool,
}

impl DurableAccountOwner {
    /// Creates a new directory; never initializes an existing store.
    pub fn initialize(path: &Path, limit: usize) -> Result<Self, DurableError> {
        let store = AccountStore::new(limit)?;
        io(DirBuilder::new().mode(0o700).create(path))?;
        let dir = PrivateDir::open(path)?;
        let lock_file = dir.create(LOCK)?;
        lock(&lock_file)?;
        io(lock_file.sync_all())?;
        replace(&dir, &store, true)?;
        let parent = dir.path.parent().ok_or(DurableError::UnsafePath)?;
        io(io(File::open(parent))?.sync_all())?;
        Ok(Self {
            dir,
            lock: lock_file,
            store,
            limit,
            poisoned: false,
        })
    }

    /// Acquires the existing owner lock and validates the entire snapshot.
    pub fn open(path: &Path, limit: usize) -> Result<Self, DurableError> {
        let dir = PrivateDir::open(path)?;
        let lock_file = dir.existing(LOCK, true)?;
        lock(&lock_file)?;
        if !dir.absent(PENDING)? {
            return Err(DurableError::Interrupted);
        }
        let store = read_state(&dir, limit)?;
        Ok(Self {
            dir,
            lock: lock_file,
            store,
            limit,
            poisoned: false,
        })
    }

    pub(crate) fn check(&mut self) -> Result<(), DurableError> {
        if self.poisoned {
            return Err(DurableError::Poisoned);
        }
        let result = self.dir.existing(LOCK, false).and_then(|file| {
            if same_object(&io(file.metadata())?, &io(self.lock.metadata())?) {
                Ok(())
            } else {
                Err(DurableError::UnsafePath)
            }
        });
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    fn transaction<T>(
        &mut self,
        operation: impl FnOnce(&mut AccountStore) -> Result<T, AccountError>,
    ) -> Result<T, DurableError> {
        self.transaction_guarded(operation, || true)
    }

    fn transaction_guarded<T>(
        &mut self,
        operation: impl FnOnce(&mut AccountStore) -> Result<T, AccountError>,
        still_authorized: impl Fn() -> bool,
    ) -> Result<T, DurableError> {
        self.check()?;
        let snapshot = self.store.snapshot();
        let mut next = AccountStore::restore(self.limit, snapshot.as_bytes())?;
        let result = operation(&mut next)?;
        if !still_authorized() {
            return Err(AccountError::Denied.into());
        }
        if let Err(error) = replace(&self.dir, &next, false) {
            self.poisoned = true;
            return Err(error);
        }
        self.store = next;
        Ok(result)
    }

    pub fn register(
        &mut self,
        name: AccountName,
        password: &[u8],
    ) -> Result<PrincipalId, DurableError> {
        self.transaction(|store| store.register(name, password))
    }

    pub fn authenticate(
        &mut self,
        name: &AccountName,
        password: &[u8],
    ) -> Result<PrincipalId, DurableError> {
        self.check()?;
        self.store.authenticate(name, password).map_err(Into::into)
    }

    pub fn change_password(
        &mut self,
        name: &AccountName,
        current: &[u8],
        replacement: &[u8],
    ) -> Result<(), DurableError> {
        self.change_password_with_principal(name, current, replacement)
            .map(|_| ())
    }

    pub(crate) fn change_password_with_principal(
        &mut self,
        name: &AccountName,
        current: &[u8],
        replacement: &[u8],
    ) -> Result<PrincipalId, DurableError> {
        self.transaction(|store| store.change_password_with_principal(name, current, replacement))
    }

    pub(crate) fn change_password_authorized(
        &mut self,
        name: &AccountName,
        principal: PrincipalId,
        current: &[u8],
        replacement: &[u8],
        still_authorized: impl Fn() -> bool,
    ) -> Result<PrincipalId, DurableError> {
        self.transaction_guarded(
            |store| {
                store.change_password_authorized(
                    name,
                    principal,
                    current,
                    replacement,
                    &still_authorized,
                )
            },
            &still_authorized,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    const FIRST: &[u8] = b"fixture-password-001";
    const SECOND: &[u8] = b"fixture-password-002";

    static FIXTURE_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct Fixture {
        path: PathBuf,
        _guard: std::sync::MutexGuard<'static, ()>,
    }

    impl Fixture {
        fn new() -> Self {
            let guard = FIXTURE_SERIAL.lock().unwrap();
            let mut nonce = [0u8; 16];
            getrandom::fill(&mut nonce).unwrap();
            let name = format!("ircd-account-test-{:032x}", u128::from_be_bytes(nonce));
            let path = std::env::temp_dir().join(name);
            DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self {
                path,
                _guard: guard,
            }
        }

        fn store(&self) -> PathBuf {
            self.path.join("private")
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn authorized_credential_staging_rechecks_before_durable_replace() {
        let fixture = Fixture::new();
        let path = fixture.store();
        let alice = AccountName::new("alice").unwrap();
        let mut owner = DurableAccountOwner::initialize(&path, 1).unwrap();
        let principal = owner.register(alice.clone(), FIRST).unwrap();
        let before = fs::read(path.join(STATE)).unwrap();
        let checks = std::cell::Cell::new(0);
        let still_authorized = || {
            checks.set(checks.get() + 1);
            checks.get() < 3
        };
        assert!(matches!(
            owner.change_password_authorized(&alice, principal, FIRST, SECOND, still_authorized),
            Err(DurableError::Account(AccountError::Denied))
        ));
        assert_eq!(checks.get(), 3);
        assert!(fs::read(path.join(STATE)).unwrap() == before);
        drop(owner);
        let mut owner = DurableAccountOwner::open(&path, 1).unwrap();
        assert_eq!(owner.authenticate(&alice, FIRST), Ok(principal));
    }

    #[test]
    fn durable_restart_rotation_and_exclusive_owner() {
        let fixture = Fixture::new();
        let path = fixture.store();
        let alice = AccountName::new("Alice").unwrap();
        let mut owner = DurableAccountOwner::initialize(&path, 2).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o700);
        for name in [LOCK, STATE] {
            assert_eq!(
                fs::metadata(path.join(name)).unwrap().mode() & 0o7777,
                0o600
            );
        }
        assert!(matches!(
            DurableAccountOwner::open(&path, 2),
            Err(DurableError::Busy)
        ));
        assert!(matches!(
            DurableAccountOwner::open(&fixture.path.join("./private"), 2),
            Err(DurableError::Busy)
        ));
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "durable::tests::owner_child_probe",
                "--nocapture",
            ])
            .env("IRCD_TEST_LOCK_PATH", &path)
            .output()
            .unwrap();
        assert!(child.status.success());
        assert!(String::from_utf8_lossy(&child.stdout).contains("child owner refused"));
        let principal = owner.register(alice.clone(), FIRST).unwrap();
        assert!(
            !fs::read(path.join(STATE))
                .unwrap()
                .windows(FIRST.len())
                .any(|w| w == FIRST)
        );
        drop(owner);
        let mut owner = DurableAccountOwner::open(&path, 2).unwrap();
        assert_eq!(owner.authenticate(&alice, FIRST), Ok(principal));
        let before = fs::read(path.join(STATE)).unwrap();
        assert_eq!(
            owner.change_password(&alice, FIRST, b"short"),
            Err(DurableError::Account(AccountError::InvalidPassword))
        );
        assert_eq!(fs::read(path.join(STATE)).unwrap(), before);
        owner.change_password(&alice, FIRST, SECOND).unwrap();
        drop(owner);
        let mut owner = DurableAccountOwner::open(&path, 2).unwrap();
        assert_eq!(
            owner.authenticate(&alice, FIRST),
            Err(DurableError::Account(AccountError::Denied))
        );
        assert_eq!(owner.authenticate(&alice, SECOND), Ok(principal));
        assert!(matches!(
            DurableAccountOwner::initialize(&path, 2),
            Err(DurableError::Io)
        ));
    }

    #[test]
    fn owner_child_probe() {
        if let Some(path) = std::env::var_os("IRCD_TEST_LOCK_PATH") {
            assert!(matches!(
                DurableAccountOwner::open(Path::new(&path), 2),
                Err(DurableError::Busy)
            ));
            println!("child owner refused");
        }
    }

    #[test]
    fn corrupt_missing_and_interrupted_state_never_reinitializes() {
        let fixture = Fixture::new();
        let path = fixture.store();
        let owner = DurableAccountOwner::initialize(&path, 2).unwrap();
        drop(owner);
        let state = path.join(STATE);
        let good = fs::read(&state).unwrap();
        for len in [0, 2, good.len() - 1] {
            fs::write(&state, &good[..len]).unwrap();
            let error = DurableAccountOwner::open(&path, 2).err();
            assert_eq!(error, Some(DurableError::InvalidState), "length {len}");
            assert_eq!(fs::read(&state).unwrap(), good[..len]);
        }
        let mut corrupt = good.clone();
        corrupt[0] ^= 1;
        fs::write(&state, &corrupt).unwrap();
        assert!(matches!(
            DurableAccountOwner::open(&path, 2),
            Err(DurableError::InvalidState)
        ));
        let mut bad = good[..good.len() - DIGEST_LEN].to_vec();
        bad[0] ^= 1;
        let digest = Sha256::digest(&bad);
        bad.extend_from_slice(&digest);
        fs::write(&state, bad).unwrap();
        assert!(matches!(
            DurableAccountOwner::open(&path, 2),
            Err(DurableError::InvalidState)
        ));
        fs::write(&state, &good).unwrap();
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path.join(PENDING))
            .unwrap();
        assert!(matches!(
            DurableAccountOwner::open(&path, 2),
            Err(DurableError::Interrupted)
        ));
        assert_eq!(fs::read(&state).unwrap(), good);
        fs::remove_file(path.join(PENDING)).unwrap();
        fs::remove_file(&state).unwrap();
        assert!(DurableAccountOwner::open(&path, 2).is_err());
        assert!(!state.exists());
    }

    #[test]
    fn reject_permissions_symlinks_hardlinks_and_lock_replacement() {
        let fixture = Fixture::new();
        let path = fixture.store();
        let mut owner = DurableAccountOwner::initialize(&path, 2).unwrap();
        let alias = fixture.path.join("alias");
        symlink(&path, &alias).unwrap();
        assert!(matches!(
            DurableAccountOwner::open(&alias, 2),
            Err(DurableError::UnsafePath)
        ));
        fs::rename(path.join(LOCK), path.join("old-lock")).unwrap();
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path.join(LOCK))
            .unwrap();
        assert_eq!(
            owner.authenticate(&AccountName::new("alice").unwrap(), FIRST),
            Err(DurableError::UnsafePath)
        );
        assert_eq!(
            owner.authenticate(&AccountName::new("alice").unwrap(), FIRST),
            Err(DurableError::Poisoned)
        );
        drop(owner);
        let state = path.join(STATE);
        fs::set_permissions(&state, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            DurableAccountOwner::open(&path, 2),
            Err(DurableError::UnsafePath)
        ));
        fs::set_permissions(&state, fs::Permissions::from_mode(0o600)).unwrap();
        let copy = fixture.path.join("hard");
        fs::hard_link(&state, &copy).unwrap();
        assert!(matches!(
            DurableAccountOwner::open(&path, 2),
            Err(DurableError::UnsafePath)
        ));
        fs::remove_file(&copy).unwrap();
        fs::rename(&state, &copy).unwrap();
        symlink(&copy, &state).unwrap();
        assert!(matches!(
            DurableAccountOwner::open(&path, 2),
            Err(DurableError::UnsafePath)
        ));
        fs::remove_file(&state).unwrap();
        fs::rename(&copy, &state).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            DurableAccountOwner::open(&path, 2),
            Err(DurableError::UnsafePath)
        ));
    }

    #[test]
    fn persistence_failure_poisoned_owner_without_committed_change() {
        let fixture = Fixture::new();
        let path = fixture.store();
        let mut owner = DurableAccountOwner::initialize(&path, 2).unwrap();
        let before = fs::read(path.join(STATE)).unwrap();
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path.join(PENDING))
            .unwrap();
        let alice = AccountName::new("alice").unwrap();
        assert_eq!(
            owner.register(alice.clone(), FIRST),
            Err(DurableError::Interrupted)
        );
        assert_eq!(
            owner.authenticate(&alice, FIRST),
            Err(DurableError::Poisoned)
        );
        assert_eq!(fs::read(path.join(STATE)).unwrap(), before);
    }
}
