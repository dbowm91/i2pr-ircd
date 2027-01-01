#![forbid(unsafe_code)]

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod durable;
pub mod worker;

use argon2::{Algorithm, Argon2, Params, Version};
use ircd_network::PrincipalId;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

const PROFILE: u8 = 1;
const SNAPSHOT_MAGIC: &[u8] = b"IRCDACCT\0";
const SNAPSHOT_VERSION: u8 = 1;
const NAME_MAX: usize = 24;
const MAX_ACCOUNTS: usize = 4096;
const PASSWORD_MIN: usize = 12;
const PASSWORD_MAX: usize = 1024;
const SALT_LEN: usize = 16;
const HASH_LEN: usize = 32;
const CREDENTIAL_LEN: usize = 1 + SALT_LEN + HASH_LEN;
const SNAPSHOT_MAX: usize =
    SNAPSHOT_MAGIC.len() + 1 + 2 + MAX_ACCOUNTS * (1 + NAME_MAX + 16 + CREDENTIAL_LEN);

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AccountName(String);

impl AccountName {
    pub fn new(input: &str) -> Result<Self, AccountError> {
        if input.is_empty()
            || input.len() > NAME_MAX
            || !input.as_bytes()[0].is_ascii_alphabetic()
            || !input
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(AccountError::InvalidName);
        }
        Ok(Self(input.to_ascii_lowercase()))
    }

    pub fn canonical(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for AccountName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountName([redacted])")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountError {
    InvalidName,
    InvalidPassword,
    Capacity,
    AlreadyRegistered,
    Denied,
    Unavailable,
    InvalidSnapshot,
}

fn valid_password(password: &[u8]) -> bool {
    (PASSWORD_MIN..=PASSWORD_MAX).contains(&password.len())
}

fn derive(
    password: &[u8],
    salt: &[u8; SALT_LEN],
) -> Result<Zeroizing<[u8; HASH_LEN]>, AccountError> {
    let params =
        Params::new(64 * 1024, 3, 1, Some(HASH_LEN)).map_err(|_| AccountError::Unavailable)?;
    let mut hash = Zeroizing::new([0; HASH_LEN]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, &mut hash[..])
        .map_err(|_| AccountError::Unavailable)?;
    Ok(hash)
}

struct Credential {
    salt: [u8; SALT_LEN],
    hash: [u8; HASH_LEN],
}

impl Credential {
    fn new(password: &[u8]) -> Result<Self, AccountError> {
        if !valid_password(password) {
            return Err(AccountError::InvalidPassword);
        }
        let mut salt = [0; SALT_LEN];
        getrandom::fill(&mut salt).map_err(|_| AccountError::Unavailable)?;
        if salt == [0; SALT_LEN] {
            return Err(AccountError::Unavailable);
        }
        let hash = derive(password, &salt)?;
        if bool::from(hash.as_slice().ct_eq(&[0; HASH_LEN])) {
            return Err(AccountError::Unavailable);
        }
        Ok(Self { salt, hash: *hash })
    }

    fn verify(&self, password: &[u8]) -> Result<bool, AccountError> {
        let candidate = derive(password, &self.salt)?;
        Ok(bool::from(self.hash.as_slice().ct_eq(candidate.as_slice())))
    }

    fn encode(&self, output: &mut Vec<u8>) {
        output.push(PROFILE);
        output.extend_from_slice(&self.salt);
        output.extend_from_slice(&self.hash);
    }

    fn decode(input: &[u8]) -> Result<Self, AccountError> {
        if input.len() != CREDENTIAL_LEN || input[0] != PROFILE {
            return Err(AccountError::InvalidSnapshot);
        }
        let salt = input[1..1 + SALT_LEN]
            .try_into()
            .map_err(|_| AccountError::InvalidSnapshot)?;
        let hash = input[1 + SALT_LEN..]
            .try_into()
            .map_err(|_| AccountError::InvalidSnapshot)?;
        if salt == [0; SALT_LEN] || hash == [0; HASH_LEN] {
            return Err(AccountError::InvalidSnapshot);
        }
        Ok(Self { salt, hash })
    }
}

impl Drop for Credential {
    fn drop(&mut self) {
        self.salt.zeroize();
        self.hash.zeroize();
    }
}

struct AccountRecord {
    principal: PrincipalId,
    credential: Credential,
}

/// Private canonical snapshot bytes. The owner must persist them securely.
pub struct AccountSnapshot(Zeroizing<Vec<u8>>);

impl AccountSnapshot {
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl fmt::Debug for AccountSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountSnapshot([redacted])")
    }
}

/// A bounded, single-owner credential table; no socket or disk I/O.
pub struct AccountStore {
    limit: usize,
    accounts: BTreeMap<AccountName, AccountRecord>,
    principals: BTreeSet<PrincipalId>,
}

impl fmt::Debug for AccountStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountStore")
            .field("accounts", &self.accounts.len())
            .field("limit", &self.limit)
            .finish_non_exhaustive()
    }
}

impl AccountStore {
    pub fn new(limit: usize) -> Result<Self, AccountError> {
        if !(1..=MAX_ACCOUNTS).contains(&limit) {
            return Err(AccountError::Capacity);
        }
        Ok(Self {
            limit,
            accounts: BTreeMap::new(),
            principals: BTreeSet::new(),
        })
    }

    pub fn register(
        &mut self,
        name: AccountName,
        password: &[u8],
    ) -> Result<PrincipalId, AccountError> {
        if self.accounts.contains_key(&name) {
            return Err(AccountError::AlreadyRegistered);
        }
        if self.accounts.len() >= self.limit {
            return Err(AccountError::Capacity);
        }
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|_| AccountError::Unavailable)?;
        let principal = PrincipalId::new(id).map_err(|_| AccountError::Unavailable)?;
        if self.principals.contains(&principal) {
            return Err(AccountError::Unavailable);
        }
        let credential = Credential::new(password)?;
        self.principals.insert(principal);
        self.accounts.insert(
            name,
            AccountRecord {
                principal,
                credential,
            },
        );
        Ok(principal)
    }

    /// Verifies an account credential, not a nickname or transport identity.
    ///
    /// The caller still owns the session binding and request authorization.
    pub fn authenticate(
        &mut self,
        name: &AccountName,
        password: &[u8],
    ) -> Result<PrincipalId, AccountError> {
        if !valid_password(password) {
            return Err(AccountError::Denied);
        }
        match self.accounts.get(name) {
            Some(record) if record.credential.verify(password)? => Ok(record.principal),
            Some(_) => Err(AccountError::Denied),
            None => {
                let _dummy = derive(password, &[1; SALT_LEN])?;
                Err(AccountError::Denied)
            }
        }
    }

    pub fn change_password(
        &mut self,
        name: &AccountName,
        current: &[u8],
        replacement: &[u8],
    ) -> Result<(), AccountError> {
        self.change_password_with_principal(name, current, replacement)
            .map(|_| ())
    }

    pub(crate) fn change_password_with_principal(
        &mut self,
        name: &AccountName,
        current: &[u8],
        replacement: &[u8],
    ) -> Result<PrincipalId, AccountError> {
        let principal = self.authenticate(name, current)?;
        let credential = Credential::new(replacement)?;
        let record = self
            .accounts
            .get_mut(name)
            .ok_or(AccountError::Unavailable)?;
        record.credential = credential;
        Ok(principal)
    }

    pub(crate) fn change_password_authorized(
        &mut self,
        name: &AccountName,
        principal: PrincipalId,
        current: &[u8],
        replacement: &[u8],
        still_authorized: impl Fn() -> bool,
    ) -> Result<PrincipalId, AccountError> {
        if !still_authorized()
            || self.accounts.get(name).map(|record| record.principal) != Some(principal)
        {
            return Err(AccountError::Denied);
        }
        if self.authenticate(name, current)? != principal {
            return Err(AccountError::Denied);
        }
        let credential = Credential::new(replacement)?;
        if !still_authorized() {
            return Err(AccountError::Denied);
        }
        let record = self
            .accounts
            .get_mut(name)
            .ok_or(AccountError::Unavailable)?;
        record.credential = credential;
        Ok(principal)
    }

    pub fn snapshot(&self) -> AccountSnapshot {
        let mut output = Zeroizing::new(Vec::with_capacity(
            SNAPSHOT_MAGIC.len() + 3 + self.accounts.len() * (1 + NAME_MAX + 16 + CREDENTIAL_LEN),
        ));
        output.extend_from_slice(SNAPSHOT_MAGIC);
        output.push(SNAPSHOT_VERSION);
        output.extend_from_slice(&(self.accounts.len() as u16).to_be_bytes());
        for (name, record) in &self.accounts {
            output.push(name.0.len() as u8);
            output.extend_from_slice(name.0.as_bytes());
            output.extend_from_slice(&record.principal.bytes());
            record.credential.encode(&mut output);
        }
        AccountSnapshot(output)
    }

    pub fn restore(limit: usize, snapshot: &[u8]) -> Result<Self, AccountError> {
        let mut store = Self::new(limit)?;
        if snapshot.len() > SNAPSHOT_MAX {
            return Err(AccountError::InvalidSnapshot);
        }
        let mut rest = snapshot;
        if take(&mut rest, SNAPSHOT_MAGIC.len())? != SNAPSHOT_MAGIC
            || take(&mut rest, 1)? != [SNAPSHOT_VERSION]
        {
            return Err(AccountError::InvalidSnapshot);
        }
        let count = u16::from_be_bytes(
            take(&mut rest, 2)?
                .try_into()
                .map_err(|_| AccountError::InvalidSnapshot)?,
        ) as usize;
        if count > limit {
            return Err(AccountError::InvalidSnapshot);
        }
        let mut previous: Option<AccountName> = None;
        for _ in 0..count {
            let name_len = usize::from(take(&mut rest, 1)?[0]);
            if !(1..=NAME_MAX).contains(&name_len) {
                return Err(AccountError::InvalidSnapshot);
            }
            let raw_name = std::str::from_utf8(take(&mut rest, name_len)?)
                .map_err(|_| AccountError::InvalidSnapshot)?;
            let name = AccountName::new(raw_name).map_err(|_| AccountError::InvalidSnapshot)?;
            if name.canonical() != raw_name || previous.as_ref().is_some_and(|p| p >= &name) {
                return Err(AccountError::InvalidSnapshot);
            }
            let principal = PrincipalId::new(
                take(&mut rest, 16)?
                    .try_into()
                    .map_err(|_| AccountError::InvalidSnapshot)?,
            )
            .map_err(|_| AccountError::InvalidSnapshot)?;
            let credential = Credential::decode(take(&mut rest, CREDENTIAL_LEN)?)?;
            if !store.principals.insert(principal) {
                return Err(AccountError::InvalidSnapshot);
            }
            previous = Some(name.clone());
            store.accounts.insert(
                name,
                AccountRecord {
                    principal,
                    credential,
                },
            );
        }
        if !rest.is_empty() {
            return Err(AccountError::InvalidSnapshot);
        }
        Ok(store)
    }
}

fn take<'a>(rest: &mut &'a [u8], count: usize) -> Result<&'a [u8], AccountError> {
    let (value, tail) = rest
        .split_at_checked(count)
        .ok_or(AccountError::InvalidSnapshot)?;
    *rest = tail;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: &[u8] = b"fixture-password-001";
    const SECOND: &[u8] = b"fixture-password-002";

    fn name(value: &str) -> AccountName {
        AccountName::new(value).unwrap()
    }

    fn entry(account: &str, id: u8, salt: u8) -> Vec<u8> {
        let mut data = Vec::new();
        data.push(account.len() as u8);
        data.extend_from_slice(account.as_bytes());
        data.extend_from_slice(&[id; 16]);
        data.push(PROFILE);
        data.extend_from_slice(&[salt; SALT_LEN]);
        data.extend_from_slice(&[3; HASH_LEN]);
        data
    }

    fn encoded(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut snapshot = SNAPSHOT_MAGIC.to_vec();
        snapshot.push(SNAPSHOT_VERSION);
        snapshot.extend_from_slice(&(entries.len() as u16).to_be_bytes());
        for entry in entries {
            snapshot.extend_from_slice(entry);
        }
        snapshot
    }

    #[test]
    fn account_names_are_bounded_and_distinct_from_nicknames() {
        assert_eq!(name("MiXeD_1"), name("mixed_1"));
        assert_ne!(name("a-b"), name("a_b"));
        for invalid in [
            "",
            "1abc",
            "foo bar",
            "#foo",
            "a\\b",
            "a\n",
            "é",
            "a123456789012345678901234",
        ] {
            assert_eq!(AccountName::new(invalid), Err(AccountError::InvalidName));
        }
        assert_eq!(format!("{:?}", name("alice")), "AccountName([redacted])");
        assert!(AccountStore::new(0).is_err());
        assert!(AccountStore::new(MAX_ACCOUNTS + 1).is_err());
    }

    #[test]
    fn argon2id_profile_matches_independent_known_answer() {
        let salt = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        let expected = [
            0x22, 0x19, 0x9a, 0x5e, 0x91, 0x19, 0xe8, 0x60, 0x6f, 0xdc, 0xc4, 0xdb, 0x4d, 0x70,
            0x54, 0x19, 0x2f, 0xb9, 0x63, 0x40, 0xab, 0x32, 0x1a, 0x87, 0x34, 0x7b, 0x5f, 0x71,
            0xcc, 0x58, 0xae, 0xdb,
        ];
        let actual = derive(FIRST, &salt).unwrap();
        assert!(bool::from(actual.as_slice().ct_eq(&expected)));
    }

    #[test]
    fn real_credentials_restart_and_rotation() {
        let mut store = AccountStore::new(2).unwrap();
        let alice = name("Alice");
        let bob = name("Bob");
        let principal = store.register(alice.clone(), FIRST).unwrap();
        let other = store.register(bob.clone(), FIRST).unwrap();
        assert_ne!(principal, other);
        assert!(store.accounts[&alice].credential.salt != store.accounts[&bob].credential.salt);
        assert!(store.accounts[&alice].credential.hash != store.accounts[&bob].credential.hash);

        assert_eq!(store.authenticate(&name("ALICE"), FIRST), Ok(principal));
        assert_eq!(
            store.authenticate(&alice, SECOND),
            Err(AccountError::Denied)
        );
        assert_eq!(
            store.authenticate(&name("unknown"), FIRST),
            Err(AccountError::Denied)
        );
        assert_eq!(store.authenticate(&alice, b"x"), Err(AccountError::Denied));
        assert_eq!(
            store.authenticate(&alice, &vec![1; PASSWORD_MAX + 1]),
            Err(AccountError::Denied)
        );
        assert_eq!(
            store.register(alice.clone(), FIRST),
            Err(AccountError::AlreadyRegistered)
        );
        assert_eq!(
            store.register(name("new"), FIRST),
            Err(AccountError::Capacity)
        );
        let snapshot = store.snapshot();
        assert!(!snapshot.as_bytes().windows(FIRST.len()).any(|w| w == FIRST));
        assert_eq!(format!("{snapshot:?}"), "AccountSnapshot([redacted])");
        assert!(!format!("{store:?}").contains("alice"));

        let mut restored = AccountStore::restore(2, snapshot.as_bytes()).unwrap();
        assert!(restored.snapshot().as_bytes() == snapshot.as_bytes());
        assert_eq!(restored.authenticate(&alice, FIRST), Ok(principal));
        assert_eq!(
            restored.change_password(&alice, FIRST, b"short"),
            Err(AccountError::InvalidPassword)
        );
        assert!(restored.snapshot().as_bytes() == snapshot.as_bytes());
        restored.change_password(&alice, FIRST, SECOND).unwrap();
        assert_eq!(
            restored.authenticate(&alice, FIRST),
            Err(AccountError::Denied)
        );
        assert_eq!(restored.authenticate(&alice, SECOND), Ok(principal));
        let mut roundtrip = AccountStore::restore(2, restored.snapshot().as_bytes()).unwrap();
        assert_eq!(roundtrip.authenticate(&alice, SECOND), Ok(principal));
        assert_eq!(roundtrip.authenticate(&bob, FIRST), Ok(other));
    }

    #[test]
    fn restore_refuses_malformed_or_unbounded_imports_as_a_unit() {
        let good = encoded(&[entry("alice", 1, 2), entry("bob", 2, 4)]);
        let restored = AccountStore::restore(2, &good).unwrap();
        assert!(restored.snapshot().as_bytes() == good);
        assert!(AccountStore::restore(1, &good).is_err());
        let mut trailing = good.clone();
        trailing.push(0);
        let mut version = good.clone();
        version[SNAPSHOT_MAGIC.len()] = 2;
        let mut profile = good.clone();
        profile[SNAPSHOT_MAGIC.len() + 3 + 1 + 5 + 16] = 2;
        for bad in [
            trailing,
            version,
            profile,
            encoded(&[entry("Alice", 1, 2)]),
            encoded(&[entry("alice", 0, 2)]),
            encoded(&[entry("alice", 1, 0)]),
            encoded(&[entry("alice", 1, 2), entry("alice", 2, 4)]),
            encoded(&[entry("alice", 1, 2), entry("bob", 1, 4)]),
            encoded(&[entry("bob", 2, 4), entry("alice", 1, 2)]),
            vec![0; SNAPSHOT_MAX + 1],
        ] {
            assert!(matches!(
                AccountStore::restore(2, &bad),
                Err(AccountError::InvalidSnapshot)
            ));
        }
        for count in 0..good.len() {
            assert!(matches!(
                AccountStore::restore(2, &good[..count]),
                Err(AccountError::InvalidSnapshot)
            ));
        }
    }

    #[test]
    fn invalid_password_does_not_allocate_an_account() {
        let mut store = AccountStore::new(1).unwrap();
        let empty = store.snapshot();
        for invalid in [b"x".as_slice(), &[1; PASSWORD_MAX + 1]] {
            assert_eq!(
                store.register(name("alice"), invalid),
                Err(AccountError::InvalidPassword)
            );
            assert!(store.snapshot().as_bytes() == empty.as_bytes());
        }
    }
}
