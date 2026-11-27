//! The browser key provider: one sealed SQLite table under one unwrapped data key.
//!
//! This mirrors Android's `SealedKeyStore`. The host keeps a non-extractable master key in
//! the browser's key storage, uses it to unwrap one random 256-bit data key once per module
//! instance, and passes that data key here. Every value is sealed with XChaCha20-Poly1305 in
//! its own row, `version[32] || nonce[24] || ciphertext`, bound to its slot and version. The
//! version is a fresh random token per write and is the compare-exchange token. SQLite's
//! rollback journal, on the host's synchronous storage, makes each replacement atomic.
//!
//! Not protected: restoring an older copy of this table together with the databases it
//! witnesses is not detected, exactly as on Android. A mismatched data key, a missing table or
//! a damaged row fails closed; nothing is recreated over existing values.
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use coppice_client::{Error, Id, KeyStore, KeyStoreValue, Result};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use sha3::{Digest, Sha3_256};
use std::{
    path::Path,
    sync::{Arc, Mutex, MutexGuard},
};
use zeroize::Zeroizing;

/// The native key-provider contract bounds names and values to these sizes.
pub const MAX_NAME: usize = 1024;
pub const MAX_VALUE: usize = 4096;
const NONCE: usize = 24;
const TAG: usize = 16;
const CHECK_SLOT: [u8; 32] = [0; 32];

fn storage(e: impl std::fmt::Display) -> Error {
    Error::Storage(e.to_string())
}

/// The table key for a provider name. Names never appear in storage.
pub fn slot(name: &str) -> Result<Id> {
    if name.is_empty() || name.len() > MAX_NAME || name.contains('\0') {
        return Err(Error::Limit);
    }
    let mut digest = Sha3_256::new();
    digest.update(b"coppice browser vault slot/1\n");
    digest.update(name.as_bytes());
    let slot: Id = digest.finalize().into();
    // The all-zero slot holds the key check value.
    if slot == CHECK_SLOT {
        return Err(Error::State);
    }
    Ok(slot)
}

fn associated(slot: &Id, version: &Id) -> Vec<u8> {
    let mut ad = b"coppice browser sealed value/1\n".to_vec();
    ad.extend_from_slice(slot);
    ad.extend_from_slice(version);
    ad
}

struct Inner {
    db: Connection,
    cipher: XChaCha20Poly1305,
}

/// A shared, serialized key provider. Clones refer to the same table and data key.
#[derive(Clone)]
pub struct Vault(Arc<Mutex<Inner>>);

impl Vault {
    /// Open the provider table with the unwrapped data key. A table sealed under another key
    /// fails here, before any value is used. The caller has already refused to create a new
    /// data key over existing files.
    pub fn open(path: &Path, data_key: &[u8; 32]) -> Result<Self> {
        let db = Connection::open(path).map_err(storage)?;
        Self::with_connection(db, data_key)
    }

    pub fn with_connection(db: Connection, data_key: &[u8; 32]) -> Result<Self> {
        db.execute_batch(
            "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA secure_delete=ON;
             CREATE TABLE IF NOT EXISTS sealed(slot BLOB PRIMARY KEY, record BLOB NOT NULL);",
        )
        .map_err(storage)?;
        let cipher = XChaCha20Poly1305::new(data_key.into());
        let vault = Self(Arc::new(Mutex::new(Inner { db, cipher })));
        vault.check()?;
        Ok(vault)
    }

    /// Bind the table to its data key with a sealed check value in the reserved slot. An empty
    /// table receives one; a table with values but no check value has lost it and fails.
    fn check(&self) -> Result<()> {
        let mut inner = self.lock()?;
        let record: Option<Vec<u8>> = inner
            .db
            .query_row(
                "SELECT record FROM sealed WHERE slot=?1",
                [&CHECK_SLOT[..]],
                |r| r.get(0),
            )
            .optional()
            .map_err(storage)?;
        match record {
            Some(record) => {
                let value = Self::open_record(&inner.cipher, &CHECK_SLOT, &record)?;
                if value.1.as_slice() != b"coppice browser vault/1" {
                    return Err(Error::Crypto);
                }
                Ok(())
            }
            None => {
                let count: i64 = inner
                    .db
                    .query_row("SELECT count(*) FROM sealed", [], |r| r.get(0))
                    .map_err(storage)?;
                if count != 0 {
                    return Err(Error::Storage(
                        "browser vault key check value is missing".into(),
                    ));
                }
                let record =
                    Self::seal(&inner.cipher, &CHECK_SLOT, b"coppice browser vault/1")?;
                let transaction = inner
                    .db
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(storage)?;
                transaction
                    .execute(
                        "INSERT INTO sealed(slot, record) VALUES (?1, ?2)",
                        params![&CHECK_SLOT[..], record],
                    )
                    .map_err(storage)?;
                transaction.commit().map_err(storage)
            }
        }
    }

    fn seal(cipher: &XChaCha20Poly1305, slot: &Id, value: &[u8]) -> Result<Vec<u8>> {
        if value.len() > MAX_VALUE {
            return Err(Error::Limit);
        }
        let version: Id = random()?;
        let nonce: [u8; NONCE] = random()?;
        let ad = associated(slot, &version);
        let sealed = cipher
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: value, aad: &ad })
            .map_err(|_| Error::Crypto)?;
        let mut record = Vec::with_capacity(32 + NONCE + sealed.len());
        record.extend_from_slice(&version);
        record.extend_from_slice(&nonce);
        record.extend_from_slice(&sealed);
        Ok(record)
    }

    fn version(record: &[u8]) -> Result<Id> {
        if !(32 + NONCE + TAG..=32 + NONCE + TAG + MAX_VALUE).contains(&record.len()) {
            return Err(Error::Storage("invalid sealed value".into()));
        }
        Ok(record[..32].try_into().expect("checked record length"))
    }

    fn open_record(
        cipher: &XChaCha20Poly1305,
        slot: &Id,
        record: &[u8],
    ) -> Result<(Id, Zeroizing<Vec<u8>>)> {
        let version = Self::version(record)?;
        let ad = associated(slot, &version);
        let value = cipher
            .decrypt(
                XNonce::from_slice(&record[32..32 + NONCE]),
                Payload {
                    msg: &record[32 + NONCE..],
                    aad: &ad,
                },
            )
            .map_err(|_| Error::Crypto)?;
        Ok((version, Zeroizing::new(value)))
    }

    fn lock(&self) -> Result<MutexGuard<'_, Inner>> {
        self.0.lock().map_err(|_| Error::State)
    }

    /// Whether any value other than the check value is stored.
    pub fn has_values(&self) -> Result<bool> {
        let inner = self.lock()?;
        let count: i64 = inner
            .db
            .query_row(
                "SELECT count(*) FROM sealed WHERE slot<>?1",
                [&CHECK_SLOT[..]],
                |r| r.get(0),
            )
            .map_err(storage)?;
        Ok(count != 0)
    }
}

impl KeyStore for Vault {
    fn read(&self, name: &str) -> Result<Option<KeyStoreValue>> {
        let slot = slot(name)?;
        let inner = self.lock()?;
        let record: Option<Vec<u8>> = inner
            .db
            .query_row(
                "SELECT record FROM sealed WHERE slot=?1",
                [&slot[..]],
                |r| r.get(0),
            )
            .optional()
            .map_err(storage)?;
        let Some(record) = record.map(Zeroizing::new) else {
            return Ok(None);
        };
        let (version, secret) = Self::open_record(&inner.cipher, &slot, &record)?;
        Ok(Some(KeyStoreValue { version, secret }))
    }

    fn compare_exchange(&mut self, name: &str, expected: Option<Id>, next: &[u8]) -> Result<bool> {
        let slot = slot(name)?;
        if next.len() > MAX_VALUE {
            return Err(Error::Limit);
        }
        let mut inner = self.lock()?;
        let record = Self::seal(&inner.cipher, &slot, next)?;
        let transaction = inner
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let current: Option<Vec<u8>> = transaction
            .query_row(
                "SELECT record FROM sealed WHERE slot=?1",
                [&slot[..]],
                |r| r.get(0),
            )
            .optional()
            .map_err(storage)?;
        let current = current.as_deref().map(Self::version).transpose()?;
        if current != expected {
            return Ok(false);
        }
        transaction
            .execute(
                "INSERT OR REPLACE INTO sealed(slot, record) VALUES (?1, ?2)",
                params![&slot[..], record],
            )
            .map_err(storage)?;
        transaction.commit().map_err(storage)?;
        Ok(true)
    }

    fn delete(&mut self, name: &str, expected: Id) -> Result<bool> {
        let slot = slot(name)?;
        let mut inner = self.lock()?;
        let transaction = inner
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let current: Option<Vec<u8>> = transaction
            .query_row(
                "SELECT record FROM sealed WHERE slot=?1",
                [&slot[..]],
                |r| r.get(0),
            )
            .optional()
            .map_err(storage)?;
        match current.as_deref().map(Self::version).transpose()? {
            Some(version) if version == expected => {}
            _ => return Ok(false),
        }
        transaction
            .execute("DELETE FROM sealed WHERE slot=?1", [&slot[..]])
            .map_err(storage)?;
        transaction.commit().map_err(storage)?;
        Ok(true)
    }
}

/// Fresh randomness from the platform: `crypto.getRandomValues` in the browser.
fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::getrandom(&mut bytes).map_err(|_| Error::Crypto)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(key: u8) -> (tempfile::TempDir, std::path::PathBuf, Vault) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.sqlite");
        let vault = Vault::open(&path, &[key; 32]).unwrap();
        (dir, path, vault)
    }

    #[test]
    fn round_trips_and_compare_exchange_use_fresh_versions() {
        let (_dir, _path, mut vault) = fixture(7);
        assert!(vault.read("a/anchor").unwrap().is_none());
        assert!(!vault.has_values().unwrap());
        assert!(vault.compare_exchange("a/anchor", None, b"one").unwrap());
        assert!(vault.has_values().unwrap());
        let first = vault.read("a/anchor").unwrap().unwrap();
        assert_eq!(first.secret.as_slice(), b"one");
        assert!(!vault.compare_exchange("a/anchor", None, b"two").unwrap());
        assert!(!vault.compare_exchange("a/anchor", Some([9; 32]), b"two").unwrap());
        assert!(vault.compare_exchange("a/anchor", Some(first.version), b"two").unwrap());
        let second = vault.read("a/anchor").unwrap().unwrap();
        assert_eq!(second.secret.as_slice(), b"two");
        assert_ne!(second.version, first.version);
        assert!(!vault.delete("a/anchor", first.version).unwrap());
        assert!(vault.delete("a/anchor", second.version).unwrap());
        assert!(vault.read("a/anchor").unwrap().is_none());
        assert!(!vault.delete("a/anchor", second.version).unwrap());
        assert!(vault.compare_exchange("max", None, &[1; MAX_VALUE]).unwrap());
        assert!(vault.compare_exchange("over", None, &[1; MAX_VALUE + 1]).is_err());
        assert!(vault.read("").is_err());
        assert!(vault.read(&"n".repeat(MAX_NAME + 1)).is_err());
        assert!(vault.read("nul\0name").is_err());
    }

    #[test]
    fn values_survive_reopen_but_not_another_data_key() {
        let (_dir, path, mut vault) = fixture(1);
        assert!(vault.compare_exchange("e/messages", None, b"key").unwrap());
        drop(vault);
        let reopened = Vault::open(&path, &[1; 32]).unwrap();
        assert_eq!(
            reopened.read("e/messages").unwrap().unwrap().secret.as_slice(),
            b"key"
        );
        drop(reopened);
        assert!(matches!(Vault::open(&path, &[2; 32]), Err(Error::Crypto)));
    }

    #[test]
    fn seals_bind_slot_and_version_and_detect_tampering() {
        let (_dir, path, mut vault) = fixture(3);
        assert!(vault.compare_exchange("x", None, b"secret-x").unwrap());
        assert!(vault.compare_exchange("y", None, b"secret-y").unwrap());
        drop(vault);
        let db = Connection::open(&path).unwrap();
        let get = |name: &str| -> Vec<u8> {
            db.query_row(
                "SELECT record FROM sealed WHERE slot=?1",
                [&slot(name).unwrap()[..]],
                |r| r.get(0),
            )
            .unwrap()
        };
        let (x, y) = (get("x"), get("y"));
        let set = |name: &str, record: &[u8]| {
            db.execute(
                "UPDATE sealed SET record=?2 WHERE slot=?1",
                params![&slot(name).unwrap()[..], record],
            )
            .unwrap();
        };
        let reopen = || Vault::open(&path, &[3; 32]).unwrap();
        // Moving a sealed value to another name fails authentication.
        set("y", &x);
        assert!(matches!(reopen().read("y"), Err(Error::Crypto)));
        // So does editing the version or any ciphertext byte.
        let mut edited = y.clone();
        edited[0] ^= 1;
        set("y", &edited);
        assert!(matches!(reopen().read("y"), Err(Error::Crypto)));
        let mut edited = y.clone();
        *edited.last_mut().unwrap() ^= 1;
        set("y", &edited);
        assert!(matches!(reopen().read("y"), Err(Error::Crypto)));
        set("y", &y[..40]);
        assert!(reopen().read("y").is_err());
        set("y", &y);
        assert_eq!(reopen().read("y").unwrap().unwrap().secret.as_slice(), b"secret-y");
        // A table that lost its check value is not reinitialized under a new key.
        db.execute("DELETE FROM sealed WHERE slot=?1", [&CHECK_SLOT[..]])
            .unwrap();
        assert!(Vault::open(&path, &[3; 32]).is_err());
        assert!(Vault::open(&path, &[4; 32]).is_err());
    }
}
