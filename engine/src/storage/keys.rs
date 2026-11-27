//! Independent endpoint secret storage and rollback anchors.
use crate::{
    codec::{wire_struct, Wire},
    crypto::{self, Secret},
    Error, Id, Result,
};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;
#[cfg(feature = "os-keyring")]
mod desktop;
#[cfg(feature = "os-keyring")]
pub use desktop::DesktopKeyStore;
/// Opaque external rollback anchor and current snapshot decryption capability.
/// Keep it outside database backups. Replacing it must retire the preceding secret value.
#[derive(Clone)]
pub struct StoreAnchor {
    pub(crate) database: Id,
    pub(crate) revision: u64,
    pub(crate) key: Secret,
    pub(crate) digest: Id,
}
wire_struct!(StoreAnchor {
    database,
    revision,
    key,
    digest
});
impl StoreAnchor {
    /// Monotonic revision; zero denotes a deliberately initialized, empty database.
    pub fn revision(&self) -> u64 {
        self.revision
    }
    /// Secret bytes for an OS keystore or hardware-backed storage provider.
    pub fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.encode())
    }
    /// Parse a saved opaque anchor. The database validates its identity and digest on load.
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 256 {
            return Err(Error::Storage("oversized rollback anchor".into()));
        }
        let a = Self::decode(bytes)?;
        if a.key.0.len() != 32 {
            return Err(Error::Storage("invalid rollback anchor".into()));
        }
        Ok(a)
    }
}
/// Independent key-storage boundary. `compare_exchange` must be atomic and durable, and must
/// retire its old secret. Never restore this witness along with a database backup.
pub trait RollbackWitness {
    /// Read only the latest anchor; do not keep a history of snapshot keys.
    fn load(&self) -> Result<Option<StoreAnchor>>;
    /// Replace only the expected revision; `None` denotes no prior enrollment.
    fn compare_exchange(&mut self, expected: Option<u64>, next: StoreAnchor) -> Result<()>;
}
/// Volatile independent witness for tests. Clone shares one anchor; it does not copy history.
#[derive(Clone, Default)]
pub struct MemoryWitness(Arc<Mutex<Option<StoreAnchor>>>);
impl RollbackWitness for MemoryWitness {
    fn load(&self) -> Result<Option<StoreAnchor>> {
        Ok(self
            .0
            .lock()
            .map_err(|_| Error::Storage("witness lock poisoned".into()))?
            .clone())
    }
    fn compare_exchange(&mut self, expected: Option<u64>, next: StoreAnchor) -> Result<()> {
        let mut current = self
            .0
            .lock()
            .map_err(|_| Error::Storage("witness lock poisoned".into()))?;
        if current.as_ref().map(|a| a.revision) != expected {
            return Err(Error::Storage("rollback-witness revision conflict".into()));
        }
        *current = Some(next);
        Ok(())
    }
}
/// Secret returned with an opaque compare-exchange version. Do not interpret the token or
/// put the secret in logs; its owned buffer is zeroized when dropped.
pub struct KeyStoreValue {
    /// Provider-specific version used by the next atomic replacement.
    pub version: Id,
    /// Current protected value, copied into a zeroizing endpoint buffer.
    pub secret: Zeroizing<Vec<u8>>,
}
/// Atomic independent secret store. Values never go to delivery or database backups.
/// An OS/HSM provider must replace the current value atomically, retire its predecessor,
/// and report errors without silently falling back to a file or an in-memory value.
pub trait KeyStore {
    /// Return the current secret, or absence. Retain no historical secret copies.
    fn read(&self, name: &str) -> Result<Option<KeyStoreValue>>;
    /// Replace exactly the value with this version (`None` means absent). Return false on
    /// contention. A provider must serialize this comparison and replacement across processes.
    fn compare_exchange(&mut self, name: &str, expected: Option<Id>, next: &[u8]) -> Result<bool>;
    /// Atomically delete only this exact current value. Optional lifecycle operation; a
    /// provider without deletion support must fail rather than deleting an unchecked key.
    fn delete(&mut self, _name: &str, _expected: Id) -> Result<bool> {
        Err(Error::State)
    }
}
fn digest(bytes: &[u8]) -> Id {
    crypto::hash(b"independent key store value", &[bytes])
}
/// Volatile atomic key store for deterministic tests; clones share the current values.
#[derive(Clone, Default)]
pub struct MemoryKeyStore(Arc<Mutex<std::collections::BTreeMap<String, Zeroizing<Vec<u8>>>>>);
impl KeyStore for MemoryKeyStore {
    fn delete(&mut self, name: &str, expected: Id) -> Result<bool> {
        check(name, 0)?;
        let mut values = self.0.lock().map_err(|_| Error::State)?;
        if values.get(name).map(|v| digest(v)) != Some(expected) {
            return Ok(false);
        }
        values.remove(name);
        Ok(true)
    }
    fn read(&self, name: &str) -> Result<Option<KeyStoreValue>> {
        check(name, 0)?;
        Ok(self
            .0
            .lock()
            .map_err(|_| Error::State)?
            .get(name)
            .map(|v| KeyStoreValue {
                version: digest(v),
                secret: v.clone(),
            }))
    }
    fn compare_exchange(&mut self, name: &str, expected: Option<Id>, next: &[u8]) -> Result<bool> {
        check(name, next.len())?;
        let mut values = self.0.lock().map_err(|_| Error::State)?;
        if values.get(name).map(|v| digest(v)) != expected {
            return Ok(false);
        }
        values.insert(name.into(), Zeroizing::new(next.to_vec()));
        Ok(true)
    }
}
fn check(name: &str, bytes: usize) -> Result<()> {
    if name.is_empty() || name.len() > 1024 || bytes > 4096 {
        return Err(Error::Limit);
    }
    Ok(())
}
/// Adapt an independent atomic secret store to the endpoint snapshot witness contract.
/// Use a distinct name per device database/authority. The provider's own rollback and backup
/// guarantees remain explicit; generic OS keychains are not hardware monotonic counters.
pub struct KeyStoreWitness<K: KeyStore> {
    store: K,
    name: String,
}
impl<K: KeyStore> KeyStoreWitness<K> {
    /// Bind one stable database witness name to its key-store provider.
    pub fn new(store: K, name: impl Into<String>) -> Result<Self> {
        let name = name.into();
        check(&name, 0)?;
        Ok(Self { store, name })
    }
    /// Recover the provider at shutdown without exporting the witness secret.
    pub fn into_inner(self) -> K {
        self.store
    }
}
impl<K: KeyStore> RollbackWitness for KeyStoreWitness<K> {
    fn load(&self) -> Result<Option<StoreAnchor>> {
        self.store
            .read(&self.name)?
            .map(|v| StoreAnchor::from_secret_bytes(&v.secret))
            .transpose()
    }
    fn compare_exchange(&mut self, expected: Option<u64>, next: StoreAnchor) -> Result<()> {
        let previous = self.store.read(&self.name)?;
        let old = previous
            .as_ref()
            .map(|b| StoreAnchor::from_secret_bytes(&b.secret))
            .transpose()?;
        if old.as_ref().map(StoreAnchor::revision) != expected
            || Some(next.revision) != expected.map_or(Some(0), |r| r.checked_add(1))
            || old.as_ref().is_some_and(|a| a.database != next.database)
        {
            return Err(Error::Storage("key-store witness revision conflict".into()));
        }
        if !self.store.compare_exchange(
            &self.name,
            previous.as_ref().map(|v| v.version),
            &next.to_secret_bytes(),
        )? {
            return Err(Error::Storage("key-store witness concurrent writer".into()));
        }
        Ok(())
    }
}
#[cfg(all(
    feature = "apple-keychain",
    any(target_os = "macos", target_os = "ios")
))]
mod apple;
#[cfg(all(
    feature = "apple-keychain",
    any(target_os = "macos", target_os = "ios")
))]
pub use apple::AppleKeychain;
