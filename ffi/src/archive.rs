//! A separate witnessed root owns the keys for immutable encrypted index nodes.
use crate::storage::{companion_location, Lease, SharedKeys};
use coppice_client::{
    ArchiveTransfer, ArchiveVault, Driver, Error, KeyStore, KeyStoreWitness, MembershipService,
    Result, SqliteArchiveObjects, SqliteStore, Store, Transport,
};
use std::path::Path;

const OBJECT_QUOTA: u64 = 512 * 1024 * 1024;
const COLLECTION_THRESHOLD: u64 = OBJECT_QUOTA / 8;
type Database<K> = SqliteStore<KeyStoreWitness<SharedKeys<K>>>;

pub struct SourceArchive<K: KeyStore> {
    pub vault: ArchiveVault<Database<K>, SqliteArchiveObjects>,
    _root: Lease,
    _objects: Lease,
}

impl<K: KeyStore> SourceArchive<K> {
    pub fn open<S: Store, T: Transport, A: MembershipService>(
        driver: &mut Driver<S, T, A>,
        path: &Path,
        namespace: &str,
        keys: SharedKeys<K>,
    ) -> Result<Self> {
        let (root, keyspace) = companion_location(path, namespace, "history-source")?;
        let (objects, _) = companion_location(path, namespace, "history-objects")?;
        let root_lease = Lease::acquire(&root)?;
        let object_lease = Lease::acquire(&objects)?;
        let exists = |path: &Path| {
            crate::platform::try_exists(path).map_err(|e| Error::Storage(e.to_string()))
        };
        let bound = driver.client().archive_vault_id()?.is_some();
        let anchored = keys.read(&format!("{keyspace}/anchor"))?.is_some();
        if (bound || anchored) && (!exists(&root)? || !exists(&objects)?) {
            return Err(Error::Storage("protected source archive is missing".into()));
        }
        let store = SqliteStore::open_with_key_store(root, keys, &keyspace)?;
        let saved_root = store.load()?.is_some();
        if saved_root && !exists(&objects)? {
            return Err(Error::Storage(
                "protected archive objects are missing".into(),
            ));
        }
        let objects = SqliteArchiveObjects::open(objects, OBJECT_QUOTA)?;
        let vault = if saved_root {
            driver.open_archive_vault(store, objects)?
        } else if bound || anchored {
            return Err(Error::State);
        } else {
            driver.create_archive_vault(store, objects)?
        };
        Ok(Self {
            vault,
            _root: root_lease,
            _objects: object_lease,
        })
    }

    pub fn handoff<S: Store, T: Transport, A: MembershipService>(
        &mut self,
        driver: &mut Driver<S, T, A>,
        collect: bool,
    ) -> Result<ArchiveTransfer> {
        let current = self.vault.collection_progress()?;
        let active = current.is_some_and(|job| !job.finished());
        if active || collect || self.vault.ciphertext_bytes()? >= COLLECTION_THRESHOLD {
            if !active {
                driver.start_archive_collection(&mut self.vault)?;
            }
            driver.collect_archive_step(&mut self.vault, 64)?;
        }
        Ok(driver.archive_history(&mut self.vault, 64)?.0)
    }
}
