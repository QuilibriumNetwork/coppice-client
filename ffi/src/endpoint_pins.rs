use crate::{
    storage::{companion_location, Lease, SharedKeys},
    wire::Identifier,
};
use coppice_client::{
    identity::AccountStatement,
    records::{Change, Records},
    Error, Id, KeyStore, KeyStoreWitness, Result, SqliteStore, Store,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::Path};
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub revision: u64,
    pub digest: Identifier,
}
impl Pin {
    pub fn empty() -> Self {
        Self {
            revision: 0,
            digest: Identifier([0; 32]),
        }
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let pin: Self = serde_json::from_slice(bytes).map_err(|_| Error::State)?;
        if (pin.revision == 0) != (pin.digest.0 == [0; 32]) {
            return Err(Error::State);
        }
        Ok(pin)
    }
    /// The caller verifies the statement's root signature and scope.
    pub fn advance(&self, statement: &AccountStatement) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let digest = Identifier(statement.digest()?);
        if self.revision != 0 {
            if self.revision == statement.revision && self.digest == digest {
                return Ok(None);
            }
            if statement.revision != self.revision.checked_add(1).ok_or(Error::Limit)?
                || statement.previous != self.digest.0
            {
                return Err(Error::Conflict);
            }
        }
        serde_json::to_vec(&Self {
            revision: statement.revision,
            digest,
        })
        .map(|bytes| Some(Zeroizing::new(bytes)))
        .map_err(|_| Error::State)
    }
}

/// The endpoint's protected metadata marks when this store becomes mandatory.
/// Revocations survive removal from the active roster and later readmission.
pub struct ManagedPins<K: KeyStore> {
    records: Records<SqliteStore<KeyStoreWitness<SharedKeys<K>>>>,
    _lease: Lease,
}
impl<K: KeyStore> ManagedPins<K> {
    pub fn open(
        path: &Path,
        namespace: &str,
        group: Id,
        keys: SharedKeys<K>,
        initializing: bool,
    ) -> Result<Self> {
        let (path, namespace) = companion_location(path, namespace, "account-pins")?;
        let lease = Lease::acquire(&path)?;
        if !initializing && !crate::platform::is_file(&path) {
            return Err(Error::Unauthorized);
        }
        let store = SqliteStore::open_with_key_store(path, keys, &namespace)?;
        let records = if initializing && store.load()?.is_none() {
            Records::create(store, group)?
        } else {
            Records::open(store, group)?
        };
        Ok(Self {
            records,
            _lease: lease,
        })
    }
    pub fn get(&self, id: Id) -> Result<Option<Pin>> {
        let (_, value) = self.records.read(&hex::encode(id))?;
        value.map(|bytes| Pin::decode(&bytes)).transpose()
    }
    pub fn page(
        &self,
        after: Option<Identifier>,
        revision: Option<u64>,
        limit: usize,
    ) -> Result<Value> {
        let cursor = after.map(|id| hex::encode(id.0));
        let page = self.records.scan("", cursor.as_deref(), revision, limit)?;
        let pins = page
            .records
            .into_iter()
            .map(|r| Ok(json!({"account":r.key,"pin":Pin::decode(&r.value)?})))
            .collect::<Result<Vec<_>>>()?;
        Ok(json!({"revision":page.revision,"pins":pins,"next":page.next}))
    }
    pub fn observe(&mut self, statements: &[AccountStatement], include_new: bool) -> Result<()> {
        let names: Vec<_> = statements
            .iter()
            .map(|s| hex::encode(s.account_id()))
            .collect();
        let (revision, entries) = self.records.read_many(&names)?;
        let existing: BTreeMap<_, _> = entries.into_iter().map(|r| (r.key, r.value)).collect();
        let mut changes = Vec::new();
        for (statement, key) in statements.iter().zip(names) {
            let pin = match existing.get(&key) {
                Some(value) => Pin::decode(value)?,
                None if include_new => Pin::empty(),
                None => continue,
            };
            if let Some(value) = pin.advance(statement)? {
                changes.push(Change {
                    key,
                    value: Some(value),
                });
            }
        }
        if !changes.is_empty() {
            self.records.apply(revision, changes)?;
        }
        Ok(())
    }
}
