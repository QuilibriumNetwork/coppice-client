//! Witnessed application coordination records, separate from endpoint snapshots.
//! Use for private descriptors, approval intents and immutable send drafts, not
//! bulk history/attachments. A restored seed cannot recover this device's store.
use crate::{Error, Id, Result, Snapshot, Store};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

const MAGIC: &[u8] = b"Coppice application records\0\x01";
/// Maximum number of live coordination records. Deletion is explicit.
pub const MAX_RECORDS: usize = 4096;
/// Maximum opaque value size; hosts must additionally respect their ABI limits.
pub const MAX_VALUE: usize = 1024 * 1024;
/// Maximum complete coordination snapshot, excluding retained message history.
pub const MAX_SNAPSHOT: usize = 16 * 1024 * 1024;
/// Maximum number of atomic changes in one transaction.
pub const MAX_CHANGES: usize = 128;

/// One opaque private value. Keys are application-generated identifiers, not UI text.
pub struct Record {
    /// Stable application-generated name, at most 256 ASCII identifier bytes.
    pub key: String,
    /// Private application bytes, erased when dropped.
    pub value: Zeroizing<Vec<u8>>,
}
impl std::fmt::Debug for Record {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Record([redacted])")
    }
}
/// A put or explicit deletion, applied atomically with the other changes.
pub struct Change {
    /// The stable record name.
    pub key: String,
    /// Some, including empty bytes, replaces the value; None deletes it.
    pub value: Option<Zeroizing<Vec<u8>>>,
}
impl std::fmt::Debug for Change {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Change([redacted])")
    }
}
/// A bounded page from one independently witnessed revision.
pub struct Page {
    /// Retain this revision for subsequent pages; concurrent changes cause Conflict.
    pub revision: u64,
    /// Records ordered by key. Their values are private application data.
    pub records: Vec<Record>,
    /// Exclusive key cursor when more matching records remain.
    pub next: Option<String>,
}
impl std::fmt::Debug for Page {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Page([redacted])")
    }
}
type Values = BTreeMap<String, Zeroizing<Vec<u8>>>;
fn name(value: &str, empty: bool) -> Result<()> {
    if (!empty && value.is_empty())
        || value.len() > 256
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-/:".contains(&b))
    {
        return Err(Error::Malformed);
    }
    Ok(())
}
fn encode(context: Id, values: &Values) -> Result<Zeroizing<Vec<u8>>> {
    let mut size = MAGIC.len() + 32 + 4;
    for (key, value) in values {
        name(key, false)?;
        if value.len() > MAX_VALUE {
            return Err(Error::Limit);
        }
        size = size
            .checked_add(2 + key.len() + 4 + value.len())
            .ok_or(Error::Limit)?;
    }
    if values.len() > MAX_RECORDS || size > MAX_SNAPSHOT {
        return Err(Error::Limit);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(size));
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&context);
    bytes.extend_from_slice(&(values.len() as u32).to_be_bytes());
    for (key, value) in values {
        bytes.extend_from_slice(&(key.len() as u16).to_be_bytes());
        bytes.extend_from_slice(key.as_bytes());
        bytes.extend_from_slice(&(value.len() as u32).to_be_bytes());
        bytes.extend_from_slice(value);
    }
    Ok(bytes)
}
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let value = self.0.get(..count).ok_or(Error::Malformed)?;
        self.0 = &self.0[count..];
        Ok(value)
    }
    fn length(&mut self) -> Result<usize> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| Error::Malformed)?) as usize)
    }
}
fn decode(bytes: &[u8], context: Id) -> Result<Values> {
    if bytes.len() > MAX_SNAPSHOT {
        return Err(Error::Limit);
    }
    let mut reader = Reader(bytes);
    if reader.take(MAGIC.len())? != MAGIC || reader.take(32)? != context {
        return Err(Error::Unauthorized);
    }
    let count = reader.length()?;
    if count > MAX_RECORDS {
        return Err(Error::Limit);
    }
    let mut values = Values::new();
    let mut previous = String::new();
    for _ in 0..count {
        let size =
            u16::from_be_bytes(reader.take(2)?.try_into().map_err(|_| Error::Malformed)?) as usize;
        let key = std::str::from_utf8(reader.take(size)?)
            .map_err(|_| Error::Malformed)?
            .to_owned();
        name(&key, false)?;
        if key <= previous {
            return Err(Error::Malformed);
        }
        let size = reader.length()?;
        if size > MAX_VALUE {
            return Err(Error::Limit);
        }
        let value = Zeroizing::new(reader.take(size)?.to_vec());
        previous = key.clone();
        values.insert(key, value);
    }
    if !reader.0.is_empty() {
        return Err(Error::Malformed);
    }
    Ok(values)
}

/// Opaque, transactional application data using the same Store/witness contract
/// as live endpoints. There are no Quorum schemas or network callbacks here.
pub struct Records<S: Store> {
    store: S,
    context: Id,
}
impl<S: Store> Records<S> {
    /// Create once in an unused store. Authenticate the context independently.
    pub fn create(mut store: S, context: Id) -> Result<Self> {
        if context == [0; 32] {
            return Err(Error::Malformed);
        }
        if store.load()?.is_some() {
            return Err(Error::Conflict);
        }
        store.commit(
            None,
            Snapshot {
                revision: 1,
                bytes: encode(context, &Values::new())?,
            },
            &[],
        )?;
        Ok(Self { store, context })
    }
    /// The backing store, for operation brackets (see `Store::begin_operation`).
    pub fn store(&self) -> &S {
        &self.store
    }
    /// Reopen existing witnessed data. Missing state is never recreated.
    pub fn open(store: S, context: Id) -> Result<Self> {
        if context == [0; 32] {
            return Err(Error::Malformed);
        }
        let records = Self { store, context };
        records.load()?;
        Ok(records)
    }
    fn load(&self) -> Result<(u64, Values)> {
        let state = self.store.load()?.ok_or(Error::Unauthorized)?;
        if state.revision == 0 {
            return Err(Error::State);
        }
        Ok((state.revision, decode(&state.bytes, self.context)?))
    }
    /// Current independently witnessed revision and count. Always reloads storage.
    pub fn status(&self) -> Result<(u64, usize)> {
        let (revision, values) = self.load()?;
        Ok((revision, values.len()))
    }
    /// Read one value and the revision against which to attempt an atomic change.
    pub fn read(&self, key: &str) -> Result<(u64, Option<Zeroizing<Vec<u8>>>)> {
        name(key, false)?;
        let (revision, mut values) = self.load()?;
        Ok((revision, values.remove(key)))
    }
    /// Fetch a bounded set of existing keys from the same witnessed snapshot.
    pub fn read_many(&self, keys: &[String]) -> Result<(u64, Vec<Record>)> {
        if keys.len() > MAX_CHANGES {
            return Err(Error::Limit);
        }
        let mut names = std::collections::BTreeSet::new();
        for key in keys {
            name(key, false)?;
            if !names.insert(key) {
                return Err(Error::Conflict);
            }
        }
        let (revision, mut values) = self.load()?;
        let mut records = Vec::new();
        let mut size = 0;
        for key in names {
            if let Some(value) = values.remove(key) {
                size += value.len();
                if size > 2 * MAX_VALUE {
                    return Err(Error::Limit);
                }
                records.push(Record {
                    key: key.clone(),
                    value,
                });
            }
        }
        Ok((revision, records))
    }
    /// Read at most 128 records and 2 MiB of values. Subsequent pages must retain
    /// the returned revision to avoid silently skipping concurrent changes.
    pub fn scan(
        &self,
        prefix: &str,
        after: Option<&str>,
        expected: Option<u64>,
        limit: usize,
    ) -> Result<Page> {
        name(prefix, true)?;
        if let Some(after) = after {
            name(after, false)?;
            if expected.is_none() {
                return Err(Error::Malformed);
            }
        }
        if limit == 0 || limit > 128 {
            return Err(Error::Limit);
        }
        let (revision, values) = self.load()?;
        if expected.is_some_and(|v| v != revision) {
            return Err(Error::Conflict);
        }
        let mut records: Vec<Record> = Vec::new();
        let mut size = 0;
        for (key, value) in values {
            if !key.starts_with(prefix) || after.is_some_and(|a| key.as_str() <= a) {
                continue;
            }
            if records.len() == limit || size + value.len() > 2 * 1024 * 1024 {
                return Ok(Page {
                    revision,
                    next: records.last().map(|r| r.key.clone()),
                    records,
                });
            }
            size += value.len();
            records.push(Record { key, value });
        }
        Ok(Page {
            revision,
            records,
            next: None,
        })
    }
    /// Atomically replace/delete records only at an exact witnessed revision.
    /// After an uncertain result, read and reconcile before deciding to retry;
    /// never assume a failed callback means the commit did not happen.
    pub fn apply(&mut self, expected: u64, changes: Vec<Change>) -> Result<u64> {
        if changes.is_empty() || changes.len() > MAX_CHANGES {
            return Err(Error::Limit);
        }
        let mut names = BTreeSet::new();
        for change in &changes {
            name(&change.key, false)?;
            if !names.insert(&change.key) {
                return Err(Error::Malformed);
            }
            if change.value.as_ref().is_some_and(|v| v.len() > MAX_VALUE) {
                return Err(Error::Limit);
            }
        }
        let (revision, mut values) = self.load()?;
        if revision != expected {
            return Err(Error::Conflict);
        }
        for change in changes {
            match change.value {
                Some(value) => {
                    values.insert(change.key, value);
                }
                None => {
                    values.remove(&change.key);
                }
            }
        }
        let revision = revision.checked_add(1).ok_or(Error::Limit)?;
        self.store.commit(
            Some(expected),
            Snapshot {
                revision,
                bytes: encode(self.context, &values)?,
            },
            &[],
        )?;
        Ok(revision)
    }
}
impl<S: Store> std::fmt::Debug for Records<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Records([redacted])")
    }
}
