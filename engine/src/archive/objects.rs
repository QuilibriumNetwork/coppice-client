use super::*;
use std::collections::BTreeSet;
struct MemoryBlob {
    bytes: Vec<u8>,
    managed: bool,
    owners: BTreeMap<Id, u64>,
}
struct MemoryCollection {
    cutoff: u64,
    cursor: Option<Id>,
    marks: BTreeSet<Id>,
    scanned: u64,
    removed: u64,
    reclaimed: u64,
    done: bool,
}
impl MemoryCollection {
    fn progress(&self) -> ArchiveSweepProgress {
        ArchiveSweepProgress {
            scanned: self.scanned,
            removed: self.removed,
            reclaimed_bytes: self.reclaimed,
            complete: self.done,
        }
    }
}
/// Volatile namespaced immutable encrypted objects and collection metadata for tests/examples.
#[derive(Default)]
pub struct MemoryArchiveObjects {
    objects: BTreeMap<Id, MemoryBlob>,
    bound: Option<Id>,
    sequence: u64,
    collections: BTreeMap<(Id, Id), MemoryCollection>,
}
impl ArchiveObjects for MemoryArchiveObjects {
    fn bind_namespace(&mut self, vault: Id) -> Result<()> {
        if self.bound.is_some_and(|id| id != vault) {
            return Err(Error::Conflict);
        }
        self.bound = Some(vault);
        Ok(())
    }
    fn get(&mut self, id: Id) -> Result<Option<ArchiveObject>> {
        self.objects
            .get(&id)
            .filter(|b| {
                self.bound.is_none() || !b.managed || b.owners.contains_key(&self.bound.unwrap())
            })
            .map(|b| ArchiveObject::from_bytes(id, b.bytes.clone()))
            .transpose()
    }
    fn put(&mut self, object: &ArchiveObject) -> Result<()> {
        object.validate()?;
        if self
            .objects
            .get(&object.id)
            .is_some_and(|b| b.bytes != object.bytes)
        {
            return Err(Error::Conflict);
        }
        let b = self.objects.entry(object.id).or_insert_with(|| MemoryBlob {
            bytes: object.bytes.clone(),
            managed: self.bound.is_some(),
            owners: BTreeMap::new(),
        });
        if let Some(v) = self.bound {
            if let std::collections::btree_map::Entry::Vacant(e) = b.owners.entry(v) {
                self.sequence = self.sequence.checked_add(1).ok_or(Error::Limit)?;
                e.insert(self.sequence);
            }
        }
        Ok(())
    }
}
impl ArchiveObjectCollection for MemoryArchiveObjects {
    fn begin_collection(&mut self, token: Id) -> Result<u64> {
        let v = self.bound.ok_or(Error::State)?;
        let c = self
            .collections
            .entry((v, token))
            .or_insert_with(|| MemoryCollection {
                cutoff: self.sequence,
                cursor: None,
                marks: BTreeSet::new(),
                scanned: 0,
                removed: 0,
                reclaimed: 0,
                done: false,
            });
        Ok(c.cutoff)
    }
    fn collection_marked(&mut self, token: Id, id: Id) -> Result<bool> {
        Ok(self
            .collections
            .get(&(self.bound.ok_or(Error::State)?, token))
            .ok_or(Error::State)?
            .marks
            .contains(&id))
    }
    fn adopt_verified_nodes(&mut self, token: Id, ids: &[Id]) -> Result<()> {
        if ids.len() > BATCH {
            return Err(Error::Limit);
        }
        let v = self.bound.ok_or(Error::State)?;
        if !self.collections.contains_key(&(v, token)) {
            return Err(Error::State);
        }
        let mut new_owners = BTreeSet::new();
        for id in ids {
            let b = self.objects.get(id).ok_or(Error::Missing(*id))?;
            if !b.owners.contains_key(&v) {
                new_owners.insert(*id);
            }
        }
        self.sequence
            .checked_add(new_owners.len() as u64)
            .ok_or(Error::Limit)?;
        for id in ids {
            let b = self.objects.get_mut(id).ok_or(Error::Missing(*id))?;
            if let std::collections::btree_map::Entry::Vacant(e) = b.owners.entry(v) {
                self.sequence = self.sequence.checked_add(1).ok_or(Error::Limit)?;
                e.insert(self.sequence);
            }
            b.managed = true;
        }
        Ok(())
    }
    fn mark_collection(&mut self, token: Id, ids: &[Id]) -> Result<()> {
        if ids.len() > BATCH {
            return Err(Error::Limit);
        }
        let c = self
            .collections
            .get_mut(&(self.bound.ok_or(Error::State)?, token))
            .ok_or(Error::State)?;
        c.marks.extend(ids);
        Ok(())
    }
    fn sweep_collection(
        &mut self,
        token: Id,
        cutoff: u64,
        expected_marks: u64,
        limit: usize,
    ) -> Result<ArchiveSweepProgress> {
        if limit == 0 || limit > BATCH {
            return Err(Error::Limit);
        }
        let v = self.bound.ok_or(Error::State)?;
        let c = self.collections.get_mut(&(v, token)).ok_or(Error::State)?;
        if c.cutoff != cutoff || c.marks.len() as u64 != expected_marks {
            return Err(Error::Conflict);
        }
        if c.done {
            return Ok(c.progress());
        }
        let ids: Vec<_> = self
            .objects
            .iter()
            .filter(|(id, b)| {
                c.cursor.is_none_or(|after| **id > after)
                    && b.owners.get(&v).is_some_and(|born| *born <= cutoff)
            })
            .take(limit)
            .map(|(id, _)| *id)
            .collect();
        c.done = ids.len() < limit;
        for id in ids {
            c.scanned += 1;
            c.cursor = Some(id);
            if c.marks.contains(&id) {
                continue;
            }
            let b = self.objects.get_mut(&id).ok_or(Error::State)?;
            b.owners.remove(&v);
            c.removed += 1;
            if b.managed && b.owners.is_empty() {
                c.reclaimed += b.bytes.len() as u64;
                self.objects.remove(&id);
            }
        }
        Ok(c.progress())
    }
    fn finish_collection(&mut self, token: Id, limit: usize) -> Result<bool> {
        if limit == 0 || limit > BATCH {
            return Err(Error::Limit);
        }
        let key = (self.bound.ok_or(Error::State)?, token);
        let Some(c) = self.collections.get_mut(&key) else {
            return Ok(true);
        };
        let ids: Vec<_> = c.marks.iter().take(limit).copied().collect();
        for id in ids {
            c.marks.remove(&id);
        }
        let done = c.marks.is_empty();
        if done {
            self.collections.remove(&key);
        }
        Ok(done)
    }
}
impl MemoryArchiveObjects {
    /// Retained physical ciphertext bytes, including legacy data and obsolete paths.
    pub fn ciphertext_bytes(&self) -> usize {
        self.objects.values().map(|b| b.bytes.len()).sum()
    }
}
#[cfg(feature = "sqlite")]
#[path = "objects_sqlite.rs"]
mod sqlite;
#[cfg(feature = "sqlite")]
pub use sqlite::SqliteArchiveObjects;
