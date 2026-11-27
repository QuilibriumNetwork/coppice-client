use super::*;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
/// Persistent namespaced archive ciphertext, transactional byte quotas and local collection
/// metadata. Each handle is bound to one vault; shared databases preserve other namespaces.
pub struct SqliteArchiveObjects {
    db: Connection,
    quota: u64,
    bound: Option<Id>,
    path: Option<std::path::PathBuf>,
}
fn storage(e: impl std::fmt::Display) -> Error {
    Error::Storage(e.to_string())
}
impl SqliteArchiveObjects {
    /// Open ciphertext storage. Existing unowned legacy objects stay readable and are never
    /// automatically collected. New bound writes carry explicit per-vault ownership.
    pub fn open(path: impl AsRef<std::path::Path>, quota: u64) -> Result<Self> {
        if quota == 0 || quota > i64::MAX as u64 {
            return Err(Error::Limit);
        }
        let path = path.as_ref();
        let physical_path = if path == std::path::Path::new(":memory:") {
            None
        } else if rooted(path) {
            Some(path.to_owned())
        } else {
            Some(std::env::current_dir().map_err(storage)?.join(path))
        };
        let mut db = Connection::open(path).map_err(storage)?;
        let tables: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM sqlite_schema WHERE type='table'",
                [],
                |r| r.get(0),
            )
            .map_err(storage)?;
        let mode: i64 = db
            .query_row("PRAGMA auto_vacuum", [], |r| r.get(0))
            .map_err(storage)?;
        if tables == 0 || mode == 1 {
            db.execute_batch("PRAGMA auto_vacuum=INCREMENTAL;")
                .map_err(storage)?;
        }

        db.busy_timeout(std::time::Duration::from_secs(2))
            .map_err(storage)?;
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS archive_objects(id BLOB PRIMARY KEY,bytes BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS archive_usage(singleton INTEGER PRIMARY KEY CHECK(singleton=1),used INTEGER NOT NULL);
            INSERT OR IGNORE INTO archive_usage(singleton,used) VALUES(1,0);").map_err(storage)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let has_sequence: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('archive_usage') WHERE name='sequence'",
                [],
                |r| r.get(0),
            )
            .map_err(storage)?;
        if has_sequence == 0 {
            tx.execute_batch(
                "ALTER TABLE archive_usage ADD COLUMN sequence INTEGER NOT NULL DEFAULT 0;",
            )
            .map_err(storage)?;
        }
        tx.execute_batch("CREATE TABLE IF NOT EXISTS archive_owned(vault BLOB NOT NULL,id BLOB NOT NULL,birth INTEGER NOT NULL,PRIMARY KEY(vault,id));
            CREATE TABLE IF NOT EXISTS archive_managed(id BLOB PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS archive_gc_jobs(vault BLOB NOT NULL,token BLOB NOT NULL,cutoff INTEGER NOT NULL,cursor BLOB,scanned INTEGER NOT NULL,removed INTEGER NOT NULL,reclaimed INTEGER NOT NULL,done INTEGER NOT NULL,PRIMARY KEY(vault,token));
            CREATE TABLE IF NOT EXISTS archive_gc_marks(vault BLOB NOT NULL,token BLOB NOT NULL,id BLOB NOT NULL,PRIMARY KEY(vault,token,id));").map_err(storage)?;
        let has_marked: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('archive_gc_jobs') WHERE name='marked'",
                [],
                |r| r.get(0),
            )
            .map_err(storage)?;
        if has_marked == 0 {
            tx.execute_batch("ALTER TABLE archive_gc_jobs ADD COLUMN marked INTEGER NOT NULL DEFAULT 0; UPDATE archive_gc_jobs SET marked=(SELECT COUNT(*) FROM archive_gc_marks m WHERE m.vault=archive_gc_jobs.vault AND m.token=archive_gc_jobs.token);").map_err(storage)?;
        }
        let has_legacy: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('archive_usage') WHERE name='legacy_used'",
                [],
                |r| r.get(0),
            )
            .map_err(storage)?;
        if has_legacy == 0 {
            tx.execute_batch("ALTER TABLE archive_usage ADD COLUMN legacy_used INTEGER NOT NULL DEFAULT 0; UPDATE archive_usage SET legacy_used=(SELECT COALESCE(SUM(length(bytes)),0) FROM archive_objects b WHERE NOT EXISTS(SELECT 1 FROM archive_managed m WHERE m.id=b.id));").map_err(storage)?;
        }
        tx.commit().map_err(storage)?;
        Ok(Self {
            db,
            quota,
            bound: None,
            path: physical_path,
        })
    }
    /// Stored ciphertext bytes charged to the database quota, including shared/legacy data.
    /// SQLite may retain freed pages for reuse after collection; this is not file length.
    pub fn ciphertext_bytes(&self) -> Result<u64> {
        let n: i64 = self
            .db
            .query_row(
                "SELECT used FROM archive_usage WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .map_err(storage)?;
        u64::try_from(n).map_err(storage)
    }
    fn namespace(&self) -> Result<Id> {
        self.bound.ok_or(Error::State)
    }
}
fn read_blob(db: &Connection, id: Id) -> Result<Option<Vec<u8>>> {
    let n: Option<i64> = db
        .query_row(
            "SELECT length(bytes) FROM archive_objects WHERE id=?1",
            [id.as_slice()],
            |r| r.get(0),
        )
        .optional()
        .map_err(storage)?;
    if n.is_some_and(|n| n <= 0 || n > 512 * 1024) {
        return Err(Error::Limit);
    }
    db.query_row(
        "SELECT bytes FROM archive_objects WHERE id=?1 AND length(bytes)<=524288",
        [id.as_slice()],
        |r| r.get(0),
    )
    .optional()
    .map_err(storage)
}
fn managed(db: &Connection, id: Id) -> Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM archive_managed WHERE id=?1)",
        [id.as_slice()],
        |r| r.get(0),
    )
    .map_err(storage)
}
fn owns(db: &Connection, v: Id, id: Id) -> Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM archive_owned WHERE vault=?1 AND id=?2)",
        params![v.as_slice(), id.as_slice()],
        |r| r.get(0),
    )
    .map_err(storage)
}
impl ArchiveObjects for SqliteArchiveObjects {
    fn bind_namespace(&mut self, vault: Id) -> Result<()> {
        if self.bound.is_some_and(|v| v != vault) {
            return Err(Error::Conflict);
        }
        self.bound = Some(vault);
        Ok(())
    }
    fn get(&mut self, id: Id) -> Result<Option<ArchiveObject>> {
        if let Some(v) = self.bound {
            if managed(&self.db, id)? && !owns(&self.db, v, id)? {
                return Ok(None);
            }
        }
        read_blob(&self.db, id)?
            .map(|b| ArchiveObject::from_bytes(id, b))
            .transpose()
    }
    fn put(&mut self, object: &ArchiveObject) -> Result<()> {
        object.validate()?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let old = read_blob(&tx, object.id)?;
        if old.as_ref().is_some_and(|b| b != &object.bytes) {
            return Err(Error::Conflict);
        }
        if old.is_none() {
            let used: i64 = tx
                .query_row(
                    "SELECT used FROM archive_usage WHERE singleton=1",
                    [],
                    |r| r.get(0),
                )
                .map_err(storage)?;
            if used < 0 {
                return Err(Error::State);
            }
            let used = used
                .checked_add(object.bytes.len() as i64)
                .ok_or(Error::Limit)?;
            if used as u64 > self.quota {
                return Err(Error::Limit);
            }
            tx.execute(
                "INSERT INTO archive_objects VALUES(?1,?2)",
                params![object.id.as_slice(), object.bytes],
            )
            .map_err(storage)?;
            tx.execute("UPDATE archive_usage SET used=?1 WHERE singleton=1", [used])
                .map_err(storage)?;
            if self.bound.is_some() {
                tx.execute(
                    "INSERT INTO archive_managed VALUES(?1)",
                    [object.id.as_slice()],
                )
                .map_err(storage)?;
            } else {
                tx.execute(
                    "UPDATE archive_usage SET legacy_used=legacy_used+?1 WHERE singleton=1",
                    [object.bytes.len() as i64],
                )
                .map_err(storage)?;
            }
        }
        if let Some(v) = self.bound {
            if !owns(&tx, v, object.id)? {
                let seq: i64 = tx
                    .query_row(
                        "SELECT sequence FROM archive_usage WHERE singleton=1",
                        [],
                        |r| r.get(0),
                    )
                    .map_err(storage)?;
                let seq = seq.checked_add(1).ok_or(Error::Limit)?;
                if seq <= 0 {
                    return Err(Error::State);
                }
                tx.execute(
                    "UPDATE archive_usage SET sequence=?1 WHERE singleton=1",
                    [seq],
                )
                .map_err(storage)?;
                tx.execute(
                    "INSERT INTO archive_owned VALUES(?1,?2,?3)",
                    params![v.as_slice(), object.id.as_slice(), seq],
                )
                .map_err(storage)?;
            }
        }
        tx.commit().map_err(storage)
    }
}
#[derive(Clone)]
struct Job {
    cutoff: i64,
    cursor: Option<Vec<u8>>,
    scanned: i64,
    removed: i64,
    reclaimed: i64,
    done: bool,
    marked: i64,
}
impl Job {
    fn progress(&self) -> Result<ArchiveSweepProgress> {
        Ok(ArchiveSweepProgress {
            scanned: u64::try_from(self.scanned).map_err(storage)?,
            removed: u64::try_from(self.removed).map_err(storage)?,
            reclaimed_bytes: u64::try_from(self.reclaimed).map_err(storage)?,
            complete: self.done,
        })
    }
}
fn job(db: &Connection, v: Id, token: Id) -> Result<Job> {
    db.query_row("SELECT cutoff,cursor,scanned,removed,reclaimed,done,marked FROM archive_gc_jobs WHERE vault=?1 AND token=?2",params![v.as_slice(),token.as_slice()],|r|Ok(Job{cutoff:r.get(0)?,cursor:r.get(1)?,scanned:r.get(2)?,removed:r.get(3)?,reclaimed:r.get(4)?,done:r.get(5)?,marked:r.get(6)?})).optional().map_err(storage)?.ok_or(Error::State)
}
impl ArchiveObjectCollection for SqliteArchiveObjects {
    fn begin_collection(&mut self, token: Id) -> Result<u64> {
        let v = self.namespace()?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let cutoff: i64 = tx
            .query_row(
                "SELECT sequence FROM archive_usage WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .map_err(storage)?;
        if cutoff < 0 {
            return Err(Error::State);
        }
        tx.execute(
            "INSERT OR IGNORE INTO archive_gc_jobs(vault,token,cutoff,cursor,scanned,removed,reclaimed,done,marked) VALUES(?1,?2,?3,NULL,0,0,0,0,0)",
            params![v.as_slice(), token.as_slice(), cutoff],
        )
        .map_err(storage)?;
        let c = job(&tx, v, token)?.cutoff;
        tx.commit().map_err(storage)?;
        u64::try_from(c).map_err(storage)
    }
    fn collection_marked(&mut self, token: Id, id: Id) -> Result<bool> {
        let v = self.namespace()?;
        job(&self.db, v, token)?;
        self.db.query_row("SELECT EXISTS(SELECT 1 FROM archive_gc_marks WHERE vault=?1 AND token=?2 AND id=?3)",params![v.as_slice(),token.as_slice(),id.as_slice()],|r|r.get(0)).map_err(storage)
    }
    fn adopt_verified_nodes(&mut self, token: Id, ids: &[Id]) -> Result<()> {
        if ids.len() > BATCH {
            return Err(Error::Limit);
        }
        let v = self.namespace()?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        job(&tx, v, token)?;
        for id in ids {
            let bytes = read_blob(&tx, *id)?.ok_or(Error::Missing(*id))?;
            if !owns(&tx, v, *id)? {
                let seq: i64 = tx
                    .query_row(
                        "SELECT sequence FROM archive_usage WHERE singleton=1",
                        [],
                        |r| r.get(0),
                    )
                    .map_err(storage)?;
                let seq = seq.checked_add(1).ok_or(Error::Limit)?;
                if seq <= 0 {
                    return Err(Error::State);
                }
                tx.execute(
                    "UPDATE archive_usage SET sequence=?1 WHERE singleton=1",
                    [seq],
                )
                .map_err(storage)?;
                tx.execute(
                    "INSERT INTO archive_owned VALUES(?1,?2,?3)",
                    params![v.as_slice(), id.as_slice(), seq],
                )
                .map_err(storage)?;
            }
            if !managed(&tx, *id)? {
                let legacy: i64 = tx
                    .query_row(
                        "SELECT legacy_used FROM archive_usage WHERE singleton=1",
                        [],
                        |r| r.get(0),
                    )
                    .map_err(storage)?;
                if legacy < bytes.len() as i64 {
                    return Err(Error::State);
                }
                tx.execute("INSERT INTO archive_managed VALUES(?1)", [id.as_slice()])
                    .map_err(storage)?;
                tx.execute(
                    "UPDATE archive_usage SET legacy_used=legacy_used-?1 WHERE singleton=1",
                    [bytes.len() as i64],
                )
                .map_err(storage)?;
            }
        }
        tx.commit().map_err(storage)
    }
    fn mark_collection(&mut self, token: Id, ids: &[Id]) -> Result<()> {
        if ids.len() > BATCH {
            return Err(Error::Limit);
        }
        let v = self.namespace()?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        job(&tx, v, token)?;
        let mut added = 0;
        for id in ids {
            added += tx
                .execute(
                    "INSERT OR IGNORE INTO archive_gc_marks VALUES(?1,?2,?3)",
                    params![v.as_slice(), token.as_slice(), id.as_slice()],
                )
                .map_err(storage)?;
        }
        tx.execute(
            "UPDATE archive_gc_jobs SET marked=marked+?3 WHERE vault=?1 AND token=?2",
            params![v.as_slice(), token.as_slice(), added as i64],
        )
        .map_err(storage)?;
        tx.commit().map_err(storage)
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
        let v = self.namespace()?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let mut j = job(&tx, v, token)?;
        if u64::try_from(j.cutoff).map_err(storage)? != cutoff
            || u64::try_from(j.marked).map_err(storage)? != expected_marks
        {
            return Err(Error::Conflict);
        }
        if j.done {
            return j.progress();
        }
        let rows: Vec<(Vec<u8>, i64, bool)> = {
            let mut stmt=tx.prepare("SELECT o.id,length(b.bytes),EXISTS(SELECT 1 FROM archive_gc_marks m WHERE m.vault=o.vault AND m.token=?2 AND m.id=o.id) FROM archive_owned o JOIN archive_objects b ON b.id=o.id WHERE o.vault=?1 AND o.birth<=?3 AND (?4 IS NULL OR o.id>?4) ORDER BY o.id LIMIT ?5").map_err(storage)?;
            let rows = stmt
                .query_map(
                    params![
                        v.as_slice(),
                        token.as_slice(),
                        j.cutoff,
                        j.cursor,
                        limit as i64
                    ],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .map_err(storage)?;
            rows.collect::<std::result::Result<_, _>>()
                .map_err(storage)?
        };
        j.done = rows.len() < limit;
        for (id, len, keep) in rows {
            if id.len() != 32 || len <= 0 || len > 512 * 1024 {
                return Err(Error::Limit);
            }
            j.scanned += 1;
            j.cursor = Some(id.clone());
            if keep {
                continue;
            }
            tx.execute(
                "DELETE FROM archive_owned WHERE vault=?1 AND id=?2",
                params![v.as_slice(), id],
            )
            .map_err(storage)?;
            j.removed += 1;
            let any: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM archive_owned WHERE id=?1)",
                    [&id],
                    |r| r.get(0),
                )
                .map_err(storage)?;
            if !any && managed(&tx, id.as_slice().try_into().map_err(|_| Error::Malformed)?)? {
                let used: i64 = tx
                    .query_row(
                        "SELECT used FROM archive_usage WHERE singleton=1",
                        [],
                        |r| r.get(0),
                    )
                    .map_err(storage)?;
                if used < len {
                    return Err(Error::State);
                }
                tx.execute("DELETE FROM archive_objects WHERE id=?1", [&id])
                    .map_err(storage)?;
                tx.execute("DELETE FROM archive_managed WHERE id=?1", [&id])
                    .map_err(storage)?;
                tx.execute(
                    "UPDATE archive_usage SET used=used-?1 WHERE singleton=1",
                    [len],
                )
                .map_err(storage)?;
                j.reclaimed += len;
            }
        }
        tx.execute("UPDATE archive_gc_jobs SET cursor=?3,scanned=?4,removed=?5,reclaimed=?6,done=?7 WHERE vault=?1 AND token=?2",params![v.as_slice(),token.as_slice(),j.cursor,j.scanned,j.removed,j.reclaimed,j.done]).map_err(storage)?;
        tx.commit().map_err(storage)?;
        j.progress()
    }
    fn finish_collection(&mut self, token: Id, limit: usize) -> Result<bool> {
        if limit == 0 || limit > BATCH {
            return Err(Error::Limit);
        }
        let v = self.namespace()?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let removed=tx.execute("DELETE FROM archive_gc_marks WHERE vault=?1 AND token=?2 AND id IN(SELECT id FROM archive_gc_marks WHERE vault=?1 AND token=?2 LIMIT ?3)",params![v.as_slice(),token.as_slice(),limit as i64]).map_err(storage)?;
        tx.execute(
            "UPDATE archive_gc_jobs SET marked=marked-?3 WHERE vault=?1 AND token=?2",
            params![v.as_slice(), token.as_slice(), removed as i64],
        )
        .map_err(storage)?;
        let any: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM archive_gc_marks WHERE vault=?1 AND token=?2)",
                params![v.as_slice(), token.as_slice()],
                |r| r.get(0),
            )
            .map_err(storage)?;
        if !any {
            tx.execute(
                "DELETE FROM archive_gc_jobs WHERE vault=?1 AND token=?2",
                params![v.as_slice(), token.as_slice()],
            )
            .map_err(storage)?;
        }
        tx.commit().map_err(storage)?;
        Ok(!any)
    }
}

fn positive_pragma(db: &Connection, name: &str) -> Result<u64> {
    let n: i64 = db
        .query_row(&format!("PRAGMA {name}"), [], |r| r.get(0))
        .map_err(storage)?;
    u64::try_from(n).map_err(storage)
}
/// wasm32 has no working directory, and `is_absolute` is false for every path there; the
/// embedding host's private names are rooted.
#[cfg(not(target_arch = "wasm32"))]
fn rooted(path: &std::path::Path) -> bool {
    path.is_absolute()
}
#[cfg(target_arch = "wasm32")]
fn rooted(path: &std::path::Path) -> bool {
    path.has_root()
}
/// On wasm32 the embedding host reports the size of its private file (see the SQLite store).
#[cfg(target_arch = "wasm32")]
fn file_bytes(path: &std::path::Path) -> Result<u64> {
    crate::storage::host_file_size(path).map(|size| size.unwrap_or(0))
}
#[cfg(not(target_arch = "wasm32"))]
fn file_bytes(path: &std::path::Path) -> Result<u64> {
    match std::fs::metadata(path) {
        Ok(m) => Ok(m.len()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(storage(e)),
    }
}
impl ArchiveObjectCompaction for SqliteArchiveObjects {
    fn storage_stats(&self) -> Result<ArchiveStorageStats> {
        let legacy: i64 = self
            .db
            .query_row(
                "SELECT legacy_used FROM archive_usage WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .map_err(storage)?;
        let (main, wal) = if let Some(path) = &self.path {
            let mut wal = path.as_os_str().to_owned();
            wal.push("-wal");
            (file_bytes(path)?, file_bytes(std::path::Path::new(&wal))?)
        } else {
            (0, 0)
        };
        Ok(ArchiveStorageStats {
            ciphertext_bytes: self.ciphertext_bytes()?,
            legacy_ciphertext_bytes: u64::try_from(legacy).map_err(storage)?,
            page_bytes: positive_pragma(&self.db, "page_size")?,
            database_pages: positive_pragma(&self.db, "page_count")?,
            free_pages: positive_pragma(&self.db, "freelist_count")?,
            database_file_bytes: main,
            wal_file_bytes: wal,
            incremental_compaction: positive_pragma(&self.db, "auto_vacuum")? == 2,
        })
    }
    fn compact_step(&mut self, pages: usize) -> Result<ArchiveCompactionProgress> {
        if pages == 0 || pages > BATCH {
            return Err(Error::Limit);
        }
        if positive_pragma(&self.db, "auto_vacuum")? != 2 {
            return Ok(ArchiveCompactionProgress {
                pages_removed: 0,
                storage: self.storage_stats()?,
                rebuild_required: true,
            });
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let before = positive_pragma(&tx, "freelist_count")?;
        // This pragma yields a row after each reclaimed page. Drive it to DONE;
        // execute_batch stops at the first row with this rusqlite version.
        {
            let mut stmt = tx
                .prepare(&format!("PRAGMA incremental_vacuum({pages})"))
                .map_err(storage)?;
            let mut rows = stmt.query([]).map_err(storage)?;
            while rows.next().map_err(storage)?.is_some() {}
        }
        let after = positive_pragma(&tx, "freelist_count")?;
        tx.commit().map_err(storage)?;
        Ok(ArchiveCompactionProgress {
            pages_removed: before.saturating_sub(after),
            storage: self.storage_stats()?,
            rebuild_required: false,
        })
    }
    fn checkpoint_storage(&mut self) -> Result<ArchiveCheckpointProgress> {
        let (busy, total, done): (i64, i64, i64) = self
            .db
            .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .map_err(storage)?;
        Ok(ArchiveCheckpointProgress {
            busy: busy != 0,
            wal_frames: total.max(0) as u64,
            checkpointed_frames: done.max(0) as u64,
        })
    }
}
impl SqliteArchiveObjects {
    /// Explicit whole-file maintenance for a NONE-format database. This operation may take
    /// substantial I/O/time and temporary disk space; it is never called by compact_step.
    /// SQLite's transactional rebuild preserves every row and active maintenance journal.
    pub fn rebuild_for_compaction(&mut self) -> Result<ArchiveStorageStats> {
        if !self.db.is_autocommit() {
            return Err(Error::State);
        }
        if positive_pragma(&self.db, "auto_vacuum")? != 2 {
            self.db
                .execute_batch("PRAGMA auto_vacuum=INCREMENTAL; VACUUM;")
                .map_err(storage)?;
        }
        self.storage_stats()
    }
}
