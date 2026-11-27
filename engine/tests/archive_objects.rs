#![cfg(feature = "sqlite")]
use coppice::*;
#[test]
fn opaque_archive_objects_have_atomic_quotas_and_bounded_authenticated_reads() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("objects.sqlite");
    let mut objects = SqliteArchiveObjects::open(&path, 30).unwrap();
    let a = ArchiveObject::new(vec![1; 20]).unwrap();
    let b = ArchiveObject::new(vec![2; 20]).unwrap();
    objects.put(&a).unwrap();
    objects.put(&a).unwrap();
    assert!(matches!(objects.put(&b), Err(Error::Limit)));
    assert!(objects.get(b.id).unwrap().is_none());
    drop(objects);
    let mut objects = SqliteArchiveObjects::open(&path, 30).unwrap();
    assert_eq!(objects.get(a.id).unwrap().unwrap().bytes, a.bytes);
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute("UPDATE archive_objects SET bytes=zeroblob(20)", [])
        .unwrap();
    assert!(matches!(objects.get(a.id), Err(Error::Crypto)));
    db.execute("UPDATE archive_objects SET bytes=zeroblob(524289)", [])
        .unwrap();
    assert!(matches!(objects.get(a.id), Err(Error::Limit)));
}

#[test]
fn namespaced_collection_preserves_other_owners_legacy_and_new_writes_and_releases_quota() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gc.sqlite");
    let mut a = SqliteArchiveObjects::open(&path, 100).unwrap();
    let legacy = ArchiveObject::new(vec![9; 10]).unwrap();
    a.put(&legacy).unwrap();
    a.bind_namespace([1; 32]).unwrap();
    let shared = ArchiveObject::new(vec![1; 20]).unwrap();
    let dead = ArchiveObject::new(vec![2; 20]).unwrap();
    a.put(&shared).unwrap();
    a.put(&dead).unwrap();
    let mut b = SqliteArchiveObjects::open(&path, 100).unwrap();
    b.bind_namespace([2; 32]).unwrap();
    b.put(&shared).unwrap();
    let token = [3; 32];
    let cutoff = a.begin_collection(token).unwrap();
    let fresh = ArchiveObject::new(vec![3; 20]).unwrap();
    a.put(&fresh).unwrap();
    assert_eq!(a.begin_collection(token).unwrap(), cutoff);
    let p = a.sweep_collection(token, cutoff, 0, 64).unwrap();
    assert!(p.complete);
    assert_eq!(p.removed, 2);
    assert_eq!(p.reclaimed_bytes, 20);
    assert_eq!(
        a.sweep_collection(token, cutoff, 0, 64)
            .unwrap()
            .reclaimed_bytes,
        20
    );
    assert!(a.get(shared.id).unwrap().is_none());
    assert!(b.get(shared.id).unwrap().is_some());
    assert!(a.get(fresh.id).unwrap().is_some());
    assert!(a.get(legacy.id).unwrap().is_some());
    assert_eq!(a.ciphertext_bytes().unwrap(), 50);
    assert!(a.finish_collection(token, 64).unwrap());
    let token = [4; 32];
    let cutoff = b.begin_collection(token).unwrap();
    assert_eq!(
        b.sweep_collection(token, cutoff, 0, 64)
            .unwrap()
            .reclaimed_bytes,
        20
    );
    assert_eq!(a.ciphertext_bytes().unwrap(), 30);
    let fill = ArchiveObject::new(vec![4; 70]).unwrap();
    a.put(&fill).unwrap();
    assert_eq!(a.ciphertext_bytes().unwrap(), 100);
    assert!(matches!(
        a.put(&ArchiveObject::new(vec![5; 1]).unwrap()),
        Err(Error::Limit)
    ));
}
#[test]
fn marks_and_sweep_cursor_restart_and_missing_journals_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("marks.sqlite");
    let mut o = SqliteArchiveObjects::open(&path, 1000).unwrap();
    o.bind_namespace([1; 32]).unwrap();
    let a = ArchiveObject::new(vec![1; 20]).unwrap();
    let b = ArchiveObject::new(vec![2; 20]).unwrap();
    o.put(&a).unwrap();
    o.put(&b).unwrap();
    let t = [2; 32];
    let cutoff = o.begin_collection(t).unwrap();
    o.mark_collection(t, &[a.id]).unwrap();
    drop(o);
    let mut o = SqliteArchiveObjects::open(&path, 1000).unwrap();
    o.bind_namespace([1; 32]).unwrap();
    assert!(o.collection_marked(t, a.id).unwrap());
    o.sweep_collection(t, cutoff, 1, 1).unwrap();
    drop(o);
    let mut o = SqliteArchiveObjects::open(&path, 1000).unwrap();
    o.bind_namespace([1; 32]).unwrap();
    let p = loop {
        let p = o.sweep_collection(t, cutoff, 1, 1).unwrap();
        if p.complete {
            break p;
        }
    };
    assert_eq!(p.removed, 1);
    assert_eq!(p.reclaimed_bytes, 20);
    assert_eq!(o.ciphertext_bytes().unwrap(), 20);
    assert!(o.get(a.id).unwrap().is_some());
    assert!(o.get(b.id).unwrap().is_none());
    assert!(o.finish_collection(t, 1).unwrap());
    assert!(o.collection_marked(t, a.id).is_err());
    assert!(o.mark_collection(t, &[a.id]).is_err());
    assert!(o.sweep_collection(t, cutoff, 1, 1).is_err());
    assert!(o.finish_collection(t, 1).unwrap());
}

#[test]
fn restored_incomplete_mark_journal_cannot_authorize_a_sweep() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("current.sqlite");
    let backup = dir.path().join("before-mark.sqlite");
    let mut o = SqliteArchiveObjects::open(&path, 1000).unwrap();
    o.bind_namespace([1; 32]).unwrap();
    let object = ArchiveObject::new(vec![1; 20]).unwrap();
    o.put(&object).unwrap();
    let token = [2; 32];
    let cutoff = o.begin_collection(token).unwrap();
    drop(o);
    std::fs::copy(&path, &backup).unwrap();
    let mut o = SqliteArchiveObjects::open(&path, 1000).unwrap();
    o.bind_namespace([1; 32]).unwrap();
    o.mark_collection(token, &[object.id]).unwrap();
    drop(o);
    // The independently witnessed traversal expects one durable mark, but this older
    // complete database image predates it. Refuse deletion rather than treating it as empty.
    let mut old = SqliteArchiveObjects::open(&backup, 1000).unwrap();
    old.bind_namespace([1; 32]).unwrap();
    assert!(matches!(
        old.sweep_collection(token, cutoff, 1, 64),
        Err(Error::Conflict)
    ));
    assert!(old.get(object.id).unwrap().is_some());
    assert_eq!(old.ciphertext_bytes().unwrap(), 20);
}

fn finish_objects(o: &mut SqliteArchiveObjects, token: Id, cutoff: u64, marks: u64) {
    for _ in 0..1000 {
        if o.sweep_collection(token, cutoff, marks, 8)
            .unwrap()
            .complete
        {
            return;
        }
    }
    panic!("sweep did not finish");
}

#[test]
fn incremental_compaction_is_bounded_and_preserves_reader_snapshots_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("compact.sqlite");
    let mut o = SqliteArchiveObjects::open(&path, 4 * 1024 * 1024).unwrap();
    o.bind_namespace([1; 32]).unwrap();
    let keep = ArchiveObject::new(vec![255; 8192]).unwrap();
    o.put(&keep).unwrap();
    for i in 0..128u8 {
        o.put(&ArchiveObject::new(vec![i; 8192]).unwrap()).unwrap();
    }
    o.checkpoint_storage().unwrap();
    let before = o.storage_stats().unwrap();
    assert!(before.incremental_compaction);
    // An independently open reader pins its earlier snapshot while GC and compaction commit.
    let reader = rusqlite::Connection::open(&path).unwrap();
    reader.execute_batch("BEGIN;").unwrap();
    let rows = |db: &rusqlite::Connection| {
        db.query_row("SELECT COUNT(*) FROM archive_objects", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap()
    };
    assert_eq!(rows(&reader), 129);
    let token = [2; 32];
    let cutoff = o.begin_collection(token).unwrap();
    o.mark_collection(token, &[keep.id]).unwrap();
    finish_objects(&mut o, token, cutoff, 1);
    assert!(o.storage_stats().unwrap().free_pages > 64);
    assert!(matches!(o.compact_step(0), Err(Error::Limit)));
    assert!(matches!(o.compact_step(65), Err(Error::Limit)));
    let first = o.compact_step(1).unwrap();
    assert_eq!(first.pages_removed, 1);
    let checkpoint = o.checkpoint_storage().unwrap();
    assert!(checkpoint.checkpointed_frames < checkpoint.wal_frames);
    assert_eq!(rows(&reader), 129);
    reader.execute_batch("ROLLBACK;").unwrap();
    drop(reader);
    drop(o);
    let mut o = SqliteArchiveObjects::open(&path, 4 * 1024 * 1024).unwrap();
    o.bind_namespace([1; 32]).unwrap();
    for _ in 0..1000 {
        let free = o.storage_stats().unwrap().free_pages;
        let p = o.compact_step(7).unwrap();
        assert_eq!(p.pages_removed, free.min(7));
        assert!(!p.rebuild_required);
        if p.storage.free_pages == 0 {
            break;
        }
    }
    assert_eq!(o.storage_stats().unwrap().free_pages, 0);
    assert_eq!(o.get(keep.id).unwrap().unwrap().bytes, keep.bytes);
    assert!(o.collection_marked(token, keep.id).unwrap());
    o.checkpoint_storage().unwrap();
    drop(o);
    let mut o = SqliteArchiveObjects::open(&path, 4 * 1024 * 1024).unwrap();
    o.bind_namespace([1; 32]).unwrap();
    let after = o.storage_stats().unwrap();
    assert!(after.database_file_bytes < before.database_file_bytes / 2);
    assert_eq!(o.ciphertext_bytes().unwrap(), keep.bytes.len() as u64);
    assert_eq!(o.get(keep.id).unwrap().unwrap().bytes, keep.bytes);
    assert!(o.finish_collection(token, 64).unwrap());
}

#[test]
fn explicit_legacy_file_rebuild_preserves_ownership_marks_quota_and_unknown_rows() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("old.sqlite");
    let legacy = ArchiveObject::new(vec![9; 50]).unwrap();
    // A pre-compaction NONE-format database; open must not silently rebuild it.
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch("CREATE TABLE archive_objects(id BLOB PRIMARY KEY,bytes BLOB NOT NULL); CREATE TABLE archive_usage(singleton INTEGER PRIMARY KEY,used INTEGER NOT NULL); INSERT INTO archive_usage VALUES(1,0);").unwrap();
    db.execute(
        "INSERT INTO archive_objects VALUES(?1,?2)",
        rusqlite::params![legacy.id.as_slice(), legacy.bytes],
    )
    .unwrap();
    db.execute("UPDATE archive_usage SET used=50", []).unwrap();
    drop(db);
    let mut a = SqliteArchiveObjects::open(&path, 1000).unwrap();
    assert_eq!(a.storage_stats().unwrap().legacy_ciphertext_bytes, 50);
    a.put(&legacy).unwrap();
    a.bind_namespace([1; 32]).unwrap();
    let shared = ArchiveObject::new(vec![1; 100]).unwrap();
    let garbage = ArchiveObject::new(vec![2; 100]).unwrap();
    a.put(&shared).unwrap();
    a.put(&garbage).unwrap();
    let mut b = SqliteArchiveObjects::open(&path, 1000).unwrap();
    b.bind_namespace([2; 32]).unwrap();
    b.put(&shared).unwrap();
    drop(b);
    let token = [3; 32];
    let cutoff = a.begin_collection(token).unwrap();
    a.mark_collection(token, &[shared.id]).unwrap();
    a.sweep_collection(token, cutoff, 1, 1).unwrap();
    let used = a.ciphertext_bytes().unwrap();
    let p = a.compact_step(64).unwrap();
    assert!(p.rebuild_required);
    assert_eq!(p.pages_removed, 0);
    assert!(a.rebuild_for_compaction().unwrap().incremental_compaction);
    drop(a);
    let mut a = SqliteArchiveObjects::open(&path, 1000).unwrap();
    a.bind_namespace([1; 32]).unwrap();
    assert_eq!(a.ciphertext_bytes().unwrap(), used);
    assert!(a.collection_marked(token, shared.id).unwrap());
    assert_eq!(a.begin_collection(token).unwrap(), cutoff);
    finish_objects(&mut a, token, cutoff, 1);
    assert_eq!(a.get(legacy.id).unwrap().unwrap().bytes, legacy.bytes);
    assert_eq!(a.get(shared.id).unwrap().unwrap().bytes, shared.bytes);
    assert!(a.get(garbage.id).unwrap().is_none());
    assert_eq!(a.storage_stats().unwrap().legacy_ciphertext_bytes, 50);
    let mut b = SqliteArchiveObjects::open(&path, 1000).unwrap();
    b.bind_namespace([2; 32]).unwrap();
    assert_eq!(b.get(shared.id).unwrap().unwrap().bytes, shared.bytes);
    assert_eq!(a.ciphertext_bytes().unwrap(), 150);
}

#[test]
fn legacy_adoption_is_transactional_idempotent_and_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("adopt.sqlite");
    let mut o = SqliteArchiveObjects::open(&path, 1000).unwrap();
    let verified = ArchiveObject::new(vec![1; 50]).unwrap();
    let unknown = ArchiveObject::new(vec![2; 30]).unwrap();
    o.put(&verified).unwrap();
    o.put(&unknown).unwrap();
    let mut other = SqliteArchiveObjects::open(&path, 1000).unwrap();
    other.bind_namespace([4; 32]).unwrap();
    other.put(&verified).unwrap();
    drop(other);
    assert_eq!(o.storage_stats().unwrap().legacy_ciphertext_bytes, 80);
    o.bind_namespace([1; 32]).unwrap();
    let token = [2; 32];
    let cutoff = o.begin_collection(token).unwrap();
    assert!(o
        .adopt_verified_nodes(token, &[verified.id, [99; 32]])
        .is_err());
    assert_eq!(o.storage_stats().unwrap().legacy_ciphertext_bytes, 80);
    // This adapter-level test stands in for the vault's authenticated pending-node journal.
    // Only the vault authenticates nodes; the local storage adapter trusts that caller.
    o.adopt_verified_nodes(token, &[verified.id]).unwrap();
    o.adopt_verified_nodes(token, &[verified.id]).unwrap();
    assert_eq!(o.storage_stats().unwrap().legacy_ciphertext_bytes, 30);
    drop(o);
    let mut o = SqliteArchiveObjects::open(&path, 1000).unwrap();
    o.bind_namespace([1; 32]).unwrap();
    o.adopt_verified_nodes(token, &[verified.id]).unwrap();
    o.mark_collection(token, &[verified.id]).unwrap();
    finish_objects(&mut o, token, cutoff, 1);
    assert!(o.get(verified.id).unwrap().is_some());
    assert!(o.finish_collection(token, 64).unwrap());
    // In the next collection it has an established birth sequence and may be reclaimed
    // after the authenticated vault roots stop referencing it. Unknown data remains.
    let token = [3; 32];
    let cutoff = o.begin_collection(token).unwrap();
    finish_objects(&mut o, token, cutoff, 0);
    assert!(o.get(verified.id).unwrap().is_none());
    assert_eq!(o.get(unknown.id).unwrap().unwrap().bytes, unknown.bytes);
    assert_eq!(o.storage_stats().unwrap().legacy_ciphertext_bytes, 30);
    assert_eq!(o.ciphertext_bytes().unwrap(), 80);
    let mut other = SqliteArchiveObjects::open(&path, 1000).unwrap();
    other.bind_namespace([4; 32]).unwrap();
    assert_eq!(
        other.get(verified.id).unwrap().unwrap().bytes,
        verified.bytes
    );
    let token = [5; 32];
    let cutoff = other.begin_collection(token).unwrap();
    finish_objects(&mut other, token, cutoff, 0);
    assert_eq!(other.ciphertext_bytes().unwrap(), 30);
    assert_eq!(other.storage_stats().unwrap().legacy_ciphertext_bytes, 30);
}
