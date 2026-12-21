#![cfg(feature = "sqlite")]
use coppice::*;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
fn snapshot(revision: u64, bytes: &[u8]) -> Snapshot {
    Snapshot {
        revision,
        bytes: bytes.to_vec().into(),
    }
}
fn message() -> ReceivedMessage<'static> {
    ReceivedMessage {
        id: [1; 32],
        sender: [2; 32],
        era: [3; 32],
        era_sequence: None,
        retained: false,
        historical: false,
        original_id: None,
        plaintext: b"saved plaintext",
    }
}
#[test]
fn encrypted_store_restarts_pages_and_rejects_rollback_and_tampering() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.sqlite");
    let witness = MemoryWitness::default();
    let mut store = SqliteStore::open(&path, witness.clone(), [9; 32]).unwrap();
    assert!(SqliteStore::open(&path, witness.clone(), [9; 32]).is_err());
    store
        .commit(None, snapshot(1, b"secret state one"), &[message()])
        .unwrap();
    drop(store);
    let backup = dir.path().join("old.sqlite");
    std::fs::copy(&path, &backup).unwrap();
    let mut store = SqliteStore::open(&path, witness.clone(), [9; 32]).unwrap();
    assert_eq!(
        store.load().unwrap().unwrap().bytes.as_slice(),
        b"secret state one"
    );
    let (cursor, messages) = store.message_page(0, 1).unwrap();
    assert_eq!(messages[0].plaintext.as_slice(), b"saved plaintext");
    let (position, by_id) = store.live_message(message().id).unwrap().unwrap();
    assert_eq!(position, cursor);
    assert_eq!(by_id.plaintext.as_slice(), b"saved plaintext");
    let archive = ReceivedMessage {
        id: [6; 32],
        era_sequence: Some(0),
        retained: true,
        historical: true,
        original_id: Some(message().id),
        ..message()
    };
    assert!(store.message_page(cursor, 1).unwrap().1.is_empty());
    store
        .commit(
            Some(1),
            snapshot(2, b"secret state two"),
            &[message(), archive],
        )
        .unwrap();
    assert_eq!(store.messages().unwrap().len(), 2);
    let (position, page) = store.message_page(cursor, 1).unwrap();
    assert!(position > cursor);
    assert_eq!(page[0].original_id, Some(message().id));
    assert_eq!(page[0].era_sequence, Some(0));
    assert!(page[0].retained);
    assert_eq!(page[0].plaintext.as_slice(), b"saved plaintext");
    assert!(store.live_message([6; 32]).unwrap().is_none());
    drop(store);
    assert!(SqliteStore::open(&backup, witness.clone(), [9; 32]).is_err());
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute(
        "UPDATE snapshots SET ciphertext=zeroblob(length(ciphertext)) WHERE revision=2",
        [],
    )
    .unwrap();
    drop(db);
    assert!(SqliteStore::open(&path, witness, [9; 32]).is_err());
    let bytes = std::fs::read(path).unwrap();
    assert!(!bytes
        .windows(b"secret state".len())
        .any(|w| w == b"secret state"));
    assert!(!bytes
        .windows(b"saved plaintext".len())
        .any(|w| w == b"saved plaintext"));
}
#[derive(Clone)]
struct FailingWitness {
    inner: MemoryWitness,
    fail: Arc<AtomicBool>,
}
impl RollbackWitness for FailingWitness {
    fn load(&self) -> Result<Option<StoreAnchor>> {
        self.inner.load()
    }
    fn compare_exchange(&mut self, expected: Option<u64>, next: StoreAnchor) -> Result<()> {
        if self.fail.load(Ordering::SeqCst) {
            Err(Error::Storage("injected witness failure".into()))
        } else {
            self.inner.compare_exchange(expected, next)
        }
    }
}
#[test]
fn crash_after_database_commit_exposes_only_anchored_snapshot_and_messages() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let witness = FailingWitness {
        inner: MemoryWitness::default(),
        fail: Arc::new(AtomicBool::new(false)),
    };
    let mut store = SqliteStore::open(&path, witness.clone(), [7; 32]).unwrap();
    store.commit(None, snapshot(1, b"old"), &[]).unwrap();
    witness.fail.store(true, Ordering::SeqCst);
    assert!(store
        .commit(Some(1), snapshot(2, b"unanchored"), &[message()])
        .is_err());
    drop(store);
    let mut store = SqliteStore::open(&path, witness.clone(), [7; 32]).unwrap();
    assert_eq!(store.load().unwrap().unwrap().bytes.as_slice(), b"old");
    assert!(store.messages().unwrap().is_empty());
    assert!(store.live_message(message().id).unwrap().is_none());
    witness.fail.store(false, Ordering::SeqCst);
    store
        .commit(Some(1), snapshot(2, b"retried"), &[message()])
        .unwrap();
    assert_eq!(store.messages().unwrap().len(), 1);
}
#[test]
fn file_witness_and_protocol_identity_survive_restart() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("witness");
    let path = dir.path().join("db");
    let witness = FileWitness::open(&keys).unwrap();
    assert!(FileWitness::open(&keys).is_err());
    let store = SqliteStore::open(&path, witness, [6; 32]).unwrap();
    let auth = TrustedAuthority::new();
    let config = GroupConfig::new(auth.public_key(), Limits::default()).unwrap();
    let client = Client::create(store, config).unwrap();
    let id = client.device_id().unwrap();
    drop(client);
    let store = SqliteStore::open(&path, FileWitness::open(&keys).unwrap(), [6; 32]).unwrap();
    assert_eq!(Client::open(store).unwrap().device_id().unwrap(), id);
}
#[test]
fn encrypted_snapshot_blocks_only_rewrite_changed_regions_and_detect_corruption() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let witness = MemoryWitness::default();
    let mut store = SqliteStore::open(&path, witness.clone(), [8; 32]).unwrap();
    let mut bytes = vec![7; 3 * 64 * 1024 + 17];
    store.commit(None, snapshot(1, &bytes), &[]).unwrap();
    assert_eq!(store.snapshot_block_usage().unwrap().0, 4);
    bytes[70_000] ^= 1;
    store.commit(Some(1), snapshot(2, &bytes), &[]).unwrap();
    assert_eq!(
        store.snapshot_block_usage().unwrap().0,
        5,
        "three unchanged blocks reused; old changed block retained only for crash selection"
    );
    assert_eq!(store.load().unwrap().unwrap().bytes.as_slice(), bytes);
    bytes[140_000] ^= 1;
    store.commit(Some(2), snapshot(3, &bytes), &[]).unwrap();
    assert_eq!(
        store.snapshot_block_usage().unwrap().0,
        5,
        "obsolete block from revision one was collected"
    );
    drop(store);
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute(
        "UPDATE snapshot_blocks SET ciphertext=zeroblob(length(ciphertext))",
        [],
    )
    .unwrap();
    drop(db);
    assert!(SqliteStore::open(&path, witness, [8; 32]).is_err());
}

#[test]
fn field_sections_reuse_unchanged_chunks_across_length_changes_and_uncertain_witnesses() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sections");
    let witness = FailingWitness {
        inner: MemoryWitness::default(),
        fail: Arc::new(AtomicBool::new(false)),
    };
    let mut store = SqliteStore::open(&path, witness.clone(), [3; 32]).unwrap();
    let layout = [4; 32];
    let a = vec![1; 150_000];
    let b = vec![2; 3];
    let c = vec![3; 100_000];
    store
        .commit_sections(
            None,
            1,
            layout,
            vec![
                Some(a.clone().into()),
                Some(b.clone().into()),
                Some(c.clone().into()),
            ],
            &[],
        )
        .unwrap();
    assert_eq!(store.section_layout().unwrap(), Some(layout));
    let first = store.snapshot_block_usage().unwrap().0;
    store
        .commit_sections(
            Some(1),
            2,
            layout,
            vec![None, Some(vec![7; 90_000].into()), None],
            &[message()],
        )
        .unwrap();
    assert_eq!(
        store.snapshot_block_usage().unwrap().0,
        first + 2,
        "only the changed field's new chunks were written"
    );
    let mut expected = a.clone();
    expected.extend(vec![7; 90_000]);
    expected.extend(&c);
    assert_eq!(store.load().unwrap().unwrap().bytes.as_slice(), expected);
    assert_eq!(store.messages().unwrap().len(), 1);
    witness.fail.store(true, Ordering::SeqCst);
    assert!(store
        .commit_sections(
            Some(2),
            3,
            layout,
            vec![None, Some(vec![8; 2].into()), None],
            &[]
        )
        .is_err());
    drop(store);
    let mut store = SqliteStore::open(&path, witness.clone(), [3; 32]).unwrap();
    assert_eq!(
        store.load().unwrap().unwrap().bytes.as_slice(),
        expected,
        "unwitnessed candidate must never be selected"
    );
    witness.fail.store(false, Ordering::SeqCst);
    assert!(
        store
            .commit_sections(Some(2), 3, [5; 32], vec![None, None, None], &[])
            .is_err(),
        "section reuse cannot cross layouts"
    );
    store
        .commit_sections(
            Some(2),
            3,
            layout,
            vec![None, Some(vec![8; 2].into()), None],
            &[],
        )
        .unwrap();
    let mut expected = a;
    expected.extend([8; 2]);
    expected.extend(c);
    assert_eq!(store.load().unwrap().unwrap().bytes.as_slice(), expected);
    drop(store);
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute(
        "UPDATE snapshot_blocks SET ciphertext=zeroblob(length(ciphertext))",
        [],
    )
    .unwrap();
    drop(db);
    assert!(SqliteStore::open(&path, witness, [3; 32]).is_err());
}

#[test]
fn changed_fields_reuse_only_identical_chunks_and_retire_superseded_chunk_keys() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("chunk-reuse");
    let witness = MemoryWitness::default();
    let mut store = SqliteStore::open(&path, witness.clone(), [7; 32]).unwrap();
    let mut data = vec![8; 3 * 64 * 1024];
    let layout = [1; 32];
    store
        .commit_sections(None, 1, layout, vec![Some(data.clone().into())], &[])
        .unwrap();
    let first = store.snapshot_block_usage().unwrap().0;
    assert_eq!(first, 3);
    data[70_000] ^= 1;
    store
        .commit_sections(Some(1), 2, layout, vec![Some(data.clone().into())], &[])
        .unwrap();
    assert_eq!(
        store.snapshot_block_usage().unwrap().0,
        4,
        "only one changed chunk is written even when the whole field was serialized"
    );
    assert_eq!(store.load().unwrap().unwrap().bytes.as_slice(), data);
    data[70_001] ^= 1;
    store
        .commit_sections(Some(2), 3, layout, vec![Some(data.clone().into())], &[])
        .unwrap();
    assert_eq!(
        store.snapshot_block_usage().unwrap().0,
        4,
        "obsolete changed chunks are reclaimed after witness selection"
    );
    drop(store);
    let store = SqliteStore::open(&path, witness, [7; 32]).unwrap();
    assert_eq!(store.load().unwrap().unwrap().bytes.as_slice(), data);
}

#[test]
fn purge_messages_preserves_monotonic_cursors_and_witness_boundaries() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("purge-test");
    let witness = MemoryWitness::default();
    let mut store = SqliteStore::open(&path, witness.clone(), [9; 32]).unwrap();

    let id1 = [0x11; 32];
    let id2 = [0x22; 32];
    let id3 = [0x33; 32];
    let sender = [0xAA; 32];
    let era = [0xBB; 32];

    let msg = |id, historical, plaintext: &'static [u8]| ReceivedMessage {
        id,
        sender,
        era,
        era_sequence: None,
        retained: false,
        historical,
        original_id: None,
        plaintext,
    };

    store
        .commit(
            None,
            Snapshot {
                revision: 1,
                bytes: vec![1, 2, 3].into(),
            },
            &[
                msg(id1, false, b"live-secret-one"),
                msg(id1, true, b"hist-secret-one"),
                msg(id2, false, b"live-secret-two"),
            ],
        )
        .unwrap();

    let (cursor1, page1) = store.message_page(0, 16).unwrap();
    assert_eq!(page1.len(), 3);
    assert_eq!(cursor1, 3);

    // Purging live id1 leaves historical id1 intact.
    assert!(store.purge_message(id1, false).unwrap());
    assert!(!store.purge_message(id1, false).unwrap());
    assert!(store.live_message(id1).unwrap().is_none());
    let (_, after_single) = store.message_page(0, 16).unwrap();
    assert_eq!(after_single.len(), 2);
    assert!(after_single.iter().any(|m| m.id == id1 && m.historical));

    // Purging through cursor1 empties all witnessed rows; inserting id3 MUST get rowid > cursor1!
    assert_eq!(store.purge_messages_through(cursor1).unwrap(), 2);
    assert!(store.message_page(0, 16).unwrap().1.is_empty());
    assert!(store.purge_messages_through(0).is_err());

    store
        .commit(
            Some(1),
            Snapshot {
                revision: 2,
                bytes: vec![4, 5, 6].into(),
            },
            &[msg(id3, false, b"after-full-purge")],
        )
        .unwrap();

    let (cursor2, page2) = store.message_page(cursor1, 16).unwrap();
    assert_eq!(page2.len(), 1, "monotonic cursor must never skip newly arrived messages after full purge");
    assert_eq!(page2[0].id, id3);
    assert!(cursor2 > cursor1, "cursor2={cursor2} must exceed cursor1={cursor1}");

    // Snapshot & witness remain completely intact across reopen.
    drop(store);
    let reopened = SqliteStore::open(&path, witness, [9; 32]).unwrap();
    assert_eq!(reopened.load().unwrap().unwrap().revision, 2);
    assert_eq!(reopened.message_page(0, 16).unwrap().1.len(), 1);
}
