use coppice_client::{records::*, *};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

#[derive(Clone, Default)]
struct Shared(Arc<Mutex<MemoryStore>>);
impl Store for Shared {
    fn load(&self) -> Result<Option<Snapshot>> {
        self.0.lock().unwrap().load()
    }
    fn commit(
        &mut self,
        expected: Option<u64>,
        next: Snapshot,
        messages: &[ReceivedMessage<'_>],
    ) -> Result<()> {
        self.0.lock().unwrap().commit(expected, next, messages)
    }
}
fn put(key: &str, value: &[u8]) -> Change {
    Change {
        key: key.into(),
        value: Some(Zeroizing::new(value.to_vec())),
    }
}
#[test]
fn atomic_records_pin_context_revision_and_page_snapshot() {
    let store = Shared::default();
    let mut records = Records::create(store.clone(), [1; 32]).unwrap();
    assert_eq!(records.status().unwrap(), (1, 0));
    assert!(Records::create(store.clone(), [1; 32]).is_err());
    assert!(Records::open(store.clone(), [2; 32]).is_err());
    assert_eq!(
        records
            .apply(
                1,
                vec![
                    put("send/1", b"original body"),
                    put("sequence", b"1"),
                    put("send/2", b"")
                ]
            )
            .unwrap(),
        2
    );
    assert_eq!(
        records.read("send/1").unwrap().1.unwrap().as_slice(),
        b"original body"
    );
    assert_eq!(records.read("send/2").unwrap().1.unwrap().len(), 0);
    assert!(records.apply(1, vec![put("sequence", b"reset")]).is_err());
    assert!(records
        .apply(
            2,
            vec![put("send/1", b"changed"), put("send/1", b"duplicate")]
        )
        .is_err());
    assert!(records
        .apply(
            2,
            vec![put("send/1", b"changed"), put("bad key", b"invalid")]
        )
        .is_err());
    assert_eq!(records.status().unwrap(), (2, 3));
    let page = records.scan("send/", None, None, 1).unwrap();
    assert_eq!(page.records.len(), 1);
    assert_eq!(page.next.as_deref(), Some("send/1"));
    assert!(records
        .scan("send/", page.next.as_deref(), None, 1)
        .is_err());
    let next = records
        .scan("send/", page.next.as_deref(), Some(page.revision), 1)
        .unwrap();
    assert_eq!(next.records[0].key, "send/2");
    assert!(next.next.is_none());
    records
        .apply(
            2,
            vec![Change {
                key: "send/2".into(),
                value: None,
            }],
        )
        .unwrap();
    assert!(records
        .scan("send/", page.next.as_deref(), Some(page.revision), 1)
        .is_err());
    drop(records);
    let records = Records::open(store, [1; 32]).unwrap();
    assert_eq!(records.status().unwrap(), (3, 2));
    assert!(records.read("send/2").unwrap().1.is_none());
    assert_eq!(format!("{records:?}"), "Records([redacted])");
}
#[test]
fn coordination_limits_refuse_whole_transactions_without_eviction() {
    let mut records = Records::create(MemoryStore::default(), [3; 32]).unwrap();
    assert!(records
        .apply(1, vec![put("large", &vec![0; MAX_VALUE + 1])])
        .is_err());
    assert!(records
        .apply(1, (0..129).map(|i| put(&format!("r/{i}"), b"a")).collect())
        .is_err());
    let value = vec![7; MAX_VALUE];
    records
        .apply(
            1,
            (0..15).map(|i| put(&format!("r/{i:02}"), &value)).collect(),
        )
        .unwrap();
    let page = records.scan("r/", None, None, 128).unwrap();
    assert_eq!(page.records.len(), 2);
    assert_eq!(page.next.as_deref(), Some("r/01"));
    assert!(records.apply(2, vec![put("overflow", &value)]).is_err());
    assert_eq!(records.status().unwrap(), (2, 15));
    let mut records = Records::create(MemoryStore::default(), [4; 32]).unwrap();
    for batch in 0..32 {
        records
            .apply(
                batch + 1,
                (0..128)
                    .map(|i| put(&format!("r/{}", batch * 128 + i), b""))
                    .collect(),
            )
            .unwrap();
    }
    assert!(records.apply(33, vec![put("overflow", b"")]).is_err());
    assert_eq!(records.status().unwrap(), (33, MAX_RECORDS));
}
#[test]
fn malformed_or_missing_snapshot_is_never_reinitialized() {
    let store = Shared::default();
    assert!(Records::open(store.clone(), [1; 32]).is_err());
    let _ = Records::create(store.clone(), [1; 32]).unwrap();
    let saved = store.load().unwrap().unwrap().bytes;
    for bytes in [
        saved[..saved.len() - 1].to_vec(),
        [saved.as_slice(), &[0]].concat(),
        vec![0; 64],
    ] {
        let mut corrupt = MemoryStore::default();
        corrupt
            .commit(
                None,
                Snapshot {
                    revision: 1,
                    bytes: bytes.into(),
                },
                &[],
            )
            .unwrap();
        assert!(Records::open(corrupt, [1; 32]).is_err());
    }
    assert!(Records::create(MemoryStore::default(), [0; 32]).is_err());
}
#[test]
#[cfg(feature = "sqlite")]
fn sqlite_records_survive_restart_and_refuse_stale_database_and_missing_keys() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("records.sqlite");
    let keys = MemoryKeyStore::default();
    let open = || SqliteStore::open_with_key_store(&path, keys.clone(), "application");
    let mut records = Records::create(open().unwrap(), [5; 32]).unwrap();
    records
        .apply(
            1,
            vec![put("send/1", b"private exact draft"), put("sequence", b"1")],
        )
        .unwrap();
    drop(records);
    let old = std::fs::read(&path).unwrap();
    assert!(!old.windows(19).any(|w| w == b"private exact draft"));
    let mut records = Records::open(open().unwrap(), [5; 32]).unwrap();
    assert_eq!(
        records.read("sequence").unwrap().1.unwrap().as_slice(),
        b"1"
    );
    records
        .apply(
            2,
            vec![put("send/2", b"another draft"), put("sequence", b"2")],
        )
        .unwrap();
    drop(records);
    let current = std::fs::read(&path).unwrap();
    std::fs::write(&path, &old).unwrap();
    assert!(open().is_err());
    std::fs::write(&path, &current).unwrap();
    let records = Records::open(open().unwrap(), [5; 32]).unwrap();
    let anchor = keys.read("application/anchor").unwrap().unwrap();
    keys.clone()
        .delete("application/anchor", anchor.version)
        .unwrap();
    assert!(records.read("sequence").is_err());
    drop(records);
    assert!(open().is_err());
}
