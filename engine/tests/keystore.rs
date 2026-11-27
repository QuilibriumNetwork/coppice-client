use coppice::*;
#[test]
fn key_store_versions_prevent_stale_replacements_and_share_across_handles() {
    let mut keys = MemoryKeyStore::default();
    let mut other = keys.clone();
    assert!(keys
        .compare_exchange("device/messages", None, b"first")
        .unwrap());
    assert!(!other
        .compare_exchange("device/messages", None, b"overwrite")
        .unwrap());
    let old = keys.read("device/messages").unwrap().unwrap();
    assert!(other
        .compare_exchange("device/messages", Some(old.version), b"second")
        .unwrap());
    assert!(!keys
        .compare_exchange("device/messages", Some(old.version), b"stale")
        .unwrap());
    assert_eq!(
        keys.read("device/messages")
            .unwrap()
            .unwrap()
            .secret
            .as_slice(),
        b"second"
    );
}
#[cfg(feature = "sqlite")]
#[test]
fn encrypted_store_manages_both_keys_and_survives_restart_with_a_shared_provider() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("device.sqlite");
    let keys = MemoryKeyStore::default();
    let store = SqliteStore::open_with_key_store(&path, keys.clone(), "device-1").unwrap();
    let auth = TrustedAuthority::new();
    let config = GroupConfig::new(auth.public_key(), Limits::default()).unwrap();
    let client = Client::create(store, config).unwrap();
    let id = client.device_id().unwrap();
    drop(client);
    let store = SqliteStore::open_with_key_store(&path, keys, "device-1").unwrap();
    assert_eq!(Client::open(store).unwrap().device_id().unwrap(), id);
    assert!(
        SqliteStore::open_with_key_store(&path, MemoryKeyStore::default(), "device-1").is_err()
    );
}
