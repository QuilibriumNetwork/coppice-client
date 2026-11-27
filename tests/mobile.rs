use coppice_client::{mobile::*, *};
use std::{cell::Cell, ffi::c_void, rc::Rc};

struct Context {
    keys: MemoryKeyStore,
    mode: Rc<Cell<u8>>,
    drops: Rc<Cell<u32>>,
}
unsafe fn key<'a>(p: *const u8, len: usize) -> &'a str {
    std::str::from_utf8(std::slice::from_raw_parts(p, len)).unwrap()
}
unsafe extern "C" fn read(
    ctx: *mut c_void,
    p: *const u8,
    n: usize,
    out: *mut u8,
    cap: usize,
    len: *mut usize,
) -> i32 {
    let ctx = &*(ctx as *const Context);
    match ctx.mode.get() {
        1 => return -1,
        2 => {
            *len = cap + 1;
            return 1;
        }
        3 => {
            *len = 31;
            return 1;
        }
        4 => {
            *len = 1;
            return 0;
        }
        _ => {}
    }
    match ctx.keys.read(key(p, n)) {
        Ok(Some(value)) => {
            let total = 32 + value.secret.len();
            if total > cap {
                return -1;
            }
            std::ptr::copy_nonoverlapping(value.version.as_ptr(), out, 32);
            std::ptr::copy_nonoverlapping(value.secret.as_ptr(), out.add(32), value.secret.len());
            *len = total;
            1
        }
        Ok(None) => {
            *len = 0;
            0
        }
        Err(_) => -1,
    }
}
unsafe extern "C" fn exchange(
    ctx: *mut c_void,
    p: *const u8,
    n: usize,
    expected: *const u8,
    next: *const u8,
    len: usize,
) -> i32 {
    let ctx = &mut *(ctx as *mut Context);
    if ctx.mode.get() == 1 {
        return -1;
    }
    let expected = if expected.is_null() {
        None
    } else {
        Some(std::slice::from_raw_parts(expected, 32).try_into().unwrap())
    };
    match ctx
        .keys
        .compare_exchange(key(p, n), expected, std::slice::from_raw_parts(next, len))
    {
        Ok(true) if ctx.mode.get() == 5 => -1, // Durable update, lost callback response.
        Ok(value) => i32::from(value),
        Err(_) => -1,
    }
}
unsafe extern "C" fn delete(ctx: *mut c_void, p: *const u8, n: usize, expected: *const u8) -> i32 {
    let ctx = &mut *(ctx as *mut Context);
    if ctx.mode.get() == 1 {
        return -1;
    }
    match ctx.keys.delete(
        key(p, n),
        std::slice::from_raw_parts(expected, 32).try_into().unwrap(),
    ) {
        Ok(value) => i32::from(value),
        Err(_) => -1,
    }
}
unsafe extern "C" fn release(ctx: *mut c_void) {
    let ctx = Box::from_raw(ctx as *mut Context);
    ctx.drops.set(ctx.drops.get() + 1);
}
fn adapter(keys: MemoryKeyStore, mode: Rc<Cell<u8>>, drops: Rc<Cell<u32>>) -> MobileKeyStore {
    unsafe {
        MobileKeyStore::from_callbacks(KeyStoreCallbacks {
            context: Box::into_raw(Box::new(Context { keys, mode, drops })).cast(),
            read,
            compare_exchange: exchange,
            delete,
            release,
        })
    }
}
#[test]
fn callback_contract_preserves_versions_and_reports_uncertain_mutations() {
    let mode = Rc::new(Cell::new(0));
    let drops = Rc::new(Cell::new(0));
    let mut keys = adapter(MemoryKeyStore::default(), mode.clone(), drops.clone());
    let name = "app/🔐/witness";
    assert!(keys.read(name).unwrap().is_none());
    assert!(keys.compare_exchange(name, None, b"first").unwrap());
    let first = keys.read(name).unwrap().unwrap();
    assert!(!keys.compare_exchange(name, None, b"wrong").unwrap());
    mode.set(5);
    assert!(keys
        .compare_exchange(name, Some(first.version), b"second")
        .is_err());
    mode.set(0);
    let second = keys.read(name).unwrap().unwrap();
    assert_eq!(second.secret.as_slice(), b"second");
    assert!(!keys.delete(name, first.version).unwrap());
    assert!(keys.delete(name, second.version).unwrap());
    assert!(keys.read(name).unwrap().is_none());
    // Empty values are valid and distinguishable from absence.
    assert!(keys.compare_exchange(name, None, b"").unwrap());
    assert!(keys.read(name).unwrap().unwrap().secret.is_empty());
    drop(keys);
    assert_eq!(drops.get(), 1);
}
#[test]
fn callback_errors_and_invalid_lengths_fail_closed() {
    let mode = Rc::new(Cell::new(0));
    let mut keys = adapter(MemoryKeyStore::default(), mode.clone(), Rc::default());
    for invalid in ["", "bad\0name"] {
        assert!(keys.read(invalid).is_err());
    }
    assert!(keys.read(&"x".repeat(1025)).is_err());
    assert!(keys.compare_exchange("name", None, &vec![0; 4097]).is_err());
    for m in 1..=4 {
        mode.set(m);
        assert!(keys.read("name").is_err());
    }
    mode.set(1);
    assert!(keys.compare_exchange("name", None, b"secret").is_err());
    assert!(keys.delete("name", [0; 32]).is_err());
}
#[test]
fn sqlite_uses_mobile_callbacks_across_restart_and_rejects_restored_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let backup = dir.path().join("old.db");
    let backend = MemoryKeyStore::default();
    let mode = Rc::new(Cell::new(0));
    let drops = Rc::new(Cell::new(0));
    let open = || {
        SqliteStore::open_with_key_store(
            &path,
            adapter(backend.clone(), mode.clone(), drops.clone()),
            "test/device/group",
        )
    };
    let mut store = open().unwrap();
    let snapshot = |revision, value: &[u8]| Snapshot {
        revision,
        bytes: value.to_vec().into(),
    };
    store.commit(None, snapshot(1, b"old"), &[]).unwrap();
    drop(store);
    std::fs::copy(&path, &backup).unwrap();
    let mut store = open().unwrap();
    // Simulate provider committing the new witness, then losing the return value.
    mode.set(5);
    assert!(store.commit(Some(1), snapshot(2, b"new"), &[]).is_err());
    drop(store);
    mode.set(0);
    let store = open().unwrap();
    assert_eq!(store.load().unwrap().unwrap().revision, 2);
    assert_eq!(store.load().unwrap().unwrap().bytes.as_slice(), b"new");
    drop(store);
    assert!(SqliteStore::open_with_key_store(
        &backup,
        adapter(backend, mode, drops.clone()),
        "test/device/group"
    )
    .is_err());
    assert_eq!(drops.get(), 4);
    assert!(SqliteStore::open_with_key_store(
        &path,
        adapter(MemoryKeyStore::default(), Rc::default(), Rc::default()),
        "test/device/group"
    )
    .is_err());
}
