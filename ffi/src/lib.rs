//! Application-independent native Coppice endpoints. See `include/coppice_mobile.h`.
//! Protocol state stays behind serialized handles and protected storage. The host
//! supplies bounded byte transport and the existing independent key-store callbacks.
mod account;
mod archive;
mod attachments;
mod bootstrap;
#[cfg(all(feature = "desktop-host", any(target_os = "macos", test)))]
pub mod desktop;
mod endpoint;
mod endpoint_pins;
mod host;
mod identity;
mod owner;
mod owner_approvals;
mod owner_enrollment;
mod platform;
mod records;
mod storage;
mod wire;
mod worker;

pub use coppice_client::mobile::KeyStoreCallbacks;
pub use host::TransportCallbacks;
pub use owner::ApprovalCallbacks;
use std::{
    collections::BTreeMap,
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
};
use worker::{Failure, Worker};
use zeroize::{Zeroize, Zeroizing};

/// Rust-owned response. Free exactly once with `coppice_mobile_free`.
#[repr(C)]
pub struct Response {
    /// 0 success; 1 operation/input error; 2 closed; 3 busy; 4 failed worker; 5 reentry.
    pub status: i32,
    /// UTF-8 JSON, or a sealed binary response for a successful owner RPC.
    pub data: *mut u8,
    /// Exact allocated byte count; no terminator is included.
    pub length: usize,
}
impl Response {
    fn new(status: i32, bytes: Zeroizing<Vec<u8>>) -> Self {
        let owned = bytes.to_vec().into_boxed_slice();
        let length = owned.len();
        let data = Box::into_raw(owned) as *mut u8;
        Self {
            status,
            data,
            length,
        }
    }
    fn failure(f: Failure) -> Self {
        Self::new(
            f.status(),
            Zeroizing::new(format!("{{\"error\":\"{}\"}}", f.name()).into_bytes()),
        )
    }
}
static NEXT: AtomicU64 = AtomicU64::new(1);
static HANDLES: OnceLock<Mutex<BTreeMap<u64, Arc<Worker>>>> = OnceLock::new();
fn handles() -> &'static Mutex<BTreeMap<u64, Arc<Worker>>> {
    HANDLES.get_or_init(Mutex::default)
}
fn local_owner(id: u64) -> coppice_client::Result<Arc<Worker>> {
    handles()
        .lock()
        .map_err(|_| coppice_client::Error::State)?
        .get(&id)
        .filter(|w| w.is_owner())
        .cloned()
        .ok_or(coppice_client::Error::Unauthorized)
}
fn boundary(f: impl FnOnce() -> std::result::Result<Response, Failure>) -> Response {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => Response::failure(e),
        Err(_) => Response::failure(Failure::Failed),
    }
}
unsafe fn input(
    data: *const u8,
    length: usize,
) -> std::result::Result<Zeroizing<Vec<u8>>, Failure> {
    if data.is_null() || length == 0 || length > wire::MAX_INPUT {
        return Err(Failure::Invalid);
    }
    // SAFETY: valid readable input pointer/length is part of the foreign-call contract.
    Ok(Zeroizing::new(
        unsafe { std::slice::from_raw_parts(data, length) }.to_vec(),
    ))
}
/// Adopt both callback contexts and open one endpoint on a private serialized worker.
/// A failed valid call also releases both contexts. Output handle is zero on failure.
///
/// # Safety
/// All pointers must be valid for their stated objects/ranges. Callback tables must
/// contain valid functions, never unwind, and support ownership transfer to a worker.
/// Release must work on any thread. Host callbacks must not reenter any engine API,
/// directly or indirectly, and must enforce finite I/O deadlines. Call off the UI thread.
/// Null tables/output pointers are rejected without adopting either context.
#[no_mangle]
pub unsafe extern "C" fn coppice_mobile_open(
    data: *const u8,
    length: usize,
    keys: *const KeyStoreCallbacks,
    transport: *const TransportCallbacks,
    out_handle: *mut u64,
) -> Response {
    boundary(|| {
        if keys.is_null() || transport.is_null() || out_handle.is_null() {
            return Err(Failure::Invalid);
        }
        unsafe {
            out_handle.write(0);
        }
        // SAFETY: caller relinquishes these table contexts exactly once. The table
        // memory itself remains borrowed and must not be reused to open another handle.
        let keys = unsafe { host::KeysTransfer::new(keys.read()) };
        let transport = unsafe { host::TransportTransfer::new(transport.read()) };
        let bytes = unsafe { input(data, length) }?;
        let (worker, (status, bytes)) = Worker::open(bytes, keys, transport)?;
        register(worker, status, bytes, out_handle)
    })
}
fn register(
    worker: Worker,
    status: i32,
    bytes: Zeroizing<Vec<u8>>,
    out_handle: *mut u64,
) -> std::result::Result<Response, Failure> {
    if status != 0 {
        return Ok(Response::new(status, bytes));
    }
    let id = NEXT
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
            n.checked_add(1).filter(|v| *v <= i64::MAX as u64)
        })
        .map_err(|_| Failure::Busy)?;
    handles()
        .lock()
        .map_err(|_| Failure::Failed)?
        .insert(id, Arc::new(worker));
    // SAFETY: every caller validated the borrowed output pointer under the ABI contract.
    unsafe { out_handle.write(id) };
    Ok(Response::new(status, bytes))
}
/// Open one independently protected member-held owner, with no automatic approvals.
/// Both contexts are consumed on every call with nonnull tables/output pointer.
/// Use the common call/close/free functions with this handle.
///
/// # Safety
/// Pointers/callbacks and ownership obey the same contract as `coppice_mobile_open`.
/// Approval callbacks must finish promptly, must not reenter the SDK, and must
/// independently authorize the complete decision, not just recognize a signing key.
#[no_mangle]
pub unsafe extern "C" fn coppice_mobile_owner_open(
    data: *const u8,
    length: usize,
    keys: *const KeyStoreCallbacks,
    approval: *const ApprovalCallbacks,
    out_handle: *mut u64,
) -> Response {
    boundary(|| {
        if keys.is_null() || approval.is_null() || out_handle.is_null() {
            return Err(Failure::Invalid);
        }
        unsafe { out_handle.write(0) };
        let keys = unsafe { host::KeysTransfer::new(keys.read()) };
        let approval = unsafe { owner::ApprovalTransfer::new(approval.read()) };
        let bytes = unsafe { input(data, length) }?;
        let (worker, (status, bytes)) = Worker::open_owner(bytes, keys, approval)?;
        register(worker, status, bytes, out_handle)
    })
}
/// Open a protected recipient setup request. No membership or live keys are imported.
/// The key context is consumed on every call with nonnull table/output pointer.
///
/// # Safety
/// Pointers, callbacks and ownership obey the `coppice_mobile_open` contract.
/// Independently authenticate the expected group and owner anchor before creation.
#[no_mangle]
pub unsafe extern "C" fn coppice_mobile_bootstrap_open(
    data: *const u8,
    length: usize,
    keys: *const KeyStoreCallbacks,
    out_handle: *mut u64,
) -> Response {
    boundary(|| {
        if keys.is_null() || out_handle.is_null() {
            return Err(Failure::Invalid);
        }
        unsafe { out_handle.write(0) };
        let keys = unsafe { host::KeysTransfer::new(keys.read()) };
        let bytes = unsafe { input(data, length) }?;
        let (worker, (status, bytes)) = Worker::open_bootstrap(bytes, keys)?;
        register(worker, status, bytes, out_handle)
    })
}
/// Open a protected application-device account. Private credentials never appear
/// in command replies. The one key context is consumed under the open contract.
///
/// # Safety
/// Pointers/callbacks and ownership obey `coppice_mobile_open`. Seeds are trusted
/// 64-byte BIP39 derivation output, never a group or owner recovery mechanism.
#[no_mangle]
pub unsafe extern "C" fn coppice_mobile_account_open(
    data: *const u8,
    length: usize,
    keys: *const KeyStoreCallbacks,
    out_handle: *mut u64,
) -> Response {
    boundary(|| {
        if keys.is_null() || out_handle.is_null() {
            return Err(Failure::Invalid);
        }
        unsafe { out_handle.write(0) };
        let keys = unsafe { host::KeysTransfer::new(keys.read()) };
        let bytes = unsafe { input(data, length) }?;
        let (worker, (status, bytes)) = Worker::open_account(bytes, keys)?;
        register(worker, status, bytes, out_handle)
    })
}
/// Stateless seed-derived public identity and verification. Returns no private key.
/// Proof verification does not consume a nonce or establish discovery freshness.
///
/// # Safety
/// Input must be readable for its length. Call off the UI thread, never from a
/// host callback, and erase caller-owned seed/body copies after use.
#[no_mangle]
pub unsafe extern "C" fn coppice_mobile_identity(data: *const u8, length: usize) -> Response {
    boundary(|| {
        if worker::reentrant() {
            return Err(Failure::Reentrant);
        }
        let bytes = unsafe { input(data, length) }?;
        let result = serde_json::from_slice(&bytes)
            .map_err(|_| coppice_client::Error::Malformed)
            .and_then(identity::execute);
        let (status, bytes) = worker::answer(result);
        Ok(Response::new(status, bytes))
    })
}
/// Open witnessed opaque application records, independently scoped from live
/// protocol endpoints. The key context is consumed under the open contract.
///
/// # Safety
/// Pointers/callbacks and ownership obey `coppice_mobile_open`. The expected
/// context must come from independent device-local configuration, never a backup.
#[no_mangle]
pub unsafe extern "C" fn coppice_mobile_records_open(
    data: *const u8,
    length: usize,
    keys: *const KeyStoreCallbacks,
    out_handle: *mut u64,
) -> Response {
    boundary(|| {
        if keys.is_null() || out_handle.is_null() {
            return Err(Failure::Invalid);
        }
        unsafe { out_handle.write(0) };
        let keys = unsafe { host::KeysTransfer::new(keys.read()) };
        let bytes = unsafe { input(data, length) }?;
        let (worker, (status, bytes)) = Worker::open_records(bytes, keys)?;
        register(worker, status, bytes, out_handle)
    })
}
/// Execute one bounded operation. The same immutable sequence/body must be retried
/// after any ambiguous send result; the engine never exposes a non-idempotent send.
///
/// # Safety
/// `data` must be readable for `length` bytes. No callbacks may reenter this API.
#[no_mangle]
pub unsafe extern "C" fn coppice_mobile_call(
    handle: u64,
    data: *const u8,
    length: usize,
) -> Response {
    boundary(|| {
        if worker::reentrant() {
            return Err(Failure::Reentrant);
        }
        let endpoint = handles()
            .lock()
            .map_err(|_| Failure::Failed)?
            .get(&handle)
            .cloned()
            .ok_or(Failure::Closed)?;
        let bytes = unsafe { input(data, length) }?;
        let (status, bytes) = endpoint.call(bytes)?;
        Ok(Response::new(status, bytes))
    })
}
/// Process one untrusted sealed binary frame on a member-held owner. This entry
/// point never dispatches the local command language or an approval decision.
///
/// # Safety
/// The input must be readable for its length. No host callback may reenter the API.
#[no_mangle]
pub unsafe extern "C" fn coppice_mobile_owner_rpc(
    handle: u64,
    data: *const u8,
    length: usize,
) -> Response {
    boundary(|| {
        if worker::reentrant() {
            return Err(Failure::Reentrant);
        }
        if data.is_null() || length == 0 || length > wire::MAX_OUTPUT {
            return Err(Failure::Invalid);
        }
        let owner = handles()
            .lock()
            .map_err(|_| Failure::Failed)?
            .get(&handle)
            .cloned()
            .ok_or(Failure::Closed)?;
        let bytes = unsafe { std::slice::from_raw_parts(data, length) };
        let result = owner.owner_rpc(bytes).map_err(|_| Failure::Invalid)?;
        if result.is_empty() || result.len() > wire::MAX_OUTPUT {
            return Err(Failure::Invalid);
        }
        Ok(Response::new(0, result))
    })
}
/// Sign an exact application request body without hexadecimal JSON expansion.
/// Metadata is JSON {statement, method, target, timestamp}, at most 4 MiB. The
/// separate body may contain any bytes, including zero bytes, up to 8 MiB.
/// Only account handles are accepted, on the same serialized worker as `call`.
///
/// # Safety
/// Metadata must be readable for its length. Body must be readable for its length
/// and may be null only when empty. Inputs are borrowed for this call; erase host
/// copies after use. No callbacks may reenter this API.
#[no_mangle]
pub unsafe extern "C" fn coppice_mobile_account_request(
    handle: u64,
    metadata: *const u8,
    metadata_length: usize,
    body: *const u8,
    body_length: usize,
) -> Response {
    boundary(|| {
        if worker::reentrant() {
            return Err(Failure::Reentrant);
        }
        if body_length > coppice_client::identity::MAX_REQUEST_BYTES
            || (body.is_null() && body_length != 0)
        {
            return Err(Failure::Invalid);
        }
        let account = handles()
            .lock()
            .map_err(|_| Failure::Failed)?
            .get(&handle)
            .cloned()
            .ok_or(Failure::Closed)?;
        let metadata = unsafe { input(metadata, metadata_length) }?;
        let body = if body_length == 0 {
            Zeroizing::new(Vec::new())
        } else {
            // SAFETY: nonnull readable range is the caller's contract, as above.
            Zeroizing::new(unsafe { std::slice::from_raw_parts(body, body_length) }.to_vec())
        };
        let (status, bytes) = account.account_request(metadata, body)?;
        Ok(Response::new(status, bytes))
    })
}
/// Close the handle, drain accepted work, release keys/callbacks, and wait for exit.
/// The handle is permanently invalidated before waiting. Call off the UI thread.
#[no_mangle]
pub extern "C" fn coppice_mobile_close(handle: u64) -> Response {
    boundary(|| {
        if worker::reentrant() {
            return Err(Failure::Reentrant);
        }
        let endpoint = handles()
            .lock()
            .map_err(|_| Failure::Failed)?
            .remove(&handle)
            .ok_or(Failure::Closed)?;
        endpoint.close()?;
        Ok(Response::new(0, Zeroizing::new(br#"{"ok":{}}"#.to_vec())))
    })
}
/// Erase and free a response's owned buffer, including private setup/plaintext bytes.
///
/// # Safety
/// Pass the exact pointer and length of a returned buffer, once only. A null/zero
/// pair is also accepted. The host must erase its own copies when no longer needed.
#[no_mangle]
pub unsafe extern "C" fn coppice_mobile_free(data: *mut u8, length: usize) {
    if data.is_null() {
        return;
    }
    let mut bytes = unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(data, length)) };
    bytes.zeroize();
}
