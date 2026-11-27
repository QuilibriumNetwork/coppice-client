//! WebAssembly imports from the JavaScript host and the C symbols the SDK links against.
//!
//! Every import is synchronous. A dedicated browser worker implements them with
//! `FileSystemSyncAccessHandle` files, synchronous `XMLHttpRequest` and
//! `crypto.getRandomValues`; Node implements them with synchronous files and an
//! `Atomics.wait` network bridge. Any failure is reported, never replaced by a fallback.
use crate::dispatch::Services;
use coppice_client::Id;
use std::{ffi::c_void, path::Path};
use zeroize::Zeroizing;

#[link(wasm_import_module = "coppice_host")]
extern "C" {
    /// Fill the buffer from the platform CSPRNG. 0 on success.
    fn random(buffer: *mut u8, len: usize) -> i32;
    /// Milliseconds since the Unix epoch from the host wall clock, or a negative value.
    fn now(milliseconds: *mut f64) -> i32;
    /// Open a named private file. Flags: 1 create, 2 exclusive create, 4 read-only.
    /// Returns a positive id, 0 when absent, -2 when already open, -1 on error.
    fn file_open(path: *const u8, len: usize, flags: u32) -> i32;
    fn file_close(file: i32) -> i32;
    /// Bytes read (short at end of file), or -1.
    fn file_read(file: i32, buffer: *mut u8, len: usize, offset: f64) -> i32;
    /// 0 when every byte was written, or -1.
    fn file_write(file: i32, buffer: *const u8, len: usize, offset: f64) -> i32;
    fn file_truncate(file: i32, size: f64) -> i32;
    /// Durably persist prior writes. 0 on success.
    fn file_sync(file: i32) -> i32;
    /// The logical length, or a negative value.
    fn file_size(file: i32) -> f64;
    /// 0 when deleted or already absent, -1 on error (including a file still open).
    fn file_delete(path: *const u8, len: usize) -> i32;
    /// 0 absent, 1 regular file with its length written, -1 on error.
    fn file_stat(path: *const u8, len: usize, size: *mut f64) -> i32;
    /// A positive token for an exclusive lease, 0 when held elsewhere, -1 on error.
    fn lease_acquire(path: *const u8, len: usize) -> i32;
    fn lease_release(token: i32);
    /// Exchange one frame. 1 with the reply length written, any other value on failure.
    fn exchange(
        kind: u32,
        route: *const u8,
        body: *const u8,
        len: usize,
        output: *mut u8,
        capacity: usize,
        written: *mut usize,
    ) -> i32;
    /// One owner proposal as UTF-8 JSON. 1 approve, 0 deny, any other value unavailable.
    fn authorize(proposal: *const u8, len: usize) -> i32;
}

pub fn fill_random(buffer: &mut [u8]) -> bool {
    // SAFETY: the buffer is writable for its length.
    buffer.is_empty() || unsafe { random(buffer.as_mut_ptr(), buffer.len()) } == 0
}

pub fn unix_millis() -> Option<u64> {
    let mut milliseconds = 0.0;
    // SAFETY: the output is a writable f64.
    if unsafe { now(&mut milliseconds) } != 0
        || !milliseconds.is_finite()
        || !(0.0..9_007_199_254_740_992.0).contains(&milliseconds)
    {
        return None;
    }
    Some(milliseconds as u64)
}

fn path_bytes(path: &[u8]) -> Option<(*const u8, usize)> {
    (!path.is_empty() && path.len() <= 1024).then_some((path.as_ptr(), path.len()))
}

/// -1 error, 0 absent, 1 regular file with its length.
pub fn stat(path: &[u8]) -> (i32, u64) {
    let Some((name, len)) = path_bytes(path) else {
        return (-1, 0);
    };
    let mut size = 0.0;
    // SAFETY: the name is readable for its length and the size is writable.
    match unsafe { file_stat(name, len, &mut size) } {
        0 => (0, 0),
        1 if size.is_finite() && size >= 0.0 => (1, size as u64),
        _ => (-1, 0),
    }
}

pub mod files {
    use super::path_bytes;
    pub fn open(path: &[u8], flags: u32) -> i32 {
        let Some((name, len)) = path_bytes(path) else {
            return -1;
        };
        // SAFETY: the name is readable for its length.
        unsafe { super::file_open(name, len, flags) }
    }
    pub fn close(file: i32) -> bool {
        // SAFETY: a scalar call.
        unsafe { super::file_close(file) == 0 }
    }
    pub fn read(file: i32, buffer: &mut [u8], offset: u64) -> Option<usize> {
        // SAFETY: the buffer is writable for its length.
        let n = unsafe { super::file_read(file, buffer.as_mut_ptr(), buffer.len(), offset as f64) };
        usize::try_from(n).ok().filter(|n| *n <= buffer.len())
    }
    pub fn write(file: i32, buffer: &[u8], offset: u64) -> bool {
        // SAFETY: the buffer is readable for its length.
        unsafe { super::file_write(file, buffer.as_ptr(), buffer.len(), offset as f64) == 0 }
    }
    pub fn truncate(file: i32, size: u64) -> bool {
        // SAFETY: a scalar call.
        unsafe { super::file_truncate(file, size as f64) == 0 }
    }
    pub fn sync(file: i32) -> bool {
        // SAFETY: a scalar call.
        unsafe { super::file_sync(file) == 0 }
    }
    pub fn size(file: i32) -> Option<u64> {
        // SAFETY: a scalar call.
        let size = unsafe { super::file_size(file) };
        (size.is_finite() && size >= 0.0).then_some(size as u64)
    }
    pub fn delete(path: &[u8]) -> bool {
        let Some((name, len)) = path_bytes(path) else {
            return false;
        };
        // SAFETY: the name is readable for its length.
        unsafe { super::file_delete(name, len) == 0 }
    }
}

// The C symbols declared by the SDK and engine for wasm32 (see ffi/src/platform.rs and the
// engine's SQLite store). Paths are UTF-8 names in the host's private storage.

#[no_mangle]
pub unsafe extern "C" fn coppice_wasm_stat(path: *const u8, len: usize, size: *mut u64) -> i32 {
    // SAFETY: the SDK passes a readable path and a writable size.
    let (kind, length) = stat(unsafe { std::slice::from_raw_parts(path, len) });
    if kind == 1 {
        unsafe { *size = length };
    }
    kind
}

#[no_mangle]
pub unsafe extern "C" fn coppice_wasm_lease_acquire(
    path: *const u8,
    len: usize,
    token: *mut u64,
) -> i32 {
    let Some((name, len)) = path_bytes(unsafe { std::slice::from_raw_parts(path, len) }) else {
        return -1;
    };
    // SAFETY: the name is readable for its length.
    match unsafe { lease_acquire(name, len) } {
        value if value > 0 => {
            unsafe { *token = value as u64 };
            1
        }
        0 => 0,
        _ => -1,
    }
}

#[no_mangle]
pub extern "C" fn coppice_wasm_lease_release(token: u64) {
    if let Ok(token) = i32::try_from(token) {
        // SAFETY: a scalar call.
        unsafe { lease_release(token) }
    }
}

#[no_mangle]
pub unsafe extern "C" fn coppice_wasm_unix_time(milliseconds: *mut u64) -> i32 {
    match unix_millis() {
        Some(value) => {
            unsafe { *milliseconds = value };
            1
        }
        None => -1,
    }
}

// SQLite's link-time host services (sqlite-wasm-rs). Its VFS randomness and the engine's
// randomness come from the same platform CSPRNG; failure aborts rather than degrading.

#[no_mangle]
pub extern "C" fn rust_sqlite_wasm_host_sleep(_seconds: u64, _nanoseconds: u32) {
    // There is no contention to wait for: each file has exactly one connection.
}

#[no_mangle]
pub unsafe extern "C" fn rust_sqlite_wasm_host_random(buffer: *mut u8, len: usize) -> usize {
    let target = unsafe { std::slice::from_raw_parts_mut(buffer, len) };
    if fill_random(target) {
        len
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn rust_sqlite_wasm_host_epoch_timestamp_in_ms(out: *mut i64) -> i32 {
    match unix_millis() {
        Some(value) => {
            unsafe { *out = value as i64 };
            0
        }
        None => 2,
    }
}

#[no_mangle]
pub unsafe extern "C" fn rust_sqlite_wasm_host_fill_entropy(buffer: *mut u8, len: usize) -> i32 {
    let target = unsafe { std::slice::from_raw_parts_mut(buffer, len) };
    if fill_random(target) {
        0
    } else {
        2
    }
}

#[no_mangle]
pub extern "C" fn rust_sqlite_wasm_host_localtime(_seconds: i64, _out: *mut c_void) -> i32 {
    // Local time is not used by the SDK's SQL. Report it as unsupported.
    1
}

fn host_entropy(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    if fill_random(buffer) {
        Ok(())
    } else {
        Err(getrandom::Error::UNSUPPORTED)
    }
}
getrandom::register_custom_getrandom!(host_entropy);

extern "C" {
    fn OQS_randombytes_custom_algorithm(algorithm: unsafe extern "C" fn(*mut u8, usize));
}
unsafe extern "C" fn oqs_randombytes(buffer: *mut u8, len: usize) {
    let target = unsafe { std::slice::from_raw_parts_mut(buffer, len) };
    if !fill_random(target) {
        // Never continue key generation, signing or encapsulation without fresh entropy.
        std::process::abort();
    }
}
/// liboqs is built without a system RNG for this target; route it to the platform CSPRNG.
pub fn install_randomness() {
    // SAFETY: called once at start, before any SDK operation, on the only thread.
    unsafe { OQS_randombytes_custom_algorithm(oqs_randombytes) }
}

/// Services backed by this module's JavaScript imports.
#[derive(Clone, Copy)]
pub struct Imports;

impl Services for Imports {
    fn exchange(
        &self,
        kind: u32,
        route: &Id,
        body: &[u8],
        capacity: usize,
    ) -> Option<Zeroizing<Vec<u8>>> {
        let mut reply = Zeroizing::new(vec![0; capacity]);
        let mut written = 0;
        // SAFETY: route, body and reply are valid for their lengths during the call.
        let status = unsafe {
            exchange(
                kind,
                route.as_ptr(),
                body.as_ptr(),
                body.len(),
                reply.as_mut_ptr(),
                reply.len(),
                &mut written,
            )
        };
        if status != 1 || written == 0 || written > capacity {
            return None;
        }
        reply.truncate(written);
        Some(reply)
    }

    fn authorize(&self, proposal: &[u8]) -> Option<bool> {
        // SAFETY: the proposal is readable for its length.
        match unsafe { authorize(proposal.as_ptr(), proposal.len()) } {
            1 => Some(true),
            0 => Some(false),
            _ => None,
        }
    }

    fn exists(&self, path: &Path) -> Option<bool> {
        match stat(path.to_str()?.as_bytes()).0 {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
}
