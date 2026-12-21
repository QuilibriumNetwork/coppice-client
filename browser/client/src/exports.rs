//! The module's exports. JavaScript owns no Rust state: it starts one host with an unwrapped
//! data key, sends requests and stops it. Buffers it allocates here are erased on release.
use crate::{
    dispatch::{Host, MAX_REQUEST},
    host::{install_randomness, Imports},
    vault::Vault,
};
use std::{
    alloc::{GlobalAlloc, Layout},
    cell::RefCell,
    ffi::c_void,
    path::PathBuf,
    ptr,
};
use zeroize::{Zeroize, Zeroizing};

// The linked C libraries and Rust share one allocator in the module's linear memory.
struct Allocator;
extern "C" {
    fn aligned_alloc(alignment: usize, size: usize) -> *mut c_void;
    fn free(pointer: *mut c_void);
}
unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let alignment = layout.align().max(std::mem::size_of::<usize>());
        let Some(size) = layout.size().max(1).checked_next_multiple_of(alignment) else {
            return ptr::null_mut();
        };
        aligned_alloc(alignment, size).cast()
    }

    unsafe fn dealloc(&self, pointer: *mut u8, _: Layout) {
        free(pointer.cast())
    }
}
#[global_allocator]
static ALLOCATOR: Allocator = Allocator;

thread_local! {
    static HOST: RefCell<Option<Host<Imports>>> = const { RefCell::new(None) };
    static STARTED: RefCell<bool> = const { RefCell::new(false) };
}

/// A zeroed buffer for JavaScript to fill, released with `coppice_release`.
#[no_mangle]
pub extern "C" fn coppice_alloc(len: usize) -> *mut u8 {
    if len == 0 || len > MAX_REQUEST {
        return ptr::null_mut();
    }
    let buffer = vec![0u8; len].into_boxed_slice();
    Box::into_raw(buffer).cast()
}

/// Erase and free a buffer from `coppice_alloc` or a reply from `coppice_request`.
///
/// # Safety
/// Pass the exact pointer and length once.
#[no_mangle]
pub unsafe extern "C" fn coppice_release(pointer: *mut u8, len: usize) {
    if pointer.is_null() {
        return;
    }
    let mut buffer = unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(pointer, len)) };
    buffer.zeroize();
}

/// Start the host over `directory` with the unwrapped 32-byte data key, which is erased in
/// place. 0 started; 1 the vault belongs to another data key or is damaged; 2 storage or
/// platform failure; 3 already started in this instance; 4 invalid input.
///
/// # Safety
/// The key and directory buffers must be valid for their lengths.
#[no_mangle]
pub unsafe extern "C" fn coppice_start(
    key: *mut u8,
    key_len: usize,
    directory: *const u8,
    directory_len: usize,
) -> i32 {
    if key.is_null() || key_len != 32 {
        return 4;
    }
    // Erase the caller's key before any other argument can be rejected.
    let key = unsafe { std::slice::from_raw_parts_mut(key, key_len) };
    let data_key: Option<Zeroizing<[u8; 32]>> = (*key).try_into().ok().map(Zeroizing::new);
    key.zeroize();
    let Some(data_key) = data_key else {
        return 4;
    };
    if directory.is_null() || directory_len == 0 || directory_len > 256 {
        return 4;
    }
    let directory = unsafe { std::slice::from_raw_parts(directory, directory_len) };
    let Some(directory) = std::str::from_utf8(directory)
        .ok()
        .filter(|d| d.starts_with('/') && !d.ends_with('/') && d.len() <= 256)
        .map(PathBuf::from)
    else {
        return 4;
    };
    if STARTED.with(|s| s.replace(true)) {
        return 3;
    }
    install_randomness();
    if crate::vfs::install().is_err() {
        return 2;
    }
    let vault = match Vault::open(&directory.join("vault.sqlite"), &data_key) {
        Ok(vault) => vault,
        Err(coppice_client::Error::Crypto) => return 1,
        Err(_) => return 2,
    };
    HOST.with(|host| match host.try_borrow_mut() {
        Ok(mut host) => {
            *host = Some(Host::new(directory, vault, Imports));
            0
        }
        Err(_) => 2,
    })
}

/// Serve one request. On status 0 the reply pointer and length are written to `out[0..2]`;
/// release the reply with `coppice_release`. 2 not started; 4 invalid input; 5 reentry from a
/// host callback.
///
/// # Safety
/// The request must be readable for its length and `out` writable for two words.
#[no_mangle]
pub unsafe extern "C" fn coppice_request(request: *const u8, len: usize, out: *mut usize) -> i32 {
    if request.is_null() || out.is_null() || len == 0 || len > MAX_REQUEST {
        return 4;
    }
    let request = unsafe { std::slice::from_raw_parts(request, len) };
    HOST.with(|host| {
        let Ok(mut host) = host.try_borrow_mut() else {
            return 5;
        };
        let Some(host) = host.as_mut() else {
            return 2;
        };
        let reply = host.request(request);
        // Copy into an exact allocation; the reply's own buffer is erased on drop.
        let owned: Box<[u8]> = reply.as_slice().into();
        let length = owned.len();
        unsafe {
            *out = Box::into_raw(owned).cast::<u8>() as usize;
            *out.add(1) = length;
        }
        0
    })
}

/// Close every handle and erase the data key. The instance cannot be started again.
#[no_mangle]
pub extern "C" fn coppice_stop() -> i32 {
    HOST.with(|host| match host.try_borrow_mut() {
        Ok(mut host) => {
            drop(host.take());
            0
        }
        Err(_) => 5,
    })
}
