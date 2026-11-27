//! Path and clock queries made outside the protected stores.
//!
//! Native targets call the operating system exactly as before. wasm32-unknown-unknown has no
//! std filesystem or clock, so its embedding host links the `coppice_wasm_*` symbols over the
//! private storage that also backs its SQLite VFS. Any host failure is an error.
use coppice_client::{Error, Result};
use std::{io, path::Path, time::Duration};

#[cfg(not(target_arch = "wasm32"))]
pub fn try_exists(path: &Path) -> io::Result<bool> {
    path.try_exists()
}
#[cfg(not(target_arch = "wasm32"))]
pub fn is_file(path: &Path) -> bool {
    path.is_file()
}
/// Host wall clock since the Unix epoch.
#[cfg(not(target_arch = "wasm32"))]
pub fn since_epoch() -> Result<Duration> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::State)
}

#[cfg(target_arch = "wasm32")]
mod host {
    extern "C" {
        /// -1 error, 0 absent, 1 regular file (length written), 2 another kind of entry.
        pub fn coppice_wasm_stat(path: *const u8, len: usize, size: *mut u64) -> i32;
        /// 1 acquired, 0 held by another handle or context, -1 error.
        pub fn coppice_wasm_lease_acquire(path: *const u8, len: usize, token: *mut u64) -> i32;
        pub fn coppice_wasm_lease_release(token: u64);
        /// 1 with milliseconds since the Unix epoch written, -1 unavailable.
        pub fn coppice_wasm_unix_time(milliseconds: *mut u64) -> i32;
    }
}
#[cfg(target_arch = "wasm32")]
fn stat(path: &Path) -> io::Result<i32> {
    let name = path.to_str().ok_or(io::ErrorKind::InvalidInput)?;
    let mut size = 0;
    // SAFETY: the name is readable for its length and the size is writable.
    match unsafe { host::coppice_wasm_stat(name.as_ptr(), name.len(), &mut size) } {
        kind @ 0..=2 => Ok(kind),
        _ => Err(io::ErrorKind::Other.into()),
    }
}
#[cfg(target_arch = "wasm32")]
pub fn try_exists(path: &Path) -> io::Result<bool> {
    stat(path).map(|kind| kind != 0)
}
#[cfg(target_arch = "wasm32")]
pub fn is_file(path: &Path) -> bool {
    stat(path).is_ok_and(|kind| kind == 1)
}
#[cfg(target_arch = "wasm32")]
pub fn since_epoch() -> Result<Duration> {
    let mut milliseconds = 0;
    // SAFETY: the output is a writable u64.
    if unsafe { host::coppice_wasm_unix_time(&mut milliseconds) } != 1 {
        return Err(Error::State);
    }
    Ok(Duration::from_millis(milliseconds))
}

/// An exclusive host lease on one path, released on drop.
#[cfg(target_arch = "wasm32")]
pub struct HostLease(u64);
#[cfg(target_arch = "wasm32")]
impl HostLease {
    pub fn acquire(path: &Path) -> Result<Self> {
        let name = path.to_str().ok_or(Error::Malformed)?;
        let mut token = 0;
        // SAFETY: the name is readable for its length and the token is writable.
        match unsafe { host::coppice_wasm_lease_acquire(name.as_ptr(), name.len(), &mut token) } {
            1 => Ok(Self(token)),
            0 => Err(Error::Conflict),
            _ => Err(Error::State),
        }
    }
}
#[cfg(target_arch = "wasm32")]
impl Drop for HostLease {
    fn drop(&mut self) {
        // SAFETY: the token came from one successful acquire and is released once.
        unsafe { host::coppice_wasm_lease_release(self.0) }
    }
}
