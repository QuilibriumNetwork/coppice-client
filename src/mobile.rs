//! Bounded callback adapter for mobile platform key stores.
//!
//! The provider owns cross-process CAS, device-only storage, key retirement and backup
//! exclusions. This adapter never falls back to disk or memory on a provider error.
use coppice::{Error, Id, KeyStore, KeyStoreValue, Result};
use std::{ffi::c_void, marker::PhantomData, rc::Rc};
use zeroize::Zeroizing;

/// C ABI callbacks. See `include/coppice_keystore.h` for status codes and ownership.
#[repr(C)]
pub struct KeyStoreCallbacks {
    /// Owned context, released exactly once when the adapter is dropped.
    pub context: *mut c_void,
    /// Read into a caller-owned 4128-byte buffer: 32-byte CAS version followed by secret.
    pub read:
        unsafe extern "C" fn(*mut c_void, *const u8, usize, *mut u8, usize, *mut usize) -> i32,
    /// Compare the supplied version (null means absent) and replace with at most 4096 bytes.
    pub compare_exchange:
        unsafe extern "C" fn(*mut c_void, *const u8, usize, *const u8, *const u8, usize) -> i32,
    /// Delete only the supplied exact 32-byte version.
    pub delete: unsafe extern "C" fn(*mut c_void, *const u8, usize, *const u8) -> i32,
    /// Dispose the owned context and any retained platform references.
    pub release: unsafe extern "C" fn(*mut c_void),
}

/// Owned platform adapter. Construct and use on the identity's serialized worker.
/// It is deliberately neither Send nor Sync; providers must still serialize other processes.
pub struct MobileKeyStore {
    callbacks: KeyStoreCallbacks,
    _worker: PhantomData<Rc<()>>,
}
impl MobileKeyStore {
    /// Take ownership of one platform callback context.
    ///
    /// # Safety
    /// Callbacks must remain valid through drop, honor every pointer/length/capacity, never
    /// unwind, and implement durable KeyStore semantics. Read returns 1 (found), 0 (absent),
    /// or -1 (error). Mutations return 1 (committed), 0 (CAS mismatch), or -1 (error; possibly
    /// committed, so a subsequent read must reveal the durable old or new value).
    pub unsafe fn from_callbacks(callbacks: KeyStoreCallbacks) -> Self {
        Self {
            callbacks,
            _worker: PhantomData,
        }
    }
    fn validate(name: &str, bytes: usize) -> Result<()> {
        if name.is_empty() || name.len() > 1024 || name.contains('\0') || bytes > 4096 {
            Err(Error::Limit)
        } else {
            Ok(())
        }
    }
    fn mutation(status: i32) -> Result<bool> {
        match status {
            1 => Ok(true),
            0 => Ok(false),
            _ => Err(Error::Storage("mobile key store mutation failed".into())),
        }
    }
}
impl KeyStore for MobileKeyStore {
    fn read(&self, name: &str) -> Result<Option<KeyStoreValue>> {
        Self::validate(name, 0)?;
        let mut buffer = Zeroizing::new(vec![0u8; 4128]);
        let mut length = 0usize;
        let status = unsafe {
            (self.callbacks.read)(
                self.callbacks.context,
                name.as_ptr(),
                name.len(),
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut length,
            )
        };
        match status {
            0 if length == 0 => Ok(None),
            1 if (32..=buffer.len()).contains(&length) => {
                let version = buffer[..32].try_into().map_err(|_| Error::State)?;
                Ok(Some(KeyStoreValue {
                    version,
                    secret: Zeroizing::new(buffer[32..length].to_vec()),
                }))
            }
            _ => Err(Error::Storage("mobile key store read failed".into())),
        }
    }
    fn compare_exchange(&mut self, name: &str, expected: Option<Id>, next: &[u8]) -> Result<bool> {
        Self::validate(name, next.len())?;
        Self::mutation(unsafe {
            (self.callbacks.compare_exchange)(
                self.callbacks.context,
                name.as_ptr(),
                name.len(),
                expected.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
                next.as_ptr(),
                next.len(),
            )
        })
    }
    fn delete(&mut self, name: &str, expected: Id) -> Result<bool> {
        Self::validate(name, 0)?;
        Self::mutation(unsafe {
            (self.callbacks.delete)(
                self.callbacks.context,
                name.as_ptr(),
                name.len(),
                expected.as_ptr(),
            )
        })
    }
}
impl Drop for MobileKeyStore {
    fn drop(&mut self) {
        unsafe { (self.callbacks.release)(self.callbacks.context) };
    }
}
