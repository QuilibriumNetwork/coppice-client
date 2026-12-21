use super::*;
unsafe extern "C" {
    fn coppice_keychain_delete(
        service: *const u8,
        service_len: usize,
        name: *const u8,
        name_len: usize,
        expected: *const u8,
    ) -> i32;
    fn coppice_keychain_read(
        service: *const u8,
        service_len: usize,
        name: *const u8,
        name_len: usize,
        out: *mut u8,
        capacity: usize,
        len: *mut usize,
        version_out: *mut u8,
    ) -> i32;
    fn coppice_keychain_cas(
        service: *const u8,
        service_len: usize,
        name: *const u8,
        name_len: usize,
        expected: *const u8,
        value: *const u8,
        value_len: usize,
        next_digest: *const u8,
    ) -> i32;
}
/// Native macOS/iOS data-protection Keychain. Entries are non-synchronizing, device-only and
/// inaccessible while locked. Updates compare a digest attribute in the same SecItemUpdate.
/// There is no filesystem fallback and no claim of a hardware monotonic rollback counter.
#[derive(Clone)]
pub struct AppleKeychain {
    service: String,
}
impl AppleKeychain {
    /// Choose a stable application namespace. Native operations fail closed when entitlements
    /// or OS keychain access are unavailable; no interactive authentication dialog is requested.
    pub fn new(service: impl Into<String>) -> Result<Self> {
        let service = service.into();
        check(&service, 0)?;
        Ok(Self { service })
    }
}
impl KeyStore for AppleKeychain {
    fn delete(&mut self, name: &str, expected: Id) -> Result<bool> {
        check(name, 0)?;
        let status = unsafe {
            coppice_keychain_delete(
                self.service.as_ptr(),
                self.service.len(),
                name.as_ptr(),
                name.len(),
                expected.as_ptr(),
            )
        };
        match status {
            0 => Ok(true),
            -25300 => Ok(false),
            code => Err(Error::Storage(format!("Keychain delete failed ({code})"))),
        }
    }
    fn read(&self, name: &str) -> Result<Option<KeyStoreValue>> {
        check(name, 0)?;
        let mut value = Zeroizing::new(vec![0; 4096]);
        let mut version = [0u8; 32];
        let mut len = 0;
        // The native function bounds copies by capacity, releases all CF objects, and never
        // retains these borrowed pointers beyond the call.
        let status = unsafe {
            coppice_keychain_read(
                self.service.as_ptr(),
                self.service.len(),
                name.as_ptr(),
                name.len(),
                value.as_mut_ptr(),
                value.len(),
                &mut len,
                version.as_mut_ptr(),
            )
        };
        match status {
            0 => {
                if len > value.len() {
                    return Err(Error::State);
                }
                value.truncate(len);
                Ok(Some(KeyStoreValue {
                    version,
                    secret: value,
                }))
            }
            -25300 => Ok(None),
            code => Err(Error::Storage(format!("Keychain read failed ({code})"))),
        }
    }
    fn compare_exchange(&mut self, name: &str, expected: Option<Id>, next: &[u8]) -> Result<bool> {
        check(name, next.len())?;
        let token: Id = crate::crypto::random();
        let status = unsafe {
            coppice_keychain_cas(
                self.service.as_ptr(),
                self.service.len(),
                name.as_ptr(),
                name.len(),
                expected.as_ref().map_or(std::ptr::null(), |h| h.as_ptr()),
                next.as_ptr(),
                next.len(),
                token.as_ptr(),
            )
        };
        match status {
            0 => Ok(true),
            -25300 | -25299 => Ok(false),
            code => Err(Error::Storage(format!("Keychain update failed ({code})"))),
        }
    }
}
