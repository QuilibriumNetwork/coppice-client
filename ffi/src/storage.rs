use coppice_client::{Error, Id, KeyStore, KeyStoreValue, Result};
#[cfg(not(target_arch = "wasm32"))]
use std::fs::{File, OpenOptions};
use std::{
    cell::RefCell,
    path::{Component, Path, PathBuf},
    rc::Rc,
};

pub fn validate_location(namespace: &str, path: &Path) -> Result<()> {
    if namespace.is_empty()
        || namespace.len() > 128
        || !namespace
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        || path.as_os_str().len() > 4096
    {
        return Err(Error::Malformed);
    }
    Ok(())
}

pub fn companion_location(path: &Path, namespace: &str, suffix: &str) -> Result<(PathBuf, String)> {
    let mut file = path.file_name().ok_or(Error::Malformed)?.to_os_string();
    file.push(format!(".{suffix}.sqlite"));
    let path = path.with_file_name(file);
    // The public limit applies to the caller's namespace. Internal key names
    // also carry a fixed suffix, just like the endpoint's per-account pins.
    validate_location(namespace, &path)?;
    Ok((path, format!("{namespace}.{suffix}")))
}

pub struct SharedKeys<K>(Rc<RefCell<K>>);
impl<K> Clone for SharedKeys<K> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}
impl<K> SharedKeys<K> {
    pub fn new(keys: K) -> Self {
        Self(Rc::new(RefCell::new(keys)))
    }
}
impl<K: KeyStore> KeyStore for SharedKeys<K> {
    fn read(&self, name: &str) -> Result<Option<KeyStoreValue>> {
        self.0.try_borrow().map_err(|_| Error::State)?.read(name)
    }
    fn compare_exchange(&mut self, name: &str, expected: Option<Id>, next: &[u8]) -> Result<bool> {
        self.0
            .try_borrow_mut()
            .map_err(|_| Error::State)?
            .compare_exchange(name, expected, next)
    }
    fn delete(&mut self, name: &str, expected: Id) -> Result<bool> {
        self.0
            .try_borrow_mut()
            .map_err(|_| Error::State)?
            .delete(name, expected)
    }
}

/// Hold for the entire endpoint lifetime. Never unlink the lock file: another
/// process may already have it open. Protocol CAS/witnesses remain authoritative.
pub struct Lease {
    #[cfg(not(target_arch = "wasm32"))]
    _file: File,
    #[cfg(target_arch = "wasm32")]
    _lease: crate::platform::HostLease,
}
#[cfg(target_arch = "wasm32")]
impl Lease {
    /// The host's private storage has no symlinks, permissions or descriptors; its lease
    /// on the same lock name is exclusive across handles and browsing contexts. Its names are
    /// rooted paths (`is_absolute` is false for every path on this target).
    pub fn acquire(path: &Path) -> Result<Self> {
        if !path.has_root()
            || path
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        {
            return Err(Error::Malformed);
        }
        if crate::platform::try_exists(path).map_err(|_| Error::State)?
            && !crate::platform::is_file(path)
        {
            return Err(Error::Unauthorized);
        }
        let mut lock_name = path.file_name().ok_or(Error::Malformed)?.to_os_string();
        lock_name.push(".coppice-lock");
        Ok(Self {
            _lease: crate::platform::HostLease::acquire(&path.with_file_name(lock_name))?,
        })
    }
}
#[cfg(not(target_arch = "wasm32"))]
impl Lease {
    pub fn acquire(path: &Path) -> Result<Self> {
        if !path.is_absolute()
            || path
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        {
            return Err(Error::Malformed);
        }
        let parent = path.parent().ok_or(Error::Malformed)?;
        if parent.canonicalize().map_err(|_| Error::State)? != parent {
            return Err(Error::Unauthorized);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if parent
                .metadata()
                .map_err(|_| Error::State)?
                .permissions()
                .mode()
                & 0o077
                != 0
            {
                return Err(Error::Unauthorized);
            }
        }
        if path.symlink_metadata().is_ok_and(|m| !m.is_file()) {
            return Err(Error::Unauthorized);
        }
        let mut lock_name = path.file_name().ok_or(Error::Malformed)?.to_os_string();
        lock_name.push(".coppice-lock");
        let mut options = OpenOptions::new();
        options.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let file = options
            .open(parent.join(lock_name))
            .map_err(|_| Error::State)?;
        // std's File::try_lock returns Unsupported on Android, so every Unix
        // target takes the same advisory flock directly. Only a lock held by
        // another handle is a conflict.
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            // SAFETY: `file` owns a valid descriptor for the duration of the call.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                return Err(match std::io::Error::last_os_error().raw_os_error() {
                    Some(code) if code == libc::EWOULDBLOCK => Error::Conflict,
                    _ => Error::State,
                });
            }
        }
        #[cfg(not(unix))]
        file.try_lock().map_err(|_| Error::Conflict)?;
        Ok(Self { _file: file })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_held_lease_conflicts_until_it_is_released() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = root.join("records.sqlite");
        let first = Lease::acquire(&path).unwrap();
        assert!(matches!(Lease::acquire(&path), Err(Error::Conflict)));
        drop(first);
        let _again = Lease::acquire(&path).unwrap();
    }
}
