use super::*;
use std::{
    collections::HashMap,
    fs::{File, OpenOptions},
    path::PathBuf,
};
/// Explicit Windows Credential Manager or Linux Secret Service. Secrets remain in the OS
/// service; empty owner-private lock files serialize CAS across processes. All processes
/// accessing a namespace must use the same stable lock directory. There is no file fallback
/// and no hardware monotonic-counter claim. Run synchronous OS operations on a worker.
#[derive(Clone)]
pub struct DesktopKeyStore {
    store: Arc<keyring_core::CredentialStore>,
    service: String,
    locks: PathBuf,
    text: bool,
}
fn error(e: impl std::fmt::Display) -> Error {
    Error::Storage(e.to_string())
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn unhex(bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if bytes.len() > 8192 || !bytes.len().is_multiple_of(2) {
        return Err(Error::Malformed);
    }
    fn digit(x: u8) -> Result<u8> {
        match x {
            b'0'..=b'9' => Ok(x - b'0'),
            b'a'..=b'f' => Ok(x - b'a' + 10),
            _ => Err(Error::Malformed),
        }
    }
    bytes
        .chunks_exact(2)
        .map(|p| Ok(digit(p[0])? * 16 + digit(p[1])?))
        .collect::<Result<Vec<_>>>()
        .map(Zeroizing::new)
}
impl DesktopKeyStore {
    #[cfg(any(target_os = "linux", target_os = "windows", test))]
    fn new(
        store: Arc<keyring_core::CredentialStore>,
        service: &str,
        locks: &std::path::Path,
        text: bool,
    ) -> Result<Self> {
        check(service, 0)?;
        if !locks.exists() {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(locks).map_err(error)?;
        }
        let meta = locks.symlink_metadata().map_err(error)?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return Err(Error::Storage(
                "key-store lock directory must be a real private directory".into(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(Error::Storage(
                    "key-store lock directory must be owner-private".into(),
                ));
            }
        }
        Ok(Self {
            store,
            service: hex(&crypto::hash(
                b"OS key-store namespace/1",
                &[service.as_bytes()],
            )),
            locks: locks.to_path_buf(),
            text,
        })
    }
    /// Use the current user's Linux Secret Service; a working session/keyring is required.
    /// Locked collections may ask the OS user to unlock. UTF-8 encoding supports KDE stores.
    #[cfg(target_os = "linux")]
    pub fn secret_service(
        service: &str,
        lock_directory: impl AsRef<std::path::Path>,
    ) -> Result<Self> {
        Self::new(
            zbus_secret_service_keyring_store::Store::new().map_err(error)?,
            service,
            lock_directory.as_ref(),
            true,
        )
    }
    /// Use Windows Credential Manager with Local persistence, preventing Enterprise roaming.
    /// Native binary values are bounded to 2,560 bytes (sufficient for anchors/owner KEM keys).
    #[cfg(target_os = "windows")]
    pub fn windows(service: &str, lock_directory: impl AsRef<std::path::Path>) -> Result<Self> {
        Self::new(
            windows_native_keyring_store::Store::new().map_err(error)?,
            service,
            lock_directory.as_ref(),
            false,
        )
    }
    fn identity(&self, name: &str) -> String {
        hex(&crypto::hash(
            b"OS key-store entry/1",
            &[self.service.as_bytes(), name.as_bytes()],
        ))
    }
    fn lock(&self, name: &str) -> Result<File> {
        let path = self.locks.join(format!("{}.lock", self.identity(name)));
        if path
            .symlink_metadata()
            .is_ok_and(|m| m.file_type().is_symlink())
        {
            return Err(Error::Storage("symlink key-store lock rejected".into()));
        }
        let mut options = OpenOptions::new();
        options.create(true).truncate(false).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(path).map_err(error)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if file.metadata().map_err(error)?.permissions().mode() & 0o077 != 0 {
                return Err(Error::Storage(
                    "key-store lock must be owner-private".into(),
                ));
            }
        }
        file.lock().map_err(error)?;
        Ok(file)
    }
    fn entry(&self, name: &str) -> Result<keyring_core::Entry> {
        let user = self.identity(name);
        let modifiers = HashMap::from([("persistence", "Local"), ("target", user.as_str())]);
        self.store
            .build(
                &self.service,
                &user,
                if self.text { None } else { Some(&modifiers) },
            )
            .map_err(error)
    }
    fn current(&self, entry: &keyring_core::Entry) -> Result<Option<KeyStoreValue>> {
        let raw = match entry.get_secret() {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(keyring_core::Error::NoEntry) => return Ok(None),
            Err(e) => return Err(error(e)),
        };
        let secret = if self.text { unhex(&raw)? } else { raw };
        if secret.len() > 4096 {
            return Err(Error::Limit);
        }
        Ok(Some(KeyStoreValue {
            version: digest(&secret),
            secret,
        }))
    }
}
impl KeyStore for DesktopKeyStore {
    fn read(&self, name: &str) -> Result<Option<KeyStoreValue>> {
        check(name, 0)?;
        let _lock = self.lock(name)?;
        self.current(&self.entry(name)?)
    }
    fn compare_exchange(&mut self, name: &str, expected: Option<Id>, next: &[u8]) -> Result<bool> {
        check(name, next.len())?;
        if !self.text && next.len() > 2560 {
            return Err(Error::Limit);
        }
        let _lock = self.lock(name)?;
        let entry = self.entry(name)?;
        if self.current(&entry)?.as_ref().map(|v| v.version) != expected {
            return Ok(false);
        }
        let encoded = if self.text {
            Zeroizing::new(hex(next).into_bytes())
        } else {
            Zeroizing::new(next.to_vec())
        };
        entry.set_secret(&encoded).map_err(error)?;
        if self
            .current(&entry)?
            .as_ref()
            .is_none_or(|v| v.secret.as_slice() != next)
        {
            return Err(Error::Storage(
                "OS key-store write not visible after completion".into(),
            ));
        }
        Ok(true)
    }
    fn delete(&mut self, name: &str, expected: Id) -> Result<bool> {
        check(name, 0)?;
        let _lock = self.lock(name)?;
        let entry = self.entry(name)?;
        if self.current(&entry)?.as_ref().map(|v| v.version) != Some(expected) {
            return Ok(false);
        }
        entry.delete_credential().map_err(error)?;
        if self.current(&entry)?.is_some() {
            return Err(Error::Storage(
                "OS key-store deletion not visible after completion".into(),
            ));
        }
        Ok(true)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn concurrent_cas_has_one_winner_and_locks_contain_no_secret() {
        let dir = tempfile::tempdir().unwrap();
        let lock_dir = dir.path().join("locks");
        let mut keys = DesktopKeyStore::new(
            keyring_core::mock::Store::new().unwrap(),
            "synthetic-test",
            &lock_dir,
            true,
        )
        .unwrap();
        assert!(keys.compare_exchange("test", None, b"initial").unwrap());
        let version = keys.read("test").unwrap().unwrap().version;
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let jobs: Vec<_> = (0..8)
            .map(|i| {
                let mut keys = keys.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    keys.compare_exchange("test", Some(version), &[i; 32])
                        .unwrap()
                })
            })
            .collect();
        assert_eq!(
            jobs.into_iter()
                .map(|j| j.join().unwrap())
                .filter(|won| *won)
                .count(),
            1
        );
        for file in std::fs::read_dir(&lock_dir).unwrap() {
            assert_eq!(file.unwrap().metadata().unwrap().len(), 0);
        }
        let latest = keys.read("test").unwrap().unwrap().version;
        assert!(!keys.delete("test", version).unwrap());
        assert!(keys.delete("test", latest).unwrap());
        assert!(keys.read("test").unwrap().is_none());
    }
}
