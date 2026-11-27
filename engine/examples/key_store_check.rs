//! Explicit native OS integration check using disposable synthetic values, never user keys.
#[cfg(any(
    all(feature = "apple-keychain", target_os = "macos"),
    all(
        feature = "os-keyring",
        any(target_os = "linux", target_os = "windows")
    )
))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use coppice::*;
    fn provider(service: &str, locks: &std::path::Path) -> Result<Box<dyn KeyStore>> {
        #[cfg(all(feature = "apple-keychain", target_os = "macos"))]
        {
            let _ = locks;
            Ok(Box::new(AppleKeychain::new(service)?))
        }
        #[cfg(all(feature = "os-keyring", target_os = "linux"))]
        {
            Ok(Box::new(DesktopKeyStore::secret_service(service, locks)?))
        }
        #[cfg(all(feature = "os-keyring", target_os = "windows"))]
        {
            Ok(Box::new(DesktopKeyStore::windows(service, locks)?))
        }
    }
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
    let args: Vec<_> = std::env::args().collect();
    if args.get(1).is_some_and(|v| v == "--child") {
        let mut keys = provider(&args[2], std::path::Path::new(&args[3]))?;
        let expected: Vec<_> = args[5]
            .as_bytes()
            .chunks_exact(2)
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect();
        let won =
            keys.compare_exchange(&args[4], Some(expected.as_slice().try_into()?), &[42; 32])?;
        std::process::exit(if won { 0 } else { 2 });
    }
    let namespace = format!(
        "org.coppice.native-check.{}.{:016x}",
        std::process::id(),
        rand::random::<u64>()
    );
    let temp = tempfile::tempdir()?;
    let locks = temp.path().join("locks");
    let mut keys = provider(&namespace, &locks)?;
    let name = "synthetic-cas";
    assert!(keys.read(name)?.is_none());
    assert!(keys.compare_exchange(name, None, &[17; 32])?);
    let old = keys.read(name)?.ok_or("native entry disappeared")?;
    let children: Vec<_> = (0..8)
        .map(|_| {
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--child",
                    &namespace,
                    locks.to_str().unwrap(),
                    name,
                    &hex(&old.version),
                ])
                .spawn()
        })
        .collect::<std::io::Result<_>>()?;
    let statuses = children
        .into_iter()
        .map(|mut child| child.wait())
        .collect::<std::io::Result<Vec<_>>>()?;
    let result = (|| -> Result<()> {
        if statuses.iter().filter(|s| s.code() == Some(0)).count() != 1
            || statuses.iter().any(|s| !matches!(s.code(), Some(0 | 2)))
        {
            return Err(Error::Storage(
                "native CAS must have exactly one cross-process winner".into(),
            ));
        }
        let current = keys.read(name)?.ok_or(Error::State)?;
        if current.secret.as_slice() != [42; 32] {
            return Err(Error::Storage("native CAS result mismatch".into()));
        }
        if keys.compare_exchange(name, Some(old.version), &[99; 32])? {
            return Err(Error::Storage(
                "native key store accepted a stale version".into(),
            ));
        }
        Ok(())
    })();
    // Clean up only the exact value in our fresh disposable namespace, including on failure.
    if let Some(current) = keys.read(name)? {
        assert!(keys.delete(name, current.version)?);
    }
    result?;
    assert!(keys.read(name)?.is_none());
    println!("native key-store create/read/stale-CAS/delete and eight-process contention passed");
    Ok(())
}
#[cfg(not(any(
    all(feature = "apple-keychain", target_os = "macos"),
    all(
        feature = "os-keyring",
        any(target_os = "linux", target_os = "windows")
    )
)))]
fn main() {
    eprintln!(
        "Enable apple-keychain on macOS, or os-keyring on Linux/Windows, to run native checks."
    );
}
