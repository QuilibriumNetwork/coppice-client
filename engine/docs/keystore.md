# Independent endpoint key storage

`KeyStore` provides read, atomic compare-exchange and checked deletion of current
secret values. `KeyStoreWitness` adapts it to the encrypted database witness;
`SqliteStore::open_with_key_store` manages the rotating snapshot capability and
separate retained application-message key. Missing keys for an existing database
fail closed. Namespaces must be unique and stable per device/owner database.

Included providers:

| Platform | Provider / feature | Behavior |
|---|---|---|
| macOS | `AppleKeychain`, `apple-keychain` | Native data-protection Keychain, non-syncing entries, device-only WhenUnlocked access class, no interactive fallback. Atomic update/deletion predicates include the expected digest attribute. |
| Windows | `DesktopKeyStore::windows`, `os-keyring` | Explicit maintained native Credential Manager store, Local persistence, opaque unambiguous entry names, binary values up to 2,560 bytes. |
| Linux | `DesktopKeyStore::secret_service`, `os-keyring` | Explicit maintained Secret Service store, default OS collection, UTF-8 encoding for KDE compatibility. Requires a working D-Bus/keyring session; locked collections may ask the user to unlock. |

Windows/Linux CAS uses an exclusive file lock around the entire OS read/check/
replace/read-back operation. Lock files are empty; secrets are never written to
them. All processes accessing a namespace must use the **same stable owner-private
lock directory**. Keep it outside database backups and do not delete/replace it
while processes are running. A separate OS credential editor bypasses this
cooperative locking contract. External writers and compromised endpoint accounts
are outside the provider's atomicity guarantee. Providers do not change the
process-global keyring default or fall back to files/memory on OS errors.

```rust,ignore
// Select the constructor for the target platform:
let keys = DesktopKeyStore::secret_service("org.example.chat", private_lock_dir)?;
// let keys = DesktopKeyStore::windows("org.example.chat", private_lock_dir)?;
// let keys = AppleKeychain::new("org.example.chat")?;
let store = SqliteStore::open_with_key_store(database_path, keys, "unique-device")?;
```

Use the same independent boundary for a member-held owner's signing log and
separate NTRU RPC key. Never give these capabilities to relay infrastructure.
These OS stores are not hardware monotonic counters. Their OS encryption, access
controls, backup/sync policy and erasure guarantees need deployment validation.
Restoring a witness with a database defeats the independent-rollback assumption.
Keep retained application plaintext policy separate from live ratchet erasure.

## Native validation

```sh
cargo run --features apple-keychain --example key_store_check # macOS
cargo run --features os-keyring --example key_store_check     # Linux/Windows
```

The check creates a fresh random namespace with disposable synthetic values,
tests create/read, eight-process CAS contention, stale-version rejection and
checked deletion, then deletes only its own test entry. It never searches or
exports user credentials. Generic bridge tests run eight-thread contention against
a mock OS provider and verify lock files contain no secrets; that is not native
OS qualification.

Locally, the standalone macOS test reaches Keychain, but writing is rejected with
`errSecMissingEntitlement` (-34018) outside the sandbox. Complete it in an entitled,
properly signed application host; no protection was weakened to make a CLI pass.
Linux/Windows native sessions have not been exercised here. Cross-platform CI is
configured, including the Windows native check, but has not run remotely from
this workspace. Mobile/native HSM providers remain deployment-specific extensions.


`python3 tools/qualify_keystore.py` builds the disposable helper and emits a JSON
qualification result. Linux runs inside a private D-Bus session with isolated
XDG keyring directories. On macOS supply `--identity` and `--app-id` for an
entitled host; the ad-hoc local probe was killed with exit status -9 before native
checks, both inside and outside the sandbox. It did not qualify the provider.
`.github/workflows/native-keystores.yml` supplies Linux/Windows jobs and an explicit
entitled self-hosted macOS job. These workflows have not run remotely here.
