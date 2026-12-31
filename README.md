# Coppice client library

Application-independent Rust clients for Coppice E2EE, with seed-derived account roots, independently authorized devices, recoverable sends and mobile protected storage. Other applications choose their own identity namespace and can depend on this crate without Quorum APIs, message schemas, wallets or UI code. Application messages remain opaque bytes. Bounded message reads include a durable cursor per row, so hosts can commit their own encrypted application projections and progress atomically. Quorum supplies its separate [native projection](docs/native-sdk.md#quorum-application-message-projection) without adding Quorum payload semantics to this SDK.

The web binding runs the native SDK in a dedicated browser or Electron worker. A page can create or restore an account from its seed, authorize the browser as a device, reopen protected state after a reload, and join, send and receive in end-to-end-encrypted conversations with the same recovery guarantees for interrupted sends. Its key storage is weaker than the native keystores, and it is qualified only in Chromium and Node so far. A separate small module verifies public statements, child groups and group documents. [Browser client and verifier](browser/README.md) · [Architecture and security differences](docs/browser-sdk.md)

This package contains a pinned copy of the Coppice research engine plus a documented integration patch for mobile storage, send recovery, relay integration and WebAssembly storage hooks. [engine-origin.json](engine-origin.json) records the original SHA-256 of every copied file. The liboqs sources and algorithm selection are unchanged. The workspace root lockfile is authoritative for builds here; the engine lockfile records the original checkout. The research checkout is not modified. The owner can attest a short-lived outbound relay credential scoped to its installation and certify an independently governed child group for a specific application context. The native bindings expose a dedicated binary entry point for processing encrypted owner requests.

## Start here

- [Integration guide](docs/integration-guide.md): connect a host, create or reopen an account device, create or join a conversation, send and receive, and maintain membership and history.
- [Native SDK reference](docs/native-sdk.md): command schemas, bounds and ownership for the C ABI and the Swift and Kotlin bindings. Its [Platform integration](docs/native-sdk.md#platform-integration) section explains how to build and link `coppice-mobile` for iOS and Android.
- [Browser SDK](docs/browser-sdk.md) and [browser build](browser/README.md): running the same SDK in a web or Electron worker, and its security differences from the native apps.
- [Verification](docs/verification.md): what has been tested, and how.

## Implemented scope

The SDK also supports private first contact before two accounts share a group. A recipient device signs a one-use NTRU offer. Its witnessed inbox replaces the private key with the authenticated message and receipt in one commit. The sender retains its exact ciphertext for retries. Applications supply routing and consent. [Account commands](docs/native-sdk.md#private-first-contact)

- The engine's Rust client, driver, enrollment, governance, transport and encrypted SQLite interfaces are available through `coppice_client`.
- Application send sequences survive interrupted preparation, upload failures and restarts, and recover the original immutable message. The sender’s canonical plaintext history entry commits atomically with its ciphertext, original author/era, outbox and send operation. Exact retries do not duplicate it; upload acknowledgment remains distinct from peer receipt.
- iOS/macOS use the native data-protection Keychain provider. Android has a Kotlin Keystore provider and C JNI adapter. A bounded Rust callback adapter connects platform storage to the same `SqliteStore`.
- Swift and Kotlin helpers place database files in protected, backup-excluded directories.
- `identity` derives stable account roots and verifies signed, chained device authorizations and exact application request proofs. `account::DeviceAccount` combines a fresh device credential with a monotonic authorization pin in one bounded protected record.
- `audience::FixedAccounts` supplies checked durable sends and explicit history grants for fixed two-account conversations and single-account synchronization. It checks the encryption era's authenticated complete roster, independently of the member-held owner's decision.
- `enrollment::EnrollmentMailbox` authenticates private offer publication, owner-assigned publisher tasks and recipient queues inside the existing sealed owner channel. Independently refreshed account pins, explicit local admission, durable replay proofs, job-bound offer leases and acknowledged-message tombstones survive restart. Assigned publishers obtain only their required offers; exact output commitments precede forwarding, and completed retries cannot revive acknowledged deliveries. The native SDK binds fixed one/two-account mailboxes to its existing owner/client workers. The owner saves one complete cohort plan and all job IDs before issuing work, waits for exact recipient acknowledgments and resumes captured output without another publisher request. Quorum’s native runtime composes these commands into bounded inbox/publication processing passes. Explicit cancellation tombstones the current job and reserved IDs before queue cleanup; authenticated holder notices retire exact local setups, pending uploads and unused leased keys. A newly selected cohort can proceed without excluded offline/revoked devices acknowledging cancellation. Completed imports, certificates and live message state remain intact. Recurring OS scheduling, bounded-journal scaling, admission/consent UI and network/background owner hosting still need integration.
- `Driver::accept_enrollment` verifies and imports an exact recipient delivery. Its receipt commits atomically with the received keys and one-use key erasure. Deferred dependencies keep the item pending; retries after restart or a lost acknowledgment reuse the receipt and existing readiness outbox. Native `accept_enrollment` and `enrollment_received` commands expose the same guarantee without trusting generic processing events.
- `Driver::provision_inventory_once` binds a stable publisher job ID to its exact plan, leased offers and pool material. Protected job queries, bounded recovery scans and `resume_inventory_operation` preserve the original ciphertext across approval delays, upload loss and restart. Explicit forwarding acknowledgment requires completed uploads and retains a tombstone. The C/Swift/Kotlin command bindings expose these operations for the application scheduler.
- `coppice-browser-client` compiles that C ABI, the engine, liboqs and SQLite to `wasm32-unknown-unknown` and serves the macOS desktop host's request language in a dedicated worker. Storage is a pool of OPFS sync access handles with a SQLite VFS, and the key provider is a sealed vault under a data key wrapped by a non-extractable WebCrypto master key, modeled on Android's `SealedKeyStore`. On wasm32 only, handles run inline instead of on worker threads, and the SDK and engine obtain leases, file sizes and the clock from host-linked `coppice_wasm_*` symbols. [Browser client](docs/browser-sdk.md)
- `coppice-mobile` exposes bounded serialized account, client, owner and recipient-bootstrap handles through C, Swift and Kotlin/JNI: protected create/reopen, root/device authorization, request and group-offer proofs, explicit owner approvals, sealed governance, recipient-bound enrollment, checked sends/history grants, durable plaintext pages and explicit close. Stateless public identity verification takes independently expected application/deployment/account pins. The [native SDK contract](docs/native-sdk.md) documents ownership, commands, platform linking and remaining binding coverage.

The separate [Quorum delivery backend](../quorum-api/coppice/README.md) hosts this same engine with bounded HTTP RPC, persistent ciphertext replication and sealed forwarding to member-held owner endpoints. The reusable client crate has no dependency on that service's application or deployment configuration.

The mobile C ABI covers protected account, endpoint and owner state as well as key storage. Each handle has a dedicated worker and bounded queue; Swift/Kotlin calls block and belong off the UI thread. Account credentials and monotonic authorization pins stay inside the key-provider boundary; seeds are used only for explicit root operations and never recover group or owner state. Owners require independent application approval. Journal mode combines the callback with an independently witnessed exact-intent consent store, durable rejection, revocation and expiry from witnessed local time; protected metadata prevents reopening with a different mode. External mode supports clients supplying their own protected policy. Local clients use an internal sealed route without callback reentry. Recipient setup pins the intended group/owner and supports restart and permanent key retirement. Lost owner keys are never regenerated. Advanced attachment/archive and enrollment-coordination jobs, owner succession and network/background hosting, and full application integration remain. This is not yet a completed Quorum migration. Existing Quorum applications still use their current engines until the single coordinated cutover described in the [migration plan](../quorum-api/docs/coppice-migration-plan.md).

## Identity contract

The stable **user identity comes from the recovery seed phrase**, under a versioned, domain-separated derivation contract. A restored user identity authorizes fresh, randomly generated device identities. Each device/group has its own independently witnessed live state. The mnemonic must never reproduce old sender state, receiving inventory, rollback witnesses or an owner signing log.

Identity format 1 takes a validated 64-byte BIP39 seed and a permanent ASCII application namespace. SHAKE256 derives a 48-byte key-generation seed using the length-prefixed `Coppice account root seed`, version and namespace transcript. A small C adapter calls the pinned, unmodified **CLEAN Falcon-padded-512** key generation and encoding functions, independently of CPU dispatch. Signing still uses fresh OS randomness. The root is not serializable; private buffers are zeroized. A public account ID is a separate domain-separated 32-byte SHAKE256 digest of the namespace and public key. Group identities, owner logs and sender state are not derived from this seed.

The checked-in [public identity vector](tests/fixtures/identity-v1.json) is reproduced by `python3 tools/check_identity_vector.py`: Python independently computes BIP39/transcripts and a separate reference executable invokes the unmodified upstream PQClean keypair routine with fixed test entropy. The production library never replaces the process RNG. Native Quorum uses namespace `quorum.account.v2`; its public address is the SHA-256 multihash of the new root public key. Frozen continuity bindings for old addresses remain a separate migration dependency.

Root statements commit the application, deployment, full device list, revision and previous digest. They support at most 64 devices; an empty list revokes all. Persist each verified revision before use, reject skips/forks/rollback, and resolve consecutive history when catching up. `DeviceAccount::create` is explicit fresh enrollment; `from_protected_bytes` reopens an existing device without regeneration. Its record fits the 4 KiB mobile KeyStore limit and must be atomically committed by CAS. Missing protected credentials require explicit fresh-device recovery, never a cached record or another device's copy.

Application request proofs bind the exact method, URI, raw body, account, deployment, current revision, device, timestamp and random nonce. The verifier must durably consume the nonce and check the latest statement. A signature check alone is insufficient. HTTP retries use a new proof; durable message retries preserve the original encrypted operation.

`FixedAccounts::direct` fixes two distinct account roots for a group. Bind every Coppice member to its exact join offer with an authorized application-device signature. An older binding remains valid while the device remains authorized in the current root statement; revoking that device blocks new sends/grants. The host must fetch current, independently pinned statements for both accounts and fail closed when this is unavailable. `send_once_checked` validates the encryption era's complete roster and carries that approved checkpoint through encryption, rejecting even a concurrent owner-approved third-account admission. It respects `sync_before_send`: strict mode waits for fresh owner confirmation, while the default can use cached verified membership during owner unavailability. Current account authorizations remain required in either mode. Already prepared ciphertext retries retain their original audience. Do not bypass these entry points with raw send/history/export APIs; integrating that restriction throughout native messaging and archive flows remains required.

For managed groups, the native SDK defaults to checking with the owner before each new send. Applications can explicitly enable asynchronous sends. The driver then reads the owner-signed certificate from delivery, verifies and saves it, and checks the account bindings for that roster before encrypting. A relay can delay the first observation of a removal. [Managed-group send policy](docs/native-sdk.md#authorizing-the-first-channel-and-later-membership-changes)

Quorum uses one Space owner, application-level moderators and no recovery after loss of the current owner. The generic library does not impose Quorum's role model.

## Recoverable sends

Persist a positive `u64` sequence **with the immutable draft bytes** in the application's encrypted storage before submitting it. Sequences are unique within a device/group; allocate them monotonically and never reset or reuse them. Keep that allocator and its draft journal out of rollbackable backups. On account recovery, enroll a fresh device instead of restoring either allocator or sender state.

```rust,ignore
// driver: Driver<your_store, your_transport, your_membership_service>
let attempt = driver.send_once(draft.sequence, &draft.bytes)?;
let id = attempt.operation.message_id.expect("prepared operation");
save_application_receipt(draft.sequence, id)?; // idempotent, durable UI projection
match attempt.upload {
    Ok(_) => { /* Check upload_pending; bounded flushing may leave work queued. */ }
    Err(_) => { /* Retry this same sequence/bytes, or call driver.flush(). */ }
}
```

`Client::prepare_send` records an intent before reserving a counter, then commits its sequence-to-message association with the immutable outbox. A crash can burn an unused counter; it cannot cause a committed operation to encrypt a second message. `Client::send_operation(sequence)` reads the state without altering counters. Use `Client::send_operation_for(sequence, draft_bytes)` when reconciling a saved draft: it also verifies the exact bytes against the committed intent, without preparing or uploading. A different body returns `Conflict`, including after interrupted preparation. No draft plaintext is retained in the operation journal; the host must retain it until preparation completes.

An outer `send_once` error can represent an uncertain storage commit. Reload/retry the **same** operation. A transport error appears separately in `SendAttempt::upload` after durable preparation. `upload_pending == false` means the server acknowledgment was recorded; it does not mean recipient delivery or a read receipt. `Driver::send` remains available for existing upstream consumers, but does not provide application retry identity and must not be used as the retry of an ambiguous send.

After the application has durably resolved **every** draft through a sequence, call `Client::retire_sends_through(sequence)`. Pending preparations/uploads prevent retirement. The watermark may cover unused sequences cancelled by the host before any SDK intent existed; those sequences are permanently burned too. An inclusive permanent watermark rejects retired sequences with `Replay`; receipt eviction never allows re-encryption. The journal permits at most 4,096 unretired operations and does not silently expire them. Changing a draft means a new operation. `Client::abandon_send(sequence)` can permanently abandon an intent only before ciphertext commitment; it cannot cancel an already prepared message. Abandonment is durable, permits retirement and never allows sequence reuse. Keep all mutation calls on the device's serialized worker.

The journal uses snapshot extension 4 and retains engine snapshot version 8. Pin this implementation for all writers; an older build bypassing the journal is not a supported downgrade.

The reusable endpoint also supports explicit paged history grants. Snapshot extension 8 records a stable export sequence with its exact recipient, range and immutable ciphertext. The recipient commits the exact invitation receipt with its import cursor and single-use ticket rotation. The driver checks current membership for each publication attempt and holds pending grants apart from ordinary outbox work. [Native history commands](docs/native-sdk.md#explicit-paged-history)

## iOS storage

Build with `--features apple-keychain`. Inside the Rust host, construct `AppleKeychain::new("your.application.coppice")` and pass it to `SqliteStore::open_with_key_store(database_path, keys, namespace)`. Use distinct, stable namespaces for each device/group and each owner, archive or private job store. This provider is direct Rust-to-Objective-C; iOS does not need the generic callbacks.

Swift endpoint hosts can instead use `CoppiceKeychain`, which implements the same callback/CAS contract for `CoppiceEndpoint.open`. The endpoint's immutable metadata and account revision pins share its independent protected provider. See the [native SDK](docs/native-sdk.md) for source/build integration.

Add [CoppiceStorage.swift](mobile/apple/CoppiceStorage.swift) to the host app. `CoppiceStorage.directory(namespace:)` returns a directory under Application Support, excludes it from backups, and applies complete file protection to the directory and existing sidecars. Place SQLite files there and qualify the protection class of newly created WAL/journal files on device. Use the same stable namespace when reopening; never generate a replacement witness to open an existing database.

Keychain entries use [`WhenUnlockedThisDeviceOnly`](https://developer.apple.com/documentation/security/ksecattraccessiblewhenunlockedthisdeviceonly), disable synchronization, and do not prompt or fall back if access fails. Provision the signing/access-group entitlements for the host. Background work while locked must defer; foreground and extensions must share one writer or defer to it. An app extension must not open a separate sender copy. The supplied directory helper targets the main app container; a shared-container integration needs its own qualified path and access-group configuration.

## Android storage

Android API 28 or later is required. Include the Kotlin sources under [mobile/android](mobile/android) and the consumer rules. The [JNI CMake project](mobile/android/jni/CMakeLists.txt) supplies the storage-only static target and, with `COPPICE_ENGINE_LIBRARY`, the full shared endpoint bridge. `tools/build_android_jni.py` links the latter directly against a prebuilt engine. No JavaScript, network dependency or new Android permission is required.

Create `CoppiceKeyStore(context, applicationNamespace)` and pass its instance to `coppice_android_keystore_new`. Transfer the resulting `CoppiceKeyStoreCallbacks` exactly once to Rust's unsafe `MobileKeyStore::from_callbacks`, then pass that provider to `SqliteStore::open_with_key_store`. On a path that does not transfer ownership, call `callbacks.release(callbacks.context)` exactly once. JNI retains the provider, handles thread attachment, clears exceptions into error statuses, and clears temporary value arrays. The Rust adapter validates names/status/lengths and clears its temporary buffers. Java/runtime copies and OS key erasure still require platform qualification.

`CoppiceStorage.directory(context, namespace)` provides the database location under `noBackupFilesDir`. The key provider has a separate directory there containing encrypted values and its process lock. Exclude these directories from custom exports/device-transfer schemes too. Never replace or unlink the lock file while any process may use the provider.

The Android provider (`SealedKeyStore`, since November 25, 2026) uses one Keystore key per namespace:

1. A single unlocked-device-only AES-256-GCM Keystore key (the master key) wraps one random 256-bit data key, stored as a file. The data key is unwrapped once per process and wiped when the device is found locked or when the host calls `CoppiceKeyStore.forgetKeys()`.
2. Each value is its own file: a random 32-byte version, a nonce, and the value sealed with the data key, with the slot and version as authenticated context. The version is the compare-exchange token.
3. Under the in-process and cross-process lock, a write compares the expected version with the file's and replaces the file atomically (write, fsync, rename, directory fsync). A delete removes the file after the same comparison.

Reads and writes make no Keystore calls after the first unwrap. Operations refuse a locked device. A missing master key or wrapped data key fails closed; the provider never creates a new data key over existing values. There is no software-key fallback, and this does not require or claim StrongBox hardware.

**Not protected:** restoring an older copy of the provider's files (with the database) is not detected. The previous provider refused it with per-write Keystore commit markers at the cost of two Keystore key generations per write; that protection was dropped by decision on November 25, 2026. The files live under `noBackupFilesDir`, so a restore needs root or forensic access to the app's private storage.

Android 12–14 have documented restrictions/bugs with unlocked-device-required keys, including key deletion when the secure lock screen is removed and failures after some biometric unlocks. Android 15 fixes those issues. Qualify the supported OS/device matrix and recovery behavior before adopting this provider; API 28 compilation is not a promise of identical runtime behavior. See the [Android API contract](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setUnlockedDeviceRequired(boolean)).

The integration patch adds a witnessed SQLite lookup for one live message by ID. For `wasm32` only, `SqliteStore` takes its exclusive lock from the embedding host's lease and checks for an existing database through the host's file size, and the archive object store treats the host's rooted names as absolute and reads their sizes from the host, because the target has no `std` filesystem or working directory. The same authenticated row decoder serves paged reads and direct lookups. The SQLite fixtures verify that the direct lookup skips archive rows and rows awaiting a witness commit.

## Verification

```sh
cargo test --offline --workspace --all-features --all-targets
cargo clippy --offline --workspace --all-features --all-targets -- -D warnings
python3 tools/check_android.py
cargo build --offline -p coppice-client --target aarch64-apple-ios --features apple-keychain
(cd browser && python3 build.py --client && node client/tests/client.mjs ../build/browser/coppice-client.wasm)
```

From the shared workspace, `sh coppice-client/tools/verify.sh` also runs the backend and Go suites, provenance checks and deployment-bundle checks. It accepts `GO=/path/to/go` when Go 1.24 or newer is not on PATH. Default networking tests use authenticated Noise/Yamux swarms over in-process transport and bounded memory streams for provider framing. `--sockets` selects actual TCP/Unix socket tests explicitly on an unrestricted host; it never falls back when a listener fails. The test profile enables optimization while retaining assertions and overflow checks for complete lifecycle workloads.

`tools/check_android.py` runs JVM tests of the sealed provider (round trips and compare-exchange, an interrupted write, name and version binding, lost keys, locked-device refusal and one data-key unwrap per process), then compiles the real Android API 28 provider and arm64/x86_64 JNI bridge. It uses installed/cached compilers and SDKs without downloading dependencies. These tests use a software master key; they do not exercise Android Keystore or OS process locking.

For Rust Android builds, set `ANDROID_NDK_HOME`, `COPPICE_ANDROID_ABI=arm64-v8a`, `CMAKE_TOOLCHAIN_FILE` to `mobile/android/rust-toolchain.cmake`, and the target's `CC`, `CXX`, `AR` and Cargo linker to NDK API 28 tools, then build `--target aarch64-linux-android`. Keep an absolute toolchain path. Android/iOS builds include the actual liboqs subset; the default `sqlite` feature also builds bundled SQLite. The Quorum native stateless account adapter disables that feature and keeps networking/storage in its platform host.

[Verification results](docs/verification.md) distinguish host tests, compiler checks and the Quorum Android APK build from device qualification. Before shipping, exercise signed iOS devices and supported Android devices for concurrent processes, lock transitions, process termination at commit boundaries, restored files/databases, key invalidation and reinstall. Missing protected keys fail closed. Those device runs, full engine binding packages and native messaging integration remain outstanding.

Transport privacy remains a separate integration through the engine's provider interfaces. This package makes no concealed-origin transport claim.

## License

Licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. Third-party code included or linked, with its licenses and notices, is listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
