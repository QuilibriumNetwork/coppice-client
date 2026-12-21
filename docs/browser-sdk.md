# Protected browser client

A web page or Electron renderer can hold a real Coppice account and take part in end-to-end-encrypted conversations through `coppice-client.wasm`. The module compiles the native SDK's C ABI (`coppice-mobile`), the pinned engine, liboqs and SQLite to `wasm32-unknown-unknown`. It serves the request language of the macOS desktop host (`coppice-desktop-host`), so a browser handle is a native SDK handle, with the same commands, validation and replies. [Browser README](../browser/README.md)

This page records the gap analysis, the architecture, the security differences from the native apps and the remaining work. Results are in [verification](verification.md#protected-browser-client-in-webassembly-on-november-26-2026).

## Gap analysis

### What the native SDK offers and what the browser had

| Native surface (C, Swift, Kotlin) | Browser before | Browser client now |
| --- | --- | --- |
| Stateless identity: `derive`, `verify_statement`, `verify_request`, `verify_binding`, `verify_device_document`, `verify_group_document`, `verify_child_group`, `verify_owner`, bootstrap checks | Statement, child-group and group-document verification only | Every operation |
| Account handle: protected create and reopen, `observe`, `enrollment`, `change_devices`, `request` and the binary `account_request`, document and group/bootstrap/owner bindings, introductions, recovery directory, `retire` | None | Every command. Tested: create, reopen, enrollment, observe, both request forms, `bind_group`, `change_devices` |
| Endpoint handle: create, enroll and adopt managed groups, inventory and membership, checked sends with recovery, `messages`, history grants, attachments | None | Every command. Tested: create and reopen, inventory, `change_members`, `sync`, `poll`, checked and recoverable `send`, `send_operation`, `retire_sends`, `messages`, `observe_account`, inline history grants in both directions, and source archives with paged history grants in both directions across reloads |
| Owner handle and the sealed `owner_rpc` entry point | None | Every command. Tested: create and reopen, `group_setup`, application approval with denial and resume, local-owner routing, remote members through `owner_rpc`, and hosting through a relay's kind-2 channel with `host_lease` |
| Bootstrap and records handles | None | Compiled and served; not yet exercised by browser tests |
| Key provider (Keychain, Android `SealedKeyStore`) | n/a | Sealed vault under a data key wrapped by a non-extractable WebCrypto master key |
| Protected directories | n/a | A pool of OPFS sync access handles |
| Transport and approval callbacks | n/a | Synchronous `XMLHttpRequest` (worker) or fetch over `Atomics.wait`; a synchronous approval function |

### Why the crates did not run on `wasm32-unknown-unknown`

Every crate already type-checked for the target once a crate enabled getrandom's custom backend. The obstacles were at run time:

| Area | Problem | Resolution |
| --- | --- | --- |
| Threads | Each native handle runs on its own worker thread; `std::thread::spawn` is unsupported | On wasm32 only, a handle runs each operation inline on the caller's stack with the same reentrancy refusal ([worker/inline.rs](../ffi/src/worker/inline.rs)) |
| Filesystem | Leases, existence checks and the engine's lock file use `std::fs`, which always fails; `Path::is_absolute` is false for every path | The embedding host links `coppice_wasm_stat`, `coppice_wasm_lease_acquire/release` and `coppice_wasm_unix_time` over its private storage ([platform.rs](../ffi/src/platform.rs)) |
| Clock | `SystemTime::now` panics | The same host symbols supply the wall clock |
| SQLite | rusqlite uses sqlite-wasm-rs here, whose only VFS is in memory | A VFS over synchronous host files is the only VFS; the memory VFS is unregistered so no database can fall back to volatile storage ([vfs.rs](../browser/client/src/vfs.rs)) |
| getrandom | No backend on this target | `crypto.getRandomValues` through a host import |
| liboqs | The embedded build has no system RNG and exits on first use | `OQS_randombytes_custom_algorithm` routes key generation, signing and encapsulation to the same CSPRNG; liboqs sources are unchanged |
| Blocking I/O | The engine is synchronous: `Store::commit` is durable before it returns and `exchange` returns the reply. IndexedDB, fetch, WebCrypto and OPFS handle creation are asynchronous | Run in a dedicated worker with synchronous primitives (below) |
| Timers | None in the SDK | Not needed |

The desktop host (`desktop-host` feature) remains macOS-only and is not part of the module.

## Architecture

```text
page (React UI)                  dedicated worker                              module (wasm32)
connect.mjs  ── postMessage ──>  worker.mjs ─ coppice-client.mjs ─ request ─>  dispatch.rs (desktop-host language)
                                   │ OPFS sync access handle pool  <─ file_* ─  vfs.rs (SQLite) · vault.rs (key provider)
                                   │ IndexedDB master key (unlock once)          coppice-mobile C ABI, inline handles
                                   │ sync XMLHttpRequest / Atomics fetch <─ exchange ─ engine, liboqs, SQLite
```

1. **One request language.** `open(kind, slot, config)`, `call`, `account_request`, `owner_rpc`, `identity`, `probe`, `capabilities` and `close` behave exactly like the desktop host, which already backs Quorum's Electron main process on macOS. Only the host assigns paths and key namespaces (`<kind>.<slot>`), and each handle's key provider sees only its own namespace.
2. **Synchronous module.** All imports are synchronous, so the module needs no asyncify or JSPI. A dedicated worker supplies them: `FileSystemSyncAccessHandle` files and synchronous `XMLHttpRequest`, or `fetch` over an `Atomics.wait` bridge when the page is cross-origin isolated (Node uses that bridge). Calls are serialized per instance.
3. **Storage pool.** Creating an OPFS sync handle is asynchronous, so the worker opens a pool of handles up front and assigns names to them, as SQLite's `opfs-sahpool` VFS does. Each pool file has a 4096-byte header naming it. A sync access handle is exclusive, so the worker holding the pool is the origin's single writer. In-instance leases replace `flock`, and a name has at most one open SQLite connection.
4. **Several tabs.** Every tab's worker requests one Web Lock; its holder is the leader and the only worker that opens the pool. Followers forward requests over a same-origin `BroadcastChannel`, addressed to the announced leader, and queue for the lock. When the leading tab closes, the browser releases its lock and handles, and the first queued follower opens the storage, which recovers like a killed process. Holding the lock proves the old leader is gone, so its unanswered requests fail with `coppice_leader_changed`; the proxy never resends them, and retries rely on the SDK's idempotent sends. Handles are tokens of one leadership term (`<term>.<handle>`), so a stale token reports `closed` and can never reach a different handle. Each worker also holds a per-tab lock, which the leader uses to close a departed tab's handles and release their leases.
5. **Key provider.** Android's `SealedKeyStore` design: a non-extractable AES-256-GCM master key in IndexedDB wraps one random 256-bit data key, stored in the pool. The worker unwraps it once per instance and passes it to the module, which erases the copy. Every value is sealed with XChaCha20-Poly1305 in its own row, `version[32] ∥ nonce[24] ∥ ciphertext`, bound to its slot and version. SQLite's rollback journal makes each compare-exchange atomic. A missing master key or data key with existing files fails closed; nothing is recreated over them. Each endpoint or owner database and its witness (in the vault) are separate files, so the engine detects a restored copy of either one alone.
6. **Failure.** A panic aborts the instance (`coppice_worker_failed`). Storage is crash-consistent: discard the instance and start a new one over the same storage, as after a killed process.

## Security differences from the native apps

These are properties of the browser platform. They need a product decision before shipping and must not be described as native-equivalent.

| Native guarantee | Browser client |
| --- | --- |
| Keychain/Keystore keys, device-only and unavailable while locked | The master key is a non-extractable `CryptoKey` stored with the profile's site data. Script cannot export it, but any script running in the origin (XSS, a compromised dependency, an extension with access to the page) can use it to unwrap the data key. It is not hardware- or OS-keystore-protected. There is no lock state to honor |
| Data key held only by the provider process | The data key lives in the worker's linear memory for the instance lifetime, as Android's lives in process memory |
| Restoring a database or witness alone is detected | Same for endpoints, tested. Account and bootstrap state lives only in the vault, so restoring the vault rolls back their pins undetected, as restoring Android's provider files does. Restoring the whole origin storage (OPFS and IndexedDB together) is not detected, matching Android's November 25, 2026 decision; browser profile backups make such copies easier to obtain |
| Protected, backup-excluded directories | Origin storage can be cleared by the user or evicted under pressure unless the page obtains `navigator.storage.persist()`. Treat eviction as a lost device: recover with a fresh device, never by recreating keys |
| Host copies of seeds and plaintext can be erased | Module buffers are erased, but JSON strings in JavaScript are immutable and garbage-collected; seeds, private setup and plaintext copies in the page and worker cannot be reliably erased |
| Delivery traffic carries no cookies; redirects refused | `fetch` (Atomics path) omits credentials and refuses redirects. Synchronous XHR cannot omit cookies for a same-origin request and follows redirects before the response is checked; serve delivery from a credential-free origin |
| Signed application binaries | The module and scripts are only as trustworthy as the origin serving them; use a strict CSP and serve them from the application's own origin |
| liboqs qualified per native target | Portable C liboqs now runs NTRU key generation, encapsulation and Falcon signing in WebAssembly (interoperability verified against native). Constant-time behavior under browser JIT compilers is not qualified |

Coordination across tabs and owner hosting add three properties to review. Followers' requests, which can carry seeds and plaintext, are broadcast on a same-origin `BroadcastChannel` that every tab of the origin receives, not only the leader. Owner approvals in the worker bind every field of a decision except its signed `request` bytes, since a retried membership proposal carries a fresh randomized signature; the decision's own fields (author, checkpoint, sorted members, sequence, approval ID, or the inventory commitment) are what the page reviews. These approvals persist, sealed, across leader handovers, so an approval granted in one tab still applies after that tab closes. A hosted owner's lease registration exposes the hosting account and device to the account service and the relay, as it does for native hosts.

Electron can do better than the web for the master key: wrap the data key with `safeStorage` (Keychain, DPAPI or libsecret) through the preload instead of IndexedDB. That changes the key-provider trust boundary and is listed as a decision below.

## Changes to shared code

Native behavior and the public C ABI, Swift and Kotlin APIs are unchanged; every new path is compiled only for `target_arch = "wasm32"`.

- `engine/src/storage/sqlite.rs` (already a documented integration-patch file): on wasm32, the store lock comes from the host lease and the existing-database check from the host file size. The native check moved into an equivalent `nonempty` helper. `engine/src/storage.rs` shares that host file size within the engine on wasm32.
- `engine/src/archive/objects_sqlite.rs` (added to the documented patch list): on wasm32 the archive object store treats the host's rooted names as absolute instead of resolving them against a working directory, and reads file sizes from the host. Native code keeps `is_absolute` and `std::fs::metadata`. The VFS has no shared memory, so SQLite keeps this store in its rollback-journal mode on wasm32 rather than WAL; `synchronous=FULL` keeps it durable.
- `ffi/src/platform.rs` (new): `try_exists`, `is_file` and `since_epoch` call exactly the previous `std` functions natively and the `coppice_wasm_*` symbols on wasm32. The handle code calls these instead of `std` directly.
- `ffi/src/storage.rs`: a wasm32 `Lease` over the host lease. `ffi/src/worker.rs`: the threaded worker is unchanged and gated to native targets; `ffi/src/worker/inline.rs` (new) serves wasm32.
- `browser/client` (new crate) and `browser/build.py --client`.

## Remaining work, in priority order

1. **Security decisions.** (a) Whether a non-extractable IndexedDB master key is acceptable for the web, and whether Electron must use an OS-keystore-wrapped master key instead; (b) acceptance of undetected whole-origin rollback; (c) qualification of liboqs signing and KEM under WebAssembly JITs; (d) code-delivery integrity for the web build; (e) whether to require cross-origin isolation so delivery always uses fetch without cookies or redirects. Recommendation: allow Electron only with a `safeStorage`-wrapped master key, keep the web build behind an explicit risk acceptance, and require cross-origin isolation for production web delivery.
2. **Desktop integration.** An adapter so `quorum-desktop`'s account service can drive this host in a renderer worker with the same requests it sends the macOS desktop host; this also covers Windows and Linux, where no desktop host exists.
3. **Tab and proxy hardening.** Leader election, forwarding and handover are implemented and tested in Chromium. Every request is broadcast to all of the origin's tabs, which ignore those addressed elsewhere; a private MessagePort per tab would need a broker (a SharedWorker). Owner approvals, and denied proposals awaiting review, survive a handover: the leader keeps them sealed with AES-GCM under the non-extractable master key in IndexedDB (`indexedDbApprovals`, at most 256 approvals and 32 awaiting), and the tab that takes over loads them (`tests/browser-approvals.mjs`).
4. **Browser coverage.** Only Chromium (headless Chrome) and Node have run the module. Firefox and Safari, quota and eviction behavior, and `navigator.storage.persist()` handling need qualification.
5. **Remaining commands.** Exercise introductions, the recovery directory, bootstrap and records handles, attachments (including archived attachments), enrollment mailboxes and owner-managed groups for Spaces in the browser. Archive compaction statistics are a Rust-only API and are not exercised on wasm32.
6. **Background owner hosting.** `owner-host.mjs` hosts owners through the kind-2 host channel while a page is open, including re-registration after a relay restart. Availability while every page is closed needs another design: service workers cannot open sync access handles. The Quorum wake broker can send generic, content-free Web Push wakes to a page's service worker; the app verifies content only after it opens. [Web Push wakes](../../quorum-api/docs/web-push-wakes.md)
7. **Size and start-up.** The module is 8.3 MB (2.4 MB gzip, 1.5 MB brotli) and starts in about 0.5 s in Node; tune optimization level and stripping.
