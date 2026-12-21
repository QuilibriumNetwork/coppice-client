# Coppice for the web

This directory has two WebAssembly modules built from the SDK's pinned Rust and C sources:

- `coppice-client.wasm`, the [protected browser client](#protected-browser-client): accounts, owners and end-to-end-encrypted endpoints in a dedicated worker.
- `coppice-verifier.wasm`, a small [public verifier](#public-account-verification) for statements, child groups and group documents.

## Protected browser client

The client is the native SDK's C ABI compiled to WebAssembly. It accepts the request language of the macOS desktop host, so each handle is a native account, owner, bootstrap, records or endpoint handle with the same commands and replies (`{status, value}`) as Swift, Kotlin and `coppice-desktop-host`. Run it in a dedicated worker. Storage uses OPFS sync access handles; a non-extractable WebCrypto master key in IndexedDB wraps the vault's data key; delivery uses synchronous `XMLHttpRequest`, or fetch over `Atomics.wait` when the page is cross-origin isolated. Nothing goes to `localStorage` or `sessionStorage`. [Architecture, gap analysis and security differences](../docs/browser-sdk.md)

```js
import { connectCoppiceWorker } from './client/connect.mjs';

await navigator.storage.persist(); // Eviction loses the device; recover with a fresh one.
const coppice = connectCoppiceWorker(new Worker(new URL('./client/worker.mjs', import.meta.url), { type: 'module' }));
await coppice.start({
  wasmUrl: '/coppice-client.wasm',
  routes: { servers: { [release.server_identity]: release.delivery_url }, owners: { [ownerRoute]: release.server_identity } },
});
const account = await coppice.open('account', slot, {
  version: 1, application: 'quorum.account.v2', deployment,
  mode: { kind: 'create', seed: seedHex },
});
const { statement } = (await coppice.call(account.handle, { op: 'enrollment', seed: seedHex })).value.ok;
```

`open(kind, slot, config)` takes a 64-hex slot that the application maps to an account, installation or group; the host assigns the path and key namespace, so `config` must not contain `path` or `namespace`. Reopen with `mode: {kind: 'existing', …}` after a reload. `call(handle, command)` takes the [native commands](../docs/native-sdk.md#commands). An owner's approval callback denies every proposal the page has not approved. `approvals()` lists the denied proposals awaiting review; after the page's own consent flow, `approve(proposal)` and then resume the work (`resume_inventory`, `resume_change`). An approval binds every field of the decision except its signed `request` bytes, because a retried membership proposal is signed again with a fresh Falcon signature. Approvals live in the leading worker's memory and are lost when leadership changes. Retry an ambiguous send with the same sequence and bytes, exactly as on native.

Errors are sanitized `coppice_*` codes. A `coppice_worker_failed` instance is discarded; start a new worker over the same storage. Never log requests or replies.

### Several tabs

Every tab can start its own worker and use it at once. The workers elect one leader with a Web Lock; `start` resolves `{role: 'leader'}` or `{role: 'follower'}`. Only the leader opens the storage and runs the SDK. Followers forward each request over a same-origin `BroadcastChannel` and receive the leader's reply unchanged; only requests and replies cross it, never storage keys. Requests can still carry seeds and plaintext, so the channel is as sensitive as the page. Handles are tokens of one leadership term and work from any tab of the origin; `handles()` lists them. When a tab closes, the leader closes the handles that tab opened.

When the leader's tab closes, the next queued tab takes over and reopens the storage, which recovers as after a killed process. A request that was in flight at the old leader rejects with `coppice_leader_changed` and is never sent again. Reopen handles, because old tokens report `closed`, then retry explicitly: a send with the same sequence and bytes resumes the committed operation without duplicating it. Give every tab the same `start` options.

### Owner hosting

[owner-host.mjs](client/owner-host.mjs) hosts member-held owners through the relay's kind-2 host channel while a page is open, as the native apps' `CoppiceOwnerHost` does. It signs a short-lived lease with the owner's `host_lease`, registers it through your account service with a fresh account request proof (`POST /v2/messaging/owner-host`), polls for sealed requests, answers them through `owner_rpc`, replays an unacknowledged answer, and registers again when the relay reports an unknown lease, for example after a restart. In a page, pass the worker proxy as `client` and `(route, bytes) => coppice.hostExchange(route, bytes)` as `exchange`. Run one host per origin, such as under a Web Lock in the leading tab. Hosting while every page is closed is not supported.

Node can host the same module for tests and tools with `client/node.mjs`; its `testMasterKeys` file store is for tests only.

Node can host the same module for tests and tools with `client/node.mjs`; its `testMasterKeys` file store is for tests only.

### Build and test the client

```sh
python3 build.py --client
python3 build.py --client --clippy   # wasm32 Clippy for the client, SDK and engine
cd client
node tests/client.mjs ../../build/browser/coppice-client.wasm
node tests/browser.mjs ../../build/browser/coppice-client.wasm       # headless Chrome
node tests/browser-tabs.mjs ../../build/browser/coppice-client.wasm  # several Chrome tabs
node tests/browser-approvals.mjs ../../build/browser/coppice-client.wasm  # approvals across a handover
node tests/owner-host.mjs ../../build/browser/coppice-client.wasm    # relay owner hosting
node tests/browser-owner-host.mjs ../../build/browser/coppice-client.wasm  # owner hosting in Chrome
node tests/dev-server.mjs ../../build/browser/coppice-client.wasm    # needs a running local stack
cargo test --offline -p coppice-browser-client
```

The Node tests run the native SDK in `examples/native_peer.rs`, which serves the delivery wire protocol over loopback HTTP from the engine's delivery service and a member-held owner and accepts the same request language. They cover the native root and device statements, request proofs, reloads, a second writer, lost or wrong master keys, a lost data key, tampered and swapped vault values, rolled-back endpoint databases and vaults, two-way messaging, lost acknowledgments, a process killed during an upload, account-bound direct conversations with revocation, history grants, archived history paged between WebAssembly and native source archives across reloads, and an owner hosted in WebAssembly approving a native member. The Chrome test runs the worker with real OPFS, IndexedDB and XHR and reloads the page. The tab test opens several Chrome tabs over the DevTools protocol, closes the leader during a held upload and checks the takeover, the clear failure, the single retry and handle release. The owner-host test hosts a browser owner for a native member through a private relay that it restarts, and through the local stack's relay and Quorum API. The development-server test sends over HTTPS through the local Quorum delivery service. The client is not yet qualified for Firefox or Safari, and its key storage is weaker than the native keystores; see the [security differences](../docs/browser-sdk.md#security-differences-from-the-native-apps).

## Public account verification

A browser or Electron renderer can authenticate the current device statement for a known Falcon root using the same Rust account code and pinned Falcon implementation as the native clients. The caller supplies an independently selected application, deployment and 897-byte public key. For a Quorum name, that key can come from the checked QNS record for the requested name.

```js
import { createAccountVerifier } from './verifier.mjs';

const verifier = await createAccountVerifier(wasmBytes);
const { account, digest, revision } = verifier.verifyStatement({
  application: 'quorum.account.v2',
  deployment: release.deployment,
  publicKey: qnsRecord.resolveKey,
  statement: signedStatementBytes,
  previous: lastWitnessedStatementBytes,
});
```

Load the trusted local `coppice-verifier.wasm` in a worker. Pass the UTF-8 JSON bytes for the signed statement. The public key and deployment accept hexadecimal strings with an optional `0x` prefix, or a `Uint8Array`. The account and digest return as lowercase hex. The revision returns as a `BigInt`.

Omit `previous` when authenticating an independently obtained snapshot. To advance an existing pin, pass the exact previous statement bytes. The verifier checks both signatures, the root, deployment, next revision and previous digest. The caller owns checkpoint persistence, freshness and any consent to communicate. Quorum’s preserved Ed448 aliases use its separate continuity proof.

The same verifier accepts child group certificates signed by a native owner. Supply the parent group ID and authority pinned during enrollment, the child group ID and authority from the invitation, and the application context digest recomputed from the displayed metadata. Each authority accepts up to 256 KiB. A valid certificate returns `true`. Verification failures throw.

```js
verifier.verifyChildGroup({ parent, parentAuthority, child, childAuthority, context, signature });
```

Verify a versioned application document by supplying the independently pinned group, owner and scope, the digest of the canonical document, its revision and its signature. Pass the revision as a positive `BigInt` or a safe integer. The caller keeps the most recent verified revision and digest in protected storage.

```js
verifier.verifyGroupDocument({ group, owner, scope, digest, revision, signature });
```

The module accepts public inputs and verifies signatures in memory. It holds no private state and has no entropy source; use the protected client above for accounts and conversations.

### Build and verify

Install the Rust `wasm32-unknown-unknown` standard library, Zig, CMake, Make and Node. With the locked Cargo dependencies cached, run the following commands from this directory.

```sh
python3 build.py
node tests/verify.mjs ../build/browser/coppice-verifier.wasm
```

The test signs successive device rosters with the native SDK and checks them in WebAssembly. It covers additions, revocation, substitution of the expected root or deployment, mutated signed fields, rollback, skipped revisions, signed forks and malformed or oversized inputs. The build uses the portable C implementations in the pinned liboqs checkout. The verifier module performs public verification only; the client module also generates keys, signs and encapsulates with the same portable code, which is interoperability-tested but not yet side-channel qualified under WebAssembly JITs.
