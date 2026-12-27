# Integrating Coppice into a client

Use Coppice beneath your application's account and conversation services. The
library owns encryption, authenticated membership, protected protocol state and
durable ciphertext retries. Your application owns identity discovery, enrollment
coordination, message formats, permissions, networking and UI storage.

This guide follows the current C/Swift/Kotlin API. See the [native SDK reference](native-sdk.md)
for schemas, linking, bounds and ownership. The Rust API, `coppice_client`, also
provides jobs not yet exposed through the native bindings. Names such as
`send(...)` below denote JSON operations passed to a handle's `call` method.

## 1. Connect the host

Link `coppice-mobile` and include the shared Swift or Kotlin bindings. Put a typed,
asynchronous application service around their blocking `open`, `call` and `close`
methods. Calls belong off the UI thread. Commands are UTF-8 JSON; IDs are lowercase
hex, byte fields are hex, and successful replies wrap their result in `ok`.

| Touch point | Host responsibility |
| --- | --- |
| `CoppiceKeyProvider` | Independent protected storage with durable compare-and-exchange. Use the supplied `CoppiceKeychain` or Android `CoppiceKeyStore` where appropriate. |
| `CoppiceStorage.directory` | Obtain a private, backup-excluded location. Give each account, group endpoint, bootstrap request and owner its own stable path and key namespace. |
| `CoppiceByteTransport.exchange(kind, route, request)` | Resolve authenticated routes, exchange bounded opaque bytes and enforce deadlines. Kind 0 is delivery; kind 1 is sealed owner governance. With `"together":true` in an endpoint's configuration, kind 2 carries several delivery requests to send at the same time, which saves many round trips when receiving keys are uploaded; `coppice_mobile.h` has its framing. Do not attach account cookies, tokens or identifying headers to delivery traffic. |
| `CoppiceApprovalPolicy.authorize(decision)` | On an owner device, check a complete proposal against authenticated identities and previously recorded consent. Deny unknown or unavailable decisions. |

In a web page or Electron renderer, `coppice-client.wasm` supplies these touch points in a
dedicated worker: OPFS storage, a vault whose data key is wrapped by a non-extractable
WebCrypto master key, synchronous delivery and an exact-proposal approval list. Its
requests are the desktop host's (`open(kind, slot, config)`, `call`, `account_request`,
`owner_rpc`), and the commands below are unchanged. Read the
[browser security differences](browser-sdk.md#security-differences-from-the-native-apps) first.

Callbacks must not wait for UI or reenter the SDK. Use `CoppiceOwner.openEndpoint`
for local owner routing. For remote clients, your host forwards sealed RPC into
owner `handle(bytes)` and returns its sealed reply. Remote routing and background
availability remain host responsibilities; direct networking provides no anonymity.

## 2. Create or reopen an account device

Choose a permanent `application` identity domain, such as `com.example.chat`, and
an independently configured nonzero `deployment` ID. Validate the recovery phrase
and derive its 64-byte BIP39 seed in the host. The SDK accepts that seed as hex;
the application domain is part of the stable root identity.

1. Call `CoppiceIdentity.call` with `derive(application, seed)` to obtain the public
   `account` ID and root `public_key`.
2. Open `CoppiceAccount` with `version:1`, `path`, `namespace`, `application`,
   `deployment`, and `mode:{"kind":"create","seed":"HEX"}`. This durably creates
   a random device credential; the SDK does not store the seed or root private key.
3. Fetch the account's current signed statement from your discovery service.
   Verify the expected account/domain/deployment, then call account `observe`.
   An established pin advances through consecutive revisions; fetch missing
   revisions instead of skipping them. A fresh device can first pin the current
   verified statement.
4. Call account `enrollment` with `seed` and `previous` (null for first registration).
   Publish its returned statement through your account service, then `observe`
   the accepted statement. Preparing a statement does not advance the local pin.

After an uncertain publication, read discovery again. If it already authorizes
the saved device, observe that statement. Otherwise retry from the verified current
revision using the same saved device. Never generate a replacement credential just
because an HTTP response was lost.

On ordinary startup, open with `mode:{"kind":"existing","account":"EXPECTED_ROOT"}`;
no seed is needed. Account `request(statement, method, target, body, timestamp)`
signs exact application HTTP bytes. Retries use fresh proofs. Your server must
require the current authorization and durably consume proof nonces:
identity `verify_request` performs cryptographic checks, not replay storage.

## 3. Create or join a conversation

**Create:** the owning device opens `CoppiceOwner` in create mode. Owner `status`
returns the group ID, public anchor and contact. `group_setup` returns private
bootstrap material for the owner's fresh endpoint and a `delivery` configuration
for your service-provisioning path. Keep owner signing state on the owner's device.

**Join:** authenticate the intended group and owner anchor independently, then:

1. Open `CoppiceBootstrap` in create mode with the pinned `group` and
   `owner_public_key`. Send its public `status.request` through your authenticated
   enrollment channel. The owner must authenticate that request's recipient.
2. Owner `issue_bootstrap(request, expires)` invokes the approval policy and returns
   a recipient-encrypted invite. Recipient `accept(invite, now)` checks its pins,
   recipient binding and expiry. Both sides use agreed, trusted clock units.
3. Open `CoppiceEndpoint` in create mode with the accepted `bootstrap`, verified
   `owner_contact`, pinned delivery `server`, and an immutable `audience`:

   - `group`: membership follows the owner policy.
   - `direct`: fixes two distinct account roots for the conversation.
   - `account_sync`: fixes one account root for its independently enrolled devices.

4. After the endpoint is durably created, `retire` the bootstrap request. Obtain an
   endpoint `join_request`, then use account `bind_group(statement, group, offer)`
   to sign its exact private offer. Verify these bindings before approving members.

**Bootstrap acceptance alone grants no membership or message/history keys.** Your
private coordinator must finish receiving-inventory provisioning and admission:

| Operation | Coordination work |
| --- | --- |
| `plan_inventory(members)` | Persist one exact plan and its publishers for the ceremony. |
| `provision_inventory(plan, offers, producer, tickets)` | Coordinate each required publisher for each producer; forward returned deliveries privately to their named recipients. |
| `accept_inventory(requests)` | Import recipient deliveries, collect updated offers/readiness and drive reported follow-up work. |
| `change_members(members, policy)` | Finalize authorized membership after inventory is ready; other endpoints synchronize the change. |
| `resume_inventory`, `resume_change` | Resume prepared work after interruption instead of starting a conflicting ceremony. |

The host persists the private coordination queues and consent. Do not publish
offers, account/member mappings or recipient queues on public delivery routes.
Use identity `verify_binding` with independently expected identity context;
an account's self-consistent signature alone does not establish the intended peer.

## 4. Send, receive and update the UI

Encode your own versioned message envelope as bytes. Posts, edits, reactions,
receipts and settings updates are application payloads; Coppice does not interpret
their product semantics.

For fixed audiences, refresh both accounts' current statements (one for account
sync), advance endpoint pins with `observe_account`, and supply authorization for
the complete encryption-era roster. Omit `authorization` for a plain `group` audience:

```text
authorization = {
  statements: [current signed account statements],
  members: [{binding: verified group-device binding, offer: exact private offer}, ...]
}
```

The following is application pseudocode; `call` serializes JSON and unwraps `ok`:

```text
sequence = persistDraftAndAllocateSequence(conversation, immutableEnvelope)
result = call(endpoint, {op: "send", sequence,
                         bytes: hex(immutableEnvelope), authorization})
persistOperationReceipt(sequence, result.operation)

call(endpoint, {op: "poll"})
page = call(endpoint, {op: "messages", after: savedCursor, limit: 32})
verifyAuthorsAndApplyPermissions(page.messages)
commitUiProjectionAndCursorTogether(page.messages, page.after)
```

Persist drafts and the sequence allocator in protected application storage. After
any ambiguous send result, retry the **same sequence and bytes**; use
`send_operation` with the saved `bytes` to inspect the operation and verify that
its committed intent matches the exact draft. This read does not upload or advance
counters; a sequence match alone is not enough to attach a receipt to a draft.
Coppice reuses committed ciphertext.
`abandon_send` can cancel only an operation without committed ciphertext. Allocate
a new sequence for a changed draft; never reuse one. Call `retire_sends(through)`
only after durably resolving every earlier draft. Upload acknowledgment is distinct
from recipient delivery/read receipts. Incoming pages exclude your own sent
plaintext; project it from your saved draft and operation receipt.

Received `sender` identifies a Coppice member. Resolve it through verified account
bindings before displaying authors or applying permissions. Do not trust an author
claim inside the application payload. Save the projection and cursor atomically so
restart can safely replay committed messages.

## 5. Maintain membership, history and lifecycle

Drive `sync`, `poll`, `retry`, `flush` and `refresh_keys` through one application
scheduler per endpoint; use `receive(bytes)` for externally delivered frames.
Follow continuation/dependency reports. Foreground, push wakes and background jobs
share one writer. Managed groups default to a fresh owner confirmation on each new
send. Set `sync_before_send:false` on a managed endpoint to check the published
owner-signed checkpoint through delivery and allow sends while the owner is
offline. A verified newer checkpoint persists across reopen and requires its
corresponding keys. A relay can delay the first observation of a removal.
Fixed-account DMs keep their own device authorization checks.

Account `change_devices` signs a complete replacement device list using the seed
and pinned previous statement. Publish and observe it, then update affected group
memberships/inventory. A fixed two-account conversation cannot add a third root;
create a new conversation. Account `retire` deletes local credentials only—it does
not publish revocation or remove group membership.

History requires separate consent: `grant_history(recipient, first_era, last_era,
authorization)` returns a private retrieval request; forward it to that recipient
for `accept_history`, then `read_history`. Read results through `messages`.
Choose retention explicitly: `none`, `all_retained`, or a `window` measured in
authenticated eras, not elapsed days.

Close handles explicitly, and reopen existing state after restart. Current native
bounds are eight live handles combined and two queued operations per handle, so
pool inactive conversations. Locked storage defers work. Missing keys or rollback
must not trigger automatic recreation: seed recovery authorizes a **fresh device**,
followed by enrollment and explicit history grants. It cannot restore sender state
or lost owner authority.

## Coverage to account for

Native bindings currently cover accounts, owner hosting, bootstrap, basic
enrollment, messaging and inline history. Advanced attachment/archive jobs, durable
enrollment-coordinator bindings and owner succession remain Rust-only. The current
native endpoint limits include 128 members and at most 1 MiB per message; qualify
your application's group sizes and workload rather than treating bounds as scale
measurements. See [verification and platform qualification](verification.md) before
shipping, and the [API reference](native-sdk.md) for the full operational contract.


### Canonical local-send history

Application encryption now commits a local `ReceivedMessage` alongside the immutable ciphertext and outbox (and the durable send operation when used). Despite its historical name, this storage callback covers both sent and received application bytes. Use its authenticated `sender` to determine the original author. The message ID and era are those of the committed ciphertext; do not infer them from a later current session. A failed final transaction exposes neither a local message nor an outbox entry, while a lost post-commit reply recovers both. Counter reservation alone creates no history entry. Retained plaintext remains outside live forward secrecy, and send-operation retirement does not erase application history. No Quorum payload schema enters the SDK.
