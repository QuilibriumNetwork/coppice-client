# Integrating Coppice

Use `Driver<S, T, A>` as the device API. It owns a `Client<S>` and automates
control publication, registration of rotated delivery capabilities, directory
lookups, sender updates, contribution dependencies, durable pending work and
outbox acknowledgements. It has no runtime dependency. Run it in a serialized
worker; asynchronous applications can bridge its synchronous I/O traits to their
own runtime. Concurrent writers must never share a sending identity.

```rust,ignore
let mut device = Driver::new(client, delivery, governance, DriverOptions::default())?;
device.sync()?;                       // latest prepared entry, independent of archives
let (message_id, _) = device.send(b"hello")?;
let report = device.poll()?;           // one bounded shared-mailbox page
// Event::Message is a notification: Store::commit has already persisted the plaintext.
```

`Driver::client_mut()` provides optional explicit lifecycle operations. The host
never constructs a roster proof, KEM wrapper, ratchet update, readiness message or
archive envelope. `Client` remains available for applications needing their own
scheduler.

## Boundaries the application implements

| Boundary | Application duty | Included adapters |
|---|---|---|
| `Store` | Atomically commit opaque state, verified application messages and a rollback witness; retire superseded keys. | `MemoryStore`; optional `SqliteStore<W>`. |
| `RollbackWitness` | Keep one independent, durable snapshot key/revision; atomic compare-and-swap and retirement of the old value. | `MemoryWitness` for tests; `FileWitness` for an independently protected key directory. |
| `KeyStore` | Atomically read/replace current independent secrets without retaining their history. | `MemoryKeyStore`; native macOS `AppleKeychain`; `KeyStoreWitness` bridge. |
| `DeliveryTransport` | Exchange opaque request/response bytes over source-IP-hiding transport without member/account headers. | `RemoteDelivery<T>`; `MemoryDelivery::handle` as a service reference. |
| `AuthorityTransport` | Exchange opaque private-governance RPC bytes, separately from chat submission. | `RemoteMembership<T>`; `AuthorityServer::handle`. |
| `ApprovalPolicy` | Approve cohort/membership decisions on the member-held owner device. | `OwnerGovernance`; sealed RPCs and authenticated private roster requests. |
| Private enrollment | Authenticate bootstrap, device offers and recipient-addressed enrollment deliveries. | `GroupConfig`, `JoinRequest`, `InventoryPlan`, `EnrollmentDelivery` private encoders. |
| `EnrollmentExchange` | Lease a prepublished signed offer atomically per `(member, work)` and durably queue private deliveries idempotently. | Application-defined; no chat-submission identity headers. |
| `ReplicaNetwork` / `ReplicaStore` | Bridge a self-hosted libp2p swarm and local server resource/retention policy. | `ReplicaServer`, `SqliteReplicaStore`, `ReplicatedDelivery`; see [replication](replication.md). |

Alternatively implement `Transport` and `MembershipService` directly. `Fetch` and
`Outbound` contain every field needed by those adapters. Remote adapters frame and
pad all successful requests and responses to multiples of 128 bytes; malformed,
oversized, noncanonical or incorrectly padded responses fail closed. Transport
errors use the host's RPC error channel and must avoid identifying metadata.
Successful opaque RPC payloads are bounded to 8 MiB including padding. Transport
implementations must bound incoming network bodies before allocating them.

## Enrollment and inventory

1. Pin the independent authority's Falcon public key in `GroupConfig`. Exchange
   `to_secret_bytes()` only through authenticated private setup. Each device gets
   its own new identity and store. The delivery service gets only
   `config.delivery_config()` through its administrative bootstrap channel.
2. Collect each device's `join_request()` privately. Authenticate who is being
   admitted. Create `InventoryPlan::new(member_ids)` and privately distribute it
   to the fixed cohort. The plan assigns each distinct tree audience to one of
   its holders, including singleton fallback, with no duplicated ancestor pools.
3. For each eligible producer, each `plan.publishers()` device calls
   `provision_inventory(&plan, &fresh_offers, producer, tickets)`. Use
   `plan.required_offers(publisher, producer)` to collect only the needed peer
   offers; unrelated members' public-key offers need not be redistributed.
   `required_offers(publisher, producer)` also includes the producer, whose offer
   can be consumed by a metadata-only package; refresh offers for every delivery recipient. Forward the
   returned `EnrollmentDelivery` messages to their named recipients through the
   private setup channel. Recipients call `accept_inventory`. Fetching pool boxes,
   checking every key pair, consuming the old enrollment key, producing a fresh
   offer, and emitting readiness are automatic and atomic.
4. After recipient acceptance, call `acknowledge_enrollment(request.selector)` on
   the publisher. Collect fresh offers before the next ceremony. `resume_inventory`
   recovers both a prepared authorization request and private forwarding messages
   whose service upload already finished. Retry private deliveries unchanged.
5. Poll the shared mailbox until readiness has been processed by the eligible
   producer. `poll` handles one bounded page per call; schedule additional calls
   while work is arriving. Only the producer needs the complete readiness set.
   There is no readiness acknowledgement during later offline return.

`prepare_cohort`/`provision_path` remain conveniences for path-only experiments.
They generate overlapping fresh cohorts and do not replace complete fallback
provisioning. A join uses fresh immutable cohorts; it never relabels an old
scope or gives the joiner old receiving keys. Register privately authenticated
fresh offers with `client.register_join_requests` if they did not participate in
the author's own setup ceremony. Prepare alternate producers separately; a
producer never borrows another producer's unused tickets.

### Replenishment and retirement

Before going offline, `client.reserve_enrollment(count)` creates up to 256
independent one-use enrollment offers. Publish these only through the private
enrollment exchange. `enrollment_reserves()` recovers the same public offers after
restart. They are for receiving-inventory provisioning; their history-enrollment
fields are not independently reserved history tickets. A leased offer must stay
bound to its work ID across retries, never be handed to a second ceremony.
Recipient-concealed enrollment can try the current key and reserved offers. Each
trial counts against `Limits::work_per_receive`; scanning all 256 reserves needs
at least 257 work units. Size reserves and receive budgets together rather than
increasing either bound independently.

Call `maintain_inventory(InventoryPolicy)` periodically on each eligible producer.
It forecasts complete available entry/contribution covers, persists a low-water
maintenance plan, and returns signed `InventoryWork` for its named publishers.
Forward the private encoded work to those devices. A publisher calls
`execute_inventory_work(&work, &mut exchange)`; the driver validates the work,
leases only required offers, authorizes/publishes the immutable pools and queues
recipient deliveries. The exchange must acknowledge only durable queueing.
Recipients import via `accept_inventory`, which validates pools and emits
readiness. Retries reuse the durable generation, ciphertexts and leased offers.

Reserves permit provisioning to be **queued** while a holder is offline. A pool
is not usable until every required holder actually imports and emits readiness.
Old safe pools remain available during this delay. Prepublished private keys
exposed in an earlier compromise are not post-compromise recovery entropy.

The producer automatically completes maintenance only once every planned scope,
purpose and publisher has the requested ready inventory. It then emits signed
retirement notices for its preceding catalogs. `Retirement::PreserveUnread`
erases unreserved old private tickets but retains reserved/published tickets for
delayed entries and contributions. `AbandonUnread` is an explicit destructive
choice for that local backlog. Reservations, replay markers and public-key alias
checks survive retirement; consumed keys never reappear. `prune_retired_inventory`
can discard retired public catalog caches when no corresponding private keys
remain. Public evidence can still be fetched for delayed record validation.

`inventory_status(forecast)` exposes entry/contribution cover rounds, private
ticket count, reserves and historical free slots. Forecasts are bounded estimates
for that producer/current audience, not a promise for every future exclusion.

## Membership and restart

`change_members(ids, policy)` prepares a full exact cover, asks independent
governance to finalize, uploads the common entry and wrappers, and enters through
the author's own wrapper. `resume_change()` recovers a prepared request. If the
certificate was already attached and preparation is complete, use `flush()` and
`sync()` to finish after a crash. `abandon_proposal()` explicitly discards a
rejected proposal while preserving burned reservations. No cancellation restores
a ticket or a sender counter.

Ordinary return uses a fresh head, one batch of known wrapper selectors, one
common ciphertext and one blinded membership proof. It does not read a full
roster or replay skipped eras. Unknown senders publish encrypted credentials with
proofs automatically. Complete private rosters are fetched only when management
or contribution validation needs them. New entries publish encrypted roster
evidence under the era directory capability; members verify it against the signed
checkpoint and can refresh while the owner is offline. Legacy/missing evidence
can fall back to a member-authenticated owner query.
If a provisioned device missed its first entry and has no assigned-slot cache,
the driver falls back from an absent credential object to a blinded roster search.
It uploads one candidate leaf hash per slot (32 bytes each) and the service finds
and proves its slot without learning the credential. This cold path uses one
extra request and O(capacity) service work; cached return stays at four requests.
Low-level schedulers call `fetch_fallback` on an empty object response.

Relay-held roster evidence requires that era's private directory capability.
Owner fallback additionally requires an exact-era member signature; delivery
tokens known to servers cannot authorize roster reads.

`change_members_with_capacity(ids, policy, larger_power_of_two)` authorizes an
explicit directory expansion as a fresh era. Existing slots/blinds stay stable;
old sessions and proofs remain scoped to their own capacities. Maximum accepted
historical capacity is 65,536. The previous 4,096 limit was an allocation bound
on ever-assigned slots, not a cryptographic population limit. Churn consumes
slots even when the active group stays small. Growth must occur before the next
admission would exceed capacity. `client.invitation_config()` supplies the current
privately shared bootstrap settings for new devices, without current live roots.
Ordinary transitions reject shrinking/reassignment. The explicit fresh-inventory
compaction lifecycle can shrink or densely reassign slots while preserving old
unread contexts; see [directory compaction](lifecycle.md#explicit-directory-compaction).
Active inventory cohorts remain capped at 4,096; RPC and local-state limits may
bind earlier. See [consistency notes](finality-and-metadata.md) for membership forks.

`sync_before_send` optionally makes freshness a prerequisite for every send. It
blocks sends during a partition. Otherwise only informed devices can enforce a
removal. Delivery services validate the current finalized live-upload capability;
old-era unsent outbox records can consequently be rejected. Preserve those
immutable records until the application explicitly chooses to abandon them;
never re-encrypt with restored counters.

Reopen with `Client::open(store)`. Device state includes pending ciphertexts,
consumption markers, exact outbox bytes, enrollment forwarding state, replay
state and the mailbox cursor. UI message storage is separate from event delivery:
events may be repeated or lost across application crashes, so query/deduplicate
using committed message IDs. Outgoing plaintext belongs to the calling application;
the library atomically stores incoming verified plaintext.

## Durable SQLite

Enable `features = ["sqlite"]`. Rust 1.89+, CMake and a C compiler are required.
The database is encrypted by the adapter, not by a SQLCipher extension.

```rust,ignore
let witness = FileWitness::open(independently_protected_key_directory)?;
let store = SqliteStore::open(database_path, witness, retained_message_key)?;
let client = Client::open(store)?; // Client::create on first enrollment only
```

Alternatively, let the independent provider manage both the rotating witness and
retained message key:

```rust,ignore
let keys = AppleKeychain::new("org.example.chat.coppice")?; // macOS + apple-keychain
let store = SqliteStore::open_with_key_store(database_path, keys, "device-unique-name")?;
```

The namespace must be unique and stable per database. Missing keys for an existing
database fail closed. `AppleKeychain` uses native data-protection Keychain,
device-only/non-synchronizing entries and noninteractive access while unlocked.
An entitled application host is required; OS denial is an error, never a file
fallback. The provider was compiled here; live OS keychain operations still need
validation in that host. Generic OS keychains do not provide a hardware monotonic
counter or a guarantee against restoring their own backing storage.

`retained_message_key` is an application-managed 32-byte key, needed after restart
for retained plaintext. Protocol snapshots use a new independent random key on
every commit, held only in the rollback witness. That key seals a manifest of
independently encrypted 64 KiB state blocks. A block/key is reused only for
identical bytes at the same position; any changed block gets an independent key.
Old changed-block keys are absent from the new manifest. Endpoint saves now use
field-aligned sections and reuse unchanged COW tables at a verified revision,
reducing serialization and old-state decryption as well as disk writes. The
optional decoded cache checks the witness on every read. Changed fields/session
data and limit scans still cost CPU. Legacy whole/block snapshots remain readable;
see [section persistence and erasure](lifecycle.md#compact-evidence-and-endpoint-persistence).
The SQLite candidate transaction
is durable before witness advancement. A crash before that advancement selects
the old snapshot and hides candidate messages; a crash afterwards selects the
new snapshot and messages. Exclusive locks serialize writers across that boundary.
`message_page(cursor, limit)` reads bounded pages of committed messages.

Never back up/restore the witness alongside the database. `FileWitness` provides
owner-private files, locking, atomic replacement and fsync, but ordinary files
cannot establish physical erasure or defeat rollback of that key directory.
Implement `RollbackWitness` with the deployment's keystore/hardware facility when
those stronger guarantees are required. A CAS failure must leave the old value
in place or make subsequent `load()` reveal the durably committed new value.

`OwnerGovernance<S,P>` keeps `DurableAuthority<S>` on a member-held owner device.
It supplies authenticated encrypted RPCs through arbitrary servers. Delivery
capabilities alone cannot retrieve private rosters: Driver sends member-signed
requests automatically. See [owner governance](owner-governance.md). The log persists approved immutable catalogs,
finalized heads and historical management views through the same storage contract.
Its explicit `ApprovalPolicy` runs on the owner endpoint, never at an untrusted
relay. It remains a consistent-log trust model, without Byzantine member consensus
or independent audit. Owner-authorized rotation is described in the
[lifecycle integration guide](lifecycle.md). The reference libp2p host forwards sealed owner RPCs.

## Backlog, limits, archives and retention

Eight previously installed live sessions are retained by default. Delayed frames,
updates and contributions are routed to their own session and cannot rewind the
current era. Entering a ninth past era defers instead of silently deleting unread
keys. Use `retained_eras()` and explicitly `forget_era(id)` to abandon one past
backlog. Skipped keys expire after 30 minutes of local derivation time; supply a
persisted monotonic clock via `tick`. Returning directly into a never-installed era
does not recreate the live keys of intervening eras.

Missing objects appear in `DriverReport.unavailable` and remain pending. Retry
with `retry()` after availability changes. `BudgetLimited` leaves authentic
ciphertexts pending; use `client.set_limits` to increase local budgets (roster
capacity changes only through an authorized era), or explicitly forget
unread state before retrying. A full pending queue returns `Error::Limit`; its
mailbox cursor is not advanced. `WorkRemaining` requests more local scheduling.
The driver bounds dependency-resolution passes, per-call downloads, outgoing
records and mailbox page size. Core limits independently bound keys and state.

History remains separately scheduled from live entry. `prepare_history_grant`,
`accept_history_grant_from` and `read_history_page` provide explicit immutable
exports, recipient binding, original sender authentication and atomic page cursors.
Forward the issuer's `outbound.retrieval_request()` privately. Legacy `grant_history`
and `read_history` remain available with the old 2,048-capability grant bound;
no-argument discovery is a legacy path. Explicit `forget_history` never broadens
an authenticated source window. Embedded attachment capabilities survive history
unchanged; downloads remain independently paced. See the [format and job contract](history-design.md).

The service stores immutable records by ID and selector, indexes shared mailboxes
and `retention` buckets, and retains the transitive closure of `dependencies`.
Message dependencies use shared group-era control buckets so public retention
metadata does not reveal sender-lane predecessor links. Grants similarly retain
a shared archive bucket rather than exposing their private range. This is
conservative storage: a retained message can retain all controls in its era and
all group inventory manifests/readiness, and a grant can retain all group archive
objects. Unaccepted enrollment packages retain their referenced encrypted pool
boxes. Entry control buckets also retain encrypted first-entry credential records. `MemoryDelivery::retain(roots)`
is a volatile reference. `SqliteReplicaStore` persists server objects/indexes,
outboxes, local stream IDs and tombstones; `ReplicaServer::collect` adds local
minimum-age/dependency retention. Choose roots and a horizon suitable for offline
members, and periodically reconcile missed gossip.

New private controls use `CoppR4D2`; payload/legacy records retain `CoppR4D1`.
Endpoint snapshot version 8 automatically migrates version-2/3/4/5/6/7 state with ratchets,
immutable retries and consumption markers preserved. New era authoring requires
scoped receiving metadata; replenish legacy pools before it. Already finalized
legacy entries remain readable, while an unfinalized legacy proposal must be
abandoned/reprepared with fresh inventory. Membership changes salt active and
empty directory leaves and republish the hash directory; unchanged-membership
renewals reuse nodes.  Earlier
`CoppR004`/version-1 research groups and snapshots are rejected; start a fresh
research group. Public-key algorithms and exact key/signature encodings remain
NTRU-HPS-2048-677 and Falcon-padded-512.


## Paged history and embedded attachments

Use `prepare_history_grant` for new explicit exports. Privately forward the root's
`retrieval_request()` to the recipient's `accept_history_grant_from`; its
`HistoryAvailable` event supplies the durable grant cursor. `read_history_page`
imports at most 64 original signed messages per call. `history_progress` and
`resume_history_grant` support restart without regenerating ciphertext. Import
commits plaintext and progress in the same Store transaction.

Use `driver.create_content_jobs(separate_store)` and a separate witnessed namespace
for attachments. Prepare a length/filename/media type with `prepare_attachment`,
write fixed chunks through the driver's `write_attachment_chunk`, then call
`finish_attachment`. The returned `Attachment` can only be obtained after durable
chunk/manifest acknowledgments. Embed references in `MessageContent::new` and call
`send_content`. A history export preserves exactly those original content bytes.

The recipient decodes authenticated content with `MessageContent::from_message_bytes`,
starts `prepare_download`, and calls the driver's `read_attachment_chunk`. Write
verified bytes at `index * ATTACHMENT_CHUNK_BYTES` and durably persist the sink
before `acknowledge_chunk`. Retry the same index after an interrupted sink write.
`download_complete` requires all authenticated chunks and the final plaintext
commitment. Missing files do not delay text or history. Cancel via `forget`.

Upgrade serving relays/recipients to support D2 record kinds 17–19 before enabling
these APIs. See [formats, bounds and retention tradeoffs](history-design.md).


## Separately stored source history

Create/reopen a distinct witnessed source root Store plus `ArchiveObjects` through
`create_archive_vault` / `open_archive_vault`. The endpoint permanently binds its
vault ID. `send_archived`, `send_content_archived`, `receive_archived` and
`poll_archived` automate bounded copy-before-retirement handoff; `archive_history`
is the explicit maintenance alternative. Missing/failed storage never silently
drops the only staged copy. The live archive limit becomes a staging budget.

With a bound vault, use `begin_history_export`, repeat `advance_history_export`
until `root_ready`, then `finish_history_export` and privately forward the returned
root request. Progress/outbox are durable and each advance builds at most one page.
Local browsing uses `begin_archive_read` / `read_archive_page`, without a grant.
Range deletion uses `forget_archived_history` / `continue_archive_forget` and
cancels all source export/read views before path-key retirement. Do not invoke
inline source grant/read/forget APIs after binding; they reject to prevent partial
history or incomplete deletion. See [storage contracts, crash ordering and measured
costs](source-archive.md), including ciphertext quota/garbage-collection limits.


## Source ciphertext collection

For reference Memory/SQLite object providers, call `start_archive_collection`
and repeat `collect_archive_step(vault, limit)` (1–64) until `finished()`. Progress
and traversal keys survive restart. Archive writes and new views can continue;
new object ownership is beyond the fixed cutoff. All current and frozen roots
are protected. Range forgetting cancels traversal before key retirement; continue
the cancelled job to clean its mark journal before starting a fresh round.

`ArchiveObjectCollection` is an optional **trusted local storage** extension.
Its age/mark claims must not come from an unverified relay RPC. The provided
adapters handle transactional marks, sweep cursors, namespace ownership and quota
recovery. Older custom `ArchiveObjects` adapters remain usable without collection.
`CoppArc1`/`CoppArc2` vaults migrate to `CoppArc3`. Optional explicit
`start_archive_legacy_migration` uses the same collection steps to authenticate and
adopt reachable legacy nodes; unknown rows remain untouched. SQLite offers
`compact_archive_step(vault, pages)` (1–64), storage stats, separate passive WAL
checkpointing and an explicit older-file rebuild. A bounded step never rebuilds
a database automatically.
See [collection ordering and storage limits](source-archive.md).


## Reusable roster evidence

Unchanged-membership renewals automatically reuse a separately encrypted roster
object, wrapping its capability under the fresh era directory key. Membership
changes and directory growth rotate the object and key. The driver handles
capability/object retrieval, full roster validation, restart and retention
without new application responsibilities. Missing evidence remains unavailable
work and can use the existing authenticated owner fallback. New D2 kinds 20/21
are a candidate-format extension; kind 16 inline evidence stays readable and
snapshot version 8 migrates versions 2–7. See [roster evidence](roster-evidence.md) for
scope, cache/retention rules and separate delivery/owner measurements.


The [lifecycle guide](lifecycle.md) documents compact proposal/evidence records,
section persistence, owner handoff, explicit directory compaction, content cohorts,
recipient-bound bootstrap, durable approvals and concealed-origin transport adapters.

## Complete deployment composition

Use `connect_protected` with the existing Client and chosen providers to assemble
the Driver without parsing protocol messages. Concrete `StoredEnrollment` leases/queues,
`StoredApprovals::pending` typed intents, Unix protected-provider IPC, relay operator
configuration and the real-process reference fixture are documented in
[deployment composition](deployment.md). New source-era/admission-page archive
retention and large owner transfers are described in [lifecycle additions](lifecycle.md).
