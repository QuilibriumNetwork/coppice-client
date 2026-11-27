# Coppice specification review

The source is `../hypersnap/FIP-coppice-spec.md`, Coppice v0.4. The Rust crate uses
real cryptography and a candidate encoding; the existing Python models are
independent research evidence, not an interoperability target.

| Spec area | Rust implementation |
|---|---|
| §1–2 suite and encoding | Exact NTRU-HPS-2048-677 and Falcon-padded-512 through pinned liboqs; SHAKE256 and ChaCha20-Poly1305; big-endian bounded canonical encoding. |
| §3 roster | Stable slots, privately salted active/empty leaves, inclusion proofs, explicit growth; membership changes reblind the directory, unchanged renewals reuse nodes. |
| §4 sender lanes | Punctured sender tree, per-lane forward-secret chains, bounded skipped keys, contribution mixing and signed encrypted updates. |
| §5 receiving inventory | Independent one-use keys per audience/producer/purpose; shared pool boxes, reserved one-use enrollment, pair validation, immutable scopes, readiness, low-water maintenance and signed retirement. |
| §5 entry | Complete private exact-cover validation by authority; compact common entry, selected-cover proof, author/recipient proofs, author self-delivery and atomic ticket consumption. |
| §6 contributions | Concrete experimental tree contribution adapter with producer chains, exact-cover validation, separate purpose pools and per-lane entropy consumption. |
| §7 history | None/window/all-retained policies, independent segments, recipient-bound grants, source/admission/range checks and original author membership proofs. |
| §8 framing | Encrypted identities/signatures/counters, ciphertext-dependent header keys, signed unpadded content, canonical content padding and 128-byte service RPC padding. |
| §9 return | Challenge-bound fresh head, batched discovery, independent latest entry, blinded own proof, no intermediate-era replay and no full roster read on normal return. |
| §9 crashes | CAS snapshots, reservations before encryption, immutable outboxes, durable enrollment forwarding, atomic verified-plaintext storage and mailbox cursors. |
| §11 privacy | Shared capabilities and mailboxes, encrypted control credentials/signatures, blind service directory, separate private enrollment/governance, shared retention buckets hiding lane links. |
| §12 measurement | Reproducible real-primitive RPC workload; setup, genesis, author changes and cached return reported separately. See [bandwidth](bandwidth.md). |

## Composition and authorization

The compact entry is not accepted solely because a recipient has an inclusion
proof. Before finality the independent authority verifies the full roster,
stable slot assignments, every receiving scope, readiness, producer assignment
and complete disjoint coverage. Its signed checkpoint commits the roster root,
cover root/count and common-secret commitment. Endpoints verify pinned fresh
finality, selected cover inclusion, author membership/signature, installed node
scope, own membership and common commitments before deleting a ticket. Full
rosters are absent from ordinary entry wire bytes.

Management requests use a separate encrypted owner-governance channel. Full
membership views are also retained as encrypted roster evidence. A small capability
under each era's fresh directory key can reference a shared ciphertext object for
an unchanged roster; changed scopes use fresh objects/keys. Owner fallback
requires an exact-era member signature; server-held delivery tokens alone cannot authorize a roster read.
Contribution validation still uses a full private membership view and readiness
evidence; this cost is separate from cached latest-entry return.
If a provisioned device missed its first entry, a blinded candidate-hash search
recovers its assigned slot from the finalized directory without exposing its
credential. Cached return does not require this additional search. The contribution
adapter is new experimental composition, not a proved CGKA.

## Integration choices

`Driver` automates control processing and exposes application-level enrollment,
send, poll, sync, refresh and history operations. `RemoteDelivery` and
`RemoteMembership` provide opaque bounded RPCs. `OwnerGovernance` holds the signing log on a member device and encrypts owner RPCs
through adversarial relays. Explicit application approval authorizes mutations;
member-signed requests authorize private roster reads. Delivery tokens alone are
insufficient. The owner serializes its log; no Byzantine member consensus is supplied.

`ReplicaServer`/`ReplicaStore` add permissionless, persistent ciphertext replication
through libp2p/gossipsub. The optional reference host, CLI and owner forwarding
are included; applications can also supply their own host. Announcement loss is repaired with sorted
inventories and bounded object chunks. Replica-local scan cursors are bound to
authenticated server routes; no common mailbox ordering is assumed. This adds
availability infrastructure, not membership consensus. See [replication](replication.md).

`InventoryPlan` creates unique complete-subtree scopes with distributed holder
publishers. Each producer is provisioned independently. Each private pool is
stored once in an encrypted shared box; recipient KEM packages carry only their
box references and keys. Every affected recipient must import before its offer
is reused. Independent prepublished enrollment reserves allow offline queueing,
but imported pools become usable only after actual recipient readiness. Signed
producer retirement excludes old catalogs from new covers and erases unused keys
while preserving unread reserved tickets. Low-water work is durable and private;
maintenance waits for every planned scope before retiring old inventory.

`SqliteStore` uses independent per-commit manifest keys and independently keyed
64 KiB blocks, reusing only unchanged bytes at the same index. It keeps an external
rollback witness and a separate retained message key. Tests cover interrupted witness
advancement, atomic visibility, reopening, tampering, stale backups and locking.
`FileWitness` does not promise physical erasure or protection from rollback of
its own filesystem. `KeyStore`/`KeyStoreWitness` provide an atomic independent
secret-storage boundary; native macOS `AppleKeychain` and explicit Windows/Linux credential providers are included. Live platform
access, entitlement/backup configuration and hardware anti-rollback guarantees
still require deployment validation.

Past installed sessions are retained under an explicit budget for unread delayed
live messages. They cannot become current or reopen consumed entry tickets.
Entry defers when that budget fills until `forget_era` abandons a past backlog.
This intentionally retains unread decryption capabilities. Never-installed
intermediate sessions are not recreated by latest-entry return.

## Remaining research and deployment work

- New scoped control records use `CoppR4D2`, with legacy/payload D1 support.
  Roster capability/object kinds 20/21 extend D2; legacy inline kind 16 remains readable.
  Endpoint snapshot version 8 migrates version-2/3/4/5/6/7 state without resetting live
  keys, immutable retries or replay markers. Legacy inventory remains readable;
  replenish it before new era authoring. This remains a candidate format without
  Python wire interoperability. Primitive formats and suite remain unchanged.
- No audit, adaptive-composition proof, PQ side-channel review or complete
  post-compromise recovery proof is claimed. Owned secrets/transcripts are
  zeroized, but compiler/FFI/digest scratch, swap, hardware and filesystem history
  are outside that claim.
- Real anonymous transport, external private identity verification, application
  authorization decisions, deployment retention roots, additional unlinkable abuse controls,
  consistency gossip and account recovery are not supplied. Current-owner-authorized
  authority succession is implemented; losing that authority remains unrecoverable.
- New catalog/node metadata keys, recipient-encrypted enrollment/grants and
  random private selectors revoke future control access through excluded scopes.
  Membership changes salt active/empty roster leaves to hide known-slot changes.
  Old metadata scopes remain readable; traffic analysis and NTRU key-privacy
  composition still need review. See [revocation details](finality-and-metadata.md).
- Historical directory capacity can explicitly grow from its initial power of
  two up to 65,536, preserving old slots and eras. Explicit fresh-inventory compaction
  can reassign slots in a new layout while retaining old unread eras. Active inventory cohorts are bounded to 4,096 and private
  authorization frames to 8 MiB; this is not a 65,536-active-device scale result.
- Legacy history grants retain their 2,048-capability wire bound. New encrypted
  indexes use 64-way pages, authenticated ordering/counts and recipient-bound roots.
  Import holds one leaf and atomically commits original signed plaintext/progress.
  Source capability retention remains bounded. A separately witnessed source vault
  provides encrypted incremental indexing, page-at-a-time preparation and bounded
  collection across current/frozen roots. SQLite supports bounded page compaction,
  explicit older-file rebuilds and authenticated reachable legacy-node adoption.
  A single-device restart/churn disk fixture is recorded; broader scale measurements
  remain scale work. Unidentified legacy orphans are preserved and charged to quota. Copied capabilities/plaintext cannot be revoked.
- Streaming attachment jobs use a separate encrypted Store and embed opaque
  capabilities in signed message content. History automatically preserves access.
  Shared retention buckets hide individual message/file edges at a storage cost;
  source-era, admission-page and attachment cohorts permit finer collection of
  new data; legacy group-wide buckets remain conservative. See [the extension contract](history-design.md).
  Request timing/size concealment beyond fixed framing, padding policy negotiation
  and push policy remain application/research work.
- Endpoint persistence now uses revision-checked decoded-state caching, COW
  containers and optional encrypted field sections with private unchanged-chunk fingerprints.
  Immutable catalog validation/hash/size results are memoized with mutation resets;
  relay fetches use selective index probes. Changed fields/session data
  and resource-limit scans still impose CPU costs. See [lifecycle details](lifecycle.md).

Durable private enrollment, typed pending approvals, protected-provider IPC,
operator controls and the runnable independent-relay-process fixture are described
in [deployment composition](deployment.md). Large owner logs use paged handoffs;
verified compact owner checkpoints retain exact historical authorization scopes
and use independently retained ancestry pages for offline recovery.
