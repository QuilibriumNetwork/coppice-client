# Work requested: items 1–7

Accepted decisions remain: exact spec suite; adversarial permissionless relays;
member-held current owner authorizes replacement; no recovery escrow; pluggable
concealed-origin transport; explicit history grants preserve embedded attachments.

Implemented:

1. Compact owner proposal RPC kind 5, independently reconstructed readiness, and
   reusable encrypted contribution evidence (D2 kinds 22/23). Renewal owner uploads
   are 3,584 padded bytes at both 16/64 devices in the recorded fixtures.
2. COW state maps/sets, witness-stamped decoded caching, and optional field-aligned
   encrypted snapshot sections with atomic messages and retirement before witness
   advancement. Endpoint v8 migrates v2–7; old SQLite flat/block formats stay readable.
3. Persistent three-producer lifecycle fixture with absent-holder maintenance,
   readiness/retirement, owner-offline sends/contributions, two-replica repair,
   failover/forged response, removal/re-admission/restart. Recorded 8/16-device
   CPU/RSS/network/endpoint/owner/relay accounting is in docs/results.
4. Current-owner-signed succession, exact frozen certificate/catalog verification,
   retire-before-return transfer, uncertain commit recovery, single-destination
   activation claim, candidate cleanup, old RPC-key cleanup and offline route
   recovery. Candidate IDs survive reopened/randomly signed contacts. No recovery
   after losing current authorization. Chain/transfer bounds are explicit.
5. Durable signed private directory plans, ready publisher work, fresh inventory,
   owner-approved dense reassignment/shrink and separate unread contexts. Restart
   after finalization resumes installation without preparing a second transition.
6. Shared attachment cohorts and typed content retention; legacy job/content migration
   preserves conservative buckets. Unknown legacy rows are preserved/charged to
   quota; adoption is authenticated. Existing explicit replay/key/cache/era/archive/
   staging/tombstone bounds still fail closed, never reset consumed state.
7. Recipient-bound encrypted owner-approved bootstrap; concrete durable exact-intent
   approvals; per-group/variant relay quotas; protected transport interface with
   identity/size checks and owner-route callback; native qualification runner/CI.

Native qualification remains an external deployment prerequisite: local macOS
ad-hoc signing was killed before checks; an earlier unsigned probe reported missing
entitlements. The JSON result records qualified=false. Entitled macOS and actual
Linux/Windows native workflow sessions have not run here. No file fallback was added.

Detailed procedures, formats, bounds and remaining scale limitations:
[lifecycle integration](lifecycle.md), [scale status](scaling.md),
[verification](verification.md), [key storage](keystore.md).

This is research implementation work, not an independent security audit or a
production scalability/anonymity/physical-erasure qualification. Legacy group-wide archive/content buckets remain deliberately conservative.

## Current follow-up: numbered items 1–4, then 6

User confirmed scope: CPU scaling; large owner handoffs; finer archive retention;
broader testing; then deployment integration (the four deployment adapters/examples).
Native platform qualification and independent audit were not requested in this batch.

Implemented in this follow-up:

- CPU: immutable catalog validation/id/size memoization with mutation/serde reset;
  streaming SHAKE transcripts and bulk byte-vector wire I/O; encrypted section
  format 3 reuses identical chunks inside changed fields through fingerprints
  hidden in the encrypted manifest. Format-2 migration and key-retirement tests
  pass. Optional metrics and macOS sampling identified a SQLite object/index
  LEFT JOIN as the decisive hotspot; two indexed UNION probes replace it.
- Owner: payload authentication precedes activation reservation. Paged signed
  encrypted 64 KiB handoffs support actual approved public logs above 8 MiB,
  with exact retirement recovery and missing/corrupt-page rejection. `CoppTr02`
  transitions deterministically advance exact pinned `CoppAu02` verifier
  checkpoints, retaining historical signature/scope restrictions without the
  old fixed 16-step limit. Separate public edge logs and paged RPC 8 recover
  offline members across 20 changes, ciphertext GC and SQLite restart. Startup
  from an original pin verifies that complete retained path rather than trusting
  standalone checkpoint parsing. Byte budgets remain explicit.
- Retention: source-era archive buckets, shared admission-page cohorts and embedded
  attachment cohorts allow unrelated new eras to be collected. Raw new messages
  recognize embedded content; plain raw bytes no longer pin unrelated attachments.
  Legacy records/buckets stay conservative. Endpoint v8 migrates v2–7 through
  frozen capability/import layouts; new `CoppAC02` readers accept legacy capabilities.
  Inline/paged-grant tests preserve selected original content and embedded files
  after collection while reclaiming unrelated era ciphertext.
- Testing: 40 epochs of removal/readmission, offline return, endpoint restarts and
  explicit unread-era retirement; real >8 MiB owner log; 20 owner changes with
  retained proof pages and restart; mutation/serde memo invalidation; incremental
  section reuse/key retirement; uncertain offer leases, SQLite queue/UI reopening,
  queue tombstones and quota atomicity. Parser/stateful fuzz coverage includes
  compact owner checkpoints, private enrollment and durable approval schedules.
- Deployment: generic `connect_protected`, concrete `StoredEnrollment` permanent
  offer leases/durable typed queues, complete `ApprovalIntent`/`MembershipIntent`
  pending UI records, durable rejection, signed display/root checks and owner-log
  intent normalization before policy, Unix `SocketOrigin`/provider IPC,
  explicit relay quotas/retention/maintenance controls, stable-pin restart, and
  a runnable two-relay-process composition/repair/restart/failover fixture.
  The 16-member fixture caught a mailbox-draining issue after failover: the new
  `DriverReport::mailbox_more` preserves progress through full pages of seen records;
  legacy cursor forgetting also resets the legacy cursor without touching replay keys.
  The corrected 16-member process fixture passed.
  The test provider is explicitly direct loopback; native witnesses/KEM remain
  synthetic there. CI runs this process fixture on Unix.

Completed verification: 148 all-feature tests, 116 default-feature tests;
warnings-denied Clippy and docs; formatting; chat/attachment/history example;
143 unchanged research tests/vectors; 230 unchanged vendored source files.
Final parser ASan: 82,881 executions/31 s (earlier follow-up: 273,279/31 s).
Final stateful ASan: 426 schedules/241 s, 17 new corpus entries. Startup,
deliberate-overflow detection and source symbolization passed. Fresh sequential
8/16/32-device lifecycle runs used 8.68/24.09/70.57 s user CPU; the prior
8/16 baselines were 25.19/190.85 s. The 16-member independent-process deployment
fixture passed repair/restart/failover and owner-offline operation.

Receipts: [follow-up verification](results/followup-verification.json),
[scale data](scaling.md), [deployment composition](deployment.md).
All five confirmed items are implemented. Native qualification and independent
audit remain outside this batch. The exact primitive suite is unchanged.
No agents were spawned. Local listeners/sampling required sandbox escalation;
no automatic approval rejection occurred. All Rust work remains untracked from
the original implementation session; tracked research files are unchanged.
