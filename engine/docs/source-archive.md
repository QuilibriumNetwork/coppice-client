# Incremental source archives

`ArchiveVault<RootStore, Objects>` keeps source capabilities out of the live
endpoint snapshot. The root Store has its own stable namespace and independent
rollback witness. `ArchiveObjects` stores immutable encrypted objects; included
providers are `MemoryArchiveObjects` and optional `SqliteArchiveObjects` with an
atomic ciphertext-byte quota. No application handles archive keys or interprets
index nodes. Object reads validate identifiers and AEAD, with 64 KiB node and
512 KiB object bounds. The SQLite reader checks lengths before loading blobs.

Two authenticated AVL indexes order records by `(era, sender, generation, counter,
segment)` and enforce a unique immutable value per segment. Each changed node gets
an independent random encryption key. Path copying preserves unchanged subtrees;
reads/inserts/deletes touch logarithmic paths rather than loading/serializing the
whole source archive. The witnessed root contains references and keys, not all
rows. Hashes, counts and heights are authenticated; height is bounded to 32.
The initial source bound is 100,000 records, separately from member/directory
capacity. Storage quotas can bind earlier; this is not a 100,000-device scale claim.

## Application use

```rust,ignore
let mut vault = driver.create_archive_vault(root_store, object_store)?;
// On restart: driver.open_archive_vault(root_store, object_store)?;
let (message, report) = driver.send_archived(&mut vault, b"hello")?;
let report = driver.poll_archived(&mut vault)?;
// Attachment references remain original message content:
// driver.send_content_archived(&mut vault, &content)?;
```

`create_archive_vault` binds its random ID to the endpoint. Missing/replaced vaults
cannot silently become empty archives. Creation interrupted before endpoint
binding can recover by reopening the existing root Store. Never create a fresh
root namespace to repair an existing binding. The root witness must survive
independently of the object database. Ordinary object storage contains ciphertext
only; its availability still depends on retaining those objects.

`archive_history(vault, limit)` hands off at most 64 staged capabilities. The vault
commits first; the endpoint then removes only byte-identical staged copies. Failure
before vault commit preserves the live copy. Failure before endpoint retirement
leaves both; retry detects the immutable duplicate and completes retirement.
Legacy capabilities lacking signed ordering fields fetch/verify their original
segments before handoff, within driver budgets. No unauthenticated server ordering
field selects an index position.

`send_archived`, `send_content_archived`, `receive_archived` and `poll_archived`
automate bounded handoff. Polling adapts its mailbox page to live staging headroom.
The live `Limits::archive_records` limit becomes a staging bound, still defaulting
to 2,048; large legacy bulk grants must fit that bound. New paged imports retain
one leaf and do not fill live staging. Once bound, inline source grant/read/forget
APIs return `Error::State`; use the vault APIs to avoid silently omitting offloaded
records or retaining forgotten keys.

## Incremental recipient exports

```rust,ignore
let (grant, _) = driver.begin_history_export(&mut vault, &recipient, range)?;
while !vault.export_progress(grant)?.root_ready {
    driver.advance_history_export(&mut vault, grant)?;
}
let (root, _) = driver.finish_history_export(&mut vault, grant)?;
// Privately forward root.retrieval_request() to the recipient.
```

Begin validates the member-held owner's admission certificate, membership proofs
and policy through the endpoint, drains bounded live staging and freezes an index
root. Preparation needs no online owner after admission was frozen. Concurrent
source inserts do not extend this selection. Each advance inspects at most 64
source rows and emits at most one encrypted 64-way index page. Source policy is
checked at the frozen admission. A bounded frontier and one pending immutable
page persist across crashes; the root cannot be signed while a page remains
unacknowledged. The driver handles uploads/acknowledgments automatically.

Finish commits the signed recipient-bound root in the live outbox before releasing
the vault job's frozen keys. Retry compares the prepared root digest and returns
the original ciphertext, including across an uncertain commit. A failure after
release leaves the root in the endpoint outbox/export list; `resume_history_grant`
recovers it. At most 16 source export jobs and 16 local readers are retained, with
a 4 MiB root-state bound that can bind earlier. Export paging and grant wire
formats are unchanged. See [history and attachments](history-design.md).

## Local reading and deletion

Use `begin_archive_read(vault, range)` and `read_archive_page(vault, reader)` to
read the holder's own retained history without a grant or online owner. A frozen
reader excludes subsequent inserts. Each call authenticates at most 64 original
segments. The endpoint commits verified application plaintext before the vault
advances its cursor. A crash can repeat delivery, but the Store's stable-message
ID deduplication prevents duplicate rows or a silently skipped insertion. Recover
handles/progress through `vault.readers()`, and release views with `close_read`.

Use `forget_archived_history` and repeat `continue_archive_forget` until true.
The vault first commits an irreversible era-range tombstone and cancels **all**
source exports/readers: even a view selecting another range can retain forgotten
keys through its frozen whole-index root. The endpoint retires staged copies and
overlapping imported-grant cursors, then the vault deletes at most 64 rows per
step, rekeying their paths in both indexes. Tombstones discard stale or delayed
handoffs rather than resurrecting deleted capabilities. There are at most 64
merged disjoint tombstone ranges; new writes/exports defer while deletion runs.
Completion relies on the Store retiring superseded root keys and its independent
witness rejecting rollback. Physical erasure, swap and compromised hosts remain
outside that guarantee. Application plaintext, unread live capabilities and grants
already copied to other recipients are separate retained access.

## Bounded ciphertext collection

Both reference object adapters implement `ArchiveObjectCollection`, an optional
local-storage maintenance contract. Applications call the driver; they never
interpret index nodes, marks or relay deletion messages:

```rust,ignore
let mut progress = driver.start_archive_collection(&mut vault)?;
while !progress.finished() {
    progress = driver.collect_archive_step(&mut vault, 64)?;
}
```

The phases are preparing, marking, sweeping and mark-journal cleanup. Each step
handles at most 64 objects or mark IDs, including cleanup. `collection_progress`
recovers status after restart. Start resumes an unfinished job; a cancelled job
first completes journal cleanup, then a later start begins a fresh round. Caller
work/byte scheduling remains explicit. New archive writes, readers and exports
can continue between steps.

Preparation fixes a monotonic object-ownership cutoff and captures the current
ordered/segment roots plus every frozen export/read root. Marking authenticates
node IDs/AEAD and traverses their child references. Each batch first commits its
expanded child stack and pending IDs to the independently witnessed root, then
commits local marks, then acknowledges them in the root. An interrupted mark or
root commit replays that bridge rather than skipping descendants.

Sweep deletes only unmarked ownership at/below the cutoff. New writes are newer
and remain protected, including paths not in the original root set. Namespace
ownership prevents collecting another vault's objects in a shared database.
Shared blobs are deleted only after their last owner disappears. Deletion,
quota release, cursor and cumulative counters share one storage transaction.
Retries cannot double-count reclaimed bytes. A missing mark journal or a mark
count different from the witnessed traversal fails closed; restoring an incomplete
journal cannot authorize deletion as if it were an empty mark set.

**The generation/mark journal is trusted local maintenance state, not a response
from an adversarial relay.** The reference SQLite adapter keeps it transactionally
with local object metadata. Custom adapters must preserve the same integrity,
monotonicity and durability; remote ciphertext serving alone is insufficient.
Collection cannot force an adversarial storage server to retain data or hide
storage access patterns.

Range forgetting first cancels collection and retires its traversal keys in the
witnessed root, alongside all frozen views. No further sweep is authorized for
that job; bounded metadata cleanup can continue. Explicit `cancel_collection`
has the same collection behavior. Already committed reclamation remains valid.

## Legacy ownership migration

Vault metadata uses `CoppArc3`; opening `CoppArc1` or `CoppArc2` migrates without
changing vault IDs, node keys, frozen views or endpoint bindings. Existing ordinary
collection journals remain ordinary collections. Endpoint snapshots stay version 8;
protocol wire formats and algorithms are unchanged.

Unowned legacy objects stay readable and are never automatically collected. Call
`driver.start_archive_legacy_migration(&mut vault)` and then the same bounded
`collect_archive_step` loop to adopt reachable nodes. Finish any existing ordinary
collection first. `progress.adopting_legacy` persists across restarts. Migration
uses the current/frozen root traversal, authenticates each node with its namespace
AEAD, witnesses pending IDs, adopts their ownership, then commits marks. Adoption
is transactional and idempotent; retry after an uncertain adoption/mark commit
preserves byte accounting and known owners. Newly adopted ownership is beyond the
job's cutoff, so a later ordinary collection can reclaim these nodes once retired.
Custom collection adapters may leave the optional adoption method unsupported.

Unidentified old orphans cannot be attributed safely and remain untouched. Migration
is not permission to sweep arbitrary unowned rows in a shared database. SQLite's
`legacy_ciphertext_bytes` counter reports that retained ciphertext. Upgrading its
schema initializes the counter once; ordinary stats and maintenance steps do not
rescan the entire object table.

## SQLite file compaction

New object databases enable SQLite incremental auto-vacuum before creating tables.
Collection releases quota and puts pages on SQLite's freelist. Reclaim those pages
independently of protocol activity:

```rust,ignore
let mut storage = vault.object_storage_stats()?;
while storage.free_pages != 0 {
    let progress = driver.compact_archive_step(&mut vault, 64)?;
    if progress.rebuild_required {
        // Explicit maintenance window for an older NONE-format SQLite file:
        storage = vault.rebuild_object_storage_for_compaction()?;
    } else {
        storage = progress.storage;
    }
}
let checkpoint = vault.checkpoint_object_storage()?;
```

Each incremental step removes at most 1–64 freelist pages, serializing writers
while measuring its budget. Zero is rejected because SQLite interprets it as an
unbounded request. This bounds page removal, not transaction latency or total I/O.
Compaction preserves all rows, namespaces, content IDs, ownership and active
collection journals. It retires no additional keys.

Existing NONE-format files report `rebuild_required`; opening them or taking a
bounded step never invokes a full rebuild. The explicitly requested rebuild runs
SQLite `VACUUM`, which can require substantial time and temporary disk space. It
preserves unknown legacy rows as well. SQLite requires this rebuild to enable
incremental mode for an existing NONE-format database. See the official
[auto-vacuum](https://sqlite.org/pragma.html#pragma_auto_vacuum) and
[incremental-vacuum](https://sqlite.org/pragma.html#pragma_incremental_vacuum) contracts.

WAL checkpointing is a separate PASSIVE operation. It does not wait for other
readers to release snapshots, but may copy many frames, so it is not part of the
page-removal budget. Compare `checkpointed_frames` with `wal_frames` to detect
incomplete progress. A pinned reader can prevent the main file from reflecting
compaction. A checkpoint also does not promise that the WAL file length shrinks;
closing all database connections permits SQLite to checkpoint and remove its WAL.
The reference disk measurement closes/reopens handles before reporting settled
file lengths. See SQLite's [checkpoint modes](https://sqlite.org/pragma.html#pragma_wal_checkpoint).

`ArchiveObjectCompaction` is optional. Stats distinguish quota ciphertext, unknown
legacy ciphertext, logical database/free pages, and actual main/WAL file lengths.
The root Store and application message store have separate accounting. File lengths
exclude backups, filesystem snapshots and allocation granularity; shrinking a file
is not a physical-erasure guarantee.

## Costs and remaining work

Quota exhaustion preserves staged source copies. Wider multi-device churn,
network/RSS measurements, unknown legacy-orphan policy and platform storage/backup
qualification remain work. The disk example below measures local source storage,
not overall application retention or production rollback protection.

The [collection-enabled 1,000-record run](results/source-archive-gc-1000.json)
reduced retained index ciphertext from 18,493,445 to 1,594,840 bytes, reclaiming
16,898,605 bytes (about 91%). Collection took 400 bounded steps and 0.115 seconds
in that volatile one-device workload. This is object-byte/quota accounting, not
SQLite file length, isolated RSS or a network/group-scale result.

The [1,000-record local measurement](results/source-archive-1000.json) used one
synthetic device, eight-byte messages, volatile root/object providers and a live
staging limit of two. Live snapshot bytes changed from 41,208 to 41,376; source
root state was 1,212 bytes and peak export state 88,888 bytes. Export took 19
bounded steps. Retained index ciphertext, including obsolete paths, was
18,472,235 bytes. These are serialized-state measurements, not isolated RSS,
network, persistent-disk or large-group results. Run:

```sh
cargo run --release --example source_archive -- 1000
```

The persistent-disk churn fixture uses encrypted SQLite roots, a separate file
witness and SQLite objects. Each cycle inserts 16-byte messages, restarts mid-collection,
compacts, closes/reopens storage, authenticates every retained plaintext, explicitly
forgets that era, and collects/compacts again. Endpoint messages and relay storage
remain volatile and are outside the reported archive-object file sizes. Run:

```sh
cargo run --release --features sqlite --example source_archive_disk -- 128 3
```

See [the recorded three-cycle run](results/source-archive-disk-128x3.json).
Each cycle verified all 128 plaintexts. Compaction needed 9–10 steps with a
64-page budget, leaving a 573,440–602,112-byte database and no WAL after reopening.
Explicit forgetting followed by collection/compaction returned all three cycles
to a 53,248-byte empty object database. Each complete cycle took 7.8–8.7 seconds
on this local run. Other verification tasks ran concurrently; these wall times
include root/witness persistence and are not isolated latency/throughput benchmarks.
