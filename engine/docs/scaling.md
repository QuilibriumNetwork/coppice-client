# Scale status and remaining measurements

The active inventory-plan bound is 4,096; directory capacity is separately bounded
to 65,536 historical slots. Neither is a demonstrated production group size.
Canonical 8 MiB wire objects, private receiving bytes, evidence caches and other
endpoint budgets may bind earlier. Larger constants do not demonstrate scale.

The [lifecycle additions](lifecycle.md) implement compact owner deltas, reusable
contribution evidence, COW/revision-checked state caching, encrypted section
persistence, explicit fresh-inventory directory compaction, current-owner-authorized
handoff, shared attachment retention cohorts, authenticated bootstrap, exact-intent
approvals and a pluggable concealed-origin transport boundary.

`examples/lifecycle.rs` is the expanded workload: three producers, persistent
endpoint/owner/two-relay databases, absent-holder reserves and readiness,
idempotent replenishment and retirement, owner-offline contributions/sending,
replica reconciliation/failover, a forged response, removal/re-admission and
restart. `tools/measure_lifecycle.py` records process CPU/peak RSS, per-phase
network bytes, state sizes and endpoint/owner/relay file lengths separately.
Witnesses and owner KEM are synthetic volatile providers; RPCs are in process.
CPU/RSS belong to the whole fixture process. Other verification work may run
concurrently, so wall times are not isolated-machine latency results.

Fresh follow-up workloads, run sequentially after heavy verification and excluding
build time:

- [8 devices / three producers](results/lifecycle-optimized-8.json).
- [16 devices / three producers](results/lifecycle-optimized-16.json).
- [32 devices / three producers](results/lifecycle-optimized-32.json).
- [16 members / two independent relay processes](results/deployment-16.json).
- [16-device compact renewal RPCs](results/compact-renewals-16.json).
- [64-device compact renewal RPCs](results/compact-renewals-64.json).

The fresh runs observed these **whole fixture process** costs:

| Devices | User CPU | System CPU | Peak RSS | Largest endpoint snapshot at end |
|---|---:|---:|---:|---:|
| 8 | 8.68 s | 1.74 s | 81.0 MiB | 2.13 MiB |
| 16 | 24.09 s | 5.28 s | 157.8 MiB | 3.73 MiB |
| 32 | 70.57 s | 15.60 s | 490.1 MiB | 7.01 MiB |

The earlier [8-device](results/lifecycle-8.json) and
[16-device](results/lifecycle-16.json) runs used 25.19 and 190.85 seconds of user
CPU. Fresh runs use 8.68 and 24.09 seconds: reductions of about 66% and 87%.
The decisive sampled hotspot was a SQLite LEFT JOIN/OR lookup scanning group
objects and indexes; two selective indexed UNION probes replace it, with an
EXPLAIN-plan regression guarding against full scans. Catalog validation/id/size
memoization, streamed hash transcripts, bulk byte I/O and private within-field
chunk reuse reduce other repeated work. Optional `metrics` spans and
`tools/profile_lifecycle.py` support reproducible further profiling.

Fresh wall times were 11.68, 31.63 and 97.94 seconds. These are local-process
workloads, not measured Internet/libp2p/anonymity-network latency. Earlier baselines
ran alongside other verification; use process CPU and the artifacts' phase details
rather than treating wall-time ratios as isolated-machine benchmarks. The new
fixture also drains full mailbox pages after failover even if they contain only
seen records (`mailbox_more`); it does not stop on an empty event list.

All three fresh workloads require zero owner RPC bytes during established
owner-offline contribution/sending and replica failover phases. Aggregate CPU/RSS
still grow with actual cryptographic scopes and the number of endpoint states in
one fixture. These results establish neither constant resources nor a demonstrated
4,096-device production deployment. The process fixture verifies actual libp2p
repair/restart/failover, but its provider is explicitly direct loopback and its
witness/KEM providers remain synthetic. See [deployment composition](deployment.md).

Remaining scale/deployment limits:

- Initial NTRU public material/readiness and changed private management tables
  still require work proportional to their actual scope. Compaction does not
  remove cryptographic data recipients must authenticate.
- Section/chunk reuse and immutable catalog memoization reduce repeated work;
  changed session/field serialization, first validation and resource-limit scans
  still cost CPU.
- Strong metadata revocation republishes O(capacity) blinded directory nodes on
  membership changes. Unchanged rosters reuse nodes. Reducing that cost needs an
  independently reviewed construction preserving cold proof discovery.
- This follow-up adds 40 membership epochs and a 16-member two-relay-process
  repair/restart/failover fixture. Continue testing heterogeneous machines/links,
  longer populations/churn and actual concealed-origin providers.
  Include larger messages/files, simultaneous history exports and offline periods
  that approach configured retention horizons.
- Paged owner handoffs support public logs above 8 MiB, bounded to 127 MiB and
  the 128 MiB owner snapshot budget. Compact pinned verifier checkpoints remove
  the fixed 16-change cap, with 8 MiB checkpoint and 64 MiB/group public proof-log
  byte budgets. A 20-change offline-recovery/GC/restart test passes. Missing current
  owner authority remains unrecoverable under the chosen authorization model.
- Source-era, admission-page and content cohorts allow finer collection of new
  archive/message data. Legacy group-wide buckets remain conservative. Do not
  erase unidentified legacy rows or replay/ticket markers to hide growth.
- Per-group/variant quotas and bounded repair queues constrain resource use,
  not availability under arbitrary Sybil traffic/censorship or server discard.
- Entitled macOS and real Linux/Windows keystore qualification still require
  their platform sessions. Executable workflows exist; local mock tests do not
  establish native storage/erasure guarantees.
- Independent cryptographic/protocol/side-channel review and full traffic-analysis
  evaluation remain necessary before any production security claim.

Exhaustion must fail/defer or require an explicit forget operation. It never
restores consumed keys, quietly omits recipients or weakens encryption.
