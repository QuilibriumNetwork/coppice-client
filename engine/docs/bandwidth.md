# Rust entry bandwidth measurement

`examples/bandwidth.rs` uses actual NTRU-HPS-2048-677, padded Falcon-512,
SHAKE256 and ChaCha20-Poly1305. It provisions every distinct tree scope for one
eligible producer, including singleton fallback, with separate entry and entropy
pools. Every affected device imports and checks its real private keys before
readiness. There are no ideal cryptographic records in this measurement.

The cohort has 128 devices/eight tickets per node and purpose, or 1,000 devices/
four tickets. The author prepares genesis; the returning device installs it to
cache its identity and stable slot. It then skips seven spread removals (128), or
two spread removals (1,000). A seven-day local clock advance models the absence;
no application traffic, entropy-refresh traffic or archive reading occurs during
it. The reader installs only the latest entry, with no private membership read.
This checks the draft's entry-return target, not all traffic in its research
workload or an unrestricted sender backlog.

A device that never installed its first entry may instead need the blinded
cold-bootstrap fallback: one additional request, 32 bytes of uploaded candidate
hashes per directory slot, and O(capacity) service traversal. This does not send
credentials or public keys to the service. The table measures cached return.

The four sequential requests are a fresh authority head, one batch of known
wrapper selectors, the selected common ciphertext, and an own-membership proof.
The response includes the selected wrapper's cover proof and encrypted author's
credential/proof. No full roster or catalog download is required on this path.

## Reusable roster evidence

The [roster renewal measurements](roster-evidence.md) use new D2 roster
capability/object kinds 20/21. Unchanged renewals publish three records totaling
4,919 bytes at 16 devices or 4,983 at 64. Sealed private owner uploads remain
30,464 and 110,848 bytes respectively. These are separate delivery and owner
costs, with setup and offline roster retrieval measured as well. No new 128/1,000
device result for this extension is claimed. The D2 baseline below predates it;
rerunning the example uses the new format and changes genesis/change totals.

## D2 inline-evidence baseline and member-held owner

The earlier 128-device run uses scoped metadata, privately salted active/empty roster
leaves, encrypted retained roster evidence, member-held owner RPC encryption and
recipient-unlinkable enrollment/grant controls. It measured **7,424 B downloaded
and 2,304 B uploaded in four return requests, with zero full roster reads**.
The head request/reply includes its NTRU sealed governance envelope. libp2p mesh,
concealed-origin routing and transport headers remain separate costs.

| Phase | RPC upload | RPC download |
|---|---:|---:|
| Initial inventory | 22,371,200 B | 76,322,048 B |
| Genesis | 630,144 B | 50,560 B |
| Seven membership changes | 3,758,976 B | 192,000 B |
| Cached latest return | 2,304 B | 7,424 B |

Calculated private bootstrap/coordinator bodies total **8,544,334 B**, including
public owner-contact distribution and refreshed offers/private forwarding for
metadata-only producer imports. These are calculated raw bodies, distinct from
metered RPC bytes. Devices are sorted by identity, with the lowest identity as
producer in this workload. Other coordination/topology choices change the cost.

Membership changes now republish the blinded directory to prevent recognition of
known old slots. The D1 changed-node removal costs below are historical; ordinary
unchanged-membership renewals still reuse nodes. That run is recorded in
[rust-128-scoped-controls.json](results/rust-128-scoped-controls.json). There is no
new D2 1,000-device result yet. Neither result substitutes for replenishment,
busy-sender, contribution, storage or adversarial-mesh scale measurements.

## Earlier D1 results

| Devices | Spread removals | Return upload | Return download | Requests | Full roster reads |
|---:|---:|---:|---:|---:|---:|
| 128 | 7 | 1,152 B | **7,296 B** | **4** | **0** |
| 1,000 | 2 | 1,280 B | **7,296 B** | **4** | **0** |

Counts include the remote adapters' complete canonical RPC framing and 128-byte
padding. They exclude the deployment's HTTP/QUIC headers, anonymous routing,
source-IP-hiding transport, service replication and error-channel overhead.
These are decimal bytes: the target is 64,000 bytes. Missing records or exhausted
inventory cause explicit pending/error results, never a smaller incomplete cover.

`DriverReport.io` reports canonical API bodies and does not include the remote
RPC envelope/padding. The benchmark independently meters the actual opaque RPC
exchanges instead; its numbers are the padded counts above.

## Setup and author costs

| Phase | 128-device RPC upload | RPC download | 1,000-device RPC upload | RPC download |
|---|---:|---:|---:|---:|
| Complete initial inventory, across all devices | 20,670,080 B | 74,772,352 B | 127,268,480 B | 604,677,120 B |
| Genesis preparation/publication and author/returner entry | 501,760 B | 50,048 B | 4,000,512 B | 276,608 B |
| Author changes, including governance and own entry | 2,380,288 B | 81,792 B | 3,457,664 B | 23,040 B |
| Cached offline return | 1,152 B | 7,296 B | 1,280 B | 7,296 B |

These totals include delivery and private governance RPCs. In particular, full
roster/exact-cover authorization evidence still travels on the separate private
governance channel; a small common entry does not eliminate that author cost.
The authority retains approved public catalogs, so finalization transmits their
identifiers and readiness evidence rather than repeating their ticket bodies.
Contribution management may also fetch a full private roster/readiness set.

Private bootstrap/enrollment messages outside RPC have a separate, explicitly
calculated cost. For a coordinator that collects offers, sends the plan to every
publisher, forwards only `required_offers`, forwards each `EnrollmentDelivery`,
and collects a refreshed offer after every import, the raw one-way object bodies
sum to **7,767,942 B** for 128 devices, or **109,510,497 B** for 1,000 devices.
This includes per-device secret group configuration and initial offers. It counts
both hops of an offer forwarded through the coordinator, and only affected offers
are refreshed. It excludes that private channel's authentication, encryption,
framing, transport and identity-verification overhead. Local calls in the
in-process benchmark do not pretend those exchanges cost zero network bytes.
The count is reproducible with `--private-cost-only`.

Shared boxes store each independently generated private node pool once; each
recipient's enrollment KEM carries only the applicable box references/keys.
Public catalogs contain the publisher/producer sponsors rather than every
member's complete offer. Setup remains substantial because every holder must
receive and validate all its independent one-use keys. More eligible producers,
additional cohorts or deeper reserves add explicit costs. Full opaque snapshot
serialization also makes large initial provisioning CPU-intensive.

## Reproduce

```sh
cargo run --release --locked --offline --example bandwidth -- 128
cargo run --release --locked --offline --example bandwidth -- 1000
cargo run --release --locked --offline --example bandwidth -- 1000 --private-cost-only
```

Each complete run prints a JSON report and asserts at most four return requests,
at most 64,000 return-download bytes, zero management reads, and installation of
the expected latest sequence. Setup is performed before the measured absence,
not skipped. The current run uses `OwnerGovernance<MemoryStore>` and `SealedAuthorityTransport`;
the D1 runs used a direct private authority adapter. This exercises serialized,
reopen-compatible state, not physical durability or filesystem I/O.
The volatile service does not inject packet loss, deletion, latency or partitions.
Separate tests cover missing/reordered dependencies, persistent storage and
retention closure.

Samples are recorded in [rust-128.json](results/rust-128.json) and
[rust-1000.json](results/rust-1000.json). Randomized key
material does not imply a performance guarantee; elapsed time depends heavily on
machine, load, storage and compiler optimization. Earlier Python estimates use
different encodings and ideal crypto; these Rust numbers are independent results.
