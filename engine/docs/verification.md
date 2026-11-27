# Verification and audit preparation

The implementation remains research software. Tests, parser fuzzing and CI
configuration do not constitute an independent cryptographic audit, proof of
composition, platform erasure guarantee or anonymity claim. The primitive suite
remains NTRU-HPS-2048-677, Falcon-padded-512, SHAKE256 and ChaCha20-Poly1305.

## Current follow-up receipt

The [follow-up receipt](results/followup-verification.json) records 148 all-feature
and 116 default-feature tests, warnings-denied Clippy/docs, formatting, the
chat/attachment/history example, 143 unchanged research tests/vectors and 230
unchanged vendored source files. The final parser ASan run executed 82,881 inputs
in 31 seconds (an earlier follow-up run executed 273,279); final stateful ASan
executed 426 schedules in 241 seconds and added 17 corpus cases. Both verified
sanitizer startup, deliberate-overflow detection and source symbolization.

New coverage includes a real approved owner log above 8 MiB, 20 owner changes
across relay GC/restart and original-pin recovery, compact checkpoint ancestry,
40 membership epochs with offline return/removal/readmission/restart/retirement,
v7-to-v8 partial-import migration, within-field chunk reuse/key retirement,
independent era/page/content retention, uncertain offer leases, durable private
queues and typed approval intents. Approval tests reject misleading roster data
before queueing and after permit; raw proposal compaction intent is reconstructed
from the owner's referenced approved catalogs. Mailbox tests require another poll
through full pages of seen records and preserve replay state after cursor reset.

The [16-member process receipt](results/deployment-16.json) records two independent
libp2p relay processes, independent repair, abrupt relay restart, endpoint restart,
owner-offline sending and delivery failover through protected-provider IPC.
The fixture's actual provider is direct loopback and **does not conceal origins**;
its witnesses/KEM provider are synthetic. CI includes the process fixture on Unix.
See [deployment composition](deployment.md) for the production integration contract.

## Local verification

```sh
cargo fmt --all --check
cargo test --all-features --all-targets --locked
cargo test --all-targets --locked
cargo clippy --all-features --all-targets --locked -- -D warnings
RUSTDOCFLAGS='-D warnings' cargo doc --all-features --no-deps --locked
python3 tools/vendor_liboqs.py --check
python3 -B -m unittest discover -s research/coppice
python3 -B research/coppice/vectors.py --check
python3 tools/fuzz.py decode --seconds 60
python3 tools/fuzz.py stateful --seconds 60
```

The fuzz workspace pins `nightly-2026-10-30` and has its own lockfile. The local
2025-12 nightly's ASan runtime hung before `main`, reproduced in a tiny program
without Coppice. The separately installed pinned toolchain starts correctly and
detects a deliberate heap overflow. `tools/fuzz.py` runs that check before every
fuzz launch and explicitly enables AddressSanitizer; it does not disable runtime
checks or change the default toolchain. When an LLVM symbolizer is available
(explicit environment override, toolchain, PATH or common Homebrew locations),
the launcher selects it and requires the deliberate overflow probe to resolve
its source location. This avoids the locally failing `atos` fallback.

The parser target is bounded and side-effect-free. The stateful target drives
three real synthetic endpoints through sends, reordered/duplicate/forged frames,
contributions, membership races/removals, restarts, time advancement and injected
commit failures. It also exercises paged grants/imports and an independent
attachment-job schedule with restarts, forged objects, cohort rotation and sink acknowledgments.
New schedules exercise signed owner transitions and offline proof recovery; durable
handoff/retirement/activation failures have separate regression tests.
An explicit multi-action seed renews an unchanged roster twice, restarts a
recipient, fetches reused roster evidence, removes a member and checks delivery.
An additional source-index schedule compares encrypted AVL insert/remove/scan
behavior against an independent ordered map, including conflicting duplicates,
collection, explicit legacy migration, mutation during collection, cancellation and restart.
It checks immutable retries, monotonic reservations/consumption,
absence of consumed private keys, authenticated plaintext and exact recipient
membership at the message's source era. The fixed publicly disposable baseline
makes action schedules reproducible; it never imports real user keys or accesses
a network/OS keystore. Initial multi-action schedules are versioned separately.
Native C/assembly is not uniformly sanitizer-instrumented by this Rust harness;
it still requires separate side-channel/memory review.

Local parser and stateful ASan smokes have completed without crashes. Full
cross-platform CI has not been run from this workspace. The workflow configures
Linux/macOS/Windows checks and parser/stateful fuzzing on Linux/macOS.

The preceding lifecycle batch passed 128 Rust tests with all features enabled and 100 with default features,
Clippy with warnings denied, warning-free API documentation and the runnable chat
example including attachments/paged history. That batch's parser ASan smoke executed
185,700 inputs in 21 seconds; the extended stateful smoke executed 516 schedules in
241 seconds, including the versioned multi-action corpus and 89 new corpus entries.
These short runs verify the harness and exercise regressions; they are not a
substitute for sustained fuzzing or independent review.

The unchanged research/native baseline previously passed 143 Python tests, the
research vector check and verification of 230 unchanged vendored source files.

New regressions cover 65-segment pagination across restart, delayed grants after a
newer live era, source-selection freezing, preserved embedded attachment access,
forged future-admission rejection before sync, atomic history/plaintext commits,
range forgetting without retained parent-key access, immutable chunk retries,
final plaintext-commitment rejection, sink acknowledgment failures, empty files,
encrypted SQLite job restart and conservative dependency retention. Source tests
cover copy-before-retirement handoff failures, idempotent retry, range tombstones
that block stale copies, frozen export/read views, a two-record live staging bound,
local plaintext-before-cursor commit ordering, SQLite object quotas/corruption,
witness rollback rejection and version-5 migration without ratchet/archive reset.
Collection regressions cover witnessed mark bridges, uncertain mark/sweep/cleanup
commits, writes after cutoff, frozen view preservation, cross-vault ownership,
legacy rows, quota recovery, missing/restored journals and vault-format migration.
New storage regressions cover exact incremental page budgets, pinned WAL readers,
compaction/reopen readback, explicit NONE-format rebuilds preserving active marks,
cursors and other owners, one-time legacy byte-account migration, transactional
adoption/retry, and smaller-budget replay after an uncertain adoption commit.
See [source archive measurements and contracts](source-archive.md).
Roster regressions cover cross-author reuse after old-era retention, restarted
capability/object fetches, immutable reuse across renewal, legacy inline evidence,
false-roster rejection despite valid insider AEAD, and independent key rotation
on removal/directory growth. The new capability/object plaintext parsers are
included in the parser fuzz target. See [roster evidence](roster-evidence.md).

Tests exercise cryptographic framing, real primitive roundtrips and cross-backend
fixtures; exact covers and roster proofs; malformed/fake records without key
consumption; crash reservations and immutable retries; delayed unread eras;
readiness/import; explicit directory growth; history range/original-author checks;
SQLite rollback, interrupted witness advancement, atomic message visibility and
encrypted-block tampering. New replica tests cover lost gossip, periodic repair,
restart, quota atomicity, false first index claims, duplicate/reordered chunks,
retirement resurrection, server failover with differing arrival orders and raw
stream spoofing. Maintenance tests require all ready scopes, reject forged work
before leasing prekeys, and preserve unread published contribution tickets.

## Snapshot block invariant

Every commit creates a fresh independent root key held only by the latest
external witness. The root seals a manifest with each block's ciphertext ID and
independent key. AEAD binds the database and block position; the root also binds
the revision. Reuse is permitted only for byte-identical plaintext at the same
position. Changed bytes always get a fresh key/nonce, and their preceding block
key is absent from the new manifest. Current keys cannot decrypt a changed old
block merely because its encrypted bytes remain in a database backup.

The candidate transaction keeps the preceding anchored blocks as well as the new
ones until witness advancement is resolved. A crash before advancement reads the
old manifest and hides candidate application rows. A crash after advancement
selects the new manifest. Old changed-block secrets/plaintext are dropped before
calling a witness with an uncertain result; superseded decoded cache entries are invalidated before this boundary. Application message keys deliberately remain retained separately.

New field-aligned manifests reuse unchanged COW sections, reducing full snapshot
serialization and old-chunk decryption on writes. Optional decoded caching checks
a verified witness stamp on each read. Changed fields/session data and limit scans
still cost CPU, and state growth remains subject to explicit bounds. If the witness itself is restored with the database, the anti-rollback
assumption fails. OS/hardware histories, physical erasure, swap, compiler copies,
FFI scratch and malicious host processes need separate review.

## Independent review scope

Before deploying the scheme, an independent reviewer should examine:

- Cryptographic transcripts, domain separation, canonical parsing, FFI validation
  and constant-time/side-channel behavior of the exact pinned algorithms.
- Cross-layer key deletion: reservation, entry/self-delivery, contribution
  consumption, sender updates, skipped/unread retention, retirement and crashes.
- Consistent membership history versus authorization, malicious insiders,
  equivocation, recovery and directory growth while retaining old eras.
- Metadata capability rotation and concealed-origin assumptions, including what
  permissionless replicas and former members can correlate.
- Storage witness atomicity, backup/rollback behavior, keychain CAS behavior in
  an entitled host, and secret lifetime across Rust/native boundaries.
- Replica resource exhaustion, malicious index/dependency variants, withholding,
  retention horizons, host size limits and failover identity binding.
- The versioned page/attachment extension, plaintext commitment, cursor atomicity
  and shared era/page/content retention before freezing any interoperable format.
- Locally pinned compact owner verifier checkpoints, exact predecessor folding,
  retained public ancestry and signed paged owner-log transfer/activation.
- Approval display/commitment binding, canonical owner intent resolution, durable
  private coordinator leases/tombstones and protected-provider identity/deadline contracts.

No external audit was commissioned or represented as completed. Native macOS Keychain code compiles and the disposable check reaches the OS,
but its write is rejected with `errSecMissingEntitlement` (-34018) outside the
sandbox. An entitled signed host is needed to complete that native test. Windows
Credential Manager and Linux Secret Service providers are implemented; their
native sessions remain to be validated. A shared-lock bridge test proves one
winner under eight-thread CAS contention and verifies empty lock-file contents.
`examples/key_store_check.rs` runs the corresponding eight-process native check
and removes its disposable entry. See [key storage](keystore.md).

Earlier bandwidth reports predate D2 controls. The current 128-device profile is
recorded separately. Current persistent three-producer lifecycle artifacts and
scope limits are linked from [scale status](scaling.md).


The [earlier lifecycle receipt](results/lifecycle-verification.json) preserves the
preceding batch's counts; the follow-up receipt above records current validation. New regressions cover compact proposal reconstruction before policy,
corrupt/missing reused evidence without key consumption, decoded-cache erasure,
section reuse across size changes and uncertain witnesses, exact frozen owner
certificates/scopes, stable successor identities, duplicate activation claims,
authorized route recovery, fresh-inventory compaction after restart, version-6
migration, bootstrap identity/group/expiry checks, durable approvals, independent
content cohort collection and atomic per-group/variant quotas. Native macOS probe
output is recorded [separately](results/native-keystore-macos-probe.json) with
`qualified=false`; workflows need an entitled host and real platform sessions.
