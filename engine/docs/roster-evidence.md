# Reusable private roster evidence

The library publishes one encrypted roster object and a small per-era capability
instead of repeating the whole roster in each unchanged-membership renewal.
`Driver::change_members`, `refresh_keys`, `poll`, `receive` and `retry` handle this
without a new application interface. Implementors still store/send opaque
`Outbound` records and return received bytes. Services receive no roster key.

## Scope and authentication

A roster object uses an independent random key. Its encrypted body binds the
complete credential vector, directory capacity, authenticated roster root and
hidden directory salt. The era capability contains the object's ciphertext ID
and key, encrypted under that era's independently fresh directory capability.
Current candidate capabilities are 293 record bytes, independent of roster size.
They contain no receiving-ticket, message, attachment or archive keys.

Reuse requires equality of group, directory capacity, active count, roster root
and hidden salt with the currently installed authenticated session. A policy-only
renewal can reuse this identical roster scope. Membership changes and directory
growth create a fresh object and independent key. Previous directory/object keys
cannot open the new scope. The retained object describes the same roster during
unchanged renewals; this is not a forward-secrecy claim for changing roster data.
Live sender/message ratchets and their erasure rules are unchanged.

A receiver first authenticates the era capability, then fetches its full ciphertext
identifier. It checks the ID, record type/group, AEAD, bound root/capacity/salt,
active count, canonical credential ordering and full blinded roster-tree root.
Possession of an era directory key alone cannot authorize a false roster. The
owner's independently authenticated checkpoint remains the membership authority.
Contribution validation still verifies complete, disjoint receiving coverage.

The capability is a candidate D2 record of kind 20; its object is kind 21.
Kind 16 inline encrypted rosters remain readable. Older readers reject the new
record kinds; this is a candidate-format extension, not negotiated compatibility.
Endpoint snapshots now use version 8; source-vault format stays `CoppArc3`. The primitive
suite remains NTRU-HPS-2048-677, Falcon-padded-512, SHAKE256 and ChaCha20-Poly1305.

## Recovery, retention and budgets

Prepared capability/object ciphertexts commit in the existing immutable outbox.
The bounded encrypted-record cache keeps the small capability envelope across
restarts. Reuse does not create an extra plaintext roster-key cache or an
unbounded index. Explicitly abandoning cached dependencies, legacy inline
metadata or an owner-only recovered view may leave no reusable envelope; the
next author then publishes fresh roster ciphertext. Correctness never depends
on a cache hit.

A capability depends on the roster object's ciphertext ID. Its era's control
retention bucket retains the capability, so retaining the latest common entry
also preserves a roster object first published in an older era. Retention can
remove that older entry and envelope without breaking the newer era's evidence.
Relays can correlate a shared object across these unchanged roster scopes; the
existing unchanged directory-root dependency already exposes that correlation.
Membership transitions do not reuse either object or key.

Missing/reordered objects use the durable dependency queue, including after
restart. A valid object arriving before its reference can be cached. Verified
objects are released from the dependency cache when no other queued reference
may need them. The cache retains its existing object/byte bounds. Corruption,
withholding and quota exhaustion cannot install a partial roster or consume an
entry/contribution ticket as if validation had succeeded. `DriverReport` exposes
unavailable work; `retry` resumes after conditions improve. If retained evidence
is unavailable, the existing member-authenticated private owner fallback remains
available when the owner is online. No server assertion authorizes membership.

Forgetting a retained era removes its cached envelopes and directory key through
the existing session-retirement path. A newer unchanged scope can still retain
its authorized access to the identical roster object. Forgotten live-message
keys cannot be recovered from roster evidence.

## Measurements

`examples/roster_renewals.rs` provisions a complete real receiving inventory for
one producer. It measures setup, genesis and three unchanged-roster renewals,
reopening the author before each renewal. It then installs only the latest entry
on a previously absent member, disables the owner endpoint, and requires that
member to validate a new contribution using retained roster evidence.

Delivery and sealed owner RPC bytes include canonical 128-byte service padding
and are reported separately. Record-body bytes exclude RPC/retention framing.
Private setup/coordinator forwarding, libp2p/network headers, anonymous routing,
physical storage and isolated peak RSS are outside these measurements. Endpoint
snapshots, published record counts, relay object counts and wall times are also
reported; other verification tasks ran concurrently, so times are not isolated
latency/throughput benchmarks.

Run:

```sh
cargo run --release --example roster_renewals -- 16
cargo run --release --example roster_renewals -- 64
```

See [16 devices](results/roster-renewals-16.json) and
[64 devices](results/roster-renewals-64.json). Each renewal publishes only a small
capability, a common entry and one selected wrapper. Total publication bodies
are 4,919 bytes at 16 devices and 4,983 bytes at 64; the common entry's author proof
grows with directory depth. In those earlier fixtures, private owner uploads were 30,464 and 110,848
bytes respectively per renewal. The final refresh phase makes zero owner RPCs.

The current implementation also compacts private owner proposals and reuses
contribution evidence. See [current 16-device results](results/compact-renewals-16.json),
[current 64-device results](results/compact-renewals-64.json), and the
[lifecycle/evidence contract](lifecycle.md). Initial public inventory and changed
roster data still require full authentication.

Current compact renewal uploads are 3,584 owner RPC bytes at both 16 and 64 devices,
with publication bodies unchanged at 4,919/4,983 bytes. These fixtures restart the
client between renewals while retaining the remote membership adapter's readiness
hint; a cold adapter safely sends more readiness. Contribution evidence objects
are reused independently of that hint. Process-wide lifecycle CPU/RSS/storage
measurements are reported separately in [scale status](scaling.md).
