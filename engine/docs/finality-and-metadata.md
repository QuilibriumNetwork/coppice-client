# Asynchronous delivery, membership and metadata revocation

Messages, receiving-pool publications and ordinary entropy refresh remain
asynchronous. Servers can deliver different orders; missing dependencies can
arrive later. A membership fork is a separate decision: P→A removes Bob while
P→B retains him. Once B discloses its entry to Bob, later selecting A cannot undo
that disclosure. Spec §0.1/§3 therefore require an authenticated consistent
membership history outside ordinary refresh.

The selected adapter now runs on a member-held owner device. The owner explicitly
authorizes changes and persists its serialized log with an independent rollback
witness. Servers only forward encrypted requests and signed evidence. They cannot
authorize membership, replace the pinned key, forge a fresh challenge response or
obtain a roster merely by possessing delivery tokens. See [owner governance](owner-governance.md).
No member quorum or new consensus protocol is introduced. The owner itself is a
trusted endpoint under this selected model.

## Implemented control-metadata changes

New control envelopes use `CoppR4D2`; old D1 records remain readable. The old group
lookup secret no longer decrypts newly provisioned catalogs, readiness, wrappers,
recipient enrollment packages or history grants.

- Each new catalog has an independent metadata key distributed inside recipient
  NTRU enrollment packages. The assigned producer also receives metadata access
  without obtaining other audiences' private receiving tickets.
- Each receiving node has an independent metadata key, committed by its signed
  catalog. Only its audience, publisher and assigned producer receive it. New
  wrapper discovery selectors and outer encryption derive from that node's key.
  Exact-cover selection excludes removed members, and producer assignments are
  immutable: an old producer's metadata does not authorize another producer.
- New enrollment/grant envelopes hide their recipient, signatures and metadata
  under the recipient's independent NTRU key. Selectors are random and privately
  forwarded; no public recipient hint is included. Enrollment opening tries a
  bounded set of current/reserved private keys without consuming one on failure.
- Contribution capsules carry their complete authenticated catalog/readiness
  evidence inside encryption, allowing authorized recipients to verify exact
  coverage without giving the former group lookup key new metadata access.
- Entries publish a small roster capability under their fresh era directory key.
  Unchanged roster scopes reuse an independently encrypted object; membership
  changes/growth rotate both object and key. Members authenticate its full contents
  against the checkpoint root and scope before installing a view. Returning members
  can refresh without an online owner or previously cached full roster. The
  [roster evidence contract](roster-evidence.md) covers retention and recovery.

History issuers forward `outbound.retrieval_request()` privately; recipients use
`Driver::accept_history_grant_from`. The no-argument grant discovery method is a
legacy read path. New admission still does not automatically grant history.

Retained old scopes remain readable to their previous holders. Offline imports
of an already issued old pool and retirement of that old scope can expose its
old metadata to those holders; copied capabilities cannot be withdrawn. Old or
compromised prepublished enrollment keys do not provide post-compromise recovery.
New cohorts and new entries must use appropriately authorized fresh capabilities.

## Directory reblinding

Protecting envelopes alone leaves another correlation: former members know old
roster blinds and slots, and can recognize changes in public directory hashes.
New membership transitions therefore salt **both active and empty leaves** with
a fresh secret carried inside the authorized entry and encrypted governance
request. The candidate checkpoint's existing `nonce` field holds this directory
salt. Stable slots and individual identity blinds are preserved; the salt is not
published with hash nodes.

The owner rejects a new membership/capacity change that reuses the preceding salt,
and requires the salted root for new finalizations. Proofs bind the authenticated
checkpoint's salt; old certificates/proofs remain readable. Ordinary renewals
with unchanged membership/capacity can reuse the private salt and unchanged nodes.
The public service still assembles opaque path proofs without knowing credentials
or the salt.

This costs O(capacity) hash-node publication on a membership change. It preserves
compact recipient return, but supersedes the earlier incremental-removal upload
measurement. [Scaling work](scaling.md) includes reducing that cost without
reintroducing known-slot leakage.

## Limits of the claim

This revokes future cryptographic control access through excluded receiving
scopes. It does not stop a permissionless server from keeping old ciphertext or
hide group activity, packet sizes, timing, server connections or an authorized
member deliberately sharing information. libp2p transport identities must remain
separate from member keys; concealed-origin endpoint routing remains a deployment
requirement. NTRU key privacy/traffic-analysis composition still needs review.

Servers can withhold every copy or delay a removal indefinitely. An offline or
censored sender cannot enforce a decision it has not learned. Established lanes
remain usable under the asynchronous profile; `sync_before_send` can require a
fresh owner response at an availability cost. No stale response can satisfy a
fresh challenge, and informed devices cannot rewind their installed checkpoint.
