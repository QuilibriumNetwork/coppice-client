# Paged history and embedded attachments

The Rust implementation includes encrypted history indexes and separately paced
attachment jobs. These are versioned experimental formats, not audited formats.
The cryptographic suite is unchanged. Legacy grants remain readable and keep
their 2,048-capability wire bound; the new paged root contains one index reference.

Attachments are authenticated message content. Small files can already be encoded
inline in the application bytes passed to `send`/`encrypt`, within message budgets.
For large content, the body embeds an attachment manifest/read capability; only the
encrypted bulk bytes live outside that envelope. Storage chunking does not create
a separate logical permission object.

The selected behavior is an **explicit grant by an authorized endpoint**, encrypted
history pages, and **automatic attachment access with the granted messages**.
Admission alone does not issue history. Attachments have independent object keys
for streaming and storage, but the UI does not require a second attachment grant.

## Grant and encrypted index

An exporter freezes a finite immutable export. Its signed grant root binds the
group, policy/version, recipient device, one-use history enrollment ticket,
admission checkpoint/certificate, requested authenticated era range, export ID,
message count, ordered page commitments and manifest version. It exports archive
capabilities only; no live chaining value, sender frontier, admission root or
future archive derivation key. One recipient-specific NTRU envelope protects the
root; its selector is random and forwarded privately, as in current D2 grants. Import atomically consumes that one-use history private key and stores the
root capability before emitting an acceptance notification.

Use a bounded authenticated tree of encrypted index pages, rather than an
unbounded list in the root. A leaf page contains at most 64 independent segment
capabilities; an index page contains at most 64 child ciphertext IDs, independent
page keys, subtree counts and ordering bounds. Every page binds export ID, group,
tree level, position and range. Page ciphertext IDs and key capabilities are
authenticated by their parent, with a signed root at the top. Limits bound page
size, depth, total records, downloaded bytes and concurrent work. A recipient can
stop, restart or fetch one subtree without downloading every capability first.

The export order is deterministic `(era sequence, sender ID, sender generation,
message counter, segment ID)`. It is an index order, not a claim of a single
chronological order across asynchronous senders. These fields and page bounds
stay encrypted. Immutable export-root and page capabilities form the continuation
cursor; server offsets and timestamps cannot extend the signed range. New retained
messages require a new explicit grant/export, rather than silently extending one.
A valid queued grant remains readable after the recipient advances beyond its
authenticated admission checkpoint; it never rewinds live state. A newer admission
requires synchronization after certificate/signature verification. The selected
owner is trusted to serialize membership history.

Each segment retains original signed content, source checkpoint/certificate and
author credential proof. Before exposing a historical message, the recipient
checks its original signature/context and the intersection of the grant range,
admission policy and original source policy. Server timestamps are irrelevant.
Page authentication authorizes fetching capabilities; it does not replace
original authorship verification or broaden a source's history eligibility.

Prepare grants as durable jobs: freeze the selection, reserve one-use encryption
inputs, persist immutable encrypted pages and outbox, then publish the root.
Retries resend identical objects. Recipients persist verified page progress and
message IDs; eviction never restores a consumed history key. Existing old grants
can remain readable while this is introduced under a separately versioned format.
The current 2,048-record wire limit should not be raised to represent an index.

## Automatic attachments

An attachment has an independent random object identifier and random object key.
Its encrypted manifest commits total plaintext length, chunk size, chunk count
and chunk ciphertext hashes. Streaming chunks are 256 KiB;
server-to-server transfer may split those encrypted objects into the existing
32 KiB replication frames. Per-chunk AEAD keys/nonces are domain-separated from
the object key and bind group, object, chunk position, total length and format.
No attachment key derives live message or archive keys. Every chunk, including the final one, is padded to 256 KiB plus its fixed
48-byte encrypted framing. The initial limit is 4,096 chunks (one GiB). Metadata
names/media types are limited to 1,024/256 UTF-8 bytes. A message embeds at most
32 attachment references. These are resource bounds, not cryptographic limits.

The authenticated message body includes its attachment manifest ID and read
capability, including the object key. File name, MIME type and a running plaintext commitment remain encrypted and
authenticated. The commitment starts with a domain-separated SHAKE hash of total
length and chunk size, then hashes the preceding commitment, index and each
plaintext chunk under a separate step domain. This is a versioned structured
commitment, not a raw whole-file SHAKE digest. The final verified chunk must match
it before the sink can acknowledge completion. A historical archive preserves that exact
message content, so granting the message also grants its attachments automatically.
There is no separate permission-selection layer and no silent stripping of a
signed attachment reference. If a deployment later wants redacted exports, those
must be explicitly labeled derivative exports; they cannot masquerade as the
original signed message.

The endpoint generates/uploads encrypted chunks as a durable job and sends the
message only after the required immutable object commitments exist. Interrupted
uploads retry unchanged bytes; a restarted upload with new inputs gets a new
object identity. Receivers verify manifest and chunk hashes/AEAD before releasing
each authenticated chunk; they expose completion only after verifying the declared
length and complete manifest. Do not feed unverified bytes to external viewers.

History text and live return never wait for attachment downloads. A missing or
expired object is an availability status; it does not invalidate an otherwise
authenticated message. Attachment fetch progress belongs to a separate bounded
job with explicit cancel/retry/forget operations. The application supplies byte
sources/sinks and object storage, while the library handles encryption, manifests,
capabilities, verification and ready-to-send protocol objects.

Retaining archive/attachment capabilities deliberately retains access outside
live forward secrecy. Forgetting a local grant/object key cannot revoke a copy
another recipient kept. Retention roots must keep referenced encrypted objects
for the promised history horizon. Direct public message-to-attachment dependency
edges would reveal correlations, so replication should retain conservative opaque
archive/object buckets or a separately analyzed private lease scheme. Shared era, admission-page and attachment cohorts permit finer collection of new
archives. Legacy group-wide buckets remain conservative; indefinite index
maintenance still requires explicit bounded lifecycle policy. See [content cohorts](lifecycle.md#embedded-attachment-retention).

## Application surface and current bounds

`Driver::prepare_history_grant` returns an opaque `HistoryGrantId`, a privately
forwarded root `Outbound` and an I/O report. `resume_history_grant` recovers the
same root and flushes pending immutable pages. The recipient calls
`accept_history_grant_from(root.retrieval_request())`, then `read_history_page`
repeatedly. `HistoryAvailable` identifies the durable import cursor;
`history_progress` reports committed segment counts. Each read handles at most
one 64-segment leaf and respects the driver's byte/operation budgets. A crash
commits either both plaintext and progress or neither. Missing objects remain
retryable. The cursor retains only one leaf and a bounded traversal stack; it
does not insert the full export into the live archive-capability map.
`forget_history(range)` drops every overlapping paged import in full: retaining
a parent capability would otherwise preserve access to the forgotten range.
Already stored application plaintext and copied capabilities are unaffected.

Index pages are bounded to 512 KiB. Fanout is 64 and maximum root level is 3, with an independent 100,000-segment
format/work bound. At most 16 exports and 16 imports are retained per endpoint.
The inline source-capability path remains bounded by `Limits::archive_records`
(default 2,048) and its 32 MiB source/outbox budgets. The optional [source vault](source-archive.md)
uses that live map only for bounded staging. It stores source capabilities in
separately witnessed copy-on-write indexes and builds exports one page per step.
The existing inline `prepare_history_grant` remains an atomic bounded convenience;
a bound source vault uses `begin_history_export`, `advance_history_export` and
`finish_history_export`. Legacy snapshots recover missing signed order fields by
validating original segments before handoff/preparation, within driver budgets.
New sends/receives cache those fields directly.

`driver.create_content_jobs(separate_store)` initializes the independent encrypted
attachment Store; `open_content_jobs` reopens it and checks its group. The store
uses its own witness/namespace, and holds at most 16 combined upload/download jobs
and 8 MiB of serialized metadata/pending ciphertext. It never buffers the whole
file. `ContentJobs::prepare_attachment` fixes metadata and length;
`Driver::write_attachment_chunk` encrypts/uploads one chunk, and
`Driver::finish_attachment` publishes the manifest and returns an opaque
`Attachment`. Compose `MessageContent::new(body, attachments)` and call
`send_content`; references become original signed content bytes.

Decode authenticated live/history bytes with `MessageContent::from_message_bytes`.
Call `prepare_download` on its attachment and `Driver::read_attachment_chunk`
for bounded verified bytes. Persist each chunk at its authenticated offset before
calling `acknowledge_chunk`. An unacknowledged chunk remains readable after a
crash; no file plaintext is retained in the job store. `download_complete` requires
the authenticated manifest, final plaintext commitment and every sink acknowledgment.
Text/history processing never waits for file downloads. Display names are not
safe filesystem paths. `forget` discards completed/cancelled job state without revoking shared
capabilities or deleting server objects. Discard completed upload/download jobs
when the application no longer needs retries; retaining them deliberately retains
file decryption capabilities independently of live ratchet deletion.

Records 17/18/19 carry attachment objects/index pages/paged grant roots in D2.
Pages and file records have random public context fields; individual message-to-file
links remain encrypted. New archives use source-era buckets, history pages share an
admission-checkpoint cohort, and embedded attachments retain shared content cohorts.
Grant dependencies reference those shared roots, never exact segment/file IDs.
Unrelated new eras can be collected. Grants in one page cohort deliberately share
retention; paged grants conservatively retain old group-wide archive buckets for
legacy partial exports. Servers may still withhold objects.
Endpoint snapshots are version 8; versions 2–7 migrate without resetting live
keys or reservations, with frozen old capability/import layouts. New archive
capabilities use `CoppAC02`; legacy capabilities remain readable.


Typed content now emits `CoppMsg2` and attachment jobs use `CoppJob2`, with readers
for their version-1 predecessors. Cohort hints stay inside authenticated content;
public dependency metadata refers to shared buckets rather than exact attachment
IDs. Use `set_retention_cohort` and the typed driver send methods to opt in.
