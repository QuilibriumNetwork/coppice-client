# Member-held governance, adversarial infrastructure

The selected trust model puts the governance signing key on a member-held owner
device. Every server can be malicious. Server PeerIds, delivery tokens and server
counts confer no membership authority. The owner explicitly authorizes mutations
through `ApprovalPolicy`, verifies full scopes/readiness/exact covers, and serializes
the checkpoint history in an independently witnessed `Store` before returning a
Falcon certificate. Owner compromise/equivocation is outside this selected trust
assumption; this is not a Byzantine member-quorum protocol.

`OwnerGovernance<S,P>` combines the persistent signing log and encrypted RPC
endpoint. Its NTRU encryption key is held in a separate `KeyStore`. Use a distinct
stable namespace per owner database. `create` initializes it; `open` fails if a
required key is missing. `adopt_existing` explicitly adds encrypted transport to
an existing active member-held log without changing its Falcon anchor. Never
clone or roll back an active owner identity/log.

```rust,ignore
let mut keys = AppleKeychain::new("org.example.chat")?;
let store = SqliteStore::open_with_key_store(path, keys.clone(), "owner-log")?;
let owner = OwnerGovernance::create(store, &mut keys, "owner-kem", approval_policy)?;
let contact = owner.contact();
let config = GroupConfig::new(owner.public_key(), Limits::default())?;
// Move `owner` only into the trusted member device's worker/host.
let sealed = SealedAuthorityTransport::new(relay_transport, contact,
                                         &config.delivery_config().authority_key)?;
let governance = RemoteMembership::new(sealed);
```

Distribute the Falcon trust anchor through authenticated initial setup. A
`GovernanceContact` contains a NTRU public key, opaque route and owner signature.
Import it against that independent anchor, never by trusting a key supplied by a
relay. Contact replacement is authenticated; arbitrary server routing remains
untrusted.

Each RPC uses a fresh NTRU encapsulation and unpredictable request ID. Request and
response domains differ. Replies bind the exact encrypted request and use fresh
random salts, including on replay of the same request after the owner head changes.
An attacker cannot decrypt requests, replace contacts, splice replies or replay a
response into a fresh exchange. Requests and replies have canonical bounded
padding. Long-lived owner decryption keys are governance capabilities; their
compromise can expose captured governance traffic. They are not live message keys.

Private roster requests now include a member's Falcon signature over group,
exact era, delivery capability, member and nonce. The owner verifies that member
against the requested era. **A delivery token alone cannot retrieve a roster**:
servers know those tokens. Legacy unauthenticated roster RPCs are rejected.
`Driver` creates authenticated requests automatically. Custom membership adapters
implement `authenticated_membership`; its default rejects access. The old local
`membership` method is for trusted in-process use, not a remote authorization rule.

The `libp2p` host supports `/coppice/governance/1`. Public relays forward opaque
envelopes to a configured owner endpoint; the endpoint runs on the trusted member
device through `spawn_member_owner`. The relay CLI has no owner-key loading path.
Servers can alter routing, lose records or censor replies; endpoints authenticate
the owner independently. Direct networking still needs the spec's concealed-origin
transport where applicable; application member identities are not libp2p keys.

New entries also publish full roster evidence encrypted under the era directory
capability and authenticated by the checkpoint root. Returned members fetch it
from relays only when management/contribution validation needs it, keeping ordinary
entropy refresh independent of an online owner. Owner roster queries are a
separately authenticated fallback for legacy/missing evidence.

The owner is needed for new membership decisions and challenge-bound fresh-head
responses. An offline owner does not stop established sender lanes with the
default asynchronous policy. Prepared requests remain retryable when it returns.
`sync_before_send` can require a fresh owner response before sending, at an
availability cost. A censored/offline device cannot learn an unseen removal, and
no cryptographic scheme can force an adversarial server to deliver it. Once a
device observes a newer authenticated checkpoint, it cannot rewind to an older
one. Fresh queries cannot be answered with stale certificates by a relay.

Current-owner-authorized succession is implemented, including durable retirement,
successor activation, frozen historical authorizations and offline route recovery.
There is no separate recovery authority after current owner-key loss. See the
[handoff procedure and bounds](lifecycle.md#owner-succession).
