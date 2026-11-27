//! Local trust checkpoints: carry historical verifier scopes, not a replayed signature chain.
//! A successor is adopted ONLY by validating its signed edge against the previously pinned
//! anchor and computing this deterministic checkpoint. Standalone parsing is never ancestry.
use super::*;
#[derive(Clone)]
pub(super) struct Frozen {
    pub key: Vec<u8>,
    pub scopes: BTreeMap<Id, Cutover>,
    pub transition: Id,
}
wire_struct!(Frozen {
    key,
    scopes,
    transition
});
struct Checkpoint {
    magic: [u8; 8],
    retired: Vec<Frozen>,
    last: OwnerTransition,
}
wire_struct!(Checkpoint {
    magic,
    retired,
    last
});
pub(super) struct View {
    pub active: Vec<u8>,
    pub retired: Vec<Frozen>,
    pub last: Option<OwnerTransition>,
}
fn scopes_valid(scopes: &BTreeMap<Id, Cutover>) -> bool {
    scopes.values().all(|s| {
        s.checkpoints.keys().eq(s.certificates.keys())
            && !s.catalogs.windows(2).any(|w| w[0] >= w[1])
    })
}
pub(super) fn view(bytes: &[u8]) -> Result<View> {
    if !bytes.starts_with(b"CoppAu02") {
        let keys = Keys::parse(bytes)?;
        let mut active = keys.root;
        let mut retired = Vec::new();
        let last = keys.steps.last().cloned();
        for edge in keys.steps {
            retired.push(Frozen {
                key: active,
                scopes: edge.scopes.clone(),
                transition: edge.id(),
            });
            active = edge.successor.signing;
        }
        return Ok(View {
            active,
            retired,
            last,
        });
    }
    let c = Checkpoint::decode(bytes)?;
    if c.magic != *b"CoppAu02"
        || c.retired.is_empty()
        || c.last.format != 2
        || c.retired
            .iter()
            .any(|r| r.key.len() != 897 || !scopes_valid(&r.scopes))
    {
        return Err(Error::Malformed);
    }
    c.last.successor.validate()?;
    let latest = c.retired.last().ok_or(Error::State)?;
    if latest.transition != c.last.id() || latest.scopes.encode() != c.last.scopes.encode() {
        return Err(Error::Crypto);
    }
    crypto::verify(
        &latest.key,
        &[0; 32],
        c.last.domain(),
        &c.last.body(),
        &c.last.signature,
    )?;
    Ok(View {
        active: c.last.successor.signing.clone(),
        retired: c.retired,
        last: Some(c.last),
    })
}
pub(super) fn advance(previous: &[u8], edge: &OwnerTransition) -> Result<Vec<u8>> {
    let mut old = view(previous)?;
    if edge.format != 2 || edge.previous != anchor_id(previous) || !scopes_valid(&edge.scopes) {
        return Err(Error::Conflict);
    }
    if edge.successor.signing == old.active
        || old.retired.iter().any(|r| r.key == edge.successor.signing)
    {
        return Err(Error::Unauthorized);
    }
    old.retired.push(Frozen {
        key: old.active,
        scopes: edge.scopes.clone(),
        transition: edge.id(),
    });
    let bytes = Checkpoint {
        magic: *b"CoppAu02",
        retired: old.retired,
        last: edge.clone(),
    }
    .encode();
    if bytes.len() > crate::codec::MAX_WIRE - 2048 {
        return Err(Error::Limit);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn step(authority: &mut TrustedAuthority, format: u8) -> OwnerTransition {
        let mut keys = crate::MemoryKeyStore::default();
        let successor = OwnerCandidate::prepare(&mut keys, "step").unwrap();
        let mut edge = OwnerTransition {
            format,
            previous: anchor_id(&authority.pk),
            successor,
            scopes: BTreeMap::new(),
            log: [0; 32],
            signature: Vec::new(),
        };
        edge.signature =
            crypto::sign(&authority.sk, &[0; 32], edge.domain(), &edge.body()).unwrap();
        let next = edge.next_anchor(&authority.pk).unwrap();
        authority.pk = next;
        authority.sk = Signing::decode(&keys.read("step/signing").unwrap().unwrap().secret)
            .unwrap()
            .private;
        edge
    }
    #[test]
    fn compact_checkpoints_cross_the_former_count_limit_and_require_exact_pinned_ancestry() {
        let mut owner = TrustedAuthority::new();
        let root = owner.pk.clone();
        step(&mut owner, 1);
        assert_eq!(&owner.pk[..8], b"CoppAu01");
        let mut before = Vec::new();
        let mut edge = None;
        for _ in 0..24 {
            before = owner.pk.clone();
            edge = Some(step(&mut owner, 2));
            assert!(extends(&owner.pk, &before));
        }
        assert_eq!(view(&owner.pk).unwrap().retired.len(), 25);
        assert!(
            !extends(&owner.pk, &root),
            "an independently parsed checkpoint is not a chain proof from an arbitrary ancestor"
        );
        let mut altered = Checkpoint::decode(&owner.pk).unwrap();
        altered.retired[0].key[0] ^= 1;
        let bytes = altered.encode();
        assert!(view(&bytes).is_ok(),"older verifier data is authenticated by the full pinned checkpoint, not standalone historical signatures");
        assert!(!extends(&bytes, &before));
        assert_ne!(edge.unwrap().next_anchor(&before).unwrap(), bytes);
    }
}
