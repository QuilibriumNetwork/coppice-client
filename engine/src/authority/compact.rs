//! Private proposal deltas resolve only against the owner's already finalized history.
use super::*;
/// Opaque compact owner proposal. Hosts forward bytes; the owner expands and validates it
/// before presenting the complete membership decision to ApprovalPolicy.
#[derive(Clone)]
pub struct CompactProposal {
    checkpoint: Checkpoint,
    upserts: Vec<Credential>,
    removed: Vec<Id>,
    cover: Vec<Cover>,
    evidence: Vec<CatalogEvidence>,
    signature: Vec<u8>,
}
wire_struct!(CompactProposal {
    checkpoint,
    upserts,
    removed,
    cover,
    evidence,
    signature
});
impl CompactProposal {
    /// Bounded encrypted-governance payload; never publish these private bytes to a relay.
    pub fn to_private_bytes(&self) -> Vec<u8> {
        self.encode()
    }
    /// Parse a delta without trusting its base, changes or readiness claims.
    pub fn from_private_bytes(bytes: &[u8]) -> Result<Self> {
        Self::decode(bytes)
    }
}
fn known_ready(base: &Checkpoint, catalogs: &BTreeMap<Id, Catalog>) -> Result<BTreeSet<(Id, Id)>> {
    let mut known = BTreeSet::new();
    for c in &base.cover {
        let catalog = catalogs.get(&c.catalog).ok_or(Error::Missing(c.catalog))?;
        let node = catalog
            .nodes
            .iter()
            .find(|n| n.id == c.node)
            .ok_or(Error::Unauthorized)?;
        for id in &node.audience {
            known.insert((c.catalog, *id));
        }
    }
    Ok(known)
}
impl FinalizationRequest {
    pub(crate) fn compact_proposal(
        &self,
        cached: &BTreeSet<(Id, Id)>,
    ) -> Result<Option<CompactProposal>> {
        let Some(base) = self
            .base
            .as_ref()
            .filter(|b| b.id() == self.checkpoint.prior)
        else {
            return Ok(None);
        };
        let old: BTreeMap<_, _> = base.roster.iter().map(|c| (c.id, c)).collect();
        let current: BTreeSet<_> = self.checkpoint.roster.iter().map(|c| c.id).collect();
        let catalogs: BTreeMap<_, _> = self
            .catalogs
            .iter()
            .map(|c| (c.catalog.id(), (*c.catalog).clone()))
            .collect();
        // Only readiness proven by this exact finalized base may be omitted. A missing
        // base catalog simply prevents this optimization; it never implies readiness.
        let mut known = known_ready(base, &catalogs).unwrap_or_default();
        known.extend(cached.iter().copied());
        let upserts = self
            .checkpoint
            .roster
            .iter()
            .filter(|c| old.get(&c.id).is_none_or(|p| p.encode() != c.encode()))
            .cloned()
            .collect();
        let removed = old
            .keys()
            .filter(|id| !current.contains(*id))
            .copied()
            .collect();
        let evidence = self
            .catalogs
            .iter()
            .map(|c| CatalogEvidence {
                catalog: c.catalog.id(),
                ready: c
                    .ready
                    .iter()
                    .filter(|(id, _)| !known.contains(&(c.catalog.id(), **id)))
                    .map(|(id, s)| (*id, s.clone()))
                    .collect(),
            })
            .collect();
        Ok(Some(CompactProposal {
            checkpoint: self.checkpoint.compact(),
            upserts,
            removed,
            cover: self.checkpoint.cover.to_vec(),
            evidence,
            signature: self.signature.clone(),
        }))
    }
}
impl TrustedAuthority {
    pub(crate) fn expand_compact(&self, proposal: &CompactProposal) -> Result<FinalizationRequest> {
        let base = self
            .history
            .get(&proposal.checkpoint.prior)
            .map(|(cp, _)| cp)
            .ok_or(Error::Conflict)?;
        if base.group != proposal.checkpoint.group
            || proposal.checkpoint.sequence != base.sequence.checked_add(1).ok_or(Error::Limit)?
        {
            return Err(Error::Conflict);
        }
        let ids: Vec<_> = proposal.upserts.iter().map(|c| c.id).collect();
        if !sorted(&ids) && !ids.is_empty()
            || !sorted(&proposal.removed) && !proposal.removed.is_empty()
        {
            return Err(Error::Malformed);
        }
        let mut roster: BTreeMap<_, _> = base.roster.iter().map(|c| (c.id, c.clone())).collect();
        for id in &proposal.removed {
            if roster.remove(id).is_none() {
                return Err(Error::Unauthorized);
            }
        }
        for c in &proposal.upserts {
            if proposal.removed.binary_search(&c.id).is_ok() {
                return Err(Error::Malformed);
            }
            roster.insert(c.id, c.clone());
        }
        let mut checkpoint = proposal.checkpoint.clone();
        checkpoint.roster = roster.into_values().collect();
        checkpoint.cover = proposal.cover.clone().into();
        // Reconstruction must match the signed checkpoint before policy sees the decision.
        crate::directory::checkpoint_tree(&checkpoint)?;
        let mut confirmed = BTreeSet::new();
        for (prior, _) in self
            .history
            .values()
            .filter(|(cp, _)| cp.group == checkpoint.group)
        {
            confirmed.extend(known_ready(prior, &self.approved_catalogs)?);
        }
        Ok(FinalizationRequest {
            checkpoint,
            catalogs: proposal
                .evidence
                .iter()
                .map(|e| {
                    let catalog = self
                        .approved_catalogs
                        .get(&e.catalog)
                        .ok_or(Error::Missing(e.catalog))?;
                    Ok(CatalogState {
                        catalog: catalog.clone().into(),
                        approval: crypto::sign(
                            &self.sk,
                            &catalog.group,
                            b"pool authorization",
                            &catalog.id(),
                        )?,
                        ready: e.ready.clone(),
                    })
                })
                .collect::<Result<_>>()?,
            evidence: proposal.evidence.clone(),
            signature: proposal.signature.clone(),
            base: None,
            confirmed,
        })
    }
}

impl TrustedAuthority {
    pub(crate) fn directory_compaction(
        &self,
        cp: &Checkpoint,
        catalogs: &[CatalogState],
        old: &Checkpoint,
    ) -> Result<bool> {
        let fresh =
            !catalogs.is_empty() && catalogs.iter().all(|c| c.catalog.generation == cp.nonce);
        if !fresh {
            return Ok(false);
        }
        if cp.nonce == old.nonce
            || cp.next_slot != cp.active_count
            || cp.roster.len() != old.roster.len()
        {
            return Err(Error::Unauthorized);
        }
        for (slot, (new, prior)) in cp.roster.iter().zip(old.roster.iter()).enumerate() {
            let mut original = new.clone();
            original.slot = prior.slot;
            if new.slot != slot as u64 || original.encode() != prior.encode() {
                return Err(Error::Unauthorized);
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::*;
    use std::sync::{Arc, Mutex};
    #[test]
    fn compact_delta_reconstructs_before_policy_and_rejects_wrong_bases_and_rosters() {
        let owner = Arc::new(Mutex::new(TrustedAuthority::new()));
        let config =
            GroupConfig::new(owner.lock().unwrap().public_key(), Limits::default()).unwrap();
        let delivery = MemoryDelivery::default();
        delivery.register_group(config.delivery_config()).unwrap();
        let mut d = Driver::new(
            Client::create(MemoryStore::default(), config).unwrap(),
            delivery,
            owner.clone(),
            DriverOptions::default(),
        )
        .unwrap();
        let offer = d.join_request().unwrap();
        let id = offer.device_id();
        let plan = InventoryPlan::new(&[id]).unwrap();
        let (messages, _) = d.provision_inventory(&plan, &[offer], id, 3).unwrap();
        for message in messages {
            d.accept_inventory(&[message.request]).unwrap();
        }
        d.poll().unwrap();
        d.change_members(&[id], Policy::None).unwrap();
        let request = d.client_mut().prepare_era(&[id], Policy::None).unwrap();
        let owner = owner.lock().unwrap();
        let base = owner.heads.values().next().unwrap();
        let known = known_ready(base, &owner.approved_catalogs).unwrap();
        let compact = request.compact_proposal(&known).unwrap().unwrap();
        assert!(compact.encode().len() + 1000 < request.encode().len());
        assert!(compact.upserts.is_empty() && compact.removed.is_empty());
        let restored = owner.expand_compact(&compact).unwrap();
        assert_eq!(restored.members(), request.members());
        let mut fork = compact.clone();
        fork.checkpoint.prior = [9; 32];
        assert!(owner.expand_compact(&fork).is_err());
        let mut false_roster = compact.clone();
        let mut member = request.checkpoint.roster[0].clone();
        member.slot += 1;
        false_roster.upserts.push(member);
        assert!(owner.expand_compact(&false_roster).is_err());
        let mut duplicate = compact.clone();
        duplicate.removed = vec![id, id];
        assert!(owner.expand_compact(&duplicate).is_err());
        let mut approver = owner.clone();
        assert_eq!(
            approver.approve(&restored).unwrap().checkpoint,
            request.checkpoint()
        );
    }
}
