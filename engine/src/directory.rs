//! Blinded, content-addressed roster directory and context-bound inclusion proofs.
use crate::{
    codec::{wire_struct, Wire},
    crypto,
    model::{Cover, Credential, Record},
    Error, Id, Result,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Proof {
    pub index: u64,
    pub count: u64,
    pub siblings: Vec<Id>,
}
wire_struct!(Proof {
    index,
    count,
    siblings
});
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct CredentialProof {
    pub credential: Credential,
    pub proof: Proof,
}
wire_struct!(CredentialProof { credential, proof });
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct DirectoryNode {
    pub capacity: u64,
    pub depth: u32,
    pub index: u64,
    pub left: Id,
    pub right: Id,
}
wire_struct!(DirectoryNode {
    capacity,
    depth,
    index,
    left,
    right
});
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct RosterProof {
    pub root: Id,
    pub capacity: u64,
    pub leaf: Id,
    pub proof: Proof,
}
wire_struct!(RosterProof {
    root,
    capacity,
    leaf,
    proof
});

pub(crate) fn capacity_valid(capacity: u64) -> bool {
    capacity > 0 && capacity <= crate::MAX_DIRECTORY_CAPACITY && capacity.is_power_of_two()
}
pub(crate) fn empty(group: &Id, capacity: u64, slot: u64) -> Id {
    crypto::hash(
        b"roster empty",
        &[group, &capacity.to_be_bytes(), &slot.to_be_bytes()],
    )
}
pub(crate) fn leaf(group: &Id, capacity: u64, c: &Credential) -> Id {
    crypto::hash(
        b"roster leaf",
        &[group, &capacity.to_be_bytes(), &c.encode()],
    )
}
fn branch(group: &Id, capacity: u64, depth: u32, index: u64, left: &Id, right: &Id) -> Id {
    crypto::hash(
        b"roster node",
        &[
            group,
            &capacity.to_be_bytes(),
            &depth.to_be_bytes(),
            &index.to_be_bytes(),
            left,
            right,
        ],
    )
}
impl DirectoryNode {
    pub fn id(&self, group: &Id) -> Result<Id> {
        if !capacity_valid(self.capacity)
            || self.depth >= self.capacity.trailing_zeros()
            || self.index >= (self.capacity >> (self.depth + 1))
        {
            return Err(Error::Malformed);
        }
        Ok(branch(
            group,
            self.capacity,
            self.depth,
            self.index,
            &self.left,
            &self.right,
        ))
    }
}
impl Proof {
    pub fn roster_root(&self, group: &Id, capacity: u64, mut value: Id) -> Result<Id> {
        if !capacity_valid(capacity)
            || self.count != capacity
            || self.index >= capacity
            || self.siblings.len() != capacity.trailing_zeros() as usize
        {
            return Err(Error::Malformed);
        }
        let mut index = self.index;
        for (depth, sibling) in self.siblings.iter().enumerate() {
            value = if index & 1 == 0 {
                branch(group, capacity, depth as u32, index >> 1, &value, sibling)
            } else {
                branch(group, capacity, depth as u32, index >> 1, sibling, &value)
            };
            index >>= 1;
        }
        Ok(value)
    }
}
impl CredentialProof {
    pub fn verify_checkpoint(&self, cp: &crate::model::Checkpoint) -> Result<()> {
        self.credential.validate(&cp.group)?;
        if self.credential.slot != self.proof.index {
            return Err(Error::Unauthorized);
        }
        let original = leaf(&cp.group, cp.capacity, &self.credential);
        let current = salted_leaf(&cp.nonce, &original);
        if self.proof.roster_root(&cp.group, cp.capacity, current)? == cp.roster_root {
            return Ok(());
        }
        // Legacy certificates remain readable. New owner approvals require the salted root.
        self.verify(&cp.group, cp.capacity, &cp.roster_root)
    }
    pub fn verify(&self, group: &Id, capacity: u64, root: &Id) -> Result<()> {
        self.credential.validate(group)?;
        if self.credential.slot != self.proof.index
            || &self
                .proof
                .roster_root(group, capacity, leaf(group, capacity, &self.credential))?
                != root
        {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}
impl RosterProof {
    pub fn verify(&self, group: &Id) -> Result<()> {
        if self.proof.roster_root(group, self.capacity, self.leaf)? != self.root {
            return Err(Error::Crypto);
        }
        Ok(())
    }
    pub fn selector(&self, group: &Id) -> Id {
        proof_selector(group, &self.root, self.capacity, self.proof.index)
    }
}
pub(crate) fn proof_selector(group: &Id, root: &Id, capacity: u64, index: u64) -> Id {
    crypto::hash(
        b"roster proof selector",
        &[group, root, &capacity.to_be_bytes(), &index.to_be_bytes()],
    )
}
pub(crate) fn credential_selector(directory: &[u8], era: &Id, member: &Id) -> Id {
    crypto::hash(b"private credential selector", &[directory, era, member])
}

pub(crate) struct RosterTree {
    pub capacity: u64,
    pub levels: Vec<Vec<Id>>,
    pub credentials: BTreeMap<Id, Credential>,
}
impl RosterTree {
    pub fn new(group: Id, capacity: u64, roster: &[Credential]) -> Result<Self> {
        Self::build(group, capacity, roster, None)
    }
    pub fn new_salted(group: Id, capacity: u64, roster: &[Credential], salt: &Id) -> Result<Self> {
        Self::build(group, capacity, roster, Some(salt))
    }
    fn build(group: Id, capacity: u64, roster: &[Credential], salt: Option<&Id>) -> Result<Self> {
        if !capacity_valid(capacity) {
            return Err(Error::Limit);
        }
        let mut leaves: Vec<_> = (0..capacity).map(|i| empty(&group, capacity, i)).collect();
        let mut slots = std::collections::BTreeSet::new();
        let mut credentials = BTreeMap::new();
        for c in roster {
            c.validate(&group)?;
            if c.slot >= capacity
                || !slots.insert(c.slot)
                || credentials.insert(c.id, c.clone()).is_some()
            {
                return Err(Error::Malformed);
            }
            leaves[c.slot as usize] = leaf(&group, capacity, c);
        }
        if let Some(salt) = salt {
            for leaf in &mut leaves {
                *leaf = salted_leaf(salt, leaf);
            }
        }
        let mut levels = vec![leaves];
        while levels.last().unwrap().len() > 1 {
            let depth = (levels.len() - 1) as u32;
            levels.push(
                levels
                    .last()
                    .unwrap()
                    .chunks_exact(2)
                    .enumerate()
                    .map(|(i, p)| branch(&group, capacity, depth, i as u64, &p[0], &p[1]))
                    .collect(),
            );
        }
        Ok(Self {
            capacity,
            levels,
            credentials,
        })
    }
    pub fn root(&self) -> Id {
        self.levels.last().unwrap()[0]
    }
    pub fn credential_proof(&self, id: &Id) -> Result<CredentialProof> {
        let credential = self.credentials.get(id).ok_or(Error::Unauthorized)?.clone();
        Ok(CredentialProof {
            proof: self.proof(credential.slot)?,
            credential,
        })
    }
    pub fn proof(&self, slot: u64) -> Result<Proof> {
        if slot >= self.capacity {
            return Err(Error::Malformed);
        }
        let mut index = slot as usize;
        let mut siblings = Vec::new();
        for level in self.levels.iter().take(self.levels.len() - 1) {
            siblings.push(level[index ^ 1]);
            index >>= 1;
        }
        Ok(Proof {
            index: slot,
            count: self.capacity,
            siblings,
        })
    }
    pub fn nodes(&self) -> Vec<DirectoryNode> {
        let mut out = Vec::new();
        for (depth, level) in self.levels.iter().enumerate().take(self.levels.len() - 1) {
            for (index, pair) in level.chunks_exact(2).enumerate() {
                out.push(DirectoryNode {
                    capacity: self.capacity,
                    depth: depth as u32,
                    index: index as u64,
                    left: pair[0],
                    right: pair[1],
                });
            }
        }
        out
    }
}
pub(crate) fn salted_leaf(salt: &Id, leaf: &Id) -> Id {
    crypto::hash(b"private directory leaf/2", &[salt, leaf])
}
pub(crate) fn checkpoint_tree(cp: &crate::model::Checkpoint) -> Result<RosterTree> {
    let tree = RosterTree::new_salted(cp.group, cp.capacity, &cp.roster, &cp.nonce)?;
    if tree.root() == cp.roster_root {
        return Ok(tree);
    }
    let legacy = RosterTree::new(cp.group, cp.capacity, &cp.roster)?;
    if legacy.root() != cp.roster_root {
        return Err(Error::Unauthorized);
    }
    Ok(legacy)
}

fn cover_leaf(group: &Id, count: u64, index: u64, entry: &Cover) -> Id {
    crypto::hash(
        b"cover leaf",
        &[
            group,
            &count.to_be_bytes(),
            &index.to_be_bytes(),
            &entry.encode(),
        ],
    )
}
fn cover_branch(group: &Id, count: u64, depth: u32, index: u64, left: &Id, right: &Id) -> Id {
    crypto::hash(
        b"cover node",
        &[
            group,
            &count.to_be_bytes(),
            &depth.to_be_bytes(),
            &index.to_be_bytes(),
            left,
            right,
        ],
    )
}
fn cover_levels(group: &Id, entries: &[Cover]) -> Result<Vec<Vec<Id>>> {
    if entries.is_empty() || entries.len() > 4096 {
        return Err(Error::Limit);
    }
    let count = entries.len() as u64;
    let width = entries.len().next_power_of_two();
    let leaves: Vec<Id> = (0..width)
        .map(|i| {
            if let Some(c) = entries.get(i) {
                cover_leaf(group, count, i as u64, c)
            } else {
                crypto::hash(
                    b"cover empty",
                    &[group, &count.to_be_bytes(), &(i as u64).to_be_bytes()],
                )
            }
        })
        .collect();
    let mut levels = vec![leaves];
    while levels.last().unwrap().len() > 1 {
        let d = (levels.len() - 1) as u32;
        levels.push(
            levels
                .last()
                .unwrap()
                .chunks_exact(2)
                .enumerate()
                .map(|(i, p)| cover_branch(group, count, d, i as u64, &p[0], &p[1]))
                .collect(),
        );
    }
    Ok(levels)
}
pub(crate) struct CoverTree {
    count: usize,
    levels: Vec<Vec<Id>>,
}
impl CoverTree {
    pub(crate) fn build(group: &Id, entries: &[Cover]) -> Result<Self> {
        Ok(Self {
            count: entries.len(),
            levels: cover_levels(group, entries)?,
        })
    }
    pub(crate) fn root(&self) -> Id {
        self.levels.last().unwrap()[0]
    }
    pub(crate) fn proof(&self, index: usize) -> Result<Proof> {
        if index >= self.count {
            return Err(Error::Malformed);
        }
        let mut i = index;
        let mut siblings = Vec::with_capacity(self.levels.len().saturating_sub(1));
        for level in self.levels.iter().take(self.levels.len() - 1) {
            siblings.push(level[i ^ 1]);
            i >>= 1;
        }
        Ok(Proof {
            index: index as u64,
            count: self.count as u64,
            siblings,
        })
    }
}
pub(crate) fn cover_root(group: &Id, entries: &[Cover]) -> Result<Id> {
    Ok(CoverTree::build(group, entries)?.root())
}
#[cfg(test)]
pub(crate) fn cover_proof(group: &Id, entries: &[Cover], index: usize) -> Result<Proof> {
    if index >= entries.len() {
        return Err(Error::Malformed);
    }
    CoverTree::build(group, entries)?.proof(index)
}
pub(crate) fn verify_cover(
    group: &Id,
    root: &Id,
    count: u64,
    entry: &Cover,
    proof: &Proof,
) -> Result<()> {
    if count == 0
        || count > 4096
        || proof.count != count
        || proof.index >= count
        || proof.siblings.len() != count.next_power_of_two().trailing_zeros() as usize
    {
        return Err(Error::Malformed);
    }
    let mut value = cover_leaf(group, count, proof.index, entry);
    let mut index = proof.index;
    for (d, sibling) in proof.siblings.iter().enumerate() {
        value = if index & 1 == 0 {
            cover_branch(group, count, d as u32, index >> 1, &value, sibling)
        } else {
            cover_branch(group, count, d as u32, index >> 1, sibling, &value)
        };
        index >>= 1;
    }
    if &value != root {
        return Err(Error::Unauthorized);
    }
    Ok(())
}
/// Assemble a blinded proof without decrypting or receiving any credential.
pub(crate) fn assemble(
    group: Id,
    root: Id,
    capacity: u64,
    slot: u64,
    mut lookup: impl FnMut(Id) -> Result<Vec<Vec<u8>>>,
) -> Result<Record> {
    if !capacity_valid(capacity) || slot >= capacity {
        return Err(Error::Malformed);
    }
    let mut hash = root;
    let mut siblings = Vec::new();
    for depth in (0..capacity.trailing_zeros()).rev() {
        let expected_index = slot >> (depth + 1);
        let records = lookup(hash)?;
        let mut found = None;
        for bytes in records {
            let r = Record::decode(&bytes)?;
            if r.kind == 11 && r.group == group && r.key == hash {
                let n = DirectoryNode::decode(&r.first)?;
                if n.capacity == capacity
                    && n.depth == depth
                    && n.index == expected_index
                    && n.id(&group)? == hash
                {
                    found = Some(n);
                    break;
                }
            }
        }
        let n = found.ok_or(Error::Missing(hash))?;
        if (slot >> depth) & 1 == 0 {
            siblings.push(n.right);
            hash = n.left;
        } else {
            siblings.push(n.left);
            hash = n.right;
        }
    }
    siblings.reverse();
    let response = RosterProof {
        root,
        capacity,
        leaf: hash,
        proof: Proof {
            index: slot,
            count: capacity,
            siblings,
        },
    };
    response.verify(&group)?;
    let mut record = Record::new(group, 13, [0; 32], response.selector(&group));
    record.first = response.encode();
    Ok(record)
}

pub(crate) fn search_selector(group: &Id, root: &Id, capacity: u64, candidates: &[Id]) -> Id {
    crypto::hash(
        b"blinded roster search",
        &[
            group,
            root,
            &capacity.to_be_bytes(),
            &candidates.to_vec().encode(),
        ],
    )
}
/// Cold first-entry fallback. Traverse blinded nodes only; the endpoint supplies no credential.
pub(crate) fn search(
    group: Id,
    root: Id,
    capacity: u64,
    candidates: &[Id],
    mut lookup: impl FnMut(Id) -> Result<Vec<Vec<u8>>>,
) -> Result<Record> {
    if !capacity_valid(capacity) || candidates.len() as u64 != capacity {
        return Err(Error::Malformed);
    }
    fn visit(
        group: &Id,
        capacity: u64,
        hash: Id,
        height: u32,
        index: u64,
        candidates: &[Id],
        lookup: &mut impl FnMut(Id) -> Result<Vec<Vec<u8>>>,
    ) -> Result<Option<u64>> {
        if height == 0 {
            return Ok((candidates[index as usize] == hash).then_some(index));
        }
        let mut found = None;
        for bytes in lookup(hash)? {
            let record = Record::decode(&bytes)?;
            if record.kind != 11 || record.group != *group || record.key != hash {
                continue;
            }
            let n = DirectoryNode::decode(&record.first)?;
            if n.capacity == capacity
                && n.depth == height - 1
                && n.index == index
                && n.id(group)? == hash
            {
                found = Some(n);
                break;
            }
        }
        let n = found.ok_or(Error::Missing(hash))?;
        if let Some(slot) = visit(
            group,
            capacity,
            n.left,
            height - 1,
            index * 2,
            candidates,
            lookup,
        )? {
            return Ok(Some(slot));
        }
        visit(
            group,
            capacity,
            n.right,
            height - 1,
            index * 2 + 1,
            candidates,
            lookup,
        )
    }
    let slot = visit(
        &group,
        capacity,
        root,
        capacity.trailing_zeros(),
        0,
        candidates,
        &mut lookup,
    )?
    .ok_or(Error::Unauthorized)?;
    assemble(group, root, capacity, slot, lookup)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn credentials(group: &Id, n: usize) -> Vec<Credential> {
        (0..n)
            .map(|slot| {
                let (pk, _) = crypto::signing_keypair();
                Credential {
                    id: crypto::hash(b"device", &[group, &pk]),
                    pk,
                    blind: crypto::random(),
                    slot: slot as u64,
                }
            })
            .collect()
    }
    #[test]
    fn cold_search_matches_only_the_local_blinded_credential_and_authenticates_its_slot() {
        let group = [9; 32];
        let roster = credentials(&group, 5);
        let tree = RosterTree::new(group, 8, &roster).unwrap();
        let records: BTreeMap<_, _> = tree
            .nodes()
            .into_iter()
            .map(|n| {
                let id = n.id(&group).unwrap();
                let mut r = Record::new(group, 11, [0; 32], id);
                r.first = n.encode();
                (id, r.encode())
            })
            .collect();
        let lookup = |id| Ok(records.get(&id).cloned().into_iter().collect());
        let candidates: Vec<_> = (0..8)
            .map(|slot| {
                let mut c = roster[4].clone();
                c.slot = slot;
                leaf(&group, 8, &c)
            })
            .collect();
        let response = search(group, tree.root(), 8, &candidates, lookup).unwrap();
        let proof = RosterProof::decode(&response.first).unwrap();
        assert_eq!(proof.proof.index, 4);
        assert_eq!(proof.leaf, leaf(&group, 8, &roster[4]));
        proof.verify(&group).unwrap();
        assert!(!candidates.encode().windows(897).any(|w| w == roster[4].pk));
        let mut bad = candidates.clone();
        bad[4] = [0; 32];
        assert!(search(group, tree.root(), 8, &bad, lookup).is_err());
        assert!(search(group, tree.root(), 8, &candidates[..7], lookup).is_err());
        let mut single = roster[0].clone();
        single.slot = 0;
        let root = leaf(&group, 1, &single);
        assert!(search(group, root, 1, &[root], |_| panic!(
            "single-leaf directory has no nodes"
        ))
        .is_ok());
    }
    #[test]
    fn roster_proofs_bind_context_position_shape_and_credential() {
        let group = [1; 32];
        let roster = credentials(&group, 5);
        let tree = RosterTree::new(group, 8, &roster).unwrap();
        for c in &roster {
            let proof = tree.credential_proof(&c.id).unwrap();
            proof.verify(&group, 8, &tree.root()).unwrap();
            assert!(proof.verify(&[2; 32], 8, &tree.root()).is_err());
            assert!(proof.verify(&group, 16, &tree.root()).is_err());
            let mut bad = proof.clone();
            bad.credential.blind[0] ^= 1;
            assert!(bad.verify(&group, 8, &tree.root()).is_err());
            let mut bad = proof.clone();
            bad.proof.index ^= 1;
            assert!(bad.verify(&group, 8, &tree.root()).is_err());
            let mut bad = proof;
            bad.proof.siblings.push([0; 32]);
            assert!(bad.verify(&group, 8, &tree.root()).is_err());
        }
        let mut duplicate = roster.clone();
        duplicate[1].slot = 0;
        assert!(RosterTree::new(group, 8, &duplicate).is_err());
    }
    #[test]
    fn service_assembles_blinded_proofs_and_one_removal_changes_only_ancestor_nodes() {
        let group = [3; 32];
        let roster = credentials(&group, 7);
        let tree = RosterTree::new(group, 8, &roster).unwrap();
        let old: BTreeMap<_, _> = tree
            .nodes()
            .into_iter()
            .map(|node| {
                let id = node.id(&group).unwrap();
                let mut r = Record::new(group, 11, [0; 32], id);
                r.first = node.encode();
                (id, r.encode())
            })
            .collect();
        for slot in 0..8 {
            let r = assemble(group, tree.root(), 8, slot, |id| {
                Ok(old.get(&id).cloned().into_iter().collect())
            })
            .unwrap();
            let proof = RosterProof::decode(&r.first).unwrap();
            assert_eq!(proof.leaf, tree.levels[0][slot as usize]);
            proof.verify(&group).unwrap();
        }
        assert!(assemble(group, tree.root(), 8, 0, |_| Ok(Vec::new())).is_err());
        let changed = RosterTree::new(group, 8, &roster[..6])
            .unwrap()
            .nodes()
            .into_iter()
            .filter(|n| !old.contains_key(&n.id(&group).unwrap()))
            .count();
        assert_eq!(changed, 3);
        let r = assemble(group, tree.root(), 8, 0, |id| {
            Ok(old.get(&id).cloned().into_iter().collect())
        })
        .unwrap();
        assert!(!r.encode().windows(897).any(|w| w == roster[0].pk));
    }
    #[test]
    fn cover_proof_binds_selection_index_count_and_root() {
        let group = [4; 32];
        let cover: Vec<_> = (0..7)
            .map(|i| Cover {
                catalog: [1; 32],
                node: [i; 32],
                ticket: [i + 10; 32],
            })
            .collect();
        let root = cover_root(&group, &cover).unwrap();
        for i in 0..cover.len() {
            let proof = cover_proof(&group, &cover, i).unwrap();
            verify_cover(&group, &root, 7, &cover[i], &proof).unwrap();
            assert!(verify_cover(&group, &root, 6, &cover[i], &proof).is_err());
            let mut bad = proof.clone();
            bad.index = (bad.index + 1) % 7;
            assert!(verify_cover(&group, &root, 7, &cover[i], &bad).is_err());
            let mut selected = cover[i].clone();
            selected.ticket[0] ^= 1;
            assert!(verify_cover(&group, &root, 7, &selected, &proof).is_err());
        }
    }
    fn reference_cover_proof(group: &Id, entries: &[Cover], index: usize) -> Result<Proof> {
        if index >= entries.len() {
            return Err(Error::Malformed);
        }
        let levels = cover_levels(group, entries)?;
        let mut i = index;
        let mut siblings = Vec::new();
        for level in levels.iter().take(levels.len() - 1) {
            siblings.push(level[i ^ 1]);
            i >>= 1;
        }
        Ok(Proof {
            index: index as u64,
            count: entries.len() as u64,
            siblings,
        })
    }
    #[test]
    fn cover_tree_matches_reference_proof_byte_for_byte_and_enforces_bounds() {
        let group = [9; 32];
        assert!(matches!(CoverTree::build(&group, &[]), Err(Error::Limit)));
        let make_cover = |count: usize| -> Vec<Cover> {
            (0..count)
                .map(|i| {
                    let b = (i as u32).to_be_bytes();
                    let mut node = [0u8; 32];
                    node[..4].copy_from_slice(&b);
                    let mut ticket = [0xA5u8; 32];
                    ticket[..4].copy_from_slice(&b);
                    Cover {
                        catalog: [3; 32],
                        node,
                        ticket,
                    }
                })
                .collect()
        };
        assert!(matches!(
            CoverTree::build(&group, &make_cover(4097)),
            Err(Error::Limit)
        ));
        for count in [1usize, 2, 7, 16, 65, 258, 4096] {
            let cover = make_cover(count);
            let tree = CoverTree::build(&group, &cover).unwrap();
            let ref_levels = cover_levels(&group, &cover).unwrap();
            let ref_root = ref_levels.last().unwrap()[0];
            assert_eq!(tree.root(), ref_root);
            assert_eq!(cover_root(&group, &cover).unwrap(), ref_root);
            let sample: Vec<usize> = if count <= 65 {
                (0..count).collect()
            } else {
                vec![0, 1, 15, 64, 127, 128, count / 2, count - 2, count - 1]
            };
            for i in sample {
                let p_tree = tree.proof(i).unwrap();
                let p_ref = reference_cover_proof(&group, &cover, i).unwrap();
                assert_eq!(p_tree.index, p_ref.index);
                assert_eq!(p_tree.count, p_ref.count);
                assert_eq!(p_tree.siblings, p_ref.siblings);
                verify_cover(&group, &ref_root, count as u64, &cover[i], &p_tree).unwrap();
            }
            assert!(matches!(tree.proof(count), Err(Error::Malformed)));
        }

        // Frozen independent golden vectors for non-power-of-two C=7 (group=[4;32], catalog=[1;32],
        // node=[i;32], ticket=[i+10;32]) computed directly from the protocol SHAKE256 spec.
        let golden_group = [4u8; 32];
        let golden_cover: Vec<_> = (0..7u8)
            .map(|i| Cover {
                catalog: [1; 32],
                node: [i; 32],
                ticket: [i + 10; 32],
            })
            .collect();
        let golden_tree = CoverTree::build(&golden_group, &golden_cover).unwrap();
        let expected_root: Id = [
            0xc0, 0x02, 0xd7, 0xee, 0x1b, 0xd9, 0x92, 0x58, 0xd4, 0x60, 0x68, 0x73, 0x57, 0xa4,
            0x90, 0x9b, 0xe3, 0xec, 0x56, 0xa0, 0xfe, 0x3b, 0x55, 0x97, 0xaa, 0xd5, 0x7a, 0xd1,
            0xb4, 0xb0, 0x7b, 0x68,
        ];
        let expected_sibs: [Id; 3] = [
            [
                0xb4, 0xd1, 0x52, 0xd6, 0x3c, 0x5e, 0xbf, 0x58, 0x7d, 0x95, 0x6c, 0x70, 0x47, 0x30,
                0x4b, 0xc1, 0x97, 0x7e, 0xab, 0x8f, 0x58, 0xf5, 0xe9, 0x98, 0xd5, 0xd8, 0x6a, 0xda,
                0xc6, 0x6f, 0xe2, 0xa5,
            ],
            [
                0xc6, 0x3a, 0xc5, 0xb4, 0x70, 0xe2, 0x63, 0xad, 0x34, 0x46, 0x8c, 0x49, 0xff, 0x9f,
                0xf5, 0xa6, 0x11, 0x71, 0x25, 0xb9, 0x98, 0xcc, 0xf2, 0xb9, 0x46, 0x34, 0xad, 0x39,
                0xc7, 0x8a, 0xfc, 0x64,
            ],
            [
                0xc8, 0x77, 0x63, 0x94, 0x63, 0x83, 0x5c, 0xe3, 0xf1, 0xba, 0x34, 0x67, 0x37, 0x91,
                0x76, 0x2d, 0xac, 0x73, 0x07, 0x34, 0xca, 0xeb, 0x76, 0x8c, 0xbb, 0xb7, 0x4c, 0x68,
                0x91, 0x33, 0x23, 0x4b,
            ],
        ];
        assert_eq!(golden_tree.root(), expected_root);
        let golden_proof = golden_tree.proof(3).unwrap();
        assert_eq!(golden_proof.index, 3);
        assert_eq!(golden_proof.count, 7);
        assert_eq!(golden_proof.siblings.as_slice(), &expected_sibs);
        verify_cover(
            &golden_group,
            &expected_root,
            7,
            &golden_cover[3],
            &golden_proof,
        )
        .unwrap();
    }
}
