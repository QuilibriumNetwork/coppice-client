//! Public signed ancestry pages are separate from locally compacted trust checkpoints.
use super::*;
/// A bounded batch of predecessor-signed owner updates. Servers cannot authorize its content.
pub struct OwnerUpdatePage {
    /// Signed update bytes (old record-framed bytes are accepted by legacy adapters).
    pub updates: Vec<Vec<u8>>,
    /// More retained edges follow this page. Clients advance only their own verified anchor.
    pub more: bool,
}
impl Wire for OwnerUpdatePage {
    fn put(&self, w: &mut Vec<u8>) {
        self.updates.put(w);
        u8::from(self.more).put(w);
    }
    fn get(r: &mut crate::codec::Reader<'_>) -> Result<Self> {
        let updates = Wire::get(r)?;
        let more = match u8::get(r)? {
            0 => false,
            1 => true,
            _ => return Err(Error::Malformed),
        };
        Ok(Self { updates, more })
    }
}

#[derive(Clone)]
pub(crate) struct OwnerEdge {
    pub previous: Id,
    pub next: Id,
    pub bytes: Vec<u8>,
}
impl OwnerEdge {
    pub(crate) fn between(old: &[u8], new: &[u8]) -> Result<Vec<Self>> {
        let mut current = old.to_vec();
        let mut edges = Vec::new();
        for bytes in rotation::transition_path(new, old)? {
            let proof = OwnerTransition::from_bytes(&bytes)?;
            let next = proof.next_anchor(&current)?;
            edges.push(Self {
                previous: rotation::current_anchor_id(&current),
                next: rotation::current_anchor_id(&next),
                bytes,
            });
            current = next;
        }
        if current != new {
            return Err(Error::Conflict);
        }
        Ok(edges)
    }
    pub(crate) fn initial(anchor: &[u8]) -> Result<Vec<Self>> {
        if anchor.len() == 897 {
            return Ok(Vec::new());
        }
        if let Some(edge) = rotation::initial_checkpoint_edge(anchor)? {
            return Ok(vec![Self {
                previous: rotation::transition_previous(&edge)?,
                next: rotation::current_anchor_id(anchor),
                bytes: edge,
            }]);
        }
        let root = rotation::legacy_root(anchor)?;
        Self::between(&root, anchor)
    }
}
pub(crate) fn page(
    mut find: impl FnMut(Id) -> Result<Option<OwnerEdge>>,
    previous: Id,
    limit: usize,
) -> Result<OwnerUpdatePage> {
    if limit == 0 || limit > 16 {
        return Err(Error::Limit);
    }
    let mut at = previous;
    let mut updates = Vec::new();
    let mut bytes = 16usize;
    for _ in 0..limit {
        let Some(edge) = find(at)? else {
            return Ok(OwnerUpdatePage {
                updates,
                more: false,
            });
        };
        bytes = bytes
            .checked_add(4 + edge.bytes.len())
            .ok_or(Error::Limit)?;
        if bytes > crate::codec::MAX_WIRE - 512 {
            if updates.is_empty() {
                return Err(Error::Limit);
            }
            return Ok(OwnerUpdatePage {
                updates,
                more: true,
            });
        }
        at = edge.next;
        updates.push(edge.bytes);
    }
    Ok(OwnerUpdatePage {
        updates,
        more: find(at)?.is_some(),
    })
}
