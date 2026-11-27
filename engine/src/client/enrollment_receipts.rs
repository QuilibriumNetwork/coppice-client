//! Exact enrollment imports committed with ticket keys and one-use key erasure.
use super::*;
use std::collections::BTreeSet as Receipts;

const EXTENSION: u8 = 5;
const MAGIC: [u8; 8] = *b"CoppEI01";
const MAX_RECEIPTS: usize = 65_536;

struct Journal {
    magic: [u8; 8],
    received: Receipts<Id>,
}
crate::codec::wire_struct!(Journal { magic, received });

impl State {
    fn enrollment_imports(&self) -> Result<Journal> {
        let journal = match self.extensions.get(&EXTENSION) {
            Some(bytes) => Journal::decode(&bytes.0)?,
            None => Journal {
                magic: MAGIC,
                received: Receipts::new(),
            },
        };
        if journal.magic != MAGIC
            || journal.received.len() > MAX_RECEIPTS
            || journal.received.contains(&[0; 32])
        {
            return Err(Error::State);
        }
        Ok(journal)
    }
    pub(super) fn record_enrollment_import(&mut self, id: Id) -> Result<()> {
        let mut journal = self.enrollment_imports()?;
        if id == [0; 32] {
            return Err(Error::Malformed);
        }
        if journal.received.insert(id) && journal.received.len() > MAX_RECEIPTS {
            return Err(Error::Limit);
        }
        self.extensions.insert(EXTENSION, Secret(journal.encode()));
        Ok(())
    }
}
impl<S: Store> Client<S> {
    /// Whether this exact private enrollment package was fully authenticated and
    /// imported in a committed endpoint transaction. The receipt survives key
    /// consumption, upload failure and restart. Generic processed/seen events
    /// are not enrollment receipts. Foreign recipients/capabilities are refused.
    ///
    /// New enrollment deliveries use ciphertext IDs as their selectors. A legacy
    /// lookup alias, missing receipt or deferred package is never acknowledged by
    /// this API. Receipts are bounded to 65,536 and never automatically evicted.
    pub fn enrollment_received(&self, delivery: &crate::EnrollmentDelivery) -> Result<bool> {
        let s = self.load()?.1;
        if delivery.recipient != s.identity.id
            || delivery.request.selector == [0; 32]
            || delivery.request != s.fetch(delivery.request.selector)
        {
            return Err(Error::Unauthorized);
        }
        Ok(s.enrollment_imports()?
            .received
            .contains(&delivery.request.selector))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn receipt_quota_never_evicts_or_accepts_a_corrupt_journal() {
        let owner = crate::TrustedAuthority::new();
        let c = Client::create(
            MemoryStore::default(),
            GroupConfig::new(owner.public_key(), Limits::default()).unwrap(),
        )
        .unwrap();
        let mut state = c.load().unwrap().1;
        let mut journal = Journal {
            magic: MAGIC,
            received: Receipts::new(),
        };
        for n in 1..=MAX_RECEIPTS as u64 {
            let mut id = [0; 32];
            id[..8].copy_from_slice(&n.to_be_bytes());
            journal.received.insert(id);
        }
        state.extensions.insert(EXTENSION, Secret(journal.encode()));
        let saved = state.extensions[&EXTENSION].0.clone();
        assert!(matches!(
            state.record_enrollment_import([255; 32]),
            Err(Error::Limit)
        ));
        assert_eq!(state.extensions[&EXTENSION].0, saved);
        let first = *journal.received.first().unwrap();
        state.record_enrollment_import(first).unwrap();
        assert_eq!(
            state.enrollment_imports().unwrap().received.len(),
            MAX_RECEIPTS
        );
        journal.magic[0] ^= 1;
        state.extensions.insert(EXTENSION, Secret(journal.encode()));
        assert!(state.enrollment_imports().is_err());
        state.extensions.insert(EXTENSION, Secret(vec![1, 2, 3]));
        assert!(state.enrollment_imports().is_err());
    }
}
