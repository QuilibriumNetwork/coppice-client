//! Immutable encrypted receiving evidence is fetched once and reused by contributions.
use super::*;
pub(super) const COMMON: u8 = 22;
pub(super) const OBJECT: u8 = 23;
const CACHE: u8 = 1;
#[derive(Clone)]
struct Capability {
    catalog: Id,
    object: Id,
    key: Secret,
}
crate::codec::wire_struct!(Capability {
    catalog,
    object,
    key
});
struct Referenced {
    entropy: Entropy,
    evidence: Vec<Capability>,
}
crate::codec::wire_struct!(Referenced { entropy, evidence });
impl State {
    pub(super) fn evidence_common(
        &mut self,
        entropy: &Entropy,
        capsule: &Secret,
        catalogs: &[CatalogState],
    ) -> Result<Outbound> {
        let mut cache = match self.extensions.get(&CACHE) {
            Some(v) => BTreeMap::<Id, Capability>::decode(&v.0)?,
            None => BTreeMap::new(),
        };
        let mut capabilities = Vec::new();
        for state in catalogs {
            let plain = Zeroizing::new(state.encode());
            let digest = crypto::hash(b"receiving evidence cache/1", &[&self.config.group, &plain]);
            let capability = match cache.get(&digest) {
                Some(c) => c.clone(),
                None => {
                    let key = Secret::random();
                    let mut object =
                        Record::new(self.config.group, OBJECT, [0; 32], crypto::random());
                    object.magic = *b"CoppR4D2";
                    object.first = crypto::seal_derived(
                        &key,
                        b"receiving evidence object/1",
                        &object.public(),
                        &plain,
                    )?;
                    let id = object.id();
                    self.emit(object, id, false)?;
                    let capability = Capability {
                        catalog: state.catalog.id(),
                        object: id,
                        key,
                    };
                    cache.insert(digest, capability.clone());
                    capability
                }
            };
            capabilities.push(capability);
        }
        capabilities.sort_by_key(|c| c.catalog);
        let dependencies = capabilities.iter().map(|c| c.object).collect();
        while cache.len() > self.config.limits.catalogs {
            let id = *cache.keys().next().ok_or(Error::State)?;
            cache.remove(&id);
        }
        self.extensions.insert(CACHE, Secret(cache.encode()));
        let id = entropy.id();
        let mut record = Record::new(self.config.group, COMMON, id, [0; 32]);
        record.magic = *b"CoppR4D2";
        record.first = crypto::seal_derived(
            capsule,
            b"common capsule",
            &record.public(),
            &Zeroizing::new(
                Referenced {
                    entropy: entropy.clone(),
                    evidence: capabilities,
                }
                .encode(),
            ),
        )?;
        let common = self.emit_dependencies(record, id, false, dependencies)?;
        self.outbox
            .get_mut(&common.id)
            .ok_or(Error::State)?
            .retention = Some(crypto::hash(
            b"era control retention",
            &[&self.config.group, &entropy.era],
        ));
        Ok(common)
    }
    pub(super) fn open_evidence(&self, bytes: &[u8]) -> Result<(Entropy, Vec<CatalogState>)> {
        let referenced = Referenced::decode(bytes)?;
        let selected: BTreeSet<_> = referenced.entropy.cover.iter().map(|c| c.catalog).collect();
        let ids: Vec<_> = referenced.evidence.iter().map(|c| c.catalog).collect();
        if !sorted(&ids) || ids.iter().copied().collect::<BTreeSet<_>>() != selected {
            return Err(Error::Unauthorized);
        }
        let session = self.session.as_ref().ok_or(Error::NeedsSync)?;
        let author = session
            .checkpoint
            .roster
            .iter()
            .find(|c| c.id == referenced.entropy.producer)
            .ok_or(Error::MembershipRequired(referenced.entropy.era))?;
        crypto::verify(
            &author.pk,
            &self.config.group,
            b"contribution",
            &referenced.entropy.body(),
            &referenced.entropy.signature,
        )?;
        let mut catalogs = Vec::new();
        for c in &referenced.evidence {
            if c.key.0.len() != 32 {
                return Err(Error::Malformed);
            }
            let record = self
                .objects
                .get(&c.object)
                .ok_or(Error::Missing(c.object))?;
            if record.id() != c.object
                || record.kind != OBJECT
                || record.magic != *b"CoppR4D2"
                || record.group != self.config.group
                || record.era != [0; 32]
            {
                return Err(Error::Crypto);
            }
            let plain = crypto::open_derived(
                &c.key,
                b"receiving evidence object/1",
                &record.public(),
                &record.first,
            )?;
            let state = CatalogState::decode(&plain.0)?;
            if state.catalog.id() != c.catalog {
                return Err(Error::Crypto);
            }
            catalogs.push(state);
        }
        Ok((referenced.entropy, catalogs))
    }
}
#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_decode(bytes: &[u8]) {
    let _ = Referenced::decode(bytes);
    let _ = BTreeMap::<Id, Capability>::decode(bytes);
}

#[cfg(test)]
mod tests {
    use super::super::tests::{install, pending_genesis_policy};
    use super::*;
    fn complete(client: &mut Client<MemoryStore>, records: &[Outbound]) {
        for kind in [OBJECT, COMMON, 5] {
            for o in records
                .iter()
                .filter(|o| Record::decode(&o.bytes).unwrap().kind == kind)
            {
                client.receive(&o.bytes).unwrap();
            }
        }
        for o in client.outbox().unwrap() {
            client.acknowledge(o.id).unwrap();
        }
    }
    #[test]
    fn immutable_evidence_survives_restart_and_is_not_republished() {
        let (mut client, _, out) = pending_genesis_policy(MemoryStore::default(), Policy::None);
        install(&mut client, &out);
        client.contribute().unwrap();
        let first = client.outbox().unwrap();
        let object = first
            .iter()
            .find(|o| Record::decode(&o.bytes).unwrap().kind == OBJECT)
            .unwrap()
            .id;
        complete(&mut client, &first);
        client = Client::open(client.into_store()).unwrap();
        client.contribute().unwrap();
        let next = client.outbox().unwrap();
        assert!(!next
            .iter()
            .any(|o| Record::decode(&o.bytes).unwrap().kind == OBJECT));
        let common = next
            .iter()
            .find(|o| Record::decode(&o.bytes).unwrap().kind == COMMON)
            .unwrap();
        assert_eq!(common.dependencies, vec![object]);
        complete(&mut client, &next);
        assert_eq!(
            client
                .load()
                .unwrap()
                .1
                .session
                .unwrap()
                .contributions
                .len(),
            2
        );
    }
    #[test]
    fn missing_corrupt_evidence_does_not_consume_the_receiving_key() {
        let (mut client, _, out) = pending_genesis_policy(MemoryStore::default(), Policy::None);
        install(&mut client, &out);
        client.contribute().unwrap();
        let records = client.outbox().unwrap();
        let common = records
            .iter()
            .find(|o| Record::decode(&o.bytes).unwrap().kind == COMMON)
            .unwrap();
        let wrapper = records
            .iter()
            .find(|o| Record::decode(&o.bytes).unwrap().kind == 5)
            .unwrap();
        let object = records
            .iter()
            .find(|o| Record::decode(&o.bytes).unwrap().kind == OBJECT)
            .unwrap();
        let consumed = client.load().unwrap().1.consumed.clone();
        client.receive(&common.bytes).unwrap();
        let events = client.receive(&wrapper.bytes).unwrap();
        assert!(events
            .iter()
            .any(|e| matches!(e,Event::Fetch(f) if f.selector==object.id)));
        assert_eq!(client.load().unwrap().1.consumed, consumed);
        client = Client::open(client.into_store()).unwrap();
        let mut forged = Record::decode(&object.bytes).unwrap();
        forged.first[0] ^= 1;
        client.receive(&forged.encode()).unwrap();
        assert_eq!(client.load().unwrap().1.consumed, consumed);
        client.receive(&object.bytes).unwrap();
        assert_eq!(client.load().unwrap().1.consumed.len(), consumed.len() + 1);
        assert_eq!(
            client
                .load()
                .unwrap()
                .1
                .session
                .unwrap()
                .contributions
                .len(),
            1
        );
    }
}
