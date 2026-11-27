//! Reusable roster ciphertext with a fresh per-era capability envelope.
use super::*;

pub(super) const REFERENCE: u8 = 20;
pub(super) const OBJECT: u8 = 21;

#[derive(Clone)]
struct Capability {
    object: Id,
    key: Secret,
}
crate::codec::wire_struct!(Capability { object, key });
struct Contents {
    capacity: u64,
    root: Id,
    nonce: Id,
    roster: Vec<Credential>,
}
crate::codec::wire_struct!(Contents {
    capacity,
    root,
    nonce,
    roster
});

#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_decode(input: &[u8]) {
    let _ = Capability::decode(input).and_then(|c| c.validate());
    let _ = Contents::decode(input);
}
impl Capability {
    fn validate(&self) -> Result<()> {
        if self.key.0.len() != 32 || self.object == [0; 32] {
            return Err(Error::Malformed);
        }
        Ok(())
    }
}

fn selector(directory: &Secret, era: &Id) -> Id {
    crypto::hash(b"private roster selector/1", &[&directory.0, era])
}
fn same_directory(a: &Checkpoint, b: &Checkpoint) -> bool {
    a.group == b.group
        && a.capacity == b.capacity
        && a.active_count == b.active_count
        && a.roster_root == b.roster_root
        && a.nonce == b.nonce
}
fn open_reference(r: &Record, session: &Session) -> Result<Capability> {
    if r.kind != REFERENCE
        || r.magic != *b"CoppR4D2"
        || r.group != session.checkpoint.group
        || r.era != session.checkpoint.id()
        || r.key != selector(&session.directory, &r.era)
    {
        return Err(Error::Crypto);
    }
    let plain = crypto::open_derived(
        &session.directory,
        b"private roster capability/1",
        &r.public(),
        &r.first,
    )?;
    let capability = Capability::decode(&plain.0)?;
    capability.validate()?;
    Ok(capability)
}

impl State {
    pub(super) fn publish_roster(
        &mut self,
        checkpoint: &Checkpoint,
        directory: &Secret,
    ) -> Result<()> {
        // Only the currently installed, authenticated directory may supply reusable access.
        // Equality includes its hidden salt: membership changes/growth always rotate access.
        let reusable = if let Some(session) = self
            .session
            .as_ref()
            .filter(|session| same_directory(&session.checkpoint, checkpoint))
        {
            let era = session.checkpoint.id();
            self.objects
                .values()
                .find(|r| r.kind == REFERENCE && r.era == era)
                .map(|r| open_reference(r, session))
                .transpose()?
        } else {
            None
        };
        let capability = match reusable {
            Some(capability) => capability,
            None => {
                let key = Secret::random();
                let mut object = Record::new(self.config.group, OBJECT, [0; 32], crypto::random());
                object.magic = *b"CoppR4D2";
                object.first = crypto::seal_derived(
                    &key,
                    b"private roster object/1",
                    &object.public(),
                    &Zeroizing::new(
                        Contents {
                            capacity: checkpoint.capacity,
                            root: checkpoint.roster_root,
                            nonce: checkpoint.nonce,
                            roster: checkpoint.roster.to_vec(),
                        }
                        .encode(),
                    ),
                )?;
                let id = object.id();
                self.emit(object, id, false)?;
                Capability { object: id, key }
            }
        };
        let era = checkpoint.id();
        let selector = selector(directory, &era);
        let mut reference = Record::new(self.config.group, REFERENCE, era, selector);
        reference.magic = *b"CoppR4D2";
        reference.first = crypto::seal_derived(
            directory,
            b"private roster capability/1",
            &reference.public(),
            &Zeroizing::new(capability.encode()),
        )?;
        self.emit_dependencies(reference.clone(), selector, false, vec![capability.object])?;
        // The existing bounded encrypted-record cache persists the small envelope, not a
        // second copy of the full roster or an independently retained plaintext access key.
        self.objects.insert(reference.id(), reference);
        Ok(())
    }

    pub(super) fn open_roster_reference(&mut self, r: &Record) -> Result<Vec<Event>> {
        let session = self
            .session
            .as_ref()
            .filter(|s| s.checkpoint.id() == r.era)
            .ok_or(Error::NeedsSync)?;
        let capability = open_reference(r, session)?;
        let object = self
            .objects
            .get(&capability.object)
            .ok_or(Error::Missing(capability.object))?;
        if object.id() != capability.object
            || object.kind != OBJECT
            || object.magic != *b"CoppR4D2"
            || object.group != self.config.group
            || object.era != [0; 32]
        {
            return Err(Error::Crypto);
        }
        let plain = crypto::open_derived(
            &capability.key,
            b"private roster object/1",
            &object.public(),
            &object.first,
        )?;
        let contents = Contents::decode(&plain.0)?;
        let mut checkpoint = session.checkpoint.clone();
        let roster = contents.roster;
        if contents.capacity != checkpoint.capacity
            || contents.root != checkpoint.roster_root
            || contents.nonce != checkpoint.nonce
            || roster.len() as u64 != checkpoint.active_count
            || !sorted(&roster.iter().map(|c| c.id).collect::<Vec<_>>())
        {
            return Err(Error::Unauthorized);
        }
        checkpoint.roster = roster.clone().into();
        directory::checkpoint_tree(&checkpoint)?;
        self.session.as_mut().unwrap().checkpoint.roster = roster.clone().into();
        self.membership_views.insert(r.era, roster);
        self.objects.insert(r.id(), r.clone());
        // A concurrently queued reference may need this same immutable object. Preserve
        // it until that work can complete; all ciphertext caches retain their usual bounds.
        if !self
            .pending
            .values()
            .any(|p| p.kind == REFERENCE && p.id() != r.id())
        {
            self.objects.remove(&capability.object);
        }
        self.seen.insert(r.id());
        Ok(vec![Event::Processed { id: r.id() }])
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{install, pending_genesis_policy};
    use super::*;

    fn fixture() -> (Client<MemoryStore>, TrustedAuthority, Vec<Outbound>) {
        let (mut client, authority, out) =
            pending_genesis_policy(MemoryStore::default(), Policy::None);
        install(&mut client, &out);
        (client, authority, out)
    }
    fn record(out: &[Outbound], kind: u8) -> Record {
        out.iter()
            .map(|o| Record::decode(&o.bytes).unwrap())
            .find(|r| r.kind == kind)
            .unwrap()
    }
    fn clear_view(client: &mut Client<MemoryStore>) {
        let (rev, mut s) = client.load().unwrap();
        s.session.as_mut().unwrap().checkpoint.roster.clear();
        s.membership_views.clear();
        s.objects
            .retain(|_, r| ![REFERENCE, OBJECT].contains(&r.kind));
        client.save(rev, &s).unwrap();
    }
    fn deliver_own_proof(client: &mut Client<MemoryStore>, cp: &Checkpoint) {
        let tree = directory::checkpoint_tree(cp).unwrap();
        let slot = client.load().unwrap().1.identity.slot;
        let proof = RosterProof {
            root: cp.roster_root,
            capacity: cp.capacity,
            leaf: tree.levels[0][slot as usize],
            proof: tree.proof(slot).unwrap(),
        };
        let mut record = Record::new(cp.group, 13, [0; 32], proof.selector(&cp.group));
        record.first = proof.encode();
        client.receive(&record.encode()).unwrap();
    }
    fn wrap(session: &Session, capability: &Capability) -> Record {
        let era = session.checkpoint.id();
        let mut r = Record::new(
            session.checkpoint.group,
            REFERENCE,
            era,
            selector(&session.directory, &era),
        );
        r.magic = *b"CoppR4D2";
        r.first = crypto::seal_derived(
            &session.directory,
            b"private roster capability/1",
            &r.public(),
            &Zeroizing::new(capability.encode()),
        )
        .unwrap();
        r
    }
    #[test]
    fn reference_fetch_restarts_rejects_corruption_and_reuses_after_renewal() {
        let (mut client, mut authority, out) = fixture();
        let reference = record(&out, REFERENCE);
        let object = record(&out, OBJECT);
        let before = client.load().unwrap().1;
        let old_session = before.session.as_ref().unwrap().clone();
        let capability = open_reference(&reference, &old_session).unwrap();
        assert_eq!(capability.object, object.id());
        clear_view(&mut client);
        let events = client.receive(&reference.encode()).unwrap();
        assert!(events
            .iter()
            .any(|e| matches!(e, Event::Fetch(f) if f.selector == object.id())));
        assert!(!client.has_membership_evidence(None).unwrap());
        client = Client::open(client.into_store()).unwrap();
        let mut corrupt = object.clone();
        corrupt.first[0] ^= 1;
        client.receive(&corrupt.encode()).unwrap();
        assert!(!client.has_membership_evidence(None).unwrap());
        client.receive(&object.encode()).unwrap();
        assert!(client.has_membership_evidence(None).unwrap());
        let state = client.load().unwrap().1;
        assert_eq!(state.consumed, before.consumed);
        assert!(!state.pending.contains_key(&reference.id()));
        assert!(!state.objects.contains_key(&object.id()));
        assert!(state.objects.contains_key(&reference.id()));
        client = Client::open(client.into_store()).unwrap();
        let request = client
            .prepare_era(&[before.identity.id], Policy::None)
            .unwrap();
        client
            .complete_era(authority.approve(&request).unwrap())
            .unwrap();
        let renewal = client.outbox().unwrap();
        assert!(!renewal
            .iter()
            .any(|o| Record::decode(&o.bytes).unwrap().kind == OBJECT));
        deliver_own_proof(&mut client, &request.checkpoint);
        install(&mut client, &renewal);
        let next = record(&renewal, REFERENCE);
        let current = client.load().unwrap().1;
        let next_capability = open_reference(&next, current.session.as_ref().unwrap()).unwrap();
        assert_eq!(next_capability.object, capability.object);
        assert_eq!(next_capability.key.0, capability.key.0);
        assert_ne!(next.first, reference.first);
        assert!(crypto::open_derived(
            &old_session.directory,
            b"private roster capability/1",
            &next.public(),
            &next.first
        )
        .is_err());
        let publication = renewal.iter().find(|o| o.id == next.id()).unwrap();
        assert_eq!(publication.dependencies, vec![object.id()]);
    }
    #[test]
    fn an_insiders_valid_aead_cannot_install_a_false_roster() {
        let (mut client, _, out) = fixture();
        let original = record(&out, REFERENCE);
        let state = client.load().unwrap().1;
        let session = state.session.as_ref().unwrap();
        let mut contents = Contents {
            capacity: session.checkpoint.capacity,
            root: session.checkpoint.roster_root,
            nonce: session.checkpoint.nonce,
            roster: session.checkpoint.roster.to_vec(),
        };
        contents.roster[0].slot += 1;
        let key = Secret::random();
        let mut object = Record::new(state.config.group, OBJECT, [0; 32], crypto::random());
        object.magic = *b"CoppR4D2";
        object.first = crypto::seal_derived(
            &key,
            b"private roster object/1",
            &object.public(),
            &Zeroizing::new(contents.encode()),
        )
        .unwrap();
        let capability = Capability {
            object: object.id(),
            key,
        };
        let forged = wrap(session, &capability);
        assert_ne!(forged.id(), original.id());
        clear_view(&mut client);
        client.receive(&object.encode()).unwrap();
        let before = client.storage().load().unwrap().unwrap();
        assert!(matches!(
            client.receive(&forged.encode()),
            Err(Error::Crypto | Error::Unauthorized)
        ));
        let after = client.storage().load().unwrap().unwrap();
        assert_eq!(before.bytes, after.bytes);
        assert!(!client.has_membership_evidence(None).unwrap());
    }
    #[test]
    fn directory_growth_rotates_object_keys_and_rejects_old_context_rewrapping() {
        let (mut client, mut authority, out) = fixture();
        let old = client.load().unwrap().1;
        let old_capability =
            open_reference(&record(&out, REFERENCE), old.session.as_ref().unwrap()).unwrap();
        let old_object = record(&out, OBJECT);
        let request = client
            .prepare_era_with_capacity(&[old.identity.id], Policy::None, 256)
            .unwrap();
        client
            .complete_era(authority.approve(&request).unwrap())
            .unwrap();
        let next = client.outbox().unwrap();
        let new_object = record(&next, OBJECT);
        deliver_own_proof(&mut client, &request.checkpoint);
        install(&mut client, &next);
        let current = client.load().unwrap().1;
        let session = current.session.as_ref().unwrap();
        let new_capability = open_reference(&record(&next, REFERENCE), session).unwrap();
        assert_ne!(new_capability.object, old_capability.object);
        assert_ne!(new_capability.key.0, old_capability.key.0);
        assert!(crypto::open_derived(
            &old_capability.key,
            b"private roster object/1",
            &new_object.public(),
            &new_object.first
        )
        .is_err());
        let forged = wrap(session, &old_capability);
        clear_view(&mut client);
        client.receive(&old_object.encode()).unwrap();
        let before = client.storage().load().unwrap().unwrap();
        assert!(matches!(
            client.receive(&forged.encode()),
            Err(Error::Unauthorized)
        ));
        assert_eq!(
            before.bytes,
            client.storage().load().unwrap().unwrap().bytes
        );
    }
    #[test]
    fn legacy_inline_evidence_remains_readable_then_upgrades_on_renewal() {
        let (mut client, _, _) = fixture();
        let state = client.load().unwrap().1;
        let session = state.session.as_ref().unwrap();
        let era = session.checkpoint.id();
        let mut legacy = Record::new(
            state.config.group,
            16,
            era,
            selector(&session.directory, &era),
        );
        legacy.magic = *b"CoppR4D2";
        legacy.first = crypto::seal_derived(
            &session.directory,
            b"private roster evidence/1",
            &legacy.public(),
            &Zeroizing::new(session.checkpoint.roster.encode()),
        )
        .unwrap();
        clear_view(&mut client);
        client.receive(&legacy.encode()).unwrap();
        assert!(client.has_membership_evidence(None).unwrap());
        client
            .prepare_era(&[state.identity.id], Policy::None)
            .unwrap();
        let out = client.outbox().unwrap();
        assert!(out
            .iter()
            .any(|o| Record::decode(&o.bytes).unwrap().kind == OBJECT));
        assert!(out
            .iter()
            .any(|o| Record::decode(&o.bytes).unwrap().kind == REFERENCE));
    }
    #[test]
    fn removal_rotates_roster_access_even_for_a_previously_authorized_holder() {
        use std::sync::{Arc, Mutex};
        let authority = Arc::new(Mutex::new(TrustedAuthority::new()));
        let config = GroupConfig::new(
            authority.lock().unwrap().public_key(),
            Limits {
                roster_capacity: 4,
                ..Limits::default()
            },
        )
        .unwrap();
        let delivery = crate::MemoryDelivery::default();
        delivery.register_group(config.delivery_config()).unwrap();
        let mut devices: Vec<_> = (0..3)
            .map(|_| {
                crate::Driver::new(
                    Client::create(MemoryStore::default(), config.clone()).unwrap(),
                    delivery.clone(),
                    authority.clone(),
                    crate::DriverOptions::default(),
                )
                .unwrap()
            })
            .collect();
        let ids: Vec<_> = devices
            .iter()
            .map(|d| d.join_request().unwrap().device_id())
            .collect();
        let plan = crate::InventoryPlan::new(&ids).unwrap();
        for publisher in plan.publishers() {
            let i = ids.iter().position(|id| *id == publisher).unwrap();
            let required = plan.required_offers(publisher, ids[0]).unwrap();
            let offers: Vec<_> = devices
                .iter()
                .map(|d| d.join_request().unwrap())
                .filter(|o| required.contains(&o.device_id()))
                .collect();
            let (messages, _) = devices[i]
                .provision_inventory(&plan, &offers, ids[0], 4)
                .unwrap();
            for message in messages {
                let i = ids.iter().position(|id| *id == message.recipient).unwrap();
                devices[i].accept_inventory(&[message.request]).unwrap();
            }
            for d in &mut devices {
                d.poll().unwrap();
            }
        }
        devices[0].change_members(&ids, Policy::None).unwrap();
        devices[2].sync().unwrap();
        let removed = devices[2].client().load().unwrap().1.session.unwrap();
        let old = devices[0].client().load().unwrap().1;
        let old_reference = old.objects.values().find(|r| r.kind == REFERENCE).unwrap();
        let old_capability = open_reference(old_reference, old.session.as_ref().unwrap()).unwrap();
        let request = devices[0]
            .client_mut()
            .prepare_era(&ids[..2], Policy::None)
            .unwrap();
        let certificate = authority.lock().unwrap().approve(&request).unwrap();
        devices[0].client_mut().complete_era(certificate).unwrap();
        let out = devices[0].client().outbox().unwrap();
        let object = record(&out, OBJECT);
        let reference = record(&out, REFERENCE);
        devices[0].flush().unwrap();
        devices[0].sync().unwrap();
        let current = devices[0].client().load().unwrap().1;
        let capability = open_reference(&reference, current.session.as_ref().unwrap()).unwrap();
        assert_ne!(old_capability.object, capability.object);
        assert_ne!(old_capability.key.0, capability.key.0);
        assert!(crypto::open_derived(
            &old_capability.key,
            b"private roster object/1",
            &object.public(),
            &object.first
        )
        .is_err());
        assert!(crypto::open_derived(
            &removed.directory,
            b"private roster capability/1",
            &reference.public(),
            &reference.first
        )
        .is_err());
    }
}
