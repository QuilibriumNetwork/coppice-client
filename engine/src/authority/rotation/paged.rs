//! Bounded encrypted transfer pages. No page or root contains preceding signing keys.
use super::*;
use crate::{ArchiveObject, ArchiveObjects};
use zeroize::Zeroizing;
const PAGE: usize = 64 * 1024;
const MAX_LOG: usize = 128 * 1024 * 1024 - 1024 * 1024;
struct Manifest {
    length: u64,
    pages: Vec<Id>,
}
wire_struct!(Manifest { length, pages });
/// Ready private transfer root for a log larger than one wire object. Ciphertext pages use
/// the ordinary opaque object-storage boundary; no host parses membership/key material.
#[derive(Clone)]
pub struct PagedOwnerHandoff {
    magic: [u8; 8],
    transition: OwnerTransition,
    kem: Vec<u8>,
    manifest: Vec<u8>,
    signature: Vec<u8>,
}
wire_struct!(PagedOwnerHandoff {
    magic,
    transition,
    kem,
    manifest,
    signature
});
impl PagedOwnerHandoff {
    fn context(&self) -> Vec<u8> {
        args(&[b"owner paged handoff/1", &self.transition.id(), &self.kem])
    }
    fn body(&self) -> Vec<u8> {
        let mut b = self.clone();
        b.signature.clear();
        b.encode()
    }
    fn page_context(&self, index: usize, length: u64) -> Vec<u8> {
        args(&[
            &self.context(),
            &(index as u64).to_be_bytes(),
            &length.to_be_bytes(),
        ])
    }
    /// Serialize the signed, encrypted root for authenticated private forwarding.
    pub fn to_private_bytes(&self) -> Vec<u8> {
        self.encode()
    }
    /// Parse a bounded root; activation checks the pinned current owner and every page.
    pub fn from_private_bytes(bytes: &[u8]) -> Result<Self> {
        let root = Self::decode(bytes)?;
        if root.magic != *b"CoppHP02" || root.kem.len() != 930 {
            return Err(Error::Malformed);
        }
        Ok(root)
    }
    /// Public current-owner-authorized successor proof for member/relay publication.
    pub fn transition(&self) -> OwnerTransition {
        self.transition.clone()
    }
    /// Recover the exact root after an uncertain predecessor retirement commit.
    pub fn resume(store: &impl crate::Store) -> Result<Self> {
        let snapshot = store.load()?.ok_or(Error::State)?;
        let r = RetiredPaged::decode(&snapshot.bytes)?;
        if r.magic != *b"CoppOP02" {
            return Err(Error::State);
        }
        Ok(r.root)
    }
    fn open(&self, private: &Secret, objects: &mut impl ArchiveObjects) -> Result<Secret> {
        objects.bind_namespace(crypto::hash(
            b"owner transfer objects/1",
            &[&self.transition.previous],
        ))?;
        let key = crypto::decapsulate(private, &self.kem)?;
        let plain = crypto::open_derived(
            &key,
            b"owner log manifest/1",
            &self.context(),
            &self.manifest,
        )?;
        let m = Manifest::decode(&plain.0)?;
        if m.length == 0
            || m.length > MAX_LOG as u64
            || m.pages.len() != (m.length as usize).div_ceil(PAGE)
        {
            return Err(Error::Limit);
        }
        let mut result = Secret(Vec::with_capacity(m.length as usize));
        for (index, id) in m.pages.into_iter().enumerate() {
            let object = objects.get(id)?.ok_or(Error::Missing(id))?;
            object.validate()?;
            if object.id != id || object.bytes.len() != PAGE + 16 {
                return Err(Error::Malformed);
            }
            let p = crypto::open_derived(
                &key,
                b"owner log page/1",
                &self.page_context(index, m.length),
                &object.bytes,
            )?;
            let size = (m.length as usize - result.0.len()).min(PAGE);
            if p.0.len() != PAGE || p.0[size..].iter().any(|b| *b != 0) {
                return Err(Error::Malformed);
            }
            result.0.extend_from_slice(&p.0[..size]);
        }
        Ok(result)
    }
}
struct RetiredPaged {
    magic: [u8; 8],
    root: PagedOwnerHandoff,
}
wire_struct!(RetiredPaged { magic, root });
impl<S: crate::Store, P: ApprovalPolicy> AuthorityServer<DurableAuthority<S>, P> {
    pub(crate) fn handoff_paged(
        &mut self,
        candidate: &OwnerCandidate,
        endorsements: &[OwnerEndorsement],
        objects: &mut impl ArchiveObjects,
    ) -> Result<PagedOwnerHandoff> {
        let (revision, mut state) = self.authority.read()?;
        let change = state.authority.owner_change(candidate, endorsements)?;
        self.policy.authorize(Approval::OwnerReplacement(&change))?;
        let mut data = state.authority.clone();
        data.sk = Secret(Vec::new());
        let plain = Zeroizing::new(
            authority_codec()
                .serialize(&data)
                .map_err(|e| Error::Storage(e.to_string()))?,
        );
        if plain.len() > MAX_LOG {
            return Err(Error::Limit);
        }
        let mut transition = OwnerTransition {
            format: 2,
            previous: anchor_id(&state.authority.pk),
            successor: candidate.clone(),
            scopes: cutovers(&state.authority),
            log: crypto::hash(b"owner public log/1", &[&plain]),
            signature: Vec::new(),
        };
        transition.signature = crypto::sign(
            &state.authority.sk,
            &[0; 32],
            transition.domain(),
            &transition.body(),
        )?;
        let next = transition.next_anchor(&state.authority.pk)?;
        if plain
            .len()
            .checked_add(next.len() + 1281 + 4)
            .and_then(|n| n.checked_sub(state.authority.pk.len()))
            .is_none_or(|n| n > 128 * 1024 * 1024)
        {
            return Err(Error::Limit);
        }
        let (kem, key) = crypto::encapsulate(&candidate.kem)?;
        let mut root = PagedOwnerHandoff {
            magic: *b"CoppHP02",
            transition,
            kem,
            manifest: Vec::new(),
            signature: Vec::new(),
        };
        objects.bind_namespace(crypto::hash(
            b"owner transfer objects/1",
            &[&root.transition.previous],
        ))?;
        let mut pages = Vec::new();
        for (index, bytes) in plain.chunks(PAGE).enumerate() {
            let mut padded = Zeroizing::new(bytes.to_vec());
            padded.resize(PAGE, 0);
            let object = ArchiveObject::new(crypto::seal_derived(
                &key,
                b"owner log page/1",
                &root.page_context(index, plain.len() as u64),
                &padded,
            )?)?;
            objects.put(&object)?;
            pages.push(object.id);
        }
        root.manifest = crypto::seal_derived(
            &key,
            b"owner log manifest/1",
            &root.context(),
            &Manifest {
                length: plain.len() as u64,
                pages,
            }
            .encode(),
        )?;
        root.signature = crypto::sign(
            &state.authority.sk,
            &[0; 32],
            b"owner paged handoff root/1",
            &root.body(),
        )?;
        let bytes = Zeroizing::new(
            RetiredPaged {
                magic: *b"CoppOP02",
                root: root.clone(),
            }
            .encode(),
        );
        if bytes.len() > crate::codec::MAX_WIRE {
            return Err(Error::Limit);
        }
        // Pages are durable and the root is signed, but its KEM capsule is released only
        // after the preceding signing log's retirement witness selects this exact root.
        state.authority.sk = Secret(Vec::new());
        drop(state);
        drop(data);
        drop(plain);
        self.authority.store.commit(
            Some(revision),
            crate::Snapshot {
                revision: revision.checked_add(1).ok_or(Error::Limit)?,
                bytes,
            },
            &[],
        )?;
        Ok(root)
    }
}
impl<S: crate::Store> DurableAuthority<S> {
    pub(crate) fn accept_paged_handoff(
        store: S,
        keys: &mut impl KeyStore,
        name: &str,
        root: &PagedOwnerHandoff,
        pinned: &[u8],
        objects: &mut impl ArchiveObjects,
    ) -> Result<Self> {
        PagedOwnerHandoff::from_private_bytes(&root.encode())?;
        crypto::verify(
            &active_key(pinned)?,
            &[0; 32],
            b"owner paged handoff root/1",
            &root.body(),
            &root.signature,
        )?;
        let digest = crypto::hash(b"paged owner activation packet/1", &[&root.encode()]);
        Self::activate_payload(
            store,
            keys,
            name,
            &root.transition,
            pinned,
            digest,
            |private| root.open(private, objects),
        )
    }
}
pub(crate) fn is_retired(store: &impl crate::Store) -> Result<()> {
    if OwnerHandoff::resume(store).is_ok() || PagedOwnerHandoff::resume(store).is_ok() {
        Ok(())
    } else {
        Err(Error::State)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Client, Driver, DriverOptions, GroupConfig, InventoryPlan, Limits, MembershipService,
        MemoryArchiveObjects, MemoryDelivery, MemoryKeyStore, MemoryStore, Policy, Snapshot, Store,
    };
    fn fixture() -> (Client<MemoryStore>, DurableAuthority<MemoryStore>) {
        let auth = TrustedAuthority::new();
        let cfg = GroupConfig::new(auth.public_key(), Limits::default()).unwrap();
        let delivery = MemoryDelivery::default();
        delivery.register_group(cfg.delivery_config()).unwrap();
        let mut d = Driver::new(
            Client::create(MemoryStore::default(), cfg).unwrap(),
            delivery,
            auth,
            DriverOptions::default(),
        )
        .unwrap();
        let offer = d.join_request().unwrap();
        let id = offer.device_id();
        let plan = InventoryPlan::new(&[id]).unwrap();
        let (private, _) = d.provision_inventory(&plan, &[offer], id, 4).unwrap();
        d.accept_inventory(&[private[0].request.clone()]).unwrap();
        d.poll().unwrap();
        d.change_members(&[id], Policy::None).unwrap();
        let (client, _, authority) = d.into_parts();
        let mut store = MemoryStore::default();
        store
            .commit(
                None,
                Snapshot {
                    revision: 1,
                    bytes: Zeroizing::new(
                        authority_codec()
                            .serialize(&AuthorityState {
                                version: 2,
                                authority,
                            })
                            .unwrap(),
                    ),
                },
                &[],
            )
            .unwrap();
        (client, DurableAuthority::open(store).unwrap())
    }
    #[derive(Default)]
    struct Objects {
        inner: MemoryArchiveObjects,
        reads: usize,
        fail: bool,
        tamper: bool,
    }
    impl ArchiveObjects for Objects {
        fn bind_namespace(&mut self, id: Id) -> Result<()> {
            self.inner.bind_namespace(id)
        }
        fn put(&mut self, o: &ArchiveObject) -> Result<()> {
            if self.fail {
                return Err(Error::Storage("fixture withheld upload".into()));
            }
            self.inner.put(o)
        }
        fn get(&mut self, id: Id) -> Result<Option<ArchiveObject>> {
            self.reads += 1;
            if self.fail {
                return Ok(None);
            }
            let mut o = self.inner.get(id)?;
            if self.tamper {
                if let Some(o) = &mut o {
                    o.bytes[0] ^= 1;
                }
            }
            Ok(o)
        }
    }
    #[test]
    fn paged_handoff_authenticates_every_page_before_claim_and_recovers_exact_retired_root() {
        let (mut client, authority) = fixture();
        let pinned = authority.public_key().to_vec();
        let mut keys = MemoryKeyStore::default();
        let candidate = OwnerCandidate::prepare(&mut keys, "next").unwrap();
        let proof = client.endorse_owner_candidate(&candidate).unwrap();
        let mut server = AuthorityServer::new(authority, |_: Approval<'_>| Ok(()));
        let mut objects = Objects {
            fail: true,
            ..Objects::default()
        };
        assert!(server
            .handoff_paged(&candidate, std::slice::from_ref(&proof), &mut objects)
            .is_err());
        server
            .authority
            .head(&client.begin_sync().unwrap())
            .unwrap();
        objects.fail = false;
        let root = server
            .handoff_paged(&candidate, &[proof], &mut objects)
            .unwrap();
        assert!(server
            .authority
            .head(&client.begin_sync().unwrap())
            .is_err());
        assert_eq!(
            PagedOwnerHandoff::resume(&server.authority.store)
                .unwrap()
                .encode(),
            root.encode()
        );
        let before = keys.read("next/signing").unwrap().unwrap().version;
        let mut invalid = root.clone();
        invalid.manifest[0] ^= 1;
        let reads = objects.reads;
        assert!(DurableAuthority::accept_paged_handoff(
            MemoryStore::default(),
            &mut keys,
            "next",
            &invalid,
            &pinned,
            &mut objects
        )
        .is_err());
        assert_eq!(
            objects.reads, reads,
            "reject an unsigned page manifest before I/O"
        );
        objects.fail = true;
        assert!(DurableAuthority::accept_paged_handoff(
            MemoryStore::default(),
            &mut keys,
            "next",
            &root,
            &pinned,
            &mut objects
        )
        .is_err());
        assert_eq!(keys.read("next/signing").unwrap().unwrap().version, before);
        objects.fail = false;
        objects.tamper = true;
        assert!(DurableAuthority::accept_paged_handoff(
            MemoryStore::default(),
            &mut keys,
            "next",
            &root,
            &pinned,
            &mut objects
        )
        .is_err());
        assert_eq!(keys.read("next/signing").unwrap().unwrap().version, before);
        objects.tamper = false;
        let mut next = DurableAuthority::accept_paged_handoff(
            MemoryStore::default(),
            &mut keys,
            "next",
            &root,
            &pinned,
            &mut objects,
        )
        .unwrap();
        client
            .accept_owner_transition(&root.transition().to_bytes())
            .unwrap();
        let q = client.begin_sync().unwrap();
        client.finish_sync(next.head(&q).unwrap()).unwrap();
        assert!(keys.read("next/signing").unwrap().is_none());
    }
    #[test]
    fn altered_inline_capsule_cannot_reserve_the_successor() {
        let (mut client, authority) = fixture();
        let pinned = authority.public_key().to_vec();
        let mut keys = MemoryKeyStore::default();
        let candidate = OwnerCandidate::prepare(&mut keys, "next").unwrap();
        let proof = client.endorse_owner_candidate(&candidate).unwrap();
        let mut server = AuthorityServer::new(authority, |_: Approval<'_>| Ok(()));
        let packet = server.handoff(&candidate, &[proof]).unwrap();
        let before = keys.read("next/signing").unwrap().unwrap().version;
        let mut invalid = packet.clone();
        invalid.cipher[0] ^= 1;
        assert!(DurableAuthority::accept_handoff(
            MemoryStore::default(),
            &mut keys,
            "next",
            &invalid,
            &pinned
        )
        .is_err());
        assert_eq!(keys.read("next/signing").unwrap().unwrap().version, before);
        DurableAuthority::accept_handoff(
            MemoryStore::default(),
            &mut keys,
            "next",
            &packet,
            &pinned,
        )
        .unwrap();
    }
    #[test]
    fn a_real_approved_log_larger_than_one_wire_object_transfers_in_bounded_pages() {
        let (mut client, mut authority) = fixture();
        let producer = client.device_id().unwrap();
        let reserves = client.reserve_enrollment(24).unwrap();
        for offer in reserves {
            let request = client.prepare_cohort(&[offer], producer, 256).unwrap();
            let approval = authority.authorize_setup(&request).unwrap();
            client.complete_cohort(approval).unwrap();
            let ids = client
                .outbox()
                .unwrap()
                .iter()
                .map(|o| o.id)
                .collect::<Vec<_>>();
            client.acknowledge_many(&ids).unwrap();
            if authority.store.load().unwrap().unwrap().bytes.len() > 9 * 1024 * 1024 {
                break;
            }
        }
        assert!(authority.store.load().unwrap().unwrap().bytes.len() > crate::codec::MAX_WIRE);
        let expected = authority
            .read()
            .unwrap()
            .1
            .authority
            .approved_catalogs
            .keys()
            .copied()
            .collect::<Vec<_>>();
        let pinned = authority.public_key().to_vec();
        let mut keys = MemoryKeyStore::default();
        let candidate = OwnerCandidate::prepare(&mut keys, "large").unwrap();
        let proof = client.endorse_owner_candidate(&candidate).unwrap();
        let mut server = AuthorityServer::new(authority, |_: Approval<'_>| Ok(()));
        assert!(matches!(
            server.handoff(&candidate, std::slice::from_ref(&proof)),
            Err(Error::Limit)
        ));
        let mut objects = Objects::default();
        let root = server
            .handoff_paged(&candidate, &[proof], &mut objects)
            .unwrap();
        assert!(root.encode().len() < crate::codec::MAX_WIRE);
        let next = DurableAuthority::accept_paged_handoff(
            MemoryStore::default(),
            &mut keys,
            "large",
            &root,
            &pinned,
            &mut objects,
        )
        .unwrap();
        assert!(objects.reads > 128);
        assert_eq!(
            next.read()
                .unwrap()
                .1
                .authority
                .approved_catalogs
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            expected
        );
    }
}
