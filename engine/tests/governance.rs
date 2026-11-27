use coppice::*;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
struct Gate(Arc<AtomicBool>);
impl ApprovalPolicy for Gate {
    fn authorize(&mut self, _: Approval<'_>) -> Result<()> {
        if self.0.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    }
}
type Owner = OwnerGovernance<MemoryStore, Gate>;
#[derive(Default)]
struct Attack {
    tamper: bool,
    replay: bool,
    last_response: Option<Vec<u8>>,
    last_request: Option<Vec<u8>>,
}
struct Relay {
    owner: Arc<Mutex<Option<Owner>>>,
    attack: Arc<Mutex<Attack>>,
}
impl AuthorityTransport for Relay {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>> {
        let mut attack = self.attack.lock().unwrap();
        if attack.replay {
            return attack.last_response.clone().ok_or(Error::State);
        }
        let mut request = request.to_vec();
        if attack.tamper {
            let index = request.len() / 2;
            request[index] ^= 1;
        }
        attack.last_request = Some(request.clone());
        let response = self
            .owner
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .handle(&request)?;
        attack.last_response = Some(response.clone());
        Ok(response)
    }
}
#[test]
fn adversarial_relays_cannot_read_rosters_approve_changes_or_replay_owner_responses() {
    let mut keys = MemoryKeyStore::default();
    let gate = Arc::new(AtomicBool::new(true));
    let owner = Owner::create(
        MemoryStore::default(),
        &mut keys,
        "owner-test",
        Gate(gate.clone()),
    )
    .unwrap();
    let public = owner.public_key().to_vec();
    let contact = owner.contact();
    let owner = Arc::new(Mutex::new(Some(owner)));
    let attack = Arc::new(Mutex::new(Attack::default()));
    let transport = SealedAuthorityTransport::new(
        Relay {
            owner: owner.clone(),
            attack: attack.clone(),
        },
        contact.clone(),
        &public,
    )
    .unwrap();
    let config = GroupConfig::new(&public, Limits::default()).unwrap();
    let delivery = MemoryDelivery::default();
    delivery.register_group(config.delivery_config()).unwrap();
    let client = Client::create(MemoryStore::default(), config).unwrap();
    let mut device = Driver::new(
        client,
        delivery,
        RemoteMembership::new(transport),
        DriverOptions::default(),
    )
    .unwrap();
    let offer = device.join_request().unwrap();
    let id = offer.device_id();
    let plan = InventoryPlan::new(&[id]).unwrap();
    let (messages, _) = device.provision_inventory(&plan, &[offer], id, 4).unwrap();
    device
        .accept_inventory(&[messages[0].request.clone()])
        .unwrap();
    device.poll().unwrap();
    device.change_members(&[id], Policy::None).unwrap();
    let (_, response) = {
        let attack = attack.lock().unwrap();
        let request = attack.last_request.as_ref().unwrap();
        let response = attack.last_response.as_ref().unwrap();
        assert!(
            !request.windows(32).any(|w| w == id),
            "relay saw a member identity"
        );
        assert!(
            !response.windows(32).any(|w| w == id),
            "relay saw a roster identity"
        );
        (request.clone(), response.clone())
    };
    let request = device.client().membership_request(None).unwrap();
    let raw = request.to_private_bytes();
    // A relay sees this delivery token, but has no member signature. A modified identity
    // or era/capability cannot turn a valid signed request into another valid request.
    let mut forged = raw.clone();
    forged[96] ^= 1;
    let (client, delivery, mut governance) = device.into_parts();
    assert!(governance
        .authenticated_membership(&MembershipRequest::from_private_bytes(&forged).unwrap())
        .is_err());
    let view = governance.authenticated_membership(&request).unwrap();
    assert_eq!(view.members(), vec![id]);
    let cap = client.delivery_registration().unwrap().unwrap();
    // Decode the exposed delivery registration: the final 32 bytes are the live token.
    let bytes = cap.to_bytes();
    let exposed: Id = bytes[bytes.len() - 32..].try_into().unwrap();
    assert!(matches!(
        governance.membership(client.group_id().unwrap(), exposed),
        Err(Error::Unauthorized)
    ));
    let mut device = Driver::new(client, delivery, governance, DriverOptions::default()).unwrap();
    gate.store(false, Ordering::SeqCst);
    assert!(matches!(
        device.change_members(&[id], Policy::None),
        Err(Error::Unauthorized)
    ));
    gate.store(true, Ordering::SeqCst);
    device.resume_change().unwrap();
    attack.lock().unwrap().replay = true;
    assert!(matches!(device.sync(), Err(Error::Crypto)));
    attack.lock().unwrap().replay = false;
    attack.lock().unwrap().tamper = true;
    assert!(device.sync().is_err());
    attack.lock().unwrap().tamper = false;
    device.sync().unwrap();
    let request = attack.lock().unwrap().last_request.clone().unwrap();
    let again = owner
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .handle(&request)
        .unwrap();
    assert_ne!(
        again,
        attack.lock().unwrap().last_response.clone().unwrap(),
        "owner reused response encryption inputs"
    );
    assert!(!response.is_empty());
    let store = owner.lock().unwrap().take().unwrap().into_store();
    let reopened = Owner::open(store, &mut keys, "owner-test", Gate(gate)).unwrap();
    assert_eq!(reopened.public_key(), public);
    assert_eq!(reopened.contact().route(), contact.route());
    *owner.lock().unwrap() = Some(reopened);
    device.sync().unwrap();
    let outsider = TrustedAuthority::new();
    assert!(GovernanceContact::from_public_bytes(
        &contact.to_public_bytes(),
        outsider.public_key()
    )
    .is_err());
}

#[test]
fn owner_authorized_handoff_retires_predecessor_and_recovers_offline_member_routes() {
    let gate = Arc::new(AtomicBool::new(true));
    let mut old_keys = MemoryKeyStore::default();
    let owner = Owner::create(
        MemoryStore::default(),
        &mut old_keys,
        "old",
        Gate(gate.clone()),
    )
    .unwrap();
    let pinned = owner.public_key().to_vec();
    let contact = owner.contact();
    let config = GroupConfig::new(&pinned, Limits::default()).unwrap();
    let delivery = MemoryDelivery::default();
    delivery.register_group(config.delivery_config()).unwrap();
    let owner = Arc::new(Mutex::new(Some(owner)));
    let mut devices: Vec<_> = (0..2)
        .map(|_| {
            let relay = Relay {
                owner: owner.clone(),
                attack: Arc::new(Mutex::new(Attack::default())),
            };
            Driver::new(
                Client::create(MemoryStore::default(), config.clone()).unwrap(),
                delivery.clone(),
                RemoteMembership::new(
                    SealedAuthorityTransport::new(relay, contact.clone(), &pinned).unwrap(),
                ),
                DriverOptions::default(),
            )
            .unwrap()
        })
        .collect();
    let ids: Vec<_> = devices
        .iter()
        .map(|d| d.join_request().unwrap().device_id())
        .collect();
    let plan = InventoryPlan::new(&ids).unwrap();
    for publisher in plan.publishers() {
        let needed = plan.required_offers(publisher, ids[0]).unwrap();
        let offers: Vec<_> = devices
            .iter()
            .map(|d| d.join_request().unwrap())
            .filter(|o| needed.contains(&o.device_id()))
            .collect();
        let index = ids.iter().position(|id| *id == publisher).unwrap();
        let (private, _) = devices[index]
            .provision_inventory(&plan, &offers, ids[0], 8)
            .unwrap();
        for p in private {
            let recipient = ids.iter().position(|id| *id == p.recipient).unwrap();
            devices[recipient].accept_inventory(&[p.request]).unwrap();
        }
        for d in &mut devices {
            d.poll().unwrap();
        }
    }
    devices[0].change_members(&ids, Policy::None).unwrap();
    devices[1].sync().unwrap();
    let old_era = devices[0].client().current_era().unwrap();
    let mut next_keys = MemoryKeyStore::default();
    let candidate = Owner::prepare_successor(&mut next_keys, "next").unwrap();
    assert_eq!(
        candidate.id(),
        Owner::prepare_successor(&mut next_keys, "next")
            .unwrap()
            .id(),
        "reopening a candidate must preserve approval/endorsement identity"
    );
    let proof = devices[1]
        .client_mut()
        .endorse_owner_candidate(&candidate)
        .unwrap();
    assert!(owner
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .handoff(&candidate, &[])
        .is_err());
    gate.store(false, Ordering::SeqCst);
    assert!(matches!(
        owner
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .handoff(&candidate, std::slice::from_ref(&proof)),
        Err(Error::Unauthorized)
    ));
    gate.store(true, Ordering::SeqCst);
    let packet = owner
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .handoff(&candidate, &[proof])
        .unwrap();
    owner
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .retire_governance_key(&mut old_keys, "old")
        .unwrap();
    assert!(old_keys.read("old").unwrap().is_none());
    let old_store = owner.lock().unwrap().take().unwrap().into_store();
    assert_eq!(
        OwnerHandoff::resume(&old_store).unwrap().to_private_bytes(),
        packet.to_private_bytes()
    );
    assert!(DurableAuthority::open(old_store).is_err());
    let successor = Owner::accept_handoff(
        MemoryStore::default(),
        &mut next_keys,
        "next",
        &packet,
        &pinned,
        Gate(gate.clone()),
    )
    .unwrap();
    assert_ne!(successor.public_key(), pinned);
    assert!(GovernanceContact::from_public_bytes(
        &contact.to_public_bytes(),
        successor.public_key()
    )
    .is_err());
    assert!(
        Owner::accept_handoff(
            MemoryStore::default(),
            &mut next_keys,
            "next",
            &packet,
            &pinned,
            Gate(gate.clone())
        )
        .is_err(),
        "candidate reused in a second store"
    );
    assert!(GroupConfig::new(successor.public_key(), Limits::default()).is_ok());
    let successor = Owner::open_successor(
        successor.into_store(),
        &mut next_keys,
        "next",
        Gate(gate.clone()),
    )
    .unwrap();
    *owner.lock().unwrap() = Some(successor);
    devices[0]
        .publish_owner_transition(&packet.transition())
        .unwrap();
    // The other endpoint has the old contact and no transition record in its local state.
    // Recovery uses relay-held signed proofs and a fresh successor head challenge.
    devices[1].sync().unwrap();
    assert_eq!(devices[1].client().current_era().unwrap(), old_era);
    assert!(devices[1].client().owner_contact().unwrap().is_some());
    devices[0].change_members(&ids, Policy::None).unwrap();
    devices[1].sync().unwrap();
    devices[0].send(b"after authorized handoff").unwrap();
    assert!(devices[1].poll().unwrap().events.iter().any(|e| matches!(e,Event::Message{plaintext,..} if plaintext.as_slice()==b"after authorized handoff")));
    let (client, transport, authority) = devices.remove(1).into_parts();
    let mut reopened = Driver::new(
        Client::open(client.into_store()).unwrap(),
        transport,
        authority,
        DriverOptions::default(),
    )
    .unwrap();
    reopened.sync().unwrap();
    // Relay bootstrap can advance only along the signed owner chain.
    assert!(matches!(
        delivery.register_group(config.delivery_config()),
        Err(Error::Conflict)
    ));
}

#[test]
fn an_offline_member_recovers_more_than_sixteen_owner_changes_from_retained_proof_pages() {
    let gate = Arc::new(AtomicBool::new(true));
    let mut keys = MemoryKeyStore::default();
    let initial = Owner::create(
        MemoryStore::default(),
        &mut keys,
        "initial",
        Gate(gate.clone()),
    )
    .unwrap();
    let pinned = initial.public_key().to_vec();
    let contact = initial.contact();
    let cfg = GroupConfig::new(&pinned, Limits::default()).unwrap();
    let delivery = MemoryDelivery::default();
    delivery.register_group(cfg.delivery_config()).unwrap();
    let owner = Arc::new(Mutex::new(Some(initial)));
    let mut ds = (0..2)
        .map(|_| {
            Driver::new(
                Client::create(MemoryStore::default(), cfg.clone()).unwrap(),
                delivery.clone(),
                RemoteMembership::new(
                    SealedAuthorityTransport::new(
                        Relay {
                            owner: owner.clone(),
                            attack: Arc::new(Mutex::new(Attack::default())),
                        },
                        contact.clone(),
                        &pinned,
                    )
                    .unwrap(),
                ),
                DriverOptions::default(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let ids = ds
        .iter()
        .map(|d| d.join_request().unwrap().device_id())
        .collect::<Vec<_>>();
    let plan = InventoryPlan::new(&ids).unwrap();
    for publisher in plan.publishers() {
        let i = ids.iter().position(|id| *id == publisher).unwrap();
        let offers = ds
            .iter()
            .map(|d| d.join_request().unwrap())
            .collect::<Vec<_>>();
        let (private, _) = ds[i]
            .provision_inventory(&plan, &offers, ids[0], 4)
            .unwrap();
        for p in private {
            let j = ids.iter().position(|id| *id == p.recipient).unwrap();
            ds[j].accept_inventory(&[p.request]).unwrap();
        }
        for d in &mut ds {
            d.poll().unwrap();
        }
    }
    ds[0].change_members(&ids, Policy::None).unwrap();
    ds[1].sync().unwrap();
    let epoch = ds[1].client().current_era().unwrap();
    #[cfg(feature = "sqlite")]
    let dir = tempfile::tempdir().unwrap();
    #[cfg(feature = "sqlite")]
    let path = dir.path().join("proof-history");
    #[cfg(feature = "sqlite")]
    let mut persisted = ReplicaServer::new(
        SqliteReplicaStore::open(&path).unwrap(),
        QuotaAdmission,
        ReplicaLimits::default(),
    );
    #[cfg(feature = "sqlite")]
    persisted.configure(&cfg.delivery_config()).unwrap();
    for n in 0..20 {
        let name = format!("successor-{n}");
        let c = Owner::prepare_successor(&mut keys, &name).unwrap();
        let proof = ds[0].client_mut().endorse_owner_candidate(&c).unwrap();
        let before = owner
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .public_key()
            .to_vec();
        let packet = owner
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .handoff(&c, &[proof])
            .unwrap();
        let next = Owner::accept_handoff(
            MemoryStore::default(),
            &mut keys,
            &name,
            &packet,
            &before,
            Gate(gate.clone()),
        )
        .unwrap();
        *owner.lock().unwrap() = Some(next);
        ds[0]
            .publish_owner_transition(&packet.transition())
            .unwrap();
        #[cfg(feature = "sqlite")]
        persisted
            .configure(&ds[0].client().delivery_config().unwrap())
            .unwrap();
    }
    delivery.retain(&[]).unwrap(); // Signed proof history has independent durable retention.
    let page = delivery
        .clone()
        .owner_update_page(
            &ds[1].client().owner_updates_request().unwrap(),
            ds[1].client().owner_anchor_fingerprint().unwrap(),
            16,
        )
        .unwrap();
    assert_eq!(page.updates.len(), 16);
    assert!(page.more);
    #[cfg(feature = "sqlite")]
    {
        persisted.collect(cfg.group_id(), &[], 0).unwrap();
        drop(persisted);
        let mut resumed = SqliteReplicaStore::open(&path).unwrap();
        resumed.configure_from_pin(&cfg.delivery_config()).unwrap();
        assert_eq!(
            resumed
                .group(cfg.group_id())
                .unwrap()
                .unwrap()
                .authority_key,
            ds[0].client().delivery_config().unwrap().authority_key
        );
        let mut wrong = cfg.delivery_config();
        wrong.control_capability = [9; 32];
        assert!(resumed.configure_from_pin(&wrong).is_err());
        let attacker = TrustedAuthority::new();
        wrong = cfg.delivery_config();
        wrong.authority_key = attacker.public_key().to_vec();
        assert!(resumed.configure_from_pin(&wrong).is_err());
        drop(resumed);
        struct Rpc(ReplicaServer<SqliteReplicaStore>);
        impl DeliveryTransport for Rpc {
            fn exchange(&mut self, b: &[u8]) -> Result<Vec<u8>> {
                self.0.handle(b)
            }
        }
        let (c, _, a) = ds.remove(1).into_parts();
        let mut offline = Driver::new(
            c,
            RemoteDelivery::new(Rpc(ReplicaServer::new(
                SqliteReplicaStore::open(&path).unwrap(),
                QuotaAdmission,
                ReplicaLimits::default(),
            ))),
            a,
            DriverOptions::default(),
        )
        .unwrap();
        offline.sync().unwrap();
        assert_eq!(offline.client().current_era().unwrap(), epoch);
        assert_eq!(
            offline.client().owner_anchor_fingerprint().unwrap(),
            ds[0].client().owner_anchor_fingerprint().unwrap()
        );
    }
    #[cfg(not(feature = "sqlite"))]
    {
        ds[1].sync().unwrap();
        assert_eq!(ds[1].client().current_era().unwrap(), epoch);
        assert_eq!(
            ds[1].client().owner_anchor_fingerprint().unwrap(),
            ds[0].client().owner_anchor_fingerprint().unwrap()
        );
    }
}
