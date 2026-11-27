use coppice_client::identity::{
    recovery::{
        sealed_digest, AccountSettingsLocator, ConversationLocator, Listing, RecoveryDirectory,
        SEALED_BYTES,
    },
    AccountIdentity,
};

#[test]
fn settings_have_one_immutable_encrypted_slot_per_account_and_deployment() {
    let seed = [57; 64];
    let deployment = [12; 32];
    let app = "chat.example";
    let directory = RecoveryDirectory::from_seed(app, deployment, &seed).unwrap();
    let restored = RecoveryDirectory::from_seed(app, deployment, &seed).unwrap();
    let owner = AccountIdentity::from_seed(app, &[31; 64]).unwrap();
    let mut locator = AccountSettingsLocator {
        group: [7; 32],
        server: [8; 32],
        owner_device: [9; 32],
        owner_public_key: owner.public_key().to_vec(),
    };
    let first = Listing::AccountSettings(locator.clone());
    let previous = [0; 32];
    let slot = directory.settings_slot();
    assert_ne!(slot, directory.slot(&locator.group).unwrap());
    assert_eq!(slot, restored.settings_slot());
    let sealed = directory.seal(&first, 1, &previous).unwrap();
    assert_eq!(sealed.len(), SEALED_BYTES);
    assert_ne!(sealed, directory.seal(&first, 1, &previous).unwrap());
    assert!(!sealed.windows(32).any(|bytes| bytes == locator.group
        || bytes == locator.server
        || bytes == locator.owner_device));
    assert!(restored.open(&slot, 1, &previous, &sealed).unwrap() == first);
    assert!(restored
        .open(
            &restored.slot(&locator.group).unwrap(),
            1,
            &previous,
            &sealed
        )
        .is_err());
    assert!(directory.seal(&first, 2, &sealed_digest(&sealed)).is_err());
    for other in [
        RecoveryDirectory::from_seed("another.app", deployment, &seed).unwrap(),
        RecoveryDirectory::from_seed(app, [11; 32], &seed).unwrap(),
        RecoveryDirectory::from_seed(app, deployment, &[58; 64]).unwrap(),
    ] {
        assert_ne!(slot, other.settings_slot());
        assert!(other.open(&slot, 1, &previous, &sealed).is_err());
    }
    locator.group = [10; 32];
    assert_eq!(
        slot,
        directory
            .listing_slot(&Listing::AccountSettings(locator.clone()))
            .unwrap()
    );
    locator.owner_device = [0; 32];
    assert!(directory
        .seal(&Listing::AccountSettings(locator), 1, &previous)
        .is_err());
}

#[test]
fn the_seed_restores_scoped_locators_and_tombstones_without_a_device() {
    let seed = [57; 64];
    let deployment = [12; 32];
    let original = RecoveryDirectory::from_seed("chat.example", deployment, &seed).unwrap();
    let restored = RecoveryDirectory::from_seed("chat.example", deployment, &seed).unwrap();
    let peer = AccountIdentity::from_seed("chat.example", &[31; 64]).unwrap();
    let group = [7; 32];
    let slot = original.slot(&group).unwrap();
    assert_eq!(slot, restored.slot(&group).unwrap());
    let mut locator = ConversationLocator {
        group,
        server: [8; 32],
        owner_account: peer.account_id(),
        owner_public_key: peer.public_key().to_vec(),
        peer: Some(peer.account_id()),
    };
    let dm = Listing::Conversation(locator.clone());
    let previous = [0; 32];
    let sealed = original.seal(&dm, 1, &previous).unwrap();
    assert_eq!(sealed.len(), SEALED_BYTES);
    assert_ne!(sealed, original.seal(&dm, 1, &previous).unwrap());
    assert!(!sealed
        .windows(32)
        .any(|v| v == group || v == peer.account_id()));
    assert!(restored.open(&slot, 1, &previous, &sealed).unwrap() == dm);
    let forgotten = Listing::Forgotten(group);
    let predecessor = sealed_digest(&sealed);
    let tombstone = restored.seal(&forgotten, 2, &predecessor).unwrap();
    assert_eq!(tombstone.len(), sealed.len());
    assert!(original.open(&slot, 2, &predecessor, &tombstone).unwrap() == forgotten);
    locator.peer = None;
    let space = Listing::Conversation(locator.clone());
    let group_record = original.seal(&space, 3, &[17; 32]).unwrap();
    assert_eq!(group_record.len(), sealed.len());
    assert!(restored.open(&slot, 3, &[17; 32], &group_record).unwrap() == space);
    assert!(restored.open(&slot, 1, &previous, &tombstone).is_err());
    assert!(restored.open(&slot, 2, &[43; 32], &tombstone).is_err());
    assert!(restored
        .open(&restored.slot(&[9; 32]).unwrap(), 1, &previous, &sealed)
        .is_err());
    for other in [
        RecoveryDirectory::from_seed("chat.other", deployment, &seed).unwrap(),
        RecoveryDirectory::from_seed("chat.example", [11; 32], &seed).unwrap(),
        RecoveryDirectory::from_seed("chat.example", deployment, &[56; 64]).unwrap(),
    ] {
        assert_ne!(slot, other.slot(&group).unwrap());
        assert!(other.open(&slot, 1, &previous, &sealed).is_err());
    }
    let mut corrupted = sealed.clone();
    corrupted[33] ^= 1;
    assert!(restored.open(&slot, 1, &previous, &corrupted).is_err());
    assert!(restored.open(&slot, 1, &previous, &sealed[..48]).is_err());
    assert!(original.seal(&dm, 0, &previous).is_err());
    assert!(original.seal(&dm, 2, &previous).is_err());
    locator.peer = Some(original.account());
    assert!(original
        .seal(&Listing::Conversation(locator.clone()), 1, &previous)
        .is_err());
    locator.peer = Some([45; 32]);
    assert!(original
        .seal(&Listing::Conversation(locator.clone()), 1, &previous)
        .is_err());
    locator.peer = None;
    locator.owner_public_key.clear();
    assert!(original
        .seal(&Listing::Conversation(locator), 1, &previous)
        .is_err());
}
