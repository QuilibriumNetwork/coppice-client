use coppice_client::{
    account::DeviceAccount,
    identity::{AccountIdentity, DeviceIdentity},
    KeyStore, MemoryKeyStore,
};
const APP: &str = "test.accounts";
const DEPLOYMENT: [u8; 32] = [1; 32];

#[test]
fn transferable_documents_bind_the_device_field_and_original_authorization() {
    use coppice_client::identity::DeviceDocument;
    let root = AccountIdentity::from_seed(APP, &[4; 64]).unwrap();
    let mut device = DeviceAccount::create(&root, DEPLOYMENT).unwrap();
    let statement = device.enrollment(&root, None).unwrap();
    let document = DeviceDocument {
        group: [2; 32],
        scope: [3; 32],
        revision: 1,
        digest: [4; 32],
    };
    assert!(device.sign_document(&statement, &document).is_err());
    device.observe(&statement).unwrap();
    let author = device.authorization().id();
    let signature = device.sign_document(&statement, &document).unwrap();
    document
        .verify(&statement, APP, &DEPLOYMENT, &author, &signature)
        .unwrap();
    for changed in [
        DeviceDocument {
            scope: [1; 32],
            ..document.clone()
        },
        DeviceDocument {
            group: [1; 32],
            ..document.clone()
        },
        DeviceDocument {
            revision: 2,
            ..document.clone()
        },
        DeviceDocument {
            digest: [1; 32],
            ..document.clone()
        },
    ] {
        assert!(changed
            .verify(&statement, APP, &DEPLOYMENT, &author, &signature)
            .is_err());
    }
    assert!(document
        .verify(&statement, APP, &DEPLOYMENT, &[9; 32], &signature)
        .is_err());
    assert!(document
        .verify(&statement, APP, &[8; 32], &author, &signature)
        .is_err());
    let revoked = root
        .statement(DEPLOYMENT, Some(&statement), vec![])
        .unwrap();
    device.observe(&revoked).unwrap();
    assert!(device.sign_document(&statement, &document).is_err());
    assert!(device.sign_document(&revoked, &document).is_err());
    document
        .verify(&statement, APP, &DEPLOYMENT, &author, &signature)
        .unwrap();
}
#[test]
fn protected_enrollment_retries_restore_pins_and_reject_rollback() {
    let root = AccountIdentity::from_seed(APP, &[2; 64]).unwrap();
    let mut device = DeviceAccount::create(&root, DEPLOYMENT).unwrap();
    assert!(device.protected_bytes().len() <= 4096);
    let mut keys = MemoryKeyStore::default();
    assert!(keys
        .compare_exchange("account", None, &device.protected_bytes())
        .unwrap());
    let first = device.enrollment(&root, None).unwrap();
    // Losing the HTTP response leaves the saved device intact and the pin unchanged.
    let stored = keys.read("account").unwrap().unwrap();
    device =
        DeviceAccount::from_protected_bytes(APP, DEPLOYMENT, root.account_id(), &stored.secret)
            .unwrap();
    assert_eq!(
        device.enrollment(&root, None).unwrap().digest().unwrap(),
        first.digest().unwrap()
    );
    device.observe(&first).unwrap();
    device.observe(&first).unwrap();
    assert!(keys
        .compare_exchange("account", Some(stored.version), &device.protected_bytes())
        .unwrap());
    assert!(!keys
        .compare_exchange("account", Some(stored.version), &stored.secret)
        .unwrap());
    let other = DeviceIdentity::generate().unwrap();
    let second = root
        .statement(
            DEPLOYMENT,
            Some(&first),
            vec![device.authorization(), other.authorization()],
        )
        .unwrap();
    let third = root
        .statement(DEPLOYMENT, Some(&second), vec![other.authorization()])
        .unwrap();
    assert!(device.observe(&third).is_err());
    device.observe(&second).unwrap();
    assert!(device.observe(&first).is_err());
    let fork = root.statement(DEPLOYMENT, Some(&first), vec![]).unwrap();
    assert!(device.observe(&fork).is_err());
    assert!(device
        .request(&first, "GET", "/v2/account/session", b"", 1000)
        .is_err());
    device
        .request(&second, "GET", "/v2/account/session", b"", 1000)
        .unwrap();
    device.observe(&third).unwrap();
    assert!(device
        .request(&third, "GET", "/v2/account/session", b"", 1000)
        .is_err());
    let recovered = DeviceAccount::create(&root, DEPLOYMENT).unwrap();
    assert_ne!(device.authorization(), recovered.authorization());
    assert!(DeviceAccount::from_protected_bytes(
        APP,
        [9; 32],
        root.account_id(),
        &device.protected_bytes()
    )
    .is_err());
}

#[test]
fn seed_free_secondary_device_enrolls_via_primary_authorization_and_revokes_cleanly() {
    use coppice_client::identity::account_id_from_public_key;

    let root = AccountIdentity::from_seed(APP, &[7; 64]).unwrap();
    let mut primary = DeviceAccount::create(&root, DEPLOYMENT).unwrap();
    let rev1 = primary.enrollment(&root, None).unwrap();
    primary.observe(&rev1).unwrap();

    // Secondary device receives ONLY the public key (never the 64-byte seed).
    let derived_id = account_id_from_public_key(APP, root.public_key()).unwrap();
    assert_eq!(derived_id, root.account_id());
    assert!(account_id_from_public_key(APP, &[0u8; 32]).is_err());

    let mut secondary = DeviceAccount::create_for_account(APP, DEPLOYMENT, derived_id).unwrap();
    // Fails closed before root authorization.
    assert!(secondary
        .request(&rev1, "GET", "/v1/health", b"", 1000)
        .is_err());

    // Primary authorizes secondary's exported AuthorizedDevice in rev 2.
    let rev2 = root
        .statement(
            DEPLOYMENT,
            Some(&rev1),
            vec![primary.authorization(), secondary.authorization()],
        )
        .unwrap();
    secondary.observe(&rev2).unwrap();
    let proof = secondary
        .request(&rev2, "GET", "/v1/health", b"", 1000)
        .unwrap();
    proof.verify(&rev2, "GET", "/v1/health", b"", 1000).unwrap();

    // Primary revokes secondary in rev 3 -> secondary fails closed after observing rev 3.
    let rev3 = root
        .statement(DEPLOYMENT, Some(&rev2), vec![primary.authorization()])
        .unwrap();
    secondary.observe(&rev3).unwrap();
    assert!(secondary
        .request(&rev3, "GET", "/v1/health", b"", 1001)
        .is_err());
}
