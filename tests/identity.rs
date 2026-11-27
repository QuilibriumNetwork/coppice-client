use coppice_client::identity::*;

const APP: &str = "quorum.account.v2";
const DEPLOYMENT: [u8; 32] = [17; 32];

#[test]
fn initial_owner_binding_requires_current_device_exact_anchor_scope_and_deadline() {
    use coppice_client::{account::DeviceAccount, BootstrapRequest, MemoryKeyStore};
    let root = AccountIdentity::from_seed(APP, &[51; 64]).unwrap();
    let owner = AccountIdentity::from_seed(APP, &[52; 64]).unwrap();
    let other = AccountIdentity::from_seed(APP, &[53; 64]).unwrap();
    let mut device = DeviceAccount::create(&root, DEPLOYMENT).unwrap();
    let first = device.enrollment(&root, None).unwrap();
    let context = OwnerAnchorContext {
        group: [54; 32],
        owner_public_key: owner.public_key(),
        scope: b"independent application audience and server",
        expires: 1100,
    };
    assert!(device.bind_owner(&first, &context).is_err());
    device.observe(&first).unwrap();
    let binding = device.bind_owner(&first, &context).unwrap();
    binding.verify(&first, &context, 1099).unwrap();
    assert!(binding.verify(&first, &context, 1100).is_err());
    for changed in [
        OwnerAnchorContext {
            group: [55; 32],
            ..context
        },
        OwnerAnchorContext {
            owner_public_key: other.public_key(),
            ..context
        },
        OwnerAnchorContext {
            scope: b"a substituted audience or server",
            ..context
        },
        OwnerAnchorContext {
            expires: 1200,
            ..context
        },
    ] {
        assert!(binding.verify(&first, &changed, 1000).is_err());
    }
    for malformed in [
        OwnerAnchorContext {
            group: [0; 32],
            ..context
        },
        OwnerAnchorContext {
            owner_public_key: &[],
            ..context
        },
        OwnerAnchorContext {
            scope: &[],
            ..context
        },
        OwnerAnchorContext {
            scope: &[1; 4097],
            ..context
        },
        OwnerAnchorContext {
            expires: 0,
            ..context
        },
    ] {
        assert!(device.bind_owner(&first, &malformed).is_err());
    }
    let mut forged = binding.clone();
    forged.expires = 1200;
    assert!(forged
        .verify(
            &first,
            &OwnerAnchorContext {
                expires: 1200,
                ..context
            },
            1000
        )
        .is_err());
    let foreign = root
        .statement([9; 32], None, vec![device.authorization()])
        .unwrap();
    assert!(binding.verify(&foreign, &context, 1000).is_err());
    let another = DeviceIdentity::generate().unwrap();
    let second = root
        .statement(
            DEPLOYMENT,
            Some(&first),
            vec![device.authorization(), another.authorization()],
        )
        .unwrap();
    device.observe(&second).unwrap();
    binding.verify(&second, &context, 1000).unwrap();
    assert!(device.bind_owner(&first, &context).is_err());
    let reopened = DeviceAccount::from_protected_bytes(
        APP,
        DEPLOYMENT,
        root.account_id(),
        &device.protected_bytes(),
    )
    .unwrap();
    reopened
        .bind_owner(&second, &context)
        .unwrap()
        .verify(&second, &context, 1000)
        .unwrap();
    let request = BootstrapRequest::prepare(&mut MemoryKeyStore::default(), "recipient").unwrap();
    let bootstrap_context = BootstrapContext {
        group: context.group,
        owner_public_key: context.owner_public_key,
        scope: context.scope,
        expires: context.expires,
        request: &request,
    };
    let mut bootstrap = device.bind_bootstrap(&second, &bootstrap_context).unwrap();
    bootstrap.signature = binding.signature.clone();
    assert!(bootstrap.verify(&second, &bootstrap_context, 1000).is_err());
    let message = serde_json::to_vec(&binding).unwrap();
    assert!(serde_json::from_slice::<BootstrapDeviceBinding>(&message).is_err());
    assert!(serde_json::from_slice::<RequestProof>(&message).is_err());
    assert!(serde_json::from_slice::<GroupDeviceBinding>(&message).is_err());
    let revoked = root
        .statement(DEPLOYMENT, Some(&second), vec![another.authorization()])
        .unwrap();
    device.observe(&revoked).unwrap();
    assert!(device.bind_owner(&revoked, &context).is_err());
    assert!(binding.verify(&revoked, &context, 1000).is_err());
}

#[test]
fn bootstrap_identity_requires_exact_context_current_device_and_exclusive_expiry() {
    use coppice_client::{account::DeviceAccount, BootstrapRequest, MemoryKeyStore};
    let root = AccountIdentity::from_seed(APP, &[41; 64]).unwrap();
    let owner = AccountIdentity::from_seed(APP, &[42; 64]).unwrap();
    let other_owner = AccountIdentity::from_seed(APP, &[43; 64]).unwrap();
    let mut device = DeviceAccount::create(&root, DEPLOYMENT).unwrap();
    let first = device.enrollment(&root, None).unwrap();
    let mut keys = MemoryKeyStore::default();
    let request = BootstrapRequest::prepare(&mut keys, "recipient").unwrap();
    let other = BootstrapRequest::prepare(&mut keys, "other").unwrap();
    let context = BootstrapContext {
        group: [44; 32],
        owner_public_key: owner.public_key(),
        request: &request,
        scope: b"fixed audience and server",
        expires: 1100,
    };
    assert!(device.bind_bootstrap(&first, &context).is_err());
    device.observe(&first).unwrap();
    let binding = device.bind_bootstrap(&first, &context).unwrap();
    binding.verify(&first, &context, 1000).unwrap();
    binding.verify(&first, &context, 1099).unwrap();
    assert!(binding.verify(&first, &context, 1100).is_err());
    assert!(binding.verify(&first, &context, 1200).is_err());
    for changed in [
        BootstrapContext {
            group: [45; 32],
            ..context
        },
        BootstrapContext {
            owner_public_key: other_owner.public_key(),
            ..context
        },
        BootstrapContext {
            request: &other,
            ..context
        },
        BootstrapContext {
            scope: b"a different audience",
            ..context
        },
        BootstrapContext {
            expires: 1101,
            ..context
        },
    ] {
        assert!(binding.verify(&first, &changed, 1000).is_err());
    }
    for malformed in [
        BootstrapContext {
            group: [0; 32],
            ..context
        },
        BootstrapContext {
            owner_public_key: &[],
            ..context
        },
        BootstrapContext {
            scope: &[],
            ..context
        },
        BootstrapContext {
            scope: &[1; 4097],
            ..context
        },
        BootstrapContext {
            expires: 0,
            ..context
        },
    ] {
        assert!(device.bind_bootstrap(&first, &malformed).is_err());
    }
    let mut forged = binding.clone();
    forged.signature[20] ^= 1;
    assert!(forged.verify(&first, &context, 1000).is_err());
    let mut forged = binding.clone();
    forged.expires = 1101;
    assert!(forged
        .verify(
            &first,
            &BootstrapContext {
                expires: 1101,
                ..context
            },
            1000
        )
        .is_err());
    let foreign = root
        .statement([9; 32], None, vec![device.authorization()])
        .unwrap();
    assert!(binding.verify(&foreign, &context, 1000).is_err());
    let another = DeviceIdentity::generate().unwrap();
    let second = root
        .statement(
            DEPLOYMENT,
            Some(&first),
            vec![device.authorization(), another.authorization()],
        )
        .unwrap();
    device.observe(&second).unwrap();
    binding.verify(&second, &context, 1000).unwrap();
    assert!(device.bind_bootstrap(&first, &context).is_err());
    let reopened = DeviceAccount::from_protected_bytes(
        APP,
        DEPLOYMENT,
        root.account_id(),
        &device.protected_bytes(),
    )
    .unwrap();
    reopened
        .bind_bootstrap(&second, &context)
        .unwrap()
        .verify(&second, &context, 1000)
        .unwrap();
    let revoked = root
        .statement(DEPLOYMENT, Some(&second), vec![another.authorization()])
        .unwrap();
    device.observe(&revoked).unwrap();
    assert!(binding.verify(&revoked, &context, 1000).is_err());
    assert!(device.bind_bootstrap(&revoked, &context).is_err());
    // The new purpose cannot be substituted for an HTTP or enrollment signature.
    let message = serde_json::to_vec(&binding).unwrap();
    assert!(serde_json::from_slice::<RequestProof>(&message).is_err());
    assert!(serde_json::from_slice::<GroupDeviceBinding>(&message).is_err());
}

#[test]
fn seed_identity_matches_independent_python_and_pqclean_vector() {
    let vector: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/identity-v1.json")).unwrap();
    let seed: [u8; 64] = hex::decode(vector["bip39_seed"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let root = AccountIdentity::from_seed(APP, &seed).unwrap();
    assert_eq!(hex::encode(root.public_key()), vector["public_key"]);
    assert_eq!(hex::encode(root.account_id()), vector["account_id"]);
}

#[test]
fn seed_restores_only_the_account_and_never_devices_or_owner_state() {
    let seed = [7; 64];
    let root = AccountIdentity::from_seed(APP, &seed).unwrap();
    let restored = AccountIdentity::from_seed(APP, &seed).unwrap();
    assert_eq!(root.account_id(), restored.account_id());
    assert_eq!(root.public_key(), restored.public_key());
    assert_ne!(
        root.account_id(),
        AccountIdentity::from_seed("another.application", &seed)
            .unwrap()
            .account_id()
    );
    let one = DeviceIdentity::generate().unwrap();
    let two = DeviceIdentity::generate().unwrap();
    assert_ne!(one.authorization(), two.authorization());
    assert_ne!(root.public_key(), one.authorization().public_key);
    let statement = root
        .statement(DEPLOYMENT, None, vec![one.authorization()])
        .unwrap();
    statement.verify(APP, &DEPLOYMENT).unwrap();
    let recovered = restored
        .statement(DEPLOYMENT, Some(&statement), vec![two.authorization()])
        .unwrap();
    recovered.follows(&statement).unwrap();
    assert!(recovered.device(&one.authorization().id()).is_none());
    assert!(one
        .request(&recovered, "POST", "/v2/profile", b"{}", 1000)
        .is_err());
    assert!(two
        .request(&recovered, "POST", "/v2/profile", b"{}", 1000)
        .is_ok());
}

#[test]
fn signed_requests_bind_every_field_and_require_current_device_authority() {
    let root = AccountIdentity::from_seed(APP, &[8; 64]).unwrap();
    let device = DeviceIdentity::generate().unwrap();
    let statement = root
        .statement(DEPLOYMENT, None, vec![device.authorization()])
        .unwrap();
    let proof = device
        .request(
            &statement,
            "POST",
            "/v2/profile?format=1",
            b"private body",
            1000,
        )
        .unwrap();
    proof
        .verify(
            &statement,
            "POST",
            "/v2/profile?format=1",
            b"private body",
            1000,
        )
        .unwrap();
    for (method, path, body, now) in [
        (
            "DELETE",
            "/v2/profile?format=1",
            b"private body".as_slice(),
            1000,
        ),
        (
            "POST",
            "/v2/profile?format=2",
            b"private body".as_slice(),
            1000,
        ),
        (
            "POST",
            "/v2/profile?format=1",
            b"different body".as_slice(),
            1000,
        ),
        (
            "POST",
            "/v2/profile?format=1",
            b"private body".as_slice(),
            1301,
        ),
    ] {
        assert!(proof.verify(&statement, method, path, body, now).is_err());
    }
    let revoked = root
        .statement(DEPLOYMENT, Some(&statement), vec![])
        .unwrap();
    assert!(proof
        .verify(
            &revoked,
            "POST",
            "/v2/profile?format=1",
            b"private body",
            1000
        )
        .is_err());
    let decoded = RequestProof::decode(proof.encode().unwrap().as_bytes()).unwrap();
    decoded
        .verify(
            &statement,
            "POST",
            "/v2/profile?format=1",
            b"private body",
            1000,
        )
        .unwrap();
    assert_ne!(
        proof.nonce,
        device
            .request(
                &statement,
                "POST",
                "/v2/profile?format=1",
                b"private body",
                1000
            )
            .unwrap()
            .nonce
    );
}

#[test]
fn statements_reject_forks_downgrades_domain_swaps_duplicates_and_corruption() {
    let root = AccountIdentity::from_seed(APP, &[9; 64]).unwrap();
    let device = DeviceIdentity::generate().unwrap();
    let one = root
        .statement(DEPLOYMENT, None, vec![device.authorization()])
        .unwrap();
    let two = root.statement(DEPLOYMENT, Some(&one), vec![]).unwrap();
    let fork = root
        .statement(DEPLOYMENT, Some(&one), vec![device.authorization()])
        .unwrap();
    assert!(two.follows(&fork).is_err());
    assert!(one.follows(&two).is_err());
    assert!(one.verify(APP, &[18; 32]).is_err());
    assert!(one.verify("another.application", &DEPLOYMENT).is_err());
    assert!(root
        .statement(
            DEPLOYMENT,
            None,
            vec![device.authorization(), device.authorization()]
        )
        .is_err());
    let mut damaged = one.clone();
    damaged.revision += 1;
    assert!(damaged.verify(APP, &DEPLOYMENT).is_err());
    let encoded = one.encode().unwrap();
    let decoded = AccountStatement::decode(&encoded).unwrap();
    decoded.verify(APP, &DEPLOYMENT).unwrap();
    assert_eq!(decoded.digest().unwrap(), one.digest().unwrap());
    assert!(AccountStatement::decode(&vec![0; MAX_STATEMENT_BYTES + 1]).is_err());
    let mut json: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    json["owner_private_key"] = serde_json::json!("not permitted");
    assert!(AccountStatement::decode(&serde_json::to_vec(&json).unwrap()).is_err());
}

#[test]
fn protected_device_import_and_group_binding_cannot_substitute_credentials() {
    let root = AccountIdentity::from_seed(APP, &[10; 64]).unwrap();
    let device = DeviceIdentity::generate().unwrap();
    let bytes = device.protected_bytes();
    let restored = DeviceIdentity::from_protected_bytes(&bytes).unwrap();
    assert_eq!(device.authorization(), restored.authorization());
    let mut corrupt = bytes;
    corrupt[3] ^= 1;
    assert!(DeviceIdentity::from_protected_bytes(&corrupt).is_err());
    let statement = root
        .statement(DEPLOYMENT, None, vec![device.authorization()])
        .unwrap();
    let binding = device
        .bind_group(&statement, [4; 32], [5; 32], b"verified enrollment offer")
        .unwrap();
    binding
        .verify(&statement, &[4; 32], &[5; 32], b"verified enrollment offer")
        .unwrap();
    assert!(binding
        .verify(&statement, &[6; 32], &[5; 32], b"verified enrollment offer")
        .is_err());
    assert!(binding
        .verify(&statement, &[4; 32], &[6; 32], b"verified enrollment offer")
        .is_err());
    assert!(binding
        .verify(&statement, &[4; 32], &[5; 32], b"substituted offer")
        .is_err());
}
