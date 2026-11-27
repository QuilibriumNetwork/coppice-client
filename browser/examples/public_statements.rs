//! Public test vectors signed by the native SDK for the WebAssembly interoperability test.
use coppice_client::identity::{AccountIdentity, DeviceIdentity};
use coppice_client::{
    Approval, ChildGroupScope, GroupConfig, GroupDocument, Limits, MemoryKeyStore, MemoryStore,
    OwnerGovernance,
};
use serde_json::json;

fn signed_group_vectors() -> (serde_json::Value, serde_json::Value) {
    let mut keys = MemoryKeyStore::default();
    let owner = |keys: &mut MemoryKeyStore, label: &str| {
        OwnerGovernance::create(
            MemoryStore::default(),
            keys,
            label,
            |_: Approval<'_>| Ok(()),
        )
        .unwrap()
    };
    let parent = owner(&mut keys, "browser-parent");
    let child = owner(&mut keys, "browser-child");
    let root = GroupConfig::new(parent.public_key(), Limits::default()).unwrap();
    let group = GroupConfig::new(child.public_key(), Limits::default()).unwrap();
    let scope = ChildGroupScope {
        parent: root.group_id(),
        child: group.group_id(),
        child_authority: child.public_key(),
        context: [91; 32],
    };
    let signature = parent.bind_child_group(&root, &scope).unwrap();
    let child = json!({"parent":hex::encode(scope.parent),"child":hex::encode(scope.child),"context":hex::encode(scope.context),
        "parentAuthority":hex::encode(parent.public_key()),"childAuthority":hex::encode(child.public_key()),"signature":hex::encode(signature)});
    let document = GroupDocument {
        group: root.group_id(),
        scope: [92; 32],
        digest: [93; 32],
        revision: u64::MAX,
    };
    let signature = parent.sign_group_document(&root, &document).unwrap();
    let document = json!({"group":hex::encode(document.group),"owner":hex::encode(parent.public_key()),
        "scope":hex::encode(document.scope),"digest":hex::encode(document.digest),
        "revision":document.revision.to_string(),"signature":hex::encode(signature)});
    (child, document)
}

fn main() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/fixtures/identity-v1.json")).unwrap();
    let seed: [u8; 64] = hex::decode(fixture["bip39_seed"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let application = fixture["application"].as_str().unwrap();
    let root = AccountIdentity::from_seed(application, &seed).unwrap();
    let deployment = [0x42; 32];
    let first_device = DeviceIdentity::generate().unwrap().authorization();
    let next_device = DeviceIdentity::generate().unwrap().authorization();
    let one = root
        .statement(deployment, None, vec![first_device.clone()])
        .unwrap();
    let two = root
        .statement(deployment, Some(&one), vec![first_device, next_device])
        .unwrap();
    let fork = root.statement(deployment, Some(&one), vec![]).unwrap();
    let three = root.statement(deployment, Some(&two), vec![]).unwrap();
    let alternate = AccountIdentity::from_seed(application, &[0x38; 64]).unwrap();
    let external = AccountIdentity::from_seed("example.chat", &seed).unwrap();
    let external_statement = external.statement(deployment, None, vec![]).unwrap();
    let full_roster = (0..coppice_client::identity::MAX_DEVICES)
        .map(|_| DeviceIdentity::generate().unwrap().authorization())
        .collect();
    let full = root.statement(deployment, None, full_roster).unwrap();
    let digests = [
        one.digest().unwrap(),
        two.digest().unwrap(),
        three.digest().unwrap(),
    ]
    .map(hex::encode);
    let (child_certificate, group_document) = signed_group_vectors();
    println!(
        "{}",
        json!({
            "application": application, "deployment": hex::encode(deployment),
            "publicKey": fixture["public_key"], "account": fixture["account_id"],
            "alternateKey": hex::encode(alternate.public_key()),
            "childCertificate": child_certificate,
            "groupDocument": group_document,
            "external": {"application":"example.chat","publicKey":hex::encode(external.public_key()),
                         "account":hex::encode(external.account_id()),"statement":external_statement},
            "digests": digests,
            "fullDigest": hex::encode(full.digest().unwrap()), "full": full,
            "one": one, "two": two, "fork": fork, "three": three,
        })
    );
}
