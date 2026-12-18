//! Application-independent, seed-derived account identities and fresh device authorization.
//!
//! These keys authorize application identities only. They never derive Coppice member
//! keys, sender snapshots, owner logs, receiving inventory or rollback witnesses.
use crate::{Error, Id, Result};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};
use std::ffi::c_int;
use zeroize::Zeroizing;

/// Identity wire format version, independent of a host application's protocol number.
pub const VERSION: u32 = 1;
/// Maximum authorized devices in one signed account statement.
pub const MAX_DEVICES: usize = 64;
/// Maximum encoded account statement, checked before JSON parsing.
pub const MAX_STATEMENT_BYTES: usize = 256 * 1024;
/// Largest authenticated request body. Applications may impose a smaller limit.
pub const MAX_REQUEST_BYTES: usize = 8 * 1024 * 1024;

mod bootstrap;
pub use bootstrap::{BootstrapContext, BootstrapDeviceBinding};
mod document;
pub use document::DeviceDocument;
mod owner;
pub use owner::{OwnerAnchorContext, OwnerDeviceBinding};
pub mod introduction;
pub mod recovery;

unsafe extern "C" {
    fn coppice_falcon_seeded_keypair(pk: *mut u8, sk: *mut u8, seed: *const u8) -> c_int;
    fn coppice_falcon_keypair(pk: *mut u8, sk: *mut u8) -> c_int;
    fn coppice_falcon_sign(
        sig: *mut u8,
        len: *mut usize,
        msg: *const u8,
        msg_len: usize,
        sk: *const u8,
    ) -> c_int;
    fn coppice_falcon_verify(
        msg: *const u8,
        msg_len: usize,
        sig: *const u8,
        sig_len: usize,
        pk: *const u8,
    ) -> c_int;
}
fn init() -> Result<()> {
    coppice::initialize_crypto()
}
fn transcript(parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(Vec::new());
    bytes.extend_from_slice(&(parts.len() as u32).to_be_bytes());
    for part in parts {
        bytes.extend_from_slice(&(part.len() as u32).to_be_bytes());
        bytes.extend_from_slice(part);
    }
    bytes
}
fn hash(label: &[u8], parts: &[&[u8]]) -> Id {
    let mut h = Shake256::default();
    h.update(&transcript(&[
        b"Coppice account identity",
        &VERSION.to_be_bytes(),
        label,
    ]));
    h.update(&transcript(parts));
    let mut out = [0; 32];
    h.finalize_xof().read(&mut out);
    out
}
pub(crate) fn validate_domain(application: &str) -> Result<()> {
    domain(application)
}

/// Derive the canonical account identifier from an application domain and root Falcon public key
/// without requiring the account seed or private key.
pub fn account_id_from_public_key(application: &str, public_key: &[u8]) -> Result<Id> {
    domain(application)?;
    if public_key.len() != 897 || public_key[0] != 9 {
        return Err(Error::Malformed);
    }
    Ok(account_id(application, public_key))
}

fn domain(application: &str) -> Result<()> {
    if application.is_empty()
        || application.len() > 64
        || !application
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".-_".contains(&c))
    {
        Err(Error::Malformed)
    } else {
        Ok(())
    }
}
fn verify(public: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    init()?;
    if public.len() != 897 || public[0] != 9 || signature.len() != 666 {
        return Err(Error::Malformed);
    }
    // SAFETY: all buffers have the exact pinned public/signature sizes and are
    // readable for the supplied lengths; C retains no pointers.
    if unsafe {
        coppice_falcon_verify(
            message.as_ptr(),
            message.len(),
            signature.as_ptr(),
            signature.len(),
            public.as_ptr(),
        )
    } == 0
    {
        Ok(())
    } else {
        Err(Error::Unauthorized)
    }
}
struct Key {
    public: Vec<u8>,
    private: Zeroizing<Vec<u8>>,
}
impl Key {
    fn new(seed: Option<&[u8; 48]>) -> Result<Self> {
        init()?;
        let mut key = Self {
            public: vec![0; 897],
            private: Zeroizing::new(vec![0; 1281]),
        };
        // SAFETY: disjoint writable buffers have exact pinned sizes. A supplied
        // seed is exactly 48 readable bytes. All temporary secret buffers are erased.
        let status = unsafe {
            if let Some(seed) = seed {
                coppice_falcon_seeded_keypair(
                    key.public.as_mut_ptr(),
                    key.private.as_mut_ptr(),
                    seed.as_ptr(),
                )
            } else {
                coppice_falcon_keypair(key.public.as_mut_ptr(), key.private.as_mut_ptr())
            }
        };
        if status != 0 {
            return Err(Error::Crypto);
        }
        Ok(key)
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let mut signature = vec![0; 666];
        let mut len = signature.len();
        // SAFETY: the key was generated or validated on import; output capacity
        // and key size match the pinned C ABI. Signing uses fresh OS randomness.
        let status = unsafe {
            coppice_falcon_sign(
                signature.as_mut_ptr(),
                &mut len,
                message.as_ptr(),
                message.len(),
                self.private.as_ptr(),
            )
        };
        if status != 0 || len != 666 {
            return Err(Error::Crypto);
        }
        Ok(signature)
    }
}
/// Stable application account root, recreated from the user's recovery seed.
/// It deliberately has no serialization, Debug, or Clone implementation.
pub struct AccountIdentity {
    application: String,
    key: Key,
}
impl AccountIdentity {
    /// Permanent application identity domain used by this root.
    pub fn application(&self) -> &str {
        &self.application
    }
    /// Derive from a 64-byte BIP39 seed (NFKD mnemonic/passphrase PBKDF2 output).
    /// The application domain is a permanent part of the identity contract.
    pub fn from_seed(application: &str, seed: &[u8; 64]) -> Result<Self> {
        domain(application)?;
        let mut shake = Shake256::default();
        shake.update(&transcript(&[
            b"Coppice account root seed",
            &VERSION.to_be_bytes(),
            application.as_bytes(),
            seed,
        ]));
        let mut derived = Zeroizing::new([0; 48]);
        shake.finalize_xof().read(derived.as_mut());
        Ok(Self {
            application: application.into(),
            key: Key::new(Some(&derived))?,
        })
    }
    /// Public account identifier, independent of device generation and deployment.
    pub fn account_id(&self) -> Id {
        account_id(&self.application, &self.key.public)
    }
    /// Public Falcon key; this is safe to publish with an account statement.
    pub fn public_key(&self) -> &[u8] {
        &self.key.public
    }
    /// Sign a complete device list, extending the previously verified statement.
    /// First enrollment is revision one with a zero previous digest.
    pub fn statement(
        &self,
        deployment: Id,
        previous: Option<&AccountStatement>,
        devices: Vec<AuthorizedDevice>,
    ) -> Result<AccountStatement> {
        let (revision, previous_hash) = if let Some(previous) = previous {
            previous.verify(&self.application, &deployment)?;
            if previous.account_id() != self.account_id() {
                return Err(Error::Unauthorized);
            }
            (
                previous.revision.checked_add(1).ok_or(Error::Limit)?,
                previous.digest()?,
            )
        } else {
            (1, [0; 32])
        };
        let mut statement = AccountStatement {
            version: VERSION,
            application: self.application.clone(),
            deployment,
            public_key: self.key.public.clone(),
            revision,
            previous: previous_hash,
            devices,
            signature: Vec::new(),
        };
        statement.validate()?;
        statement.signature = self.key.sign(&statement.signing_bytes()?)?;
        Ok(statement)
    }
}
/// A fresh, independently generated application-device signing key.
/// It does not contain or determine any Coppice group sender key.
pub struct DeviceIdentity(Key);
impl DeviceIdentity {
    /// Generate with OS entropy; never derive this key from a recovery phrase.
    pub fn generate() -> Result<Self> {
        Ok(Self(Key::new(None)?))
    }
    /// Public device credentials to include in the root-authorized statement.
    pub fn authorization(&self) -> AuthorizedDevice {
        AuthorizedDevice {
            public_key: self.0.public.clone(),
        }
    }
    /// Export only to device-local protected storage. Never include in sync or backups.
    pub fn protected_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new([self.0.public.as_slice(), self.0.private.as_slice()].concat())
    }
    /// Reopen protected device credentials, rejecting corrupt or mismatched keys.
    pub fn from_protected_bytes(bytes: &[u8]) -> Result<Self> {
        init()?;
        if bytes.len() != 2178 || bytes[0] != 9 || bytes[897] != 0x59 {
            return Err(Error::Malformed);
        }
        let key = Key {
            public: bytes[..897].to_vec(),
            private: Zeroizing::new(bytes[897..].to_vec()),
        };
        let check = b"Coppice account device protected-key validation v1";
        verify(&key.public, check, &key.sign(check)?)?;
        Ok(Self(key))
    }
    /// Sign exact method, URI and body bytes for an application API request.
    /// Generate a fresh proof when retrying an HTTP request. Message ciphertext retry
    /// identity is a separate `Driver::send_once` contract.
    pub fn request(
        &self,
        statement: &AccountStatement,
        method: &str,
        target: &str,
        body: &[u8],
        timestamp: u64,
    ) -> Result<RequestProof> {
        statement.verify(&statement.application, &statement.deployment)?;
        let device = self.authorization().id();
        if statement.device(&device).is_none() {
            return Err(Error::Unauthorized);
        }
        let mut nonce = [0; 32];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| Error::Crypto)?;
        let mut proof = RequestProof {
            version: VERSION,
            account: statement.account_id(),
            revision: statement.revision,
            device,
            nonce,
            timestamp,
            signature: Vec::new(),
        };
        proof.signature = self
            .0
            .sign(&proof.signing_bytes(statement, method, target, body)?)?;
        Ok(proof)
    }
    /// Sign a group-specific binding without disclosing a device private key.
    pub fn bind_group(
        &self,
        statement: &AccountStatement,
        group: Id,
        member: Id,
        join_request: &[u8],
    ) -> Result<GroupDeviceBinding> {
        if join_request.is_empty() || join_request.len() > MAX_STATEMENT_BYTES {
            return Err(Error::Limit);
        }
        statement.verify(&statement.application, &statement.deployment)?;
        let device = self.authorization().id();
        if statement.device(&device).is_none() {
            return Err(Error::Unauthorized);
        }
        let mut binding = GroupDeviceBinding {
            account: statement.account_id(),
            revision: statement.revision,
            device,
            group,
            member,
            join_hash: hash(b"join request", &[join_request]),
            signature: Vec::new(),
        };
        binding.signature = self.0.sign(&binding.signing_bytes(statement))?;
        Ok(binding)
    }
}
/// Public application-device authorization, covered by an account root signature.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AuthorizedDevice {
    /// Exact padded-Falcon-512 public key encoding.
    #[serde(with = "hex_bytes")]
    pub public_key: Vec<u8>,
}
impl AuthorizedDevice {
    /// Stable identifier of this independently generated application device.
    pub fn id(&self) -> Id {
        hash(b"application device", &[&self.public_key])
    }
}
/// Complete signed account-device authorization state. Revocation removes a device
/// from the next statement. Peers pin the last verified revision/digest independently.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountStatement {
    /// Identity format version.
    pub version: u32,
    /// Application identity domain.
    pub application: String,
    /// Single-cutover deployment identifier.
    #[serde(with = "hex_id")]
    pub deployment: Id,
    /// Seed-derived account public key.
    #[serde(with = "hex_bytes")]
    pub public_key: Vec<u8>,
    /// Strictly increasing account statement revision.
    pub revision: u64,
    /// Digest of the immediately previous statement; zero only at revision one.
    #[serde(with = "hex_id")]
    pub previous: Id,
    /// Complete currently authorized device list. Empty revokes every device.
    pub devices: Vec<AuthorizedDevice>,
    /// Root signature of canonical fields, excluding this signature.
    #[serde(with = "hex_bytes")]
    pub signature: Vec<u8>,
}
fn account_id(application: &str, key: &[u8]) -> Id {
    hash(b"account", &[application.as_bytes(), key])
}
impl AccountStatement {
    /// Identifier of the seed-derived account root.
    pub fn account_id(&self) -> Id {
        account_id(&self.application, &self.public_key)
    }
    fn validate(&self) -> Result<()> {
        domain(&self.application)?;
        if self.version != VERSION
            || self.deployment == [0; 32]
            || self.revision == 0
            || (self.revision == 1) != (self.previous == [0; 32])
            || self.public_key.len() != 897
            || self.public_key[0] != 9
            || self.devices.len() > MAX_DEVICES
        {
            return Err(Error::Malformed);
        }
        let mut seen = std::collections::BTreeSet::new();
        for device in &self.devices {
            if device.public_key.len() != 897
                || device.public_key[0] != 9
                || device.public_key == self.public_key
                || !seen.insert(device.id())
            {
                return Err(Error::Malformed);
            }
        }
        Ok(())
    }
    fn signing_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.validate()?;
        let mut bytes = transcript(&[
            b"Coppice account statement",
            &self.version.to_be_bytes(),
            self.application.as_bytes(),
            &self.deployment,
            &self.public_key,
            &self.revision.to_be_bytes(),
            &self.previous,
            &(self.devices.len() as u32).to_be_bytes(),
        ]);
        for device in &self.devices {
            bytes.extend_from_slice(&device.public_key);
        }
        Ok(bytes)
    }
    /// Validate the root signature against independently expected domain/deployment.
    pub fn verify(&self, application: &str, deployment: &Id) -> Result<()> {
        if self.application != application || &self.deployment != deployment {
            return Err(Error::Unauthorized);
        }
        verify(&self.public_key, &self.signing_bytes()?, &self.signature)
    }
    /// Stable statement digest, independent of randomized signature encoding.
    pub fn digest(&self) -> Result<Id> {
        Ok(hash(b"statement", &[&self.signing_bytes()?]))
    }
    /// Check a direct successor; skips, rollback and signed forks are rejected.
    pub fn follows(&self, prior: &Self) -> Result<()> {
        prior.verify(&prior.application, &prior.deployment)?;
        self.verify(&prior.application, &prior.deployment)?;
        if self.account_id() != prior.account_id()
            || Some(self.revision) != prior.revision.checked_add(1)
            || self.previous != prior.digest()?
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    /// Find a currently authorized application device.
    pub fn device(&self, id: &Id) -> Option<&AuthorizedDevice> {
        self.devices.iter().find(|d| &d.id() == id)
    }
    /// Bounded JSON decoding; signature verification remains explicit.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_STATEMENT_BYTES {
            return Err(Error::Limit);
        }
        let value: Self = serde_json::from_slice(bytes).map_err(|_| Error::Malformed)?;
        value.validate()?;
        Ok(value)
    }
    /// Public statement encoding for discovery or authenticated private bootstrap.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        serde_json::to_vec(self).map_err(|_| Error::Malformed)
    }
}
/// Proof for one exact application HTTP request. A verifier must additionally consume
/// its nonce durably and require the latest stored account statement.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestProof {
    /// Identity wire version.
    pub version: u32,
    /// Account identifier.
    #[serde(with = "hex_id")]
    pub account: Id,
    /// Required current root-statement revision.
    pub revision: u64,
    /// Authorized application-device identifier.
    #[serde(with = "hex_id")]
    pub device: Id,
    /// Random one-use server replay key.
    #[serde(with = "hex_id")]
    pub nonce: Id,
    /// Unix seconds, allowing at most five minutes of clock skew.
    pub timestamp: u64,
    /// Device signature over the complete canonical request context.
    #[serde(with = "hex_bytes")]
    pub signature: Vec<u8>,
}
impl RequestProof {
    fn signing_bytes(
        &self,
        statement: &AccountStatement,
        method: &str,
        target: &str,
        body: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        if self.version != VERSION
            || self.account != statement.account_id()
            || self.revision != statement.revision
            || self.nonce == [0; 32]
            || method.is_empty()
            || method.len() > 16
            || !method.bytes().all(|b| b.is_ascii_uppercase())
            || !target.starts_with('/')
            || target.starts_with("//")
            || target.len() > 4096
            || !target.bytes().all(|b| (0x21..=0x7e).contains(&b))
            || target.contains('#')
            || body.len() > MAX_REQUEST_BYTES
        {
            return Err(Error::Malformed);
        }
        Ok(transcript(&[
            b"Coppice application request",
            &VERSION.to_be_bytes(),
            statement.application.as_bytes(),
            &statement.deployment,
            &self.account,
            &self.revision.to_be_bytes(),
            &self.device,
            &self.nonce,
            &self.timestamp.to_be_bytes(),
            method.as_bytes(),
            target.as_bytes(),
            &hash(b"HTTP body", &[body]),
        ]))
    }
    /// Check signature and freshness. This alone does not perform replay consumption.
    pub fn verify(
        &self,
        statement: &AccountStatement,
        method: &str,
        target: &str,
        body: &[u8],
        now: u64,
    ) -> Result<()> {
        statement.verify(&statement.application, &statement.deployment)?;
        if now.abs_diff(self.timestamp) > 300 {
            return Err(Error::Unauthorized);
        }
        let device = statement.device(&self.device).ok_or(Error::Unauthorized)?;
        verify(
            &device.public_key,
            &self.signing_bytes(statement, method, target, body)?,
            &self.signature,
        )
    }
    /// Encode for the bounded `X-Quorum-Proof` application API header.
    pub fn encode(&self) -> Result<String> {
        serde_json::to_string(self).map_err(|_| Error::Malformed)
    }
    /// Parse a proof header without unbounded allocation.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 4096 {
            return Err(Error::Limit);
        }
        serde_json::from_slice(bytes).map_err(|_| Error::Malformed)
    }
}
/// Device-signed binding to a fresh Coppice group membership credential.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupDeviceBinding {
    /// Root account identifier.
    #[serde(with = "hex_id")]
    pub account: Id,
    /// Current account authorization revision.
    pub revision: u64,
    /// Signing application-device identifier.
    #[serde(with = "hex_id")]
    pub device: Id,
    /// Coppice group identifier.
    #[serde(with = "hex_id")]
    pub group: Id,
    /// Fresh Coppice member/device identifier.
    #[serde(with = "hex_id")]
    pub member: Id,
    /// Digest of the exact authenticated enrollment offer.
    #[serde(with = "hex_id")]
    pub join_hash: Id,
    /// Application-device signature, rooted in an account statement.
    #[serde(with = "hex_bytes")]
    pub signature: Vec<u8>,
}
impl GroupDeviceBinding {
    fn signing_bytes(&self, statement: &AccountStatement) -> Zeroizing<Vec<u8>> {
        transcript(&[
            b"Coppice account group device",
            &VERSION.to_be_bytes(),
            statement.application.as_bytes(),
            &statement.deployment,
            &self.account,
            &self.revision.to_be_bytes(),
            &self.device,
            &self.group,
            &self.member,
            &self.join_hash,
        ])
    }
    /// Verify the exact group/member/offer and the account's latest authorization.
    pub fn verify(
        &self,
        statement: &AccountStatement,
        group: &Id,
        member: &Id,
        join_request: &[u8],
    ) -> Result<()> {
        if join_request.is_empty() || join_request.len() > MAX_STATEMENT_BYTES {
            return Err(Error::Limit);
        }
        if self.join_hash != hash(b"join request", &[join_request]) {
            return Err(Error::Unauthorized);
        }
        self.verify_content_author(
            statement,
            &statement.application,
            &statement.deployment,
            group,
            member,
        )
    }

    /// Verify account attribution from a binding embedded in authenticated
    /// content. The caller must obtain the member from the same content's
    /// verified Coppice signature. This does not verify an enrollment offer or
    /// authorize any device, operation, or current membership.
    pub fn verify_content_author(
        &self,
        statement: &AccountStatement,
        application: &str,
        deployment: &Id,
        group: &Id,
        authenticated_sender: &Id,
    ) -> Result<()> {
        statement.verify(application, deployment)?;
        if self.account != statement.account_id()
            || self.revision == 0
            || self.revision > statement.revision
            || &self.group != group
            || &self.member != authenticated_sender
        {
            return Err(Error::Unauthorized);
        }
        let device = statement.device(&self.device).ok_or(Error::Unauthorized)?;
        verify(
            &device.public_key,
            &self.signing_bytes(statement),
            &self.signature,
        )
    }
}
mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        if s.len() > 4096
            || s.bytes()
                .any(|b| !b.is_ascii_digit() && !(b'a'..=b'f').contains(&b))
        {
            return Err(serde::de::Error::custom("noncanonical hex"));
        }
        hex::decode(s).map_err(serde::de::Error::custom)
    }
}
mod hex_id {
    use serde::{Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        super::hex_bytes::serialize(v, s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        super::hex_bytes::deserialize(d)?
            .try_into()
            .map_err(|_| serde::de::Error::custom("expected 32 bytes"))
    }
}
