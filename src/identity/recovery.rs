//! Seed-recoverable discovery of conversations. Each fixed-size encrypted entry
//! carries public identifiers for a fresh admission request, or a forgotten group.
use super::{hash, transcript, AccountIdentity};
use crate::{Error, Id, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use zeroize::Zeroizing;

const KEY_BYTES: usize = 897;
const CONTENT_BYTES: usize = 1 + 4 * 32 + KEY_BYTES;
/// Size of the public ciphertext, including the random nonce and authentication tag.
pub const SEALED_BYTES: usize = 24 + CONTENT_BYTES + 16;

/// Identify the exact sealed predecessor in a conditional update. Call `open`
/// to authenticate its contents before using a digest obtained from storage.
pub fn sealed_digest(sealed: &[u8]) -> Id {
    hash(b"conversation recovery ciphertext digest v1", &[sealed])
}

/// Public information previously verified by a group member. A restored client
/// must authenticate the owner and satisfy the group's current admission policy.
#[derive(Clone, PartialEq, Eq)]
pub struct ConversationLocator {
    /// Permanent group identifier.
    pub group: Id,
    /// Release-trusted server identity. Network addresses come from release configuration.
    pub server: Id,
    /// Account that originally attested the owner.
    pub owner_account: Id,
    /// Original padded Falcon group-owner verification key.
    pub owner_public_key: Vec<u8>,
    /// Other account in a fixed two-account DM, or None for a group.
    pub peer: Option<Id>,
}

/// Original, account-owned settings group and the device that can host admission.
#[derive(Clone, PartialEq, Eq)]
pub struct AccountSettingsLocator {
    /// Permanent ID of the settings group.
    pub group: Id,
    /// Release-pinned delivery server identity.
    pub server: Id,
    /// Original owner installation's authorized account device ID.
    pub owner_device: Id,
    /// Original padded Falcon verification key for the group owner.
    pub owner_public_key: Vec<u8>,
}

/// A forgotten conversation retains an encrypted tombstone across devices.
#[derive(Clone, PartialEq, Eq)]
pub enum Listing {
    /// Locator for a fresh admission request.
    Conversation(ConversationLocator),
    /// The account intentionally removed this group from its list.
    Forgotten(Id),
    /// The original settings group occupies one immutable account-scoped slot.
    AccountSettings(AccountSettingsLocator),
}
impl Listing {
    /// The group represented by the entry, including a forgotten conversation.
    pub fn group(&self) -> Id {
        match self {
            Self::Conversation(locator) => locator.group,
            Self::Forgotten(group) => *group,
            Self::AccountSettings(locator) => locator.group,
        }
    }
    fn encode(&self, account: &Id) -> Result<Zeroizing<Vec<u8>>> {
        let group = self.group();
        if group == [0; 32] {
            return Err(Error::Malformed);
        }
        let mut out = Zeroizing::new(vec![0; CONTENT_BYTES]);
        out[1..33].copy_from_slice(&group);
        if let Self::Conversation(locator) = self {
            if locator.server == [0; 32]
                || locator.owner_account == [0; 32]
                || locator.owner_public_key.len() != KEY_BYTES
                || locator.owner_public_key[0] != 9
                || locator.peer.is_some_and(|peer| {
                    peer == [0; 32]
                        || &peer == account
                        || (locator.owner_account != peer && &locator.owner_account != account)
                })
            {
                return Err(Error::Malformed);
            }
            out[0] = if locator.peer.is_some() { 2 } else { 1 };
            out[33..65].copy_from_slice(&locator.server);
            out[65..97].copy_from_slice(&locator.owner_account);
            if let Some(peer) = locator.peer {
                out[97..129].copy_from_slice(&peer);
            }
            out[129..].copy_from_slice(&locator.owner_public_key);
        } else if let Self::AccountSettings(locator) = self {
            if locator.server == [0; 32]
                || locator.owner_device == [0; 32]
                || locator.owner_public_key.len() != KEY_BYTES
                || locator.owner_public_key[0] != 9
            {
                return Err(Error::Malformed);
            }
            out[0] = 3;
            out[33..65].copy_from_slice(&locator.server);
            out[65..97].copy_from_slice(account);
            out[97..129].copy_from_slice(&locator.owner_device);
            out[129..].copy_from_slice(&locator.owner_public_key);
        }
        Ok(out)
    }
    fn decode(bytes: &[u8], account: &Id) -> Result<Self> {
        if bytes.len() != CONTENT_BYTES {
            return Err(Error::Malformed);
        }
        let group = bytes[1..33].try_into().map_err(|_| Error::Malformed)?;
        let entry = match bytes[0] {
            0 if bytes[33..].iter().all(|b| *b == 0) => Self::Forgotten(group),
            kind @ (1 | 2) => {
                let peer: Id = bytes[97..129].try_into().map_err(|_| Error::Malformed)?;
                if kind == 1 && peer != [0; 32] {
                    return Err(Error::Malformed);
                }
                Self::Conversation(ConversationLocator {
                    group,
                    server: bytes[33..65].try_into().map_err(|_| Error::Malformed)?,
                    owner_account: bytes[65..97].try_into().map_err(|_| Error::Malformed)?,
                    owner_public_key: bytes[129..].to_vec(),
                    peer: (kind == 2).then_some(peer),
                })
            }
            3 if bytes[65..97] == account[..] => Self::AccountSettings(AccountSettingsLocator {
                group,
                server: bytes[33..65].try_into().map_err(|_| Error::Malformed)?,
                owner_device: bytes[97..129].try_into().map_err(|_| Error::Malformed)?,
                owner_public_key: bytes[129..].to_vec(),
            }),
            _ => return Err(Error::Malformed),
        };
        entry.encode(account)?;
        Ok(entry)
    }
}

/// Independent key for discovery metadata. Its owner, ratchet and device
/// counterparts are created separately. This type exposes no key serialization.
pub struct RecoveryDirectory {
    key: Zeroizing<Id>,
    account: Id,
    deployment: Id,
}
impl RecoveryDirectory {
    /// Derive using the same normalized BIP39 seed as the account root. The
    /// application and deployment are supplied from the caller's trusted configuration.
    pub fn from_seed(application: &str, deployment: Id, seed: &[u8; 64]) -> Result<Self> {
        if deployment == [0; 32] {
            return Err(Error::Malformed);
        }
        let account = AccountIdentity::from_seed(application, seed)?.account_id();
        let key = Zeroizing::new(hash(
            b"conversation recovery directory key v1",
            &[application.as_bytes(), &deployment, &account, seed],
        ));
        Ok(Self {
            key,
            account,
            deployment,
        })
    }
    /// Account whose current device must authenticate to the private storage service.
    pub fn account(&self) -> Id {
        self.account
    }
    /// Stable, account-specific opaque name for this conversation in storage.
    pub fn slot(&self, group: &Id) -> Result<Id> {
        if *group == [0; 32] {
            return Err(Error::Malformed);
        }
        Ok(hash(
            b"conversation recovery slot v1",
            &[self.key.as_ref(), group],
        ))
    }
    /// Rendezvous for the account's original settings group before its ID is known.
    pub fn settings_slot(&self) -> Id {
        hash(b"account settings recovery slot v1", &[self.key.as_ref()])
    }
    /// The storage slot for this typed listing.
    pub fn listing_slot(&self, listing: &Listing) -> Result<Id> {
        match listing {
            Listing::AccountSettings(_) => Ok(self.settings_slot()),
            _ => self.slot(&listing.group()),
        }
    }
    fn cipher(&self, slot: &Id) -> XChaCha20Poly1305 {
        let key = Zeroizing::new(hash(
            b"conversation recovery encryption v1",
            &[self.key.as_ref(), slot],
        ));
        XChaCha20Poly1305::new((&*key).into())
    }
    fn context(&self, slot: &Id, revision: u64, previous: &Id) -> Result<Zeroizing<Vec<u8>>> {
        if *slot == [0; 32] || revision == 0 || (revision == 1) != (*previous == [0; 32]) {
            return Err(Error::Malformed);
        }
        Ok(transcript(&[
            b"Coppice conversation recovery entry v1",
            &self.account,
            &self.deployment,
            slot,
            &revision.to_be_bytes(),
            previous,
        ]))
    }
    /// Seal public locator fields or a tombstone. Persist these exact bytes for
    /// an uncertain upload. The predecessor is the digest of the previous sealed entry.
    pub fn seal(&self, listing: &Listing, revision: u64, previous: &Id) -> Result<Vec<u8>> {
        if revision != 1 && matches!(listing, Listing::AccountSettings(_)) {
            return Err(Error::Conflict);
        }
        let slot = self.listing_slot(listing)?;
        let aad = self.context(&slot, revision, previous)?;
        let content = listing.encode(&self.account)?;
        let mut nonce = [0; 24];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| Error::Crypto)?;
        let cipher = self.cipher(&slot);
        let sealed = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &content,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Crypto)?;
        Ok([nonce.as_slice(), &sealed].concat())
    }
    /// Authenticate and recover the public locator, verifying that its group maps
    /// to the expected opaque slot. A listing conveys no group membership.
    pub fn open(&self, slot: &Id, revision: u64, previous: &Id, sealed: &[u8]) -> Result<Listing> {
        if sealed.len() != SEALED_BYTES {
            return Err(Error::Malformed);
        }
        let aad = self.context(slot, revision, previous)?;
        let cipher = self.cipher(slot);
        let payload = Payload {
            msg: &sealed[24..],
            aad: &aad,
        };
        let content = Zeroizing::new(
            cipher
                .decrypt(XNonce::from_slice(&sealed[..24]), payload)
                .map_err(|_| Error::Unauthorized)?,
        );
        let entry = Listing::decode(&content, &self.account)?;
        if self.listing_slot(&entry)? != *slot
            || (revision != 1 && matches!(entry, Listing::AccountSettings(_)))
        {
            return Err(Error::Unauthorized);
        }
        Ok(entry)
    }
}
