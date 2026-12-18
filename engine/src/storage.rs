use crate::{Error, Id, Result};
use zeroize::Zeroizing;
/// Opaque sensitive protocol state. Never send snapshots to the delivery service.
/// The storage adapter must protect them as key material and securely retire old versions.
pub struct Snapshot {
    /// Monotonic transaction revision; protect it with an independent rollback witness.
    pub revision: u64,
    /// Secret state, reservations, replay markers, pending ciphertexts and immutable outbox.
    pub bytes: Zeroizing<Vec<u8>>,
}
/// Trusted local snapshot identity for an optional in-memory decoded-state cache.
/// It must change for any change in revision, authenticated state, or witness key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SnapshotStamp {
    pub(crate) revision: u64,
    commitment: Id,
}
impl SnapshotStamp {
    /// Construct from a verified local revision and its opaque state/witness commitment.
    /// Never use an unverified relay timestamp, offset, or claimed revision.
    pub fn new(revision: u64, commitment: Id) -> Self {
        Self {
            revision,
            commitment,
        }
    }
}
/// Authenticated application plaintext persisted atomically with either local
/// ciphertext commitment or consumption of its live decryption key on receipt.
/// Retaining plaintext is outside live forward secrecy. The historical type name
/// also covers local sends; use `sender` to determine the original author.
pub struct ReceivedMessage<'a> {
    /// Stable identifier for application deduplication (archive segment for imported history).
    pub id: Id,
    /// Original authenticated sender.
    pub sender: Id,
    /// Original authenticated era.
    pub era: Id,
    /// Verified original membership checkpoint sequence, if known.
    pub era_sequence: Option<u64>,
    /// Whether this row has an authenticated retained archive segment.
    pub retained: bool,
    /// True for a separately authorized historical archive import.
    pub historical: bool,
    /// Authenticated live ciphertext identifier for a linked historical row.
    pub original_id: Option<Id>,
    /// Verified application bytes. Do not send these to delivery infrastructure.
    pub plaintext: &'a [u8],
}
/// Owned application message used by the volatile demonstration store.
pub struct StoredMessage {
    /// Stable application deduplication identifier.
    pub id: Id,
    /// Authenticated original sender.
    pub sender: Id,
    /// Authenticated original era.
    pub era: Id,
    /// Verified original membership checkpoint sequence, absent on older stored rows.
    pub era_sequence: Option<u64>,
    /// Whether a retained segment was authenticated when this row was stored.
    pub retained: bool,
    /// Whether this was imported through an archive grant.
    pub historical: bool,
    /// Authenticated live ciphertext identifier for a linked historical row.
    pub original_id: Option<Id>,
    /// Application plaintext, outside live ratchet erasure guarantees.
    pub plaintext: Zeroizing<Vec<u8>>,
}
/// One ordered opaque snapshot section. Absence reuses the same section of the verified
/// preceding layout/revision; replacement bytes may contain keys and are zeroized on drop.
pub type SnapshotSection = Option<Zeroizing<Vec<u8>>>;
/// Atomic endpoint key and message persistence. Interpret only the supplied application
/// messages; protocol state is opaque.
///
/// `commit` must atomically persist messages, replace state/outbox, retire superseded secret
/// records, and advance an independent rollback witness before returning. A crash must expose
/// either complete transaction. `load` fails closed on witness disagreement. Serialize writers
/// or enforce compare-and-swap. Never restore or clone a sending identity from backups.
pub trait Store {
    /// Bracket one caller-level operation, such as one endpoint or records command. A store may
    /// reuse independently verified state within the operation, but must verify it again after
    /// the next `begin_operation`, so a witness that disappears or becomes unreadable (a locked
    /// device) fails the next operation. The defaults keep nothing.
    fn begin_operation(&self) {}
    /// End the operation started by `begin_operation`, dropping anything kept for it.
    fn end_operation(&self) {}
    /// Optional fast, independently verified identity of the current committed snapshot.
    /// Returning None disables decoded-state caching. An error invalidates every cached key.
    fn state_stamp(&self) -> Result<Option<SnapshotStamp>> {
        Ok(None)
    }
    /// Verified current section layout, if incremental sections are supported and installed.
    fn section_layout(&self) -> Result<Option<Id>> {
        Ok(None)
    }
    /// Atomically commit ordered opaque sections. Adapters without incremental support receive
    /// every section and use this concatenating fallback. Reuse requires an exact layout/revision.
    fn commit_sections(
        &mut self,
        expected: Option<u64>,
        revision: u64,
        _layout: Id,
        sections: Vec<SnapshotSection>,
        messages: &[ReceivedMessage<'_>],
    ) -> Result<()> {
        let mut bytes = Zeroizing::new(Vec::new());
        for section in sections {
            bytes.extend_from_slice(&section.ok_or(Error::State)?);
        }
        self.commit(expected, Snapshot { revision, bytes }, messages)
    }
    /// Load the latest complete protocol state after checking its rollback witness.
    fn load(&self) -> Result<Option<Snapshot>>;
    /// Commit only when the existing revision equals `expected` (`None` means uninitialized).
    /// Persist `messages` atomically with this state change, applying application deduplication.
    fn commit(
        &mut self,
        expected: Option<u64>,
        next: Snapshot,
        messages: &[ReceivedMessage<'_>],
    ) -> Result<()>;
    /// Permanently delete one locally retained application message `(id, historical)` without
    /// altering protocol snapshots, replay markers, ratchet state, or pagination cursor monotonicity.
    fn purge_message(&mut self, _id: Id, _historical: bool) -> Result<bool> {
        Err(Error::State)
    }
    /// Permanently delete locally retained application messages with cursor `<= through` without
    /// altering protocol snapshots, replay markers, ratchet state, or pagination cursor monotonicity.
    fn purge_messages_through(&mut self, _through: i64) -> Result<u64> {
        Err(Error::State)
    }
}
/// Volatile key and plaintext-message store for tests/examples. No disk durability or rollback
/// protection. Its application message copies are outside live cryptographic erasure guarantees.
#[derive(Default)]
pub struct MemoryStore {
    state: Option<Snapshot>,
    stamp: Option<SnapshotStamp>,
    messages: Vec<StoredMessage>,
}
impl MemoryStore {
    /// Read messages atomically recorded during successful send/receive transactions.
    pub fn messages(&self) -> &[StoredMessage] {
        &self.messages
    }
}
impl Store for MemoryStore {
    fn state_stamp(&self) -> Result<Option<SnapshotStamp>> {
        Ok(self.stamp)
    }
    fn load(&self) -> Result<Option<Snapshot>> {
        Ok(self.state.as_ref().map(|s| Snapshot {
            revision: s.revision,
            bytes: s.bytes.clone(),
        }))
    }
    fn commit(
        &mut self,
        expected: Option<u64>,
        next: Snapshot,
        messages: &[ReceivedMessage<'_>],
    ) -> Result<()> {
        if self.state.as_ref().map(|s| s.revision) != expected {
            return Err(Error::Storage("revision conflict".into()));
        }
        if next.revision != expected.unwrap_or(0).checked_add(1).ok_or(Error::Limit)? {
            return Err(Error::Storage("nonmonotonic revision".into()));
        }
        for message in messages {
            if !self
                .messages
                .iter()
                .any(|m| m.id == message.id && m.historical == message.historical)
            {
                self.messages.push(StoredMessage {
                    id: message.id,
                    sender: message.sender,
                    era: message.era,
                    era_sequence: message.era_sequence,
                    retained: message.retained,
                    historical: message.historical,
                    original_id: message.original_id,
                    plaintext: Zeroizing::new(message.plaintext.to_vec()),
                });
            }
        }
        self.stamp = Some(SnapshotStamp::new(
            next.revision,
            crate::crypto::hash(
                b"memory state stamp/1",
                &[&next.revision.to_be_bytes(), &next.bytes],
            ),
        ));
        self.state = Some(next);
        Ok(())
    }
    fn purge_message(&mut self, id: Id, historical: bool) -> Result<bool> {
        let before = self.messages.len();
        self.messages
            .retain(|m| !(m.id == id && m.historical == historical));
        Ok(self.messages.len() != before)
    }
    fn purge_messages_through(&mut self, through: i64) -> Result<u64> {
        if through <= 0 {
            return Err(Error::Limit);
        }
        let n = (through as usize).min(self.messages.len());
        self.messages.drain(..n);
        Ok(n as u64)
    }
}

#[cfg(feature = "sqlite")]
mod sqlite;
#[cfg(all(feature = "sqlite", target_arch = "wasm32"))]
pub(crate) use sqlite::host_file_size;
#[cfg(feature = "sqlite")]
pub(crate) use sqlite::try_lock_file;
#[cfg(feature = "sqlite")]
pub use sqlite::{FileWitness, SqliteStore};
pub(crate) mod keys;
#[cfg(all(
    feature = "apple-keychain",
    any(target_os = "macos", target_os = "ios")
))]
pub use keys::AppleKeychain;
#[cfg(feature = "os-keyring")]
pub use keys::DesktopKeyStore;
pub use keys::{
    KeyStore, KeyStoreValue, KeyStoreWitness, MemoryKeyStore, MemoryWitness, RollbackWitness,
    StoreAnchor,
};
