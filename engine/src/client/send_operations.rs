//! Application send identities committed with the immutable outbox, not with UI callbacks.
use super::*;
use std::collections::BTreeMap as Entries;

const EXTENSION: u8 = 4;
const MAX_OPERATIONS: usize = 4096;

#[derive(Clone)]
struct Entry {
    digest: Id,
    message: Option<Id>,
    abandoned: bool,
}
impl Wire for Entry {
    fn put(&self, out: &mut Vec<u8>) {
        self.digest.put(out);
        self.message.put(out);
        u8::from(self.abandoned).put(out);
    }
    fn get(reader: &mut crate::codec::Reader<'_>) -> Result<Self> {
        let digest = Id::get(reader)?;
        let message = Option::<Id>::get(reader)?;
        let abandoned = match u8::get(reader)? {
            0 => false,
            1 => true,
            _ => return Err(Error::Malformed),
        };
        Ok(Self {
            digest,
            message,
            abandoned,
        })
    }
}

#[derive(Default)]
struct Journal {
    retired: u64,
    entries: Entries<u64, Entry>,
}
crate::codec::wire_struct!(Journal { retired, entries });

/// Recoverable outcome of preparing one application send. It is not a delivery receipt.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SendOperation {
    /// Positive application sequence, unique within this device/group. Never reuse it.
    pub sequence: u64,
    /// The immutable message ID, or None if preparation was interrupted before commitment.
    pub message_id: Option<Id>,
    /// True if the host permanently abandoned an intent before ciphertext commitment.
    pub abandoned: bool,
    /// True until preparation/upload completes, unless the intent was abandoned.
    pub upload_pending: bool,
}
impl std::fmt::Debug for SendOperation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SendOperation([redacted])")
    }
}
impl State {
    fn send_journal(&self) -> Result<Journal> {
        let journal = match self.extensions.get(&EXTENSION) {
            Some(value) => Journal::decode(&value.0)?,
            None => Journal::default(),
        };
        if journal.entries.len() > MAX_OPERATIONS
            || journal
                .entries
                .keys()
                .any(|id| *id == 0 || *id <= journal.retired)
            || journal
                .entries
                .values()
                .any(|entry| entry.abandoned && entry.message.is_some())
        {
            return Err(Error::State);
        }
        Ok(journal)
    }
    fn save_send_journal(&mut self, journal: Journal) {
        self.extensions.insert(EXTENSION, Secret(journal.encode()));
    }
    pub(super) fn finish_send_operation(&mut self, sequence: u64, message: Id) -> Result<()> {
        let mut journal = self.send_journal()?;
        let entry = journal.entries.get_mut(&sequence).ok_or(Error::State)?;
        if entry.message.is_some() || entry.abandoned {
            return Err(Error::Conflict);
        }
        entry.message = Some(message);
        self.save_send_journal(journal);
        Ok(())
    }
}
impl<S: Store> Client<S> {
    /// Recover an operation without sending or changing counters. Retired IDs return Replay.
    pub fn send_operation(&self, sequence: u64) -> Result<Option<SendOperation>> {
        self.read_send_operation(sequence, None)
    }
    /// Recover only an operation whose committed intent matches these exact draft bytes.
    /// This does not reserve an intent, prepare ciphertext, upload or advance counters.
    /// A different body conflicts even when preparation stopped before commitment.
    pub fn send_operation_for(
        &self,
        sequence: u64,
        plaintext: &[u8],
    ) -> Result<Option<SendOperation>> {
        self.read_send_operation(sequence, Some(plaintext))
    }
    fn read_send_operation(
        &self,
        sequence: u64,
        plaintext: Option<&[u8]>,
    ) -> Result<Option<SendOperation>> {
        let (_, state) = self.load()?;
        if plaintext.is_some_and(|bytes| bytes.len() > state.config.limits.message_bytes) {
            return Err(Error::Limit);
        }
        let journal = state.send_journal()?;
        if sequence == 0 || sequence <= journal.retired {
            return Err(Error::Replay);
        }
        let Some(entry) = journal.entries.get(&sequence) else {
            return Ok(None);
        };
        if plaintext.is_some_and(|bytes| {
            entry.digest != crypto::hash(b"application send operation/1", &[bytes])
        }) {
            return Err(Error::Conflict);
        }
        Ok(Some(SendOperation {
            sequence,
            message_id: entry.message,
            abandoned: entry.abandoned,
            upload_pending: !entry.abandoned
                && entry
                    .message
                    .is_none_or(|id| state.outbox.contains_key(&id)),
        }))
    }
    /// Reserve an application operation and prepare its message exactly once.
    ///
    /// Persist the positive sequence with the application draft before calling. Same sequence
    /// and bytes recovers the previous result, even after upload acknowledgement/restart.
    /// Different bytes are a conflict, including after a crash during counter reservation.
    /// No plaintext or draft is retained by this journal. Interrupted unused counters remain
    /// burned. Successful preparation atomically commits the operation ID and ciphertext.
    pub fn prepare_send(&mut self, sequence: u64, plaintext: &[u8]) -> Result<SendOperation> {
        self.prepare_send_in_era(sequence, plaintext, None)
    }
    pub(crate) fn prepare_send_in_era(
        &mut self,
        sequence: u64,
        plaintext: &[u8],
        authorized_era: Option<Id>,
    ) -> Result<SendOperation> {
        let (rev, mut state) = self.load()?;
        if authorized_era
            .is_some_and(|era| state.session.as_ref().map(|s| s.checkpoint.id()) != Some(era))
        {
            return Err(Error::Conflict);
        }
        if plaintext.len() > state.config.limits.message_bytes {
            return Err(Error::Limit);
        }
        let roots = if let Ok(content) = crate::MessageContent::from_message_bytes(plaintext) {
            content.check_group(state.config.group)?;
            content.retention()
        } else {
            Vec::new()
        };
        let digest = crypto::hash(b"application send operation/1", &[plaintext]);
        let mut journal = state.send_journal()?;
        if sequence == 0 || sequence <= journal.retired {
            return Err(Error::Replay);
        }
        if let Some(entry) = journal.entries.get(&sequence) {
            if entry.abandoned {
                return Err(Error::Replay);
            }
            if entry.digest != digest {
                return Err(Error::Conflict);
            }
            if entry.message.is_some() {
                return self.send_operation(sequence)?.ok_or(Error::State);
            }
        } else {
            if journal.entries.len() >= MAX_OPERATIONS {
                return Err(Error::Limit);
            }
            journal.entries.insert(
                sequence,
                Entry {
                    digest,
                    message: None,
                    abandoned: false,
                },
            );
            state.save_send_journal(journal);
            self.save(rev, &state)?;
        }
        self.encrypt_retained_operation_in_era(
            plaintext,
            Some(&roots),
            Some(sequence),
            authorized_era,
        )?;
        self.send_operation(sequence)?.ok_or(Error::State)
    }
    /// Permanently abandon an intent that has no committed ciphertext.
    ///
    /// This is safe after a failed preparation; reload handles an uncertain cancellation
    /// commit. It cannot cancel an already prepared message, even before upload. The sequence
    /// remains reserved and cannot be reused. Retrying abandonment is idempotent until retired.
    pub fn abandon_send(&mut self, sequence: u64) -> Result<()> {
        let (rev, mut state) = self.load()?;
        let mut journal = state.send_journal()?;
        if sequence == 0 || sequence <= journal.retired {
            return Err(Error::Replay);
        }
        let entry = journal.entries.get_mut(&sequence).ok_or(Error::State)?;
        if entry.message.is_some() {
            return Err(Error::Conflict);
        }
        if entry.abandoned {
            return Ok(());
        }
        entry.abandoned = true;
        state.save_send_journal(journal);
        self.save(rev, &state)
    }
    /// Retire completed application operations through this inclusive sequence.
    ///
    /// Call only after the application durably resolves every draft through this watermark.
    /// Pending operations prevent retirement; abandoned intents may be retired. The watermark
    /// may also cover sequences reserved and cancelled by the host before any SDK intent
    /// existed. Those unused sequences are permanently burned, never made available again.
    /// Dropping receipts never permits duplicate encryption. At most 4096 unretired
    /// operations may be retained. There is no automatic eviction, timeout or counter reset.
    pub fn retire_sends_through(&mut self, sequence: u64) -> Result<()> {
        let (rev, mut state) = self.load()?;
        let mut journal = state.send_journal()?;
        if sequence <= journal.retired {
            return Ok(());
        }
        if journal.entries.range(..=sequence).any(|(_, entry)| {
            !entry.abandoned
                && entry
                    .message
                    .is_none_or(|id| state.outbox.contains_key(&id))
        }) {
            return Err(Error::State);
        }
        journal.entries.retain(|id, _| *id > sequence);
        journal.retired = sequence;
        state.save_send_journal(journal);
        self.save(rev, &state)
    }
}
