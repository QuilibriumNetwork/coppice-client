//! A bounded mobile attachment is prepared offline. Its private message and every
//! immutable upload commit together before the host receives the message bytes.
use crate::{
    storage::{companion_location, Lease, SharedKeys},
    wire::{Bytes, Identifier},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use coppice_client::{
    records::{Change, Records},
    ContentJobs, DeliveryConfig, Driver, Error, Id, KeyStore, KeyStoreWitness, MembershipService,
    MemoryStore, MessageContent, Outbound, Result, SqliteStore, Store, Transport,
    ATTACHMENT_CHUNK_BYTES,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};
use std::path::Path;
use zeroize::Zeroizing;

const MAX_BYTES: usize = 2 * 1024 * 1024;
type Database<K> = SqliteStore<KeyStoreWitness<SharedKeys<K>>>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachmentInput {
    name: String,
    media_type: String,
    data: String,
}
impl Drop for AttachmentInput {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.data.zeroize();
        self.name.zeroize();
        self.media_type.zeroize();
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Prepared {
    reference: String,
    input: Identifier,
    objects: usize,
}
impl Prepared {
    fn decode(value: &[u8]) -> Result<Self> {
        let saved: Self = serde_json::from_slice(value).map_err(|_| Error::State)?;
        if !(2..=MAX_BYTES.div_ceil(ATTACHMENT_CHUNK_BYTES) + 1).contains(&saved.objects) {
            return Err(Error::State);
        }
        Ok(saved)
    }
}
pub struct Attachments<K: KeyStore> {
    records: Records<Database<K>>,
    _lease: Lease,
}
impl<K: KeyStore> Attachments<K> {
    pub fn open(path: &Path, namespace: &str, scope: Id, keys: SharedKeys<K>) -> Result<Self> {
        Self::open_named(path, namespace, "attachments", scope, keys)
    }

    pub fn open_named(
        path: &Path,
        namespace: &str,
        suffix: &str,
        scope: Id,
        keys: SharedKeys<K>,
    ) -> Result<Self> {
        let (path, namespace) = companion_location(path, namespace, suffix)?;
        let lease = Lease::acquire(&path)?;
        let store = SqliteStore::open_with_key_store(path, keys, &namespace)?;
        let records = if store.load()?.is_some() {
            Records::open(store, scope)?
        } else {
            Records::create(store, scope)?
        };
        Ok(Self {
            records,
            _lease: lease,
        })
    }

    fn key(sequence: u64, reference: &str) -> Result<String> {
        if sequence == 0 || reference.is_empty() || reference.len() > 128 {
            return Err(Error::Malformed);
        }
        Ok(format!(
            "{sequence:016x}.{}",
            hex::encode(Sha3_256::digest(reference.as_bytes()))
        ))
    }

    pub fn stage(
        &mut self,
        config: DeliveryConfig,
        sequence: u64,
        reference: &str,
        body: &[u8],
        file: &AttachmentInput,
    ) -> Result<Value> {
        let key = Self::key(sequence, reference)?;
        if file.data.len() > MAX_BYTES.div_ceil(3) * 4
            || file.name.len() > 1024
            || file.media_type.len() > 256
        {
            return Err(Error::Limit);
        }
        let data = Zeroizing::new(STANDARD.decode(&file.data).map_err(|_| Error::Malformed)?);
        if data.is_empty() || data.len() > MAX_BYTES {
            return Err(Error::Limit);
        }
        let mut hash = Sha3_256::new();
        for part in [
            body,
            file.name.as_bytes(),
            file.media_type.as_bytes(),
            &data,
        ] {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part);
        }
        let input = Identifier(hash.finalize().into());
        let header = format!("m.{key}");
        let page = self
            .records
            .scan(&format!("m.{sequence:016x}."), None, None, 1)?;
        let revision = page.revision;
        if let Some(prior) = page.records.first() {
            let saved = Prepared::decode(&prior.value)?;
            if prior.key != header || saved.reference != reference || saved.input != input {
                return Err(Error::Conflict);
            }
            return Ok(json!({"bytes":self.body(&key)?}));
        }
        let mut jobs = ContentJobs::create(MemoryStore::default(), config)?;
        let job = jobs.prepare_attachment(data.len() as u64, &file.name, &file.media_type)?;
        let mut changes = Vec::new();
        // The in-memory job advances when its exact outbound has been copied
        // into the pending atomic batch. No network acknowledgment is implied.
        for chunk in data.chunks(ATTACHMENT_CHUNK_BYTES) {
            let out = jobs.write_attachment_chunk(job, chunk)?;
            changes.push(Change {
                key: format!("p.{key}.{}", changes.len()),
                value: Some(Zeroizing::new(out.to_bytes())),
            });
            jobs.acknowledge(out.id)?;
        }
        let manifest = jobs.finish_attachment(job)?.ok_or(Error::State)?;
        changes.push(Change {
            key: format!("p.{key}.{}", changes.len()),
            value: Some(Zeroizing::new(manifest.to_bytes())),
        });
        jobs.acknowledge(manifest.id)?;
        let message = MessageContent::new(body, &[jobs.attachment(job)?])?.to_message_bytes();
        if message.len() > 1024 * 1024 {
            return Err(Error::Limit);
        }
        let saved = Prepared {
            reference: reference.to_owned(),
            input,
            objects: changes.len(),
        };
        changes.push(Change {
            key: header,
            value: Some(Zeroizing::new(
                serde_json::to_vec(&saved).map_err(|_| Error::State)?,
            )),
        });
        let message = Bytes(message);
        changes.push(Change {
            key: format!("b.{key}"),
            value: Some(message.0.clone()),
        });
        self.records.apply(revision, changes)?;
        Ok(json!({"bytes":message}))
    }

    pub fn staged(&self, sequence: u64) -> Result<Value> {
        let page = self
            .records
            .scan(&format!("m.{sequence:016x}."), None, None, 1)?;
        let Some(header) = page.records.first() else {
            return Ok(Value::Null);
        };
        let saved = Prepared::decode(&header.value)?;
        let key = Self::key(sequence, &saved.reference)?;
        if header.key != format!("m.{key}") {
            return Err(Error::State);
        }
        Ok(json!({"reference":saved.reference,"bytes":self.body(&key)?}))
    }

    pub fn publish(
        &self,
        transport: &mut impl Transport,
        sequence: u64,
        reference: &str,
        message: &[u8],
    ) -> Result<()> {
        let (key, count) = self.prepared(sequence, reference, message)?;
        // A retry sends the same ciphertext IDs, including after a lost acknowledgment.
        for index in 0..count {
            transport.put(&self.object(&key, index)?)?;
        }
        Ok(())
    }

    fn prepared(&self, sequence: u64, reference: &str, message: &[u8]) -> Result<(String, usize)> {
        let key = Self::key(sequence, reference)?;
        let (_, header) = self.records.read(&format!("m.{key}"))?;
        let saved = Prepared::decode(&header.ok_or(Error::State)?)?;
        if saved.reference != reference || self.body(&key)?.0.as_slice() != message {
            return Err(Error::Conflict);
        }
        Ok((key, saved.objects))
    }

    fn body(&self, key: &str) -> Result<Bytes> {
        let (_, value) = self.records.read(&format!("b.{key}"))?;
        Ok(Bytes(value.ok_or(Error::State)?))
    }

    fn object(&self, key: &str, index: usize) -> Result<Outbound> {
        let (_, bytes) = self.records.read(&format!("p.{key}.{index}"))?;
        Outbound::from_bytes(&bytes.ok_or(Error::State)?)
    }

    pub fn read_staged(
        &self,
        config: DeliveryConfig,
        sequence: u64,
        reference: &str,
        message: &[u8],
    ) -> Result<Value> {
        let (key, count) = self.prepared(sequence, reference, message)?;
        let mut position = 0;
        download(config, message, 0, MAX_BYTES, |jobs, job| {
            if position == 0 {
                jobs.receive_attachment(job, &self.object(&key, count - 1)?.bytes)?;
            }
            if position >= count - 1 {
                return Err(Error::State);
            }
            let chunk = jobs
                .receive_attachment(job, &self.object(&key, position)?.bytes)?
                .ok_or(Error::State)?;
            position += 1;
            Ok(chunk)
        })
    }

    pub fn retire(&mut self, through: u64) -> Result<()> {
        loop {
            let page = self.records.scan("m.", None, None, 1)?;
            let Some(header) = page.records.first() else {
                return Ok(());
            };
            let key = header.key.strip_prefix("m.").ok_or(Error::State)?;
            let sequence = u64::from_str_radix(key.split_once('.').ok_or(Error::State)?.0, 16)
                .map_err(|_| Error::State)?;
            if sequence > through {
                return Ok(());
            }
            let saved = Prepared::decode(&header.value)?;
            let mut changes: Vec<_> = (0..saved.objects)
                .map(|i| Change {
                    key: format!("p.{key}.{i}"),
                    value: None,
                })
                .collect();
            changes.push(Change {
                key: format!("b.{key}"),
                value: None,
            });
            changes.push(Change {
                key: header.key.clone(),
                value: None,
            });
            self.records.apply(page.revision, changes)?;
        }
    }
}

/// Reads only complete, authenticated content. Nothing is written to an
/// application-visible sink until the manifest and the final digest verify.
pub fn read<S: Store, T: Transport, A: MembershipService>(
    driver: &mut Driver<S, T, A>,
    bytes: &[u8],
    index: usize,
    max_bytes: usize,
) -> Result<Value> {
    download(
        driver.client().delivery_config()?,
        bytes,
        index,
        max_bytes,
        |jobs, job| {
            driver
                .read_attachment_chunk(jobs, job)?
                .0
                .ok_or(Error::State)
        },
    )
}

fn download(
    config: DeliveryConfig,
    bytes: &[u8],
    index: usize,
    max_bytes: usize,
    mut next: impl FnMut(
        &mut ContentJobs<MemoryStore>,
        coppice_client::AttachmentJob,
    ) -> Result<coppice_client::AttachmentChunk>,
) -> Result<Value> {
    if max_bytes == 0 || max_bytes > MAX_BYTES {
        return Err(Error::Limit);
    }
    let content = MessageContent::from_message_bytes(bytes)?;
    let attachment = content.attachments().get(index).ok_or(Error::Malformed)?;
    if attachment.length() == 0 || attachment.length() > max_bytes as u64 {
        return Err(Error::Limit);
    }
    let mut jobs = ContentJobs::create(MemoryStore::default(), config)?;
    let job = jobs.prepare_download(attachment)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(attachment.length() as usize));
    while !jobs.download_complete(job)? {
        let chunk = next(&mut jobs, job)?;
        if chunk.index as usize * ATTACHMENT_CHUNK_BYTES != bytes.len()
            || bytes.len() + chunk.bytes.len() > attachment.length() as usize
        {
            return Err(Error::State);
        }
        bytes.extend_from_slice(&chunk.bytes);
        jobs.acknowledge_chunk(job, chunk.index)?;
    }
    let metadata = jobs.metadata(job)?;
    if bytes.len() as u64 != metadata.length {
        return Err(Error::State);
    }
    Ok(
        json!({"data":STANDARD.encode(&*bytes),"name":metadata.name,"media_type":metadata.media_type}),
    )
}
