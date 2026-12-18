//! Recipient-bound setup, separate from membership and live endpoint state.
use crate::{
    storage::{validate_location, Lease},
    wire::{Bytes, Identifier, Reply},
};
use coppice_client::{
    BootstrapInvite, BootstrapRequest, Error, Id, KeyStore, KeyStoreValue, Result,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Open {
    version: u32,
    path: PathBuf,
    namespace: String,
    mode: Mode,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Mode {
    Create {
        group: Identifier,
        owner_public_key: Bytes,
        #[serde(default)]
        creation_id: Option<Identifier>,
    },
    ResumeCreate {
        creation_id: Identifier,
        group: Identifier,
        owner_public_key: Bytes,
    },
    Existing,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    version: u32,
    group: Identifier,
    owner_public_key: Bytes,
    recipient: Option<Identifier>,
    retired: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    creation_id: Option<Identifier>,
}
impl Metadata {
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let bytes = Zeroizing::new(serde_json::to_vec(self).map_err(|_| Error::State)?);
        if bytes.len() > 4096 {
            return Err(Error::Limit);
        }
        Ok(bytes)
    }
}
// BootstrapRequest::prepare is also a create operation. Reopening must NEVER
// recreate a missing recipient key, including a deletion between two reads.
struct ReadOnly<'a, K>(&'a K);
impl<K: KeyStore> KeyStore for ReadOnly<'_, K> {
    fn read(&self, name: &str) -> Result<Option<KeyStoreValue>> {
        self.0.read(name)
    }
    fn compare_exchange(&mut self, _: &str, _: Option<Id>, _: &[u8]) -> Result<bool> {
        Err(Error::Unauthorized)
    }
    fn delete(&mut self, _: &str, _: Id) -> Result<bool> {
        Err(Error::Unauthorized)
    }
}
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Status,
    Accept { invite: Bytes, now: u64 },
    Retire,
}
pub struct Bootstrap<K: KeyStore> {
    keys: K,
    name: String,
    kem: String,
    _lease: Lease,
}
impl<K: KeyStore> Bootstrap<K> {
    pub fn open(spec: Open, mut keys: K) -> Result<Self> {
        if spec.version != 1 {
            return Err(Error::Malformed);
        }
        validate_location(&spec.namespace, &spec.path)?;
        let lease = Lease::acquire(&spec.path)?;
        // This path only identifies the lease; all setup state is in protected keys.
        if crate::platform::try_exists(&spec.path).map_err(|_| Error::State)? {
            return Err(Error::Conflict);
        }
        let name = format!("{}/bootstrap-v1", spec.namespace);
        let kem = format!("{}/bootstrap-kem", spec.namespace);
        match spec.mode {
            Mode::Create {
                group,
                owner_public_key,
                creation_id,
            } => {
                if group.0 == [0; 32]
                    || owner_public_key.0.is_empty()
                    || owner_public_key.0.len() > 1024
                    || creation_id.is_some_and(|id| id.0 == [0; 32])
                {
                    return Err(Error::Malformed);
                }
                if keys.read(&name)?.is_some() || keys.read(&kem)?.is_some() {
                    return Err(Error::Conflict);
                }
                let mut metadata = Metadata {
                    version: 1,
                    group,
                    owner_public_key,
                    recipient: None,
                    retired: false,
                    creation_id,
                };
                let marker = metadata.encode()?;
                if !keys.compare_exchange(&name, None, &marker)? {
                    return Err(Error::Conflict);
                }
                let reserved = keys.read(&name)?.ok_or(Error::State)?;
                if reserved.secret.as_slice() != marker.as_slice() {
                    return Err(Error::Conflict);
                }
                let request = BootstrapRequest::prepare(&mut keys, &kem)?;
                metadata.recipient = Some(Identifier(request.id()));
                if !keys.compare_exchange(&name, Some(reserved.version), &metadata.encode()?)? {
                    return Err(Error::Conflict);
                }
            }
            Mode::ResumeCreate {
                creation_id,
                group,
                owner_public_key,
            } => {
                if creation_id.0 == [0; 32]
                    || group.0 == [0; 32]
                    || owner_public_key.0.is_empty()
                    || owner_public_key.0.len() > 1024
                {
                    return Err(Error::Malformed);
                }
                let reserved = keys.read(&name)?.ok_or(Error::Unauthorized)?;
                let mut metadata: Metadata =
                    serde_json::from_slice(&reserved.secret).map_err(|_| Error::State)?;
                if metadata.version != 1
                    || metadata.retired
                    || metadata.creation_id != Some(creation_id)
                    || metadata.group != group
                    || metadata.owner_public_key.0 != owner_public_key.0
                {
                    return Err(Error::Conflict);
                }
                if metadata.recipient.is_none() {
                    let request = BootstrapRequest::prepare(&mut keys, &kem)?;
                    metadata.recipient = Some(Identifier(request.id()));
                    if !keys.compare_exchange(&name, Some(reserved.version), &metadata.encode()?)? {
                        return Err(Error::Conflict);
                    }
                }
            }
            Mode::Existing => {}
        }
        let instance = Self {
            keys,
            name,
            kem,
            _lease: lease,
        };
        let (_, metadata) = instance.metadata()?;
        if !metadata.retired {
            instance.request(&metadata)?;
        }
        Ok(instance)
    }
    fn metadata(&self) -> Result<(Id, Metadata)> {
        let value = self.keys.read(&self.name)?.ok_or(Error::Unauthorized)?;
        let metadata: Metadata = serde_json::from_slice(&value.secret).map_err(|_| Error::State)?;
        if metadata.version != 1 || metadata.recipient.is_none() {
            return Err(Error::State);
        }
        Ok((value.version, metadata))
    }
    fn request(&self, metadata: &Metadata) -> Result<BootstrapRequest> {
        if metadata.retired {
            return Err(Error::Unauthorized);
        }
        let request = BootstrapRequest::prepare(&mut ReadOnly(&self.keys), &self.kem)?;
        if Some(request.id()) != metadata.recipient.as_ref().map(|id| id.0) {
            return Err(Error::Unauthorized);
        }
        Ok(request)
    }
    pub fn execute(&mut self, command: Command) -> Result<Reply> {
        let (version, mut metadata) = self.metadata()?;
        Ok(Reply(match command {
            Command::Status => {
                let request = if metadata.retired {
                    None
                } else {
                    Some(Bytes(Zeroizing::new(self.request(&metadata)?.to_bytes())))
                };
                json!({"version":1,"kind":"bootstrap","group":metadata.group,
                    "owner_public_key":metadata.owner_public_key,"recipient":metadata.recipient,
                    "retired":metadata.retired,"request":request})
            }
            Command::Accept { invite, now } => {
                self.request(&metadata)?;
                let (config, contact) = BootstrapInvite::from_bytes(&invite.0)?.accept(
                    &self.keys,
                    &self.kem,
                    &metadata.owner_public_key.0,
                    metadata.group.0,
                    now,
                )?;
                json!({"group":Identifier(config.group_id()),"bootstrap":Bytes(config.to_secret_bytes()?),
                    "owner_contact":Bytes(Zeroizing::new(contact.to_public_bytes())),
                    "owner_route":Identifier(contact.route())})
            }
            Command::Retire => {
                // The tombstone commits first. An uncertain delete is safe to retry,
                // including after reopening, and can never reactivate this request.
                if !metadata.retired {
                    metadata.retired = true;
                    if !self.keys.compare_exchange(
                        &self.name,
                        Some(version),
                        &metadata.encode()?,
                    )? {
                        return Err(Error::Conflict);
                    }
                }
                if let Some(value) = self.keys.read(&self.kem)? {
                    if !self.keys.delete(&self.kem, value.version)? {
                        return Err(Error::Conflict);
                    }
                }
                json!({"retired":true})
            }
        }))
    }
}
