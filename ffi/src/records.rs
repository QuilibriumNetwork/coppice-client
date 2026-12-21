use crate::{
    storage::{validate_location, Lease, SharedKeys},
    wire::{Bytes, Identifier, Reply},
};
use coppice_client::{
    records::{Change, Records},
    Error, KeyStore, KeyStoreWitness, Result, SqliteStore, Store,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::PathBuf;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Open {
    version: u32,
    path: PathBuf,
    namespace: String,
    context: Identifier,
    mode: Mode,
}
fn default_true() -> bool {
    true
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Mode {
    Create {
        #[serde(default)]
        creation_id: Option<Identifier>,
    },
    ResumeCreate {
        creation_id: Identifier,
    },
    Existing,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    version: u32,
    context: Identifier,
    #[serde(default = "default_true")]
    ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    creation_id: Option<Identifier>,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Mutation {
    Put { key: String, value: Bytes },
    Delete { key: String },
}
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Status,
    Read {
        key: String,
    },
    Scan {
        prefix: String,
        after: Option<String>,
        revision: Option<u64>,
        limit: usize,
    },
    Apply {
        revision: u64,
        changes: Vec<Mutation>,
    },
}
pub struct RecordStore<K: KeyStore> {
    records: Records<SqliteStore<KeyStoreWitness<SharedKeys<K>>>>,
    context: Identifier,
    keys: SharedKeys<K>,
    name: String,
    _lease: Lease,
}
impl<K: KeyStore> RecordStore<K> {
    pub fn open(spec: Open, keys: K) -> Result<Self> {
        if spec.version != 1 || spec.context.0 == [0; 32] {
            return Err(Error::Malformed);
        }
        validate_location(&spec.namespace, &spec.path)?;
        let lease = Lease::acquire(&spec.path)?;
        let mut keys = SharedKeys::new(keys);
        let name = format!("{}/records-v1", spec.namespace);
        let prior = keys.read(&name)?;
        let records = match spec.mode {
            Mode::Create { creation_id } => {
                if creation_id.is_some_and(|id| id.0 == [0; 32]) {
                    return Err(Error::Malformed);
                }
                if prior.is_some() || crate::platform::try_exists(&spec.path).map_err(|_| Error::State)? {
                    return Err(Error::Conflict);
                }
                let mut metadata = Metadata {
                    version: 1,
                    context: spec.context,
                    ready: creation_id.is_none(),
                    creation_id,
                };
                let bytes = serde_json::to_vec(&metadata).map_err(|_| Error::State)?;
                if !keys.compare_exchange(&name, None, &bytes)? {
                    return Err(Error::Conflict);
                }
                let reserved_ver = if !metadata.ready {
                    Some(keys.read(&name)?.ok_or(Error::State)?.version)
                } else {
                    None
                };
                let records = Records::create(
                    SqliteStore::open_with_key_store(&spec.path, keys.clone(), &spec.namespace)?,
                    spec.context.0,
                )?;
                if let Some(ver) = reserved_ver {
                    metadata.ready = true;
                    let final_bytes = serde_json::to_vec(&metadata).map_err(|_| Error::State)?;
                    if !keys.compare_exchange(&name, Some(ver), &final_bytes)? {
                        return Err(Error::Conflict);
                    }
                }
                records
            }
            Mode::ResumeCreate { creation_id } => {
                if creation_id.0 == [0; 32] {
                    return Err(Error::Malformed);
                }
                let prior = prior.ok_or(Error::Unauthorized)?;
                let mut metadata: Metadata =
                    serde_json::from_slice(&prior.secret).map_err(|_| Error::Malformed)?;
                if metadata.version != 1
                    || metadata.context != spec.context
                    || metadata.creation_id != Some(creation_id)
                {
                    return Err(Error::Conflict);
                }
                if metadata.ready {
                    if !crate::platform::is_file(&spec.path) {
                        return Err(Error::Unauthorized);
                    }
                    Records::open(
                        SqliteStore::open_with_key_store(&spec.path, keys.clone(), &spec.namespace)?,
                        spec.context.0,
                    )?
                } else {
                    let store =
                        SqliteStore::open_with_key_store(&spec.path, keys.clone(), &spec.namespace)?;
                    let records = if store.load()?.is_none() {
                        Records::create(store, spec.context.0)?
                    } else {
                        Records::open(store, spec.context.0)?
                    };
                    metadata.ready = true;
                    let final_bytes = serde_json::to_vec(&metadata).map_err(|_| Error::State)?;
                    if !keys.compare_exchange(&name, Some(prior.version), &final_bytes)? {
                        return Err(Error::Conflict);
                    }
                    records
                }
            }
            Mode::Existing => {
                let prior = prior.ok_or(Error::Unauthorized)?;
                if !crate::platform::is_file(&spec.path) {
                    return Err(Error::Unauthorized);
                }
                let metadata: Metadata =
                    serde_json::from_slice(&prior.secret).map_err(|_| Error::Malformed)?;
                if metadata.version != 1 || metadata.context != spec.context || !metadata.ready {
                    return Err(Error::Unauthorized);
                }
                Records::open(
                    SqliteStore::open_with_key_store(&spec.path, keys.clone(), &spec.namespace)?,
                    spec.context.0,
                )?
            }
        };
        Ok(Self {
            records,
            context: spec.context,
            keys,
            name,
            _lease: lease,
        })
    }
    /// One command is one store operation: verified state is reused within it only.
    pub fn execute(&mut self, command: Command) -> Result<Reply> {
        coppice_client::Store::begin_operation(self.records.store());
        let reply = self.execute_command(command);
        coppice_client::Store::end_operation(self.records.store());
        reply
    }
    fn execute_command(&mut self, command: Command) -> Result<Reply> {
        let protected = self.keys.read(&self.name)?.ok_or(Error::Unauthorized)?;
        let metadata: Metadata =
            serde_json::from_slice(&protected.secret).map_err(|_| Error::Malformed)?;
        if metadata.version != 1 || metadata.context != self.context {
            return Err(Error::Unauthorized);
        }
        Ok(Reply(match command {
            Command::Status => {
                let (revision, count) = self.records.status()?;
                json!({"kind":"records","context":self.context,"revision":revision,"count":count})
            }
            Command::Read { key } => {
                let (revision, value) = self.records.read(&key)?;
                json!({"revision":revision,"key":key,"value":value.map(Bytes)})
            }
            Command::Scan {
                prefix,
                after,
                revision,
                limit,
            } => {
                let page = self
                    .records
                    .scan(&prefix, after.as_deref(), revision, limit)?;
                json!({"revision":page.revision,"next":page.next,"records":page.records.into_iter().map(|r|json!({"key":r.key,"value":Bytes(r.value)})).collect::<Vec<_>>()})
            }
            Command::Apply { revision, changes } => {
                json!({"revision":self.records.apply(revision,changes.into_iter().map(|c|match c {Mutation::Put{key,value}=>Change{key,value:Some(value.0)},Mutation::Delete{key}=>Change{key,value:None}}).collect())?})
            }
        }))
    }
}
