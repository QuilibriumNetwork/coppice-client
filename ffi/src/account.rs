//! Device credentials never leave the protected key-provider boundary.
use crate::{
    identity::root,
    storage::{validate_location, Lease, SharedKeys},
    wire::{Bytes, Identifier, Reply},
};
use coppice_client::{
    account::DeviceAccount,
    identity::{AccountStatement, AuthorizedDevice, BootstrapContext, OwnerAnchorContext},
    BootstrapRequest, Error, Id, JoinRequest, KeyStore, Result,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::PathBuf;
use zeroize::Zeroizing;
mod introductions;
mod recovery;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Open {
    version: u32,
    path: PathBuf,
    namespace: String,
    application: String,
    deployment: Identifier,
    mode: Mode,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Mode {
    Create {
        seed: Bytes,
        #[serde(default)]
        creation_id: Option<Identifier>,
    },
    ResumeCreate {
        creation_id: Identifier,
        seed: Bytes,
    },
    CreateDevice { public_key: Bytes },
    Existing { account: Identifier },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    version: u32,
    application: String,
    deployment: Identifier,
    account: Identifier,
    public_key: Bytes,
    device: Identifier,
    ready: bool,
    retired: bool,
    #[serde(default)]
    introductions: introductions::Setup,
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
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Status,
    Observe {
        statement: Box<AccountStatement>,
    },
    Enrollment {
        seed: Bytes,
        previous: Option<Box<AccountStatement>>,
    },
    ChangeDevices {
        seed: Bytes,
        previous: Option<Box<AccountStatement>>,
        devices: Vec<AuthorizedDevice>,
    },
    Request {
        statement: Box<AccountStatement>,
        method: String,
        target: String,
        body: Bytes,
        timestamp: u64,
    },
    SignDeviceDocument {
        statement: Box<AccountStatement>,
        document: coppice_client::identity::DeviceDocument,
    },
    BindGroup {
        statement: Box<AccountStatement>,
        group: Identifier,
        offer: Bytes,
    },
    BindBootstrap {
        statement: Box<AccountStatement>,
        group: Identifier,
        owner_public_key: Bytes,
        request: Bytes,
        scope: Bytes,
        expires: u64,
    },
    BindOwner {
        statement: Box<AccountStatement>,
        group: Identifier,
        owner_public_key: Bytes,
        scope: Bytes,
        expires: u64,
    },
    Introductions {
        statement: Box<AccountStatement>,
        command: Box<introductions::Action>,
    },
    RecoveryDirectory {
        seed: Bytes,
        statement: Box<AccountStatement>,
        command: Box<recovery::Action>,
    },
    Retire,
}
/// The body travels separately, without the JSON command's hexadecimal expansion.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestMetadata {
    statement: Box<AccountStatement>,
    method: String,
    target: String,
    timestamp: u64,
}
pub struct Account<K: KeyStore> {
    keys: SharedKeys<K>,
    name: String,
    credential: String,
    application: String,
    deployment: Id,
    account: Id,
    inbox_path: PathBuf,
    inbox_namespace: String,
    _lease: Lease,
}
impl<K: KeyStore> Account<K> {
    pub fn open(spec: Open, mut keys: K) -> Result<Self> {
        if spec.version != 1
            || spec.deployment.0 == [0; 32]
            || spec.application.is_empty()
            || spec.application.len() > 64
            || !spec
                .application
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err(Error::Malformed);
        }
        validate_location(&spec.namespace, &spec.path)?;
        let lease = Lease::acquire(&spec.path)?;
        if crate::platform::try_exists(&spec.path).map_err(|_| Error::State)? {
            return Err(Error::Conflict);
        }
        let name = format!("{}/account-v1", spec.namespace);
        let credential = format!("{}/account-device", spec.namespace);
        let account = match spec.mode {
            Mode::Create { seed, creation_id } => {
                if creation_id.is_some_and(|id| id.0 == [0; 32]) {
                    return Err(Error::Malformed);
                }
                if keys.read(&name)?.is_some() || keys.read(&credential)?.is_some() {
                    return Err(Error::Conflict);
                }
                let root = root(&spec.application, &seed)?;
                let device = DeviceAccount::create(&root, spec.deployment.0)?;
                let mut metadata = Metadata {
                    version: 1,
                    application: spec.application.clone(),
                    deployment: spec.deployment,
                    account: Identifier(root.account_id()),
                    public_key: Bytes(Zeroizing::new(root.public_key().to_vec())),
                    device: if creation_id.is_some() {
                        Identifier([0; 32])
                    } else {
                        Identifier(device.authorization().id())
                    },
                    ready: false,
                    retired: false,
                    introductions: introductions::Setup::Absent,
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
                if !keys.compare_exchange(&credential, None, &device.protected_bytes())? {
                    return Err(Error::Conflict);
                }
                metadata.device = Identifier(device.authorization().id());
                metadata.ready = true;
                if !keys.compare_exchange(&name, Some(reserved.version), &metadata.encode()?)? {
                    return Err(Error::Conflict);
                }
                root.account_id()
            }
            Mode::ResumeCreate { creation_id, seed } => {
                if creation_id.0 == [0; 32] {
                    return Err(Error::Malformed);
                }
                let root = root(&spec.application, &seed)?;
                let reserved = keys.read(&name)?.ok_or(Error::Unauthorized)?;
                let mut metadata: Metadata =
                    serde_json::from_slice(&reserved.secret).map_err(|_| Error::State)?;
                if metadata.version != 1
                    || metadata.retired
                    || metadata.creation_id != Some(creation_id)
                    || metadata.application != spec.application
                    || metadata.deployment != spec.deployment
                    || metadata.account != Identifier(root.account_id())
                    || metadata.public_key.0.as_slice() != root.public_key()
                {
                    return Err(Error::Conflict);
                }
                if !metadata.ready {
                    let device = match keys.read(&credential)? {
                        Some(saved) => DeviceAccount::from_protected_bytes(
                            &spec.application,
                            spec.deployment.0,
                            root.account_id(),
                            &saved.secret,
                        )?,
                        None => {
                            let created = DeviceAccount::create(&root, spec.deployment.0)?;
                            if !keys.compare_exchange(&credential, None, &created.protected_bytes())? {
                                return Err(Error::Conflict);
                            }
                            created
                        }
                    };
                    metadata.device = Identifier(device.authorization().id());
                    metadata.ready = true;
                    if !keys.compare_exchange(&name, Some(reserved.version), &metadata.encode()?)? {
                        return Err(Error::Conflict);
                    }
                }
                root.account_id()
            }
            Mode::CreateDevice { public_key } => {
                if keys.read(&name)?.is_some() || keys.read(&credential)?.is_some() {
                    return Err(Error::Conflict);
                }
                let account_id = coppice_client::identity::account_id_from_public_key(
                    &spec.application,
                    &public_key.0,
                )?;
                let device =
                    DeviceAccount::create_for_account(&spec.application, spec.deployment.0, account_id)?;
                let mut metadata = Metadata {
                    version: 1,
                    application: spec.application.clone(),
                    deployment: spec.deployment,
                    account: Identifier(account_id),
                    public_key,
                    device: Identifier(device.authorization().id()),
                    ready: false,
                    retired: false,
                    introductions: introductions::Setup::Absent,
                    creation_id: None,
                };
                let marker = metadata.encode()?;
                if !keys.compare_exchange(&name, None, &marker)? {
                    return Err(Error::Conflict);
                }
                let reserved = keys.read(&name)?.ok_or(Error::State)?;
                if reserved.secret.as_slice() != marker.as_slice() {
                    return Err(Error::Conflict);
                }
                if !keys.compare_exchange(&credential, None, &device.protected_bytes())? {
                    return Err(Error::Conflict);
                }
                metadata.ready = true;
                if !keys.compare_exchange(&name, Some(reserved.version), &metadata.encode()?)? {
                    return Err(Error::Conflict);
                }
                account_id
            }
            Mode::Existing { account } => account.0,
        };
        let mut inbox_path = spec.path.into_os_string();
        inbox_path.push(".introductions.sqlite");
        let instance = Self {
            keys: SharedKeys::new(keys),
            inbox_path: PathBuf::from(inbox_path),
            inbox_namespace: format!("{}/introductions", spec.namespace),
            name,
            credential,
            application: spec.application,
            deployment: spec.deployment.0,
            account,
            _lease: lease,
        };
        let (_, metadata) = instance.metadata()?;
        if !metadata.retired {
            instance.session(&metadata)?;
        }
        Ok(instance)
    }
    fn metadata(&self) -> Result<(Id, Metadata)> {
        let value = self.keys.read(&self.name)?.ok_or(Error::Unauthorized)?;
        let metadata: Metadata = serde_json::from_slice(&value.secret).map_err(|_| Error::State)?;
        if metadata.version != 1
            || !metadata.ready
            || metadata.application != self.application
            || metadata.deployment.0 != self.deployment
            || metadata.account.0 != self.account
        {
            return Err(Error::Unauthorized);
        }
        Ok((value.version, metadata))
    }
    fn session(&self, metadata: &Metadata) -> Result<(Id, DeviceAccount)> {
        if metadata.retired {
            return Err(Error::Unauthorized);
        }
        let saved = self
            .keys
            .read(&self.credential)?
            .ok_or(Error::Unauthorized)?;
        let session = DeviceAccount::from_protected_bytes(
            &self.application,
            self.deployment,
            self.account,
            &saved.secret,
        )?;
        if session.authorization().id() != metadata.device.0 {
            return Err(Error::Unauthorized);
        }
        Ok((saved.version, session))
    }
    fn unchanged(&self, metadata: Id, credential: Id) -> Result<()> {
        if self
            .keys
            .read(&self.name)?
            .is_none_or(|v| v.version != metadata)
            || self
                .keys
                .read(&self.credential)?
                .is_none_or(|v| v.version != credential)
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    pub fn request(
        &mut self,
        metadata: RequestMetadata,
        body: Zeroizing<Vec<u8>>,
    ) -> Result<Reply> {
        // Both native entry points use exactly the same credential reload, pinned
        // authorization and post-signature version checks.
        self.execute(Command::Request {
            statement: metadata.statement,
            method: metadata.method,
            target: metadata.target,
            body: Bytes(body),
            timestamp: metadata.timestamp,
        })
    }
    pub fn execute(&mut self, command: Command) -> Result<Reply> {
        let (meta_version, mut metadata) = self.metadata()?;
        if matches!(command, Command::Retire) {
            // This is LOCAL key retirement, not remote account-device revocation.
            if !metadata.retired {
                metadata.retired = true;
                if !self.keys.compare_exchange(
                    &self.name,
                    Some(meta_version),
                    &metadata.encode()?,
                )? {
                    return Err(Error::Conflict);
                }
            }
            if let Some(value) = self.keys.read(&self.credential)? {
                if !self.keys.delete(&self.credential, value.version)? {
                    return Err(Error::Conflict);
                }
            }
            if metadata.introductions != introductions::Setup::Absent {
                for suffix in ["anchor", "messages"] {
                    let name = format!("{}/{suffix}", self.inbox_namespace);
                    if let Some(value) = self.keys.read(&name)? {
                        if !self.keys.delete(&name, value.version)? {
                            return Err(Error::Conflict);
                        }
                    }
                }
            }
            return Ok(Reply(json!({"retired":true})));
        }
        if metadata.retired {
            return match command {
                Command::Status => Ok(Reply(
                    json!({"version":1,"kind":"account","application":self.application,
                    "deployment":Identifier(self.deployment),"account":Identifier(self.account),
                    "public_key":metadata.public_key,"device_id":metadata.device,"retired":true}),
                )),
                _ => Err(Error::Unauthorized),
            };
        }
        // Reload for EVERY operation. A failed/uncertain CAS never leaves a cached
        // authorization pin or credential usable by a subsequent signature.
        let (version, mut session) = self.session(&metadata)?;
        let result = match command {
            Command::Status => json!({"version":1,"kind":"account","application":self.application,
                "deployment":Identifier(self.deployment),"account":Identifier(self.account),"public_key":metadata.public_key,
                "device":session.authorization(),"device_id":metadata.device,"revision":session.revision(),
                "digest":Identifier(session.digest()),"retired":false}),
            Command::Observe { statement } => {
                let before = session.protected_bytes();
                session.observe(&statement)?;
                let after = session.protected_bytes();
                if after != before {
                    if !self
                        .keys
                        .compare_exchange(&self.credential, Some(version), &after)?
                    {
                        return Err(Error::Conflict);
                    }
                    return Ok(Reply(
                        json!({"revision":session.revision(),"digest":Identifier(session.digest())}),
                    ));
                }
                json!({"revision":session.revision(),"digest":Identifier(session.digest())})
            }
            Command::Enrollment { seed, previous } => {
                let statement =
                    session.enrollment(&root(&self.application, &seed)?, previous.as_deref())?;
                json!({"statement":statement})
            }
            Command::ChangeDevices {
                seed,
                previous,
                devices,
            } => {
                let statement = session.authorize_devices(
                    &root(&self.application, &seed)?,
                    previous.as_deref(),
                    devices,
                )?;
                json!({"statement":statement})
            }
            Command::Request {
                statement,
                method,
                target,
                body,
                timestamp,
            } => {
                let proof = session.request(&statement, &method, &target, &body.0, timestamp)?;
                json!({"proof":proof})
            }
            Command::SignDeviceDocument {
                statement,
                document,
            } => {
                json!({"signature":hex::encode(session.sign_document(&statement, &document)?)})
            }
            Command::BindGroup {
                statement,
                group,
                offer,
            } => {
                let offer = JoinRequest::from_private_bytes(&offer.0)?;
                json!({"binding":session.bind_group(&statement, group.0, &offer)?})
            }
            Command::BindBootstrap {
                statement,
                group,
                owner_public_key,
                request,
                scope,
                expires,
            } => {
                let request = BootstrapRequest::from_bytes(&request.0)?;
                let context = BootstrapContext {
                    group: group.0,
                    owner_public_key: &owner_public_key.0,
                    request: &request,
                    scope: &scope.0,
                    expires,
                };
                json!({"binding":session.bind_bootstrap(&statement, &context)?})
            }
            Command::BindOwner {
                statement,
                group,
                owner_public_key,
                scope,
                expires,
            } => {
                let context = OwnerAnchorContext {
                    group: group.0,
                    owner_public_key: &owner_public_key.0,
                    scope: &scope.0,
                    expires,
                };
                json!({"binding":session.bind_owner(&statement, &context)?})
            }
            Command::Introductions { statement, command } => {
                return self.introduction_command(
                    &session,
                    &statement,
                    *command,
                    meta_version,
                    &mut metadata,
                    version,
                );
            }
            Command::RecoveryDirectory {
                seed,
                statement,
                command,
            } => {
                let seed = seed.0.as_slice().try_into().map_err(|_| Error::Malformed)?;
                let directory = session.recovery_directory(&statement, seed)?;
                command.execute(&directory)?
            }
            Command::Retire => unreachable!("handled before credential access"),
        };
        self.unchanged(meta_version, version)?;
        Ok(Reply(result))
    }
}
