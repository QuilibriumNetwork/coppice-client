//! Member-held owner state. No signing-log export, adoption or seed recovery API.
use crate::{
    owner_approvals::Journal,
    owner_enrollment::{self, Mailbox},
    storage::{validate_location, Lease, SharedKeys},
    wire::{Bytes, Identifier, Reply, MAX_INPUT},
};
use coppice_client::{
    Approval, ApprovalPolicy, BootstrapRequest, Error, GroupConfig, Id, KeyStore, KeyStoreWitness,
    Limits, OwnerGovernance, Policy, ReceivingPurpose, Result, SqliteStore,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{cell::Cell, ffi::c_void, path::PathBuf, rc::Rc};
use zeroize::Zeroizing;

/// Independent application approval, never an automatic consequence of a signing key.
#[repr(C)]
pub struct ApprovalCallbacks {
    pub context: *mut c_void,
    /// Borrowed private decision JSON. 1 allows; 0 denies; any other value fails closed.
    pub authorize: unsafe extern "C" fn(*mut c_void, *const u8, usize) -> i32,
    pub release: unsafe extern "C" fn(*mut c_void),
}
pub struct ApprovalTransfer(Option<ApprovalCallbacks>);
// SAFETY: the ABI requires unique context ownership and any-thread release. The
// actual policy is constructed, invoked and dropped on one serialized worker.
unsafe impl Send for ApprovalTransfer {}
impl ApprovalTransfer {
    pub unsafe fn new(callbacks: ApprovalCallbacks) -> Self {
        Self(Some(callbacks))
    }
    fn build<K: KeyStore>(
        mut self,
        group: Rc<Cell<Option<Id>>>,
        mode: ApprovalMode,
    ) -> OwnerPolicy<K> {
        OwnerPolicy {
            callbacks: self.0.take().expect("owned callbacks"),
            group,
            mode,
            journal: None,
        }
    }
}
impl Drop for ApprovalTransfer {
    fn drop(&mut self) {
        if let Some(callbacks) = self.0.take() {
            unsafe { (callbacks.release)(callbacks.context) }
        }
    }
}
pub struct OwnerPolicy<K: KeyStore> {
    callbacks: ApprovalCallbacks,
    group: Rc<Cell<Option<Id>>>,
    mode: ApprovalMode,
    journal: Option<Journal<K>>,
}
impl<K: KeyStore> OwnerPolicy<K> {
    fn journal(&mut self) -> Result<&mut Journal<K>> {
        if self.mode != ApprovalMode::Journal {
            return Err(Error::Unauthorized);
        }
        self.journal.as_mut().ok_or(Error::State)
    }
}
impl<K: KeyStore> Drop for OwnerPolicy<K> {
    fn drop(&mut self) {
        unsafe { (self.callbacks.release)(self.callbacks.context) }
    }
}
impl<K: KeyStore> ApprovalPolicy for OwnerPolicy<K> {
    fn authorize(&mut self, approval: Approval<'_>) -> Result<()> {
        let expected = self.group.get().ok_or(Error::State)?;
        let bytes = decision(expected, &approval, self.mode)?.encode()?;
        if bytes.len() > MAX_INPUT - 4096 {
            return Err(Error::Limit);
        }
        match unsafe {
            (self.callbacks.authorize)(self.callbacks.context, bytes.as_ptr(), bytes.len())
        } {
            1 => match self.mode {
                ApprovalMode::External => Ok(()),
                ApprovalMode::Journal => self.journal()?.authorize(approval),
            },
            0 => Err(Error::Unauthorized),
            _ => Err(Error::Storage("native_approval".into())),
        }
    }
}

/// Typed private decision, shared by the independent callback and local journal.
pub(crate) fn decision(expected: Id, approval: &Approval<'_>, mode: ApprovalMode) -> Result<Reply> {
    let mut value = match approval {
        Approval::Inventory(r) => {
            let members = r.members();
            let producers = r.producers();
            let scopes = r.receiving_scopes();
            if r.group_id() != expected
                || members.len() > 128
                || producers.len() > 128
                || scopes.len() > 512
                || scopes.iter().any(|s| {
                    s.holders.len() > 128
                        || s.tickets == 0
                        || s.tickets > 32
                        || matches!(s.purpose, ReceivingPurpose::Unsupported(_))
                })
            {
                return Err(Error::Unauthorized);
            }
            json!({"version":1,"kind":"inventory","group":Identifier(expected),
                    "commitment":Identifier(r.commitment()),"publisher":Identifier(r.publisher()),
                    "members":members.into_iter().map(Identifier).collect::<Vec<_>>(),
                    "producers":producers.into_iter().map(Identifier).collect::<Vec<_>>(),
                    "scopes":scopes.into_iter().map(|s|json!({"producer":Identifier(s.producer),
                        "holders":s.holders.into_iter().map(Identifier).collect::<Vec<_>>(),
                        "purpose":match s.purpose {ReceivingPurpose::Entry=>"entry",_=>"entropy"},"tickets":s.tickets})).collect::<Vec<_>>(),
                    "request":Bytes(Zeroizing::new(r.to_private_bytes()))})
        }
        Approval::Membership(r) => {
            let members = r.members();
            if r.group_id() != expected || members.len() > 128 || r.directory_capacity() > 128 {
                return Err(Error::Unauthorized);
            }
            let policy = match r.policy() {
                Policy::None => json!({"kind":"none"}),
                Policy::AllRetained => json!({"kind":"all_retained"}),
                Policy::Window { eras } => json!({"kind":"window","eras":eras}),
            };
            json!({"version":1,"kind":"membership","group":Identifier(expected),
                    "checkpoint":Identifier(r.checkpoint()),"sequence":r.sequence(),"author":Identifier(r.author()),
                    "members":members.into_iter().map(Identifier).collect::<Vec<_>>(),"policy":policy,
                    "directory_capacity":r.directory_capacity(),"compaction":r.is_directory_compaction(),
                    "request":Bytes(Zeroizing::new(r.to_private_bytes()))})
        }
        Approval::Bootstrap(r) if r.group() == expected => {
            json!({"version":1,"kind":"bootstrap",
                "group":Identifier(expected),"recipient":Identifier(r.recipient()),"expires":r.expires()})
        }
        // Owner replacement is not implicit recovery, and is not exposed here.
        _ => return Err(Error::Unauthorized),
    };
    value["approval_id"] = json!(Identifier(approval.commitment()));
    value["approval_mode"] = json!(mode);
    Ok(Reply(value))
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    /// Host supplies its own independent protected approval policy.
    #[default]
    External,
    /// Host callback and the SDK's independently witnessed journal must both allow.
    Journal,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Open {
    pub version: u32,
    pub path: PathBuf,
    pub namespace: String,
    pub mode: Mode,
    #[serde(default)]
    pub approval_mode: ApprovalMode,
    pub enrollment: Option<owner_enrollment::Config>,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Mode {
    Create,
    Existing,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    version: u32,
    approval_mode: ApprovalMode,
    enrollment: Option<owner_enrollment::Config>,
    bootstrap: Option<Bytes>,
}
#[derive(Clone)]
pub struct OwnerInfo {
    pub group: Id,
    pub route: Id,
    pub anchor: Vec<u8>,
}
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Status,
    GroupSetup,
    SignGroupDocument {
        scope: Identifier,
        revision: u64,
        digest: Identifier,
    },
    BindChildGroup {
        child: Identifier,
        child_authority: Bytes,
        context: Identifier,
    },
    HostLease {
        deployment: Identifier,
        server: Identifier,
        account: Identifier,
        device: Identifier,
        now: u64,
    },
    Handle {
        bytes: Bytes,
    },
    IssueBootstrap {
        request: Bytes,
        expires: u64,
    },
    PendingApprovals {
        after: Option<Identifier>,
        limit: usize,
    },
    ReviewManagedInventory {
        author: Identifier,
        cohort: Identifier,
    },
    ReviewManagedMembership {
        author: Identifier,
        cohort: Identifier,
        proposal: Identifier,
        sequence: u64,
        #[serde(default)]
        history: Option<crate::endpoint::Retention>,
    },
    DecideApproval {
        approval_id: Identifier,
        allow: bool,
        expires: Option<u64>,
        #[serde(default)]
        pending_only: bool,
    },
    RevokeApproval {
        approval_id: Identifier,
    },
    TickApprovals {},
    Enrollment {
        command: owner_enrollment::Command,
    },
}
type Database<K> = SqliteStore<KeyStoreWitness<SharedKeys<K>>>;
pub struct Owner<K: KeyStore> {
    owner: OwnerGovernance<Database<K>, OwnerPolicy<K>>,
    config: GroupConfig,
    enrollment: Option<Mailbox<K>>,
    _lease: Lease,
}
impl<K: KeyStore> Owner<K> {
    pub fn open(spec: Open, keys: K, approval: ApprovalTransfer) -> Result<Self> {
        if spec.version != 1 {
            return Err(Error::Malformed);
        }
        validate_location(&spec.namespace, &spec.path)?;
        if spec.approval_mode == ApprovalMode::Journal {
            Journal::<K>::location(&spec.path, &spec.namespace)?;
        }
        if let Some(config) = &spec.enrollment {
            if config.owner_managed && spec.approval_mode != ApprovalMode::Journal {
                return Err(Error::Unauthorized);
            }
            Mailbox::<K>::validate(&spec.path, &spec.namespace, config)?;
        }
        let lease = Lease::acquire(&spec.path)?;
        let mut keys = SharedKeys::new(keys);
        let name = format!("{}/owner-v1", spec.namespace);
        let kem = format!("{}/owner-kem", spec.namespace);
        let group = Rc::new(Cell::new(None));
        let policy = approval.build(group.clone(), spec.approval_mode);
        let prior = keys.read(&name)?;
        let (owner, config, enrollment) = match spec.mode {
            Mode::Create => {
                if prior.is_some() || crate::platform::try_exists(&spec.path).map_err(|_| Error::State)? {
                    return Err(Error::Conflict);
                }
                // Reserve the namespace before creating a key, witness or signing log.
                // A partial creation cannot silently regenerate any of those on retry.
                let marker = Zeroizing::new(
                    serde_json::to_vec(&Metadata {
                        version: 3,
                        approval_mode: spec.approval_mode,
                        enrollment: spec.enrollment.clone(),
                        bootstrap: None,
                    })
                    .map_err(|_| Error::State)?,
                );
                if !keys.compare_exchange(&name, None, &marker)? {
                    return Err(Error::Conflict);
                }
                let version = keys.read(&name)?.ok_or(Error::State)?.version;
                let store =
                    SqliteStore::open_with_key_store(&spec.path, keys.clone(), &spec.namespace)?;
                let mut owner = OwnerGovernance::create(store, &mut keys, &kem, policy)?;
                let config = GroupConfig::new(owner.public_key(), Limits::default())?;
                if spec.approval_mode == ApprovalMode::Journal {
                    owner.approval_policy_mut().journal = Some(Journal::open(
                        &spec.path,
                        &spec.namespace,
                        keys.clone(),
                        config.group_id(),
                        true,
                    )?);
                }
                let enrollment = spec
                    .enrollment
                    .as_ref()
                    .map(|c| {
                        Mailbox::open(
                            &spec.path,
                            &spec.namespace,
                            keys.clone(),
                            c.scope(config.group_id(), owner.contact().route())?,
                            c.owner_managed,
                            true,
                        )
                    })
                    .transpose()?;
                let metadata = Metadata {
                    version: 3,
                    approval_mode: spec.approval_mode,
                    enrollment: spec.enrollment.clone(),
                    bootstrap: Some(Bytes(config.to_secret_bytes()?)),
                };
                let value =
                    Zeroizing::new(serde_json::to_vec(&metadata).map_err(|_| Error::State)?);
                if value.len() > 4096 || !keys.compare_exchange(&name, Some(version), &value)? {
                    return Err(Error::Conflict);
                }
                (owner, config, enrollment)
            }
            Mode::Existing => {
                if !crate::platform::is_file(&spec.path) {
                    return Err(Error::Unauthorized);
                }
                let record = prior.ok_or(Error::Unauthorized)?;
                let metadata: Metadata =
                    serde_json::from_slice(&record.secret).map_err(|_| Error::State)?;
                if metadata.version != 3
                    || metadata.approval_mode != spec.approval_mode
                    || metadata.enrollment != spec.enrollment
                {
                    return Err(Error::State);
                }
                let config =
                    GroupConfig::from_secret_bytes(&metadata.bootstrap.ok_or(Error::State)?.0)?;
                let store =
                    SqliteStore::open_with_key_store(&spec.path, keys.clone(), &spec.namespace)?;
                let mut owner = OwnerGovernance::open(store, &mut keys, &kem, policy)?;
                if owner.public_key() != config.delivery_config().authority_key {
                    return Err(Error::Unauthorized);
                }
                if spec.approval_mode == ApprovalMode::Journal {
                    owner.approval_policy_mut().journal = Some(Journal::open(
                        &spec.path,
                        &spec.namespace,
                        keys.clone(),
                        config.group_id(),
                        false,
                    )?);
                }
                let enrollment = spec
                    .enrollment
                    .as_ref()
                    .map(|c| {
                        Mailbox::open(
                            &spec.path,
                            &spec.namespace,
                            keys.clone(),
                            c.scope(config.group_id(), owner.contact().route())?,
                            c.owner_managed,
                            false,
                        )
                    })
                    .transpose()?;
                (owner, config, enrollment)
            }
        };
        group.set(Some(config.group_id()));
        Ok(Self {
            owner,
            config,
            enrollment,
            _lease: lease,
        })
    }
    pub fn info(&self) -> OwnerInfo {
        OwnerInfo {
            group: self.config.group_id(),
            route: self.owner.contact().route(),
            anchor: self.owner.public_key().to_vec(),
        }
    }
    pub fn rpc(&mut self, bytes: &[u8]) -> Result<Vec<u8>> {
        if bytes.is_empty() || bytes.len() > crate::wire::MAX_OUTPUT {
            return Err(Error::Limit);
        }
        match self.enrollment.as_mut() {
            Some(mailbox) => self
                .owner
                .handle_with(bytes, |plain| mailbox.dispatch(plain)),
            None => self.owner.handle(bytes),
        }
    }
    pub fn execute(&mut self, command: Command) -> Result<Reply> {
        Ok(Reply(match command {
            Command::Status => {
                json!({"version":1,"kind":"owner","group":Identifier(self.config.group_id()),
                "approval_mode":self.owner.approval_policy_mut().mode,
                "enrollment_enabled":self.enrollment.is_some(),
                "owner_public_key":Bytes(Zeroizing::new(self.owner.public_key().to_vec())),
                "owner_contact":Bytes(Zeroizing::new(self.owner.contact().to_public_bytes())),
                "route":Identifier(self.owner.contact().route())})
            }
            Command::GroupSetup => json!({"bootstrap":Bytes(self.config.to_secret_bytes()?),
                "delivery":Bytes(Zeroizing::new(self.config.delivery_config().to_service_bytes()))}),
            Command::SignGroupDocument {
                scope,
                revision,
                digest,
            } => {
                let document = coppice_client::GroupDocument {
                    group: self.config.group_id(),
                    scope: scope.0,
                    revision,
                    digest: digest.0,
                };
                let signature = self.owner.sign_group_document(&self.config, &document)?;
                json!({"signature": hex::encode(signature)})
            }
            Command::BindChildGroup {
                child,
                child_authority,
                context,
            } => {
                let child = coppice_client::ChildGroupScope {
                    parent: self.config.group_id(),
                    child: child.0,
                    child_authority: &child_authority.0,
                    context: context.0,
                };
                let signature = self.owner.bind_child_group(&self.config, &child)?;
                json!({"signature": hex::encode(signature)})
            }
            Command::HostLease {
                deployment,
                server,
                account,
                device,
                now,
            } => {
                let scope = coppice_client::OwnerHostScope {
                    deployment: deployment.0,
                    server: server.0,
                    account: account.0,
                    device: device.0,
                };
                let (lease, token) = self.owner.issue_host_lease(&self.config, scope, now)?;
                let (route, digest, expires) = lease.routing();
                json!({"lease":Bytes(Zeroizing::new(lease.to_bytes())), "token":Bytes(Zeroizing::new(token.to_vec())),
                       "route":Identifier(route), "digest":Identifier(digest), "expires":expires})
            }
            Command::Handle { bytes } => {
                json!({"bytes":Bytes(Zeroizing::new(self.rpc(&bytes.0)?))})
            }
            Command::IssueBootstrap { request, expires } => {
                if expires == 0 {
                    return Err(Error::Malformed);
                }
                let request = BootstrapRequest::from_bytes(&request.0)?;
                let invite = self
                    .owner
                    .issue_bootstrap(&self.config, &request, expires)?;
                json!({"invite":Bytes(Zeroizing::new(invite.to_bytes()))})
            }
            Command::ReviewManagedInventory { author, cohort } => {
                let now = owner_enrollment::now()?;
                let mailbox = self
                    .enrollment
                    .as_mut()
                    .ok_or(Error::Unauthorized)?
                    .managed()?;
                let progress = mailbox.managed_channel_progress(author.0, cohort.0, now)?;
                let job = progress.current.ok_or(Error::Unauthorized)?;
                let group = self.config.group_id();
                let journal = self.owner.approval_policy_mut().journal()?;
                let id = journal.find_pending(|intent| {
                    let coppice_client::ApprovalIntent::Inventory(request) = intent else {
                        return Ok(false);
                    };
                    if progress
                        .plan
                        .verify_setup_assignment(
                            group,
                            job.publisher(),
                            job.producer(),
                            progress.tickets,
                            request,
                        )
                        .is_err()
                    {
                        return Ok(false);
                    }
                    match mailbox.reserve_managed_inventory(author.0, cohort.0, request, now) {
                        Ok(()) => Ok(true),
                        Err(Error::Conflict) => Ok(false),
                        Err(error) => Err(error),
                    }
                })?;
                if let Some(id) = id {
                    journal.decide(
                        id,
                        true,
                        Some(now.checked_add(120).ok_or(Error::Limit)?),
                        true,
                    )?;
                }
                json!({"approved":id.map(Identifier)})
            }
            Command::ReviewManagedMembership {
                author,
                cohort,
                proposal,
                sequence,
                history,
            } => {
                let expected_history = history.map_or(Policy::None, |p| p.policy());
                if matches!(expected_history, Policy::Window { eras: 0 }) {
                    return Err(Error::Malformed);
                }
                let now = owner_enrollment::now()?;
                let progress = self
                    .enrollment
                    .as_mut()
                    .ok_or(Error::Unauthorized)?
                    .managed()?
                    .managed_channel_progress(author.0, cohort.0, now)?;
                if progress.completed != progress.total {
                    return Err(Error::Unauthorized);
                }
                let group = self.config.group_id();
                let journal = self.owner.approval_policy_mut().journal()?;
                let id = journal
                    .find_pending(|intent| {
                        let coppice_client::ApprovalIntent::Membership(membership) = intent else {
                            return Ok(false);
                        };
                        let request = membership.proposal();
                        let mut members = request.members();
                        members.sort_unstable();
                        Ok(intent.commitment() == proposal.0
                            && request.group_id() == group
                            && request.author() == author.0
                            && request.sequence() == sequence
                            && members == progress.plan.members()
                            && *request.policy() == expected_history
                            && !membership.is_directory_compaction())
                    })?
                    .ok_or(Error::Unauthorized)?;
                journal.decide(
                    id,
                    true,
                    Some(now.checked_add(120).ok_or(Error::Limit)?),
                    true,
                )?;
                json!({"approved":Identifier(id)})
            }
            Command::PendingApprovals { after, limit } => {
                return self
                    .owner
                    .approval_policy_mut()
                    .journal()?
                    .pending(after.map(|v| v.0), limit);
            }
            Command::DecideApproval {
                approval_id,
                allow,
                expires,
                pending_only,
            } => {
                return self.owner.approval_policy_mut().journal()?.decide(
                    approval_id.0,
                    allow,
                    expires,
                    pending_only,
                );
            }
            Command::RevokeApproval { approval_id } => {
                return self
                    .owner
                    .approval_policy_mut()
                    .journal()?
                    .revoke(approval_id.0);
            }
            Command::TickApprovals {} => return self.owner.approval_policy_mut().journal()?.tick(),
            Command::Enrollment { command } => {
                return self
                    .enrollment
                    .as_mut()
                    .ok_or(Error::Unauthorized)?
                    .execute(command);
            }
        }))
    }
}
