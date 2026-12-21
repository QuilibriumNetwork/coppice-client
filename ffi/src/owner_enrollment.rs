//! Private enrollment on the member-held owner worker.
use crate::{
    storage::{companion_location, Lease, SharedKeys},
    wire::{Bytes, Identifier, Reply},
};
use coppice_client::{
    enrollment::{AdmittedDevice, CohortProgress, EnrollmentMailbox, EnrollmentScope, PublicationTask},
    identity::{AccountStatement, GroupDeviceBinding},
    EnrollmentLimits, Error, Id, InventoryPlan, JoinRequest, KeyStore, KeyStoreWitness,
    PrivateEnrollment, Result, SqliteStore,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::Path;
use zeroize::Zeroizing;

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    application: String,
    deployment: Identifier,
    accounts: Vec<Identifier>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) owner_managed: bool,
}
impl Config {
    pub fn scope(&self, group: Id, route: Id) -> Result<EnrollmentScope> {
        if self.accounts.is_empty()
            || self.accounts.len() > 2
            || (self.owner_managed && self.accounts.len() != 1)
        {
            return Err(Error::Limit);
        }
        let scope = EnrollmentScope {
            application: self.application.clone(),
            deployment: self.deployment.0,
            group,
            owner_route: route,
            accounts: self.accounts.iter().map(|v| v.0).collect(),
        };
        scope.target()?;
        Ok(scope)
    }
}
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Status,
    Accounts,
    ManagedRoster,
    AdvanceManagedChannel {
        author: Identifier,
        base: Option<Identifier>,
        tickets: u32,
    },
    ReplaceAccounts {
        expected: u64,
        accounts: Vec<Identifier>,
    },
    PauseMember {
        author: Identifier,
        member: Identifier,
    },
    ReadmitMember {
        member: Identifier,
    },
    PausedMembers,
    AccountStatus {
        account: Identifier,
    },
    Observe {
        statement: AccountStatement,
        fresh_until: u64,
    },
    ObserveChain {
        statements: Vec<AccountStatement>,
        fresh_until: Option<u64>,
    },
    Admit {
        binding: GroupDeviceBinding,
        offer: Bytes,
    },
    ShareMemberRecord {
        binding: GroupDeviceBinding,
        offer: Bytes,
    },
    Claim {
        member: Identifier,
        work: Identifier,
    },
    Deliver {
        bytes: Bytes,
    },
    SchedulePublication {
        operation: Identifier,
        plan: Bytes,
        members: Vec<Identifier>,
        publisher: Identifier,
        producer: Identifier,
        tickets: u32,
    },
    PublicationStatus {
        operation: Identifier,
    },
    PublicationTasks {
        after: Option<Identifier>,
        limit: usize,
    },
    BeginCohort {
        operation: Identifier,
        members: Vec<Identifier>,
        tickets: u32,
    },
    CohortStatus {
        operation: Identifier,
    },
    PendingCohorts {
        after: Option<Identifier>,
        limit: usize,
    },
    AdvanceCohort {
        operation: Identifier,
    },
    CancelCohort {
        operation: Identifier,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    version: u32,
    scope: EnrollmentScope,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    owner_managed: bool,
}
type Database<K> = SqliteStore<KeyStoreWitness<SharedKeys<K>>>;
pub struct Mailbox<K: KeyStore> {
    inner: EnrollmentMailbox<Database<K>, Database<K>>,
    keys: SharedKeys<K>,
    name: String,
    scope: EnrollmentScope,
    owner_managed: bool,
    _leases: [Lease; 2],
}
impl<K: KeyStore> Mailbox<K> {
    pub(super) fn managed(&mut self) -> Result<&mut EnrollmentMailbox<Database<K>, Database<K>>> {
        self.check()?;
        if !self.owner_managed {
            return Err(Error::Unauthorized);
        }
        Ok(&mut self.inner)
    }
    pub fn validate(path: &Path, namespace: &str, config: &Config) -> Result<()> {
        companion_location(path, namespace, "enrollment-auth")?;
        companion_location(path, namespace, "enrollment")?;
        config.scope([1; 32], [1; 32])?;
        Ok(())
    }
    pub fn open(
        path: &Path,
        namespace: &str,
        mut keys: SharedKeys<K>,
        scope: EnrollmentScope,
        owner_managed: bool,
        create: bool,
    ) -> Result<Self> {
        let (auth_path, auth_ns) = companion_location(path, namespace, "enrollment-auth")?;
        let (queue_path, queue_ns) = companion_location(path, namespace, "enrollment")?;
        let leases = [Lease::acquire(&auth_path)?, Lease::acquire(&queue_path)?];
        let name = format!("{auth_ns}/enrollment-v1");
        let prior = keys.read(&name)?;
        if create {
            if prior.is_some()
                || crate::platform::try_exists(&auth_path).map_err(|_| Error::State)?
                || crate::platform::try_exists(&queue_path).map_err(|_| Error::State)?
            {
                return Err(Error::Conflict);
            }
            let bytes = Zeroizing::new(
                serde_json::to_vec(&Metadata {
                    version: 1,
                    scope: scope.clone(),
                    owner_managed,
                })
                .map_err(|_| Error::State)?,
            );
            if bytes.len() > 4096 || !keys.compare_exchange(&name, None, &bytes)? {
                return Err(Error::Conflict);
            }
        } else {
            if !crate::platform::is_file(&auth_path) || !crate::platform::is_file(&queue_path) {
                return Err(Error::Unauthorized);
            }
            Self::metadata(
                &prior.ok_or(Error::Unauthorized)?.secret,
                &scope,
                owner_managed,
            )?;
        }
        let auth = SqliteStore::open_with_key_store(&auth_path, keys.clone(), &auth_ns)?;
        let queue = SqliteStore::open_with_key_store(&queue_path, keys.clone(), &queue_ns)?;
        let open = match (owner_managed, create) {
            (true, true) => EnrollmentMailbox::create_managed,
            (true, false) => EnrollmentMailbox::open_managed,
            (false, true) => EnrollmentMailbox::create,
            (false, false) => EnrollmentMailbox::open,
        };
        let inner = open(auth, queue, scope.clone(), EnrollmentLimits::default())?;
        let result = Self {
            inner,
            keys,
            name,
            scope,
            owner_managed,
            _leases: leases,
        };
        result.check()?;
        Ok(result)
    }
    fn metadata(bytes: &[u8], scope: &EnrollmentScope, owner_managed: bool) -> Result<()> {
        let m: Metadata = serde_json::from_slice(bytes).map_err(|_| Error::State)?;
        if m.version != 1 || &m.scope != scope || m.owner_managed != owner_managed {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    fn check(&self) -> Result<()> {
        Self::metadata(
            &self
                .keys
                .read(&self.name)?
                .ok_or(Error::Unauthorized)?
                .secret,
            &self.scope,
            self.owner_managed,
        )
    }
    pub fn dispatch(&mut self, bytes: &[u8]) -> Option<Result<Vec<u8>>> {
        match self.check().and_then(|_| now()) {
            Ok(now) => self.inner.dispatch(bytes, now),
            Err(e) => Some(Err(e)),
        }
    }
    pub fn execute(&mut self, command: Command) -> Result<Reply> {
        self.check()?;
        let now = now()?;
        Ok(Reply(match command {
            Command::Status => {
                // Read the witnessed authorization and queue state, not just the
                // cached configuration, before describing this local mailbox.
                let mut result = json!({"application":self.scope.application,"deployment":Identifier(self.scope.deployment),"group":Identifier(self.scope.group),"owner_route":Identifier(self.scope.owner_route)});
                if self.owner_managed {
                    let access = accounts(self.inner.managed_accounts()?);
                    result["accounts"] = access["accounts"].clone();
                    result["revision"] = access["revision"].clone();
                    result["owner_managed"] = json!(true);
                } else {
                    self.inner.account_pin(self.scope.accounts[0])?;
                    result["accounts"] = json!(self
                        .scope
                        .accounts
                        .iter()
                        .copied()
                        .map(Identifier)
                        .collect::<Vec<_>>());
                }
                result
            }
            Command::Accounts => accounts(self.inner.managed_accounts()?),
            Command::AdvanceManagedChannel {
                author,
                base,
                tickets,
            } => cohort(self.inner.advance_managed_channel(
                author.0,
                base.map(|i| i.0),
                tickets,
                now,
            )?),
            Command::ManagedRoster => {
                let (revision, devices) = self.inner.managed_roster(now)?;
                let members: Vec<_> = devices.into_iter().map(|d| json!({
                    "member": Identifier(d.member), "account": Identifier(d.account), "device": Identifier(d.device)
                })).collect();
                json!({"revision":revision,"members":members})
            }
            Command::PauseMember { author, member } => {
                paused(self.inner.pause_member(author.0, member.0, now)?)
            }
            Command::ReadmitMember { member } => paused(self.inner.readmit_member(member.0, now)?),
            Command::PausedMembers => paused(self.inner.paused_members()?),
            Command::ReplaceAccounts {
                expected,
                accounts: roots,
            } => accounts(self.inner.replace_accounts(
                expected,
                roots.into_iter().map(|id| id.0).collect(),
                now,
            )?),
            Command::AccountStatus { account } => {
                let pin = self.inner.account_pin(account.0)?.map(|p| json!({"revision":p.revision,"digest":Identifier(p.digest),"fresh_until":p.fresh_until}));
                json!({"account":account,"pin":pin})
            }
            Command::Observe {
                statement,
                fresh_until,
            } => {
                self.inner.observe(statement, now, fresh_until)?;
                json!({})
            }
            Command::ObserveChain {
                statements,
                fresh_until,
            } => {
                self.inner.observe_chain(&statements, now, fresh_until)?;
                json!({})
            }
            Command::ShareMemberRecord { binding, offer } => {
                self.inner.share_member_record(
                    &binding,
                    &JoinRequest::from_private_bytes(&offer.0)?,
                    now,
                )?;
                json!({"shared":Identifier(binding.member)})
            }
            Command::Admit { binding, offer } => {
                self.inner
                    .admit(&binding, &JoinRequest::from_private_bytes(&offer.0)?, now)?;
                json!({})
            }
            Command::Claim { member, work } => {
                json!({"offer":Bytes(Zeroizing::new(self.inner.claim_offer(member.0, work.0, now)?.to_private_bytes()))})
            }
            Command::Deliver { bytes } => {
                self.inner
                    .deliver(&PrivateEnrollment::from_private_bytes(&bytes.0)?, now)?;
                json!({})
            }
            Command::SchedulePublication {
                operation,
                plan,
                members,
                publisher,
                producer,
                tickets,
            } => {
                let plan = InventoryPlan::from_private_bytes(&plan.0)?;
                // Bind the exact cohort to the native owner's reviewed selection.
                let mut members = members.into_iter().map(|v| v.0).collect::<Vec<_>>();
                members.sort();
                if members != plan.members() {
                    return Err(Error::Unauthorized);
                }
                let task = PublicationTask::new(
                    operation.0,
                    self.scope.group,
                    &plan,
                    publisher.0,
                    producer.0,
                    tickets,
                )?;
                self.inner.schedule_publication(task, now)?;
                let (task, forwarded) = self
                    .inner
                    .publication_status(operation.0)?
                    .ok_or(Error::State)?;
                json!({"task":task,"forwarded":forwarded})
            }
            Command::PublicationStatus { operation } => {
                json!({"publication":self.inner.publication_status(operation.0)?.map(|(task,forwarded)|json!({"task":task,"forwarded":forwarded}))})
            }
            Command::PublicationTasks { after, limit } => {
                json!({"tasks":self.inner.publication_tasks(None,after.map(|v|v.0),limit)?})
            }
            Command::BeginCohort {
                operation,
                members,
                tickets,
            } => {
                let members = members.into_iter().map(|v| v.0).collect::<Vec<_>>();
                cohort(
                    self.inner
                        .begin_cohort(operation.0, &members, tickets, now)?,
                )
            }
            Command::CohortStatus { operation } => {
                json!({"cohort":self.inner.cohort_status(operation.0)?.map(cohort)})
            }
            Command::PendingCohorts { after, limit } => {
                json!({"cohorts":self.inner.pending_cohorts(after.map(|v|v.0),limit)?.into_iter().map(cohort).collect::<Vec<_>>()})
            }
            Command::AdvanceCohort { operation } => {
                cohort(self.inner.advance_cohort(operation.0, now)?)
            }
            Command::CancelCohort { operation } => {
                cohort(self.inner.cancel_cohort(operation.0, now)?)
            }
        }))
    }
}
fn accounts(value: coppice_client::enrollment::EnrollmentAccounts) -> serde_json::Value {
    json!({"revision":value.revision,"accounts":value.accounts.into_iter().map(Identifier).collect::<Vec<_>>()})
}
fn paused(devices: Vec<AdmittedDevice>) -> serde_json::Value {
    let members: Vec<_> = devices.into_iter().map(|d| json!({
        "member": Identifier(d.member), "account": Identifier(d.account), "device": Identifier(d.device)
    })).collect();
    json!({"paused":members})
}
fn cohort(progress: CohortProgress) -> serde_json::Value {
    json!({"id":Identifier(progress.id),"plan":Bytes(Zeroizing::new(progress.plan.to_private_bytes())),"members":progress.plan.members().iter().copied().map(Identifier).collect::<Vec<_>>(),"tickets":progress.tickets,"total":progress.total,"completed":progress.completed,"cancelled":progress.cancelled,"current":progress.current,"waiting":progress.waiting.into_iter().map(Identifier).collect::<Vec<_>>()})
}
pub(super) fn now() -> Result<u64> {
    crate::platform::since_epoch().map(|d| d.as_secs())
}
