use crate::{
    account::{self, Account},
    bootstrap::{self, Bootstrap},
    endpoint::{Command, Endpoint, Mode, Open},
    host::{Delivery, Governance, KeysTransfer, TransportTransfer},
    owner::{self, ApprovalTransfer, Owner, OwnerInfo},
    records::{self, RecordStore},
    wire::{code, Reply},
};
#[cfg(not(target_arch = "wasm32"))]
use crate::wire::MAX_INPUT;
#[cfg(not(target_arch = "wasm32"))]
use coppice_client::identity::MAX_REQUEST_BYTES;
use coppice_client::{
    mobile::MobileKeyStore, AuthorityTransport, Error, GovernanceContact, Id, RemoteMembership,
    ReplicatedDelivery, Result, SealedAuthorityTransport,
};
use serde_json::json;
#[cfg(not(target_arch = "wasm32"))]
use std::{
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{
        mpsc::{sync_channel, SyncSender},
        Mutex,
    },
    thread::{self, JoinHandle},
};
use std::{
    cell::Cell,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};
use zeroize::Zeroizing;

thread_local! {static IN_WORKER: Cell<bool> = const {Cell::new(false)};}
static ALLOCATED: AtomicUsize = AtomicUsize::new(0);
pub fn reentrant() -> bool {
    IN_WORKER.with(Cell::get)
}
struct Slot;
impl Slot {
    fn reserve() -> std::result::Result<Self, Failure> {
        ALLOCATED
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < 8).then_some(n + 1)
            })
            .map_err(|_| Failure::Busy)?;
        Ok(Self)
    }
}
impl Drop for Slot {
    fn drop(&mut self) {
        ALLOCATED.fetch_sub(1, Ordering::SeqCst);
    }
}
#[derive(Clone, Copy)]
pub enum Failure {
    Busy,
    Closed,
    Reentrant,
    Failed,
    Invalid,
}
impl Failure {
    pub fn name(self) -> &'static str {
        match self {
            Self::Busy => "busy",
            Self::Closed => "closed",
            Self::Reentrant => "reentrant",
            Self::Failed => "worker_failed",
            Self::Invalid => "malformed",
        }
    }
    pub fn status(self) -> i32 {
        match self {
            Self::Busy => 3,
            Self::Closed => 2,
            Self::Reentrant => 5,
            Self::Failed => 4,
            Self::Invalid => 1,
        }
    }
}
type Answer = (i32, Zeroizing<Vec<u8>>);
pub fn answer(result: Result<Reply>) -> Answer {
    let (status, reply) = match result {
        Ok(mut reply) => (0, Reply(json!({"ok":reply.0.take()}))),
        Err(error) => (1, Reply(json!({"error":code(&error)}))),
    };
    match reply.encode() {
        Ok(bytes) => (status, bytes),
        Err(_) => (1, Zeroizing::new(br#"{"error":"limit"}"#.to_vec())),
    }
}
#[derive(Clone)]
enum GovernanceRoute {
    Remote(Governance),
    Local { worker: Arc<Worker>, route: Id },
}
impl AuthorityTransport for GovernanceRoute {
    fn owner_route_changed(&mut self, route: Id) -> Result<()> {
        match self {
            Self::Remote(host) => host.owner_route_changed(route),
            Self::Local {
                route: expected, ..
            } if route == *expected => Ok(()),
            _ => Err(Error::Unauthorized),
        }
    }
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Remote(host) => host.exchange(request),
            Self::Local { worker, .. } => worker.owner_rpc(request).map(|b| b.to_vec()),
        }
    }
}
type Client = Endpoint<
    MobileKeyStore,
    ReplicatedDelivery<Delivery>,
    RemoteMembership<SealedAuthorityTransport<GovernanceRoute>>,
>;
enum Session {
    Client(Box<Client>),
    Owner(Box<Owner<MobileKeyStore>>),
    Bootstrap(Box<Bootstrap<MobileKeyStore>>),
    Account(Box<Account<MobileKeyStore>>),
    Records(Box<RecordStore<MobileKeyStore>>),
}
impl Session {
    fn initial(&mut self) -> Result<Reply> {
        match self {
            Self::Client(c) => c.execute(Command::Status),
            Self::Owner(o) => o.execute(owner::Command::Status),
            Self::Bootstrap(b) => b.execute(bootstrap::Command::Status),
            Self::Account(a) => a.execute(account::Command::Status),
            Self::Records(r) => r.execute(records::Command::Status),
        }
    }
    fn owner_info(&self) -> Option<OwnerInfo> {
        match self {
            Self::Owner(o) => Some(o.info()),
            _ => None,
        }
    }
    fn execute(&mut self, input: Input) -> Result<Reply> {
        let bytes = match input {
            Input::Json(bytes) => bytes,
            Input::AccountRequest { metadata, body } => {
                return match self {
                    Self::Account(account) => account.request(
                        serde_json::from_slice(&metadata).map_err(|_| Error::Malformed)?,
                        body,
                    ),
                    _ => Err(Error::Unauthorized),
                };
            }
        };
        match self {
            Self::Client(c) => {
                c.execute(serde_json::from_slice(&bytes).map_err(|_| Error::Malformed)?)
            }
            Self::Owner(o) => {
                o.execute(serde_json::from_slice(&bytes).map_err(|_| Error::Malformed)?)
            }
            Self::Bootstrap(b) => {
                b.execute(serde_json::from_slice(&bytes).map_err(|_| Error::Malformed)?)
            }
            Self::Account(a) => {
                a.execute(serde_json::from_slice(&bytes).map_err(|_| Error::Malformed)?)
            }
            Self::Records(r) => {
                r.execute(serde_json::from_slice(&bytes).map_err(|_| Error::Malformed)?)
            }
        }
    }
    fn rpc(&mut self, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        match self {
            Self::Owner(o) => o.rpc(bytes).map(Zeroizing::new),
            _ => Err(Error::Unauthorized),
        }
    }
}
enum Input {
    Json(Zeroizing<Vec<u8>>),
    AccountRequest {
        metadata: Zeroizing<Vec<u8>>,
        body: Zeroizing<Vec<u8>>,
    },
}
#[cfg(not(target_arch = "wasm32"))]
enum Work {
    Call(Input, SyncSender<Answer>),
    OwnerRpc(Zeroizing<Vec<u8>>, SyncSender<Result<Zeroizing<Vec<u8>>>>),
    Stop,
}
#[cfg(not(target_arch = "wasm32"))]
pub struct Worker {
    sender: SyncSender<Work>,
    closed: Mutex<bool>,
    thread: Mutex<Option<JoinHandle<()>>>,
    owner: Option<OwnerInfo>,
    _slot: Slot,
}
impl Worker {
    pub fn open(
        bytes: Zeroizing<Vec<u8>>,
        keys: KeysTransfer,
        host: TransportTransfer,
    ) -> std::result::Result<(Self, Answer), Failure> {
        Self::start(move || {
            let spec: Open = serde_json::from_slice(&bytes).map_err(|_| Error::Malformed)?;
            let local = spec.local_owner.map(crate::local_owner).transpose()?;
            let validate_local = |group,
                                  anchor: &[u8],
                                  contact: &GovernanceContact|
             -> Result<()> {
                if let Some(worker) = &local {
                    let info = worker.owner.as_ref().ok_or(Error::Unauthorized)?;
                    if info.group != group || info.anchor != anchor || info.route != contact.route()
                    {
                        return Err(Error::Unauthorized);
                    }
                }
                Ok(())
            };
            if let Mode::Create { bootstrap, .. } = &spec.mode {
                let config = coppice_client::GroupConfig::from_secret_bytes(&bootstrap.0)?;
                let anchor = config.delivery_config().authority_key;
                let contact = GovernanceContact::from_public_bytes(&spec.owner_contact.0, &anchor)?;
                validate_local(config.group_id(), &anchor, &contact)?;
            }
            let (delivery, remote) = host.adapters(spec.server.0, spec.together);
            let endpoint = Endpoint::open(&spec, keys.build(), |client| {
                let (contact, anchor) = match client.owner_contact()? {
                    Some(v) => v,
                    None => {
                        let anchor = client.delivery_config()?.authority_key;
                        (
                            GovernanceContact::from_public_bytes(&spec.owner_contact.0, &anchor)?,
                            anchor,
                        )
                    }
                };
                validate_local(client.group_id()?, &anchor, &contact)?;
                let route = match &local {
                    Some(worker) => GovernanceRoute::Local {
                        worker: worker.clone(),
                        route: contact.route(),
                    },
                    None => GovernanceRoute::Remote(remote),
                };
                Ok((
                    (
                        ReplicatedDelivery::new(delivery.clone()),
                        ReplicatedDelivery::new(delivery),
                    ),
                    RemoteMembership::new(SealedAuthorityTransport::new(
                        route.clone(),
                        contact.clone(),
                        &anchor,
                    )?),
                    SealedAuthorityTransport::new(route, contact, &anchor)?,
                ))
            })?;
            Ok(Session::Client(Box::new(endpoint)))
        })
    }
    pub fn open_owner(
        bytes: Zeroizing<Vec<u8>>,
        keys: KeysTransfer,
        policy: ApprovalTransfer,
    ) -> std::result::Result<(Self, Answer), Failure> {
        Self::start(move || {
            let spec = serde_json::from_slice(&bytes).map_err(|_| Error::Malformed)?;
            Ok(Session::Owner(Box::new(Owner::open(
                spec,
                keys.build(),
                policy,
            )?)))
        })
    }
    pub fn open_bootstrap(
        bytes: Zeroizing<Vec<u8>>,
        keys: KeysTransfer,
    ) -> std::result::Result<(Self, Answer), Failure> {
        Self::start(move || {
            let spec = serde_json::from_slice(&bytes).map_err(|_| Error::Malformed)?;
            Ok(Session::Bootstrap(Box::new(Bootstrap::open(
                spec,
                keys.build(),
            )?)))
        })
    }
    pub fn open_account(
        bytes: Zeroizing<Vec<u8>>,
        keys: KeysTransfer,
    ) -> std::result::Result<(Self, Answer), Failure> {
        Self::start(move || {
            let spec = serde_json::from_slice(&bytes).map_err(|_| Error::Malformed)?;
            Ok(Session::Account(Box::new(Account::open(
                spec,
                keys.build(),
            )?)))
        })
    }
    pub fn open_records(
        bytes: Zeroizing<Vec<u8>>,
        keys: KeysTransfer,
    ) -> std::result::Result<(Self, Answer), Failure> {
        Self::start(move || {
            let spec = serde_json::from_slice(&bytes).map_err(|_| Error::Malformed)?;
            Ok(Session::Records(Box::new(RecordStore::open(
                spec,
                keys.build(),
            )?)))
        })
    }
    pub fn is_owner(&self) -> bool {
        self.owner.is_some()
    }
}
#[cfg(not(target_arch = "wasm32"))]
impl Worker {
    fn start(
        open: impl FnOnce() -> Result<Session> + Send + 'static,
    ) -> std::result::Result<(Self, Answer), Failure> {
        if reentrant() {
            return Err(Failure::Reentrant);
        }
        let slot = Slot::reserve()?;
        let (sender, receiver) = sync_channel(2);
        let (ready, initialized) = sync_channel(1);
        let thread = thread::Builder::new()
            .name("coppice-worker".into())
            .spawn(move || {
                IN_WORKER.with(|v| v.set(true));
                let opened = catch_unwind(AssertUnwindSafe(open));
                let mut session = match opened {
                    Ok(Ok(mut session)) => {
                        let initial = answer(session.initial());
                        if ready.send(Ok((initial, session.owner_info()))).is_err() {
                            return;
                        }
                        session
                    }
                    Ok(Err(error)) => {
                        let _ = ready.send(Ok((answer(Err(error)), None)));
                        return;
                    }
                    Err(_) => {
                        let _ = ready.send(Err(Failure::Failed));
                        return;
                    }
                };
                for work in receiver {
                    match work {
                        Work::Stop => break,
                        Work::Call(input, response) => {
                            match catch_unwind(AssertUnwindSafe(|| session.execute(input))) {
                                Ok(result) => {
                                    let _ = response.send(answer(result));
                                }
                                Err(_) => {
                                    let _ = response.send((
                                        4,
                                        Zeroizing::new(br#"{"error":"worker_failed"}"#.to_vec()),
                                    ));
                                    break;
                                }
                            }
                        }
                        Work::OwnerRpc(bytes, response) => {
                            match catch_unwind(AssertUnwindSafe(|| session.rpc(&bytes))) {
                                Ok(result) => {
                                    let _ = response.send(result);
                                }
                                Err(_) => {
                                    let _ = response.send(Err(Error::State));
                                    break;
                                }
                            }
                        }
                    }
                }
            })
            .map_err(|_| Failure::Failed)?;
        let initial = initialized.recv().map_err(|_| Failure::Failed)?;
        let (result, owner) = match initial {
            Ok((r, o)) => (Ok(r), o),
            Err(e) => (Err(e), None),
        };
        let worker = Self {
            sender,
            closed: Mutex::new(false),
            thread: Mutex::new(Some(thread)),
            owner,
            _slot: slot,
        };
        result.map(|r| (worker, r))
    }
    fn submit(&self, work: Work) -> std::result::Result<(), Failure> {
        let closed = self.closed.lock().map_err(|_| Failure::Failed)?;
        if *closed {
            return Err(Failure::Closed);
        }
        self.sender.try_send(work).map_err(|e| match e {
            std::sync::mpsc::TrySendError::Full(_) => Failure::Busy,
            _ => Failure::Closed,
        })
    }
    pub fn call(&self, bytes: Zeroizing<Vec<u8>>) -> std::result::Result<Answer, Failure> {
        if reentrant() {
            return Err(Failure::Reentrant);
        }
        if bytes.len() > MAX_INPUT {
            return Err(Failure::Invalid);
        }
        let (response, wait) = sync_channel(1);
        self.submit(Work::Call(Input::Json(bytes), response))?;
        wait.recv().map_err(|_| Failure::Closed)
    }
    pub fn account_request(
        &self,
        metadata: Zeroizing<Vec<u8>>,
        body: Zeroizing<Vec<u8>>,
    ) -> std::result::Result<Answer, Failure> {
        if reentrant() {
            return Err(Failure::Reentrant);
        }
        if metadata.is_empty() || metadata.len() > MAX_INPUT || body.len() > MAX_REQUEST_BYTES {
            return Err(Failure::Invalid);
        }
        let (response, wait) = sync_channel(1);
        self.submit(Work::Call(
            Input::AccountRequest { metadata, body },
            response,
        ))?;
        wait.recv().map_err(|_| Failure::Closed)
    }
    /// The local adapter and sealed-only host entry point use this path. Owner sessions have
    /// no outgoing route, so SDK scheduling cannot form a wait cycle. Foreign
    /// callbacks still cannot reenter ANY public handle API.
    pub fn owner_rpc(&self, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if !self.is_owner() || bytes.is_empty() || bytes.len() > crate::wire::MAX_OUTPUT {
            return Err(Error::Unauthorized);
        }
        let (response, wait) = sync_channel(1);
        self.submit(Work::OwnerRpc(Zeroizing::new(bytes.to_vec()), response))
            .map_err(|_| Error::Storage("native_transport".into()))?;
        wait.recv()
            .map_err(|_| Error::Storage("native_transport".into()))?
    }
    pub fn close(&self) -> std::result::Result<(), Failure> {
        if reentrant() {
            return Err(Failure::Reentrant);
        }
        {
            let mut closed = self.closed.lock().map_err(|_| Failure::Failed)?;
            if *closed {
                return Ok(());
            }
            *closed = true;
        }
        // Never hold the registry/submission lock while waiting on callbacks.
        let _ = self.sender.send(Work::Stop);
        if let Some(thread) = self.thread.lock().map_err(|_| Failure::Failed)?.take() {
            thread.join().map_err(|_| Failure::Failed)?;
        }
        Ok(())
    }
}
#[cfg(not(target_arch = "wasm32"))]
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.close();
    }
}
#[cfg(target_arch = "wasm32")]
mod inline;
#[cfg(target_arch = "wasm32")]
pub use inline::Worker;
