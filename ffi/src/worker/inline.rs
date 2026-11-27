//! Serialized handles for wasm32-unknown-unknown, which has a single thread and no worker
//! threads. Each handle keeps its session in place and runs one operation to completion on the
//! caller's stack. Host callbacks run inside the operation and are refused reentry exactly as
//! on a native worker thread. A panic aborts the module instance; the host must discard it and
//! reopen protected state in a new instance, as after a native worker failure.
use super::{answer, Answer, Failure, Input, OwnerInfo, Session, Slot, IN_WORKER};
use crate::wire::{MAX_INPUT, MAX_OUTPUT};
use coppice_client::{identity::MAX_REQUEST_BYTES, Error, Result};
use std::cell::RefCell;
use zeroize::Zeroizing;

pub struct Worker {
    session: RefCell<Option<Session>>,
    pub(super) owner: Option<OwnerInfo>,
    _slot: Slot,
}
// SAFETY: without the atomics target feature a wasm32 module instance has exactly one thread,
// so the handle registry's Send/Sync bounds never move a session between threads. A threaded
// build does not compile.
#[cfg(not(target_feature = "atomics"))]
unsafe impl Send for Worker {}
#[cfg(not(target_feature = "atomics"))]
unsafe impl Sync for Worker {}

/// Marks the duration of SDK work so that host callbacks cannot reenter any handle.
struct Inside(bool);
impl Inside {
    fn enter() -> Self {
        Self(IN_WORKER.with(|v| v.replace(true)))
    }
}
impl Drop for Inside {
    fn drop(&mut self) {
        IN_WORKER.with(|v| v.set(self.0));
    }
}

impl Worker {
    pub(super) fn start(
        open: impl FnOnce() -> Result<Session> + Send + 'static,
    ) -> std::result::Result<(Self, Answer), Failure> {
        if super::reentrant() {
            return Err(Failure::Reentrant);
        }
        let slot = Slot::reserve()?;
        let inside = Inside::enter();
        let (session, initial, owner) = match open() {
            Ok(mut session) => {
                let initial = answer(session.initial());
                let owner = session.owner_info();
                (Some(session), initial, owner)
            }
            Err(error) => (None, answer(Err(error)), None),
        };
        drop(inside);
        Ok((
            Self {
                session: RefCell::new(session),
                owner,
                _slot: slot,
            },
            initial,
        ))
    }
    fn run<T>(
        &self,
        work: impl FnOnce(&mut Session) -> T,
    ) -> std::result::Result<T, Failure> {
        let mut slot = self
            .session
            .try_borrow_mut()
            .map_err(|_| Failure::Reentrant)?;
        let session = slot.as_mut().ok_or(Failure::Closed)?;
        let _inside = Inside::enter();
        Ok(work(session))
    }
    pub fn call(&self, bytes: Zeroizing<Vec<u8>>) -> std::result::Result<Answer, Failure> {
        if super::reentrant() {
            return Err(Failure::Reentrant);
        }
        if bytes.len() > MAX_INPUT {
            return Err(Failure::Invalid);
        }
        self.run(|session| answer(session.execute(Input::Json(bytes))))
    }
    pub fn account_request(
        &self,
        metadata: Zeroizing<Vec<u8>>,
        body: Zeroizing<Vec<u8>>,
    ) -> std::result::Result<Answer, Failure> {
        if super::reentrant() {
            return Err(Failure::Reentrant);
        }
        if metadata.is_empty() || metadata.len() > MAX_INPUT || body.len() > MAX_REQUEST_BYTES {
            return Err(Failure::Invalid);
        }
        self.run(|session| answer(session.execute(Input::AccountRequest { metadata, body })))
    }
    /// The local governance adapter calls this from inside another handle's operation. Owner
    /// sessions have no outgoing route, so this nesting cannot form a cycle.
    pub fn owner_rpc(&self, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if !self.is_owner() || bytes.is_empty() || bytes.len() > MAX_OUTPUT {
            return Err(Error::Unauthorized);
        }
        self.run(|session| session.rpc(bytes))
            .map_err(|_| Error::Storage("native_transport".into()))?
    }
    pub fn close(&self) -> std::result::Result<(), Failure> {
        if super::reentrant() {
            return Err(Failure::Reentrant);
        }
        let mut slot = self
            .session
            .try_borrow_mut()
            .map_err(|_| Failure::Reentrant)?;
        let _inside = Inside::enter();
        drop(slot.take());
        Ok(())
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        let _inside = Inside::enter();
        drop(self.session.get_mut().take());
    }
}
