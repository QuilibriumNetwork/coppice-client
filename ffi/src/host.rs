use crate::wire::MAX_OUTPUT;
use coppice_client::{AuthorityTransport, DeliveryTransport, Error, Id, Result};
use std::{cell::Cell, ffi::c_void, rc::Rc};

/// Synchronous bounded callbacks, called only by the endpoint's private worker.
/// The routing identity comes from trusted release configuration or verified owner
/// succession. Governance requests are sealed by Rust before this callback runs.
#[repr(C)]
pub struct TransportCallbacks {
    /// Owned context, retained until all endpoint work has stopped.
    pub context: *mut c_void,
    /// 0 = credential-free delivery RPC; 1 = sealed owner RPC. Return 1 on success.
    /// 2 = several of kind 0, only for an endpoint opened with `together`.
    pub exchange: unsafe extern "C" fn(
        *mut c_void,
        u32,
        *const u8,
        *const u8,
        usize,
        *mut u8,
        usize,
        *mut usize,
    ) -> i32,
    /// Release context exactly once; must be callable from any thread.
    pub release: unsafe extern "C" fn(*mut c_void),
}
struct Host {
    callbacks: TransportCallbacks,
    active: Cell<bool>,
}
impl Host {
    fn exchange(&self, kind: u32, route: Id, bytes: &[u8]) -> Result<Vec<u8>> {
        if bytes.len() > MAX_OUTPUT || self.active.replace(true) {
            return Err(Error::Limit);
        }
        struct Reset<'a>(&'a Cell<bool>);
        impl Drop for Reset<'_> {
            fn drop(&mut self) {
                self.0.set(false);
            }
        }
        let _reset = Reset(&self.active);
        let mut response = vec![0; MAX_OUTPUT];
        let mut length = 0;
        // SAFETY: callbacks were adopted under the open ABI contract; buffers and
        // route are borrowed only for this call, with their exact capacities.
        let status = unsafe {
            (self.callbacks.exchange)(
                self.callbacks.context,
                kind,
                route.as_ptr(),
                bytes.as_ptr(),
                bytes.len(),
                response.as_mut_ptr(),
                response.len(),
                &mut length,
            )
        };
        if status != 1 || length > response.len() {
            return Err(Error::Storage("native_transport".into()));
        }
        response.truncate(length);
        Ok(response)
    }
}
impl Drop for Host {
    fn drop(&mut self) {
        unsafe { (self.callbacks.release)(self.callbacks.context) }
    }
}
#[derive(Clone)]
pub struct Delivery {
    host: Rc<Host>,
    server: Id,
    together: bool,
}
#[derive(Clone)]
pub struct Governance {
    host: Rc<Host>,
    route: Id,
}
impl DeliveryTransport for Delivery {
    fn server_identity(&self) -> Id {
        self.server
    }
    fn exchange(&mut self, bytes: &[u8]) -> Result<Vec<u8>> {
        self.host.exchange(0, self.server, bytes)
    }
    fn exchange_many(&mut self, requests: &[Vec<u8>]) -> Vec<Result<Vec<u8>>> {
        let mut results = Vec::with_capacity(requests.len());
        let mut rest = requests;
        while let [first, more @ ..] = rest {
            // As many as fit into one call.
            let mut size = 4 + first.len();
            let fitting = more.iter().take_while(|request| {
                size += 4 + request.len();
                size <= MAX_OUTPUT
            });
            let count = 1 + fitting.count();
            if !self.together || count == 1 {
                results.push(self.exchange(first));
                rest = more;
            } else {
                match self.host.exchange(2, self.server, &frame(&rest[..count])) {
                    Ok(answers) => results.extend(unframe(&answers, count)),
                    Err(e) => results.push(Err(e)),
                }
                rest = &rest[count..];
            }
            if results.iter().any(Result::is_err) {
                break;
            }
        }
        results
    }
}
/// Each with its length before it, four bytes, the highest first.
fn frame(requests: &[Vec<u8>]) -> Vec<u8> {
    let mut framed = Vec::with_capacity(requests.iter().map(|r| 4 + r.len()).sum());
    for request in requests {
        framed.extend((request.len() as u32).to_be_bytes());
        framed.extend(request);
    }
    framed
}
/// The same for the answers, with a length of `u32::MAX` for a request that failed.
fn unframe(mut answers: &[u8], count: usize) -> Vec<Result<Vec<u8>>> {
    let mut results = Vec::with_capacity(count);
    for _ in 0..count {
        let Some((length, rest)) = answers.split_first_chunk() else {
            results.push(Err(Error::Malformed));
            return results;
        };
        answers = rest;
        let length = u32::from_be_bytes(*length);
        if length == u32::MAX {
            results.push(Err(Error::Storage("native_transport".into())));
            continue;
        }
        let Some((answer, rest)) = answers.split_at_checked(length as usize) else {
            results.push(Err(Error::Malformed));
            return results;
        };
        results.push(Ok(answer.to_vec()));
        answers = rest;
    }
    if !answers.is_empty() {
        return vec![Err(Error::Malformed)];
    }
    results
}
impl AuthorityTransport for Governance {
    fn owner_route_changed(&mut self, route: Id) -> Result<()> {
        self.route = route;
        Ok(())
    }
    fn exchange(&mut self, bytes: &[u8]) -> Result<Vec<u8>> {
        self.host.exchange(1, self.route, bytes)
    }
}

/// Move a foreign context exactly once, constructing its non-Send adapter on the worker.
pub struct TransportTransfer(Option<TransportCallbacks>);
// SAFETY: the ABI requires context transfer and release from any thread. Actual
// exchange calls are serialized on the worker; no thread shares the callbacks.
unsafe impl Send for TransportTransfer {}
impl TransportTransfer {
    pub unsafe fn new(callbacks: TransportCallbacks) -> Self {
        Self(Some(callbacks))
    }
    pub fn adapters(mut self, server: Id, together: bool) -> (Delivery, Governance) {
        let host = Rc::new(Host {
            callbacks: self.0.take().expect("owned callbacks"),
            active: Cell::new(false),
        });
        (
            Delivery {
                host: host.clone(),
                server,
                together,
            },
            Governance {
                host,
                route: [0; 32],
            },
        )
    }
}
impl Drop for TransportTransfer {
    fn drop(&mut self) {
        if let Some(c) = self.0.take() {
            unsafe { (c.release)(c.context) }
        }
    }
}
pub struct KeysTransfer(Option<coppice_client::mobile::KeyStoreCallbacks>);
// SAFETY: same ownership/transfer requirement as TransportTransfer. MobileKeyStore
// itself remains non-Send and is created and dropped on the worker.
unsafe impl Send for KeysTransfer {}
impl KeysTransfer {
    pub unsafe fn new(callbacks: coppice_client::mobile::KeyStoreCallbacks) -> Self {
        Self(Some(callbacks))
    }
    pub fn build(mut self) -> coppice_client::mobile::MobileKeyStore {
        unsafe {
            coppice_client::mobile::MobileKeyStore::from_callbacks(
                self.0.take().expect("owned callbacks"),
            )
        }
    }
}
impl Drop for KeysTransfer {
    fn drop(&mut self) {
        if let Some(c) = self.0.take() {
            unsafe { (c.release)(c.context) }
        }
    }
}
