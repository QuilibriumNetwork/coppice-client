//! The request language of `coppice-desktop-host`, served by the native C ABI in-process.
//!
//! A web or Electron renderer client sends the same requests the Electron main process sends
//! the macOS desktop host: `capabilities`, `probe`, `identity`, `open`, `call`,
//! `account_request`, `owner_rpc` and `close`, with identical replies. Only this host assigns
//! storage paths and key namespaces, from a handle kind and a 64-hex slot chosen by the
//! application. Every handle is a native SDK handle; this module adds no protocol logic.
use crate::vault::Vault;
use coppice_client::{Id, KeyStore};
use coppice_mobile::{
    coppice_mobile_account_open, coppice_mobile_account_request, coppice_mobile_bootstrap_open,
    coppice_mobile_call, coppice_mobile_close, coppice_mobile_free, coppice_mobile_identity,
    coppice_mobile_open, coppice_mobile_owner_open, coppice_mobile_owner_rpc,
    coppice_mobile_records_open, ApprovalCallbacks, KeyStoreCallbacks, Response,
    TransportCallbacks,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::BTreeSet, ffi::c_void, path::PathBuf, ptr, slice};
use zeroize::{Zeroize, Zeroizing};

const MAX_RPC: usize = 8 * 1024 * 1024;
const MAX_JSON: usize = 4 * 1024 * 1024;
/// A request carries at most one 8 MiB body as hexadecimal plus its metadata.
pub const MAX_REQUEST: usize = 2 * MAX_RPC + MAX_JSON;

/// Synchronous host services, called only during an SDK operation and never reentrantly.
pub trait Services: Clone + Send + Sync + 'static {
    /// Exchange one bounded opaque frame. Kind 0 is delivery, 1 sealed owner governance and
    /// 2 owner hosting; `route` selects the pinned server or verified owner route.
    fn exchange(&self, kind: u32, route: &Id, body: &[u8], capacity: usize)
        -> Option<Zeroizing<Vec<u8>>>;
    /// Independently decide one complete owner proposal: `Some(true)` approves.
    fn authorize(&self, proposal: &[u8]) -> Option<bool>;
    /// Whether a named file exists in the host's private storage; `None` on failure.
    fn exists(&self, path: &std::path::Path) -> Option<bool>;
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Capabilities,
    Probe { kind: Role, slot: String },
    Identity { command: Value },
    Open { kind: Role, slot: String, config: Value },
    Call { handle: String, command: Value },
    #[serde(rename = "account_request")]
    SignAccountHttp { handle: String, metadata: Value, body: String },
    OwnerRpc { handle: String, body: String },
    Close { handle: String },
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Role {
    Endpoint,
    Owner,
    Bootstrap,
    Account,
    Records,
}

impl Role {
    fn label(self) -> &'static str {
        match self {
            Self::Endpoint => "endpoint",
            Self::Owner => "owner",
            Self::Bootstrap => "bootstrap",
            Self::Account => "account",
            Self::Records => "records",
        }
    }
}

fn wipe(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe),
        Value::Object(fields) => fields.values_mut().for_each(wipe),
        _ => (),
    }
}

fn encode(mut command: Value) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let result = serde_json::to_vec(&command);
    wipe(&mut command);
    let bytes = Zeroizing::new(result.map_err(|_| "malformed")?);
    if bytes.len() > MAX_JSON {
        return Err("limit");
    }
    Ok(bytes)
}

fn decode(body: String) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let body = Zeroizing::new(body);
    if body.len() > 2 * MAX_RPC {
        return Err("limit");
    }
    hex::decode(&*body)
        .map(Zeroizing::new)
        .map_err(|_| "malformed")
}

fn token(slot: &str) -> bool {
    slot.len() == 64
        && slot
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && slot.bytes().any(|b| b != b'0')
}

/// One handle's view of the vault: only names inside its own namespace.
struct Scoped {
    vault: Vault,
    namespace: String,
}

impl Scoped {
    fn callbacks(self) -> KeyStoreCallbacks {
        KeyStoreCallbacks {
            context: Box::into_raw(Box::new(self)).cast(),
            read: Self::read,
            compare_exchange: Self::compare_exchange,
            delete: Self::delete,
            release: release::<Self>,
        }
    }

    fn owns(&self, name: &str) -> bool {
        name.strip_prefix(&self.namespace)
            .is_some_and(|suffix| suffix.starts_with('/') || suffix.starts_with('.'))
    }

    unsafe fn name<'a>(name: *const u8, len: usize) -> Option<&'a str> {
        std::str::from_utf8(unsafe { slice::from_raw_parts(name, len) }).ok()
    }

    unsafe extern "C" fn read(
        ctx: *mut c_void,
        name: *const u8,
        len: usize,
        output: *mut u8,
        capacity: usize,
        written: *mut usize,
    ) -> i32 {
        let scoped = unsafe { &*ctx.cast::<Self>() };
        let Some(name) = (unsafe { Self::name(name, len) }).filter(|n| scoped.owns(n)) else {
            return -1;
        };
        match scoped.vault.read(name) {
            Ok(None) => {
                unsafe { *written = 0 };
                0
            }
            Ok(Some(value)) if capacity >= 32 + value.secret.len() => {
                let target = unsafe { slice::from_raw_parts_mut(output, 32 + value.secret.len()) };
                target[..32].copy_from_slice(&value.version);
                target[32..].copy_from_slice(&value.secret);
                unsafe { *written = target.len() };
                1
            }
            _ => -1,
        }
    }

    unsafe extern "C" fn compare_exchange(
        ctx: *mut c_void,
        name: *const u8,
        len: usize,
        expected: *const u8,
        data: *const u8,
        size: usize,
    ) -> i32 {
        let scoped = unsafe { &mut *ctx.cast::<Self>() };
        let Some(name) = (unsafe { Self::name(name, len) }).filter(|n| scoped.owns(n)) else {
            return -1;
        };
        let expected = unsafe { expected.cast::<Id>().as_ref() }.copied();
        let data = unsafe { slice::from_raw_parts(data, size) };
        scoped
            .vault
            .compare_exchange(name, expected, data)
            .map(i32::from)
            .unwrap_or(-1)
    }

    unsafe extern "C" fn delete(
        ctx: *mut c_void,
        name: *const u8,
        len: usize,
        expected: *const u8,
    ) -> i32 {
        let scoped = unsafe { &mut *ctx.cast::<Self>() };
        let Some(name) = (unsafe { Self::name(name, len) }).filter(|n| scoped.owns(n)) else {
            return -1;
        };
        let Some(expected) = (unsafe { expected.cast::<Id>().as_ref() }) else {
            return -1;
        };
        scoped
            .vault
            .delete(name, *expected)
            .map(i32::from)
            .unwrap_or(-1)
    }
}

unsafe extern "C" fn release<T>(ctx: *mut c_void) {
    drop(unsafe { Box::from_raw(ctx.cast::<T>()) });
}

unsafe extern "C" fn exchange<S: Services>(
    ctx: *mut c_void,
    kind: u32,
    route: *const u8,
    input: *const u8,
    len: usize,
    output: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> i32 {
    let services = unsafe { &*ctx.cast::<S>() };
    let route: &Id = unsafe { &*route.cast::<Id>() };
    let input = unsafe { slice::from_raw_parts(input, len) };
    let Some(reply) = services.exchange(kind, route, input, capacity) else {
        return -1;
    };
    if reply.is_empty() || reply.len() > capacity {
        return -1;
    }
    unsafe {
        ptr::copy_nonoverlapping(reply.as_ptr(), output, reply.len());
        *written = reply.len();
    }
    1
}

unsafe extern "C" fn authorize<S: Services>(ctx: *mut c_void, input: *const u8, len: usize) -> i32 {
    let services = unsafe { &*ctx.cast::<S>() };
    let input = unsafe { slice::from_raw_parts(input, len) };
    match services.authorize(input) {
        Some(true) => 1,
        Some(false) => 0,
        None => -1,
    }
}

fn convert(response: Response, binary: bool) -> Value {
    let data = unsafe { slice::from_raw_parts(response.data, response.length) };
    let value = if binary && response.status == 0 {
        json!({"ok":hex::encode(data)})
    } else {
        serde_json::from_slice(data).unwrap_or(json!({"error":"worker_failed"}))
    };
    unsafe { coppice_mobile_free(response.data, response.length) };
    json!({"status":response.status,"value":value})
}

/// The handles one module instance has opened, over one vault and one storage directory.
pub struct Host<S: Services> {
    directory: PathBuf,
    vault: Vault,
    services: S,
    handles: BTreeSet<u64>,
}

impl<S: Services> Host<S> {
    pub fn new(directory: PathBuf, vault: Vault, services: S) -> Self {
        Self {
            directory,
            vault,
            services,
            handles: BTreeSet::new(),
        }
    }

    /// Serve one request and return its reply, `{"status":…,"value":…}`. Request and reply
    /// buffers can hold secrets; the caller erases its copies.
    pub fn request(&mut self, bytes: &[u8]) -> Zeroizing<Vec<u8>> {
        let result = if bytes.is_empty() || bytes.len() > MAX_REQUEST {
            Err("limit")
        } else {
            serde_json::from_slice(bytes)
                .map_err(|_| "malformed")
                .and_then(|request| self.dispatch(request))
        };
        let mut result =
            result.unwrap_or_else(|error| json!({"status":1,"value":{"error":error}}));
        let encoded = serde_json::to_vec(&result)
            .unwrap_or_else(|_| br#"{"status":1,"value":{"error":"limit"}}"#.to_vec());
        wipe(&mut result);
        Zeroizing::new(encoded)
    }

    fn probe(&self, kind: Role, slot: &str) -> Result<Value, &'static str> {
        let suffixes: &[&str] = match kind {
            Role::Account => &[
                "account-v1",
                "account-device",
                "introductions/anchor",
                "introductions/messages",
            ],
            Role::Records => &["records-v1", "anchor", "messages"],
            Role::Bootstrap => &["bootstrap-v1", "bootstrap-kem"],
            Role::Endpoint => &["endpoint-v1", "anchor", "messages"],
            Role::Owner => return Err("malformed"),
        };
        if !token(slot) {
            return Err("malformed");
        }
        let namespace = format!("{}.{}", kind.label(), slot);
        let base = format!("{namespace}.sqlite");
        for suffix in ["", "-journal", ".introductions.sqlite", ".introductions.sqlite-journal"] {
            if self
                .services
                .exists(&self.directory.join(format!("{base}{suffix}")))
                .ok_or("storage")?
            {
                return Ok(json!({"present":true}));
            }
        }
        for suffix in suffixes {
            if self
                .vault
                .read(&format!("{namespace}/{suffix}"))
                .map_err(|_| "storage")?
                .is_some()
            {
                return Ok(json!({"present":true}));
            }
        }
        Ok(json!({"present":false}))
    }

    fn handle(&self, handle: &str) -> Result<u64, &'static str> {
        handle
            .parse::<u64>()
            .ok()
            .filter(|h| self.handles.contains(h))
            .ok_or("closed")
    }

    fn open(&mut self, kind: Role, slot: String, mut config: Value) -> Result<Value, &'static str> {
        if !token(&slot) {
            wipe(&mut config);
            return Err("malformed");
        }
        let namespace = format!("{}.{}", kind.label(), slot);
        let Some(fields) = config.as_object_mut() else {
            wipe(&mut config);
            return Err("malformed");
        };
        if fields.contains_key("path") || fields.contains_key("namespace") {
            wipe(&mut config);
            return Err("malformed");
        }
        let path = self.directory.join(format!("{namespace}.sqlite"));
        fields.insert("path".into(), json!(path));
        fields.insert("namespace".into(), json!(namespace));
        let command = encode(config)?;
        let keys = Scoped {
            vault: self.vault.clone(),
            namespace,
        }
        .callbacks();
        let mut handle = 0;
        let services = || Box::into_raw(Box::new(self.services.clone())).cast::<c_void>();
        // All buffers are borrowed until return. The SDK adopts each callback context on every
        // call with nonnull tables and output pointer, including a failed open.
        let response = unsafe {
            let (data, len) = (command.as_ptr(), command.len());
            match kind {
                Role::Endpoint => {
                    let transport = TransportCallbacks {
                        context: services(),
                        exchange: exchange::<S>,
                        release: release::<S>,
                    };
                    coppice_mobile_open(data, len, &keys, &transport, &mut handle)
                }
                Role::Owner => {
                    let approval = ApprovalCallbacks {
                        context: services(),
                        authorize: authorize::<S>,
                        release: release::<S>,
                    };
                    coppice_mobile_owner_open(data, len, &keys, &approval, &mut handle)
                }
                Role::Bootstrap => coppice_mobile_bootstrap_open(data, len, &keys, &mut handle),
                Role::Account => coppice_mobile_account_open(data, len, &keys, &mut handle),
                Role::Records => coppice_mobile_records_open(data, len, &keys, &mut handle),
            }
        };
        let success = response.status == 0;
        let mut result = convert(response, false);
        if success {
            self.handles.insert(handle);
            result["handle"] = json!(handle.to_string());
        }
        Ok(result)
    }

    fn dispatch(&mut self, request: Request) -> Result<Value, &'static str> {
        let response = match request {
            Request::Capabilities => {
                let available = self.vault.read("capabilities-v1").is_ok();
                return Ok(json!({"status":0,"value":{"ok":{
                    "version":1,"storage":"browser-sealed","available":available,
                }}}));
            }
            Request::Probe { kind, slot } => {
                let value = self.probe(kind, &slot)?;
                return Ok(json!({"status":0,"value":{"ok":value}}));
            }
            Request::Open { kind, slot, config } => return self.open(kind, slot, config),
            Request::Identity { command } => {
                let command = encode(command)?;
                unsafe { coppice_mobile_identity(command.as_ptr(), command.len()) }
            }
            Request::Call { handle, command } => {
                let command = encode(command)?;
                unsafe {
                    coppice_mobile_call(self.handle(&handle)?, command.as_ptr(), command.len())
                }
            }
            Request::SignAccountHttp {
                handle,
                metadata,
                body,
            } => {
                let metadata = encode(metadata)?;
                let body = decode(body)?;
                let data = if body.is_empty() {
                    ptr::null()
                } else {
                    body.as_ptr()
                };
                unsafe {
                    coppice_mobile_account_request(
                        self.handle(&handle)?,
                        metadata.as_ptr(),
                        metadata.len(),
                        data,
                        body.len(),
                    )
                }
            }
            Request::OwnerRpc { handle, body } => {
                let body = decode(body)?;
                let response = unsafe {
                    coppice_mobile_owner_rpc(self.handle(&handle)?, body.as_ptr(), body.len())
                };
                return Ok(convert(response, true));
            }
            Request::Close { handle } => {
                let handle = self.handle(&handle)?;
                let response = coppice_mobile_close(handle);
                if response.status == 0 || response.status == 2 {
                    self.handles.remove(&handle);
                }
                response
            }
        };
        Ok(convert(response, false))
    }
}

impl<S: Services> Drop for Host<S> {
    fn drop(&mut self) {
        for handle in &self.handles {
            let response = coppice_mobile_close(*handle);
            unsafe { coppice_mobile_free(response.data, response.length) }
        }
    }
}
