//! Bounded process transport for the native SDK on desktop.
use crate::{
    coppice_mobile_account_open, coppice_mobile_account_request, coppice_mobile_bootstrap_open,
    coppice_mobile_call, coppice_mobile_close, coppice_mobile_free, coppice_mobile_identity,
    coppice_mobile_open, coppice_mobile_owner_open, coppice_mobile_owner_rpc,
    coppice_mobile_records_open, ApprovalCallbacks, KeyStoreCallbacks, Response,
    TransportCallbacks,
};
use coppice_client::{Id, KeyStore};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    ffi::c_void,
    io::{self, Read, Write},
    path::PathBuf,
    ptr, slice,
    sync::{Arc, Mutex},
};
use zeroize::{Zeroize, Zeroizing};

const MAX_FRAME: usize = 16 * 1024 * 1024 + 4096;
const MAX_RPC: usize = 8 * 1024 * 1024;
const MAX_JSON: usize = 4 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Capabilities,
    Probe {
        kind: Role,
        slot: String,
    },
    Application {
        command: Value,
    },
    Identity {
        command: Value,
    },
    Open {
        kind: Role,
        slot: String,
        config: Value,
    },
    Call {
        handle: String,
        command: Value,
    },
    #[serde(rename = "account_request")]
    SignAccountHttp {
        handle: String,
        metadata: Value,
        body: String,
    },
    OwnerRpc {
        handle: String,
        body: String,
    },
    Close {
        handle: String,
    },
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

struct Pipe {
    input: Box<dyn Read + Send>,
    output: Box<dyn Write + Send>,
}

impl Pipe {
    fn read(&mut self) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        let mut prefix = [0; 4];
        if self.input.read(&mut prefix[..1])? == 0 {
            return Ok(None);
        }
        self.input.read_exact(&mut prefix[1..])?;
        let len = u32::from_be_bytes(prefix) as usize;
        if len == 0 || len > MAX_FRAME {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut body = Zeroizing::new(vec![0; len]);
        self.input.read_exact(&mut body)?;
        Ok(Some(body))
    }

    fn send(&mut self, value: &Value) -> io::Result<()> {
        let body = Zeroizing::new(serde_json::to_vec(value)?);
        if body.is_empty() || body.len() > MAX_FRAME {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.output.write_all(&(body.len() as u32).to_be_bytes())?;
        self.output.write_all(&body)?;
        self.output.flush()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CallbackResult {
    frame: String,
    value: Value,
}

#[derive(Clone)]
struct Callbacks(Arc<Mutex<Pipe>>);

impl Callbacks {
    fn request(&self, kind: &str, value: Value) -> Option<Value> {
        let mut pipe = self.0.lock().ok()?;
        pipe.send(&json!({"frame":"callback","kind":kind,"value":value}))
            .ok()?;
        let data = pipe.read().ok()??;
        let result: CallbackResult = serde_json::from_slice(&data).ok()?;
        (result.frame == "callback_result").then_some(result.value)
    }

    fn transport(&self) -> TransportCallbacks {
        TransportCallbacks {
            context: Box::into_raw(Box::new(self.clone())).cast(),
            exchange,
            release: release::<Self>,
        }
    }

    fn approval(&self) -> ApprovalCallbacks {
        ApprovalCallbacks {
            context: Box::into_raw(Box::new(self.clone())).cast(),
            authorize,
            release: release::<Self>,
        }
    }
}

unsafe extern "C" fn exchange(
    ctx: *mut c_void,
    kind: u32,
    route: *const u8,
    input: *const u8,
    len: usize,
    output: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> i32 {
    let host = unsafe { &*ctx.cast::<Callbacks>() };
    let route = unsafe { slice::from_raw_parts(route, 32) };
    let input = unsafe { slice::from_raw_parts(input, len) };
    let response = host.request(
        "exchange",
        json!({
            "kind":kind,"route":hex::encode(route),"body":hex::encode(input),
        }),
    );
    let Some(mut response) = response else {
        return -1;
    };
    let Some(body) = response
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= capacity * 2)
    else {
        return -1;
    };
    let target = unsafe { slice::from_raw_parts_mut(output, body.len() / 2) };
    let result = hex::decode_to_slice(body, target);
    wipe(&mut response);
    if result.is_err() {
        return -1;
    }
    unsafe { *written = target.len() };
    1
}

unsafe extern "C" fn authorize(ctx: *mut c_void, input: *const u8, len: usize) -> i32 {
    let host = unsafe { &*ctx.cast::<Callbacks>() };
    let input = unsafe { slice::from_raw_parts(input, len) };
    let Ok(proposal) = serde_json::from_slice(input) else {
        return -1;
    };
    match host
        .request("authorize", proposal)
        .and_then(|value| value.as_bool())
    {
        Some(true) => 1,
        Some(false) => 0,
        None => -1,
    }
}

// SDK workers own each callback context until all its calls have drained.
unsafe extern "C" fn release<T>(ctx: *mut c_void) {
    drop(unsafe { Box::from_raw(ctx.cast::<T>()) });
}

struct Vault<K> {
    keys: K,
    namespace: String,
}

impl<K: KeyStore + Send> Vault<K> {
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

    unsafe extern "C" fn read(
        ctx: *mut c_void,
        name: *const u8,
        len: usize,
        output: *mut u8,
        capacity: usize,
        written: *mut usize,
    ) -> i32 {
        let vault = unsafe { &*ctx.cast::<Self>() };
        let Ok(name) = std::str::from_utf8(unsafe { slice::from_raw_parts(name, len) }) else {
            return -1;
        };
        if !vault.owns(name) {
            return -1;
        }
        match vault.keys.read(name) {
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
        let vault = unsafe { &mut *ctx.cast::<Self>() };
        let Ok(name) = std::str::from_utf8(unsafe { slice::from_raw_parts(name, len) }) else {
            return -1;
        };
        if !vault.owns(name) {
            return -1;
        }
        let expected = unsafe { expected.cast::<Id>().as_ref() }.copied();
        let data = unsafe { slice::from_raw_parts(data, size) };
        vault
            .keys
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
        let vault = unsafe { &mut *ctx.cast::<Self>() };
        let Ok(name) = std::str::from_utf8(unsafe { slice::from_raw_parts(name, len) }) else {
            return -1;
        };
        let Some(expected) = (unsafe { expected.cast::<Id>().as_ref() }) else {
            return -1;
        };
        if !vault.owns(name) {
            return -1;
        }
        vault
            .keys
            .delete(name, *expected)
            .map(i32::from)
            .unwrap_or(-1)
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

/// Stateless application operations on a pipe privately owned by the trusted
/// parent. Applications should expose only task-specific calls to their UI.
pub type ApplicationCommand = fn(Value) -> Result<Value, &'static str>;

struct Host<K> {
    directory: PathBuf,
    keys: K,
    callbacks: Callbacks,
    handles: BTreeSet<u64>,
    application: Option<ApplicationCommand>,
}

impl<K: KeyStore + Clone + Send> Host<K> {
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
        for suffix in [
            "",
            "-wal",
            "-shm",
            ".introductions.sqlite",
            ".introductions.sqlite-wal",
            ".introductions.sqlite-shm",
        ] {
            match std::fs::symlink_metadata(self.directory.join(format!("{base}{suffix}"))) {
                Ok(_) => return Ok(json!({"present":true})),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return Err("storage"),
            }
        }
        for suffix in suffixes {
            if self
                .keys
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
        let namespace = if token(&slot) {
            format!("{}.{}", kind.label(), slot)
        } else {
            wipe(&mut config);
            return Err("malformed");
        };
        // Only this host assigns storage paths and namespaces. The trusted app
        // maps an authenticated account/installation/group to a stable slot.
        let Some(fields) = config.as_object_mut() else {
            return Err("malformed");
        };
        let path = self.directory.join(format!("{namespace}.sqlite"));
        if fields.contains_key("path") || fields.contains_key("namespace") {
            wipe(&mut config);
            return Err("malformed");
        }
        fields.insert("path".into(), json!(path));
        fields.insert("namespace".into(), json!(namespace));
        let command = encode(config)?;
        let keys = Vault {
            keys: self.keys.clone(),
            namespace,
        }
        .callbacks();
        let mut handle = 0;
        // All buffers are borrowed until return. The SDK takes the contexts
        // on every invocation with nonnull callback table/output pointers.
        let response = unsafe {
            let (data, len) = (command.as_ptr(), command.len());
            match kind {
                Role::Endpoint => {
                    coppice_mobile_open(data, len, &keys, &self.callbacks.transport(), &mut handle)
                }
                Role::Owner => coppice_mobile_owner_open(
                    data,
                    len,
                    &keys,
                    &self.callbacks.approval(),
                    &mut handle,
                ),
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
                let available = self.keys.read("capabilities-v1").is_ok();
                return Ok(json!({"status":0,"value":{"ok":{
                    "version":1,"storage":"apple-keychain","available":available,
                }}}));
            }
            Request::Probe { kind, slot } => {
                let value = self.probe(kind, &slot)?;
                return Ok(json!({"status":0,"value":{"ok":value}}));
            }
            Request::Application { mut command } => {
                let Some(operation) = self.application else {
                    wipe(&mut command);
                    return Err("unsupported");
                };
                let value = operation(command)?;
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

impl<K> Drop for Host<K> {
    fn drop(&mut self) {
        for handle in &self.handles {
            let response = coppice_mobile_close(*handle);
            unsafe { coppice_mobile_free(response.data, response.length) }
        }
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

#[cfg(target_os = "macos")]
/// Run the bounded desktop host over stdin/stdout using the macOS Keychain.
///
/// The parent supplies the canonical private state directory and its Keychain
/// service. The host owns all slot paths and SDK handle lifetimes.
pub fn run(application: Option<ApplicationCommand>) -> io::Result<()> {
    run_with(application, |name| {
        coppice_client::AppleKeychain::new(name).map_err(|_| io::ErrorKind::PermissionDenied.into())
    })
}

/// Supply another independent, atomic OS keystore for the desktop host.
#[cfg(target_os = "macos")]
pub fn run_with<K: KeyStore + Clone + Send + 'static>(
    application: Option<ApplicationCommand>,
    open_keys: impl FnOnce(String) -> io::Result<K>,
) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let mut args = std::env::args_os().skip(1);
    let Some(directory) = args.next().map(PathBuf::from) else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    let service = args
        .next()
        .and_then(|value| value.into_string().ok())
        .ok_or(io::ErrorKind::InvalidInput)?;
    if args.next().is_some()
        || directory.canonicalize()? != directory
        || !directory.is_dir()
        || directory.metadata()?.permissions().mode() & 0o077 != 0
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let keys = open_keys(service)?;
    let pipe = Arc::new(Mutex::new(Pipe {
        input: Box::new(io::stdin()),
        output: Box::new(io::stdout()),
    }));
    let mut host = Host {
        directory,
        keys,
        callbacks: Callbacks(pipe.clone()),
        handles: BTreeSet::new(),
        application,
    };

    loop {
        // The private SDK worker can use this pipe during dispatch. Do not hold
        // its lock while waiting for an SDK response.
        let Some(bytes) = pipe.lock().map_err(|_| io::ErrorKind::Other)?.read()? else {
            return Ok(());
        };
        let result = serde_json::from_slice(&bytes)
            .map_err(|_| "malformed")
            .and_then(|request| host.dispatch(request));
        let mut result = result.unwrap_or_else(|error| json!({"status":1,"value":{"error":error}}));
        result["frame"] = json!("result");
        let sent = pipe.lock().map_err(|_| io::ErrorKind::Other)?.send(&result);
        wipe(&mut result);
        sent?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use coppice_client::MemoryKeyStore;
    use std::{fs, io::Cursor};

    fn test_host(directory: PathBuf, keys: MemoryKeyStore) -> Host<MemoryKeyStore> {
        Host {
            directory,
            keys,
            callbacks: Callbacks(Arc::new(Mutex::new(Pipe {
                input: Box::new(io::empty()),
                output: Box::new(io::sink()),
            }))),
            handles: BTreeSet::new(),
            application: None,
        }
    }

    fn request(host: &mut Host<MemoryKeyStore>, value: Value) -> Value {
        host.dispatch(serde_json::from_value(value).unwrap())
            .unwrap()
    }

    #[test]
    fn account_and_records_reopen_across_hosts_and_old_files_cannot_replace_current_witnesses() {
        let dir = tempfile::tempdir().unwrap();
        let directory = dir.path().canonicalize().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let keys = MemoryKeyStore::default();
        let account_slot = "12".repeat(32);
        let record_slot = "34".repeat(32);
        let records_path = directory.join(format!("records.{record_slot}.sqlite"));
        let account_open = |mode| {
            json!({"op":"open","kind":"account","slot":account_slot,
            "config":{"version":1,"application":"quorum.account.v2","deployment":"56".repeat(32),"mode":mode}})
        };
        let records_open = |kind| {
            json!({"op":"open","kind":"records","slot":record_slot,
            "config":{"version":1,"context":"78".repeat(32),"mode":{"kind":kind}}})
        };
        let change = |handle: &Value, revision, bytes| {
            json!({"op":"call","handle":handle,
            "command":{"op":"apply","revision":revision,"changes":[{"kind":"put","key":"send/draft","value":bytes}]}})
        };
        let mut host = test_host(directory.clone(), keys.clone());
        let created = request(
            &mut host,
            account_open(json!({"kind":"create","seed":"ab".repeat(64)})),
        );
        assert_eq!(created["status"], 0, "{created}");
        let account = created["value"]["ok"]["account"].clone();
        let device = created["value"]["ok"]["device_id"].clone();
        assert!(account.is_string() && device.is_string());
        let created = request(&mut host, records_open("create"));
        assert_eq!(created["status"], 0, "{created}");
        let changed = request(&mut host, change(&created["handle"], 1, "4162"));
        assert_eq!(changed["value"]["ok"]["revision"], 2);
        drop(host);

        let old = fs::read(&records_path).unwrap();
        let mut host = test_host(directory.clone(), keys.clone());
        let reopened = request(
            &mut host,
            account_open(json!({"kind":"existing","account":account})),
        );
        assert_eq!(reopened["value"]["ok"]["device_id"], device);
        let reopened = request(&mut host, records_open("existing"));
        let handle = &reopened["handle"];
        let loaded = request(
            &mut host,
            json!({"op":"call","handle":handle,
            "command":{"op":"read","key":"send/draft"}}),
        );
        assert_eq!(loaded["value"]["ok"]["value"], "4162");
        assert_eq!(
            request(&mut host, change(handle, 2, "4364"))["value"]["ok"]["revision"],
            3
        );
        let close = request(&mut host, json!({"op":"close","handle":handle}));
        assert_eq!(close["status"], 0);
        assert!(host
            .dispatch(Request::Close {
                handle: handle.as_str().unwrap().into()
            })
            .is_err());
        let mut invalid = records_open("existing");
        invalid["config"]["path"] = json!("/should/never/be/opened");
        assert!(host
            .dispatch(serde_json::from_value(invalid).unwrap())
            .is_err());
        drop(host);

        fs::write(records_path, old).unwrap();
        let mut host = test_host(directory, keys);
        assert_ne!(request(&mut host, records_open("existing"))["status"], 0);
        assert_ne!(request(&mut host, records_open("create"))["status"], 0);
    }

    #[cfg(unix)]
    #[test]
    fn fixed_account_send_reuses_exact_ciphertext_after_desktop_host_restart() {
        use coppice_client::{
            identity::{AccountIdentity, DeviceIdentity},
            Approval, ApprovalPolicy, GroupConfig, JoinRequest, Limits, MemoryDelivery,
            MemoryStore, OwnerGovernance,
        };
        use std::{
            os::unix::{fs::PermissionsExt, net::UnixStream},
            thread,
        };

        struct TestOwner;
        impl ApprovalPolicy for TestOwner {
            fn authorize(&mut self, _: Approval<'_>) -> coppice_client::Result<()> {
                Ok(())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let directory = dir.path().canonicalize().unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let keys = MemoryKeyStore::default();
        let mut owner = OwnerGovernance::create(
            MemoryStore::default(),
            &mut keys.clone(),
            "test-owner",
            TestOwner,
        )
        .unwrap();
        let contact = owner.contact().to_public_bytes();
        let group = GroupConfig::new(owner.public_key(), Limits::default()).unwrap();
        let mut delivery = MemoryDelivery::default();
        delivery.register_group(group.delivery_config()).unwrap();
        let (left, right) = UnixStream::pair().unwrap();
        let callbacks = Callbacks(Arc::new(Mutex::new(Pipe {
            input: Box::new(left.try_clone().unwrap()),
            output: Box::new(left),
        })));
        let deliveries = Arc::new(Mutex::new((false, Vec::<Vec<u8>>::new())));
        let relay = {
            let deliveries = deliveries.clone();
            thread::spawn(move || {
                let mut pipe = Pipe {
                    input: Box::new(right.try_clone().unwrap()),
                    output: Box::new(right),
                };
                while let Some(frame) = pipe.read().unwrap() {
                    let frame: Value = serde_json::from_slice(&frame).unwrap();
                    let value = &frame["value"];
                    let body = hex::decode(value["body"].as_str().unwrap()).unwrap();
                    let result = match value["kind"].as_u64().unwrap() {
                        0 => {
                            let mut history = deliveries.lock().unwrap();
                            history.1.push(body.clone());
                            assert_eq!(value["route"], "08".repeat(32));
                            let answer = delivery.handle(&body).ok();
                            if std::mem::take(&mut history.0) {
                                None
                            } else {
                                answer
                            }
                        }
                        1 => {
                            assert_eq!(value["route"], hex::encode(owner.contact().route()));
                            owner.handle(&body).ok()
                        }
                        _ => panic!("unexpected callback type"),
                    };
                    pipe.send(&json!({"frame":"callback_result","value":result.map(hex::encode)}))
                        .unwrap();
                }
            })
        };

        let fresh_host = || Host {
            directory: directory.clone(),
            keys: keys.clone(),
            callbacks: callbacks.clone(),
            handles: BTreeSet::new(),
            application: None,
        };
        let mut host = fresh_host();
        let roots =
            [1, 2].map(|n| AccountIdentity::from_seed("quorum.account.v2", &[n; 64]).unwrap());
        let devices = [0, 1].map(|_| DeviceIdentity::generate().unwrap());
        let statements: Vec<_> = roots
            .iter()
            .zip(&devices)
            .map(|(root, device)| {
                root.statement([3; 32], None, vec![device.authorization()])
                    .unwrap()
            })
            .collect();
        let audience = json!({"kind":"direct","application":"quorum.account.v2","deployment":"03".repeat(32),
            "accounts":roots.iter().map(|root|hex::encode(root.account_id())).collect::<Vec<_>>()});
        let slots = ["ab".repeat(32), "cd".repeat(32)];
        let open = |host: &mut Host<MemoryKeyStore>, slot: &str, mode| {
            let result = request(
                host,
                json!({"op":"open","kind":"endpoint","slot":slot,
                "config":{"version":1,"server":"08".repeat(32),"owner_contact":hex::encode(&contact),"mode":mode}}),
            );
            assert_eq!(result["status"], 0, "{result}");
            result["handle"].as_str().unwrap().to_owned()
        };
        let mut handles = slots.each_ref().map(|slot| open(&mut host, slot, json!({
            "kind":"create","bootstrap":hex::encode(group.to_secret_bytes().unwrap().as_slice()),"audience":audience,
        })));
        let call = |host: &mut Host<MemoryKeyStore>, handle: &str, command| {
            request(host, json!({"op":"call","handle":handle,"command":command}))
        };
        let ok = |host: &mut Host<MemoryKeyStore>, handle: &str, command| {
            let result = call(host, handle, command);
            assert_eq!(result["status"], 0, "{result}");
            result["value"]["ok"].clone()
        };
        let members = handles
            .each_ref()
            .map(|h| ok(&mut host, h, json!({"op":"status"}))["member"].clone());
        let offer = |host: &mut Host<MemoryKeyStore>, handle: &str| {
            ok(host, handle, json!({"op":"join_request"}))["offer"].clone()
        };
        let plan = ok(
            &mut host,
            &handles[0],
            json!({"op":"plan_inventory","members":members}),
        );
        for publisher in plan["publishers"].as_array().unwrap() {
            let index = members
                .iter()
                .position(|member| member == publisher)
                .unwrap();
            let offers = handles.each_ref().map(|h| offer(&mut host, h));
            let result = ok(
                &mut host,
                &handles[index],
                json!({"op":"provision_inventory",
                "plan":plan["plan"],"offers":offers,"producer":members[0],"tickets":4}),
            );
            for entry in result["deliveries"].as_array().unwrap() {
                let index = members
                    .iter()
                    .position(|member| *member == entry["recipient"])
                    .unwrap();
                ok(
                    &mut host,
                    &handles[index],
                    json!({"op":"accept_enrollment","bytes":entry["private_item"]}),
                );
            }
            for handle in &handles {
                ok(&mut host, handle, json!({"op":"poll"}));
            }
        }
        ok(
            &mut host,
            &handles[0],
            json!({"op":"change_members","members":members,"policy":{"kind":"none"}}),
        );
        ok(&mut host, &handles[1], json!({"op":"sync"}));
        let bindings = handles.iter().zip(devices.iter().zip(&statements)).map(|(handle, (device, statement))| {
            let offer = offer(&mut host, handle);
            let bytes = hex::decode(offer.as_str().unwrap()).unwrap();
            let member = JoinRequest::from_private_bytes(&bytes).unwrap().device_id();
            json!({"offer":offer,"binding":device.bind_group(statement,group.group_id(),member,&bytes).unwrap()})
        }).collect::<Vec<_>>();
        let body = hex::encode(b"exact desktop retry");
        assert_ne!(
            call(
                &mut host,
                &handles[0],
                json!({"op":"send","sequence":1,"bytes":body})
            )["status"],
            0
        );
        {
            let mut history = deliveries.lock().unwrap();
            history.0 = true;
            history.1.clear();
        }
        let sent = ok(
            &mut host,
            &handles[0],
            json!({"op":"send","sequence":1,"bytes":body,
            "authorization":{"statements":statements,"members":bindings}}),
        );
        assert_eq!(sent["upload_ok"], false);
        let original = deliveries.lock().unwrap().1[0].clone();
        drop(host);

        let mut host = fresh_host();
        for (index, slot) in slots.iter().enumerate() {
            handles[index] = open(&mut host, slot, json!({"kind":"existing"}));
        }
        let retry = ok(
            &mut host,
            &handles[0],
            json!({"op":"send","sequence":1,"bytes":body}),
        );
        assert_eq!(retry["upload_ok"], true);
        assert_eq!(
            retry["operation"]["message_id"],
            sent["operation"]["message_id"]
        );
        assert!(
            deliveries
                .lock()
                .unwrap()
                .1
                .iter()
                .filter(|frame| **frame == original)
                .count()
                >= 2
        );
        ok(&mut host, &handles[1], json!({"op":"poll"}));
        let items = ok(
            &mut host,
            &handles[1],
            json!({"op":"messages","after":0,"limit":32}),
        );
        let items = items["messages"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["bytes"], body);
        assert_eq!(items[0]["sender"], members[0]);
        drop(host);
        drop(callbacks);
        relay.join().unwrap();
    }

    #[derive(Clone, Default)]
    struct Output(Arc<Mutex<Vec<u8>>>);
    impl Write for Output {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn framed_callbacks_pass_only_the_sdk_route_and_exact_bytes() {
        let mut input = Pipe {
            input: Box::new(io::empty()),
            output: Box::new(Output::default()),
        };
        let response = Output::default();
        input.output = Box::new(response.clone());
        input
            .send(&json!({"frame":"callback_result","value":"bcde"}))
            .unwrap();
        let output = Output::default();
        let host = Callbacks(Arc::new(Mutex::new(Pipe {
            input: Box::new(Cursor::new(response.0.lock().unwrap().clone())),
            output: Box::new(output.clone()),
        })));
        let transport = host.transport();
        let route = [7u8; 32];
        let mut reply = [0u8; 10];
        let mut length = 0;
        let status = unsafe {
            let status = (transport.exchange)(
                transport.context,
                1,
                route.as_ptr(),
                b"data".as_ptr(),
                4,
                reply.as_mut_ptr(),
                reply.len(),
                &mut length,
            );
            (transport.release)(transport.context);
            status
        };
        assert_eq!(status, 1);
        assert_eq!(&reply[..length], &[0xbc, 0xde]);
        let mut frames = Pipe {
            input: Box::new(Cursor::new(output.0.lock().unwrap().clone())),
            output: Box::new(io::sink()),
        };
        let frame: Value = serde_json::from_slice(&frames.read().unwrap().unwrap()).unwrap();
        assert_eq!(
            frame,
            json!({"frame":"callback","kind":"exchange","value":{
                "kind":1,"route":hex::encode(route),"body":"64617461"
            }})
        );
    }
}
