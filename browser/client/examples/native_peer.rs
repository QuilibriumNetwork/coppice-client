//! A native peer for the browser client's interoperability tests.
//!
//! It serves the delivery wire protocol over loopback HTTP (`/v2/coppice/delivery` and
//! `/v2/coppice/owner/{route}`, `X-Quorum-Protocol: 2`), backed by the engine's in-memory
//! delivery service and a member-held owner, or forwards delivery to a real Quorum delivery
//! service with `--delivery`. `POST /test/request` runs the browser client's request language
//! on the native SDK, compiled natively with its worker threads and a native SQLite vault.
//! `POST /test/{setup,fault}` arrange the group and inject faults. Test use only.
use coppice_browser_client::{
    dispatch::{Host, Services},
    vault::Vault,
};
use coppice_client::{
    Approval, ApprovalPolicy, GroupConfig, Id, Limits, MemoryDelivery, MemoryKeyStore, MemoryStore,
    OwnerGovernance, Result as CoppiceResult,
};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Condvar, Mutex,
    },
    time::Duration,
};

struct Allow;
impl ApprovalPolicy for Allow {
    fn authorize(&mut self, _: Approval<'_>) -> CoppiceResult<()> {
        Ok(())
    }
}
type Owner = OwnerGovernance<MemoryStore, Allow>;

#[derive(Default)]
struct Control {
    /// Process the next upload (delivery frame kind 1), then fail its reply.
    lose_next_put: AtomicBool,
    /// Refuse sealed owner requests.
    owner_offline: AtomicBool,
    /// Process the next upload, then hold its reply until released.
    hold_next_put: AtomicBool,
    held: Mutex<bool>,
    release: Condvar,
    deliveries: AtomicUsize,
    /// Digests of every upload frame, in arrival order.
    uploads: Mutex<Vec<String>>,
}

#[derive(Clone)]
struct Peer {
    /// The delivery service identity: this process's, or the remote service's.
    server: Id,
    /// This process's own identity on owner replies. It equals `server` without `--delivery`.
    label: Id,
    delivery: MemoryDelivery,
    remote: Option<String>,
    owner: Arc<Mutex<Owner>>,
    /// Forward sealed governance to an owner hosted elsewhere, such as a browser client or a
    /// relay's owner route, with the server identity its replies must carry.
    owner_remote: Arc<Mutex<Option<(String, String)>>>,
    control: Arc<Control>,
}

impl Peer {
    fn deliver(&self, body: &[u8]) -> Option<Vec<u8>> {
        let control = &self.control;
        control.deliveries.fetch_add(1, Ordering::SeqCst);
        let put = body.get(4) == Some(&1);
        if put {
            if let Ok(mut uploads) = control.uploads.lock() {
                uploads.push(hex::encode(Sha3_256::digest(body)));
            }
        }
        let reply = match &self.remote {
            Some(origin) => post(origin, "/v2/coppice/delivery", body, &hex::encode(self.server))?,
            None => self.delivery.clone().handle(body).ok()?,
        };
        if put && control.hold_next_put.swap(false, Ordering::SeqCst) {
            let mut held = control.held.lock().ok()?;
            *held = true;
            while *held {
                let (next, timeout) = control
                    .release
                    .wait_timeout(held, Duration::from_secs(60))
                    .ok()?;
                held = next;
                if timeout.timed_out() {
                    break;
                }
            }
            return None;
        }
        (!(put && control.lose_next_put.swap(false, Ordering::SeqCst))).then_some(reply)
    }

    fn govern(&self, route: &Id, body: &[u8]) -> Option<Vec<u8>> {
        if self.control.owner_offline.load(Ordering::SeqCst) {
            return None;
        }
        if let Some((origin, server)) = self.owner_remote.lock().ok()?.clone() {
            let path = format!("/v2/coppice/owner/{}", hex::encode(route));
            return post(&origin, &path, body, &server);
        }
        let mut owner = self.owner.lock().ok()?;
        (owner.contact().route() == *route).then(|| owner.handle(body).ok())?
    }
}

impl Services for Peer {
    fn exchange(
        &self,
        kind: u32,
        route: &Id,
        body: &[u8],
        capacity: usize,
    ) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        let reply = match kind {
            0 if *route == self.server => self.deliver(body)?,
            1 => self.govern(route, body)?,
            _ => return None,
        };
        (reply.len() <= capacity).then(|| zeroize::Zeroizing::new(reply))
    }

    fn authorize(&self, _proposal: &[u8]) -> Option<bool> {
        Some(true)
    }

    fn exists(&self, path: &std::path::Path) -> Option<bool> {
        path.try_exists().ok()
    }
}

/// One blocking HTTP/1.1 POST to a loopback delivery service.
fn post(origin: &str, path: &str, body: &[u8], server: &str) -> Option<Vec<u8>> {
    let address = origin.strip_prefix("http://")?;
    let mut stream = TcpStream::connect(address).ok()?;
    write!(
        stream,
        "POST {path} HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/octet-stream\r\nX-Quorum-Protocol: 2\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .ok()?;
    stream.write_all(body).ok()?;
    let mut reader = BufReader::new(stream);
    let (status, headers) = head(&mut reader)?;
    if status != "200"
        || header(&headers, "x-coppice-server") != Some(server)
        || header(&headers, "x-quorum-protocol") != Some("2")
    {
        return None;
    }
    let mut reply = vec![0; header(&headers, "content-length")?.parse().ok()?];
    reader.read_exact(&mut reply).ok()?;
    Some(reply)
}

fn head(reader: &mut impl BufRead) -> Option<(String, Vec<(String, String)>)> {
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let first = line.split_whitespace().nth(1)?.to_string();
    let mut headers = Vec::new();
    loop {
        line.clear();
        reader.read_line(&mut line).ok()?;
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            return Some((first, headers));
        }
        let (name, value) = trimmed.split_once(':')?;
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
    }
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

fn respond(stream: &mut TcpStream, status: &str, kind: &str, extra: &str, body: &[u8]) {
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, X-Quorum-Protocol\r\nAccess-Control-Expose-Headers: X-Coppice-Server, X-Quorum-Protocol\r\n{extra}\r\n",
        body.len()
    );
    let _ = stream.write_all(body);
}

struct State {
    peer: Peer,
    host: Mutex<Host<Peer>>,
    config: GroupConfig,
}

fn serve(state: &State, mut stream: TcpStream) {
    let mut reader = BufReader::new(stream.try_clone().expect("socket clone"));
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        return;
    }
    let mut parts = line.split_whitespace();
    let (Some(method), Some(path)) = (parts.next().map(str::to_string), parts.next().map(str::to_string))
    else {
        return;
    };
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() {
            return;
        }
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    if method == "OPTIONS" {
        return respond(&mut stream, "204 No Content", "text/plain", "", b"");
    }
    let length = header(&headers, "content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if method != "POST" || length > 20 * 1024 * 1024 {
        return respond(&mut stream, "400 Bad Request", "text/plain", "", b"");
    }
    let mut body = vec![0; length];
    if reader.read_exact(&mut body).is_err() {
        return;
    }
    let server = hex::encode(state.peer.server);
    let label = hex::encode(state.peer.label);
    let wire = |stream: &mut TcpStream, server: &str, reply: Option<Vec<u8>>| match reply {
        Some(reply) => respond(
            stream,
            "200 OK",
            "application/octet-stream",
            &format!("X-Quorum-Protocol: 2\r\nX-Coppice-Server: {server}\r\n"),
            &reply,
        ),
        None => respond(stream, "503 Service Unavailable", "text/plain", "X-Quorum-Protocol: 2\r\n", b""),
    };
    if path == "/v2/coppice/delivery" || path.starts_with("/v2/coppice/owner/") {
        if header(&headers, "x-quorum-protocol") != Some("2")
            || header(&headers, "content-type") != Some("application/octet-stream")
            || headers.iter().any(|(n, _)| n == "cookie" || n == "authorization")
        {
            return respond(&mut stream, "400 Bad Request", "text/plain", "", b"");
        }
        if path == "/v2/coppice/delivery" {
            if state.peer.remote.is_some() {
                return respond(&mut stream, "404 Not Found", "text/plain", "", b"");
            }
            return wire(&mut stream, &server, state.peer.deliver(&body));
        }
        let route = hex::decode(&path["/v2/coppice/owner/".len()..])
            .ok()
            .and_then(|r| <Id>::try_from(r).ok());
        let reply = route.and_then(|route| state.peer.govern(&route, &body));
        return wire(&mut stream, &label, reply);
    }
    let reply = match path.as_str() {
        "/test/request" => state
            .host
            .lock()
            .map(|mut host| host.request(&body).to_vec())
            .unwrap_or_default(),
        "/test/setup" => {
            let owner = state.peer.owner.lock().expect("owner");
            serde_json::to_vec(&json!({
                "server": server,
                "group": hex::encode(state.config.group_id()),
                "bootstrap": hex::encode(state.config.to_secret_bytes().expect("config").as_slice()),
                "owner_contact": hex::encode(owner.contact().to_public_bytes()),
                "owner_route": hex::encode(owner.contact().route()),
                "delivery": hex::encode(state.config.delivery_config().to_service_bytes()),
            }))
            .expect("json")
        }
        "/test/register" => {
            let request: Value = serde_json::from_slice(&body).unwrap_or_default();
            let registered = request["delivery"]
                .as_str()
                .and_then(|d| hex::decode(d).ok())
                .and_then(|d| coppice_client::DeliveryConfig::from_service_bytes(&d).ok())
                .is_some_and(|config| state.peer.delivery.register_group(config).is_ok());
            serde_json::to_vec(&json!({"registered": registered})).expect("json")
        }
        "/test/owner" => {
            let request: Value = serde_json::from_slice(&body).unwrap_or_default();
            *state.peer.owner_remote.lock().expect("owner route") = request["origin"].as_str().map(|origin| {
                let server = request["server"].as_str().map_or(label.clone(), str::to_string);
                (origin.to_string(), server)
            });
            serde_json::to_vec(&json!({})).expect("json")
        }
        "/test/fault" => {
            let fault: Value = serde_json::from_slice(&body).unwrap_or_default();
            let control = &state.peer.control;
            if let Some(v) = fault["lose_next_put"].as_bool() {
                control.lose_next_put.store(v, Ordering::SeqCst);
            }
            if let Some(v) = fault["owner_offline"].as_bool() {
                control.owner_offline.store(v, Ordering::SeqCst);
            }
            if let Some(v) = fault["hold_next_put"].as_bool() {
                control.hold_next_put.store(v, Ordering::SeqCst);
            }
            let held = {
                let mut held = control.held.lock().expect("hold");
                if fault["release"].as_bool() == Some(true) {
                    *held = false;
                    control.release.notify_all();
                }
                *held
            };
            serde_json::to_vec(&json!({
                "deliveries": control.deliveries.load(Ordering::SeqCst),
                "uploads": *control.uploads.lock().expect("uploads"),
                "held": held,
            }))
            .expect("json")
        }
        _ => return respond(&mut stream, "404 Not Found", "text/plain", "", b""),
    };
    respond(&mut stream, "200 OK", "application/json", "", &reply);
}

fn main() {
    let mut args = std::env::args().skip(1);
    let (mut directory, mut remote, mut server) = (None, None, None);
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--directory" => directory = args.next(),
            "--delivery" => remote = args.next(),
            "--server" => server = args.next().and_then(|s| hex::decode(s).ok()),
            _ => panic!("unknown argument {flag}"),
        }
    }
    let directory = std::path::PathBuf::from(directory.expect("--directory"))
        .canonicalize()
        .expect("canonical directory");
    let server: Id = match server {
        Some(id) => id.try_into().expect("32-byte server identity"),
        None => rand_id(),
    };
    let owner = Owner::create(
        MemoryStore::default(),
        &mut MemoryKeyStore::default(),
        "native-peer-owner",
        Allow,
    )
    .expect("owner");
    let config = GroupConfig::new(owner.public_key(), Limits::default()).expect("group");
    let delivery = MemoryDelivery::default();
    delivery
        .register_group(config.delivery_config())
        .expect("register group");
    let label = if remote.is_some() { rand_id() } else { server };
    let peer = Peer {
        server,
        label,
        delivery,
        remote,
        owner: Arc::new(Mutex::new(owner)),
        owner_remote: Arc::default(),
        control: Arc::default(),
    };
    let vault = Vault::open(&directory.join("vault.sqlite"), &rand_id()).expect("vault");
    let state = Arc::new(State {
        host: Mutex::new(Host::new(directory, vault, peer.clone())),
        peer,
        config,
    });
    let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
    println!(
        "{}",
        json!({"port": listener.local_addr().expect("address").port(), "server": hex::encode(server), "label": hex::encode(label)})
    );
    std::io::stdout().flush().expect("stdout");
    for stream in listener.incoming().flatten() {
        let state = state.clone();
        std::thread::spawn(move || serve(&state, stream));
    }
}

fn rand_id() -> Id {
    let mut id = [0; 32];
    getrandom::getrandom(&mut id).expect("entropy");
    id
}
