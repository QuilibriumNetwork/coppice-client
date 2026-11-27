//! Local protected-routing provider IPC; the daemon is a trusted application component.
use super::*;
use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    time::Duration,
};
const MAGIC: &[u8; 8] = b"CoppPr01";
fn io_error(e: std::io::Error) -> Error {
    Error::Storage(e.to_string())
}
fn read_bytes(r: &mut impl Read, max: usize) -> Result<Vec<u8>> {
    let mut n = [0; 4];
    r.read_exact(&mut n).map_err(io_error)?;
    let n = u32::from_be_bytes(n) as usize;
    if n > max {
        return Err(Error::Limit);
    }
    let mut bytes = vec![0; n];
    r.read_exact(&mut bytes).map_err(io_error)?;
    Ok(bytes)
}
fn write_bytes(w: &mut impl Write, b: &[u8]) -> Result<()> {
    let n: u32 = b.len().try_into().map_err(|_| Error::Limit)?;
    w.write_all(&n.to_be_bytes()).map_err(io_error)?;
    w.write_all(b).map_err(io_error)
}
/// Bounded request to a trusted local concealed-routing daemon. The daemon supplies the
/// routing implementation and authenticates the actual destination; these fields are no proof
/// of remote identity. This IPC protocol never provides a direct-network fallback.
pub struct ProtectedProxyRequest {
    server: Id,
    handle: Vec<u8>,
    owner: Option<Id>,
    request: Vec<u8>,
    max_response: usize,
}
impl ProtectedProxyRequest {
    /// Parse from one local stream, enforcing limits before allocating payload buffers.
    /// The daemon must set stream deadlines and restrict its socket directory/access rights.
    pub fn read_from(r: &mut impl Read) -> Result<Self> {
        let mut magic = [0; 8];
        r.read_exact(&mut magic).map_err(io_error)?;
        if &magic != MAGIC {
            return Err(Error::Malformed);
        }
        let mut server = [0; 32];
        r.read_exact(&mut server).map_err(io_error)?;
        let mut flag = [0];
        r.read_exact(&mut flag).map_err(io_error)?;
        let owner = match flag[0] {
            0 => None,
            1 => {
                let mut id = [0; 32];
                r.read_exact(&mut id).map_err(io_error)?;
                Some(id)
            }
            _ => return Err(Error::Malformed),
        };
        let handle = read_bytes(r, 4096)?;
        let mut n = [0; 4];
        r.read_exact(&mut n).map_err(io_error)?;
        let max_response = u32::from_be_bytes(n) as usize;
        if max_response > crate::codec::MAX_WIRE || server == [0; 32] || handle.is_empty() {
            return Err(Error::Limit);
        }
        let request = read_bytes(r, crate::codec::MAX_WIRE)?;
        Ok(Self {
            server,
            handle,
            owner,
            request,
            max_response,
        })
    }
    fn write_to(&self, w: &mut impl Write) -> Result<()> {
        w.write_all(MAGIC).map_err(io_error)?;
        w.write_all(&self.server).map_err(io_error)?;
        match self.owner {
            None => w.write_all(&[0]).map_err(io_error)?,
            Some(id) => {
                w.write_all(&[1]).map_err(io_error)?;
                w.write_all(&id).map_err(io_error)?;
            }
        }
        write_bytes(w, &self.handle)?;
        w.write_all(&(self.max_response as u32).to_be_bytes())
            .map_err(io_error)?;
        write_bytes(w, &self.request)
    }
    /// Independently pinned destination expected by the endpoint. Verify the actual route.
    pub fn expected_server(&self) -> Id {
        self.server
    }
    /// Opaque routing handle interpreted by the chosen provider.
    pub fn handle(&self) -> &[u8] {
        &self.handle
    }
    /// Verified owner route after handoff, if this channel carries sealed governance.
    pub fn owner_route(&self) -> Option<Id> {
        self.owner
    }
    /// Ready RPC bytes; do not add member/account transport authentication.
    pub fn request(&self) -> &[u8] {
        &self.request
    }
    /// Receiving bound to enforce while reading from the remote service.
    pub fn max_response_bytes(&self) -> usize {
        self.max_response
    }
    /// Reply using the infrastructure identity authenticated by the real routing provider.
    /// An error writes only an empty failure response, with no private diagnostic details.
    pub fn write_reply(&self, w: &mut impl Write, result: Result<ConcealedReply>) -> Result<()> {
        match result {
            Ok(reply) if reply.bytes.len() <= self.max_response => {
                w.write_all(&[0]).map_err(io_error)?;
                w.write_all(&reply.server).map_err(io_error)?;
                write_bytes(w, &reply.bytes)
            }
            _ => w.write_all(&[1]).map_err(io_error),
        }
    }
}
/// Concealed-origin adapter to a separately deployed trusted local provider daemon.
/// Protect the socket and its parent directory against other users. The chosen daemon must
/// implement source concealment and destination authentication; Unix IPC alone supplies neither.
/// Uses one deadline-bound connection per call, and fails closed when the provider is absent.
#[derive(Clone)]
pub struct SocketOrigin {
    socket: PathBuf,
    timeout: Duration,
    owner: Option<Id>,
}
impl SocketOrigin {
    /// Bind to a trusted local provider socket. Timeout must be nonzero and at most 120 seconds.
    pub fn new(socket: impl AsRef<Path>, timeout: Duration) -> Result<Self> {
        if timeout.is_zero() || timeout > Duration::from_secs(120) {
            return Err(Error::Limit);
        }
        Ok(Self {
            socket: socket.as_ref().to_owned(),
            timeout,
            owner: None,
        })
    }
    /// Mark a governance channel with its initially authenticated owner route.
    pub fn with_owner_route(mut self, owner: Id) -> Self {
        self.owner = Some(owner);
        self
    }
    fn exchange_on(
        &self,
        stream: &mut (impl Read + Write),
        destination: &ConcealedRoute,
        request: &[u8],
        max_response_bytes: usize,
    ) -> Result<ConcealedReply> {
        if request.len() > crate::codec::MAX_WIRE || max_response_bytes > crate::codec::MAX_WIRE {
            return Err(Error::Limit);
        }
        ProtectedProxyRequest {
            server: destination.server_identity(),
            handle: destination.handle().to_vec(),
            owner: self.owner,
            request: request.to_vec(),
            max_response: max_response_bytes,
        }
        .write_to(stream)?;
        let mut status = [0];
        stream.read_exact(&mut status).map_err(io_error)?;
        match status[0] {
            0 => (),
            1 => return Err(Error::Storage("protected provider rejected request".into())),
            _ => return Err(Error::Malformed),
        }
        let mut server = [0; 32];
        stream.read_exact(&mut server).map_err(io_error)?;
        Ok(ConcealedReply {
            server,
            bytes: read_bytes(stream, max_response_bytes)?,
        })
    }
}
impl ConcealedOrigin for SocketOrigin {
    fn owner_route_changed(
        &mut self,
        current: &ConcealedRoute,
        owner: Id,
    ) -> Result<ConcealedRoute> {
        self.owner = Some(owner);
        Ok(current.clone())
    }
    fn exchange(
        &mut self,
        destination: &ConcealedRoute,
        request: &[u8],
        max_response_bytes: usize,
    ) -> Result<ConcealedReply> {
        if request.len() > crate::codec::MAX_WIRE || max_response_bytes > crate::codec::MAX_WIRE {
            return Err(Error::Limit);
        }
        let mut stream = UnixStream::connect(&self.socket).map_err(io_error)?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(io_error)?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(io_error)?;
        self.exchange_on(&mut stream, destination, request, max_response_bytes)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    struct Stream {
        input: std::io::Cursor<Vec<u8>>,
        output: Vec<u8>,
    }
    impl Read for Stream {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(out)
        }
    }
    impl Write for Stream {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.output.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    fn check_request(req: &ProtectedProxyRequest) {
        assert_eq!(req.expected_server(), [1; 32]);
        assert_eq!(req.owner_route(), Some([2; 32]));
        assert_eq!(req.handle(), b"opaque");
        assert_eq!(req.request(), b"encrypted");
    }
    fn reply_value() -> ConcealedReply {
        ConcealedReply {
            server: [1; 32],
            bytes: b"reply".to_vec(),
        }
    }
    #[test]
    fn provider_ipc_is_bounded_and_preserves_authenticated_identity_and_owner_routing() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("provider");
        if std::env::var("COPPICE_TEST_SOCKET_TRANSPORT").as_deref() == Ok("1") {
            let listener = UnixListener::bind(&socket).unwrap();
            let worker = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let req = ProtectedProxyRequest::read_from(&mut stream).unwrap();
                check_request(&req);
                req.write_reply(&mut stream, Ok(reply_value())).unwrap();
            });
            let p = SocketOrigin::new(&socket, Duration::from_secs(2))
                .unwrap()
                .with_owner_route([2; 32]);
            let mut channel =
                ConcealedChannel::new(p, ConcealedRoute::new([1; 32], b"opaque".to_vec()).unwrap());
            assert_eq!(
                AuthorityTransport::exchange(&mut channel, b"encrypted").unwrap(),
                b"reply"
            );
            worker.join().unwrap();
            drop(channel);
        } else {
            let origin = SocketOrigin::new(&socket, Duration::from_secs(2))
                .unwrap()
                .with_owner_route([2; 32]);
            let route = ConcealedRoute::new([1; 32], b"opaque".to_vec()).unwrap();
            let request = ProtectedProxyRequest {
                server: [1; 32],
                handle: b"opaque".to_vec(),
                owner: Some([2; 32]),
                request: b"encrypted".to_vec(),
                max_response: 1024,
            };
            let mut response = Vec::new();
            request
                .write_reply(&mut response, Ok(reply_value()))
                .unwrap();
            let mut stream = Stream {
                input: std::io::Cursor::new(response),
                output: Vec::new(),
            };
            let reply = origin
                .exchange_on(&mut stream, &route, b"encrypted", 1024)
                .unwrap();
            assert_eq!(reply.server, [1; 32]);
            assert_eq!(reply.bytes, b"reply");
            check_request(
                &ProtectedProxyRequest::read_from(&mut stream.output.as_slice()).unwrap(),
            );
            // Bound the received length before allocating, using the identical production codec.
            let mut bad = vec![0];
            bad.extend_from_slice(&[1; 32]);
            bad.extend_from_slice(&1025u32.to_be_bytes());
            stream.input = std::io::Cursor::new(bad);
            assert!(matches!(
                origin.exchange_on(&mut stream, &route, b"encrypted", 1024),
                Err(Error::Limit)
            ));
        }
        let p = SocketOrigin::new(dir.path().join("missing"), Duration::from_secs(1)).unwrap();
        let mut channel = ConcealedChannel::new(p, ConcealedRoute::new([1; 32], vec![1]).unwrap());
        assert!(AuthorityTransport::exchange(&mut channel, b"encrypted").is_err());
        let mut bad = Vec::new();
        bad.extend_from_slice(MAGIC);
        bad.extend_from_slice(&[1; 32]);
        bad.push(0);
        bad.extend_from_slice(&4097u32.to_be_bytes());
        assert!(matches!(
            ProtectedProxyRequest::read_from(&mut bad.as_slice()),
            Err(Error::Limit)
        ));
    }
}
