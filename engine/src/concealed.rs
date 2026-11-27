//! Pluggable concealed-origin I/O. Providers are trusted host components, not relay claims.
#[cfg(unix)]
mod proxy;
use crate::{AuthorityTransport, DeliveryTransport, Error, Id, Result};
#[cfg(unix)]
pub use proxy::{ProtectedProxyRequest, SocketOrigin};
/// An independently pinned server route. This identifies infrastructure, never a member.
#[derive(Clone)]
pub struct ConcealedRoute {
    server: Id,
    handle: Vec<u8>,
}
impl ConcealedRoute {
    /// Bind an opaque provider-specific destination to its authenticated server identity.
    pub fn new(server: Id, handle: Vec<u8>) -> Result<Self> {
        if server == [0; 32] || handle.is_empty() || handle.len() > 4096 {
            return Err(Error::Limit);
        }
        Ok(Self { server, handle })
    }
    /// Expected authenticated infrastructure identity, used to isolate replica cursors.
    pub fn server_identity(&self) -> Id {
        self.server
    }
    /// Provider-specific routing bytes, without any Coppice member/account identifier.
    pub fn handle(&self) -> &[u8] {
        &self.handle
    }
}
/// A provider-authenticated reply. The identity must come from the actual protected route,
/// not an identity/stream field supplied by a remote server's application response.
pub struct ConcealedReply {
    /// Actual infrastructure endpoint authenticated by the provider.
    pub server: Id,
    /// Complete bounded opaque response bytes.
    pub bytes: Vec<u8>,
}
/// Host transport which hides the endpoint's source address from the destination service.
/// Implement Tor/I2P/another reviewed routing system here. There is no direct fallback.
/// This is an integration contract, not an anonymity claim for arbitrary implementations.
pub trait ConcealedOrigin {
    /// Resolve an authenticated successor's opaque owner route. The default keeps a fixed
    /// protected relay which routes the sealed envelope itself. Direct-owner providers must
    /// return the successor's independently authenticated protected destination, or fail.
    fn owner_route_changed(
        &mut self,
        current: &ConcealedRoute,
        _owner: Id,
    ) -> Result<ConcealedRoute> {
        Ok(current.clone())
    }
    /// Send ready bytes without sender-account authentication or member transport identities.
    /// Enforce max_response_bytes while receiving, before allocating an oversized response.
    fn exchange(
        &mut self,
        destination: &ConcealedRoute,
        request: &[u8],
        max_response_bytes: usize,
    ) -> Result<ConcealedReply>;
}
/// Runtime-independent opaque RPC adapter for delivery or sealed owner traffic. Use with
/// RemoteDelivery/ReplicatedDelivery, or inside SealedAuthorityTransport for governance.
pub struct ConcealedChannel<P: ConcealedOrigin> {
    provider: P,
    route: ConcealedRoute,
}
impl<P: ConcealedOrigin> ConcealedChannel<P> {
    /// Attach a protected routing provider and an independently authenticated service route.
    pub fn new(provider: P, route: ConcealedRoute) -> Self {
        Self { provider, route }
    }
    /// Recover the host provider for shutdown. No protocol keys are held by this adapter.
    pub fn into_provider(self) -> P {
        self.provider
    }
    fn call(&mut self, request: &[u8]) -> Result<Vec<u8>> {
        if request.len() > crate::codec::MAX_WIRE {
            return Err(Error::Limit);
        }
        let reply = self
            .provider
            .exchange(&self.route, request, crate::codec::MAX_WIRE)?;
        if reply.server != self.route.server {
            return Err(Error::Unauthorized);
        }
        if reply.bytes.len() > crate::codec::MAX_WIRE {
            return Err(Error::Limit);
        }
        Ok(reply.bytes)
    }
}
impl<P: ConcealedOrigin> DeliveryTransport for ConcealedChannel<P> {
    fn server_identity(&self) -> Id {
        self.route.server
    }
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>> {
        self.call(request)
    }
}
impl<P: ConcealedOrigin> AuthorityTransport for ConcealedChannel<P> {
    fn owner_route_changed(&mut self, owner: Id) -> Result<()> {
        let next = self.provider.owner_route_changed(&self.route, owner)?;
        self.route = next;
        Ok(())
    }
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>> {
        self.call(request)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    struct Provider {
        server: Id,
        fail: bool,
    }
    impl ConcealedOrigin for Provider {
        fn exchange(
            &mut self,
            r: &ConcealedRoute,
            b: &[u8],
            limit: usize,
        ) -> Result<ConcealedReply> {
            assert_eq!(r.handle(), b"opaque route");
            assert_eq!(limit, crate::codec::MAX_WIRE);
            if self.fail {
                return Err(Error::Storage("protected route unavailable".into()));
            }
            Ok(ConcealedReply {
                server: self.server,
                bytes: b.to_vec(),
            })
        }
    }
    #[test]
    fn protected_route_failure_never_falls_back_and_reply_identity_is_bound() {
        let route = ConcealedRoute::new([1; 32], b"opaque route".to_vec()).unwrap();
        let mut wrong = ConcealedChannel::new(
            Provider {
                server: [2; 32],
                fail: false,
            },
            route.clone(),
        );
        assert!(matches!(
            DeliveryTransport::exchange(&mut wrong, b"wire"),
            Err(Error::Unauthorized)
        ));
        let mut offline = ConcealedChannel::new(
            Provider {
                server: [1; 32],
                fail: true,
            },
            route.clone(),
        );
        assert!(matches!(
            AuthorityTransport::exchange(&mut offline, b"wire"),
            Err(Error::Storage(_))
        ));
        let mut working = ConcealedChannel::new(
            Provider {
                server: [1; 32],
                fail: false,
            },
            route,
        );
        assert_eq!(
            DeliveryTransport::exchange(&mut working, b"wire").unwrap(),
            b"wire"
        );
    }
}
