//! Composition of persistent endpoints with independently selected protected transports.
use crate::*;
/// High-level endpoint over protected delivery and sealed member-owner governance.
/// Run its blocking operations on a dedicated worker. Hosts provide storage, identity/approval
/// policy and concealed routing; protocol messages, dependency fetches and retries stay inside Driver.
pub type ProtectedDriver<S, D, G> = Driver<
    S,
    ReplicatedDelivery<ConcealedChannel<D>>,
    RemoteMembership<SealedAuthorityTransport<ConcealedChannel<G>>>,
>;
/// Attach an existing persisted client to separately pinned infrastructure routes and its
/// independently authenticated owner contact. Providers may share a trusted local routing
/// daemon, but must keep endpoint member identity out of relay transport authentication.
pub fn connect_protected<S: Store, D: ConcealedOrigin, G: ConcealedOrigin>(
    client: Client<S>,
    delivery: D,
    delivery_route: ConcealedRoute,
    governance: G,
    governance_route: ConcealedRoute,
    contact: GovernanceContact,
    options: DriverOptions,
) -> Result<ProtectedDriver<S, D, G>> {
    let pin = client.delivery_config()?.authority_key;
    let authority = RemoteMembership::new(SealedAuthorityTransport::new(
        ConcealedChannel::new(governance, governance_route),
        contact,
        &pin,
    )?);
    Driver::new(
        client,
        ReplicatedDelivery::new(ConcealedChannel::new(delivery, delivery_route)),
        authority,
        options,
    )
}
