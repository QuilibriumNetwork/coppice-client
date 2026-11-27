//! Application account boundaries above member-held Coppice governance.
//!
//! A DM pins two root identities for its lifetime. Owner authority cannot enlarge
//! that boundary. Each root independently authorizes and revokes its own devices.
use crate::identity::{AccountStatement, GroupDeviceBinding};
use crate::{
    Driver, DriverReport, Error, HistoryRange, Id, JoinRequest, MembershipService, Outbound,
    Result, SendAttempt, Store, Transport,
};
use std::collections::{BTreeMap, BTreeSet};

/// Private enrollment evidence; never publish this mapping on delivery routes.
pub struct AccountMember {
    /// Device-signed account/group binding.
    pub binding: GroupDeviceBinding,
    /// Exact fresh Coppice join offer covered by the binding signature.
    pub offer: JoinRequest,
}

/// Device authorization for the membership in an installed Coppice encryption era.
/// Construct from the authenticated bootstrap and persist the policy with the endpoint.
pub struct AccountAudience {
    application: String,
    deployment: Id,
    group: Id,
    fixed: Option<BTreeSet<Id>>,
}

/// Immutable account audience for a direct conversation or private account sync.
pub struct FixedAccounts(AccountAudience);

impl From<FixedAccounts> for AccountAudience {
    fn from(fixed: FixedAccounts) -> Self {
        fixed.0
    }
}

impl FixedAccounts {
    /// Verify the complete encryption-era roster against the immutable account selection.
    pub fn check(
        &self,
        group: Id,
        roster: &[Id],
        statements: &[AccountStatement],
        members: &[AccountMember],
    ) -> Result<()> {
        self.0.check(group, roster, statements, members)
    }
    /// Prepare or retry a durable send within this account selection.
    pub fn send<S: Store, T: Transport, A: MembershipService>(
        &self,
        driver: &mut Driver<S, T, A>,
        sequence: u64,
        plaintext: &[u8],
        statements: &[AccountStatement],
        members: &[AccountMember],
    ) -> Result<SendAttempt> {
        self.0
            .send(driver, sequence, plaintext, statements, members)
    }
    /// Apply explicit history consent to a currently authorized recipient.
    pub fn grant_history<S: Store, T: Transport, A: MembershipService>(
        &self,
        driver: &mut Driver<S, T, A>,
        recipient: &JoinRequest,
        range: HistoryRange,
        statements: &[AccountStatement],
        members: &[AccountMember],
    ) -> Result<(Outbound, DriverReport)> {
        self.0
            .grant_history(driver, recipient, range, statements, members)
    }
    /// Exactly two different account roots. A third root requires a new conversation.
    pub fn direct(application: &str, deployment: Id, group: Id, accounts: [Id; 2]) -> Result<Self> {
        if accounts[0] == accounts[1] {
            return Err(Error::Malformed);
        }
        Self::new(
            application,
            deployment,
            group,
            accounts.into_iter().collect(),
        )
    }
    /// A private synchronization group accepts devices of only one account root.
    pub fn account_sync(application: &str, deployment: Id, group: Id, account: Id) -> Result<Self> {
        Self::new(
            application,
            deployment,
            group,
            [account].into_iter().collect(),
        )
    }
    fn new(application: &str, deployment: Id, group: Id, accounts: BTreeSet<Id>) -> Result<Self> {
        if accounts.contains(&[0; 32]) {
            return Err(Error::Malformed);
        }
        Ok(Self(AccountAudience::new(
            application,
            deployment,
            group,
            Some(accounts),
        )?))
    }
}

impl AccountAudience {
    /// An owner's signed encryption era selects the group membership. Each root
    /// independently authorizes the actual devices in that era.
    pub fn managed_group(application: &str, deployment: Id, group: Id) -> Result<Self> {
        Self::new(application, deployment, group, None)
    }

    fn new(
        application: &str,
        deployment: Id,
        group: Id,
        fixed: Option<BTreeSet<Id>>,
    ) -> Result<Self> {
        if application.is_empty()
            || application.len() > 64
            || deployment == [0; 32]
            || group == [0; 32]
        {
            return Err(Error::Malformed);
        }
        Ok(Self {
            application: application.into(),
            deployment,
            group,
            fixed,
        })
    }
    /// Validate authenticated membership against *current*, independently pinned
    /// root statements. Historical signatures alone cannot bypass revocation.
    /// Every roster entry must match an exact bound offer and an authorized device.
    pub fn check(
        &self,
        group: Id,
        roster: &[Id],
        statements: &[AccountStatement],
        members: &[AccountMember],
    ) -> Result<()> {
        if group != self.group
            || roster.is_empty()
            || roster.len() > 128
            || members.len() > 128
            || statements.is_empty()
            || statements.len() > roster.len()
            || self
                .fixed
                .as_ref()
                .is_some_and(|accounts| accounts.len() != statements.len())
            || (self.fixed.is_none() && members.len() != roster.len())
        {
            return Err(Error::Unauthorized);
        }
        let mut roots = BTreeMap::new();
        for statement in statements {
            statement.verify(&self.application, &self.deployment)?;
            if self
                .fixed
                .as_ref()
                .is_some_and(|accounts| !accounts.contains(&statement.account_id()))
                || roots.insert(statement.account_id(), statement).is_some()
            {
                return Err(Error::Unauthorized);
            }
        }
        let mut bound = BTreeMap::new();
        for member in members {
            if bound.insert(member.offer.device_id(), member).is_some() {
                return Err(Error::Conflict);
            }
        }
        let mut seen = BTreeSet::new();
        let mut devices = BTreeSet::new();
        let mut represented = BTreeSet::new();
        for id in roster {
            if !seen.insert(*id) {
                return Err(Error::Conflict);
            }
            let member = bound.get(id).ok_or(Error::Unauthorized)?;
            let root = roots
                .get(&member.binding.account)
                .ok_or(Error::Unauthorized)?;
            member
                .binding
                .verify(root, &group, id, &member.offer.to_private_bytes())?;
            if !devices.insert((member.binding.account, member.binding.device)) {
                return Err(Error::Conflict);
            }
            represented.insert(member.binding.account);
        }
        // Every supplied root must actually authorize a device in this era.
        if represented.len() != roots.len() {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    /// Checked durable send. The engine verifies the full roster for the encryption
    /// era inside this call and prevents membership changes before encryption commits.
    /// It respects `sync_before_send`; cached membership does not authorize revoked
    /// devices. Supply freshly resolved account statements; if current account
    /// discovery is unavailable, do not call this API.
    pub fn send<S: Store, T: Transport, A: MembershipService>(
        &self,
        driver: &mut Driver<S, T, A>,
        sequence: u64,
        plaintext: &[u8],
        statements: &[AccountStatement],
        members: &[AccountMember],
    ) -> Result<SendAttempt> {
        if driver.client().group_id()? != self.group {
            return Err(Error::Unauthorized);
        }
        let check = |group, roster: &[Id]| self.check(group, roster, statements, members);
        if self.fixed.is_none() {
            driver.send_once_checked_observed(sequence, plaintext, check)
        } else {
            driver.send_once_checked(sequence, plaintext, check)
        }
    }
    /// Explicit history consent additionally requires a currently authorized bound
    /// recipient in the installed audience. Never call unguarded history/export APIs for
    /// these groups. The range is still selected by the application's consent UI.
    pub fn grant_history<S: Store, T: Transport, A: MembershipService>(
        &self,
        driver: &mut Driver<S, T, A>,
        recipient: &JoinRequest,
        range: HistoryRange,
        statements: &[AccountStatement],
        members: &[AccountMember],
    ) -> Result<(Outbound, DriverReport)> {
        let (roster, _) = driver.current_membership()?;
        self.check_history_recipient(
            driver.client().group_id()?,
            &roster,
            recipient,
            statements,
            members,
        )?;
        driver.grant_history(recipient, range)
    }

    /// Check the full era and the exact recipient offer before an explicit history grant.
    pub fn check_history_recipient(
        &self,
        group: Id,
        roster: &[Id],
        recipient: &JoinRequest,
        statements: &[AccountStatement],
        members: &[AccountMember],
    ) -> Result<()> {
        self.check(group, roster, statements, members)?;
        if !roster.contains(&recipient.device_id()) {
            return Err(Error::Unauthorized);
        }
        let bound = members
            .iter()
            .find(|m| m.offer.device_id() == recipient.device_id())
            .ok_or(Error::Unauthorized)?;
        if bound.offer.to_private_bytes() != recipient.to_private_bytes() {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}
