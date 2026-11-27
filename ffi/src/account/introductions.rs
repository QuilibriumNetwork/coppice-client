//! The account handle owns a separate witnessed inbox. Restoring a seed never
//! creates or opens another installation's one-use invitation keys.
use super::{Account, Metadata};
use crate::{
    storage::Lease,
    wire::{Bytes, Identifier, Reply},
};
use coppice_client::{
    account::DeviceAccount,
    identity::{
        introduction::{
            IntroductionAccount, IntroductionEnvelope, IntroductionInbox, IntroductionMessage,
            IntroductionOffer, OfferReservation, OpenedIntroduction, INTRODUCTION_SLOTS,
        },
        AccountStatement,
    },
    Error, Id, KeyStore, Result, SqliteStore, Store,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Default, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Setup {
    #[default]
    Absent,
    Initializing,
    Ready,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Prepare {
        slot: u8,
        issuance: Identifier,
        previous: Option<Identifier>,
        issued: u64,
        expires: u64,
    },
    Slots,
    PruneOutgoing {
        retain_seconds: u64,
    },
    OffersToPublish {
        count: u8,
    },
    Published {
        slot: u8,
        offer: Identifier,
    },
    Acknowledged {
        slot: u8,
        offer: Identifier,
        receipt: Identifier,
    },
    PeerCheckpoint {
        account: Identifier,
    },
    Outgoing {
        operation: Identifier,
    },
    DiscardUnopened {
        slot: u8,
        offer: Identifier,
        receipt: Identifier,
    },
    ObservePeer {
        peer: Box<AccountStatement>,
    },
    Send {
        recipient: Box<AccountStatement>,
        offer: Box<IntroductionOffer>,
        operation: Identifier,
        expires: u64,
        body: Bytes,
    },
    SendToDevice {
        device: Identifier,
        offer: Box<IntroductionOffer>,
        operation: Identifier,
        expires: u64,
        body: Bytes,
    },
    Receive {
        sender: Box<AccountStatement>,
        envelope: Box<IntroductionEnvelope>,
        receipt: Option<Identifier>,
    },
    ReceiveFromDevice {
        device: Identifier,
        envelope: Box<IntroductionEnvelope>,
        receipt: Option<Identifier>,
    },
    Pending {
        slot: u8,
        receipt: Identifier,
    },
    Retire {
        slot: u8,
        offer: Identifier,
        receipt: Option<Identifier>,
    },
    ForgetOutgoing {
        operation: Identifier,
        receipt: Identifier,
    },
}

fn received(value: OpenedIntroduction) -> Reply {
    Reply(json!({"state":value.state,"body":Bytes(value.body)}))
}

fn sealed(envelope: IntroductionEnvelope, account: &AccountStatement) -> Reply {
    Reply(json!({"receipt":Identifier(envelope.receipt(account)),"envelope":envelope}))
}

fn check_receipt(
    expected: Option<Identifier>,
    envelope: &IntroductionEnvelope,
    account: &AccountStatement,
) -> Result<()> {
    if expected.is_some_and(|id| id.0 != envelope.receipt(account)) {
        return Err(Error::Conflict);
    }
    Ok(())
}

impl<K: KeyStore> Account<K> {
    fn save_inbox_phase(
        &mut self,
        metadata: &mut Metadata,
        expected: Id,
        phase: Setup,
    ) -> Result<Id> {
        metadata.introductions = phase;
        let encoded = metadata.encode()?;
        if !self
            .keys
            .compare_exchange(&self.name, Some(expected), &encoded)?
        {
            return Err(Error::Conflict);
        }
        let current = self.keys.read(&self.name)?.ok_or(Error::Unauthorized)?;
        if current.secret.as_slice() != encoded.as_slice() {
            return Err(Error::Conflict);
        }
        Ok(current.version)
    }
    pub(super) fn introduction_command(
        &mut self,
        session: &DeviceAccount,
        statement: &AccountStatement,
        action: Action,
        mut meta_version: Id,
        metadata: &mut Metadata,
        credential_version: Id,
    ) -> Result<Reply> {
        let local = IntroductionAccount::new(session, statement)?;
        let _lease = Lease::acquire(&self.inbox_path)?;
        let exists = crate::platform::try_exists(&self.inbox_path).map_err(|_| Error::State)?;
        let anchor = self
            .keys
            .read(&format!("{}/anchor", self.inbox_namespace))?
            .is_some();
        let messages = self
            .keys
            .read(&format!("{}/messages", self.inbox_namespace))?
            .is_some();
        if metadata.introductions == Setup::Absent {
            if exists || anchor || messages {
                return Err(Error::Conflict);
            }
            let empty = match &action {
                Action::Slots => Some(json!({"slots":[]})),
                Action::PruneOutgoing { .. } => Some(json!({"removed":0})),
                Action::PeerCheckpoint { .. } => Some(json!({"pin":null})),
                Action::Outgoing { .. } => Some(json!({"envelope":null,"receipt":null})),
                _ => None,
            };
            if let Some(empty) = empty {
                self.unchanged(meta_version, credential_version)?;
                return Ok(Reply(empty));
            }
            if !matches!(
                action,
                Action::Prepare { .. }
                    | Action::OffersToPublish { .. }
                    | Action::Send { .. }
                    | Action::SendToDevice { .. }
                    | Action::ObservePeer { .. }
            ) {
                return Err(Error::State);
            }
            meta_version = self.save_inbox_phase(metadata, meta_version, Setup::Initializing)?;
        }
        if metadata.introductions == Setup::Ready && (!exists || !anchor || !messages) {
            return Err(Error::Unauthorized);
        }
        let store = SqliteStore::open_with_key_store(
            &self.inbox_path,
            self.keys.clone(),
            &self.inbox_namespace,
        )?;
        let mut inbox = if metadata.introductions == Setup::Initializing && store.load()?.is_none()
        {
            IntroductionInbox::create(store, local)?
        } else {
            IntroductionInbox::open(store, local)?
        };
        if metadata.introductions == Setup::Initializing {
            meta_version = self.save_inbox_phase(metadata, meta_version, Setup::Ready)?;
        }
        self.unchanged(meta_version, credential_version)?;
        let now = crate::platform::since_epoch()?.as_secs();
        let reply = match action {
            Action::PruneOutgoing { retain_seconds } => {
                Reply(json!({"removed":inbox.prune_outgoing(local,retain_seconds,now)?}))
            }
            Action::Prepare {
                slot,
                issuance,
                previous,
                issued,
                expires,
            } => {
                let offer = inbox.prepare(
                    local,
                    OfferReservation {
                        slot,
                        issuance: issuance.0,
                        previous: previous.map(|v| v.0),
                        issued,
                        expires,
                    },
                    now,
                )?;
                Reply(json!({"id":Identifier(offer.id(statement)),"offer":offer}))
            }
            Action::Slots => {
                let mut slots = Vec::new();
                for n in 0..INTRODUCTION_SLOTS {
                    if let Some(s) = inbox.slot(local, n)? {
                        slots.push(json!({"id":Identifier(s.offer.id(statement)),"slot":n,"previous":s.previous.map(Identifier),"offer":s.offer,"state":s.state,"acknowledged":s.acknowledged,"published":s.published}));
                    }
                }
                Reply(json!({"slots":slots}))
            }
            Action::OffersToPublish { count } => {
                let offers=inbox.offers_to_publish(local,count,now)?.into_iter().map(|s|
                    json!({"id":Identifier(s.offer.id(statement)),"slot":s.offer.slot,"previous":s.previous.map(Identifier),"offer":s.offer})
                ).collect::<Vec<_>>();
                Reply(json!({"offers":offers}))
            }
            Action::Published { slot, offer } => {
                inbox.published(local, slot, offer.0)?;
                Reply(json!({"published":offer}))
            }
            Action::Acknowledged {
                slot,
                offer,
                receipt,
            } => {
                inbox.acknowledged(local, slot, offer.0, receipt.0)?;
                Reply(json!({"acknowledged":receipt}))
            }
            Action::PeerCheckpoint { account } => Reply(
                json!({"pin":inbox.peer_checkpoint(local,account.0)?.map(|(revision,digest)|
                json!({"account":account,"revision":revision,"digest":Identifier(digest)}))}),
            ),
            Action::Outgoing { operation } => {
                let envelope = inbox.outgoing(local, operation.0)?;
                Reply(
                    json!({"receipt":envelope.as_ref().map(|e|Identifier(e.receipt(statement))),"envelope":envelope}),
                )
            }
            Action::DiscardUnopened {
                slot,
                offer,
                receipt,
            } => {
                inbox.discard_unopened(local, slot, offer.0, receipt.0)?;
                Reply(json!({"discarded":receipt}))
            }
            Action::ObservePeer { peer } => {
                inbox.observe_peer(local, &peer)?;
                Reply(
                    json!({"account":Identifier(peer.account_id()),"revision":peer.revision,"digest":Identifier(peer.digest()?)}),
                )
            }
            Action::Send {
                recipient,
                offer,
                operation,
                expires,
                body,
            } => {
                let envelope = inbox.send(
                    local,
                    &recipient,
                    &offer,
                    IntroductionMessage {
                        operation: operation.0,
                        expires,
                        body: &body.0,
                    },
                    now,
                )?;
                sealed(envelope, statement)
            }
            Action::SendToDevice {
                device,
                offer,
                operation,
                expires,
                body,
            } => {
                let envelope = inbox.send_to_device(
                    local,
                    device.0,
                    &offer,
                    IntroductionMessage {
                        operation: operation.0,
                        expires,
                        body: &body.0,
                    },
                    now,
                )?;
                sealed(envelope, statement)
            }
            Action::Receive {
                sender,
                envelope,
                receipt,
            } => {
                check_receipt(receipt, &envelope, &sender)?;
                received(inbox.receive(local, &sender, &envelope, now)?)
            }
            Action::ReceiveFromDevice {
                device,
                envelope,
                receipt,
            } => {
                check_receipt(receipt, &envelope, statement)?;
                received(inbox.receive_from_device(local, device.0, &envelope, now)?)
            }
            Action::Pending { slot, receipt } => received(inbox.pending(local, slot, receipt.0)?),
            Action::Retire {
                slot,
                offer,
                receipt,
            } => {
                inbox.retire(local, slot, offer.0, receipt.map(|r| r.0), now)?;
                Reply(json!({"retired":true}))
            }
            Action::ForgetOutgoing { operation, receipt } => {
                inbox.forget_outgoing(local, operation.0, receipt.0, now)?;
                Reply(json!({"forgotten":true}))
            }
        };
        self.unchanged(meta_version, credential_version)?;
        Ok(reply)
    }
}
