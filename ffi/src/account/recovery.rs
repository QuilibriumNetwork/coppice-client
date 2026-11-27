use crate::wire::{Bytes, Identifier};
use coppice_client::{
    identity::recovery::{
        sealed_digest, AccountSettingsLocator, ConversationLocator, Listing, RecoveryDirectory,
    },
    Error, Result,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Entry {
    Conversation {
        group: Identifier,
        server: Identifier,
        owner_account: Identifier,
        owner_public_key: Bytes,
        peer: Option<Identifier>,
    },
    Forgotten {
        group: Identifier,
    },
    AccountSettings {
        group: Identifier,
        server: Identifier,
        owner_device: Identifier,
        owner_public_key: Bytes,
    },
}
impl From<Entry> for Listing {
    fn from(value: Entry) -> Self {
        match value {
            Entry::Forgotten { group } => Self::Forgotten(group.0),
            Entry::AccountSettings {
                group,
                server,
                owner_device,
                owner_public_key,
            } => Self::AccountSettings(AccountSettingsLocator {
                group: group.0,
                server: server.0,
                owner_device: owner_device.0,
                owner_public_key: owner_public_key.0.to_vec(),
            }),
            Entry::Conversation {
                group,
                server,
                owner_account,
                owner_public_key,
                peer,
            } => Self::Conversation(ConversationLocator {
                group: group.0,
                server: server.0,
                owner_account: owner_account.0,
                owner_public_key: owner_public_key.0.to_vec(),
                peer: peer.map(|p| p.0),
            }),
        }
    }
}
fn encoded(listing: Listing) -> Value {
    match listing {
        Listing::Forgotten(group) => json!({"kind":"forgotten","group":Identifier(group)}),
        Listing::Conversation(c) => json!({"kind":"conversation","group":Identifier(c.group),
            "server":Identifier(c.server),"owner_account":Identifier(c.owner_account),
            "owner_public_key":hex::encode(c.owner_public_key),"peer":c.peer.map(Identifier)}),
        Listing::AccountSettings(c) => {
            json!({"kind":"account_settings","group":Identifier(c.group),
            "server":Identifier(c.server),"owner_device":Identifier(c.owner_device),
            "owner_public_key":hex::encode(c.owner_public_key)})
        }
    }
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Sealed {
    slot: Identifier,
    revision: u64,
    previous: Identifier,
    ciphertext: Bytes,
    digest: Identifier,
}
impl Sealed {
    fn create(
        directory: &RecoveryDirectory,
        entry: &Listing,
        revision: u64,
        previous: Identifier,
    ) -> Result<Self> {
        let slot = Identifier(directory.listing_slot(entry)?);
        let bytes = directory.seal(entry, revision, &previous.0)?;
        Ok(Self {
            slot,
            revision,
            previous,
            digest: Identifier(sealed_digest(&bytes)),
            ciphertext: Bytes(bytes.into()),
        })
    }
    fn open(&self, directory: &RecoveryDirectory) -> Result<Listing> {
        if sealed_digest(&self.ciphertext.0) != self.digest.0 {
            return Err(Error::Conflict);
        }
        directory.open(
            &self.slot.0,
            self.revision,
            &self.previous.0,
            &self.ciphertext.0,
        )
    }
}
const MAX_HEAD: u64 = (1 << 53) - 1;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    revision: u64,
    digest: Identifier,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    head: u64,
    entries: Vec<Sealed>,
    #[serde(deserialize_with = "Option::deserialize")]
    next: Option<Identifier>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Read {
    head: u64,
    #[serde(deserialize_with = "Option::deserialize")]
    entry: Option<Sealed>,
}
fn validate_head(head: u64, known: u64) -> Result<()> {
    if head < known || head > MAX_HEAD {
        return Err(Error::Conflict);
    }
    Ok(())
}

fn reconcile(
    directory: &RecoveryDirectory,
    wanted: Listing,
    remote: Read,
    known_head: u64,
    known: Option<Pin>,
    mut pending: Option<Sealed>,
) -> Result<Value> {
    validate_head(remote.head, known_head)?;
    let slot = Identifier(directory.listing_slot(&wanted)?);
    let mut revision = 0;
    let mut digest = Identifier([0; 32]);
    if let Some(row) = remote.entry {
        if row.slot != slot || row.revision > remote.head {
            return Err(Error::Conflict);
        }
        let actual = row.open(directory)?;
        revision = row.revision;
        digest = row.digest;
        if let Some(pin) = known {
            if pin.revision == 0
                || revision < pin.revision
                || (pin.revision == revision && pin.digest != digest)
                || (pin.revision.checked_add(1) == Some(revision) && row.previous != pin.digest)
            {
                return Err(Error::Conflict);
            }
        }
        if actual == wanted || matches!(actual, Listing::Forgotten(_)) {
            return Ok(
                json!({"state":"settled","head":remote.head,"revision":revision,"digest":digest,"entry":encoded(actual)}),
            );
        }
        if !matches!(wanted, Listing::Forgotten(_)) {
            return Err(Error::Conflict);
        }
        // A concurrent publication can win the revision reserved for our removal.
        // Only replace that exact, authenticated sibling after observing its winner.
        if let Some(proposal) = pending
            .as_ref()
            .filter(|proposal| proposal.revision == revision && proposal.previous == row.previous)
        {
            if proposal.slot != slot || proposal.open(directory)? != wanted {
                return Err(Error::Conflict);
            }
            pending = None;
        }
    } else if known.is_some() {
        return Err(Error::Conflict);
    }
    let next = revision
        .checked_add(1)
        .filter(|n| *n <= MAX_HEAD)
        .ok_or(Error::Limit)?;
    let sealed = match pending {
        Some(row)
            if row.slot == slot
                && row.revision == next
                && row.previous == digest
                && row.open(directory)? == wanted =>
        {
            row
        }
        Some(_) => return Err(Error::Conflict),
        None => Sealed::create(directory, &wanted, next, digest)?,
    };
    Ok(json!({"state":"pending","head":remote.head,"sealed":sealed}))
}

fn read_settings(
    directory: &RecoveryDirectory,
    remote: Read,
    known_head: u64,
    known: Option<Pin>,
) -> Result<Value> {
    validate_head(remote.head, known_head)?;
    let Some(row) = remote.entry else {
        return if known.is_none() {
            Ok(json!({"head":remote.head,"entry":null}))
        } else {
            Err(Error::Conflict)
        };
    };
    if row.slot.0 != directory.settings_slot()
        || row.revision != 1
        || row.revision > remote.head
        || known.is_some_and(|pin| pin.revision != row.revision || pin.digest != row.digest)
    {
        return Err(Error::Conflict);
    }
    let entry = row.open(directory)?;
    if !matches!(entry, Listing::AccountSettings(_)) {
        return Err(Error::Conflict);
    }
    Ok(
        json!({"head":remote.head,"entry":encoded(entry),"revision":row.revision,"digest":row.digest}),
    )
}

fn verify_page(
    directory: &RecoveryDirectory,
    page: Page,
    known_head: u64,
    at: Option<u64>,
    after: Option<Identifier>,
) -> Result<Value> {
    validate_head(page.head, known_head)?;
    if at.is_some() != after.is_some()
        || at.is_some_and(|head| head != page.head)
        || page.entries.len() > 32
        || page.entries.len() as u64 > page.head
        || ((page.head > 0 || after.is_some()) && page.entries.is_empty())
        || page.next.is_some_and(|next| {
            page.entries.len() != 32 || page.entries.last().is_none_or(|e| e.slot != next)
        })
    {
        return Err(Error::Conflict);
    }
    let mut previous = after;
    let mut result = Vec::with_capacity(page.entries.len());
    for row in page.entries {
        if previous.is_some_and(|slot| slot >= row.slot) || row.revision > page.head {
            return Err(Error::Conflict);
        }
        let entry = row.open(directory)?;
        previous = Some(row.slot);
        result.push(json!({"entry":encoded(entry),"revision":row.revision,"digest":row.digest,"slot":row.slot}));
    }
    Ok(json!({"head":page.head,"entries":result,"next":page.next}))
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Slot {
        group: Identifier,
    },
    SettingsSlot,
    ReadSettings {
        remote: Read,
        known_head: u64,
        known: Option<Pin>,
    },
    Seal {
        entry: Entry,
        revision: u64,
        previous: Identifier,
    },
    Open {
        entries: Vec<Sealed>,
    },
    VerifyPage {
        page: Page,
        known_head: u64,
        at: Option<u64>,
        after: Option<Identifier>,
    },
    Reconcile {
        entry: Box<Entry>,
        remote: Read,
        known_head: u64,
        known: Option<Pin>,
        pending: Option<Sealed>,
    },
}
impl Action {
    pub fn execute(self, directory: &RecoveryDirectory) -> Result<Value> {
        match self {
            Self::Slot { group } => Ok(json!({"slot":Identifier(directory.slot(&group.0)?)})),
            Self::SettingsSlot => Ok(json!({"slot":Identifier(directory.settings_slot())})),
            Self::ReadSettings {
                remote,
                known_head,
                known,
            } => read_settings(directory, remote, known_head, known),
            Self::Seal {
                entry,
                revision,
                previous,
            } => {
                let listing = Listing::from(entry);
                Ok(json!(Sealed::create(
                    directory, &listing, revision, previous
                )?))
            }
            Self::Open { entries } => {
                if entries.len() > 32 {
                    return Err(Error::Limit);
                }
                let mut seen = std::collections::BTreeSet::new();
                let mut results = Vec::with_capacity(entries.len());
                for entry in entries {
                    if !seen.insert(entry.slot.0) {
                        return Err(Error::Conflict);
                    }
                    let listing = entry.open(directory)?;
                    results.push(json!({"slot":entry.slot,"revision":entry.revision,"digest":entry.digest,"entry":encoded(listing)}));
                }
                Ok(json!({"entries":results}))
            }
            Self::VerifyPage {
                page,
                known_head,
                at,
                after,
            } => verify_page(directory, page, known_head, at, after),
            Self::Reconcile {
                entry,
                remote,
                known_head,
                known,
                pending,
            } => reconcile(
                directory,
                (*entry).into(),
                remote,
                known_head,
                known,
                pending,
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn run(directory: &RecoveryDirectory, value: Value) -> Result<Value> {
        serde_json::from_value::<Action>(value)
            .map_err(|_| Error::Malformed)?
            .execute(directory)
    }
    fn chat(group: u8) -> Value {
        let peer = Identifier([2; 32]);
        let mut key = vec![5; 897];
        key[0] = 9;
        json!({"kind":"conversation","group":Identifier([group;32]),"server":Identifier([3;32]),
            "owner_account":peer,"owner_public_key":hex::encode(key),"peer":peer})
    }
    #[test]
    fn settings_creation_and_discovery_preserve_the_first_verified_owner() {
        let directory = RecoveryDirectory::from_seed("test", [1; 32], &[5; 64]).unwrap();
        let initial = json!({"kind":"account_settings","group":Identifier([3;32]),
            "server":Identifier([4;32]),"owner_device":Identifier([6;32]),
            "owner_public_key":format!("09{}", "07".repeat(896))});
        let vacant = json!({"head":4,"entry":null});
        let mut creation =
            json!({"action":"reconcile","entry":initial,"remote":vacant,"known_head":4});
        let sealed = run(&directory, creation.clone()).unwrap()["sealed"].clone();
        assert_eq!(
            sealed["slot"],
            run(&directory, json!({"action":"settings_slot"})).unwrap()["slot"]
        );
        creation["pending"] = sealed.clone();
        assert_eq!(run(&directory, creation.clone()).unwrap()["sealed"], sealed);
        creation["remote"] = json!({"head":5,"entry":sealed});
        assert_eq!(
            run(&directory, creation.clone()).unwrap()["state"],
            "settled"
        );
        let mut read = json!({"action":"read_settings","remote":creation["remote"],"known_head":4});
        let found = run(&directory, read.clone()).unwrap();
        assert_eq!(found["entry"], initial);
        read["known"] = json!({"revision":found["revision"],"digest":found["digest"]});
        read["remote"]["entry"] = Value::Null;
        assert!(run(&directory, read.clone()).is_err());
        read["remote"] = creation["remote"].clone();
        read["known_head"] = json!(6);
        assert!(run(&directory, read.clone()).is_err());
        read["known_head"] = json!(5);
        let candidate =
            json!({"action":"seal","revision":1,"previous":Identifier([0;32]),"entry":initial});
        read["remote"]["entry"] = run(&directory, candidate).unwrap();
        assert!(run(&directory, read).is_err());
        creation["entry"]["owner_device"] = json!(Identifier([9; 32]));
        assert!(run(&directory, creation).is_err());
    }
    #[test]
    fn same_locator_concurrent_winner_exact_retry_and_forgotten_successor() {
        let d = RecoveryDirectory::from_seed("test", [1; 32], &[1; 64]).unwrap();
        let entry = chat(4);
        let mut op = json!({"action":"reconcile","entry":entry,"remote":{"head":0,"entry":null},"known_head":0});
        let first = run(&d, op.clone()).unwrap()["sealed"].clone();
        let other = run(&d, op.clone()).unwrap()["sealed"].clone();
        assert_ne!(first, other);
        op["pending"] = first.clone();
        assert_eq!(run(&d, op.clone()).unwrap()["sealed"], first);
        op["remote"] = json!({"head":1,"entry":other});
        let winner = run(&d, op.clone()).unwrap();
        assert_eq!(winner["state"], "settled");
        assert_eq!(winner["digest"], other["digest"]);
        op["known"] = json!({"revision":1,"digest":winner["digest"]});
        op["entry"] = json!({"kind":"forgotten","group":entry["group"]});
        op["pending"] = Value::Null;
        let forgotten = run(&d, op.clone()).unwrap()["sealed"].clone();
        assert_eq!(forgotten["revision"], 2);
        assert_eq!(forgotten["previous"], other["digest"]);
        op["remote"] = json!({"head":2,"entry":forgotten});
        op["entry"] = entry;
        op["pending"] = first.clone();
        assert_eq!(run(&d, op.clone()).unwrap()["entry"]["kind"], "forgotten");
        op["remote"] = json!({"head":2,"entry":null});
        assert!(run(&d, op.clone()).is_err());
        op["remote"] = json!({"head":2,"entry":first});
        assert!(run(&d, op.clone()).is_err());
        op["remote"] = json!({"head":1,"entry":other});
        op["known_head"] = json!(2);
        assert!(run(&d, op.clone()).is_err());
        op["known_head"] = json!(1);
        op["entry"]["owner_public_key"] = json!(format!("09{}", "03".repeat(896)));
        assert!(run(&d, op).is_err());
    }
    #[test]
    fn pending_removal_survives_a_concurrent_first_publication() {
        let directory = RecoveryDirectory::from_seed("test", [1; 32], &[1; 64]).unwrap();
        let entry = chat(4);
        let empty = json!({"head":0,"entry":null});
        let mut forget = json!({
            "action":"reconcile","entry":{"kind":"forgotten","group":entry["group"]},
            "remote":empty,"known_head":0
        });
        let initial_removal = run(&directory, forget.clone()).unwrap()["sealed"].clone();
        let publication = run(
            &directory,
            json!({
                "action":"reconcile","entry":entry,"remote":empty,"known_head":0
            }),
        )
        .unwrap()["sealed"]
            .clone();
        forget["pending"] = initial_removal.clone();
        forget["remote"] = json!({"head":1,"entry":publication});
        let successor = run(&directory, forget.clone()).unwrap()["sealed"].clone();
        assert_eq!(successor["revision"], 2);
        assert_eq!(successor["previous"], publication["digest"]);
        forget["pending"] = successor.clone();
        assert_eq!(
            run(&directory, forget.clone()).unwrap()["sealed"],
            successor
        );
        forget["remote"] = json!({"head":2,"entry":successor});
        let removed = run(&directory, forget.clone()).unwrap();
        assert_eq!(removed["state"], "settled");
        assert_eq!(removed["entry"]["kind"], "forgotten");

        forget["remote"] = json!({"head":1,"entry":publication});
        forget["pending"] = initial_removal;
        forget["pending"]["digest"] = publication["digest"].clone();
        assert!(run(&directory, forget).is_err());
    }

    #[test]
    fn recovery_pages_enforce_snapshot_order_and_authenticate_every_row() {
        let d = RecoveryDirectory::from_seed("test", [1; 32], &[4; 64]).unwrap();
        let mut rows:Vec<_>=(1..=33).map(|i|run(&d,json!({"action":"seal","entry":chat(i),"revision":1,"previous":Identifier([0;32])})).unwrap()).collect();
        rows.sort_by_key(|v| v["slot"].as_str().unwrap().to_owned());
        let next = rows[31]["slot"].clone();
        let mut page = json!({"action":"verify_page","page":{"head":33,"entries":rows[..32],"next":next},"known_head":33});
        assert_eq!(
            run(&d, page.clone()).unwrap()["entries"]
                .as_array()
                .unwrap()
                .len(),
            32
        );
        page["page"]["next"] = rows[30]["slot"].clone();
        assert!(run(&d, page.clone()).is_err());
        page["page"]["next"] = next.clone();
        page["page"]["entries"].as_array_mut().unwrap().swap(0, 1);
        assert!(run(&d, page.clone()).is_err());
        page["at"] = json!(33);
        page["after"] = next;
        page["page"] = json!({"head":33,"entries":[rows[32]],"next":null});
        assert_eq!(
            run(&d, page.clone()).unwrap()["entries"][0]["slot"],
            rows[32]["slot"]
        );
        page["at"] = json!(32);
        assert!(run(&d, page.clone()).is_err());
        page["at"] = json!(33);
        page["page"]["entries"][0]["ciphertext"] = rows[4]["ciphertext"].clone();
        assert!(run(&d, page).is_err());
        for invalid in [
            json!({"head":3,"entries":[],"next":null}),
            json!({"head":0,"entries":[]}),
        ] {
            assert!(run(
                &d,
                json!({"action":"verify_page","known_head":0,"page":invalid})
            )
            .is_err());
        }
        assert!(run(&d,json!({"action":"verify_page","known_head":0,"page":{"head":0,"entries":[],"next":null}})).is_ok());
    }
}
