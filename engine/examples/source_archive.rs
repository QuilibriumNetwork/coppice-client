//! Source-index/export measurement; this is one in-process demonstration, not a group-scale or RSS claim.
use coppice::*;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
struct Measured {
    store: MemoryStore,
    peak: Arc<AtomicUsize>,
    current: Arc<AtomicUsize>,
}
impl Store for Measured {
    fn load(&self) -> Result<Option<Snapshot>> {
        self.store.load()
    }
    fn commit(
        &mut self,
        old: Option<u64>,
        next: Snapshot,
        m: &[ReceivedMessage<'_>],
    ) -> Result<()> {
        let size = next.bytes.len();
        self.store.commit(old, next, m)?;
        self.peak.fetch_max(size, Ordering::Relaxed);
        self.current.store(size, Ordering::Relaxed);
        Ok(())
    }
}
fn main() -> Result<()> {
    let count = std::env::args()
        .nth(1)
        .map(|s| s.parse::<u64>().expect("integer segment count"))
        .unwrap_or(1000);
    if count == 0 || count > 100_000 {
        return Err(Error::Limit);
    }
    let start = std::time::Instant::now();
    let authority = Arc::new(Mutex::new(TrustedAuthority::new()));
    let config = GroupConfig::new(
        authority.lock().unwrap().public_key(),
        Limits {
            archive_records: 2,
            roster_capacity: 2,
            ..Limits::default()
        },
    )?;
    let delivery = MemoryDelivery::default();
    delivery.register_group(config.delivery_config())?;
    let mut d = Driver::new(
        Client::create(MemoryStore::default(), config)?,
        delivery,
        authority,
        DriverOptions::default(),
    )?;
    let offer = d.join_request()?;
    let id = offer.device_id();
    let plan = InventoryPlan::new(&[id])?;
    let (messages, _) = d.provision_inventory(&plan, &[offer], id, 4)?;
    for m in messages {
        d.accept_inventory(&[m.request])?;
    }
    d.poll()?;
    d.change_members(&[id], Policy::AllRetained)?;
    let peak = Arc::new(AtomicUsize::new(0));
    let current = Arc::new(AtomicUsize::new(0));
    let mut vault = d.create_archive_vault(
        Measured {
            store: MemoryStore::default(),
            peak: peak.clone(),
            current: current.clone(),
        },
        MemoryArchiveObjects::default(),
    )?;
    let live_before = d
        .client()
        .storage()
        .load()?
        .ok_or(Error::State)?
        .bytes
        .len();
    for i in 0..count {
        d.send_archived(&mut vault, &i.to_be_bytes())?;
    }
    let live_after = d
        .client()
        .storage()
        .load()?
        .ok_or(Error::State)?
        .bytes
        .len();
    let source_root = current.load(Ordering::Relaxed);
    let setup_seconds = start.elapsed().as_secs_f64();
    let offer = d.join_request()?;
    let (grant, _) = d.begin_history_export(
        &mut vault,
        &offer,
        HistoryRange {
            first_era: 0,
            last_era: 0,
        },
    )?;
    let mut steps = 0;
    while !vault.export_progress(grant)?.root_ready {
        d.advance_history_export(&mut vault, grant)?;
        steps += 1;
    }
    let (root, _) = d.finish_history_export(&mut vault, grant)?;
    let (store, objects) = vault.into_parts();
    let before_collection = objects.ciphertext_bytes();
    let mut vault = d.open_archive_vault(store, objects)?;
    let collection_start = std::time::Instant::now();
    d.start_archive_collection(&mut vault)?;
    let mut collection_steps = 0;
    let collection = loop {
        let p = d.collect_archive_step(&mut vault, 64)?;
        collection_steps += 1;
        if p.finished() {
            break p;
        }
    };
    let (_store, objects) = vault.into_parts();
    let after_collection = objects.ciphertext_bytes();
    println!("{{\"segments\":{count},\"live_staging_limit\":2,\"live_before\":{live_before},\"live_after\":{live_after},\"source_root_bytes\":{source_root},\"source_peak_state\":{},\"index_bytes_before_collection\":{before_collection},\"index_bytes_after_collection\":{after_collection},\"collection_reclaimed_bytes\":{},\"collection_steps\":{collection_steps},\"collection_seconds\":{:.3},\"export_steps\":{steps},\"grant_root_bytes\":{},\"setup_seconds\":{setup_seconds:.3},\"total_seconds\":{:.3}}}",peak.load(Ordering::Relaxed),collection.reclaimed_bytes,collection_start.elapsed().as_secs_f64(),root.bytes.len(),start.elapsed().as_secs_f64());
    Ok(())
}
