//! One-device disk churn measurement. File lengths are not physical erasure or RSS.
use coppice::*;
use std::{
    collections::BTreeSet,
    path::Path,
    sync::{Arc, Mutex},
    time::Instant,
};
type Vault = ArchiveVault<SqliteStore<FileWitness>, SqliteArchiveObjects>;
fn reopen(dir: &Path) -> Result<Vault> {
    ArchiveVault::open(
        SqliteStore::open(
            dir.join("roots.sqlite"),
            FileWitness::open(dir.join("witness"))?,
            [9; 32],
        )?,
        SqliteArchiveObjects::open(dir.join("objects.sqlite"), 256 * 1024 * 1024)?,
    )
}
fn collect(v: &mut Vault) -> Result<usize> {
    let mut steps = 0;
    if let Some(mut p) = v.collection_progress()? {
        while !p.finished() {
            p = v.continue_collection(64)?;
            steps += 1;
        }
    }
    let mut p = v.start_collection()?;
    while !p.finished() {
        p = v.continue_collection(64)?;
        steps += 1;
    }
    Ok(steps)
}
fn compact(v: &mut Vault) -> Result<usize> {
    let mut steps = 0;
    while v.object_storage_stats()?.free_pages > 0 {
        let p = v.compact_object_storage(64)?;
        if p.rebuild_required {
            return Err(Error::State);
        }
        steps += 1;
    }
    v.checkpoint_object_storage()?;
    Ok(steps)
}
fn stats(s: &ArchiveStorageStats) -> String {
    format!("{{\"ciphertext_bytes\":{},\"database_file_bytes\":{},\"wal_file_bytes\":{},\"database_pages\":{},\"free_pages\":{},\"page_bytes\":{}}}",s.ciphertext_bytes,s.database_file_bytes,s.wal_file_bytes,s.database_pages,s.free_pages,s.page_bytes)
}
fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let count = args
        .next()
        .map(|s| s.parse::<u64>().expect("segments per cycle"))
        .unwrap_or(128);
    let cycles = args
        .next()
        .map(|s| s.parse::<u64>().expect("cycles"))
        .unwrap_or(3);
    if count == 0 || count > 10_000 || cycles == 0 || cycles > 32 {
        return Err(Error::Limit);
    }
    let dir = tempfile::tempdir().map_err(|e| Error::Storage(e.to_string()))?;
    let authority = Arc::new(Mutex::new(TrustedAuthority::new()));
    let config = GroupConfig::new(
        authority.lock().unwrap().public_key(),
        Limits {
            archive_records: 2,
            roster_capacity: 2,
            ..Limits::default()
        },
    )?;
    let transport = MemoryDelivery::default();
    transport.register_group(config.delivery_config())?;
    let mut d = Driver::new(
        Client::create(MemoryStore::default(), config)?,
        transport,
        authority,
        DriverOptions::default(),
    )?;
    let offer = d.join_request()?;
    let id = offer.device_id();
    let plan = InventoryPlan::new(&[id])?;
    let (inventory, _) = d.provision_inventory(&plan, &[offer], id, (cycles + 1) as u32)?;
    for item in inventory {
        d.accept_inventory(&[item.request])?;
    }
    d.poll()?;
    let mut v = d.create_archive_vault(
        SqliteStore::open(
            dir.path().join("roots.sqlite"),
            FileWitness::open(dir.path().join("witness"))?,
            [9; 32],
        )?,
        SqliteArchiveObjects::open(dir.path().join("objects.sqlite"), 256 * 1024 * 1024)?,
    )?;
    println!("{{\"segments_per_cycle\":{count},\"cycles\":{cycles},\"root_store\":\"SQLite + separate FileWitness\",\"endpoint_and_transport\":\"volatile one-device fixture\",\"rounds\":[");
    for cycle in 0..cycles {
        let start = Instant::now();
        d.change_members(&[id], Policy::AllRetained)?;
        let mut expected = BTreeSet::new();
        for i in 0..count {
            let payload = [cycle.to_be_bytes(), i.to_be_bytes()].concat();
            d.send_archived(&mut v, &payload)?;
            expected.insert(payload);
        }
        let before = v.object_storage_stats()?;
        // Restart mid-collection, then preserve and read the retained view after compaction.
        d.start_archive_collection(&mut v)?;
        d.collect_archive_step(&mut v, 1)?;
        drop(v);
        v = reopen(dir.path())?;
        let mut collection_steps = 1;
        while !d.collect_archive_step(&mut v, 64)?.finished() {
            collection_steps += 1;
        }
        collection_steps += 1;
        let collected = v.object_storage_stats()?;
        let compaction_steps = compact(&mut v)?;
        drop(v);
        v = reopen(dir.path())?;
        let compacted = v.object_storage_stats()?;
        let range = HistoryRange {
            first_era: cycle,
            last_era: cycle,
        };
        let reader = d.begin_archive_read(&mut v, range)?;
        let mut actual = BTreeSet::new();
        while !v.read_progress(reader)?.complete {
            for e in d.read_archive_page(&mut v, reader)?.events {
                if let Event::HistoryMessage { plaintext, .. } = e {
                    actual.insert(plaintext.to_vec());
                }
            }
        }
        if actual != expected || v.read_progress(reader)?.read != count {
            return Err(Error::State);
        }
        v.close_read(reader)?;
        let mut forgotten = d.forget_archived_history(&mut v, range)?;
        while !forgotten {
            forgotten = d.continue_archive_forget(&mut v)?;
        }
        let forget_collection_steps = collect(&mut v)?;
        let forget_compaction_steps = compact(&mut v)?;
        drop(v);
        v = reopen(dir.path())?;
        let forgotten = v.object_storage_stats()?;
        if forgotten.ciphertext_bytes != 0 {
            return Err(Error::State);
        }
        println!("{}{{\"cycle\":{cycle},\"before_collection\":{},\"after_collection\":{},\"after_compaction_and_reopen\":{},\"after_forget_collection_compaction_reopen\":{},\"verified_plaintexts\":{},\"collection_steps\":{collection_steps},\"compaction_steps\":{compaction_steps},\"forget_collection_steps\":{forget_collection_steps},\"forget_compaction_steps\":{forget_compaction_steps},\"seconds\":{:.3}}}",if cycle==0 {""}else{","},stats(&before),stats(&collected),stats(&compacted),stats(&forgotten),actual.len(),start.elapsed().as_secs_f64());
    }
    println!("]}}");
    Ok(())
}
