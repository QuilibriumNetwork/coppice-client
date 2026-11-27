//! High-level integration: the application forwards only private enrollment messages and UI events.
use coppice::*;
use std::sync::{Arc, Mutex};
fn main() -> Result<()> {
    // These approvals represent an independent operator decision in this research example.
    // A deployment uses AuthorityServer with its application ApprovalPolicy.
    let authority = Arc::new(Mutex::new(TrustedAuthority::new()));
    let config = GroupConfig::new(authority.lock().unwrap().public_key(), Limits::default())?;
    let delivery = MemoryDelivery::default();
    delivery.register_group(config.delivery_config())?;
    let mut devices = (0..2)
        .map(|_| {
            Driver::new(
                Client::create(MemoryStore::default(), config.clone())?,
                delivery.clone(),
                authority.clone(),
                DriverOptions::default(),
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let ids = devices
        .iter()
        .map(|d| Ok(d.join_request()?.device_id()))
        .collect::<Result<Vec<_>>>()?;
    let plan = InventoryPlan::new(&ids)?;
    // Provision complete removal fallback for one eligible producer. Repeat for other producers.
    for publisher in plan.publishers() {
        let offers = devices
            .iter()
            .map(Driver::join_request)
            .collect::<Result<Vec<_>>>()?;
        let index = ids.iter().position(|id| *id == publisher).unwrap();
        let (messages, _) = devices[index].provision_inventory(&plan, &offers, ids[0], 8)?;
        for message in messages {
            let recipient = ids.iter().position(|id| *id == message.recipient).unwrap();
            // In a real application forward message.to_private_bytes() through private enrollment.
            devices[recipient].accept_inventory(std::slice::from_ref(&message.request))?;
            devices[index]
                .client_mut()
                .acknowledge_enrollment(message.request.selector)?;
        }
        for device in &mut devices {
            device.poll()?;
        }
    }
    devices[0].change_members(&ids, Policy::AllRetained)?;
    let returned = devices[1].sync()?;
    println!(
        "entry: {} canonical response bytes, {} membership reads",
        returned.io.downloaded, returned.io.membership_reads
    );
    devices[0].send(b"Hello, Bob")?;
    display(devices[1].poll()?);
    devices[0].refresh_keys()?;
    devices[0].send(b"Fresh entropy was incorporated automatically")?;
    display(devices[1].poll()?);
    // Verified messages already reside in the application store before UI notification.
    assert_eq!(devices[1].client().storage().messages().len(), 2);
    // Attachments are original message content; applications supply only file bytes and sinks.
    let mut uploads = devices[0].create_content_jobs(MemoryStore::default())?;
    let job = uploads.prepare_attachment(3, "hello.txt", "text/plain")?;
    devices[0].write_attachment_chunk(&mut uploads, job, b"abc")?;
    let (attachment, _) = devices[0].finish_attachment(&mut uploads, job)?;
    devices[0].send_content(&MessageContent::new(b"A file", &[attachment])?)?;
    let report = devices[1].poll()?;
    let content = report
        .events
        .iter()
        .find_map(|e| match e {
            Event::Message { plaintext, .. } => MessageContent::from_message_bytes(plaintext).ok(),
            _ => None,
        })
        .ok_or(Error::State)?;
    let mut downloads = devices[1].create_content_jobs(MemoryStore::default())?;
    let download = downloads.prepare_download(&content.attachments()[0])?;
    let (chunk, _) = devices[1].read_attachment_chunk(&mut downloads, download)?;
    let chunk = chunk.ok_or(Error::State)?;
    // Replace this sink with an indexed durable file write, then acknowledge.
    assert_eq!(chunk.bytes.as_slice(), b"abc");
    downloads.acknowledge_chunk(download, chunk.index)?;
    assert!(downloads.download_complete(download)?);

    // History is explicit, independently scheduled and preserves those attachment capabilities.
    let offer = devices[1].join_request()?;
    let (grant, root, _) = devices[0].prepare_history_grant(
        &offer,
        HistoryRange {
            first_era: 0,
            last_era: 0,
        },
    )?;
    devices[1].accept_history_grant_from(&root.retrieval_request())?;
    while !devices[1].client().history_progress(grant)?.complete {
        let report = devices[1].read_history_page(grant)?;
        if !report.unavailable.is_empty() {
            return Err(Error::Inventory);
        }
    }
    println!("attachment and paged history verified");
    Ok(())
}
fn display(report: DriverReport) {
    for event in report.events {
        if let Event::Message { plaintext, .. } = event {
            println!("received: {}", String::from_utf8_lossy(&plaintext));
        }
    }
}
