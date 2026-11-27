use coppice::*;
fn config() -> DeliveryConfig {
    DeliveryConfig {
        group: [1; 32],
        control_capability: [2; 32],
        authority_key: vec![3; 897],
    }
}
#[derive(Default)]
struct CrashStore {
    inner: MemoryStore,
    fail: bool,
}
impl Store for CrashStore {
    fn load(&self) -> Result<Option<Snapshot>> {
        self.inner.load()
    }
    fn commit(
        &mut self,
        expected: Option<u64>,
        next: Snapshot,
        messages: &[ReceivedMessage<'_>],
    ) -> Result<()> {
        if std::mem::take(&mut self.fail) {
            return Err(Error::Storage("injected commit failure".into()));
        }
        self.inner.commit(expected, next, messages)
    }
}
#[test]
fn attachment_retry_authentication_sink_ack_and_empty_files() {
    let mut jobs = ContentJobs::create(MemoryStore::default(), config()).unwrap();
    let job = jobs
        .prepare_attachment(
            ATTACHMENT_CHUNK_BYTES as u64 + 3,
            "file.bin",
            "application/octet-stream",
        )
        .unwrap();
    let first = jobs
        .write_attachment_chunk(job, &vec![42; ATTACHMENT_CHUNK_BYTES])
        .unwrap();
    assert!(jobs.attachment(job).is_err());
    assert!(jobs.finish_attachment(job).is_err());
    jobs = ContentJobs::open(jobs.into_store()).unwrap();
    assert_eq!(jobs.upload_position(job).unwrap(), 0);
    assert_eq!(
        jobs.write_attachment_chunk(job, &vec![42; ATTACHMENT_CHUNK_BYTES])
            .unwrap()
            .to_bytes(),
        first.to_bytes()
    );
    assert!(matches!(
        jobs.write_attachment_chunk(job, &vec![43; ATTACHMENT_CHUNK_BYTES]),
        Err(Error::Conflict)
    ));
    jobs.acknowledge(first.id).unwrap();
    assert_eq!(jobs.upload_position(job).unwrap(), 1);
    let last = jobs.write_attachment_chunk(job, b"end").unwrap();
    jobs.acknowledge(last.id).unwrap();
    let manifest = jobs.finish_attachment(job).unwrap().unwrap();
    assert_eq!(
        jobs.finish_attachment(job).unwrap().unwrap().to_bytes(),
        manifest.to_bytes()
    );
    assert!(!manifest.bytes.windows(8).any(|b| b == b"file.bin"));
    jobs.acknowledge(manifest.id).unwrap();
    let attachment = jobs.attachment(job).unwrap();
    let content = MessageContent::new(b"caption", &[attachment]).unwrap();
    let content = MessageContent::from_message_bytes(&content.to_message_bytes()).unwrap();
    assert_eq!(content.body(), b"caption");
    let download = jobs.prepare_download(&content.attachments()[0]).unwrap();
    assert!(jobs.acknowledge_chunk(download, 0).is_err());
    let mut tampered = manifest.bytes.clone();
    let n = tampered.len();
    tampered[n - 1] ^= 1;
    assert!(jobs.receive_attachment(download, &tampered).is_err());
    assert_eq!(
        jobs.next_fetch(download).unwrap().unwrap().selector,
        manifest.id
    );
    assert!(jobs
        .receive_attachment(download, &manifest.bytes)
        .unwrap()
        .is_none());
    assert!(jobs.acknowledge_chunk(download, 0).is_err());
    assert!(jobs.receive_attachment(download, &last.bytes).is_err());
    assert_eq!(
        jobs.receive_attachment(download, &first.bytes)
            .unwrap()
            .unwrap()
            .bytes
            .as_slice(),
        vec![42; ATTACHMENT_CHUNK_BYTES]
    );
    jobs = ContentJobs::open(jobs.into_store()).unwrap();
    assert_eq!(
        jobs.receive_attachment(download, &first.bytes)
            .unwrap()
            .unwrap()
            .index,
        0
    );
    jobs.acknowledge_chunk(download, 0).unwrap();
    jobs.acknowledge_chunk(download, 0).unwrap();
    assert_eq!(
        jobs.receive_attachment(download, &last.bytes)
            .unwrap()
            .unwrap()
            .bytes
            .as_slice(),
        b"end"
    );
    jobs.acknowledge_chunk(download, 1).unwrap();
    assert!(jobs.next_fetch(download).unwrap().is_none());
    let metadata = jobs.metadata(download).unwrap();
    assert_eq!(metadata.name, "file.bin");
    assert_eq!(metadata.media_type, "application/octet-stream");
    assert_eq!(metadata.length, ATTACHMENT_CHUNK_BYTES as u64 + 3);
    assert!(jobs.download_complete(download).unwrap());
    let empty = jobs.prepare_attachment(0, "empty", "text/plain").unwrap();
    let manifest = jobs.finish_attachment(empty).unwrap().unwrap();
    jobs.acknowledge(manifest.id).unwrap();
    let d = jobs
        .prepare_download(&jobs.attachment(empty).unwrap())
        .unwrap();
    jobs.receive_attachment(d, &manifest.bytes).unwrap();
    assert!(jobs.next_fetch(d).unwrap().is_none());
    assert!(jobs
        .prepare_attachment(MAX_ATTACHMENT_BYTES + 1, "", " ")
        .is_err());
}
#[test]
fn attachment_commit_failures_do_not_expose_a_reference_or_advance_sink_progress() {
    let mut jobs = ContentJobs::create(CrashStore::default(), config()).unwrap();
    let job = jobs.prepare_attachment(3, "a", "b").unwrap();
    let mut store = jobs.into_store();
    store.fail = true;
    jobs = ContentJobs::open(store).unwrap();
    assert!(jobs.write_attachment_chunk(job, b"abc").is_err());
    assert!(jobs.outbox().unwrap().is_empty());
    assert_eq!(jobs.upload_position(job).unwrap(), 0);
    let out = jobs.write_attachment_chunk(job, b"abc").unwrap();
    jobs.acknowledge(out.id).unwrap();
    let manifest = jobs.finish_attachment(job).unwrap().unwrap();
    jobs.acknowledge(manifest.id).unwrap();
    let d = jobs
        .prepare_download(&jobs.attachment(job).unwrap())
        .unwrap();
    jobs.receive_attachment(d, &manifest.bytes).unwrap();
    jobs.receive_attachment(d, &out.bytes).unwrap();
    let mut store = jobs.into_store();
    store.fail = true;
    jobs = ContentJobs::open(store).unwrap();
    assert!(jobs.acknowledge_chunk(d, 0).is_err());
    assert_eq!(jobs.next_fetch(d).unwrap().unwrap().selector, out.id);
    jobs.receive_attachment(d, &out.bytes).unwrap();
    jobs.acknowledge_chunk(d, 0).unwrap();
    assert!(jobs.next_fetch(d).unwrap().is_none());
}

#[cfg(feature = "sqlite")]
#[test]
fn attachment_outbox_reopens_from_encrypted_sqlite_without_file_plaintext() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("content.sqlite");
    let witness = MemoryWitness::default();
    let mut jobs = ContentJobs::create(
        SqliteStore::open(&path, witness.clone(), [9; 32]).unwrap(),
        config(),
    )
    .unwrap();
    let bytes = b"synthetic attachment bytes not stored as plaintext";
    let job = jobs
        .prepare_attachment(
            bytes.len() as u64,
            "sensitive-file-name-for-storage-check",
            "text/plain",
        )
        .unwrap();
    let out = jobs.write_attachment_chunk(job, bytes).unwrap();
    drop(jobs);
    let mut jobs = ContentJobs::open(SqliteStore::open(&path, witness, [9; 32]).unwrap()).unwrap();
    assert_eq!(jobs.outbox().unwrap()[0].to_bytes(), out.to_bytes());
    assert_eq!(
        jobs.write_attachment_chunk(job, bytes).unwrap().to_bytes(),
        out.to_bytes()
    );
    jobs.acknowledge(out.id).unwrap();
    let manifest = jobs.finish_attachment(job).unwrap().unwrap();
    jobs.acknowledge(manifest.id).unwrap();
    assert_eq!(jobs.attachment(job).unwrap().length(), bytes.len() as u64);
    drop(jobs);
    let disk = std::fs::read(&path).unwrap();
    assert!(!disk.windows(bytes.len()).any(|w| w == bytes));
    let name = b"sensitive-file-name-for-storage-check";
    assert!(!disk.windows(name.len()).any(|w| w == name));
}
