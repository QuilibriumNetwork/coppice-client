//! Field-aligned snapshot sections, with independently encrypted bounded chunks.
use super::*;
#[derive(Clone)]
struct Block {
    id: Id,
    key: Secret,
    tag: Option<Id>,
}
wire_struct!(Block { id, key, tag });
#[derive(Clone)]
struct Part {
    length: u64,
    blocks: Vec<Block>,
}
wire_struct!(Part { length, blocks });
struct Sections {
    layout: Id,
    parts: Vec<Part>,
}
wire_struct!(Sections { layout, parts });
struct LegacyPart {
    length: u64,
    blocks: Vec<SnapshotBlock>,
}
wire_struct!(LegacyPart { length, blocks });
struct LegacySections {
    layout: Id,
    parts: Vec<LegacyPart>,
}
wire_struct!(LegacySections { layout, parts });
impl LegacySections {
    fn upgrade(self) -> Sections {
        Sections {
            layout: self.layout,
            parts: self
                .parts
                .into_iter()
                .map(|p| Part {
                    length: p.length,
                    blocks: p
                        .blocks
                        .into_iter()
                        .map(|b| Block {
                            id: b.id,
                            key: b.key,
                            tag: None,
                        })
                        .collect(),
                })
                .collect(),
        }
    }
}
fn context(db: &Id, revision: u64, format: u8) -> Vec<u8> {
    args(&[
        if format == 2 {
            b"Coppice SQLite sections/1"
        } else {
            b"Coppice SQLite sections/2"
        },
        db,
        &revision.to_be_bytes(),
    ])
}
fn chunk_context(db: &Id, part: usize, chunk: usize) -> Vec<u8> {
    args(&[
        b"Coppice SQLite section chunk/1",
        db,
        &(part as u64).to_be_bytes(),
        &(chunk as u64).to_be_bytes(),
    ])
}
impl Sections {
    fn validate(&self) -> Result<()> {
        if self.parts.len() > 256 {
            return Err(Error::Limit);
        }
        let mut length = 0u64;
        for p in &self.parts {
            length = length.checked_add(p.length).ok_or(Error::Limit)?;
            if length > 128 * 1024 * 1024
                || p.blocks.len() != (p.length as usize).div_ceil(BLOCK_BYTES)
                || p.blocks.iter().any(|b| b.key.0.len() != 32)
            {
                return Err(Error::Limit);
            }
        }
        Ok(())
    }
    fn blocks(&self) -> Vec<SnapshotBlock> {
        self.parts
            .iter()
            .flat_map(|p| p.blocks.iter())
            .map(|b| SnapshotBlock {
                id: b.id,
                key: b.key.clone(),
            })
            .collect()
    }
}
impl<W: RollbackWitness> SqliteStore<W> {
    fn section_root(&self, anchor: &StoreAnchor) -> Result<Option<Sections>> {
        let _metric = crate::metrics::Span::new("sqlite.section_root");
        if anchor.database != self.database {
            return Err(Error::Crypto);
        }
        if anchor.revision == 0 {
            return Ok(None);
        }
        let row: Option<SnapshotRow> = self.connection.query_row("SELECT format,nonce,ciphertext,digest FROM snapshots WHERE revision=?1 AND length(ciphertext)<=134217744",[revision(anchor.revision)?],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(storage)?;
        let (format, nonce, cipher, digest) = row.ok_or(Error::State)?;
        if digest.as_slice() != anchor.digest
            || crypto::hash(b"sealed SQLite snapshot", &[&nonce, &cipher]) != anchor.digest
        {
            return Err(Error::Crypto);
        }
        if ![2, 3].contains(&format) {
            return Ok(None);
        }
        let plain = crypto::open(
            &anchor.key.0,
            &nonce,
            &cipher,
            &context(&self.database, anchor.revision, format as u8),
        )?;
        let sections = if format == 2 {
            LegacySections::decode(&plain.0)?.upgrade()
        } else {
            Sections::decode(&plain.0)?
        };
        sections.validate()?;
        Ok(Some(sections))
    }
    pub(super) fn current_section_layout(&self) -> Result<Option<Id>> {
        let anchor = self.current_anchor()?.ok_or(Error::State)?;
        Ok(self.section_root(&anchor)?.map(|s| s.layout))
    }
    pub(super) fn read_sections(
        &self,
        anchor: &StoreAnchor,
    ) -> Result<(Option<Snapshot>, Vec<SnapshotBlock>)> {
        let sections = self.section_root(anchor)?.ok_or(Error::State)?;
        let mut bytes = Zeroizing::new(Vec::new());
        for (part, p) in sections.parts.iter().enumerate() {
            let mut length = 0;
            for (chunk, b) in p.blocks.iter().enumerate() {
                let row:Option<(Vec<u8>,Vec<u8>)>=self.connection.query_row("SELECT nonce,ciphertext FROM snapshot_blocks WHERE id=?1 AND length(ciphertext)<=65552",[b.id.as_slice()],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(storage)?;
                let (nonce, cipher) = row.ok_or(Error::Missing(b.id))?;
                if crypto::hash(b"sealed SQLite block", &[&nonce, &cipher]) != b.id {
                    return Err(Error::Crypto);
                }
                let plain = crypto::open(
                    &b.key.0,
                    &nonce,
                    &cipher,
                    &chunk_context(&self.database, part, chunk),
                )?;
                if plain.0.len() != BLOCK_BYTES.min(p.length as usize - length) {
                    return Err(Error::Malformed);
                }
                length += plain.0.len();
                bytes.extend_from_slice(&plain.0);
            }
        }
        Ok((
            Some(Snapshot {
                revision: anchor.revision,
                bytes,
            }),
            sections.blocks(),
        ))
    }
    pub(super) fn write_sections(
        &mut self,
        expected: Option<u64>,
        next: u64,
        layout: Id,
        updates: Vec<crate::storage::SnapshotSection>,
        messages: &[ReceivedMessage<'_>],
    ) -> Result<()> {
        let _metric = crate::metrics::Span::new("sqlite.write_sections");
        let anchor = self.current_anchor()?.ok_or(Error::State)?;
        if anchor.database != self.database
            || (anchor.revision != 0).then_some(anchor.revision) != expected
            || next != anchor.revision.checked_add(1).ok_or(Error::Limit)?
        {
            return Err(Error::Storage("snapshot revision conflict".into()));
        }
        if updates.is_empty() || updates.len() > 256 || messages.len() > 4096 {
            return Err(Error::Limit);
        }
        let old = self.section_root(&anchor)?;
        let old_blocks = match &old {
            Some(s) => s.blocks(),
            None => self.read_snapshot(&anchor)?.1,
        };
        if updates.iter().any(Option::is_none)
            && !old
                .as_ref()
                .is_some_and(|s| s.layout == layout && s.parts.len() == updates.len())
        {
            return Err(Error::Conflict);
        }
        let mut sections = Sections {
            layout,
            parts: Vec::new(),
        };
        let mut written = Vec::new();
        for (part, update) in updates.into_iter().enumerate() {
            let Some(bytes) = update else {
                sections
                    .parts
                    .push(old.as_ref().ok_or(Error::State)?.parts[part].clone());
                continue;
            };
            if bytes.len() > 128 * 1024 * 1024 {
                return Err(Error::Limit);
            }
            let mut p = Part {
                length: bytes.len() as u64,
                blocks: Vec::new(),
            };
            for (chunk, plain) in bytes.chunks(BLOCK_BYTES).enumerate() {
                // The fingerprint stays inside the authenticated encrypted root. Matching
                // immutable chunks keep their own key; changed chunks always get a fresh one.
                let tag = crypto::hash(
                    b"snapshot section plaintext/1",
                    &[
                        &self.database,
                        &(part as u64).to_be_bytes(),
                        &(chunk as u64).to_be_bytes(),
                        plain,
                    ],
                );
                if let Some(previous) = old
                    .as_ref()
                    .filter(|s| s.layout == layout)
                    .and_then(|s| s.parts.get(part))
                    .and_then(|p| p.blocks.get(chunk))
                    .filter(|b| b.tag == Some(tag))
                {
                    p.blocks.push(previous.clone());
                    continue;
                }
                let key = Secret::random();
                let nonce: [u8; 12] = crypto::random();
                let cipher = crypto::seal(
                    &key.0,
                    &nonce,
                    plain,
                    &chunk_context(&self.database, part, chunk),
                )?;
                let id = crypto::hash(b"sealed SQLite block", &[&nonce, &cipher]);
                written.push((id, nonce, cipher));
                p.blocks.push(Block {
                    id,
                    key,
                    tag: Some(tag),
                });
            }
            sections.parts.push(p);
        }
        sections.validate()?;
        let key = Secret::random();
        let nonce: [u8; 12] = crypto::random();
        let cipher = crypto::seal(
            &key.0,
            &nonce,
            &Zeroizing::new(sections.encode()),
            &context(&self.database, next, 3),
        )?;
        let digest = crypto::hash(b"sealed SQLite snapshot", &[&nonce, &cipher]);
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        for (id, nonce, cipher) in written {
            tx.execute(
                "INSERT INTO snapshot_blocks(id,nonce,ciphertext) VALUES(?1,?2,?3)",
                params![id.as_slice(), nonce.as_slice(), cipher],
            )
            .map_err(storage)?;
        }
        tx.execute_batch("CREATE TEMP TABLE IF NOT EXISTS snapshot_keep(id BLOB PRIMARY KEY);DELETE FROM snapshot_keep;").map_err(storage)?;
        for block in old_blocks.iter().chain(sections.blocks().iter()) {
            tx.execute(
                "INSERT OR IGNORE INTO snapshot_keep VALUES(?1)",
                [block.id.as_slice()],
            )
            .map_err(storage)?;
        }
        tx.execute(
            "DELETE FROM snapshot_blocks WHERE id NOT IN (SELECT id FROM snapshot_keep)",
            [],
        )
        .map_err(storage)?;
        tx.execute(
            "DELETE FROM snapshots WHERE revision<>?1",
            [revision(anchor.revision)?],
        )
        .map_err(storage)?;
        tx.execute(
            "DELETE FROM messages WHERE revision>?1",
            [revision(anchor.revision)?],
        )
        .map_err(storage)?;
        tx.execute(
            "INSERT INTO snapshots(revision,nonce,ciphertext,digest,format) VALUES(?1,?2,?3,?4,3)",
            params![revision(next)?, nonce.as_slice(), cipher, digest.as_slice()],
        )
        .map_err(storage)?;
        write_messages(&tx, &self.database, &self.message_key, next, messages)?;
        tx.commit().map_err(storage)?;
        let old_revision = anchor.revision;
        // Retire old manifest/block keys before an uncertain independent witness result.
        drop(old);
        drop(old_blocks);
        drop(sections);
        drop(anchor);
        // The kept anchor goes too: after an uncertain result it is re-read from the witness.
        self.anchor.borrow_mut().take();
        let next_anchor = StoreAnchor {
            database: self.database,
            revision: next,
            key,
            digest,
        };
        self.witness
            .compare_exchange(Some(old_revision), next_anchor.clone())?;
        self.keep_anchor(next_anchor);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legacy_field_manifest_migrates_without_changing_unchanged_chunk_contexts() {
        let dir = tempfile::tempdir().unwrap();
        let witness = crate::MemoryWitness::default();
        let mut store =
            SqliteStore::open(dir.path().join("legacy-sections"), witness, [3; 32]).unwrap();
        let plain = b"legacy section bytes";
        let key = Secret::random();
        let nonce: [u8; 12] = crypto::random();
        let cipher =
            crypto::seal(&key.0, &nonce, plain, &chunk_context(&store.database, 0, 0)).unwrap();
        let id = crypto::hash(b"sealed SQLite block", &[&nonce, &cipher]);
        store
            .connection
            .execute(
                "INSERT INTO snapshot_blocks VALUES(?1,?2,?3)",
                params![id.as_slice(), nonce.as_slice(), cipher],
            )
            .unwrap();
        let layout = [9; 32];
        let manifest = LegacySections {
            layout,
            parts: vec![LegacyPart {
                length: plain.len() as u64,
                blocks: vec![SnapshotBlock { id, key }],
            }],
        };
        let key = Secret::random();
        let nonce: [u8; 12] = crypto::random();
        let cipher = crypto::seal(
            &key.0,
            &nonce,
            &manifest.encode(),
            &context(&store.database, 1, 2),
        )
        .unwrap();
        let digest = crypto::hash(b"sealed SQLite snapshot", &[&nonce, &cipher]);
        store.connection.execute("INSERT INTO snapshots(revision,nonce,ciphertext,digest,format) VALUES(1,?1,?2,?3,2)",params![nonce.as_slice(),cipher,digest.as_slice()]).unwrap();
        store
            .witness
            .compare_exchange(
                Some(0),
                StoreAnchor {
                    database: store.database,
                    revision: 1,
                    key,
                    digest,
                },
            )
            .unwrap();
        assert_eq!(store.load().unwrap().unwrap().bytes.as_slice(), plain);
        store
            .commit_sections(Some(1), 2, layout, vec![None], &[])
            .unwrap();
        assert_eq!(store.load().unwrap().unwrap().bytes.as_slice(), plain);
        store
            .commit_sections(
                Some(2),
                3,
                layout,
                vec![Some(b"new bytes".to_vec().into())],
                &[],
            )
            .unwrap();
        assert_eq!(
            store.load().unwrap().unwrap().bytes.as_slice(),
            b"new bytes"
        );
    }
}
