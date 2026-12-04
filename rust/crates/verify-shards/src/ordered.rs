//! Exact local anti-join for writer layouts with covering, binary-ordered endpoint indexes.
use kernel_protocol::Result;
use rusqlite::{params, types::ToSqlOutput, Connection, OptionalExtension, Statement};
use std::cmp::Ordering;

// Both arms cover the relation id (the WITHOUT ROWID primary key) as well as the endpoint.
// ORDER BY the endpoint only: ordering the witnesses too would sort each (endpoint,kind) group.
const ENDPOINTS: &str = "SELECT source_id COLLATE BINARY AS id, relation_id
    FROM relations INDEXED BY relations_source UNION ALL
    SELECT target_id COLLATE BINARY, relation_id FROM relations INDEXED BY relations_target ORDER BY 1";
const ENTITIES: &str = "SELECT identity FROM entities WHERE identity >= ?1 COLLATE BINARY
    ORDER BY identity COLLATE BINARY";

fn ordered_text_key(
    db: &Connection, table: &str, column: &str, index: Option<&str>,
) -> Result<bool> {
    // Never force an absent, partial, expression, differently collated or non-covering index.
    let indexed: bool = db.query_row("SELECT EXISTS (
        SELECT 1 FROM pragma_index_list(?1) AS i JOIN pragma_index_xinfo(i.name) AS x
        WHERE i.partial=0 AND ((?3 IS NULL AND i.origin='pk') OR i.name=?3)
          AND x.seqno=0 AND x.name=?2 AND x.coll='BINARY' COLLATE NOCASE AND x.desc=0
          AND (?3 IS NULL OR EXISTS (SELECT 1 FROM pragma_index_xinfo(i.name) WHERE name='relation_id'))
    ) AND EXISTS (SELECT 1 FROM pragma_table_xinfo(?1) WHERE name=?2 AND upper(type)='TEXT')",
        params![table, column, index], |r| r.get(0))?;
    if !indexed { return Ok(false); }

    // TEXT affinity is not a storage-class guarantee. In a BINARY key index every TEXT is
    // contiguous between numbers and blobs, so two index-end probes certify the whole column.
    let hint = index.map(|i| format!(" INDEXED BY {i}")).unwrap_or_default();
    for direction in ["ASC", "DESC"] {
        let sql = format!("SELECT typeof({column})='text' FROM {table}{hint}
            ORDER BY {column} COLLATE BINARY {direction} LIMIT 1");
        if db.query_row(&sql, [], |r| r.get::<_, bool>(0)).optional()? == Some(false) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn supported(db: &Connection) -> Result<bool> {
    Ok(db.query_row("PRAGMA encoding", [], |r| r.get::<_, String>(0))? == "UTF-8"
        && ordered_text_key(db, "relations", "source_id", Some("relations_source"))?
        && ordered_text_key(db, "relations", "target_id", Some("relations_target"))?
        && ordered_text_key(db, "entities", "identity", None)?)
}

/// False selects the original SQL anti-join before any scratch write. Actual I/O errors propagate.
pub(super) fn collect_if_supported(
    db: &Connection, shard: usize, insert: &mut Statement<'_>,
) -> Result<bool> {
    if !supported(db)? { return Ok(false); }
    let mut endpoints = db.prepare(ENDPOINTS)?;
    let mut identities = db.prepare(ENTITIES)?;
    let mut edges = endpoints.query([])?;
    let mut edge = edges.next()?;
    let mut pending: Option<(String, String)> = None;
    while let Some(first) = edge {
        let mut ids = identities.query([ToSqlOutput::Borrowed(first.get_ref(0)?)])?;
        let mut entity = ids.next()?;
        'range: while let Some(row) = edge {
            let endpoint = row.get_ref(0)?.as_bytes()?;
            let mut skipped = 0;
            let present = loop {
                let Some(id) = entity else { break false };
                match id.get_ref(0)?.as_bytes()?.cmp(endpoint) {
                    Ordering::Equal => break true,
                    Ordering::Greater => break false,
                    Ordering::Less => {
                        // Sparse edges shouldn't require reading a whole large entity table.
                        // Resume at the same endpoint with a new indexed lower-bound seek.
                        if skipped == 32 { break 'range; }
                        entity = ids.next()?;
                        skipped += 1;
                    }
                }
            };
            if !present {
                let key = row.get_ref(0)?.as_str()?;
                let witness = row.get_ref(1)?.as_str()?;
                match &mut pending {
                    Some((previous, minimum)) if previous == key => {
                        if witness < minimum.as_str() {
                            witness.clone_into(minimum);
                        }
                    }
                    slot => {
                        if let Some((id, rel)) = slot.take() {
                            insert.execute(params![id, shard, rel])?;
                        }
                        *slot = Some((key.to_owned(), witness.to_owned()));
                    }
                }
            }
            edge = edges.next()?;
        }
    }
    if let Some((id, rel)) = pending {
        insert.execute(params![id, shard, rel])?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCHEMA: &str = "CREATE TABLE entities(identity TEXT PRIMARY KEY) WITHOUT ROWID;
        CREATE TABLE relations(relation_id TEXT PRIMARY KEY, source_id TEXT NOT NULL,
            target_id TEXT NOT NULL, kind TEXT NOT NULL) WITHOUT ROWID;
        CREATE INDEX relations_source ON relations(source_id,kind);
        CREATE INDEX relations_target ON relations(target_id,kind);";

    #[test]
    fn ordered_spill_retains_exact_keys_and_least_witness() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(SCHEMA)?;
        let scratch = Connection::open_in_memory()?;
        // A duplicate endpoint write fails: it must be coalesced across both covering indexes.
        scratch.execute_batch("CREATE TABLE missing(id TEXT PRIMARY KEY, shard, relation) WITHOUT ROWID")?;
        let mut insert = scratch.prepare("INSERT INTO missing VALUES (?1,?2,?3)")?;
        assert!(collect_if_supported(&db, 0, &mut insert)?); // both cursors empty
        db.execute_batch("WITH RECURSIVE n(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM n WHERE i<160)
            INSERT INTO entities SELECT printf('local:%03d',i) FROM n;
            INSERT INTO relations VALUES ('r9','local:001','local:160','a'),
                ('r8','local:001','local:161','a'), ('r7','absent','local:159','a'),
                ('r2','local:161','local:161','z'), ('r6','absent','local:001','z');")?;
        let common = "A".repeat(500);
        let present = format!("{common}\0X");
        let absent = format!("{common}\0x");
        db.execute("INSERT INTO entities VALUES (?)", [&present])?;
        db.execute("INSERT INTO relations VALUES ('r1',?1,?2,'a')", [&absent, &present])?;
        assert!(collect_if_supported(&db, 4, &mut insert)?);
        let rows: Vec<(String, usize, String)> = scratch
            .prepare("SELECT id,shard,relation FROM missing ORDER BY relation")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        assert_eq!(rows, vec![
            (absent, 4, "r1".into()),
            ("local:161".into(), 4, "r2".into()),
            ("absent".into(), 4, "r6".into()),
        ]);
        Ok(())
    }

    #[test]
    fn incompatible_keys_or_noncovering_layouts_keep_sql_semantics() -> Result<()> {
        for change in [
            "DROP INDEX relations_source;",
            "DROP TABLE relations; CREATE TABLE relations(relation_id TEXT, source_id TEXT, target_id TEXT);
             CREATE INDEX relations_source ON relations(source_id); CREATE INDEX relations_target ON relations(target_id);",
            "DROP INDEX relations_source; CREATE INDEX relations_source ON relations(source_id COLLATE NOCASE);",
            "DROP INDEX relations_target; CREATE INDEX relations_target ON relations(target_id) WHERE 0;",
            "INSERT INTO entities VALUES (x'AB');",
            "INSERT INTO relations VALUES ('r','a',x'AB','z');",
        ] {
            let db = Connection::open_in_memory()?;
            db.execute_batch(SCHEMA)?;
            db.execute_batch(change)?;
            assert!(!supported(&db)?, "{change}");
        }
        Ok(())
    }
}
