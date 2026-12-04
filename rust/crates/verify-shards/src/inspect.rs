//! Read-only shard inspection. The projection preserves SQLite value types for Python's
//! Swift policy and for exceptional count declarations that require Python JSON semantics.
use super::open_shard;
use kernel_protocol::{json, Result, Value};
use rusqlite::{params, types::{ToSqlOutput::Borrowed, ValueRef}, Connection};
use std::fs::File;

const IDENTITY_KEYS: [&str; 5] = ["schema", "name", "fingerprint", "shard_id", "target_snapshot"];
const COUNT_KEYS: [&str; 2] = ["entity_kind_counts", "relation_kind_counts"];
const PAYLOAD_FILTER: &str = r"typeof(payload_json) != 'text' OR NOT json_valid(payload_json)
    OR instr(lower(payload_json), 'swift') > 0 OR instr(payload_json, '\u') > 0";

fn matches(value: ValueRef<'_>, expected: &Value) -> bool {
    match value {
        ValueRef::Text(bytes) => expected.as_str().is_some_and(|s| bytes == s.as_bytes()),
        ValueRef::Null => expected.is_null(),
        _ => false, // canonical expected identity fields are strings or a missing snapshot
    }
}

fn identity(db: &Connection, expected: &[Value]) -> Result<Option<&'static str>> {
    // Missing shard_id historically means default; a missing target_snapshot means None.
    let mut matched = [false, false, false, expected[3] == "default", expected[4].is_null()];
    let mut stmt = db.prepare("SELECT key,value FROM metadata")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        for col in 0..2 {
            if let ValueRef::Text(bytes) = row.get_ref(col)? { std::str::from_utf8(bytes)?; }
        }
        if let ValueRef::Text(key) = row.get_ref(0)? {
            if let Some(i) = IDENTITY_KEYS.iter().position(|k| k.as_bytes() == key) {
                matched[i] = matches(row.get_ref(1)?, &expected[i]);
            }
        }
    }
    Ok(if matched[..4].contains(&false) { Some("metadata") }
       else if !matched[4] { Some("target") } else { None })
}

fn canonical_total(value: ValueRef<'_>) -> Option<u64> {
    // Only the ordinary integer-map case is interpreted here. Python json.loads/sum is
    // authoritative for other numeric types, malformed JSON, blobs and oversized maps.
    let ValueRef::Text(bytes) = value else { return None };
    if bytes.len() > 65536 { return None; }
    let parsed: Value = serde_json::from_slice(bytes).ok()?;
    parsed.as_object()?.values().try_fold(0u64, |sum, n| sum.checked_add(n.as_u64()?))
}

fn first_row(db: &Connection, sql: &str) -> Result<bool> {
    let mut stmt = db.prepare(sql)?;
    let width = stmt.column_count();
    let mut rows = stmt.query([])?;
    let Some(row) = rows.next()? else { return Ok(false) };
    for i in 0..width {
        if let ValueRef::Text(bytes) = row.get_ref(i)? { std::str::from_utf8(bytes)?; }
    }
    Ok(true)
}

fn project_swift(db: &Connection, out: &Connection) -> Result<u64> {
    let mut insert = out.prepare("INSERT INTO candidates VALUES (?1,?2,?3)")?;
    let queries = [
        ("location", "SELECT NULL,path FROM locations WHERE typeof(path) != 'text'
                        OR instr(lower(path), '.swift') > 0".to_owned()),
        ("entity", format!("SELECT kind,payload_json FROM entities WHERE {PAYLOAD_FILTER}")),
        ("relation", format!("SELECT NULL,payload_json FROM relations WHERE {PAYLOAD_FILTER}")),
    ];
    let mut count = 0;
    for (family, sql) in queries {
        let mut stmt = db.prepare(&sql)?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            insert.execute(params![family, Borrowed(row.get_ref(0)?), Borrowed(row.get_ref(1)?)])?;
            count += 1;
        }
    }
    Ok(count)
}

pub(super) fn run(spec: &Value) -> Result {
    let obj = spec.as_object().ok_or("invalid inspection request")?;
    if obj.len() != 4 { return Err("unexpected inspection fields".into()); }
    let uri = spec["uri"].as_str().ok_or("missing inspection URI")?;
    let mode = spec["mode"].as_str().ok_or("missing inspection mode")?;
    let swift = spec["swift_candidates"].as_bool().ok_or("missing Swift filter flag")?;
    let expected = spec["expected"].as_array().ok_or("missing expected identity")?;
    if expected.len() != 5 || !expected[..4].iter().all(Value::is_string)
        || !(expected[4].is_string() || expected[4].is_null())
        || !matches!(mode, "identity" | "full" | "selected") || (mode == "identity" && swift) {
        return Err("invalid inspection identity or mode".into());
    }
    let db = open_shard(uri)?;
    if let Some(reason) = identity(&db, expected)? { return Ok(json!({"mismatch":reason})); }
    if mode == "identity" { return Ok(json!({"identity":true})); }

    drop(File::create_new("projection.sqlite")?);
    let mut out = Connection::open("projection.sqlite")?;
    out.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;
        PRAGMA cache_size=-2048; CREATE TABLE candidates(family TEXT NOT NULL,kind,value);
        CREATE TABLE declarations(key TEXT PRIMARY KEY,value) WITHOUT ROWID;")?;
    let tx = out.transaction()?;
    let candidates = if swift { project_swift(&db, &tx)? } else { 0 };
    let has_relations = first_row(&db, "SELECT relation_id,source_id,target_id FROM relations LIMIT 1")?;
    let mut actual = None;
    let mut counts_match = None;
    if mode == "selected" {
        let entity_count: u64 = db.query_row("SELECT count(*) FROM (SELECT DISTINCT identity COLLATE BINARY FROM entities)", [], |r| r.get(0))?;
        let relation_count: u64 = db.query_row("SELECT count(*) FROM relations", [], |r| r.get(0))?;
        actual = Some([entity_count, relation_count]);
        let mut totals = [Some(0), Some(0)];
        let mut stmt = db.prepare("SELECT key,value FROM metadata WHERE key COLLATE BINARY IN
                                   ('entity_kind_counts','relation_kind_counts')")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let key = row.get_ref(0)?.as_str()?;
            let i = COUNT_KEYS.iter().position(|k| *k == key).ok_or("invalid count key")?;
            let value = row.get_ref(1)?;
            totals[i] = canonical_total(value);
            // Preserve the exact declared values (including storage class) for mixed cases.
            tx.execute("INSERT OR REPLACE INTO declarations VALUES (?,?)", params![key, Borrowed(value)])?;
        }
        if let [Some(e), Some(r)] = totals { counts_match = Some([e, r] == [entity_count, relation_count]); }
    } else {
        first_row(&db, "SELECT identity FROM entities LIMIT 1")?;
    }
    tx.commit()?;
    Ok(json!({"has_relations":has_relations, "candidates":candidates, "actual":actual, "counts_match":counts_match}))
}
