use super::{Request, Result, Value, SCHEMA};
use rusqlite::{params, Connection};
use std::io::{BufRead, Read};

// Limits peak memory without silently truncating FTS text or opaque producer JSON.
const MAX_FRAME: usize = 64 * 1024 * 1024;
const SCHEMA_SQL: &str = "
CREATE TABLE metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE entities(identity TEXT PRIMARY KEY, kind TEXT, native_id TEXT, name TEXT, text TEXT, payload_json TEXT) WITHOUT ROWID;
CREATE INDEX entity_kinds ON entities(kind);
CREATE TABLE locations(location_id TEXT, entity_id TEXT PRIMARY KEY, target_snapshot TEXT, path TEXT, file_sha256 TEXT,
    start_byte INTEGER, end_byte INTEGER, start_line INTEGER, end_line INTEGER, start_column INTEGER, end_column INTEGER,
    producer_location_json TEXT, mapping_method TEXT, confidence REAL, ambiguous INTEGER) WITHOUT ROWID;
CREATE TABLE search_rows(identity TEXT PRIMARY KEY, name TEXT, path TEXT, text TEXT) WITHOUT ROWID;
CREATE TABLE relations(relation_id TEXT PRIMARY KEY, kind TEXT, source_id TEXT, target_id TEXT, exact INTEGER,
    confidence REAL, ambiguity TEXT, payload_json TEXT) WITHOUT ROWID;
CREATE INDEX relation_kinds ON relations(kind);
CREATE TABLE coverage(area TEXT NOT NULL, status TEXT NOT NULL, gap TEXT);
CREATE UNIQUE INDEX coverage_dedup ON coverage(area,status,(gap IS NULL),coalesce(gap,''));
CREATE TABLE first_entity(id TEXT PRIMARY KEY, ordinal INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE duplicates(first INTEGER NOT NULL, repeated INTEGER NOT NULL);
";

pub(super) struct Counts {
    pub entities: i64,
    pub relations: i64,
    pub duplicates: i64,
}

fn text(v: &Value) -> Result<&str> {
    v.as_str().ok_or_else(|| "expected a text field".into())
}
fn integer(v: &Value) -> Result<i64> {
    v.as_i64().ok_or_else(|| "expected a signed integer".into())
}
fn flag(v: &Value) -> Result<i64> {
    match integer(v)? {
        k @ (0 | 1) => Ok(k),
        _ => Err("expected a 0/1 flag".into()),
    }
}
fn confidence(v: &Value) -> Result<f64> {
    v.as_f64()
        .filter(|x| (0.0..=1.0).contains(x))
        .ok_or_else(|| "invalid confidence".into())
}
fn nullable(v: &Value) -> Result<Option<&str>> {
    if v.is_null() {
        Ok(None)
    } else {
        Ok(Some(text(v)?))
    }
}
fn kind(v: &Value) -> Result<&str> {
    let s = text(v)?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err("invalid record kind".into());
    }
    Ok(s)
}
fn prefix(s: &str, chars: usize) -> &str {
    if s.len() <= chars {
        s
    } else {
        &s[..s.char_indices().nth(chars).map_or(s.len(), |(i, _)| i)]
    }
}

fn entity(db: &Connection, r: &[Value], ordinal: i64, normalized: bool) -> Result<()> {
    let id = text(&r[1])?;
    let new = db
        .prepare_cached("INSERT OR IGNORE INTO first_entity VALUES(?,?)")?
        .execute((id, ordinal))?;
    if new == 0 {
        if normalized {
            return Err("duplicate entity identity in normalized writer input".into());
        }
        // Dataclass equality includes unsanitized fields (and Python equivalences such as 0 == False).
        // Keep only ordinals, not those private raw fields; the adapter checks them before publication.
        db.prepare_cached("INSERT INTO duplicates SELECT ordinal, ? FROM first_entity WHERE id=?")?
            .execute((ordinal, id))?;
        return Ok(());
    }
    let name = text(&r[4])?;
    let body = text(&r[5])?;
    db.prepare_cached("INSERT INTO entities VALUES(?,?,?,?,?,?)")?
        .execute(params![
            id,
            kind(&r[2])?,
            prefix(text(&r[3])?, 4096),
            prefix(name, 4096),
            prefix(body, 131072),
            text(&r[6])?
        ])?;
    let mut path = "";
    if !r[7].is_null() {
        let l = r[7]
            .as_array()
            .filter(|a| a.len() == 14)
            .ok_or("invalid location row")?;
        path = text(&l[2])?;
        db.prepare_cached("INSERT INTO locations VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")?
            .execute(params![
                text(&l[0])?,
                id,
                text(&l[1])?,
                path,
                text(&l[3])?,
                integer(&l[4])?,
                integer(&l[5])?,
                integer(&l[6])?,
                integer(&l[7])?,
                integer(&l[8])?,
                integer(&l[9])?,
                text(&l[10])?,
                text(&l[11])?,
                confidence(&l[12])?,
                flag(&l[13])?
            ])?;
    }
    db.prepare_cached("INSERT INTO search_rows VALUES(?,?,?,?)")?
        .execute((id, name, path, body))?;
    Ok(())
}

fn relation(db: &Connection, r: &[Value]) -> Result<()> {
    // Strict > deliberately retains the first record for equal ranks. BINARY orders the exact
    // Python ASCII-escaped, sorted payload_json bytes used by _relation_rank, not Rust JSON.
    db.prepare_cached("INSERT INTO relations VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(relation_id) DO UPDATE SET
        kind=excluded.kind, source_id=excluded.source_id, target_id=excluded.target_id, exact=excluded.exact,
        confidence=excluded.confidence, ambiguity=excluded.ambiguity, payload_json=excluded.payload_json
        WHERE (excluded.confidence,excluded.payload_json) > (relations.confidence,relations.payload_json)")?
      .execute(params![text(&r[1])?, kind(&r[2])?, text(&r[3])?, text(&r[4])?, flag(&r[5])?, confidence(&r[6])?,
                       nullable(&r[7])?, text(&r[8])?])?;
    Ok(())
}

fn kind_counts(db: &Connection, table: &str) -> Result<(i64, String)> {
    let mut stmt = db.prepare(&format!(
        "SELECT kind,count(*) FROM {table} GROUP BY kind ORDER BY kind"
    ))?;
    let mut rows = stmt.query([])?;
    let mut json = String::from("{");
    let mut total = 0;
    while let Some(row) = rows.next()? {
        if total != 0 {
            json.push_str(", ");
        }
        let count = row.get::<_, i64>(1)?;
        json.push_str(&format!("\"{}\": {count}", row.get::<_, String>(0)?));
        total += count;
    }
    json.push('}');
    Ok((total, json))
}

pub(super) fn ingest(
    db: &mut Connection,
    inputs: Vec<impl BufRead>,
    req: &Request,
) -> Result<Counts> {
    let tx = db.transaction()?;
    tx.execute_batch(SCHEMA_SQL)?;
    let (mut nent, mut nrel, mut lineno) = (0_i64, 0_i64, 0_u64);
    let mut buf = Vec::new();
    for mut input in inputs {
        loop {
            buf.clear();
            let n = (&mut input)
                .take(MAX_FRAME as u64 + 1)
                .read_until(b'\n', &mut buf)?;
            if n == 0 {
                break;
            }
            lineno += 1;
            if n > MAX_FRAME {
                return Err(format!("writer frame {lineno} exceeds 64 MiB").into());
            }
            let r: Vec<Value> = serde_json::from_slice(&buf)
                .map_err(|e| format!("invalid writer frame {lineno}: {e}"))?;
            match (r.first().and_then(Value::as_str), r.len()) {
                (Some("entity"), 8) => {
                    entity(&tx, &r, nent, req.normalized)?;
                    nent += 1;
                }
                (Some("relation"), 9) => {
                    relation(&tx, &r)?;
                    nrel += 1;
                }
                (Some("coverage"), 4) => {
                    tx.prepare_cached("INSERT OR IGNORE INTO coverage VALUES(?,?,?)")?
                        .execute((text(&r[1])?, text(&r[2])?, nullable(&r[3])?))?;
                }
                _ => {
                    return Err(
                        format!("unknown writer row or invalid arity at frame {lineno}").into(),
                    )
                }
            }
        }
    }
    // Like sorted(set(coverage)): a NULL gap is valid, but cannot be compared to text for the same key.
    if tx.query_row("SELECT EXISTS(SELECT 1 FROM coverage GROUP BY area,status HAVING count(gap)>0 AND count(gap)<count(*))", [], |r| r.get::<_, bool>(0))? {
        return Err("coverage gaps for one area/status mix null and text".into());
    }
    let (entities, ekinds) = kind_counts(&tx, "entities")?;
    let (relations, rkinds) = kind_counts(&tx, "relations")?;
    for (key, value) in [
        ("schema", SCHEMA),
        ("name", &req.name),
        ("fingerprint", &req.fingerprint),
        ("target_snapshot", &req.target_snapshot),
        ("shard_id", &req.shard_id),
        ("entity_kind_counts", &ekinds),
        ("relation_kind_counts", &rkinds),
        (
            "relation_duplicates_merged",
            &(nrel - relations).to_string(),
        ),
    ] {
        tx.prepare_cached("INSERT INTO metadata VALUES(?,?)")?
            .execute((key, value))?;
    }
    tx.commit()?;
    Ok(Counts {
        entities,
        relations,
        duplicates: nent - entities,
    })
}
