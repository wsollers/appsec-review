//! Deterministic SQLite shard assembly in the invoking process's private scratch directory.
mod stage;
use kernel_protocol::{json, Result, Value};
use rusqlite::{params_from_iter, Connection};
use serde::Deserialize;
use std::{
    fs::{File, OpenOptions},
    io::BufReader,
    path::Path,
};

const TABLES: &str = include_str!("shard_tables.sql");
const INDEXES: &str = include_str!("shard_indexes.sql");
const SYNTAX: &str = include_str!("syntax_lookup.sql");
const PRIVATE: &str = "PRAGMA page_size=4096; PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA locking_mode=EXCLUSIVE;";
const STAGE: &str = "rows.sqlite";
const OUTPUT: &str = "shard.sqlite";
const SCHEMA: &str = "appsec-review/retrieval-index/2";

#[derive(Deserialize, PartialEq, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Engine {
    version: String,
    source_id: String,
    compile_options: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    name: String,
    fingerprint: String,
    target_snapshot: String,
    shard_id: String,
    sqlite: Engine,
    normalized: bool,
    layout: Vec<String>,
}

fn engine(db: &Connection) -> Result<Engine> {
    let (version, source_id) =
        db.query_row("SELECT sqlite_version(),sqlite_source_id()", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    let mut stmt = db.prepare("PRAGMA compile_options")?;
    let mut compile_options = stmt
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    compile_options.sort_unstable();
    Ok(Engine {
        version,
        source_id,
        compile_options,
    })
}

fn fresh(path: &Path) -> Result<Connection> {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if path == Path::new(OUTPUT) {
            0o644
        } else {
            0o600
        });
    }
    options.write(true).create_new(true).open(path)?;
    let db = Connection::open(path)?;
    db.execute_batch(PRIVATE)?;
    Ok(db)
}

const ROWS: [(&str, &str, usize); 6] = [
    ("metadata", "key", 2),
    ("entities", "identity", 6),
    ("locations", "entity_id", 15),
    ("search_rows", "identity", 4),
    ("relations", "relation_id", 8),
    ("coverage", "area,status,gap", 3),
];

fn write_shard(rows: &Connection, analysis: bool) -> Result<()> {
    let mut output = fresh(Path::new(OUTPUT))?;
    let tx = output.transaction()?;
    tx.execute_batch(TABLES)?;
    for (table, order, width) in ROWS {
        let mut src = rows.prepare(&format!("SELECT * FROM {table} ORDER BY {order}"))?;
        let target = if table == "search_rows" {
            "search_fts(identity,name,path,text)"
        } else {
            table
        };
        let markers = vec!["?"; width].join(",");
        let mut dst = tx.prepare(&format!("INSERT INTO {target} VALUES ({markers})"))?;
        let mut cursor = src.query([])?;
        while let Some(row) = cursor.next()? {
            let fields: Vec<_> = (0..width)
                .map(|i| row.get_ref(i).map(rusqlite::types::ToSqlOutput::Borrowed))
                .collect::<rusqlite::Result<_>>()?;
            dst.execute(params_from_iter(fields))?;
        }
    }
    tx.execute_batch(INDEXES)?;
    if analysis {
        tx.execute_batch(SYNTAX)?;
    }
    tx.commit()?;
    output.close().map_err(|(_, e)| e)?;
    Ok(())
}

pub fn run(command: &str, request: Value) -> Result {
    if command != "index-build" {
        return Err("invalid writer command".into());
    }
    let req: Request = serde_json::from_value(request)?;
    // Never use stale compiled DDL under the reference fingerprint, or execute caller-provided SQL.
    if req.layout.as_slice() != [SCHEMA, TABLES, INDEXES, SYNTAX] {
        return Err("index-build layout differs from the reference writer".into());
    }
    if req.name == "debug_symbols" {
        return Err("debug_symbols requires the reference writer".into());
    }
    let mut inputs = vec![BufReader::new(File::open("records.jsonl")?)];
    if req.normalized {
        inputs.push(BufReader::new(File::open("normalized.jsonl")?));
    }
    let mut db = fresh(Path::new(STAGE))?;
    let sqlite = engine(&db)?;
    let counts = stage::ingest(&mut db, inputs, &req)?;
    // SQLite records its writer version in bytes 96..100; FTS and page layouts may also differ.
    let writer = if sqlite == req.sqlite {
        write_shard(&db, req.name == "analysis")?;
        "bundled"
    } else {
        "reference_sqlite"
    };
    db.close().map_err(|(_, e)| e)?;
    Ok(
        json!({"writer":writer,"sqlite":sqlite,"entities":counts.entities,
              "relations":counts.relations,"duplicates":counts.duplicates}),
    )
}
