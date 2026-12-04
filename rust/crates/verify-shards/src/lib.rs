//! Computation over Python-admitted files; the private working directory owns all outputs.
use kernel_protocol::{json, Result, Value};
use rayon::prelude::*;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use ring::digest::{Context, SHA256};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

// A JSON-escaped Linux pathname fits well below this bound. Bulk file count is not a
// reason to accept an unbounded allocation for one descriptor.
fn inputs() -> Result<impl Iterator<Item = Result<String>>> {
    let mut input = BufReader::new(File::open("inputs.jsonl")?);
    Ok(std::iter::from_fn(move || {
        let mut line = String::new();
        match input.by_ref().take(65537).read_line(&mut line) {
            Ok(0) => None,
            Ok(n) if n > 65536 => Some(Err("input descriptor exceeds 64 KiB".into())),
            Ok(_) => Some(serde_json::from_str(&line).map_err(Into::into)),
            Err(e) => Some(Err(e.into())),
        }
    }))
}

fn stamp(m: &fs::Metadata) -> Value {
    json!([m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec()])
}

fn hash_file(value: &str) -> Result {
    let path = Path::new(value);
    if !path.is_absolute() || !fs::symlink_metadata(path)?.is_file() {
        return Err("hash input is not an absolute regular file".into());
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err("hash input is not a regular file".into());
    }
    let before = stamp(&meta);
    let mut sha = Context::new(&SHA256);
    let mut buffer = vec![0u8; 256 * 1024];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        sha.update(&buffer[..n]);
    }
    if stamp(&file.metadata()?) != before || stamp(&fs::symlink_metadata(path)?) != before {
        return Err("hash input changed during read".into());
    }
    use std::fmt::Write as _;
    let mut hex = String::with_capacity(64);
    for byte in sha.finish().as_ref() {
        write!(hex, "{byte:02x}")?;
    }
    Ok(json!([hex, before]))
}

fn hash_files(count: usize) -> Result {
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get()).min(8).min(count.max(1));
    let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build()?;
    let mut output = BufWriter::new(File::create_new("hashes.jsonl")?);
    let mut rows = inputs()?;
    let mut done = 0;
    loop {
        let batch: Vec<_> = rows.by_ref().take(threads * 4).collect::<Result<_>>()?;
        if batch.is_empty() {
            break;
        }
        if batch.len() > count - done {
            return Err("unexpected extra hash inputs".into());
        }
        let hashes: Vec<_> = pool.install(|| {
            batch.par_iter().map(|path| hash_file(path)).collect::<Result<_>>()
        })?;
        for hash in hashes {
            serde_json::to_writer(&mut output, &hash)?;
            output.write_all(b"\n")?;
            done += 1;
        }
    }
    output.flush()?;
    if done != count {
        return Err("hash file count mismatch".into());
    }
    Ok(json!({"count": done}))
}

fn open_shard(uri: &str) -> Result<Connection> {
    // Python constructs the URI from Path.as_uri(); no caller-supplied SQLite URI options.
    let path = uri.strip_prefix("file:///").ok_or("invalid shard URI")?;
    if path.contains(['?', '#', '\0']) || path.contains("%00") {
        return Err("invalid shard URI".into());
    }
    let db = Connection::open_with_flags(format!("{uri}?mode=ro&immutable=1"),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA cell_size_check=ON; PRAGMA query_only=ON;")?;
    Ok(db)
}

fn first_missing(scratch: &Connection) -> Result<Option<(usize, String)>> {
    Ok(scratch.query_row("SELECT shard,relation FROM missing ORDER BY shard,relation LIMIT 1", [],
        |r| Ok((r.get(0)?, r.get(1)?))).optional()?)
}

// Probe only entities. Candidate relations are not consumed by the graph job.
fn resolve_entities(tx: &Connection, uri: &str, mut remaining: usize) -> Result<usize> {
    let db = open_shard(uri)?;
    let mut erase = tx.prepare("DELETE FROM missing WHERE id=?1")?;
    if remaining > db.query_row("SELECT count(*) FROM entities", [], |r| r.get::<_, usize>(0))? {
        // Avoid re-probing millions of missing endpoints for each small provider shard.
        let mut ids = db.prepare("SELECT identity FROM entities")?;
        let mut rows = ids.query([])?;
        while let Some(row) = rows.next()? {
            remaining -= erase.execute([row.get_ref(0)?.as_str()?])?;
            if remaining == 0 {
                break;
            }
        }
        return Ok(remaining);
    }
    let mut probe = db.prepare("SELECT 1 FROM entities WHERE identity=?1 COLLATE BINARY LIMIT 1")?;
    let mut after = None::<String>;
    loop {
        let batch: Vec<String> = match &after {
            None => tx.prepare_cached("SELECT id FROM missing ORDER BY id LIMIT 512")?
                .query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?,
            Some(key) => tx.prepare_cached("SELECT id FROM missing WHERE id>? ORDER BY id LIMIT 512")?
                .query_map([key], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?,
        };
        if batch.is_empty() {
            break;
        }
        for key in &batch {
            if probe.exists([key])? {
                remaining -= erase.execute([key])?;
            }
        }
        after = batch.into_iter().last();
    }
    Ok(remaining)
}

// Continue an existing private spill after Python has admitted exactly one additional file.
fn resolve_candidate(uri: &str) -> Result {
    let mut scratch = Connection::open_with_flags("closure.sqlite", OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    scratch.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA cell_size_check=ON; PRAGMA journal_mode=OFF;
        PRAGMA synchronous=OFF; PRAGMA cache_size=-4096;")?;
    let tx = scratch.transaction()?;
    let remaining = tx.query_row("SELECT count(*) FROM missing", [], |r| r.get(0))?;
    if remaining == 0 {
        return Err("no unresolved endpoints to supply".into());
    }
    let remaining = resolve_entities(&tx, uri, remaining)?;
    let missing = if remaining == 0 { None } else { first_missing(&tx)? };
    tx.commit()?;
    Ok(json!({"missing": missing}))
}

fn verify_shards(count: usize) -> Result {
    // Only *nonlocal* endpoints occupy scratch. Keep one deterministic witness per full
    // identity, not all edges or all entities. The scratch file is never a review artifact.
    drop(OpenOptions::new().write(true).create_new(true).open("closure.sqlite")?);
    let mut scratch = Connection::open("closure.sqlite")?;
    scratch.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;
        PRAGMA cache_size=-4096; CREATE TABLE missing(id TEXT PRIMARY KEY, shard INTEGER NOT NULL,
        relation TEXT NOT NULL) WITHOUT ROWID;")?;
    let tx = scratch.transaction()?;
    let mut done = 0;
    {
        let mut insert = tx.prepare("INSERT INTO missing VALUES (?1,?2,?3) ON CONFLICT(id) DO UPDATE
            SET relation=excluded.relation WHERE missing.shard=excluded.shard AND excluded.relation<missing.relation")?;
        for (i, input) in inputs()?.enumerate() {
            let input = input?;
            if i >= count {
                return Err("unexpected extra shard inputs".into());
            }
            done += 1;
            let db = open_shard(&input)?;
            if ordered::collect_if_supported(&db, i, &mut insert)? {
                continue;
            }
            for col in ["source_id", "target_id"] {
                // For legacy layouts, let SQLite apply the original storage-class and affinity rules.
                let mut stmt = db.prepare(&format!("SELECT {col}, relation_id FROM relations r
                    WHERE NOT EXISTS (SELECT 1 FROM entities e WHERE e.identity=r.{col} COLLATE BINARY)"))?;
                let mut rows = stmt.query([])?;
                while let Some(row) = rows.next()? {
                    insert.execute(params![row.get_ref(0)?.as_str()?, i, row.get_ref(1)?.as_str()?])?;
                }
            }
        }
    }
    if done != count {
        return Err("shard count mismatch".into());
    }
    // Bound the cursor while deleting from its underlying B-tree. A shard is never attached
    // to the writable connection. Only indexed, exact byte-for-byte matches erase obligations.
    let mut remaining = tx.query_row("SELECT count(*) FROM missing", [], |r| r.get::<_, usize>(0))?;
    for input in inputs()?.take(count) {
        if remaining == 0 {
            break;
        }
        remaining = resolve_entities(&tx, &input?, remaining)?;
    }
    let missing = first_missing(&tx)?;
    tx.commit()?;
    Ok(json!({"count": done, "missing": missing}))
}

mod inspect;
mod ordered;

pub fn run(command: &str, request: Value) -> Result {
    if request.as_object().map(|o| o.len()) != Some(1) {
        return Err("unexpected request fields".into());
    }
    if command == "verify-shards" {
        if let Some(spec) = request.get("inspect") {
            return inspect::run(spec);
        }
        if let Some(uri) = request.get("endpoint_uri").and_then(Value::as_str) {
            return resolve_candidate(uri);
        }
    }
    let count = request.get("count").and_then(Value::as_u64).ok_or("missing input count")?.try_into()?;
    match command {
        "hash-files" => hash_files(count),
        "verify-shards" => verify_shards(count),
        _ => Err("unknown verifier command".into()),
    }
}
