//! Normalize receipt-pinned clangd YAML without executing a tool or opening a path from YAML.
//! Cross-batch state and candidates spill to a private SQLite database. Only admitted identities,
//! bounded edge summaries, one YAML document and a bounded verified-source cache stay resident.
mod source;
mod yaml;

use kernel_protocol::{json, Result, Value};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use source::{Grant, Resolved, Sources};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::File,
    io::{BufRead, BufReader, BufWriter, Write},
    path::PathBuf,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    manifest: PathBuf,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    project: String,
    snapshot: String,
    shard: String,
    batched: bool,
    grants: HashMap<String, Grant>,
    streams: Vec<Stream>,
    limits: Limits,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stream {
    path: PathBuf,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Limits {
    max_documents_per_scope: usize,
    max_symbols_per_scope: usize,
    max_relations_per_scope: usize,
    locations_per_relation: usize,
}

const LOCATION_GAP: &str = "clangd source locations could not be resolved against accepted bytes";
fn gap(gaps: &mut Vec<String>, message: &str) {
    if !gaps.iter().any(|g| g == message) {
        gaps.push(message.to_owned());
    }
}
fn valid_id(id: &str) -> bool {
    id.len() == 16
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}
fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or("")
}
fn clip(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}
fn number(s: &str) -> Result<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        Ok(0)
    } else {
        Ok(s.parse()?)
    }
}

#[derive(Default)]
struct Batch {
    count: usize,
    unknown: usize,
    relations: usize,
    capped: bool,
    fault: Option<String>,
}

fn ingest(db: &mut Connection, index: usize, stream: &Stream, remaining: usize) -> Result<Batch> {
    let mut batch = Batch::default();
    let tx = db.transaction()?;
    let mut reader = BufReader::new(source::regular(&stream.path)?);
    let mut hash = Sha256::new();
    let mut bytes = Vec::new();
    let mut tag = None::<String>;
    let mut body = yaml::Document::default();
    while {
        bytes.clear();
        reader.read_until(b'\n', &mut bytes)? != 0
    } {
        hash.update(&bytes);
        if batch.fault.is_some() || batch.capped {
            continue;
        }
        let line = String::from_utf8_lossy(&bytes);
        let raw = line.trim_end_matches(['\r', '\n']);
        if remaining == 0 {
            batch.capped = !raw.trim().is_empty();
            continue;
        }
        let error = if let Some(start) = raw.strip_prefix("--- ") {
            let start = start.trim();
            if tag.is_some() {
                Some("document started before the previous one ended".to_owned())
            } else if !start.starts_with('!') || start.chars().count() > 64 {
                Some("unexpected document tag".to_owned())
            } else {
                tag = Some(start[1..].to_owned());
                None
            }
        } else if raw == "..." {
            if let Some(name) = tag.take() {
                if batch.count == remaining {
                    batch.capped = true;
                    continue;
                }
                match std::mem::take(&mut body).finish(&name) {
                    Err(err) => Some(err),
                    Ok(doc) => {
                        batch.count += 1;
                        match name.as_str() {
                            "Symbol" | "Refs" => {
                                tx.execute(
                                    "INSERT INTO docs VALUES(?,?,?)",
                                    params![index, name, serde_json::to_string(&doc)?],
                                )?;
                            }
                            // BaseOf/OverriddenBy predicates have no representation in the existing
                            // CALLS/REFERENCES shard contract. Don't invent reference edges for them.
                            "Relations" => {
                                batch.relations += 1;
                                batch.unknown += 1;
                            }
                            _ => {
                                batch.unknown += 1;
                            }
                        }
                        None
                    }
                }
            } else {
                Some("document end without a start".to_owned())
            }
        } else if tag.is_some() {
            if batch.count < remaining {
                body.push(raw);
            }
            None
        } else if raw.trim().is_empty() {
            None
        } else {
            Some("content outside a document".to_owned())
        };
        if let Some(e) = error {
            batch.fault = Some(format!("clangd index output is malformed: {e}"));
        }
    }
    if format!("{:x}", hash.finalize()) != stream.sha256 {
        return Err("clangd YAML differs from its admitted stream digest".into());
    }
    if batch.fault.is_some() {
        return Ok(Batch {
            fault: batch.fault,
            ..Batch::default()
        });
    } // rolls back this batch
    if tag.is_some() {
        batch.fault = Some("clangd index output ended inside a document".into());
    }
    tx.commit()?;
    Ok(batch)
}

fn merge(old: &mut Value, new: &Value) -> Result<()> {
    if old == new {
        return Ok(());
    }
    for key in [
        "Definition",
        "CanonicalDeclaration",
        "Name",
        "Scope",
        "Signature",
        "ReturnType",
        "Type",
        "TemplateSpecializationArgs",
    ] {
        if old.get(key).is_none_or(|v| {
            v.is_null() || v.as_str() == Some("") || v.as_object().is_some_and(|m| m.is_empty())
        }) {
            if let Some(v) = new.get(key) {
                old[key] = v.clone();
            }
        }
    }
    if let Some(info) = new["SymInfo"].as_object() {
        let mut merged = info.clone();
        if let Some(old_info) = old["SymInfo"].as_object() {
            merged.extend(
                old_info
                    .iter()
                    .filter(|(_, v)| !v.is_null() && v.as_str() != Some(""))
                    .map(|(k, v)| (k.clone(), v.clone())),
            );
        }
        old["SymInfo"] = Value::Object(merged);
    }
    if old.get("References").is_some() || new.get("References").is_some() {
        old["References"] = number(text(old, "References"))?
            .checked_add(number(text(new, "References"))?)
            .ok_or("clangd reference count overflow")?
            .to_string()
            .into();
    }
    Ok(())
}

fn merge_symbols(db: &Connection, gaps: &mut Vec<String>, unaccounted: &mut usize) -> Result<()> {
    let mut stmt =
        db.prepare("SELECT rowid,batch,doc FROM docs WHERE tag='Symbol' ORDER BY rowid")?;
    let mut rows = stmt.query([])?;
    let mut fetch = db.prepare("SELECT batch,original_hash,doc FROM symbols WHERE id=?")?;
    while let Some(row) = rows.next()? {
        let seq: i64 = row.get(0)?;
        let batch: i64 = row.get(1)?;
        let raw: String = row.get(2)?;
        let value: Value = serde_json::from_str(&raw)?;
        let id = text(&value, "ID");
        if !valid_id(id) {
            *unaccounted += 1;
            gap(gaps, "clangd index contains unsupported symbol IDs");
            continue;
        }
        let hash = Sha256::digest(raw.as_bytes()).to_vec();
        let prev: Option<(i64, Vec<u8>, String)> = fetch
            .query_row([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?;
        if let Some((prior, orig, merged)) = prev {
            if batch == prior {
                if orig != hash {
                    *unaccounted += 1;
                    gap(gaps, "clangd duplicate symbol IDs have unmerged records");
                }
                continue;
            }
            let mut merged: Value = serde_json::from_str(&merged)?;
            merge(&mut merged, &value)?;
            db.execute(
                "UPDATE symbols SET batch=?,original_hash=?,doc=? WHERE id=?",
                params![batch, hash, serde_json::to_string(&merged)?, id],
            )?;
        } else {
            db.execute(
                "INSERT INTO symbols VALUES(?,?,?,?,?)",
                params![id, seq, batch, hash, raw],
            )?;
        }
    }
    Ok(())
}

fn resolve(sources: &mut Sources, v: &Value, gaps: &mut Vec<String>) -> Result<Resolved> {
    let loc = sources.resolve(v)?;
    if matches!(loc, Resolved::Invalid) {
        gap(gaps, LOCATION_GAP);
    }
    Ok(loc)
}
fn summary(loc: &Resolved) -> &Value {
    if let Resolved::Exact { summary, .. } = loc {
        summary
    } else {
        &Value::Null
    }
}

fn candidates(
    db: &Connection,
    sources: &mut Sources,
    project: &str,
    shard: &str,
    gaps: &mut Vec<String>,
) -> Result<usize> {
    let mut external = 0;
    let mut stmt = db.prepare("SELECT seq,id,doc FROM symbols ORDER BY seq")?;
    let mut rows = stmt.query([])?;
    let mut save = db.prepare("INSERT INTO candidates VALUES(?,?,?,?,?)")?;
    while let Some(row) = rows.next()? {
        let seq: i64 = row.get(0)?;
        let id: String = row.get(1)?;
        let v: Value = serde_json::from_str(&row.get::<_, String>(2)?)?;
        let def = resolve(sources, &v["Definition"], gaps)?;
        let decl = resolve(sources, &v["CanonicalDeclaration"], gaps)?;
        let Resolved::Exact {
            location,
            disposition,
            ..
        } = (if matches!(def, Resolved::Exact { .. }) {
            &def
        } else {
            &decl
        })
        else {
            external += usize::from(matches!(
                (&def, &decl),
                (Resolved::External, Resolved::External)
            ));
            continue;
        };
        let info = &v["SymInfo"];
        let qualified = clip(
            &format!("{}{}", text(&v, "Scope"), clip(text(&v, "Name"), 1024)),
            4096,
        );
        let description = clip(
            &format!(
                "{} {}{}",
                info["Kind"].as_str().unwrap_or("Symbol"),
                qualified,
                text(&v, "Signature")
            ),
            16384,
        );
        let payload = json!({"producer":"clangd","clangd_id":id,"kind":clip(text(info,"Kind"),64),"lang":clip(text(info,"Lang"),32),
            "scope":clip(text(&v,"Scope"),2048),"signature":clip(text(&v,"Signature"),2048),"return_type":clip(text(&v,"ReturnType"),2048),
            "type":clip(text(&v,"Type"),2048),"template_arguments":clip(text(&v,"TemplateSpecializationArgs"),2048),"reference_count":number(text(&v,"References"))?,
            "definition":summary(&def),"declaration":summary(&decl),"project_id":project,"shard_id":shard});
        let record = json!(["entity", id, qualified, description, payload, location]);
        save.execute(params![
            disposition != "first_party",
            seq,
            disposition,
            id,
            serde_json::to_string(&record)?
        ])?;
    }
    Ok(external)
}

#[derive(Default)]
struct Edge {
    count: usize,
    locations: Vec<Value>,
}
fn edges(
    db: &Connection,
    symbols: &HashSet<String>,
    sources: &mut Sources,
    batched: bool,
    limits: &Limits,
    gaps: &mut Vec<String>,
    unaccounted: &mut usize,
    out: &mut impl Write,
) -> Result<(usize, usize)> {
    let mut edges = BTreeMap::<(String, String, String), Edge>::new();
    let mut unresolved = 0;
    let mut stmt = db.prepare("SELECT batch,doc FROM docs WHERE tag='Refs' ORDER BY rowid")?;
    let mut rows = stmt.query([])?;
    let mut remember = db.prepare("INSERT OR IGNORE INTO seen VALUES(?,?)")?;
    let mut first_batch = db.prepare("SELECT batch FROM seen WHERE sig=?")?;
    while let Some(row) = rows.next()? {
        let batch: i64 = row.get(0)?;
        let doc: Value = serde_json::from_str(&row.get::<_, String>(1)?)?;
        let target = text(&doc, "ID");
        let Some(refs) = doc["References"].as_array().filter(|_| valid_id(target)) else {
            *unaccounted += 1;
            gap(
                gaps,
                "clangd index contains unsupported reference documents",
            );
            continue;
        };
        for r in refs {
            let source = text(&r["Container"], "ID");
            if !symbols.contains(source) || !symbols.contains(target) {
                unresolved += 1;
                continue;
            }
            let bits = number(text(r, "Kind"))?;
            let kind = if bits & 16 != 0 {
                "CALLS"
            } else {
                "REFERENCES"
            };
            if source == target && kind != "CALLS" {
                continue;
            }
            let loc = &r["Location"];
            if batched && loc.is_object() {
                let sig = serde_json::to_string(&[
                    kind,
                    source,
                    target,
                    text(loc, "FileURI"),
                    text(&loc["Start"], "Line"),
                    text(&loc["Start"], "Column"),
                    text(&loc["End"], "Line"),
                    text(&loc["End"], "Column"),
                    r["Kind"].as_str().unwrap_or("0"),
                ])?;
                if remember.execute(params![sig, batch])? == 0
                    && first_batch.query_row([&sig], |row| row.get::<_, i64>(0))? != batch
                {
                    continue;
                }
            }
            let key = (kind.to_owned(), source.to_owned(), target.to_owned());
            if !edges.contains_key(&key) && edges.len() >= limits.max_relations_per_scope {
                gap(gaps, "clangd relation limit reached");
                unresolved += 1;
                continue;
            }
            let edge = edges.entry(key).or_default();
            edge.count += 1;
            if let Resolved::Exact { summary, .. } = resolve(sources, loc, gaps)? {
                if edge.locations.len() < limits.locations_per_relation {
                    edge.locations.push(json!({"path":summary["path"],"line":summary["line"],"column":summary["column"],"ref_kind":bits}));
                }
            }
        }
    }
    let count = edges.len();
    for ((kind, source, target), edge) in edges {
        serde_json::to_writer(
            &mut *out,
            &json!(["relation",kind,source,target,{"producer":"clangd","occurrences":edge.count,"locations":edge.locations}]),
        )?;
        out.write_all(b"\n")?;
    }
    Ok((count, unresolved))
}

pub fn run(command: &str, request: Value) -> Result {
    if command != "clangd-normalize" {
        return Err("unexpected clangd-normalize command".into());
    }
    let request: Request = serde_json::from_value(request)?;
    let m: Manifest = serde_json::from_reader(BufReader::new(source::regular(&request.manifest)?))?;
    let mut sources = Sources::new(m.grants, m.snapshot);
    File::create_new("stage.sqlite")?;
    let mut db = Connection::open("stage.sqlite")?;
    db.execute_batch("PRAGMA synchronous=OFF; PRAGMA temp_store=MEMORY;
        CREATE TABLE docs(batch INTEGER NOT NULL,tag TEXT NOT NULL,doc TEXT NOT NULL);
        CREATE TABLE symbols(id TEXT PRIMARY KEY,seq INTEGER,batch INTEGER,original_hash BLOB,doc TEXT);
        CREATE INDEX symbol_order ON symbols(seq);
        CREATE TABLE candidates(other INTEGER,seq INTEGER,disposition TEXT,id TEXT,record TEXT, PRIMARY KEY(other,seq)) WITHOUT ROWID;
        CREATE TABLE seen(sig TEXT PRIMARY KEY,batch INTEGER) WITHOUT ROWID;")?;
    let mut gaps = Vec::new();
    let mut faults = Vec::new();
    let mut remaining = m.limits.max_documents_per_scope;
    let mut unaccounted = 0;
    let mut excluded_predicates = 0;
    let mut capped = false;
    for (index, stream) in m.streams.iter().enumerate() {
        let batch = ingest(&mut db, index, stream, remaining)?;
        remaining -= batch.count;
        capped |= batch.capped;
        unaccounted += batch.unknown;
        excluded_predicates += batch.relations;
        if let Some(e) = batch.fault {
            gap(&mut faults, &e);
        }
    }
    if capped {
        gap(&mut gaps, "clangd index document limit reached");
    }
    if unaccounted > 0 {
        gap(&mut gaps, "clangd index contains unsupported document tags");
    }
    db.execute_batch("BEGIN")?;
    merge_symbols(&db, &mut gaps, &mut unaccounted)?;
    let external = candidates(&db, &mut sources, &m.project, &m.shard, &mut gaps)?;
    let mut out = BufWriter::new(File::create_new("records.jsonl")?);
    let mut admitted = BTreeMap::new();
    let mut excluded = BTreeMap::new();
    let mut symbols = HashSet::new();
    {
        let mut stmt =
            db.prepare("SELECT disposition,id,record FROM candidates ORDER BY other,seq")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let kind: String = row.get(0)?;
            if symbols.len() == m.limits.max_symbols_per_scope {
                *excluded.entry(kind).or_insert(0usize) += 1;
                continue;
            }
            *admitted.entry(kind).or_insert(0usize) += 1;
            symbols.insert(row.get::<_, String>(1)?);
            writeln!(out, "{}", row.get::<_, String>(2)?)?;
        }
    }
    if excluded.contains_key("first_party") {
        gap(&mut gaps, "clangd symbol limit reached");
    }
    let (relations, unresolved) = edges(
        &db,
        &symbols,
        &mut sources,
        m.batched,
        &m.limits,
        &mut gaps,
        &mut unaccounted,
        &mut out,
    )?;
    out.flush()?;
    db.execute_batch("COMMIT")?;
    serde_json::to_writer(
        File::create_new("summary.json")?,
        &json!({"symbols":symbols.len(),"external_symbols":external,"relations":relations,
         "unresolved_references":unresolved,"unaccounted_documents":unaccounted,"symbols_by_disposition":admitted,"excluded_symbols_by_disposition":excluded,
         "excluded_relation_documents":excluded_predicates,"faults":faults,"gaps":gaps}),
    )?;
    Ok(json!({"records":"records.jsonl","summary":"summary.json"}))
}
