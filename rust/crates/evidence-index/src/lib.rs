//! Private transforms of admitted evidence projections. No shard, image, or target access.
//!
//! The FTS export consumes sanitized, unique four-string rows plus clipping metadata; its
//! output has the exact Python wire format. Probe inputs are `(from_image, identity)` hits.
//! Location and grouping commands consume only projected keys of already reported records,
//! with a 512 MiB transport ceiling. They return ordered rows, never evidence publications.
//! Python owns read admission, sensitive checks, relation budgets, scanner policy and receipts.

use kernel_protocol::{json, Result, Value};
use regex::Regex;
use serde::{de::DeserializeOwned, Deserialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};

// Both names are fixed relative to the Python-owned, per-call private working directory.
const INPUT: &str = "rows.jsonl";
const OUTPUT: &str = "result.jsonl";
const BULK_LIMIT: u64 = 512 << 20;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    records: usize,
    bytes: u64,
}

impl Input {
    fn each<T: DeserializeOwned>(&self, limit: u64, mut visit: impl FnMut(T) -> Result<()>) -> Result<()> {
        let meta = fs::symlink_metadata(INPUT)?;
        if !meta.is_file() || meta.len() != self.bytes || self.bytes > limit {
            return Err("invalid bounded evidence input file".into());
        }
        let mut reader = BufReader::new(File::open(INPUT)?.take(self.bytes));
        let mut line = Vec::new();
        let mut count = 0;
        while reader.read_until(b'\n', &mut line)? != 0 {
            count += 1;
            if count > self.records || !line.ends_with(b"\n") {
                return Err("invalid evidence row framing".into());
            }
            visit(serde_json::from_slice(&line)?)?;
            line.clear();
        }
        if count != self.records {
            return Err("incomplete evidence input".into());
        }
        Ok(())
    }
}

fn output() -> Result<BufWriter<File>> {
    let file = OpenOptions::new().write(true).create_new(true).open(OUTPUT)?;
    Ok(BufWriter::new(file))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Export {
    input: Input,
    max_records: usize,
    max_input_bytes: usize,
    max_text_bytes: usize,
}

type Document = (
    (String, String, String, String),
    (Option<Vec<String>>, Option<bool>),
);

fn export(request: Export) -> Result {
    let mut docs = BTreeMap::new();
    let limit = request.max_input_bytes.saturating_add(request.max_records.saturating_mul(200));
    request.input.each(limit as u64, |((id, name, path, text), (long_name_terms, invalid_path)): Document| {
        if docs.len() >= request.max_records || text.len() > request.max_text_bytes
            || name.chars().count() > 4096 || path.chars().count() > 4096
        {
            return Err("invalid admitted FTS document".into());
        }
        if docs.insert(id, (name, path, text, long_name_terms, invalid_path)).is_some() {
            return Err("duplicate admitted FTS document".into());
        }
        Ok(())
    })?;
    let count = docs.len();
    let token = Regex::new("[A-Za-z][A-Za-z0-9_]{3,31}")?;
    let mut terms = Vec::<String>::new();
    let mut writer = output()?;
    let mut hash = Sha256::new();
    let mut total = 0usize;
    for (id, (name, path, text, long_name_terms, invalid_path)) in docs {
        if invalid_path.unwrap_or_else(|| {
            path.starts_with('/') || path.contains('\\') || path.split('/').any(|p| p == "..")
        }) {
            return Ok(json!({"status":"skipped", "reason":format!("document {id} has a non-logical path")}));
        }
        if terms.len() < 5 {
            let mut add = |term: &str| {
                let lower = term.to_ascii_lowercase();
                if !terms.contains(&lower) {
                    terms.push(lower);
                }
                terms.len() == 5
            };
            let full = match &long_name_terms {
                Some(hints) => hints.iter().any(|term| add(term)),
                None => token.find_iter(&name).any(|m| add(m.as_str())),
            };
            if !full {
                token.find_iter(&text).any(|m| add(m.as_str()));
            }
        }
        // CPython json.dumps(sort_keys=True, ensure_ascii=False) uses spaced delimiters.
        let line = format!("{{\"identity\": {}, \"name\": {}, \"path\": {}, \"text\": {}}}\n",
            serde_json::to_string(&id)?, serde_json::to_string(&name)?,
            serde_json::to_string(&path)?, serde_json::to_string(&text)?);
        total = total.checked_add(line.len()).ok_or("FTS export size overflow")?;
        if total > request.max_input_bytes {
            return Ok(json!({"status":"skipped", "reason":format!("document stream exceeds the {}-byte bound", request.max_input_bytes)}));
        }
        writer.write_all(line.as_bytes())?;
        hash.update(line.as_bytes());
    }
    writer.flush()?;
    Ok(json!({"status":"exported", "record_count":count, "input_sha256":format!("{:x}", hash.finalize()), "terms":terms}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Probe {
    input: Input,
    max_bytes: u64,
}

fn probe(request: Probe) -> Result {
    let mut expected = HashSet::new();
    let mut actual = HashSet::new();
    request.input.each(request.max_bytes, |(image, id): (bool, String)| {
        if image {
            actual.insert(id);
        } else {
            expected.insert(id);
        }
        Ok(())
    })?;
    Ok(json!({"expected":expected.len(), "actual":actual.len(), "equal":expected == actual}))
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum LocationRow {
    Source(String, String, String),
    Linked(String, String),
    Observation(String, String, String, String, bool, String),
}

fn locations(input: Input) -> Result {
    let mut sources = HashMap::<String, HashMap<String, String>>::new();
    let mut linked = HashSet::new();
    let mut writer = output()?;
    let mut count = 0;
    let mut result_bytes = 0u64;
    let mut line = Vec::new();
    input.each(BULK_LIMIT, |row| {
        match row {
            LocationRow::Source(path, hash, id) => {
                sources.entry(path).or_default().insert(hash, id);
            }
            LocationRow::Linked(id, target) => {
                linked.insert((id, target));
            }
            LocationRow::Observation(id, path, hash, confidence, ambiguous, method) => {
                let catalog = sources.get(&path);
                let target = catalog.and_then(|m| m.get(&hash));
                let status = match target {
                    None if catalog.is_some() => "stale",
                    None => "unmapped",
                    Some(t) if linked.contains(&(id.clone(), t.clone())) => "already",
                    Some(_) => "matched",
                };
                line.clear();
                serde_json::to_writer(&mut line, &(status, id, target, confidence, ambiguous, method))?;
                line.push(b'\n');
                result_bytes += line.len() as u64;
                if result_bytes > BULK_LIMIT {
                    return Err("location join exceeds the private result byte bound".into());
                }
                writer.write_all(&line)?;
                count += 1;
            }
        }
        Ok(())
    })?;
    writer.flush()?;
    Ok(json!({"records":count}))
}

fn duplicate_groups(input: Input) -> Result {
    // Python supplies its existing exact grouping key and reported-severity order, not raw observations.
    let mut groups = BTreeMap::<String, Vec<(u64, String, usize)>>::new();
    input.each(BULK_LIMIT, |(key, rank, id, ordinal)| {
        groups.entry(key).or_default().push((rank, id, ordinal));
        Ok(())
    })?;
    let mut writer = output()?;
    let mut count = 0;
    for mut members in groups.into_values().filter(|v| v.len() > 1) {
        members.sort_unstable(); // ordinal preserves input order on tied (severity, identity).
        let indexes: Vec<_> = members.iter().map(|m| m.2).collect();
        serde_json::to_writer(&mut writer, &indexes)?;
        writer.write_all(b"\n")?;
        count += 1;
    }
    writer.flush()?;
    Ok(json!({"records":count}))
}

pub fn run(command: &str, request: Value) -> Result {
    match command {
        "evidence-fts-export" => export(serde_json::from_value(request)?),
        "evidence-fts-probe" => probe(serde_json::from_value(request)?),
        "evidence-location-join" => locations(serde_json::from_value(request)?),
        "evidence-duplicate-groups" => duplicate_groups(serde_json::from_value(request)?),
        _ => Err("unknown evidence-index command".into()),
    }
}
