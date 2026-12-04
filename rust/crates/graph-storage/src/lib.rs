//! Storage of finished graph rows only. Input admission, projections and publication are Python-owned.
//!
//! Both protocol commands take `{}` and use fixed files in a private working directory.
//! `graph-assign-secondary` joins scope descriptors with located shard paths, emitting one owner
//! (or null) per shard. `graph-store-artifacts` writes portable nodes and edges in producer order
//! and groups already-keyed edges on disk for Python's retrieval shard writer. It neither derives
//! edges nor interprets their evidence. Serialized paths remain entirely Python-owned.
mod assignment;

use kernel_protocol::{json, Result, Value};
use rusqlite::{params, Connection};
use serde::de::DeserializeOwned;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;

fn input(name: &str) -> Result<BufReader<File>> {
    if !Path::new(name).symlink_metadata()?.is_file() {
        return Err(format!("expected a private regular file: {name}").into());
    }
    Ok(BufReader::new(File::open(name)?))
}

fn output(name: &str) -> Result<BufWriter<File>> {
    Ok(BufWriter::new(File::create_new(name)?))
}

fn rows<T: DeserializeOwned>(name: &str) -> Result<impl Iterator<Item = Result<T>>> {
    Ok(input(name)?
        .lines()
        .map(|line| Ok(serde_json::from_str(&line?)?)))
}

// The spool contains ASCII JSON produced by Python. Preserve its primitive lexemes (including
// float exponents and escaped strings); only sort object keys and apply legacy separators.
fn portable(raw: &RawValue, out: &mut Vec<u8>) -> Result<()> {
    let text = raw.get();
    match text.as_bytes()[0] {
        b'{' => {
            let fields: BTreeMap<String, &RawValue> = serde_json::from_str(text)?;
            out.push(b'{');
            for (i, (key, value)) in fields.into_iter().enumerate() {
                if i != 0 {
                    out.extend_from_slice(b", ");
                }
                for c in serde_json::to_string(&key)?.chars() {
                    if c < '\u{7f}' {
                        out.push(c as u8);
                    } else {
                        for unit in c.encode_utf16(&mut [0; 2]) {
                            write!(out, "\\u{unit:04x}")?;
                        }
                    }
                }
                out.extend_from_slice(b": ");
                portable(value, out)?;
            }
            out.push(b'}');
        }
        b'[' => {
            let items: Vec<&RawValue> = serde_json::from_str(text)?;
            out.push(b'[');
            for (i, item) in items.into_iter().enumerate() {
                if i != 0 {
                    out.extend_from_slice(b", ");
                }
                portable(item, out)?;
            }
            out.push(b']');
        }
        _ => out.extend_from_slice(text.as_bytes()),
    }
    Ok(())
}

type GroupKey = [String; 4]; // relation kind, source, destination, producer edge id

fn write_artifact(edges: bool) -> Result {
    let mut keys = if edges {
        Some(rows::<Option<GroupKey>>("keys.jsonl")?)
    } else {
        None
    };
    let mut groups = if edges {
        File::create_new("groups.sqlite")?;
        let db = Connection::open("groups.sqlite")?;
        db.execute_batch(
            "PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;
            CREATE TABLE edge(kind TEXT, src TEXT, dst TEXT, id TEXT, ordinal INTEGER, record TEXT,
                             PRIMARY KEY(kind,src,dst,id,ordinal)) WITHOUT ROWID;",
        )?;
        Some(db)
    } else {
        None
    };
    let tx = groups.as_mut().map(Connection::transaction).transpose()?;
    let mut insert = tx
        .as_ref()
        .map(|tx| tx.prepare("INSERT INTO edge VALUES(?,?,?,?,?,?)"))
        .transpose()?;
    let mut writer = output(if edges {
        "edge-artifact.jsonl"
    } else {
        "node-artifact.jsonl"
    })?;
    let mut digest = Sha256::new();
    let mut encoded = Vec::new();
    let mut count = 0i64;
    for line in input(if edges { "edges.jsonl" } else { "nodes.jsonl" })?.lines() {
        let text = line?;
        let raw: &RawValue = serde_json::from_str(&text)?;
        if !text.is_ascii() || !raw.get().starts_with('{') {
            return Err("expected an ASCII JSON object in record spool".into());
        }
        encoded.clear();
        portable(raw, &mut encoded)?;
        encoded.push(b'\n');
        writer.write_all(&encoded)?;
        digest.update(&encoded);
        if let (Some(keys), Some(insert)) = (&mut keys, &mut insert) {
            if let Some([kind, src, dst, id]) = keys.next().ok_or("missing edge key")?? {
                insert.execute(params![kind, src, dst, id, count, text])?;
            }
        }
        count += 1;
    }
    if keys.as_mut().is_some_and(|it| it.next().is_some()) {
        return Err("extra edge key".into());
    }
    writer.flush()?;
    writer.get_ref().sync_all()?;
    drop(insert);
    tx.map(|t| t.commit()).transpose()?;
    if let Some(db) = groups {
        let mut compacted = output("groups.jsonl")?;
        let mut select =
            db.prepare("SELECT kind,src,dst,record FROM edge ORDER BY kind,src,dst,id,ordinal")?;
        let mut cursor = select.query([])?;
        let mut previous: Option<[String; 3]> = None;
        while let Some(row) = cursor.next()? {
            let key = [row.get(0)?, row.get(1)?, row.get(2)?];
            if previous.as_ref() != Some(&key) {
                if previous.is_some() {
                    compacted.write_all(b"]]\n")?;
                }
                compacted.write_all(b"[")?;
                serde_json::to_writer(&mut compacted, &key)?;
                compacted.write_all(b",[")?;
                previous = Some(key);
            } else {
                compacted.write_all(b",")?;
            }
            compacted.write_all(row.get_ref(3)?.as_str()?.as_bytes())?;
        }
        if previous.is_some() {
            compacted.write_all(b"]]\n")?;
        }
        compacted.flush()?;
    }
    Ok(json!({"records": count, "sha256": format!("{:x}", digest.finalize())}))
}

pub fn run(command: &str, request: Value) -> Result {
    if !request.as_object().is_some_and(|v| v.is_empty()) {
        return Err("expected empty request".into());
    }
    match command {
        "graph-store-artifacts" => {
            Ok(json!({"nodes":write_artifact(false)?, "edges":write_artifact(true)?}))
        }
        "graph-assign-secondary" => assignment::run(),
        _ => Err("unknown graph storage command".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portable_bytes_preserve_numbers_and_escape_keys() {
        let raw = r#"{"z":1e-07,"\ud83c\udf31":["\u00ff",{"b":2,"a":true}],"a":-0.0}"#;
        let mut result = Vec::new();
        portable(serde_json::from_str(raw).unwrap(), &mut result).unwrap();
        assert_eq!(
            String::from_utf8(result).unwrap(),
            r#"{"a": -0.0, "z": 1e-07, "\ud83c\udf31": ["\u00ff", {"a": true, "b": 2}]}"#
        );
    }
}
