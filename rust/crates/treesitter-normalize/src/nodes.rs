use std::collections::{BTreeMap, HashSet};
use std::io::{BufWriter, Write};
use std::path::Path;

use kernel_protocol::{json, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{input, output, read_line};

const MAX_FILE_NODES: usize = 500_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    rows: usize,
    max_line_bytes: u64,
    target_snapshot: String,
    scope_id: String,
    grammar_sha256: String,
    path: String,
    file_sha256: String,
    function_types: HashSet<String>,
    call_types: HashSet<String>,
    assignment_types: HashSet<String>,
    identifier_types: HashSet<String>,
    call_fields: Vec<String>,
    lhs_fields: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Node {
    ordinal_path: Vec<u32>,
    r#type: String,
    field: Option<String>,
    named: bool,
    start_byte: u64,
    end_byte: u64,
}

// Field order is the compact, sorted-key, non-ASCII-escaped JSON used by LogicalIdentity.derive.
#[derive(Serialize)]
struct Native<'a> {
    end_byte: u64,
    file_sha256: &'a str,
    grammar_sha256: &'a str,
    ordinal_path: &'a [u32],
    path: &'a str,
    scope_id: &'a str,
    start_byte: u64,
    r#type: &'a str,
}

#[derive(Serialize)]
struct Identity<'a> {
    kind: &'static str,
    native_identity: Native<'a>,
    schema: &'static str,
    target_snapshot: &'a str,
}

fn identity(req: &Request, row: &Node) -> Result<String> {
    let mut hash = Sha256::new();
    serde_json::to_writer(&mut hash, &Identity {
        kind: "ast_node",
        native_identity: Native {
            end_byte: row.end_byte, file_sha256: &req.file_sha256,
            grammar_sha256: &req.grammar_sha256, ordinal_path: &row.ordinal_path,
            path: &req.path, scope_id: &req.scope_id, start_byte: row.start_byte, r#type: &row.r#type,
        },
        schema: "appsec-review/logical-identity/1", target_snapshot: &req.target_snapshot,
    })?;
    Ok(format!("asr:ast_node:{:x}", hash.finalize()))
}

fn rank(node: &Node, fields: &[String]) -> Option<usize> {
    node.field.as_deref().and_then(|f| fields.iter().position(|s| s == f))
}

pub(super) fn normalize(dir: &Path, req: Request) -> Result {
    if req.rows > MAX_FILE_NODES || req.target_snapshot.trim().is_empty() {
        return Err("invalid syntax node count or snapshot".into());
    }
    let mut reader = input(&dir.join("nodes.jsonl"))?;
    let mut nodes: Vec<Node> = Vec::new();
    let mut line = Vec::new();
    while read_line(&mut reader, req.max_line_bytes, &mut line)? {
        if nodes.len() == req.rows { return Err("extra syntax node".into()); }
        nodes.push(serde_json::from_slice(&line)?);
    }
    if nodes.len() != req.rows { return Err("missing syntax node".into()); }

    // Python indexes the LAST record for each ordinal, then visits children in ordinal order.
    let ordinals: BTreeMap<_, _> = nodes.iter().enumerate()
        .map(|(i, n)| (n.ordinal_path.as_slice(), i)).collect();
    let mut anchors: Vec<Option<(usize, usize)>> = vec![None; nodes.len()];
    for (&ord, &i) in &ordinals {
        let Some((_, parent_ord)) = ord.split_last() else { continue };
        let Some(&p) = ordinals.get(parent_ord) else { continue };
        let parent = &nodes[p].r#type;
        let n = &nodes[i];
        let priority = if req.call_types.contains(parent) {
            Some(rank(n, &req.call_fields).unwrap_or(req.call_fields.len() + usize::from(!n.named)))
        } else if req.assignment_types.contains(parent) {
            rank(n, &req.lhs_fields).or_else(|| req.identifier_types.contains(&n.r#type).then_some(req.lhs_fields.len()))
        } else { None };
        if let Some(priority) = priority {
            if anchors[p].is_none_or(|(prev, _)| priority < prev) {
                anchors[p] = Some((priority, i));
            }
        }
    }
    let mut out = BufWriter::new(output(&dir.join("facts.jsonl"))?);
    for &i in ordinals.values() {
        let node = &nodes[i];
        let row = (i, identity(&req, node)?, req.function_types.contains(&node.r#type),
                   anchors[i].map(|(_, index)| index));
        serde_json::to_writer(&mut out, &row)?;
        out.write_all(b"\n")?;
    }
    out.flush()?;
    Ok(json!({"rows":ordinals.len()}))
}
