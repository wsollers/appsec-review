//! Private transformations of already extracted syntax records. No source or run paths are accepted.
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use kernel_protocol::{json, Result, Value};
use serde::Deserialize;

mod dominance;
mod nodes;
mod sort;

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Dominance(dominance::Request),
    Nodes(nodes::Request),
    Sort { rows: usize, max_line_bytes: u64, chunk_lines: usize },
}

pub fn run(command: &str, request: Value) -> Result {
    if command != "treesitter-normalize" {
        return Err("unknown syntax command".into());
    }
    execute(Path::new("."), serde_json::from_value(request)?)
}

fn execute(dir: &Path, request: Request) -> Result {
    match request {
        Request::Dominance(request) => dominance::batch(dir, request),
        Request::Nodes(request) => nodes::normalize(dir, request),
        Request::Sort { rows, max_line_bytes, chunk_lines } => {
            sort::sorted(dir, rows, max_line_bytes, chunk_lines)?;
            Ok(json!({"rows":rows}))
        }
    }
}

fn input(path: &Path) -> Result<BufReader<File>> {
    if !path.symlink_metadata()?.is_file() {
        return Err("expected a regular scratch input".into());
    }
    Ok(BufReader::new(File::open(path)?))
}

fn output(path: &Path) -> Result<File> {
    Ok(OpenOptions::new().create_new(true).write(true).open(path)?)
}

// The caller measures the largest line while staging. Never consume a whole malformed bulk file
// as one record, and never normalize the JSON text (ASCII escapes, floats, or final newline).
fn read_line(reader: &mut impl BufRead, limit: u64, line: &mut Vec<u8>) -> Result<bool> {
    line.clear();
    let n = reader.take(limit.saturating_add(1)).read_until(b'\n', line)?;
    if n == 0 { return Ok(false); }
    if n as u64 > limit || line.last() != Some(&b'\n') {
        return Err("invalid bulk line length or terminator".into());
    }
    Ok(true)
}

#[cfg(test)]
mod tests;
