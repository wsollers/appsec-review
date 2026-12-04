use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::fs;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use kernel_protocol::Result;

use super::{input, output, read_line};

const MAX_SCOPE_NODES: usize = 1_000_000;
const CHUNK_BYTES: usize = 16 * 1024 * 1024;
const MERGE_FAN_IN: usize = 64;

fn spill(path: &Path, chunk: &mut Vec<Vec<u8>>) -> Result<()> {
    chunk.sort_unstable();
    let mut out = BufWriter::new(output(path)?);
    for line in chunk.drain(..) { out.write_all(&line)?; }
    out.flush()?;
    Ok(())
}

fn merge(paths: &[PathBuf], dst: &Path, limit: u64) -> Result<()> {
    let mut readers = paths.iter().map(|p| input(p)).collect::<Result<Vec<_>>>()?;
    let mut pending = BinaryHeap::new();
    for (i, reader) in readers.iter_mut().enumerate() {
        let mut line = Vec::new();
        if read_line(reader, limit, &mut line)? { pending.push(Reverse((line, i))); }
    }
    let mut out = BufWriter::new(output(dst)?);
    while let Some(Reverse((mut line, i))) = pending.pop() {
        out.write_all(&line)?;
        if read_line(&mut readers[i], limit, &mut line)? { pending.push(Reverse((line, i))); }
    }
    out.flush()?;
    Ok(())
}

pub(super) fn sorted(dir: &Path, rows: usize, limit: u64, chunk_lines: usize) -> Result<()> {
    if chunk_lines == 0 || rows > MAX_SCOPE_NODES { return Err("invalid sort bounds".into()); }
    let mut reader = input(&dir.join("unsorted.jsonl"))?;
    let mut chunk = Vec::new();
    let mut paths = Vec::new();
    let (mut bytes, mut count) = (0, 0);
    loop {
        let mut line = Vec::new();
        if !read_line(&mut reader, limit, &mut line)? { break; }
        if count == rows { return Err("extra normalized row".into()); }
        count += 1;
        bytes += line.len();
        chunk.push(line);
        if chunk.len() >= chunk_lines || bytes >= CHUNK_BYTES {
            let path = dir.join(format!("spill-0-{}", paths.len()));
            spill(&path, &mut chunk)?;
            paths.push(path);
            bytes = 0;
        }
    }
    if count != rows { return Err("missing normalized row".into()); }
    let dst = dir.join("sorted.jsonl");
    if paths.is_empty() { return spill(&dst, &mut chunk); }
    if !chunk.is_empty() {
        let path = dir.join(format!("spill-0-{}", paths.len()));
        spill(&path, &mut chunk)?;
        paths.push(path);
    }
    let fan_in = ((CHUNK_BYTES as u64 / limit.max(1)).clamp(2, MERGE_FAN_IN as u64)) as usize;
    let mut level = 1;
    while paths.len() > fan_in {
        let mut next = Vec::new();
        for group in paths.chunks(fan_in) {
            if group.len() == 1 { next.push(group[0].clone()); continue; }
            let path = dir.join(format!("spill-{level}-{}", next.len()));
            merge(group, &path, limit)?;
            for p in group { fs::remove_file(p)?; }
            next.push(path);
        }
        paths = next;
        level += 1;
    }
    merge(&paths, &dst, limit)?;
    for p in paths { fs::remove_file(p)?; }
    Ok(())
}
