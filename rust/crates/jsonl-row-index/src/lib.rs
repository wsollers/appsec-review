//! Stream admitted shard bytes into a private, path-indexed SQLite span table.

use kernel_protocol::{json, Result, Value};
use rusqlite::{params, Connection, OpenFlags, Statement};
use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::fmt;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, BufRead, BufReader, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::thread;

const READERS: usize = 4;
const LINE_BUFFER: usize = 64 * 1024;
const BATCH_ROWS: usize = 256;
const BATCH_BYTES: usize = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    shards: PathBuf,
    wanted: PathBuf,
    output: PathBuf,
}

fn input_db(path: &Path) -> Result<Connection> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.execute_batch("PRAGMA cache_size=-512; PRAGMA mmap_size=0; BEGIN")?;
    Ok(db)
}

// Deserialize just the top-level path. Do not retain nested AST fields or build a JSON DOM.
struct Row(String);

struct RowVisitor<'a>(Option<&'a Cell<usize>>);

impl<'de> Visitor<'de> for RowVisitor<'_> {
    type Value = Row;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSONL object with a string path")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<Row, A::Error> {
        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "lowercase")]
        enum Key {
            Path,
            #[serde(other)]
            Other,
        }
        let mut path = None;
        loop {
            if let Some(budget) = self.0 {
                budget.set(LINE_BUFFER);
            }
            match map.next_key()? {
                None => break,
                Some(Key::Path) => {
                    if let Some(budget) = self.0 {
                        budget.set(LINE_BUFFER);
                    }
                    path = Some(map.next_value()?);
                }
                Some(Key::Other) => {
                    if let Some(budget) = self.0 {
                        budget.set(usize::MAX);
                    }
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        path.map(Row).ok_or_else(|| serde::de::Error::missing_field("path"))
    }
}

impl<'de> Deserialize<'de> for Row {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        d.deserialize_map(RowVisitor(None))
    }
}

struct Hashed<R> {
    inner: R,
    digest: Sha256,
    utf8_tail: Vec<u8>,
}

impl<R> Hashed<R> {
    fn new(inner: R) -> Self {
        Self { inner, digest: Sha256::new(), utf8_tail: Vec::new() }
    }
}

impl<R: Read> Read for Hashed<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(out)?;
        self.digest.update(&out[..n]);
        // serde's IgnoredAny skips strings without validating their UTF-8. Validate the
        // entire slab, keeping only a split code point between consecutive reads.
        let bytes = if self.utf8_tail.is_empty() {
            &out[..n]
        } else {
            self.utf8_tail.extend_from_slice(&out[..n]);
            self.utf8_tail.as_slice()
        };
        let mut tail = [0; 3];
        let mut len = 0;
        if let Err(e) = std::str::from_utf8(bytes) {
            if e.error_len().is_some() || n == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 shard"));
            }
            len = bytes.len() - e.valid_up_to();
            tail[..len].copy_from_slice(&bytes[e.valid_up_to()..]);
        }
        self.utf8_tail.clear();
        self.utf8_tail.extend_from_slice(&tail[..len]);
        Ok(n)
    }
}

// For an unusually large row, feed serde a stream ending at this LF (not at shard EOF).
struct LineTail<'a, R> {
    inner: &'a mut R,
    consumed: u64,
    ended: bool,
}

impl<R: BufRead> Read for LineTail<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.ended {
            return Ok(0);
        }
        let buf = self.inner.fill_buf()?;
        let buf = &buf[..buf.len().min(out.len())];
        let n = buf.iter().position(|&b| b == b'\n').map_or(buf.len(), |i| {
            self.ended = true;
            i + 1
        });
        out[..n].copy_from_slice(&buf[..n]);
        self.inner.consume(n);
        self.consumed += n as u64;
        Ok(n)
    }
}

fn read_row<R: BufRead>(input: &mut R, prefix: &mut Vec<u8>) -> Result<(u64, Option<Row>)> {
    prefix.clear();
    input.take(LINE_BUFFER as u64).read_until(b'\n', prefix)?;
    let n = prefix.len();
    if n < LINE_BUFFER || prefix.last() == Some(&b'\n') {
        let row = if prefix.iter().all(u8::is_ascii_whitespace) {
            None
        } else {
            Some(serde_json::from_slice(prefix)?)
        };
        return Ok((n as u64, row));
    }
    let mut tail = LineTail { inner: input, consumed: 0, ended: false };
    let stream = prefix.as_slice().chain(BufReader::new(&mut tail));
    let row = large_row(stream)?;
    Ok((n as u64 + tail.consumed, row))
}

// Bound serde's scratch allocation even on oversized/malformed rows: ignored scalar fields
// can be arbitrarily long, but object keys, the projected path and the nesting stack cannot.
struct ProjectedInput<'a, R> {
    inner: R,
    budget: &'a Cell<usize>,
    depth: usize,
    quoted: bool,
    escape: bool,
}

impl<R: Read> Read for ProjectedInput<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(out)?;
        let mut string_bytes = 0;
        for &b in &out[..n] {
            if self.quoted {
                string_bytes += 1;
                if self.escape {
                    self.escape = false;
                } else if b == b'\\' {
                    self.escape = true;
                } else if b == b'"' {
                    self.quoted = false;
                }
            } else {
                match b {
                    b'"' => self.quoted = true,
                    b'[' | b'{' => self.depth += 1,
                    b']' | b'}' => self.depth = self.depth.saturating_sub(1),
                    _ => {}
                }
                if self.depth > LINE_BUFFER {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "excessive shard nesting"));
                }
            }
        }
        if self.budget.get() != usize::MAX {
            self.budget.set(self.budget.get().checked_sub(string_bytes).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "oversized shard field name or path")
            })?);
        }
        Ok(n)
    }
}

fn large_row(stream: impl Read) -> Result<Option<Row>> {
    let budget = Cell::new(usize::MAX);
    let mut input = BufReader::new(ProjectedInput {
        inner: stream, budget: &budget, depth: 0, quoted: false, escape: false,
    });
    loop {
        let buf = input.fill_buf()?;
        if buf.is_empty() {
            return Ok(None);
        }
        if let Some(first) = buf.iter().position(|b| !matches!(b, b' ' | b'\r' | b'\t' | b'\n')) {
            input.consume(first);
            break;
        }
        let n = buf.len();
        input.consume(n);
    }
    let mut parser = serde_json::Deserializer::from_reader(input);
    let row = (&mut parser).deserialize_map(RowVisitor(Some(&budget)))?;
    budget.set(usize::MAX);
    parser.end()?;
    Ok(Some(row))
}

fn stat_key(m: &Metadata) -> [i64; 5] {
    [
        m.size() as i64,
        m.mtime() * 1_000_000_000 + m.mtime_nsec(),
        m.ctime() * 1_000_000_000 + m.ctime_nsec(),
        m.dev() as i64,
        m.ino() as i64,
    ]
}

struct Span {
    path: String,
    shard: i64,
    offset: u64,
    length: u64,
}

struct Batches {
    sender: SyncSender<Vec<Span>>,
    pending: Vec<Span>,
    bytes: usize,
}

impl Batches {
    fn push(&mut self, span: Span) -> Result<()> {
        self.bytes += span.path.len();
        self.pending.push(span);
        if self.bytes >= BATCH_BYTES || self.pending.len() >= BATCH_ROWS {
            self.flush()?;
        }
        Ok(())
    }
    fn flush(&mut self) -> Result<()> {
        if !self.pending.is_empty() {
            self.sender.send(std::mem::take(&mut self.pending)).map_err(|_| "row writer stopped")?;
            self.bytes = 0;
        }
        Ok(())
    }
}

fn scan(
    descriptor: &rusqlite::Row<'_>, wanted: &mut Statement<'_>, batches: &mut Batches,
) -> Result<u64> {
    let shard = descriptor.get(0)?;
    let path: String = descriptor.get(1)?;
    let sha: String = descriptor.get(2)?;
    let expected: [i64; 5] = [descriptor.get(3)?, descriptor.get(4)?, descriptor.get(5)?,
                    descriptor.get(6)?, descriptor.get(7)?];
    if !Path::new(&path).is_absolute() || shard < 0 {
        return Err("invalid shard descriptor".into());
    }
    let file = File::options().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || stat_key(&metadata) != expected {
        return Err("accepted artifact identity changed".into());
    }
    let mut input = BufReader::with_capacity(LINE_BUFFER, Hashed::new(file));
    let mut prefix = Vec::new();
    let mut offset = 0;
    loop {
        let (length, row) = read_row(&mut input, &mut prefix)?;
        if length == 0 {
            break;
        }
        if let Some(Row(path)) = row {
            if wanted.exists([&path])? {
                batches.push(Span { path, shard, offset, length })?;
            }
        }
        offset += length;
    }
    let hashed = input.into_inner();
    if offset != metadata.len() || stat_key(&hashed.inner.metadata()?) != expected
        || format!("{:x}", hashed.digest.finalize()) != sha
    {
        return Err("accepted artifact identity changed".into());
    }
    Ok(offset)
}

fn reader(req: &Request, lane: usize, lanes: usize, sender: SyncSender<Vec<Span>>) -> Result<(u64, u64)> {
    let descriptors = input_db(&req.shards)?;
    let wanted_db = input_db(&req.wanted)?;
    let mut wanted = wanted_db.prepare("SELECT 1 FROM wanted WHERE path=?")?;
    let mut select = descriptors.prepare(
        "SELECT shard,path,sha256,size,mtime_ns,ctime_ns,dev,ino FROM shards WHERE shard % ? = ?",
    )?;
    let mut descriptors = select.query(params![lanes, lane])?;
    let mut batches = Batches { sender, pending: Vec::new(), bytes: 0 };
    let (mut count, mut bytes) = (0, 0);
    while let Some(descriptor) = descriptors.next()? {
        bytes += scan(descriptor, &mut wanted, &mut batches)?;
        count += 1;
    }
    batches.flush()?;
    Ok((count, bytes))
}

struct Partial(PathBuf);
impl Drop for Partial {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn build(req: &Request) -> Result {
    if !req.output.is_absolute() || !req.wanted.is_absolute() || !req.shards.is_absolute()
        || req.output.parent() != req.wanted.parent() || req.output.parent() != req.shards.parent()
    {
        return Err("expected absolute bulk paths in one private scratch directory".into());
    }
    let mut name = req.output.as_os_str().to_os_string();
    name.push(".partial");
    let partial = PathBuf::from(name);
    OpenOptions::new().create_new(true).write(true).mode(0o600).open(&partial)?;
    let partial = Partial(partial);
    let mut db = Connection::open_with_flags(&partial.0, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    db.execute_batch(
        "PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA mmap_size=0; PRAGMA cache_size=-2048;
         CREATE TABLE rows (path TEXT NOT NULL, shard INTEGER NOT NULL, offset INTEGER NOT NULL, length INTEGER NOT NULL);
         CREATE INDEX rows_by_path ON rows(path,shard,offset);",
    )?;
    let tx = db.transaction()?;
    let (shards, bytes, rows) = thread::scope(|scope| -> Result<_> {
        let lanes = thread::available_parallelism().map_or(1, |n| n.get()).min(READERS);
        let (send, receive) = sync_channel(lanes);
        let mut readers = Vec::new();
        for lane in 0..lanes {
            let send = send.clone();
            readers.push(scope.spawn(move || reader(req, lane, lanes, send)));
        }
        drop(send);
        let write = (|| -> Result<u64> {
            let mut insert = tx.prepare("INSERT INTO rows VALUES(?,?,?,?)")?;
            let mut rows = 0;
            for batch in receive {
                for span in batch {
                    insert.execute(params![span.path, span.shard, span.offset, span.length])?;
                    rows += 1;
                }
            }
            Ok(rows)
        })();
        let rows = write?;
        let (mut shards, mut bytes) = (0, 0);
        for reader in readers {
            let (n, b) = reader.join().map_err(|_| "shard reader panicked")??;
            shards += n;
            bytes += b;
        }
        Ok((shards, bytes, rows))
    })?;
    tx.commit()?;
    db.close().map_err(|(_, e)| e)?;
    // Install only a complete index and never clobber another caller's file.
    fs::hard_link(&partial.0, &req.output)?;
    Ok(json!({"shards":shards,"bytes":bytes,"rows":rows}))
}

pub fn run(command: &str, request: Value) -> Result {
    if command != "jsonl-row-index" {
        return Err("unexpected row-index command".into());
    }

    build(&serde_json::from_value(request)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn oversized_row_ignores_nested_paths_and_does_not_consume_the_next_row() {
        let line = format!("{{\"node\":{{\"path\":\"wrong\",\"padding\":\"{}\"}},\"pa\\u0074h\":\"a/é\"}}\r\n",
                           "x".repeat(4 * LINE_BUFFER + 3));
        let bytes = format!("{line}\t\n{{\"path\":\"two\"}}");
        let mut input = BufReader::with_capacity(971, Hashed::new(Cursor::new(bytes.as_bytes())));
        let mut prefix = Vec::new();
        let (n, row) = read_row(&mut input, &mut prefix).unwrap();
        assert_eq!((n, row.unwrap().0.as_str()), (line.len() as u64, "a/é"));
        let (n, row) = read_row(&mut input, &mut prefix).unwrap();
        assert_eq!(n, 2);
        assert!(row.is_none());
        let (n, row) = read_row(&mut input, &mut prefix).unwrap();
        assert_eq!((n, row.unwrap().0.as_str()), (14, "two"));
        assert_eq!(read_row(&mut input, &mut prefix).unwrap().0, 0);
        assert_eq!(input.into_inner().digest.finalize(), Sha256::digest(bytes.as_bytes()));
    }

    #[test]
    fn malformed_or_ambiguous_line_cannot_be_indexed() {
        for invalid in [r#"["not an object"]"#, r#"{"x":0}"#, r#"{"path":1}"#,
                        r#"{"path":"p","unused":[true,,false]}"#, r#"{"path":"a"} {"path":"b"}"#] {
            for pad in [0, LINE_BUFFER] {
                let bytes = format!("{}{invalid}", " ".repeat(pad));
                assert!(read_row(&mut Cursor::new(bytes), &mut Vec::new()).is_err());
            }
        }
    }

    #[test]
    fn invalid_utf8_in_ignored_field_fails_but_split_code_points_do_not() {
        for (data, valid) in [
            (&b"{\"path\":\"p\",\"unused\":\"\xF0\x9F\x8C\x8D\"}\n"[..], true),
            (&b"{\"path\":\"p\",\"unused\":\"\xFF\"}\n"[..], false),
            (&b"{\"path\":\"p\",\"unused\":\"\xF0\x9F"[..], false),
        ] {
            let mut input = BufReader::with_capacity(1, Hashed::new(Cursor::new(data)));
            assert_eq!(read_row(&mut input, &mut Vec::new()).is_ok(), valid);
        }
    }

    #[test]
    fn large_ignored_text_streams_but_an_unbounded_projection_fails() {
        let large = "x".repeat(4 * LINE_BUFFER);
        for line in [
            format!("{{\"path\":\"{large}\"}}"),
            format!("{{\"{large}\":0,\"path\":\"p\"}}"),
        ] {
            let err = read_row(&mut Cursor::new(line), &mut Vec::new()).err().unwrap();
            assert!(err.to_string().contains("oversized shard field"));
        }
        let line = format!("{{\"large\":\"{large}\",\"path\":\"p\"}}");
        let (_, row) = read_row(&mut Cursor::new(line), &mut Vec::new()).unwrap();
        assert_eq!(row.unwrap().0, "p");
    }
}
