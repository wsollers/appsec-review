//! File URIs are lookup keys, never paths to open. Only grant paths supplied by Python reach I/O.
use kernel_protocol::{json, Result, Value};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Grant {
    pub path: PathBuf,
    pub target_path: String,
    pub sha256: String,
    pub disposition: String,
}

pub(super) fn regular(path: &Path) -> Result<File> {
    if !path.is_absolute() || path != path.canonicalize()? || !path.symlink_metadata()?.is_file() {
        return Err("invalid kernel file grant".into());
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err("not a regular granted file".into());
    }
    Ok(file)
}

fn uri_path(uri: &str) -> Option<String> {
    let rest = uri.strip_prefix("file://")?.split(['?', '#']).next()?;
    let path = &rest[rest.find('/')?..];
    let bytes = path.as_bytes();
    let mut decoded = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(a), Some(b)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                decoded.push((a * 16 + b) as u8);
                i += 3;
                continue;
            }
        }
        decoded.push(bytes[i]);
        i += 1;
    }
    Some(String::from_utf8_lossy(&decoded).into_owned())
}

fn position(value: &Value) -> Option<(usize, usize)> {
    fn coord(v: &Value, max: usize) -> Option<usize> {
        let s = v.as_str()?;
        if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let raw = s.trim_start_matches('0');
        let n = if raw.is_empty() {
            0
        } else {
            raw.parse::<usize>().ok()?
        };
        (n < max).then_some(n)
    }
    Some((
        coord(&value["Line"], (1 << 20) - 1)?,
        coord(&value["Column"], (1 << 12) - 1)?,
    ))
}

struct Source {
    data: Vec<u8>,
    starts: Vec<usize>,
}
impl Source {
    fn read(grant: &Grant) -> Result<Self> {
        let mut data = Vec::new();
        let mut f = regular(&grant.path).map_err(|_| {
            format!(
                "clangd symbol source changed after acceptance: {}",
                grant.target_path
            )
        })?;
        f.read_to_end(&mut data)?;
        if format!("{:x}", Sha256::digest(&data)) != grant.sha256 {
            return Err(format!(
                "clangd symbol source changed after acceptance: {}",
                grant.target_path
            )
            .into());
        }
        let mut starts = vec![0];
        starts.extend(
            data.iter()
                .enumerate()
                .filter(|(_, c)| **c == b'\n')
                .map(|(i, _)| i + 1),
        );
        Ok(Self { data, starts })
    }
    fn offset(&self, (line, column): (usize, usize)) -> Option<usize> {
        let start = *self.starts.get(line)?;
        let content = match self.starts.get(line + 1) {
            Some(next) => {
                let bytes = &self.data[start..next - 1];
                bytes.strip_suffix(b"\r").unwrap_or(bytes)
            }
            None => &self.data[start..],
        };
        let text = std::str::from_utf8(content).ok()?;
        let mut units = 0;
        for (byte, c) in text.char_indices() {
            if units == column {
                return Some(start + byte);
            }
            units += c.len_utf16();
            if units > column {
                return None;
            }
        }
        (units == column).then_some(start + content.len())
    }
}

// A declaration and definition often alternate between a header and a translation unit.
// Keep those hot without retaining every source in a large accepted scope.
const CACHE_BYTES: usize = 32 * 1024 * 1024;
const CACHE_FILES: usize = 64;
struct Cached {
    source: Source,
    size: usize,
    last: u64,
}

pub(super) struct Sources {
    grants: HashMap<String, Grant>,
    snapshot: String,
    cache: HashMap<String, Cached>,
    bytes: usize,
    tick: u64,
}
pub(super) enum Resolved {
    External,
    Invalid,
    Exact {
        location: Value,
        summary: Value,
        disposition: String,
    },
}
impl Sources {
    pub fn new(grants: HashMap<String, Grant>, snapshot: String) -> Self {
        Self {
            grants,
            snapshot,
            cache: HashMap::new(),
            bytes: 0,
            tick: 0,
        }
    }
    pub fn resolve(&mut self, loc: &Value) -> Result<Resolved> {
        let uri = loc["FileURI"].as_str().unwrap_or("");
        let Some((key, grant)) = uri_path(uri).and_then(|path| self.grants.get_key_value(&path))
        else {
            return Ok(Resolved::External);
        };
        let Some(start) = position(&loc["Start"]) else {
            return Ok(Resolved::Invalid);
        };
        let Some(end) = loc.get("End").map(position).unwrap_or(Some(start)) else {
            return Ok(Resolved::Invalid);
        };
        self.tick += 1;
        if !self.cache.contains_key(key) {
            let source = Source::read(grant)?;
            let size = source.data.capacity() + source.starts.capacity() * size_of::<usize>();
            // A single large file can exceed the cache budget. Don't repeatedly rehash it
            // while resolving multiple locations within that file.
            while !self.cache.is_empty()
                && (self.bytes.saturating_add(size) > CACHE_BYTES
                    || self.cache.len() >= CACHE_FILES)
            {
                let victim = self
                    .cache
                    .iter()
                    .min_by_key(|(_, entry)| entry.last)
                    .unwrap()
                    .0
                    .clone();
                self.bytes -= self.cache.remove(&victim).unwrap().size;
            }
            self.cache.insert(
                key.clone(),
                Cached {
                    source,
                    size,
                    last: self.tick,
                },
            );
            self.bytes += size;
        }
        let cached = self.cache.get_mut(key).unwrap();
        cached.last = self.tick;
        let source = &cached.source;
        let Some((start_byte, end_byte)) = source
            .offset(start)
            .zip(source.offset(end))
            .filter(|(s, e)| e >= s)
        else {
            return Ok(Resolved::Invalid);
        };
        let (line, col, el, ec) = (start.0 + 1, start.1 + 1, end.0 + 1, end.1 + 1);
        Ok(Resolved::Exact {
            location: json!({"target_snapshot":self.snapshot,"path":grant.target_path,"file_sha256":grant.sha256,
            "start_byte":start_byte,"end_byte":end_byte,"start_line":line,"end_line":el,"start_column":col,"end_column":ec,
            "producer_location":{"uri":uri.chars().take(4096).collect::<String>(),"line":line,"column":col},
            "mapping_method":"clangd-uri-utf16-verified-bytes","confidence":1.0,"ambiguous":false}),
            summary: json!({"path":grant.target_path,"line":line,"column":col,"end_line":el,"end_column":ec}),
            disposition: grant.disposition.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn packed_positions_and_utf16_crlf() {
        let s = Source {
            data: "\u{1f600}\u{e9}\r\nX".as_bytes().to_vec(),
            starts: vec![0, 8],
        };
        assert_eq!(
            [0, 1, 2, 3, 4].map(|i| s.offset((0, i))),
            [Some(0), None, Some(4), Some(6), None]
        );
        assert_eq!(s.offset((1, 1)), Some(9));
        assert_eq!(uri_path("file:///a%20b%2fC#ignore").unwrap(), "/a b/C");
        assert!(position(&json!({"Line":"0","Column":"4095"})).is_none());
    }
}
