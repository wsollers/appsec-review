use super::{json, output, rows, Result};
use serde::Deserialize;
use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};
use std::io::Write;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    id: String,
    root: String,
    unit: String,
    files: BTreeSet<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Shard {
    id: String,
    scope: String,
    units: [String; 2],
    root: Option<String>,
    paths: BTreeSet<String>,
}

impl Shard {
    fn matches_unit(&self, unit: &str) -> bool {
        !unit.is_empty()
            && (self.units.iter().any(|u| u == unit)
                || self.id.contains(&format!("-{unit}-"))
                || self.id.ends_with(&format!("-{unit}")))
    }
}

type FileScopes<'a> = HashMap<&'a str, Vec<&'a str>>;

fn owner<'a>(shard: &Shard, scopes: &'a [Scope], files: &FileScopes<'a>) -> Option<&'a str> {
    if shard.paths.is_empty() {
        return scopes
            .iter()
            .filter_map(|s| {
                let rank = if !shard.scope.is_empty() && shard.scope == s.id {
                    0
                } else if shard.matches_unit(&s.unit) {
                    1
                } else if shard.root.as_ref() == Some(&s.root) {
                    2
                } else {
                    return None;
                };
                Some((rank, Reverse(s.root.chars().count()), s.id.as_str()))
            })
            .min()
            .map(|(_, _, id)| id);
    }
    let mut hits = HashMap::new();
    for path in &shard.paths {
        if let Some(matches) = files.get(path.as_str()) {
            for id in matches {
                *hits.entry(*id).or_insert(0usize) += 1;
            }
        }
    }
    if let Some((id, _)) = hits
        .into_iter()
        .min_by_key(|(id, count)| (Reverse(*count), *id))
    {
        return Some(id);
    }
    scopes
        .iter()
        .filter(|s| s.files.is_empty())
        .filter_map(|s| {
            let count = if s.root.is_empty() {
                shard.paths.len()
            } else {
                let prefix = format!("{}/", s.root);
                shard
                    .paths
                    .iter()
                    .filter(|p| **p == s.root || p.starts_with(&prefix))
                    .count()
            };
            (count > 0).then(|| {
                (
                    !shard.matches_unit(&s.unit),
                    Reverse(count),
                    Reverse(s.root.chars().count()),
                    s.id.as_str(),
                )
            })
        })
        .min()
        .map(|(_, _, _, id)| id)
}

pub(super) fn run() -> Result {
    let scopes: Vec<_> = rows::<Scope>("scopes.jsonl")?.collect::<Result<_>>()?;
    let mut files = FileScopes::new();
    for scope in &scopes {
        for path in &scope.files {
            files.entry(path).or_default().push(&scope.id);
        }
    }
    let mut out = output("owners.jsonl")?;
    let mut count = 0usize;
    for shard in rows::<Shard>("shards.jsonl")? {
        serde_json::to_writer(&mut out, &owner(&shard?, &scopes, &files))?;
        out.write_all(b"\n")?;
        count += 1;
    }
    out.flush()?;
    Ok(json!({"records":count}))
}
