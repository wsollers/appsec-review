//! General-purpose dominance over a batch of disjoint, already-lowered function CFGs.
use std::io::{BufWriter, Read, Write};
use std::path::Path;

use kernel_protocol::{json, Result};
use serde::Deserialize;

use super::{input, output};

const MAX_FUNCTIONS: usize = 256;
const MAX_BLOCKS: usize = 100_000;
const MAX_EDGES: usize = 500_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    functions: usize,
    block_limit: usize,
    edge_limit: usize,
}

fn integer(reader: &mut impl Read) -> Result<usize> {
    let mut bytes = [0; 4];
    reader.read_exact(&mut bytes)?;
    Ok(u32::from_le_bytes(bytes) as usize)
}

pub(super) fn batch(dir: &Path, req: Request) -> Result {
    if !(1..=MAX_FUNCTIONS).contains(&req.functions)
        || !(1..=MAX_BLOCKS).contains(&req.block_limit)
        || !(1..=MAX_EDGES).contains(&req.edge_limit)
    {
        return Err("invalid dominance batch limits".into());
    }
    let mut src = input(&dir.join("cfg.bin"))?;
    let mut dst = BufWriter::new(output(&dir.join("idom.bin"))?);
    let (mut blocks, mut edges) = (0, 0);
    for _ in 0..req.functions {
        let n = integer(&mut src)?;
        let m = integer(&mut src)?;
        let entry = integer(&mut src)?;
        if entry >= n || n > req.block_limit || m > req.edge_limit
            || n > MAX_BLOCKS - blocks || m > MAX_EDGES - edges
        {
            return Err("invalid dense CFG header".into());
        }
        blocks += n;
        edges += m;
        let mut successors = vec![Vec::new(); n];
        for _ in 0..m {
            let from = integer(&mut src)?;
            let to = integer(&mut src)?;
            if from >= n || to >= n {
                return Err("CFG edge outside function".into());
            }
            successors[from].push(to);
        }
        for parent in immediate(&successors, entry) {
            dst.write_all(&(parent as u32).to_le_bytes())?;
        }
    }
    if src.read(&mut [0])? != 0 {
        return Err("trailing bytes in dense CFG batch".into());
    }
    dst.flush()?;
    Ok(json!({"functions":req.functions,"blocks":blocks,"edges":edges}))
}

// Lengauer-Tarjan link/eval with iterative path compression. Node 0 in the DFS arrays means
// absent, NOT the first original block. No stack recursion or all-pairs dominance sets.
fn evaluate(v: usize, ancestor: &mut [usize], label: &mut [usize], semi: &[usize], path: &mut Vec<usize>) -> usize {
    let mut x = v;
    while ancestor[ancestor[x]] != 0 {
        path.push(x);
        x = ancestor[x];
    }
    while let Some(x) = path.pop() {
        let a = ancestor[x];
        if semi[label[a]] < semi[label[x]] {
            label[x] = label[a];
        }
        ancestor[x] = ancestor[a];
    }
    label[v]
}

fn immediate(succ: &[Vec<usize>], entry: usize) -> Vec<usize> {
    let mut number = vec![0; succ.len()];
    number[entry] = 1;
    let mut vertex = vec![0, entry];
    let mut parent = vec![0, 0];
    let mut stack = vec![(entry, 0)];
    while let Some((v, i)) = stack.last_mut() {
        let Some(&next) = succ[*v].get(*i) else { stack.pop(); continue };
        *i += 1;
        if number[next] == 0 {
            number[next] = vertex.len();
            vertex.push(next);
            parent.push(number[*v]);
            stack.push((next, 0));
        }
    }
    let len = vertex.len();
    let mut predecessors = vec![Vec::new(); len];
    for (v, &block) in vertex.iter().enumerate().skip(1) {
        for &target in &succ[block] {
            predecessors[number[target]].push(v);
        }
    }
    let mut semi: Vec<_> = (0..len).collect();
    let mut label = semi.clone();
    let mut ancestor = vec![0; len];
    let mut idom = vec![0; len];
    let mut bucket = vec![Vec::new(); len];
    let mut path = Vec::new();
    for w in (2..len).rev() {
        for &v in &predecessors[w] {
            let u = evaluate(v, &mut ancestor, &mut label, &semi, &mut path);
            semi[w] = semi[w].min(semi[u]);
        }
        bucket[semi[w]].push(w);
        ancestor[w] = parent[w];
        for v in bucket[parent[w]].drain(..) {
            let u = evaluate(v, &mut ancestor, &mut label, &semi, &mut path);
            idom[v] = if semi[u] < semi[v] { u } else { parent[w] };
        }
    }
    // The entry and each unreachable block dominate only themselves in the reference contract.
    let mut result: Vec<_> = (0..succ.len()).collect();
    for w in 2..len {
        if idom[w] != semi[w] {
            idom[w] = idom[idom[w]];
        }
        result[vertex[w]] = vertex[idom[w]];
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reachable(g: &[Vec<usize>], entry: usize, omit: usize) -> Vec<bool> {
        let mut visit = vec![false; g.len()];
        let mut todo = vec![entry];
        while let Some(x) = todo.pop() {
            if x == omit || visit[x] { continue; }
            visit[x] = true;
            todo.extend(g[x].iter().copied());
        }
        visit
    }

    // Independent definition: deleting a strict dominator makes a reachable block unreachable.
    fn check(g: &[Vec<usize>], entry: usize) {
        let parents = immediate(g, entry);
        let live = reachable(g, entry, usize::MAX);
        for candidate in 0..g.len() {
            let without = reachable(g, entry, candidate);
            for i in 0..g.len() {
                let mut current = i;
                let mut chain = Vec::new();
                loop {
                    assert!(chain.len() < g.len());
                    chain.push(current);
                    if parents[current] == current { break; }
                    current = parents[current];
                }
                assert_eq!(chain.contains(&candidate), candidate == i || (live[i] && !without[i]));
            }
        }
    }

    #[test]
    fn all_three_block_graphs_and_irreducible_graphs() {
        for mask in 0..512 {
            let mut g = vec![Vec::new(); 3];
            for (i, successors) in g.iter_mut().enumerate() {
                successors.extend((0..3).filter(|j| mask & (1 << (3 * i + j)) != 0));
            }
            for entry in 0..3 { check(&g, entry); }
        }
        let mut state = 17u32;
        for entry in 0..16 {
            let mut g = vec![Vec::new(); 16];
            for s in &mut g {
                for j in 0..16 {
                    state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                    if state >> 29 == 0 { s.push(j); }
                }
            }
            check(&g, entry);
        }
    }

    #[test]
    fn deep_cycle_has_linear_output_without_recursion() {
        let n = 20_000;
        let mut g: Vec<_> = (0..n).map(|i| vec![(i + 1) % n]).collect();
        g[n - 1].push(n - 1);
        let idom = immediate(&g, 0);
        assert_eq!(idom[0], 0);
        for i in 1..n { assert_eq!(idom[i], i - 1); }
    }
}
