use std::{env, fs, path::PathBuf};

use super::*;

struct Scratch(PathBuf);
impl Scratch {
    fn new(name: &str) -> Self {
        let root = env::var_os("CARGO_TARGET_DIR").map(PathBuf::from).unwrap_or_else(||
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../build/rust/target"));
        fs::create_dir_all(&root).unwrap();
        for seq in 0u64.. {
            let p = root.join(format!("test-{name}-{}-{seq}", std::process::id()));
            match fs::create_dir(&p) {
                Ok(()) => return Self(p),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("cannot create private test scratch: {e}"),
            }
        }
        unreachable!()
    }
}
impl Drop for Scratch { fn drop(&mut self) { fs::remove_dir_all(&self.0).unwrap(); } }

#[test]
fn exact_identity_and_local_anchor_selection_are_independent_of_input_order() {
    let scratch = Scratch::new("anchors");
    let dir = &scratch.0;
    let nodes = [
        (vec![10, 1], "na\u{1}me", Some("name"), true),
        (vec![10, 2], "id", Some("function"), true),
        (vec![], "fn", None, true), (vec![10], "call", None, true),
        (vec![3, 10], "id", None, true), (vec![3, 2], "id", None, true),
        (vec![3], "assignment", None, true), (vec![11], "call", None, true),
        (vec![11, 0], "(", None, false), (vec![11, 1], "id", None, true),
        (vec![20], "fn", None, true),
    ];
    let mut body = Vec::new();
    for (ord, typ, field, named) in &nodes {
        serde_json::to_writer(&mut body, &json!({"ordinal_path":ord,"type":typ,"field":field,
            "named":named,"start_byte":2,"end_byte":7})).unwrap();
        body.push(b'\n');
    }
    fs::write(dir.join("nodes.jsonl"), body).unwrap();
    let req = json!({"operation":"nodes","rows":nodes.len(),"max_line_bytes":256,
        "target_snapshot":"snap\t\u{03b1}","scope_id":"s","path":"src/\u{1f600}.\u{e9}",
        "grammar_sha256":"G","file_sha256":"F","function_types":["fn"],"call_types":["call"],
        "assignment_types":["assignment"],"identifier_types":["id"],
        "call_fields":["function","name"],"lhs_fields":["left","name"]});
    assert_eq!(execute(dir, serde_json::from_value(req).unwrap()).unwrap(), json!({"rows":11}));
    let text = fs::read_to_string(dir.join("facts.jsonl")).unwrap();
    let facts: Vec<Value> = text.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
    let at = |i: usize| facts.iter().find(|row| row[0] == i).unwrap();
    assert_eq!(at(0)[1], "asr:ast_node:274be7ee8e94985271753e4057777d7fef9218d9ffa4ef3f1f6ecfbca775ec32");
    assert_eq!(at(3)[3], 1); // 'function' wins over an earlier 'name'.
    assert_eq!(at(6)[3], 5); // Fallback is ordinal order, not lexicographic text or input order.
    assert_eq!(at(7)[3], 9); // Calls prefer a named child to punctuation.
    assert_eq!(facts.iter().filter(|row| row[2] == true).map(|row| row[0].as_u64().unwrap()).collect::<Vec<_>>(), vec![2,10]);
}

#[test]
fn multipass_sort_preserves_duplicate_and_escaped_bytes() {
    let scratch = Scratch::new("sort");
    let dir = &scratch.0;
    let mut lines: Vec<_> = (0..131).rev().map(|i| format!("{{\"n\":{},\"s\":\"\\u00e9\"}}\n", i % 30)).collect();
    fs::write(dir.join("unsorted.jsonl"), lines.concat()).unwrap();
    sort::sorted(dir, lines.len(), 64, 1).unwrap();
    lines.sort();
    assert_eq!(fs::read(dir.join("sorted.jsonl")).unwrap(), lines.concat().as_bytes());
}

#[test]
fn malformed_staged_rows_are_not_published() {
    let scratch = Scratch::new("reject");
    let dir = &scratch.0;
    fs::write(dir.join("unsorted.jsonl"), b"{}\n{\"x\":1}").unwrap();
    assert!(sort::sorted(dir, 2, 32, 1).is_err());
    assert!(!dir.join("sorted.jsonl").exists());
    fs::write(dir.join("unsorted.jsonl"), b"{\"x\":1}\n").unwrap();
    assert!(sort::sorted(dir, 1, 3, 10).is_err());
    assert!(sort::sorted(dir, 0, 32, 10).is_err());
    assert!(sort::sorted(dir, 2, 32, 10).is_err());
}

#[test]
fn bad_cfg_frame_fails_before_success() {
    for (name, words) in [
        ("entry", vec![3, 0, 3]), ("blocks", vec![4, 0, 0]), ("edges", vec![3, 4, 0]),
        ("cross", vec![3, 1, 0, 1, 3]), ("short", vec![3, 1, 0, 1]),
        ("trailing", vec![3, 0, 0, 1]),
    ] {
        let scratch = Scratch::new(name);
        fs::write(scratch.0.join("cfg.bin"), words.into_iter().flat_map(u32::to_le_bytes).collect::<Vec<_>>()).unwrap();
        let request = json!({"operation":"dominance","functions":1,"block_limit":3,"edge_limit":3});
        assert!(execute(&scratch.0, serde_json::from_value(request).unwrap()).is_err());
    }
}
