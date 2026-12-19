//! HSR-1 guard (AI-written, no human review): every `Output` the node returns
//! is built by the scrub-then-build methods of `src/node/outputs.rs`, never in
//! another frame of the node. An `Output` built elsewhere carries the stack
//! bytes its variant does not write into the vector buffer, which is then
//! freed unwiped (`IMPOSSIBLE.md`, entry HSR-1; the heap-scan units of
//! `conformance/tests/m2_heap_scan.rs` and
//! `conformance-pairing/tests/pairing_heap_scan.rs` show it only for some
//! frame layouts, so this guard reads the source instead).
//!
//! Outside `outputs.rs`, in the node's non-test source:
//! - `Output::` appears only in a pattern (a match arm, `if let`, `while let`,
//!   `let`, `matches!`, or an or-pattern), never where a value is built;
//! - `Vec<Output>` appears only in a return type (`->`): no internal vector of
//!   outputs is passed around or filled outside [`Outputs`].

use std::fs;
use std::path::{Path, PathBuf};

/// The node's source files, test modules cut off.
fn node_sources() -> Vec<(PathBuf, String)> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = vec![src.join("node.rs")];
    let mut dir: Vec<PathBuf> = fs::read_dir(src.join("node"))
        .expect("src/node is readable")
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
        .collect();
    dir.sort();
    files.extend(dir);
    files
        .into_iter()
        .map(|path| {
            let text = fs::read_to_string(&path).expect("a node source file");
            let body = match text.find("#[cfg(test)]\nmod tests") {
                Some(at) => text[..at].to_owned(),
                None => text,
            };
            (path, body)
        })
        .collect()
}

/// Whether the `Output::` at byte `at` of `line` is in a pattern.
fn in_pattern(line: &str, at: usize) -> bool {
    let before = line[..at].trim();
    if before.is_empty() {
        // A match arm, or a line of an or-pattern.
        return line.contains("=>") || line.trim_end().ends_with('|');
    }
    ["if let", "while let", "let", "matches!(", "|"]
        .iter()
        .any(|lead| before == *lead || before.ends_with(&format!(" {lead}")))
}

#[test]
fn every_output_is_built_by_the_scrubbing_builders() {
    let mut bypasses = Vec::new();
    for (path, body) in node_sources() {
        if path.ends_with("outputs.rs") {
            continue;
        }
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        for (n, line) in body.lines().enumerate() {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            let mut from = 0;
            while let Some(found) = line[from..].find("Output::") {
                let at = from + found;
                if !in_pattern(line, at) {
                    bypasses.push(format!("{name}:{}: {}", n + 1, code));
                }
                from = at + "Output::".len();
            }
            let params = line.split("->").next().unwrap_or(line);
            if params.contains("Vec<Output>") {
                bypasses.push(format!("{name}:{}: {}", n + 1, code));
            }
        }
    }
    assert!(
        bypasses.is_empty(),
        "outputs built or held outside src/node/outputs.rs (HSR-1):\n{}",
        bypasses.join("\n")
    );
}

/// The guard itself: it flags a value built in place and passes a pattern.
#[test]
fn the_guard_tells_a_build_from_a_pattern() {
    let built = "    outputs.push(Output::Status { peer, status });";
    assert!(!in_pattern(built, built.find("Output::").unwrap()));
    let listed = "        return alloc::vec![Output::Controller(msg)];";
    assert!(!in_pattern(listed, listed.find("Output::").unwrap()));
    let arm = "            Output::Carrier { peer, frame } => hello = Some((peer, frame)),";
    assert!(in_pattern(arm, arm.find("Output::").unwrap()));
    let test = "            if let Output::Carrier { peer, frame } = &output {";
    assert!(in_pattern(test, test.find("Output::").unwrap()));
}
