//! Evaluates `aether-ir` subscription import across a local private corpus directory.
//! Invoked by `scripts/corpus_report.sh` for M1 `[H]` verification.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use aether_ir::parse_subscription;

fn main() {
    let Some(dir_arg) = std::env::args().nth(1) else {
        eprintln!("usage: corpus_check <corpus_dir>");
        std::process::exit(2);
    };

    let dir = PathBuf::from(&dir_arg);
    if !dir.is_dir() {
        eprintln!("ERROR: corpus directory does not exist: {}", dir.display());
        std::process::exit(2);
    }

    let expected_map = load_expected_counts(&dir);
    let mut files = Vec::new();
    collect_files(&dir, &mut files);
    files.sort();

    let mut total_imported: u64 = 0;
    let mut total_expected: u64 = 0;
    let mut total_warnings: u64 = 0;
    let mut parse_failures: u64 = 0;

    for path in &files {
        let rel = path
            .strip_prefix(&dir)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");

        let raw = match std::fs::read_to_string(path) {
            Ok(s) => s,
            Err(err) => {
                eprintln!("SKIP {rel}: read error ({err})");
                continue;
            }
        };

        let exp = expected_map.get(&rel).copied();
        if let Some(e) = exp {
            total_expected = total_expected.saturating_add(e);
        }

        match parse_subscription(&raw) {
            Ok(outcome) => {
                let n = outcome.profile.nodes.len() as u64;
                let w = outcome.warnings.len() as u64;
                total_imported = total_imported.saturating_add(n);
                total_warnings = total_warnings.saturating_add(w);
                println!(
                    "OK   {rel} | format={:?} nodes={n} groups={} rules={} warnings={w}",
                    outcome.detected_format,
                    outcome.profile.groups.len(),
                    outcome.profile.rules.len()
                );
            }
            Err(err) => {
                parse_failures = parse_failures.saturating_add(1);
                println!("FAIL {rel} | error={err}");
            }
        }
    }

    println!("---");
    println!(
        "SUMMARY: files={} imported_nodes={total_imported} expected_nodes={total_expected} warnings={total_warnings} parse_failures={parse_failures}",
        files.len()
    );
    if total_expected > 0 {
        let ratio = (total_imported as f64) / (total_expected as f64);
        println!("RATIO: {ratio:.4}");
    }
}

fn load_expected_counts(dir: &Path) -> BTreeMap<String, u64> {
    let mut map = BTreeMap::new();
    let manifest = dir.join("manifest.json");
    let Ok(text) = std::fs::read_to_string(manifest) else {
        return map;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) else {
        return map;
    };
    if let Some(cases) = val.get("cases").and_then(serde_json::Value::as_array) {
        for c in cases {
            if let (Some(file), Some(nodes)) = (
                c.get("file").and_then(serde_json::Value::as_str),
                c.get("expect")
                    .and_then(|e| e.get("nodes"))
                    .and_then(serde_json::Value::as_u64),
            ) {
                map.insert(file.to_string(), nodes);
            }
        }
    }
    map
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.')
            || name == "manifest.json"
            || name.eq_ignore_ascii_case("README.md")
        {
            continue;
        }
        if path.is_dir() {
            collect_files(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}
