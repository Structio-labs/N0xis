// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! The licenses of what is built into this program. MIT, BSD, Apache-2.0 and the rest ask
//! for one thing of a copy in binary form: that their notice goes with it. The program
//! carries the text, so a copy of the program alone has it too.
//!
//! `scripts/licenses.py` writes it from what each library ships, and its `--check` holds
//! it to `Cargo.lock`.

use serde_json::{Value, json};

pub const TEXT: &str = include_str!("third-party-licenses.txt");

/// Each Rust library as `(name, version, license)`, from the first part of the text.
fn libraries() -> impl Iterator<Item = (&'static str, &'static str, &'static str)> {
    let part = TEXT.split_once("Rust libraries\n").map_or("", |(_, rest)| rest);
    let part = part.split_once("The Rust standard library").map_or("", |(part, _)| part);
    part.lines().filter(|l| !l.starts_with([' ', '='])).filter_map(|l| {
        let (name, rest) = l.split_once(' ')?;
        let (version, rest) = rest.split_once(" (")?;
        let (license, _) = rest.rsplit_once(") [")?;
        Some((name, version, license))
    })
}

pub fn payload(written_to: Option<&str>) -> Value {
    let rows: Vec<Value> = libraries().map(|(name, version, license)| json!({ "name": name, "version": version, "license": license })).collect();
    json!({
        "program": { "license": "PolyForm-Noncommercial-1.0.0", "url": "https://polyformproject.org/licenses/noncommercial/1.0.0" },
        "libraries": rows,
        "also": ["the Rust standard library", "the MinGW-w64 runtime, in the Windows program", "the library prototype tables"],
        "texts": { "bytes": TEXT.len(), "written_to": written_to, "how": "n0xis licenses --out <file>" },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A row says which texts further down are its own: each of them is there.
    #[test]
    fn every_library_has_the_text_it_points_at() {
        let rows: Vec<_> = libraries().collect();
        assert!(rows.len() > 50, "{} libraries read off the text", rows.len());
        assert!(rows.iter().any(|(name, _, license)| *name == "goblin" && *license == "MIT"), "{rows:?}");
        for (name, version, license) in rows {
            let row = TEXT.lines().find(|l| l.starts_with(&format!("{name} {version} ({license}) ["))).expect("the row it was read from");
            let numbers: Vec<&str> = row.rsplit_once(") ").map_or(vec![], |(_, n)| n.split(' ').collect());
            assert!(!numbers.is_empty() && numbers.iter().all(|n| TEXT.contains(&format!("\n{n} ----"))), "{row}");
        }
    }
}
