// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! **A function's rare branches, placed apart from it, in an image without names.** gcc
//! moves them away as `<name>.cold`. With that name in the symbol table the body went on
//! there; without it, as in every released program, it said
//! `// (cjmp without resolved successors)` and neither the condition nor the branch.
//!
//! `fixtures/parts_apart` holds an ELF and a PE, each with its symbol table and stripped of
//! it. The functions are exported, so a listing of the one is to read as that of the other.

use std::process::Command;

use serde_json::Value;

mod support;

/// Named, stripped, and the functions whose part begins in a frame. `before_a_frame` calls
/// from its part alone: on Linux nothing is made for that before the part, and on Windows the
/// function has made the room its callee's registers go to.
const PAIRS: [(&str, &str, &[&str]); 2] = [
    ("named.so", "stripped.so", &["in_a_loop", "once", "from_two_places"]),
    ("named.dll", "stripped.dll", &["in_a_loop", "once", "before_a_frame", "from_two_places"]),
];

fn run(image: &str, args: &[&str]) -> Value {
    let project = std::env::temp_dir().join(format!("n0xis-parts-{}-{image}-{}", std::process::id(), args.join("-")));
    std::fs::create_dir_all(project.join(".n0x")).expect("a project of its own");
    let image = format!("{}/tests/fixtures/parts_apart/{image}", env!("CARGO_MANIFEST_DIR"));
    let mut command = support::isolated(Command::new(env!("CARGO_BIN_EXE_n0xis")));
    let out = command.args(args).args(["--file", &image, "--quiet"]).current_dir(&project).output().expect("run n0xis");
    let _ = std::fs::remove_dir_all(&project);
    let answer: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("one JSON object from {args:?}: {e}"));
    assert_eq!(answer["ok"], true, "{args:?}: {answer}");
    answer
}

/// `(name, address, listed as a part)` of every function the image has.
fn functions(image: &str) -> Vec<(String, String, bool)> {
    let answer = run(image, &["function", "discover"]);
    let list = answer["data"]["functions"].as_array().expect("functions").iter();
    list.map(|f| (f["name"].as_str().expect("a name").into(), f["va"].as_str().expect("an address").into(), f["part_of_a_function"] == true)).collect()
}

fn body(image: &str, address: &str) -> String {
    let answer = run(image, &["decomp", "pseudo", "--addr", address]);
    answer["data"]["pseudo"].as_array().expect("lines").iter().map(|l| l.as_str().expect("a line")).collect::<Vec<_>>().join("\n")
}

#[test]
fn a_body_reads_the_same_without_the_names_of_its_parts() {
    for (named, stripped, framed) in PAIRS {
        let of = functions(named);
        for name in framed {
            let address = &of.iter().find(|f| f.0 == *name).unwrap_or_else(|| panic!("{name} in {of:?}")).1;
            let text = body(stripped, address);
            assert!(text.contains("note("), "the rare branch of {name} in {stripped}:\n{text}");
            assert_eq!(text, body(named, address), "{name} of {stripped}");
        }
        if framed.contains(&"before_a_frame") {
            continue;
        }
        // Its part is a function to anyone who reads the image, and the branch a call of it.
        let address = &of.iter().find(|f| f.0 == "before_a_frame").expect("listed").1;
        let text = body(stripped, address);
        assert!(text.contains("if (") && text.contains("return sub_") && !text.contains("without resolved"), "{stripped}:\n{text}");
    }
}

/// The ones that begin in a frame. One that is entered before its function has any looks like
/// a function in the list.
#[test]
fn a_part_is_listed_as_one_and_its_listing_says_so() {
    for (named, stripped, framed) in PAIRS {
        let of = functions(named);
        let at = |name: &str| of.iter().find(|f| f.0 == name).unwrap_or_else(|| panic!("{name} in {of:?}")).1.clone();
        let mut parts: Vec<String> = framed.iter().map(|name| at(&format!("{name}_cold"))).collect();
        parts.sort();
        let mut said: Vec<String> = functions(stripped).into_iter().filter(|f| f.2).map(|f| f.1).collect();
        said.sort();
        assert_eq!(said, parts, "{stripped}");
        let note = |address: &str| run(stripped, &["decomp", "pseudo", "--addr", address])["meta"]["note"].to_string();
        assert!(note(&parts[0]).contains("no function but a part of one"), "{}", note(&parts[0]));
        assert!(!note(&at("in_a_loop")).contains("a part of one"));
    }
}
