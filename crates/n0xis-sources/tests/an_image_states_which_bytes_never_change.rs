// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! **Which bytes of an image are constants, and which are the loader's.**
//!
//! The decompiler prints a constant's value in place of its address, and text in place
//! of a pointer to it, where [`StatedImage`] says the bytes can only be these. A word
//! the loader writes read as a constant prints the low half of a pointer as text, and
//! memory the program writes prints a value it no longer holds.
//!
//! The answers are the tools': the words `llvm-readobj --relocations` listed for the
//! recorded fixtures, and, for images a compiler builds here, the addresses `nm` gives
//! to objects whose source says what they are.
#![cfg(feature = "static-pe")]

use std::path::PathBuf;

use n0xis_contracts::Va;
use n0xis_sources::{ImageSource, StatedImage};

/// Every word a recording lists is the loader's, whole and in part, and is no constant;
/// and an image states where it runs exactly where its header says `ET_EXEC`.
#[test]
fn a_word_a_relocation_names_is_no_constant() {
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/itanium_vtables");
    let (mut words, mut fixed, mut constants) = (0, 0, 0);
    for entry in std::fs::read_dir(&fixtures).expect("the fixture directory") {
        let recording = entry.expect("an entry").path();
        let Some(image) = recording.to_string_lossy().strip_suffix(".readobj.txt").map(PathBuf::from) else { continue };
        let source = ImageSource::load(&image).unwrap_or_else(|e| panic!("{}: {e}", image.display()));
        for line in std::fs::read_to_string(&recording).expect("a recording").lines() {
            let mut w = line.split_whitespace();
            let (Some(at), Some(kind)) = (w.next().and_then(|a| a.strip_prefix("0x")), w.next()) else { continue };
            let (Ok(at), true) = (u64::from_str_radix(at, 16), kind.starts_with("R_")) else { continue };
            assert_eq!(source.loader_writes(Va(at), 1), Some(true), "{}: {at:#x}", image.display());
            assert_eq!(source.loader_writes(Va(at.saturating_sub(2)), 4), Some(true), "{}: up to {at:#x}", image.display());
            assert_eq!(source.constant_bytes(Va(at), 4), None, "{}: {at:#x}, a pointer", image.display());
            words += 1;
        }
        let bytes = std::fs::read(&image).expect("the image");
        let executable = bytes[16] == 2;
        assert_eq!(source.runs_where_stated(), executable, "{}: e_type {}", image.display(), bytes[16]);
        fixed += usize::from(executable);
        // A type's name lies in read-only data, and its symbol spells it.
        for line in std::fs::read_to_string(format!("{}.nm.txt", image.display())).expect("a recording").lines() {
            let mut w = line.split_whitespace();
            let (Some(at), Some(name)) = (w.next().and_then(|a| u64::from_str_radix(a, 16).ok()), w.last().and_then(|n| n.strip_prefix("_ZTS"))) else { continue };
            let text = [name.as_bytes(), b"\0"].concat();
            assert_eq!(source.constant_bytes(Va(at), text.len()), Some(text), "{}: _ZTS{name}", image.display());
            constants += 1;
        }
    }
    assert!(words > 400 && fixed > 10 && constants > 10, "the fixtures have each: {words} words, {fixed} fixed, {constants} names");
}

/// Objects of known kind, built three ways: an ELF that loads anywhere, one that does
/// not, and a PE.
#[cfg(all(feature = "oracle", target_os = "linux", target_arch = "x86_64"))]
#[test]
fn an_object_is_constant_where_its_source_and_its_image_make_it_one() {
    use std::process::Command;
    const SOURCE: &str = "
        const double half = 0.5;
        const char text[] = \"a constant text\";
        double variable = 0.25;
        const char *const names[2] = {text, text + 2};
        int main(int argc, char **argv) { variable += half; return names[argc & 1][0] + (int)variable; }
    ";
    let dir = std::env::temp_dir().join(format!("n0x-constants-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("a folder");
    std::fs::write(dir.join("a.c"), SOURCE).expect("the source");
    // Whether the loader writes the table of pointers: not in an ELF linked where it runs.
    for (cc, nm, flags, out, table_written) in [
        ("gcc", "nm", &["-fPIE", "-pie"][..], "anywhere", true),
        ("gcc", "nm", &["-fno-pie", "-no-pie"], "fixed", false),
        ("x86_64-w64-mingw32-gcc", "x86_64-w64-mingw32-nm", &["-Wl,--dynamicbase"], "a.exe", true),
    ] {
        let image = dir.join(out);
        let built = Command::new(cc).args(["-O1", "-o"]).arg(&image).arg(dir.join("a.c")).args(flags).status().expect(cc);
        assert!(built.success(), "{cc} {flags:?}");
        let listing = Command::new(nm).arg(&image).output().expect(nm);
        let at = |name: &str| {
            let text = String::from_utf8_lossy(&listing.stdout).into_owned();
            let line = text.lines().find(|l| l.split_whitespace().last() == Some(name)).unwrap_or_else(|| panic!("{out}: no {name}")).to_string();
            Va(u64::from_str_radix(line.split_whitespace().next().expect("an address"), 16).expect("hexadecimal"))
        };
        let source = ImageSource::load(&image).expect("the image");
        assert_eq!(source.runs_where_stated(), out != "anywhere", "{out}");
        assert_eq!(source.constant_bytes(at("half"), 8), Some(0.5f64.to_le_bytes().to_vec()), "{out}: a const double");
        assert_eq!(source.constant_bytes(at("text"), 16).as_deref(), Some(&b"a constant text\0"[..]), "{out}: a const array");
        assert_eq!(source.constant_bytes(at("variable"), 8), None, "{out}: the program writes it");
        assert_eq!(source.loader_writes(at("names"), 8), Some(table_written), "{out}: a table of pointers");
        assert_eq!(source.constant_bytes(at("names"), 8).is_some(), !table_written, "{out}: a table of pointers");
    }
    std::fs::remove_dir_all(&dir).expect("the folder");
}
