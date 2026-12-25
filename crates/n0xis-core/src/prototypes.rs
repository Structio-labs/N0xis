// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! What a library function takes and gives back, as public declarations of it say: a table
//! of one short line a function for each system, written by `scripts/library_prototypes.py`
//! from sources whose licences allow that (each table names its own) and checked by it
//! against the headers installed here, which are of other hands, with a second compiler.
//! Facts only: classes and widths, no names of parameters ([`crate::signatures`] has names,
//! for the few functions it lists).
//!
//! A row speaks for a function the image **imports** under that name and for no other. A
//! program has functions of its own called `index` or `send`, and those are read by their
//! bodies.

use n0xis_arch::Bits;

use crate::Ctx;

/// Of a Linux system's C library: read for the x86-64 System V convention.
static LINUX: &str = include_str!("prototypes/linux.txt");
/// Of the C runtime and the Windows API: read for the x86-64 Windows convention.
static WINDOWS: &str = include_str!("prototypes/windows.txt");
/// What a compiler calls by itself, whatever the system: the C++ runtime's `__cxa_throw`,
/// the unwinder's `_Unwind_Resume`, the stack check's report. Every name begins as only the
/// implementation's may, so one is that function wherever its code is ([`reserved`]).
static RUNTIME: &str = include_str!("prototypes/runtime.txt");

/// Which registers a value travels in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    /// An integer or a pointer.
    Integer,
    Float,
    /// A `long double`: in no register on System V, by its address on Windows.
    LongDouble,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Value {
    pub class: Class,
    pub bits: Bits,
    pub signed: bool,
}

impl Value {
    fn of(letter: u8) -> Option<Value> {
        let int = |bits, signed| Value { class: Class::Integer, bits, signed };
        Some(match letter {
            b'b' => int(8, true),
            b'B' => int(8, false),
            b'w' => int(16, true),
            b'W' => int(16, false),
            b'd' => int(32, true),
            b'D' => int(32, false),
            b'q' => int(64, true),
            b'Q' | b'p' => int(64, false),
            b'f' => Value { class: Class::Float, bits: 32, signed: true },
            b'g' => Value { class: Class::Float, bits: 64, signed: true },
            b'x' => Value { class: Class::LongDouble, bits: 80, signed: true },
            _ => return None,
        })
    }
}

/// One line of a table, such as `pQQp>Q` for `fwrite`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Prototype(&'static str);

impl Prototype {
    #[cfg(test)]
    pub(crate) fn of_line(line: &'static str) -> Prototype {
        Prototype(line)
    }

    fn halves(self) -> (&'static str, &'static str) {
        self.0.split_once('>').unwrap_or((self.0, ""))
    }

    pub(crate) fn params(self) -> impl Iterator<Item = Value> {
        self.halves().0.bytes().filter_map(Value::of)
    }

    pub(crate) fn variadic(self) -> bool {
        self.halves().0.ends_with('.')
    }

    /// `None` for `void`.
    pub(crate) fn returns(self) -> Option<Value> {
        self.halves().1.bytes().next().and_then(Value::of)
    }
}

/// The table without what it says of itself: the lines above the rows, each with a `#`,
/// name each source it was made from, its version and its licence.
fn rows(table: &'static str) -> &'static str {
    let mut rows = table;
    while rows.starts_with('#') {
        rows = rows.split_once('\n').map_or("", |(_, rest)| rest);
    }
    rows
}

/// The line of `name` in a table sorted by the bytes of its names: found by halving the
/// text itself, so nothing is built when the program starts and a command that prints no
/// call never touches it.
fn find(table: &'static str, name: &str) -> Option<Prototype> {
    let table = rows(table);
    let (mut from, mut to) = (0, table.len());
    while from < to {
        let middle = from + (to - from) / 2;
        let start = table.as_bytes()[from..middle].iter().rposition(|&b| b == b'\n').map_or(from, |i| from + i + 1);
        let end = table.as_bytes()[start..].iter().position(|&b| b == b'\n').map_or(table.len(), |i| start + i);
        let (have, line) = table[start..end].split_once('\t')?;
        match have.as_bytes().cmp(name.as_bytes()) {
            std::cmp::Ordering::Equal => return Some(Prototype(line)),
            std::cmp::Ordering::Less => from = end + 1,
            std::cmp::Ordering::Greater => to = start,
        }
    }
    None
}

/// The prototype of the import a call names `library!function`, from the table of the
/// image's own system: `signal`, `strtol` and others are declared differently by the two.
///
/// Nothing for a name without a library (a function of the image itself), the runtime's
/// aside ([`reserved`]), for another architecture or word, and for a library that says it is not the one the table is of:
/// `strerror_r` of another system's C library is another function.
pub(crate) fn imported(ctx: &Ctx, target_name: &str) -> Option<Prototype> {
    let Some((library, name)) = target_name.split_once('!') else { return reserved(ctx, target_name) };
    if ctx.arch.name() != "x86-64" {
        return None;
    }
    let of_the_system = match ctx.source.abi_name() {
        "win64" => find(WINDOWS, name),
        "sysv" if library == "extern" || is_glibc(library) => of_linux(name),
        _ => None,
    };
    of_the_system.or_else(|| find(RUNTIME, name))
}

/// The line of a name of a Linux system's C library. Its headers send `strtol` or `sscanf`
/// to `__isoc23_strtol` or `__isoc99_sscanf` when the program is built for that year of the
/// language: the same declaration under another symbol, what differs is which numerals the
/// text may hold. No table has these names, so the plain name's line is theirs; only a name
/// that is there says anything, `__isoc23_` before an unknown one is still unknown.
fn of_linux(name: &str) -> Option<Prototype> {
    let plain = ["__isoc23_", "__isoc99_"].iter().find_map(|year| name.strip_prefix(year));
    find(LINUX, plain.unwrap_or(name))
}

/// The prototype of a function of the runtime linked into the image. A name of the C
/// library says nothing there: a program may have its own `index`, and its body is read. A
/// program may have no `_Unwind_Resume` of its own, and the body of the one it has reads its
/// caller's frame, which is no argument.
fn reserved(ctx: &Ctx, name: &str) -> Option<Prototype> {
    (ctx.arch.name() == "x86-64").then(|| find(RUNTIME, name)).flatten()
}

/// `libc.so.6`, `libm.so.6` and the ones that were apart from it once.
fn is_glibc(library: &str) -> bool {
    let of = library.strip_prefix("lib").and_then(|l| l.split_once(".so."));
    of.is_some_and(|(l, _)| ["c", "m", "pthread", "dl", "rt", "resolv", "util", "anl", "mvec", "crypt"].contains(&l)) || library.starts_with("ld-linux")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every line is found by its name, so the tables are sorted as `find` reads them, and
    /// every letter of it means something.
    #[test]
    fn every_line_is_found_and_read_whole() {
        for (table, least) in [(LINUX, 1500), (WINDOWS, 10000), (RUNTIME, 40)] {
            let mut lines = 0;
            let origin = &table[..table.len() - rows(table).len()];
            assert!(origin.contains("# From ") && origin.contains("Licence") && origin.contains("Names and types only"), "{origin}");
            for l in rows(table).lines() {
                let (name, line) = l.split_once('\t').unwrap();
                let p = find(table, name).unwrap_or_else(|| panic!("{name} is not found"));
                assert_eq!(p.0, line, "{name}");
                assert_eq!(p.params().count() + usize::from(p.variadic()), line.split('>').next().unwrap().len(), "{name}");
                let ret = line.split('>').nth(1).unwrap().trim_end_matches('!');
                assert!(ret == "v" && p.returns().is_none() || ret.len() == 1 && p.returns().is_some(), "{name}: {line}");
                lines += 1;
            }
            assert!(lines > least, "{lines}");
            assert!(find(table, "").is_none() && find(table, "a function no header has").is_none() && find(table, "\u{10ffff}").is_none());
        }
    }

    #[test]
    fn a_line_says_classes_widths_and_what_comes_back() {
        let p = find(LINUX, "ldexp").unwrap();
        assert_eq!(p.params().map(|v| (v.class, v.bits)).collect::<Vec<_>>(), [(Class::Float, 64), (Class::Integer, 32)]);
        assert_eq!(p.returns().map(|v| (v.class, v.bits)), Some((Class::Float, 64)));
        assert!(find(LINUX, "printf").unwrap().variadic() && !p.variadic());
        // A `long` is not one width on the two systems.
        assert_eq!(find(LINUX, "labs").unwrap().returns().unwrap().bits, 64);
        assert_eq!(find(WINDOWS, "labs").unwrap().returns().unwrap().bits, 32);
    }
}
