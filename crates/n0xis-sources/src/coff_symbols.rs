// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! The COFF symbol table of a linked PE: the names a linker leaves in an image
//! it was not asked to strip.
//!
//! The format is that of an object file (the PE/COFF specification, "COFF
//! Symbol Table"): records of 18 bytes, some of them auxiliary to the one
//! before, and right after them the string table with the names longer than
//! eight bytes. Every length is checked against the file before anything is read
//! by it, and a record that cannot be read is counted and said.
//!
//! No record states how long a thing is. A function's auxiliary record has a
//! field for it, and the linkers leave it zero.

use std::collections::BTreeMap;

use n0xis_contracts::Va;

use crate::image::{Extent, ImageSymbol, SymbolKind, SymbolTable, Unread};
use crate::static_pe::SectionRange;

/// The bytes of one record.
const RECORD: usize = 18;

// Storage classes (`IMAGE_SYM_CLASS_*`).
const EXTERNAL: u8 = 2;
const STATIC: u8 = 3;
const LABEL: u8 = 6;
/// `BLOCK`, `FUNCTION` (the `.bf`, `.lf` and `.ef` records), `FILE`, `SECTION`
/// and `END_OF_FUNCTION`: they say something of the records around them.
const NAMES_NO_ADDRESS: [u8; 5] = [100, 101, 103, 104, 0xff];

/// The names GNU ld's script for a PE gives to where a part of the image begins
/// and ends. Each is stored as an external symbol of a section, as a variable
/// is, and names a place and no object: `__bss_start__` is the address of
/// whatever variable `.bss` begins with, `___crt_xc_end__` of whatever follows
/// the list it ends. Spelled alike for i386 and x86-64.
///
/// `__CTOR_LIST__` and `__DTOR_LIST__` are not among them: the script gives
/// those names to lists it writes itself.
const PLACES: [&str; 28] = [
    "__data_start__",
    "__data_end__",
    "__bss_start__",
    "__bss_end__",
    "___tls_start__",
    "___tls_end__",
    "__IAT_start__",
    "__IAT_end__",
    "__DELAY_IMPORT_DIRECTORY_start__",
    "__DELAY_IMPORT_DIRECTORY_end__",
    "__rt_psrelocs_start",
    "__rt_psrelocs_end",
    "__RUNTIME_PSEUDO_RELOC_LIST__",
    "___RUNTIME_PSEUDO_RELOC_LIST__",
    "__RUNTIME_PSEUDO_RELOC_LIST_END__",
    "___RUNTIME_PSEUDO_RELOC_LIST_END__",
    "___crt_xc_start__",
    "___crt_xc_end__",
    "___crt_xi_start__",
    "___crt_xi_end__",
    "___crt_xl_start__",
    "___crt_xp_start__",
    "___crt_xp_end__",
    "___crt_xt_start__",
    "___crt_xt_end__",
    "___crt_xd_start__",
    "___crt_xd_end__",
    "__end__",
];

/// What the table names.
#[derive(Debug, Default)]
pub(crate) struct CoffSymbols {
    /// The functions and the data objects, in address order. Of several names
    /// at one address the first is the one to call it by: see [`read`].
    pub symbols: Vec<ImageSymbol>,
    /// The table, or the records of it, that could not be read.
    pub damaged: Option<Unread>,
    /// Records that name an address and state neither a function nor data.
    pub of_no_kind: Option<Unread>,
}

/// Read the table of `count` records at file offset `at`. `sections` are the
/// image's own, in the order of its section table: a record numbers them from 1.
///
/// Of several names at one address the first is chosen by the names alone, as
/// the order of the records is the linker's: an external name before a static
/// one, then the shortest (`fpreset` before `_fpreset`), then the first in byte
/// order.
pub(crate) fn read(file: &[u8], at: u32, count: u32, sections: &[SectionRange]) -> CoffSymbols {
    let (records, strings) = match tables(file, at, count) {
        Ok(tables) => tables,
        Err(why) => return CoffSymbols { damaged: Some(Unread { part: "the COFF symbol table".into(), why }), ..Default::default() },
    };
    let mut names = Names { strings, left: file.len() };
    let mut found: Vec<(bool, ImageSymbol)> = Vec::new();
    let mut of_no_kind: BTreeMap<String, usize> = BTreeMap::new();
    let mut damaged: Option<(usize, String)> = None;
    let mut index = 0;
    while let Some(record) = records.get(index) {
        let (auxiliary, follow) = (usize::from(record[17]), records.len() - index - 1);
        let named = if auxiliary > follow {
            Err(format!("it states {auxiliary} auxiliary records, and {follow} records follow it"))
        } else {
            named_by(record, &mut names, sections)
        };
        match named {
            Ok(Named::Nothing) => {}
            Ok(Named::OfNoKind(what)) => *of_no_kind.entry(what).or_default() += 1,
            Ok(Named::Thing(symbol)) => found.push((record[16] != EXTERNAL, symbol)),
            Err(why) => damaged.get_or_insert_with(|| (0, format!("record {index}: {why}"))).0 += 1,
        }
        index += 1 + auxiliary;
    }
    found.sort_by(|(is_static, a), (other_is_static, b)| {
        (a.va, is_static, a.name.len(), &a.name).cmp(&(b.va, other_is_static, b.name.len(), &b.name))
    });
    CoffSymbols {
        symbols: found.into_iter().map(|(_, symbol)| symbol).collect(),
        damaged: damaged.map(|(n, first)| Unread {
            part: "records of the COFF symbol table".into(),
            why: format!("{n} of its {count} records could not be read, the first of them {first}"),
        }),
        of_no_kind: (!of_no_kind.is_empty()).then(|| {
            let counts: Vec<String> = of_no_kind.iter().map(|(what, n)| format!("{n} {what}")).collect();
            Unread {
                part: "COFF symbols that state neither a function nor data".into(),
                why: format!("{} defined and named, and only functions, and symbols of sections that hold no code, are read", counts.join(", ")),
            }
        }),
    }
}

/// The records and the string table, where both lie whole in the file.
fn tables(file: &[u8], at: u32, count: u32) -> Result<(&[[u8; RECORD]], &[u8]), String> {
    let stated = format!("the header states {count} entries at file offset {at:#x}");
    if at == 0 {
        return Err(format!("{stated}, where the file's own header lies"));
    }
    let past = |what: &str| format!("{stated}, and {what} past the end of the file, which is {} bytes", file.len());
    // At most 2^32 * 19, so nothing wraps.
    let end = u64::from(at) + u64::from(count) * RECORD as u64;
    let end = usize::try_from(end).ok().filter(|&end| end <= file.len()).ok_or_else(|| past("they reach"))?;
    let records = file[at as usize..end].as_chunks::<RECORD>().0;
    let strings = &file[end..];
    let size = strings.first_chunk().ok_or_else(|| past("the string table after them would lie"))?;
    // The size counts its own four bytes; a table with no strings is written
    // with 4 there, and by some tools with 0.
    let size = u32::from_le_bytes(*size).max(4) as usize;
    let strings = strings.get(..size).ok_or_else(|| past(&format!("the {size} bytes of the string table after them reach")))?;
    Ok((records, strings))
}

/// What one record names.
enum Named {
    Thing(ImageSymbol),
    /// An address, and whether it is a function or data is not stated.
    OfNoKind(String),
    /// No address: an undefined or an absolute symbol, a file, a section, the
    /// end of one.
    Nothing,
}

fn named_by(record: &[u8; RECORD], names: &mut Names, sections: &[SectionRange]) -> Result<Named, String> {
    let u16_at = |at: usize| u16::from_le_bytes([record[at], record[at + 1]]);
    let value = u32::from_le_bytes([record[8], record[9], record[10], record[11]]);
    let (number, class, auxiliary) = (u16_at(12), record[16], record[17]);
    // The derived type, in the second four bits: 2 is a function. The two bits
    // above it are a second derivation (a function returning a pointer).
    let is_function = (u16_at(14) >> 4) & 3 == 2;
    // Undefined (0), absolute (-1) and debugging (-2) symbols are of no section.
    if matches!(number, 0 | 0xffff | 0xfffe) || NAMES_NO_ADDRESS.contains(&class) {
        return Ok(Named::Nothing);
    }
    let Some(section) = sections.get(usize::from(number) - 1) else {
        return Err(format!("it is of section {number}, and the image has {}", sections.len()));
    };
    let va = section.va_start.saturating_add(u64::from(value));
    let inside = va < section.va_end;
    let kind = match class {
        EXTERNAL | STATIC if is_function => {
            if !(inside && section.executable) {
                return Err(format!("it is a function at {va:#x}, which its section does not hold as code"));
            }
            SymbolKind::Function
        }
        EXTERNAL | STATIC => SymbolKind::Object,
        _ if !inside => return Ok(Named::Nothing),
        LABEL => return Ok(Named::OfNoKind("labels".into())),
        other => return Ok(Named::OfNoKind(format!("of storage class {other}"))),
    };
    let name = names.of(record)?;
    if kind == SymbolKind::Object {
        // The name of a section, given to what an object file put into it: a
        // static symbol with a section's auxiliary record. An image has many per
        // section, at any value, and many without the record, which are known by
        // the dot a section's name begins with.
        let is_section = class == STATIC && (auxiliary > 0 || name.starts_with('.'));
        // One at the end of its section names where the section ends, and the
        // address is the next thing's.
        if is_section || !inside || PLACES.contains(&name) {
            return Ok(Named::Nothing);
        }
        if section.executable {
            return Ok(Named::OfNoKind("of no stated type in code".into()));
        }
    }
    Ok(Named::Thing(ImageSymbol { va: Va(va), name: name.to_string(), kind, extent: Extent::Unknown, table: SymbolTable::Coff }))
}

/// The names of the records.
struct Names<'a> {
    /// The string table, its size included: a name's offset counts from there.
    strings: &'a [u8],
    /// How many more bytes of names are read. Every record of a damaged table
    /// can name one long string, so together they get no more than the file has.
    left: usize,
}

impl<'a> Names<'a> {
    /// The name of `record`: its first eight bytes, or, where the first four are
    /// zero, the string at the offset the next four hold.
    fn of<'r>(&mut self, record: &'r [u8; RECORD]) -> Result<&'r str, String>
    where
        'a: 'r,
    {
        let field: &'r [u8] = &record[..8];
        let name = if field[..4] == [0; 4] {
            let at = u32::from_le_bytes([field[4], field[5], field[6], field[7]]);
            let size = self.strings.len();
            let outside = || format!("its name is at offset {at:#x} of the string table, which is {size:#x} bytes");
            let from = self.strings.get(at as usize..).filter(|from| at >= 4 && !from.is_empty()).ok_or_else(outside)?;
            let read = &from[..from.len().min(self.left)];
            let end = read.iter().position(|&b| b == 0);
            self.left -= end.unwrap_or(read.len());
            &from[..end.ok_or_else(|| match read.len() < from.len() {
                true => "the names of the records before it are as long as the file".to_string(),
                false => format!("its name, at offset {at:#x} of the string table, does not end in it"),
            })?]
        } else {
            &field[..field.iter().position(|&b| b == 0).unwrap_or(8)]
        };
        match std::str::from_utf8(name) {
            Ok("") => Err("its name is empty".into()),
            Ok(name) => Ok(name),
            Err(_) => Err("its name is not UTF-8".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODE: u16 = 1;
    const DATA: u16 = 2;
    const UNDEFINED: u16 = 0;
    const ABSOLUTE: u16 = 0xffff;
    const DEBUG: u16 = 0xfffe;
    /// The type `gas` and the linkers write for `.type 32`.
    const FUNCTION: u16 = 0x20;

    /// `.text` at 0x1000..0x1100 and `.data` at 0x2000..0x2080.
    fn sections() -> Vec<SectionRange> {
        vec![SectionRange::of("t", 0x1000, 0x1100, true), SectionRange::of("d", 0x2000, 0x2080, false)]
    }

    /// One record: a name, a value, a section, a type, a class, and how many
    /// auxiliary records it states.
    type Record<'a> = (&'a str, u32, u16, u16, u8, u8);

    /// A file of 16 other bytes, the records with their auxiliary ones (filled
    /// with 0x41, which read as records would name something), and the strings.
    fn file(records: &[Record]) -> (Vec<u8>, u32) {
        let (mut table, mut strings, mut count) = (vec![0xcc; 16], vec![0; 4], 0);
        for &(name, value, section, of_type, class, auxiliary) in records {
            let mut field = [0u8; 8];
            if name.len() <= 8 {
                field[..name.len()].copy_from_slice(name.as_bytes());
            } else {
                field[4..].copy_from_slice(&(strings.len() as u32).to_le_bytes());
                strings.extend_from_slice(name.as_bytes());
                strings.push(0);
            }
            table.extend_from_slice(&field);
            table.extend_from_slice(&value.to_le_bytes());
            table.extend_from_slice(&section.to_le_bytes());
            table.extend_from_slice(&of_type.to_le_bytes());
            table.extend_from_slice(&[class, auxiliary]);
            table.extend(std::iter::repeat_n(0x41, RECORD * usize::from(auxiliary)));
            count += 1 + u32::from(auxiliary);
        }
        let size = strings.len() as u32;
        strings[..4].copy_from_slice(&size.to_le_bytes());
        table.extend_from_slice(&strings);
        (table, count)
    }

    fn read_records(records: &[Record]) -> CoffSymbols {
        let (file, count) = file(records);
        read(&file, 16, count, &sections())
    }

    fn names(read: &CoffSymbols) -> Vec<(u64, &str, SymbolKind)> {
        read.symbols.iter().map(|s| (s.va.0, s.name.as_str(), s.kind)).collect()
    }

    fn why(part: &Option<Unread>) -> &str {
        part.as_ref().map_or("", |u| &u.why)
    }

    /// A function is what the type says, external or static, with and without an
    /// auxiliary record; an untyped symbol outside code is data.
    #[test]
    fn functions_and_data_are_named_at_their_addresses() {
        let read = read_records(&[
            ("a_function_with_a_long_name", 0x10, CODE, FUNCTION, EXTERNAL, 1),
            ("inner", 0x20, CODE, FUNCTION, STATIC, 0),
            ("eightchr", 0x30, CODE, FUNCTION, EXTERNAL, 0),
            ("counter", 0x8, DATA, 0, EXTERNAL, 0),
            ("hidden.0", 0xc, DATA, 0, STATIC, 0),
        ]);
        assert_eq!(
            names(&read),
            [
                (0x1010, "a_function_with_a_long_name", SymbolKind::Function),
                (0x1020, "inner", SymbolKind::Function),
                (0x1030, "eightchr", SymbolKind::Function),
                (0x2008, "counter", SymbolKind::Object),
                (0x200c, "hidden.0", SymbolKind::Object),
            ]
        );
        assert!(read.symbols.iter().all(|s| s.extent == Extent::Unknown && s.table == SymbolTable::Coff));
        assert!(read.damaged.is_none() && read.of_no_kind.is_none(), "{read:?}");
    }

    /// What names no address names nothing, and is not said to be unread.
    #[test]
    fn a_symbol_of_no_address_names_nothing() {
        let read = read_records(&[
            (".file", 0, DEBUG, 0, 103, 1),
            ("imported", 0, UNDEFINED, FUNCTION, EXTERNAL, 0),
            ("weak", 0, UNDEFINED, 0, 105, 1),
            ("__image_base__", 0x1000, ABSOLUTE, 0, EXTERNAL, 0),
            (".text", 0, CODE, 0, STATIC, 1),
            (".text$mn", 0x40, CODE, 0, STATIC, 0),
            (".idata$5", 0x10, DATA, 0, STATIC, 0),
            ("section", 0x10, DATA, 0, STATIC, 1),
            (".bf", 0x10, CODE, 0, 101, 1),
        ]);
        assert!(read.symbols.is_empty() && read.damaged.is_none() && read.of_no_kind.is_none(), "{read:?}");
    }

    /// The end of one thing is not the name of the next.
    #[test]
    fn a_place_is_not_an_object() {
        let read = read_records(&[
            ("__bss_start__", 0x10, DATA, 0, EXTERNAL, 0),
            ("___crt_xc_end__", 0x20, DATA, 0, EXTERNAL, 0),
            ("__end__", 0, CODE, 0, EXTERNAL, 0),
            ("first", 0x10, DATA, 0, STATIC, 0),
            ("__CTOR_LIST__", 0x30, DATA, 0, EXTERNAL, 0),
            ("___CTOR_LIST__", 0x30, DATA, 0, EXTERNAL, 0),
            ("past_the_data", 0x80, DATA, 0, EXTERNAL, 0),
            ("etext", 0x100, CODE, 0, EXTERNAL, 0),
            ("below", 0xffff_f000, CODE, 0, EXTERNAL, 0),
        ]);
        assert_eq!(
            names(&read),
            [
                (0x2010, "first", SymbolKind::Object),
                (0x2030, "__CTOR_LIST__", SymbolKind::Object),
                (0x2030, "___CTOR_LIST__", SymbolKind::Object),
            ]
        );
        assert!(read.damaged.is_none() && read.of_no_kind.is_none(), "{read:?}");
    }

    /// In code a symbol of no type may be a function an assembler was not told
    /// of, or a label in one. Which is not known, so it is counted.
    #[test]
    fn a_symbol_of_no_type_in_code_is_said_to_be_unread() {
        let read = read_records(&[
            ("either", 0x10, CODE, 0, EXTERNAL, 0),
            ("or", 0x20, CODE, 0, STATIC, 0),
            ("label", 0x30, CODE, 0, LABEL, 0),
            ("other", 0x40, CODE, 0, 7, 0),
        ]);
        assert!(read.symbols.is_empty() && read.damaged.is_none(), "{read:?}");
        let why = why(&read.of_no_kind);
        assert!(why.starts_with("1 labels, 2 of no stated type in code, 1 of storage class 7 defined and named"), "{why}");
    }

    /// Of several names at one address the same one is first however the linker
    /// ordered them.
    #[test]
    fn the_first_name_does_not_depend_on_the_order_of_the_records() {
        let mut records: Vec<Record> = vec![
            ("a", 0x10, CODE, FUNCTION, STATIC, 0),
            ("_twice", 0x10, CODE, FUNCTION, EXTERNAL, 0),
            ("twice", 0x10, CODE, FUNCTION, EXTERNAL, 1),
            ("thrice", 0x10, CODE, FUNCTION, EXTERNAL, 0),
        ];
        for _ in 0..records.len() {
            records.rotate_left(1);
            let read = read_records(&records);
            assert_eq!(read.symbols.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["twice", "_twice", "thrice", "a"], "{records:?}");
        }
    }

    /// A record that cannot be read is counted, the first with its reason, and
    /// the others are served.
    #[test]
    fn a_damaged_record_is_said_and_the_rest_is_read() {
        let good: Record = ("good", 0x10, CODE, FUNCTION, EXTERNAL, 0);
        for (bad, says) in [
            (("far", 0x20, 9, FUNCTION, EXTERNAL, 0), "section 9, and the image has 2"),
            (("outside", 0x100, CODE, FUNCTION, EXTERNAL, 0), "a function at 0x1100"),
            (("beyond", u32::MAX, CODE, FUNCTION, EXTERNAL, 0), "a function at 0x100000fff"),
            (("in_data", 0x10, DATA, FUNCTION, EXTERNAL, 0), "a function at 0x2010"),
            (("", 0x20, CODE, FUNCTION, EXTERNAL, 0), "offset 0x0 of the string table"),
        ] {
            let read = read_records(&[bad, good]);
            assert_eq!(names(&read), [(0x1010, "good", SymbolKind::Function)], "{bad:?}");
            let why = why(&read.damaged);
            assert!(why.starts_with("1 of its 2 records could not be read, the first of them record 0") && why.contains(says), "{why}");
        }
    }

    /// The offset of a long name against the string table's own ends.
    #[test]
    fn a_name_outside_the_string_table_is_no_name() {
        let (whole, count) = file(&[("a_long_name", 0x10, CODE, FUNCTION, EXTERNAL, 0)]);
        // The string table: its size, 4 + 12, then the name and its NUL.
        let with_offset = |at: u32| {
            let mut file = whole.clone();
            file[16 + 4..16 + 8].copy_from_slice(&at.to_le_bytes());
            read(&file, 16, count, &sections())
        };
        assert_eq!(names(&with_offset(4)), [(0x1010, "a_long_name", SymbolKind::Function)]);
        assert_eq!(names(&with_offset(6)), [(0x1010, "long_name", SymbolKind::Function)]);
        for (at, says) in [(0, "offset 0x0"), (3, "offset 0x3"), (15, "is empty"), (16, "offset 0x10"), (u32::MAX, "offset 0xffffffff")] {
            let read = with_offset(at);
            assert!(read.symbols.is_empty() && why(&read.damaged).contains(says), "{at:#x}: {read:?}");
        }
        let mut open = whole.clone();
        *open.last_mut().unwrap() = b'!';
        let read = read(&open, 16, count, &sections());
        assert!(read.symbols.is_empty() && why(&read.damaged).contains("does not end in it"), "{read:?}");
    }

    /// Every record of a damaged table can name one long string. Together they
    /// are given no more bytes than the file has.
    #[test]
    fn names_together_are_no_longer_than_the_file() {
        let name = "n".repeat(4096);
        let (mut file, _) = file(&[(&name, 0x10, CODE, FUNCTION, EXTERNAL, 0)]);
        let record: Vec<u8> = file[16..16 + RECORD].to_vec();
        for _ in 1..200 {
            file.splice(16..16, record.iter().copied());
        }
        let read = read(&file, 16, 200, &sections());
        let bytes: usize = read.symbols.iter().map(|s| s.name.len()).sum();
        assert!(bytes > 0 && bytes <= file.len(), "{bytes} bytes of names from a file of {}", file.len());
        assert!(why(&read.damaged).contains("as long as the file"), "{:?}", read.damaged);
    }

    /// A count of auxiliary records past the end of the table takes no byte of
    /// the string table for a record.
    #[test]
    fn auxiliary_records_past_the_end_are_said() {
        let (file, count) = file(&[("good", 0x10, CODE, FUNCTION, EXTERNAL, 0), ("cut", 0x20, CODE, FUNCTION, EXTERNAL, 3)]);
        for count in count - 3..count {
            let mut file = file.clone();
            // The string table follows the records the header counts.
            let end = 16 + RECORD * count as usize;
            file.splice(end.., 4u32.to_le_bytes());
            let read = read(&file, 16, count, &sections());
            assert_eq!(names(&read), [(0x1010, "good", SymbolKind::Function)]);
            let says = format!("record 1: it states 3 auxiliary records, and {} records follow it", count - 2);
            assert!(why(&read.damaged).ends_with(&says), "{:?}", read.damaged);
        }
    }

    /// A table is read where the records and the strings lie whole in the file,
    /// and nowhere else: the file cut at every byte, and a count, an offset and a
    /// size of strings that reach past it.
    #[test]
    fn a_table_that_is_not_whole_in_the_file_is_not_read() {
        let records = [("a_function_with_a_long_name", 0x10, CODE, FUNCTION, EXTERNAL, 1), ("short", 0x20, CODE, FUNCTION, STATIC, 0)];
        let (whole, count) = file(&records);
        assert_eq!(read(&whole, 16, count, &sections()).symbols.len(), 2);
        let refused = |file: &[u8], at: u32, count: u32| {
            let read = read(file, at, count, &sections());
            assert!(read.symbols.is_empty() && read.of_no_kind.is_none(), "{at:#x} {count}: {read:?}");
            let damaged = read.damaged.expect("said");
            assert_eq!(damaged.part, "the COFF symbol table");
            assert!(damaged.why.starts_with(&format!("the header states {count} entries at file offset {at:#x}")), "{damaged:?}");
        };
        for len in 0..whole.len() {
            refused(&whole[..len], 16, count);
        }
        refused(&whole, 0, count);
        refused(&whole, whole.len() as u32, 1);
        refused(&whole, u32::MAX, u32::MAX);
        refused(&whole, 16, u32::MAX);
        refused(&whole, 16, 0x1000_0000);
        let mut long = whole.clone();
        let strings = 16 + RECORD * count as usize;
        long[strings..strings + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        refused(&long, 16, count);
    }

    /// Nothing in a table can stop the reader or take it out of the file: every
    /// byte of a small one, each set to a few values.
    #[test]
    fn no_byte_of_a_table_stops_the_reader() {
        let (whole, count) = file(&[
            (".file", 0, DEBUG, 0, 103, 1),
            ("a_function_with_a_long_name", 0x10, CODE, FUNCTION, EXTERNAL, 1),
            ("short", 0x20, CODE, FUNCTION, STATIC, 0),
            ("a_variable_of_a_long_name", 0x20, DATA, 0, EXTERNAL, 0),
        ]);
        let sections = sections();
        for at in 16..whole.len() {
            for byte in [0, 1, 3, 0x7f, 0x80, 0xfe, 0xff] {
                let mut file = whole.clone();
                file[at] = byte;
                for s in read(&file, 16, count, &sections).symbols {
                    assert!(sections.iter().any(|r| (r.va_start..r.va_end).contains(&s.va.0)), "byte {at} set to {byte:#x}: {s:?}");
                }
            }
        }
    }
}
