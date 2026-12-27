// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! The file one reverse-xref index is kept in.
//!
//! Eight-byte little-endian words: [`MAGIC`], [`FORMAT`], a check over the key and every
//! byte after it, how many instructions were decoded, how many addresses are named, how many
//! times, how many bytes the jumps take; then the addresses, the ends of their runs, the runs
//! ([`XrefEdges::lists`]), and the jumps as JSON to the end of the file.
//!
//! The jumps are half a megabyte where the lists are 52, and an enum's shape in them may
//! change, so they stay JSON. The lists were JSON too: on a PE of 86 MB reading them was half
//! of a command.
//!
//! A file that is not whole, not of this format or not the one written under its key is no
//! file ([`read`]), and the index is built anew.

use std::hash::{Hash, Hasher};

use n0xis_core::{XrefEdges, XrefIndex};

const MAGIC: u64 = u64::from_le_bytes(*b"n0x-xref");
const FORMAT: u64 = 1;

const WORD: usize = size_of::<u64>();
/// The words before the lists.
const HEADER: usize = 7;
/// Where what the check is over begins: after itself.
const CHECKED: usize = 3 * WORD;

/// The file of `idx` under `key`.
pub(crate) fn written(key: &str, idx: &XrefIndex) -> Result<Vec<u8>, serde_json::Error> {
    let jumps = serde_json::to_vec(&idx.jumps)?;
    let (targets, ends, from) = idx.edges.lists();
    let words = HEADER + targets.len() + ends.len() + from.len();
    let mut file = Vec::with_capacity(words * WORD + jumps.len());
    let header: [u64; HEADER] = [MAGIC, FORMAT, 0, idx.insns as u64, targets.len() as u64, from.len() as u64, jumps.len() as u64];
    for word in [&header[..], targets, ends, from].into_iter().flatten() {
        file.extend_from_slice(&word.to_le_bytes());
    }
    file.extend_from_slice(&jumps);
    let check = check_of(key, &file[CHECKED..]);
    file[CHECKED - WORD..CHECKED].copy_from_slice(&check.to_le_bytes());
    Ok(file)
}

/// The index `file` holds, where it is one [`written`] under `key`, whole.
///
/// Nothing is made room for by a count alone: each list is copied out of bytes the file has,
/// and the counts must first add up to its length.
pub(crate) fn read(key: &str, file: &[u8]) -> Option<XrefIndex> {
    let (header, body) = file.split_at_checked(HEADER * WORD)?;
    let [MAGIC, FORMAT, check, insns, targets, from, jumps] = words(header)[..] else { return None };
    let (targets, from, jumps) = (usize::try_from(targets).ok()?, usize::try_from(from).ok()?, usize::try_from(jumps).ok()?);
    let lists = targets.checked_mul(2)?.checked_add(from)?.checked_mul(WORD)?;
    if lists.checked_add(jumps)? != body.len() || check_of(key, &file[CHECKED..]) != check {
        return None;
    }
    let (named, rest) = body.split_at(targets * WORD);
    let (ends, rest) = rest.split_at(targets * WORD);
    let (runs, jumps) = rest.split_at(from * WORD);
    let edges = XrefEdges::from_lists(words(named), words(ends), words(runs))?;
    Some(XrefIndex::new(edges, usize::try_from(insns).ok()?, serde_json::from_slice(jumps).ok()?))
}

fn words(bytes: &[u8]) -> Vec<u64> {
    bytes.as_chunks().0.iter().map(|&word| u64::from_le_bytes(word)).collect()
}

/// A check of `bytes` as what is kept under `key`: a file damaged inside a list may still be
/// lists of an index, and answer with instructions that name nothing.
///
/// A word at a time, where the engine's other checks hash with `DefaultHasher`: that takes
/// several times longer, and this is over 52 MB for every command. Each step gives another
/// number for another word, so one word changed anywhere always changes the check. It is
/// against damage, not against someone who writes a file on purpose.
fn check_of(key: &str, bytes: &[u8]) -> u64 {
    let mut seed = std::collections::hash_map::DefaultHasher::new();
    key.hash(&mut seed);
    let (whole, rest) = bytes.as_chunks();
    let mut last = [0; WORD];
    last[..rest.len()].copy_from_slice(rest);
    whole.iter().chain([&last]).fold(seed.finish(), |sum, &word| (sum ^ u64::from_le_bytes(word)).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(29))
}

#[cfg(test)]
mod tests {
    use super::*;
    use n0xis_arch::X64;
    use n0xis_contracts::Va;
    use n0xis_core::{CodeReferences, Ctx, StatedBy, StatedFunction, build_xref_index_with};
    use n0xis_sources::{Snapshot, StartCoverage};

    const KEY: &str = "xref-00000000-1";

    /// The index of planted code: `0x1010` is called twice, `0x1020` is taken by a `lea`, and
    /// the jump at `0x1011` goes through the table at `0x1020`.
    fn planted() -> XrefIndex {
        let mut code = vec![0xcc; 0x40];
        code[..5].copy_from_slice(&[0xe8, 0x0b, 0, 0, 0]); // 0x1000: call 0x1010
        code[5..10].copy_from_slice(&[0xe8, 0x06, 0, 0, 0]); // 0x1005: call 0x1010
        code[0x0a..0x10].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc]);
        code[0x10] = 0x90;
        code[0x11..0x18].copy_from_slice(&[0xff, 0x24, 0xc5, 0x20, 0x10, 0, 0]); // 0x1011: jmp [0x1020 + rax*8]
        code[0x18..0x1f].copy_from_slice(&[0x48, 0x8d, 0x05, 0x01, 0, 0, 0]); // 0x1018: lea rax, [0x1020]
        let image = Snapshot::builder().region(Va(0x1000), code).build();
        let arch = X64::new();
        // The jump's code is read from the start of its function, so it has one.
        let stated = [StatedFunction::new(Va(0x1000), Va(0x1020), StatedBy::EhFrame)];
        let ctx = Ctx::new(&image, &arch).with_stated_functions(&stated, StartCoverage::Some);
        build_xref_index_with(&ctx, &[(Va(0x1000), 0x1f)], &CodeReferences::default())
    }

    fn same(a: &XrefIndex, b: &XrefIndex) -> bool {
        a.edges == b.edges && a.insns == b.insns && format!("{:?}", a.jumps) == format!("{:?}", b.jumps)
    }

    /// `file` with the check it would have, were it written so: what is changed in it is then
    /// refused for itself and not for the check.
    fn checked(mut file: Vec<u8>) -> Vec<u8> {
        let check = check_of(KEY, &file[CHECKED..]);
        file[CHECKED - WORD..CHECKED].copy_from_slice(&check.to_le_bytes());
        file
    }

    fn with_word(file: &[u8], nth: usize, word: u64) -> Vec<u8> {
        let mut file = file.to_vec();
        file[nth * WORD..][..WORD].copy_from_slice(&word.to_le_bytes());
        file
    }

    #[test]
    fn an_index_round_trips_through_its_file() {
        let idx = planted();
        assert_eq!((idx.edges.of(0x1010), idx.edges.of(0x1020), idx.jumps.len()), (&[0x1000, 0x1005][..], &[0x1018][..], 1), "as planted");
        assert!(idx.jumps[0].dispatch.is_some(), "the jump is through a table");
        let back = read(KEY, &written(KEY, &idx).unwrap()).expect("whole");
        assert!(same(&back, &idx), "{back:?}");
        assert_eq!((back.to(Va(0x1010)), back.insns), (vec![Va(0x1000), Va(0x1005)], idx.insns));
        assert_eq!(back.table_bases().after(0x1010), Some(0x1020));
        let none = XrefIndex::default();
        assert!(same(&read(KEY, &written(KEY, &none).unwrap()).expect("an index of nothing"), &none));
    }

    /// Cut anywhere, with a byte more, with any one byte changed, or kept under another key.
    #[test]
    fn a_damaged_file_is_none() {
        let whole = written(KEY, &planted()).unwrap();
        assert!(read(KEY, &whole).is_some());
        for len in 0..whole.len() {
            assert!(read(KEY, &whole[..len]).is_none(), "cut to {len} of {}", whole.len());
        }
        for more in 1..=2 * WORD {
            assert!(read(KEY, &[&whole[..], &vec![0; more]].concat()).is_none(), "{more} bytes more");
        }
        for at in 0..whole.len() {
            for bit in 0..8 {
                let mut damaged = whole.clone();
                damaged[at] ^= 1 << bit;
                assert!(read(KEY, &damaged).is_none(), "bit {bit} of byte {at} changed");
            }
        }
        assert!(read("xref-00000000-2", &whole).is_none(), "another image's");
    }

    /// What the check does not say, each by itself: the file's check is right in all of these.
    #[test]
    fn a_file_of_no_index_is_none_though_its_check_is_right() {
        let whole = written(KEY, &planted()).unwrap();
        assert!(read(KEY, &checked(whole.clone())).is_some());
        let word = |nth: usize| u64::from_le_bytes(whole[nth * WORD..][..WORD].try_into().unwrap());
        let (targets, from, jumps) = (word(4), word(5), word(6));
        assert_eq!((targets, from), (2, 3), "as planted");
        let (first_target, first_end) = (HEADER, HEADER + 2);
        for (what, damage) in [
            ("another magic", vec![(0, word(0) + 1)]),
            ("another format", vec![(1, FORMAT + 1)]),
            ("an address more", vec![(4, targets + 1)]),
            ("an address less", vec![(4, targets - 1)]),
            ("an instruction more", vec![(5, from + 1)]),
            ("an instruction less", vec![(5, from - 1)]),
            ("longer jumps", vec![(6, jumps + 1)]),
            ("shorter jumps", vec![(6, jumps - 1)]),
            // The length is right in these two: an end is read as an instruction.
            ("an address less and two instructions more", vec![(4, targets - 1), (5, from + 2)]),
            ("jumps that begin inside a run", vec![(5, from - 1), (6, jumps + 8)]),
            ("addresses out of order", vec![(first_target, word(first_target + 1)), (first_target + 1, word(first_target))]),
            ("runs out of order", vec![(first_end, word(first_end + 1)), (first_end + 1, word(first_end))]),
            ("runs that end before the last instruction", vec![(first_end + 1, from - 1)]),
            ("runs that end past the last instruction", vec![(first_end + 1, from + 1)]),
        ] {
            let file = damage.into_iter().fold(whole.clone(), |file, (nth, word)| with_word(&file, nth, word));
            assert!(read(KEY, &checked(file)).is_none(), "{what}");
        }
        let mut no_json = whole.clone();
        *no_json.last_mut().unwrap() = b' ';
        assert!(read(KEY, &checked(no_json)).is_none(), "jumps that are not JSON");
    }

    /// Counts far past the file, those too whose sum in bytes comes round to its length.
    #[test]
    fn a_count_past_the_file_is_none() {
        let whole = written(KEY, &planted()).unwrap();
        let word = |nth: usize| u64::from_le_bytes(whole[nth * WORD..][..WORD].try_into().unwrap());
        for nth in [4, 5, 6] {
            for count in [1 << 24, 1 << 40, u64::MAX / 8, u64::MAX, word(nth) | 1 << 60, word(nth) | 1 << 61, word(nth) | 1 << 63] {
                assert!(read(KEY, &checked(with_word(&whole, nth, count))).is_none(), "word {nth} says {count:#x}");
            }
        }
    }
}
