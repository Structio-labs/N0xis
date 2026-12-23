// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Strings in an image's bytes: runs of printable text, read as UTF-8 or as
//! UTF-16LE, each with the address it starts at.
//!
//! In ASCII, "printable" is what binutils `strings` takes it to be (tab and
//! 0x20–0x7e), and line breaks besides: a C literal `"done\n"` is one string,
//! not a string and a break. Cut at its line breaks, a string is what binutils
//! reports, so the two can still be held against each other byte for byte. Past
//! ASCII, a UTF-8 character counts when it is one text carries (not a control
//! character, not private use, not a noncharacter), which is how text in other
//! scripts is found whole instead of as the ASCII fragments between its
//! letters. UTF-16 is read in fewer characters ([`utf16_text`]), and a run of them
//! is held to read as words ([`wide_pieces`]): almost any two bytes of binary
//! data are a character that prints.

use std::ops::Range;

use n0xis_contracts::Va;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum StringEncoding {
    Utf8,
    Utf16le,
}

impl StringEncoding {
    pub fn name(self) -> &'static str {
        match self {
            Self::Utf8 => "utf8",
            Self::Utf16le => "utf16le",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FoundString {
    pub address: Va,
    pub encoding: StringEncoding,
    /// Characters in the string.
    pub length: usize,
    /// Bytes it takes in the image, without a terminator.
    pub size: usize,
    pub text: String,
    /// The reference with its length that delimits this string, on a string
    /// that was cut out of a longer run ([`crate::literals`]). A scan alone says
    /// nothing here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cut_by: Option<crate::CutBy>,
}

/// Whether `c` belongs in a string: tab, a line break or printable ASCII, or a
/// character past ASCII that text carries.
pub(crate) fn printable(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r') || (' '..='~').contains(&c) || (!c.is_ascii() && !c.is_control() && !carried_by_no_text(c))
}

/// Private use, noncharacters and the specials block: code points that text
/// does not carry, and that binary data read as text does.
fn carried_by_no_text(c: char) -> bool {
    let c = c as u32;
    matches!(c, 0xe000..=0xf8ff | 0xfdd0..=0xfdef | 0xfff0..=0xffff | 0xf0000..) || c & 0xfffe == 0xfffe
}

/// The characters a UTF-16 string is read in: ASCII, the Latin, Greek and
/// Cyrillic letters some language is written in today ([`letter_of_no_language`]),
/// and common punctuation, currency, letterlike signs, arrows and dingbats. With
/// every printable character allowed, two bytes of binary data almost always
/// read as one: on one library 10 614 of 10 625 UTF-16 "strings" were runs of CJK
/// and Hangul from hash tables and relocations, where binutils, which reads only
/// ASCII, found 11. So UTF-16 text in CJK and other scripts is not found.
fn utf16_text(c: char) -> bool {
    printable(c)
        && matches!(c as u32, 0x09 | 0x0a | 0x0d | 0x20..=0x7e | 0xa0..=0x24f | 0x37e | 0x384..=0x52f | 0x2010..=0x205e | 0x20a0..=0x20bf | 0x2100..=0x21ff | 0x2700..=0x27bf)
        && !letter_of_no_language(c)
}

/// A Latin, Greek or Cyrillic code point (up to U+052F) that no language is
/// written with today: phonetic, historic and Coptic letters, titlecase
/// digraphs, combining signs, unassigned code points. A table of small 16-bit
/// numbers is full of them (`ȂȂȂЅԄЄЄ`), text is not. The letters left in are
/// those of Unicode CLDR's exemplar sets, main and auxiliary, of every locale
/// ICU 78 carries, in either case.
fn letter_of_no_language(c: char) -> bool {
    match c as u32 {
        0x149 => true,
        c @ 0x180..=0x24f => !matches!(
            c,
            0x181 | 0x186 | 0x189 | 0x18a | 0x18e..=0x192 | 0x194 | 0x196..=0x199 | 0x19d | 0x1a0 | 0x1a1 | 0x1af..=0x1b4 | 0x1b7 | 0x1c0..=0x1c3 | 0x1cd..=0x1d4 | 0x1dd
                | 0x1e4..=0x1e9 | 0x1ee | 0x1ef | 0x1f4 | 0x1f5 | 0x1f8 | 0x1f9 | 0x1fe | 0x1ff | 0x218..=0x21b | 0x21e | 0x21f | 0x244
        ),
        0x38b | 0x38d | 0x3a2 | 0x3cf | 0x3d2..=0x3d4 | 0x3d7..=0x3ef | 0x3f2 | 0x3f3 | 0x3f6..=0x3ff => true,
        c @ 0x460..=0x52f => !matches!(
            c,
            0x462 | 0x463 | 0x46a | 0x46b | 0x490..=0x49d | 0x4a0..=0x4a5 | 0x4aa | 0x4ab | 0x4ae..=0x4b3 | 0x4b6..=0x4bb | 0x4c9 | 0x4ca | 0x4d0 | 0x4d1 | 0x4d4..=0x4d9
                | 0x4e2 | 0x4e3 | 0x4e8 | 0x4e9 | 0x4ee | 0x4ef | 0x4f2 | 0x4f3
        ),
        _ => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Script {
    Latin,
    Greek,
    Cyrillic,
}

/// The script of a letter among the characters [`utf16_text`] lets through;
/// `None` for one that is not a letter (`µ`, `ª` and `º` are signs here).
fn script(c: char) -> Option<Script> {
    match c as u32 {
        0x41..=0x5a | 0x61..=0x7a | 0xc0..=0xd6 | 0xd8..=0xf6 | 0xf8..=0x24f => Some(Script::Latin),
        0x386 | 0x388..=0x3ff => Some(Script::Greek),
        0x400..=0x52f => Some(Script::Cyrillic),
        _ => None,
    }
}

/// Where the text is in a run of UTF-16 characters: index ranges, in order.
/// Pure ASCII is the run itself, as binutils reads it. Past ASCII a character is
/// also what two small numbers of a table make (`ÿÿÿÿ`, `āāāā`, `ЀĀЄĀ`: 459 of the
/// 847 "strings" of one interpreter), so there a run is held to what words are:
///
/// - a word is in one script, so a letter past ASCII next to one of another
///   script past ASCII ends the run between them. Not next to an ASCII letter:
///   `%sПривіт` and `10 kΩ` are one string each;
/// - a word holds no letter past ASCII three times in a row, and a Latin word is
///   mostly ASCII (`çıxışı`, five letters of six past it, is as far as words go).
///   In one that breaks either, the letters past ASCII are no text;
/// - what is left must read as text ([`reads_as_text`]), or only its ASCII
///   stretches are strings.
///
/// Every cut is beside a character past ASCII, so no ASCII string is lost or
/// shortened by any of this. What it does lose is a string of signs or of single
/// letters (`A4×4`, `— • —`), and it still keeps a table that spells an alphabet.
fn wide_pieces(run: &[char], min: usize) -> Vec<Range<usize>> {
    let mut pieces = Vec::new();
    let mut from = 0;
    let mut end_piece = |from: &mut usize, end: usize, next: usize| {
        if *from < end {
            pieces.push(*from..end);
        }
        *from = next;
    };
    let mut i = 0;
    while i < run.len() {
        let Some(first) = script(run[i]) else {
            i += 1;
            continue;
        };
        let (start, mut last, mut one_script, mut changed) = (i, first, true, false);
        i += 1;
        while let Some(next) = run.get(i).and_then(|&c| script(c)) {
            if next != last {
                if !run[i - 1].is_ascii() && !run[i].is_ascii() {
                    changed = true;
                    break;
                }
                one_script = false;
            }
            last = next;
            i += 1;
        }
        let word = &run[start..i];
        let past_ascii = word.iter().filter(|c| !c.is_ascii()).count();
        let repeats = word.windows(3).any(|w| !w[0].is_ascii() && w[0] == w[1] && w[1] == w[2]);
        let too_few_ascii = one_script && first == Script::Latin && word.len() >= 3 && past_ascii * 6 > word.len() * 5;
        if repeats || too_few_ascii {
            for (at, _) in word.iter().enumerate().filter(|(_, c)| !c.is_ascii()) {
                end_piece(&mut from, start + at, start + at + 1);
            }
        }
        if changed {
            end_piece(&mut from, i, i);
        }
    }
    end_piece(&mut from, run.len(), run.len());
    pieces
        .into_iter()
        .flat_map(|p| if reads_as_text(&run[p.clone()], min) { vec![p] } else { ascii_stretches(run, p) })
        .collect()
}

/// Whether a piece of a UTF-16 run is text: it is ASCII but for one character in
/// five (`%1 — %2`), or holds a word of three letters, or one of two beside a
/// space (`10 мм`). Asked for strings shorter than that, a word that long will do.
/// A menu's `&` and an apostrophe are inside a word (`Án&o`, `Ім'я`).
fn reads_as_text(piece: &[char], min: usize) -> bool {
    if piece.iter().filter(|c| !c.is_ascii()).count() * 5 <= piece.len() {
        return true;
    }
    let enough = if piece.contains(&' ') { 2 } else { 3 }.min(min.max(1));
    let mut letters = 0;
    piece.iter().any(|&c| {
        match c {
            '&' | '\'' | '’' => {}
            c if script(c).is_some() => letters += 1,
            _ => letters = 0,
        }
        letters >= enough
    })
}

/// The stretches of ASCII characters in `run[within]`.
fn ascii_stretches(run: &[char], within: Range<usize>) -> Vec<Range<usize>> {
    let mut at = within.start;
    run[within]
        .split(|c| !c.is_ascii())
        .map(|s| {
            let stretch = at..at + s.len();
            at = stretch.end + 1;
            stretch
        })
        .collect()
}

/// One UTF-8 character at the start of `b` and its length, if `b` starts with
/// a valid one. The standard library decides validity (overlong forms and
/// surrogates are not characters).
pub(crate) fn next_utf8(b: &[u8]) -> Option<(char, usize)> {
    let n = match *b.first()? {
        0x00..=0x7f => 1,
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return None,
    };
    let c = std::str::from_utf8(b.get(..n)?).ok()?.chars().next()?;
    Some((c, n))
}

/// A run being collected: where it starts, its text, and its length.
struct Run {
    start: usize,
    text: String,
    chars: usize,
}

impl Run {
    fn new() -> Self {
        Self { start: 0, text: String::new(), chars: 0 }
    }

    fn push(&mut self, at: usize, c: char) {
        if self.chars == 0 {
            self.start = at;
        }
        self.text.push(c);
        self.chars += 1;
    }

    /// End a UTF-16 run: each piece of it that is text ([`wide_pieces`]), when
    /// long enough. Every character [`utf16_text`] lets through is one unit.
    fn end_wide(&mut self, base: Va, min: usize, out: &mut Vec<FoundString>) {
        // Most runs in binary data are a character or two, and most text is ASCII,
        // which is one piece: neither needs looking into.
        if self.chars < min.max(1) || self.text.is_ascii() {
            return self.end(self.start + 2 * self.chars, base, min, StringEncoding::Utf16le, out);
        }
        let chars: Vec<char> = std::mem::take(&mut self.text).chars().collect();
        self.chars = 0;
        for piece in wide_pieces(&chars, min) {
            let mut run = Run { start: self.start + 2 * piece.start, text: chars[piece.clone()].iter().collect(), chars: piece.len() };
            run.end(self.start + 2 * piece.end, base, min, StringEncoding::Utf16le, out);
        }
    }

    /// End the run at byte `end`; keep it when it is long enough.
    fn end(&mut self, end: usize, base: Va, min: usize, encoding: StringEncoding, out: &mut Vec<FoundString>) {
        if self.chars >= min.max(1) {
            out.push(FoundString {
                // Wrapping: a caller may scan at another space's coordinate
                // (a WebAssembly data segment at its linear-memory address,
                // which a 64-bit memory may place anywhere) and move the
                // answer back, and an addition that panicked there would be a
                // panic on a byte of the input.
                address: Va(base.0.wrapping_add(self.start as u64)),
                encoding,
                length: self.chars,
                size: end - self.start,
                text: std::mem::take(&mut self.text),
                cut_by: None,
            });
        }
        self.text.clear();
        self.chars = 0;
    }
}

/// UTF-8 runs of at least `min` printable characters in `bytes`, which start
/// at `base`.
pub fn utf8_strings(bytes: &[u8], base: Va, min: usize) -> Vec<FoundString> {
    let mut out = Vec::new();
    let mut run = Run::new();
    let mut i = 0;
    while i < bytes.len() {
        match next_utf8(&bytes[i..]) {
            Some((c, n)) if printable(c) => {
                run.push(i, c);
                i += n;
            }
            _ => {
                run.end(i, base, min, StringEncoding::Utf8, &mut out);
                i += 1;
            }
        }
    }
    run.end(bytes.len(), base, min, StringEncoding::Utf8, &mut out);
    out
}

/// Whether a UTF-16 code unit is two characters of ASCII text: both bytes
/// printable ASCII, the high one not zero. Read two bytes at a time, ASCII text
/// is nothing but such units (`n0xis` turns into `の楸…`, or, in the scripts
/// UTF-16 is read in, into a `Ⅵ` glued to the start of a real wide string), so
/// they are never taken for a character. A wide string of ASCII characters has
/// every high byte zero and is unaffected; `…`, `•` and `™` are such units too,
/// and a wide string holding one is found in pieces.
fn ascii_pair(unit: u16) -> bool {
    let ascii_text = |b: u8| matches!(b, b'\t' | b'\n' | b'\r' | 0x20..=0x7e);
    let (lo, hi) = (unit as u8, (unit >> 8) as u8);
    hi != 0 && ascii_text(lo) && ascii_text(hi)
}

/// UTF-16LE runs of at least `min` printable characters in `bytes`, which
/// start at `base`. Read at even addresses only: compilers align wide strings
/// to two bytes, and read from an odd address an ASCII wide string turns into
/// a run of CJK characters that is not there. Two bytes of ASCII text are
/// never one character ([`ascii_pair`]), and a run past ASCII is text only where it
/// reads as words ([`wide_pieces`]).
pub fn utf16_strings(bytes: &[u8], base: Va, min: usize) -> Vec<FoundString> {
    let mut out = Vec::new();
    let mut run = Run::new();
    let unit = |i: usize| bytes.get(i..i + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let mut i = (base.0 % 2) as usize;
    while let Some(u) = unit(i) {
        let decoded = match u {
            0xd800..=0xdbff => match unit(i + 2) {
                Some(low @ 0xdc00..=0xdfff) => {
                    char::from_u32(0x10000 + ((u32::from(u) - 0xd800) << 10) + (u32::from(low) - 0xdc00)).map(|c| (c, 4))
                }
                _ => None,
            },
            0xdc00..=0xdfff => None,
            _ if ascii_pair(u) => None,
            _ => char::from_u32(u32::from(u)).map(|c| (c, 2)),
        };
        match decoded {
            Some((c, n)) if utf16_text(c) => {
                run.push(i, c);
                i += n;
            }
            _ => {
                run.end_wide(base, min, &mut out);
                i += 2;
            }
        }
    }
    run.end_wide(base, min, &mut out);
    out
}

/// Every string of at least `min` characters in `bytes` (which start at
/// `base`) in the encodings asked for, in address order.
pub fn find_strings(bytes: &[u8], base: Va, min: usize, encodings: &[StringEncoding]) -> Vec<FoundString> {
    let mut out = Vec::new();
    if encodings.contains(&StringEncoding::Utf8) {
        out.extend(utf8_strings(bytes, base, min));
    }
    if encodings.contains(&StringEncoding::Utf16le) {
        out.extend(utf16_strings(bytes, base, min));
    }
    out.sort_by_key(|s| (s.address.0, s.encoding.name()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(found: &[FoundString]) -> Vec<(u64, &str, usize, usize)> {
        found.iter().map(|s| (s.address.0, s.text.as_str(), s.length, s.size)).collect()
    }

    #[test]
    fn ascii_runs_end_where_binutils_ends_them() {
        // A tab belongs; BEL, DEL and NUL end a run; three characters are too few.
        let bytes = b"\x00ab\tcd\x07wxyz\x7fabc\x00long enough\x00";
        let found = utf8_strings(bytes, Va(0x1000), 4);
        assert_eq!(texts(&found), [(0x1001, "ab\tcd", 5, 5), (0x1007, "wxyz", 4, 4), (0x1010, "long enough", 11, 11)]);
    }

    #[test]
    fn line_breaks_belong_to_the_string() {
        let found = find_strings(b"\0usage: x\n  -f\tforce\r\n\0", Va(0), 4, &[StringEncoding::Utf8]);
        assert_eq!(texts(&found), [(1, "usage: x\n  -f\tforce\r\n", 21, 21)]);
    }

    #[test]
    fn text_in_another_script_is_one_string() {
        let mut bytes = b"\x00".to_vec();
        bytes.extend("Привіт, світ".as_bytes());
        bytes.push(0);
        let found = utf8_strings(&bytes, Va(0x20), 4);
        assert_eq!(texts(&found), [(0x21, "Привіт, світ", 12, 22)]);
    }

    #[test]
    fn an_invalid_sequence_ends_a_run_and_is_not_taken_for_text() {
        // 0xc0 0xaf is an overlong '/', 0xed 0xa0 0x80 a surrogate: neither is a character.
        let bytes = b"abcd\xc0\xafefgh\xed\xa0\x80ijkl";
        let found = utf8_strings(bytes, Va(0), 4);
        assert_eq!(texts(&found), [(0, "abcd", 4, 4), (6, "efgh", 4, 4), (13, "ijkl", 4, 4)]);
    }

    #[test]
    fn wide_strings_are_read_at_even_addresses() {
        let mut bytes: Vec<u8> = vec![0, 0];
        bytes.extend("Wide ✓ — «текст»".encode_utf16().flat_map(u16::to_le_bytes));
        bytes.extend([0, 0]);
        let found = utf16_strings(&bytes, Va(0x400), 4);
        assert_eq!(texts(&found), [(0x402, "Wide ✓ — «текст»", 16, 32)]);
        // The same bytes one address higher: the string now sits at an odd
        // address, and the even-address reading does not invent another one.
        let shifted = utf16_strings(&bytes, Va(0x401), 4);
        assert!(shifted.iter().all(|s| s.address.0 % 2 == 0), "{shifted:?}");
        assert!(shifted.iter().all(|s| !s.text.contains("Wide")), "{shifted:?}");
    }

    #[test]
    fn a_wide_ascii_string_is_not_also_reported_as_narrow() {
        let bytes: Vec<u8> = "Settings\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let found = find_strings(&bytes, Va(0x10), 4, &[StringEncoding::Utf8, StringEncoding::Utf16le]);
        assert_eq!(texts(&found), [(0x10, "Settings", 8, 16)]);
        assert_eq!(found[0].encoding, StringEncoding::Utf16le);
    }

    #[test]
    fn ascii_text_is_not_read_again_as_utf16() {
        // Planted as a C compiler lays out string literals: NUL after each.
        let bytes = b"\0\0n0xis-planted-ascii-7f3a\0abcd\0efgh\0";
        let found = find_strings(bytes, Va(0x2000), 4, &[StringEncoding::Utf8, StringEncoding::Utf16le]);
        assert!(found.iter().all(|s| s.encoding == StringEncoding::Utf8), "{found:?}");
        assert_eq!(texts(&found), [(0x2002, "n0xis-planted-ascii-7f3a", 24, 24), (0x201b, "abcd", 4, 4), (0x2020, "efgh", 4, 4)]);
        // Pairs that land in a script UTF-16 is read in: `& ` is U+2026, `…`.
        let found = find_strings(b"& & & & \0\0", Va(0x10), 4, &[StringEncoding::Utf8, StringEncoding::Utf16le]);
        assert_eq!(texts(&found), [(0x10, "& & & & ", 8, 8)]);
        assert_eq!(found[0].encoding, StringEncoding::Utf8);
    }

    #[test]
    fn a_wide_string_right_after_ascii_text_is_found_whole() {
        // Measured on a real DLL: ASCII text ending `rvice!\n`, a NUL, then a
        // wide string. The pair `e!` reads as U+2165, a character UTF-16 is read
        // in, and once took the wide string down with it.
        let mut bytes = b"rvice!\n\0".to_vec();
        bytes.extend("WineDdeServerName\0".encode_utf16().flat_map(u16::to_le_bytes));
        let found = utf16_strings(&bytes, Va(0x1800a5128), 4);
        assert_eq!(texts(&found), [(0x1800a512e, "\nWineDdeServerName", 18, 36)]);
    }

    #[test]
    fn wide_text_is_read_in_the_latin_greek_and_cyrillic_scripts_only() {
        let bytes: Vec<u8> = "中文字符串测试\0Привіт\0Ελλάδα\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let found = utf16_strings(&bytes, Va(0), 4);
        assert_eq!(texts(&found), [(16, "Привіт", 6, 12), (30, "Ελλάδα", 6, 12)]);
    }

    fn wide(units: &str) -> Vec<u8> {
        units.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn a_table_of_small_numbers_is_not_wide_text() {
        // Each measured in an image of this system, between units that end a run.
        for table in [
            "ÿÿÿÿÿÿÿÿ",
            "āāāāāāāāāāāāāāāā",
            "ԒԐ³ъ",
            "ЕЄЄЄ",
            "ȂȂȂЅԄЄЄ",
            "ϋĀωĐϋĀ",
            "ŸŸŸŸŸŸŹŹŹŹŹŹŹŹũ",
            "ǸȀǵĠǺĀ",
            "ŪūŬŭŮů",
            "ЀĀЄĀ",
            "³³³³",
            "❿➕➛➝➧➯➳➹",
            "jj¸¸jj",
        ] {
            let found = utf16_strings(&wide(&format!("\0{table}\0")), Va(0), 4);
            assert!(found.iter().all(|s| s.text.is_ascii()), "{table}: {found:?}");
        }
    }

    #[test]
    fn wide_text_in_any_language_read_is_found_whole() {
        for text in [
            "Привіт, світе", "Ελληνικά", "Ñandú", "Ärger", "Łódź", "Çıkış", "&Çıkış", "Proqramın çıxışı", "Größe", "žádná", "Görünüş", "Țară", "đang", "Šķēršļi", "Қазақстан", "Ім'я", "Án&o", "10 мм",
            "%sПривіт", "Пам'ять: %1!u!кБ", "100 kΩ", "© 2020", "%1 — %2", "Microsoft® Windows®", "ҰЛТТЫҚ", "Да, у", "Ўзбек",
        ] {
            let found = utf16_strings(&wide(&format!("\0{text}\0")), Va(0), 4);
            let chars = text.chars().count();
            assert_eq!(texts(&found), [(2, text, chars, 2 * chars)]);
        }
    }

    #[test]
    fn text_beside_a_table_is_found_without_it() {
        // The table's last units run into the string: only they are dropped.
        let found = utf16_strings(&wide("āāāāПривіт, світе\0ЄЄЄЄImageSize\0ȂȂȂȂÜbung\0"), Va(0x100), 4);
        assert_eq!(texts(&found), [(0x108, "Привіт, світе", 13, 26), (0x12c, "ImageSize", 9, 18), (0x148, "Übung", 5, 10)]);
    }

    #[test]
    fn a_shorter_wide_string_is_found_when_asked_for() {
        assert!(utf16_strings(&wide("\0Да\0"), Va(0), 4).is_empty());
        assert_eq!(texts(&utf16_strings(&wide("\0Да\0"), Va(0), 2)), [(2, "Да", 2, 4)]);
    }

    #[test]
    fn utf8_from_another_reading_of_binary_data_is_not_text() {
        // UTF-8 Cyrillic read as UTF-16 is CJK; private use and noncharacters
        // are not text in either encoding.
        let bytes = "Привіт, n0xis".as_bytes();
        assert!(utf16_strings(bytes, Va(0), 4).is_empty());
        let odd: Vec<u8> = [0xe339u16, 0xfffe, 0xffff, 0xe000].iter().flat_map(|u| u.to_le_bytes()).collect();
        assert!(utf16_strings(&odd, Va(0), 2).is_empty());
        assert!(utf8_strings("ab\u{e339}\u{fdd0}cd".as_bytes(), Va(0), 3).is_empty());
    }

    #[test]
    fn a_run_at_the_end_of_the_bytes_is_kept() {
        let found = utf8_strings(b"\x00tail", Va(0), 4);
        assert_eq!(texts(&found), [(1, "tail", 4, 4)]);
    }
}
