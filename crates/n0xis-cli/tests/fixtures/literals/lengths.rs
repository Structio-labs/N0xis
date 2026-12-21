// Literals whose lengths the code states, laid side by side, for the decompiler's
// reading of a literal by the length its image states
// (`tests/a_literal_prints_with_the_length_its_image_states.rs`). Every literal
// starts `LENFIX_`; a function named for its shape holds each.
use std::hint::black_box;

pub struct Pair {
    pub first: &'static str,
    pub second: &'static str,
}

/// A message `eprintln!` takes as `(ptr, 2n+1)`, its newline counted in n.
#[no_mangle]
#[inline(never)]
pub fn printed() {
    eprintln!("LENFIX_PRINTED_LINE");
}

/// Text after the message above, so that 2n+1 bytes of it read as text.
#[no_mangle]
#[inline(never)]
pub fn call_pair() -> usize {
    sink("LENFIX_CALL") + sink("LENFIX_CALL_LONGER") + sink("LENFIX_CALL_THIRD_OF_THEM")
}

#[no_mangle]
#[inline(never)]
pub fn sink(text: &str) -> usize {
    black_box(text).len()
}

#[no_mangle]
#[inline(never)]
pub fn sink_ptr(p: *const u8) -> usize {
    black_box(p) as usize
}

#[no_mangle]
#[inline(never)]
pub fn store_pair(out: &mut Pair) {
    out.first = "LENFIX_SLOT";
    out.second = "LENFIX_SLOT_SECOND";
}

#[no_mangle]
#[inline(never)]
pub fn returned(i: usize) -> &'static str {
    if black_box(i) == 0 { "LENFIX_RETURNED" } else { sink_str() }
}

#[no_mangle]
#[inline(never)]
pub fn sink_str() -> &'static str {
    black_box("LENFIX_RETURNED_TOO")
}

/// One address, two lengths: neither is the literal's.
#[no_mangle]
#[inline(never)]
pub fn two_lengths() -> usize {
    let s = "LENFIX_TWO_LENGTHS";
    sink(s) + sink(&s[..10])
}

/// An address with no length beside it.
#[no_mangle]
#[inline(never)]
pub fn unstated() -> usize {
    sink_ptr("LENFIX_UNSTATED".as_ptr())
}

/// A panic's message is `(ptr, n)`, here odd.
#[no_mangle]
#[inline(never)]
pub fn panicked(x: u64) -> u64 {
    if x == 7 {
        panic!("LENFIX_PANICKED")
    }
    x + 1
}

#[no_mangle]
#[inline(never)]
pub fn expected(x: Option<u64>) -> u64 {
    x.expect("LENFIX_EXPECTED_TEXT")
}

fn main() {
    let mut p = Pair { first: "", second: "" };
    store_pair(black_box(&mut p));
    printed();
    let n = call_pair() + returned(black_box(1)).len() + two_lengths() + unstated() + p.first.len() + p.second.len();
    let n = n as u64 + panicked(black_box(1)) + expected(black_box(Some(2)));
    std::process::exit((black_box(n) & 1) as i32);
}
