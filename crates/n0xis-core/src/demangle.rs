// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Symbol demangling — Rust ([`rustc_demangle`]), MSVC ([`msvc_demangler`]),
//! and Itanium C++ ([`cpp_demangle`]). A pure string transform (no OS/ISA
//! knowledge), tried in that order; falls through to the original name
//! unchanged if nothing recognizes it — never invents a name, never panics
//! outward (CONCEPT §3 rule 6: sound over silently wrong).
//!
//! Wired into [`crate::RenderNames`] so every displayed call target goes
//! through this uniformly, whether the binary is MSVC-built (the primary
//! target per CONCEPT §1), MinGW/clang-built (Itanium), or Rust.

/// Demangle `name` if it matches a recognized scheme; otherwise return it
/// unchanged.
pub fn demangle(name: &str) -> String {
    demangle_rust(name)
        .or_else(|| demangle_msvc(name))
        .or_else(|| demangle_itanium(name))
        .unwrap_or_else(|| name.to_string())
}

/// Whether `name` is mangled the way rustc mangles, which says the item is Rust's
/// whatever the rest of the image is.
pub fn is_rust(name: &str) -> bool {
    rustc_demangle::try_demangle(name).is_ok()
}

fn demangle_rust(name: &str) -> Option<String> {
    let sym = rustc_demangle::try_demangle(name).ok()?;
    // The alternate (`{:#}`) form omits the trailing `::h<hash>` disambiguator
    // — that hash is a linker artifact, not something a reverse engineer
    // reads for meaning.
    Some(format!("{sym:#}"))
}

fn demangle_msvc(name: &str) -> Option<String> {
    // Real MSVC-mangled names always start with `?`; gate on it so we don't
    // waste a parse (or risk a misleading partial result) on unrelated input.
    if !name.starts_with('?') {
        return None;
    }
    msvc_demangler::demangle(name, msvc_demangler::DemangleFlags::llvm()).ok()
}

/// Demangle an MSVC C++ symbol to its **qualified name only** — no return type,
/// parameter list, or access/calling-convention keywords — the form a *call
/// site* wants (`std::basic_streambuf<…>::sputc`), rather
/// than [`demangle`]'s full prototype. `None` if `name` is not an MSVC symbol.
pub fn demangle_msvc_name_only(name: &str) -> Option<String> {
    if !name.starts_with('?') {
        return None;
    }
    let flags = msvc_demangler::DemangleFlags::NAME_ONLY | msvc_demangler::DemangleFlags::NO_MS_KEYWORDS;
    msvc_demangler::demangle(name, flags).ok()
}

/// `name` with an ELF symbol-version suffix cut off: `memcpy@@GLIBC_2.14` and
/// `memcpy@GLIBC_2.2.5` are `memcpy`. For an ELF name only — an MSVC-mangled
/// name is made of `@`s. The one rule for it: the Itanium RTTI scan strips a
/// version before the demangler (which declines a versioned name), and `n0x
/// contradictions` before it compares a `.symtab` name with a `.dynsym` one.
pub fn elf_unversioned(name: &str) -> &str {
    name.split('@').next().unwrap_or(name)
}

/// `name` without the size of its arguments, which an i386 `__stdcall` or
/// `__fastcall` function carries wherever it is named, in an export table as in
/// an object file: `f@8` and `@f@8` are `f`.
pub fn i386_unsized(name: &str) -> &str {
    let Some((head, size)) = name.rsplit_once('@') else { return name };
    if head.is_empty() || size.is_empty() || !size.bytes().all(|b| b.is_ascii_digit()) {
        return name;
    }
    head.strip_prefix('@').unwrap_or(head)
}

/// The C name of a symbol an i386 PE's COFF symbol table stores: `_f`, `_f@8`
/// and `@f@8` are `f`, by the calling convention. Every name but a fastcall
/// one has a `_` in front of it, so one is cut and no more: `__exit` is `_exit`.
pub fn i386_coff_undecorated(stored: &str) -> &str {
    let name = i386_unsized(stored);
    if stored.starts_with('@') { name } else { name.strip_prefix('_').unwrap_or(name) }
}

/// A demangled name cut in two at its own parameter list: `ns::f(int) const` is
/// `("ns::f", "int")`. `None` for a name that carries none.
///
/// The list is what the name **ends** in, apart from what C++ writes after one
/// (a cv- or ref-qualifier, a compiler's `[clone ...]`). A `(` anywhere else is
/// a part of the name: the unit type in `<T as Into<U, ()>>::into`, a function
/// pointer among template arguments, `(anonymous namespace)::f`, `operator()`.
/// Asked by the first `(`, a method with one of those in its name was a whole
/// prototype, and printed with neither its parameters nor its return type.
pub fn parameter_list(demangled: &str) -> Option<(&str, &str)> {
    let mut rest = demangled.trim_end();
    loop {
        let shorter = if rest.ends_with(']') {
            rest.rfind(" [clone ").map_or(rest, |at| &rest[..at])
        } else {
            ["const", "volatile", "&"].iter().find_map(|q| rest.strip_suffix(q)).unwrap_or(rest)
        };
        let shorter = shorter.trim_end();
        if shorter.len() == rest.len() {
            break;
        }
        rest = shorter;
    }
    let inner = rest.strip_suffix(')')?;
    // Back to the `(` this one closes: a parameter may be a function pointer.
    let mut depth = 1usize;
    let open = inner.bytes().enumerate().rev().find_map(|(i, c)| {
        match c {
            b')' => depth += 1,
            b'(' => depth -= 1,
            _ => {}
        }
        (depth == 0).then_some(i)
    })?;
    let (name, params) = (inner[..open].trim_end(), &inner[open + 1..]);
    // `operator()` with no list after it, and a scope that is only a comment.
    let names_a_function = !name.is_empty() && !name.ends_with("::") && !(params.is_empty() && ends_in_operator(name));
    names_a_function.then_some((name, params))
}

/// Whether `name` ends in the keyword `operator`, and not in an identifier that
/// ends in those letters.
fn ends_in_operator(name: &str) -> bool {
    name.strip_suffix("operator").is_some_and(|before| !before.ends_with(|c: char| c.is_alphanumeric() || c == '_'))
}

/// A demangled name cut back to the part before its parameter list:
/// `QPixmap::QPixmap(int, int)` is `QPixmap::QPixmap`.
pub fn without_parameters(demangled: &str) -> &str {
    parameter_list(demangled).map_or(demangled, |(name, _)| name).trim()
}

/// The qualified name a mangled symbol stands for, with no return type and no
/// parameter list: `?isNull@QPixmap@@QEBA_NXZ` and `_ZNK7QPixmap6isNullEv` are
/// both `QPixmap::isNull`. `None` for a name that is not mangled: it is
/// already the name it states. What makes a mangled name and a demangled one
/// (a PDB procedure's) comparable.
pub fn qualified_name_only(name: &str) -> Option<String> {
    if let Some(n) = demangle_msvc_name_only(name) {
        return Some(n);
    }
    let full = demangle(name);
    (full != name).then(|| without_parameters(&full).to_string())
}

/// If `name` is a **non-static C++ member function**, the class it belongs to —
/// the type of its implicit `this` (the first argument under the x64 ABI). This
/// is the seam for whole-program `this`-type propagation:
/// a value passed as arg 0 to `Class::method` is a `Class *`. `None` for a free
/// function, a static member, or a non-C++ symbol — those have no `this`, so
/// their arg 0 must not be mistyped. Membership is read from the demangler's
/// access specifier (`public:`/`private:`/`protected:`), which only a member
/// carries, gated against `static`.
pub fn member_function_class(name: &str) -> Option<String> {
    if let Some(class) = itanium_cv_member_class(name) {
        return Some(class);
    }
    if !name.starts_with('?') {
        return None;
    }
    let full = msvc_demangler::demangle(name, msvc_demangler::DemangleFlags::llvm()).ok()?;
    let is_member = full.starts_with("public:") || full.starts_with("private:") || full.starts_with("protected:");
    if !is_member || full.contains("static ") {
        return None;
    }
    // Drop the trailing `::method` from the qualified name; the last `::` is the
    // method separator (a template argument's `::` sits inside `<…>`, after
    // which `method` has none).
    let qualified = demangle_msvc_name_only(name)?;
    let class = qualified.rsplit_once("::")?.0;
    (!class.is_empty()).then(|| class.to_string())
}

/// The class of an Itanium **cv-qualified** member function — `_ZNK…`,
/// `_ZNV…` — read off the mangling alone.
///
/// This is the Itanium half of [`member_function_class`], and it rests on one
/// rule of the language rather than on a naming convention: **a static member
/// function can never be const- or volatile-qualified**, because it has no
/// `this` to qualify. So a `K` or `V` in the nested-name's CV slot is a *proof*
/// that argument 0 is a real `this` pointer to the enclosing class — the first
/// positive evidence of non-staticness that exists on ELF, where nothing else
/// in a symbol distinguishes `QPixmap::isNull() const` from a free function.
///
/// The converse is not true and is not claimed: an unqualified `_ZN…` may be
/// either a static or an ordinary mutating method, and this returns `None` for
/// both.
pub fn itanium_cv_member_class(name: &str) -> Option<String> {
    if !itanium_cv_qualified(name) {
        return None;
    }
    let full = demangle_itanium(name)?;
    let qualified = without_parameters(&full);
    let (class, _) = last_scope(qualified)?;
    (!class.is_empty()).then(|| class.to_string())
}

/// Does an Itanium symbol's nested-name carry a **cv-qualifier**?
///
/// `<nested-name> ::= N [<CV-qualifiers>] [<ref-qualifier>] <prefix> …` and
/// `<CV-qualifiers> ::= [r] [V] [K]`, so the qualifiers are exactly the leading
/// run of `r`/`V`/`K` after the `N`. Nothing else can appear there: a `<prefix>`
/// starts with a digit, `S`, `T`, `D` or `L`, never one of those three letters.
fn itanium_cv_qualified(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("_ZN").or_else(|| name.strip_prefix("__ZN")) else {
        return false;
    };
    rest.bytes()
        .take_while(|c| matches!(c, b'r' | b'V' | b'K'))
        .any(|c| matches!(c, b'V' | b'K'))
}

/// Split a demangled qualified name at its **last top-level `::`**:
/// `QPixmap::isNull` → `("QPixmap", "isNull")`.
///
/// Bracket-aware, which a plain `rsplit_once("::")` is not. A member function
/// template names a type in its own template arguments — `Foo::bar<ns::Baz>` —
/// and splitting on the textually last `::` there yields the nonsense class
/// `Foo::bar<ns`. Depth is clamped at zero so an unbalanced `>` from an
/// `operator<`/`operator>` tail cannot drag the scan negative.
pub fn last_scope(qualified: &str) -> Option<(&str, &str)> {
    let b = qualified.as_bytes();
    let (mut depth, mut cut) = (0usize, None);
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'<' | b'(' | b'[' => depth += 1,
            b'>' | b')' | b']' => depth = depth.saturating_sub(1),
            b':' if depth == 0 && b.get(i + 1) == Some(&b':') => {
                cut = Some(i);
                i += 2;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    let cut = cut?;
    Some((&qualified[..cut], &qualified[cut + 2..]))
}

/// Fully demangle an MSVC RTTI **TypeDescriptor** decorated name (`.?AVFoo@@`,
/// `.?AV?$vector@H@std@@`) to its readable class name (`Foo`,
/// `std::vector<int>`) — including the templated names `demangle_rtti_name`'s
/// hand-rolled `@`-splitter deliberately refuses.
///
/// The stored TD name is the type-encoding half of the RTTI type-descriptor
/// symbol `??_R0<type>@8`; wrapping it back into that symbol lets the real MSVC
/// demangler parse the full template, and its output
/// `class std::vector<int>::`RTTI Type Descriptor'` is trimmed of the leading
/// aggregate keyword and the trailing `` ::`RTTI Type Descriptor' `` tag.
/// Returns `None` if the name is not a TD name or the demangler declines it —
/// the caller then keeps the verbatim decorated form (sound over pretty).
pub fn demangle_rtti_type_descriptor(td_name: &str) -> Option<String> {
    let rest = td_name.strip_prefix(".")?;
    if !rest.starts_with("?A") {
        return None;
    }
    let symbol = format!("??_R0{rest}@8");
    let full = msvc_demangler::demangle(&symbol, msvc_demangler::DemangleFlags::llvm()).ok()?;
    let core = full.strip_suffix("::`RTTI Type Descriptor'")?;
    let core = ["class ", "struct ", "union ", "enum "].iter().find_map(|kw| core.strip_prefix(kw)).unwrap_or(core);
    (!core.is_empty()).then(|| core.to_string())
}

fn demangle_itanium(name: &str) -> Option<String> {
    if !(name.starts_with("_Z") || name.starts_with("__Z")) {
        return None;
    }
    let sym = cpp_demangle::Symbol::new(name).ok()?;
    sym.demangle().ok().map(|d| gnu_special_name(&d))
}

/// Render the Itanium ABI's *special names* the way the C++ world writes them.
///
/// The demangler used here has its own brace syntax for them —
/// `{vtable(QImage)}` where every other tool writes `vtable for QImage`, and
/// `{virtual override thunk({offset(-16)}, f())}` for all three thunk kinds at
/// once. It renders `typeinfo for` and `guard variable for` conventionally, so
/// the output was inconsistent with itself as well as with everything else.
///
/// Measured on one Qt build: **305 of 8 349** mangled symbols came out in a
/// brace form — 269 vtables and 36 thunks. They are exactly the symbols that
/// name C++ dispatch, so anything matching the conventional spelling failed on
/// precisely the names it cared about.
///
/// A shape this does not recognise is returned untouched: a wrong translation
/// would be worse than an unfamiliar one.
fn gnu_special_name(d: &str) -> String {
    let Some(inner) = d.strip_prefix('{').and_then(|r| r.strip_suffix('}')) else {
        return d.to_string();
    };
    if let Some(x) = paren_arg(inner, "vtable") {
        return format!("vtable for {x}");
    }
    if let Some(x) = paren_arg(inner, "vtt") {
        return format!("VTT for {x}");
    }
    if let Some(args) = paren_arg(inner, "virtual override thunk") {
        // The demangler spells all three thunk kinds the same way and tells
        // them apart only by the adjustment groups: one plain offset is a
        // non-virtual thunk, one virtual offset is a virtual thunk, and two
        // groups are a covariant return thunk.
        let parts = split_top(&args);
        let Some(target) = parts.last() else { return d.to_string() };
        let kind = match parts.len() {
            2 if parts[0].starts_with("{virtual offset") => "virtual thunk to",
            2 => "non-virtual thunk to",
            3 => "covariant return thunk to",
            _ => return d.to_string(),
        };
        return format!("{kind} {target}");
    }
    d.to_string()
}

/// The argument text of `head(...)`, when `s` is exactly that.
fn paren_arg(s: &str, head: &str) -> Option<String> {
    let rest = s.strip_prefix(head)?.strip_prefix('(')?.strip_suffix(')')?;
    Some(rest.to_string())
}

/// Split on top-level commas — the adjustment groups carry their own.
fn split_top(s: &str) -> Vec<String> {
    let (mut out, mut depth, mut cur) = (Vec::new(), 0i32, String::new());
    for c in s.chars() {
        match c {
            '(' | '{' | '<' | '[' => depth += 1,
            ')' | '}' | '>' | ']' => depth -= 1,
            ',' if depth == 0 => {
                out.push(cur.trim().to_string());
                cur = String::new();
                continue;
            }
            _ => {}
        }
        cur.push(c);
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

#[cfg(test)]
mod tests {

    /// Every one of these is what `c++filt` prints for the same symbol. The
    /// demangler this wraps spells the special names in its own brace syntax,
    /// which is readable but matches nothing else — including the conventional
    /// `typeinfo for` it already emitted, so its output disagreed with itself.
    #[test]
    fn the_itanium_special_names_read_the_way_the_c_plus_plus_world_writes_them() {
        for (mangled, want) in [
            ("_ZTV6QImage", "vtable for QImage"),
            ("_ZTVN10__cxxabiv117__class_type_infoE", "vtable for __cxxabiv1::__class_type_info"),
            ("_ZTT6QImage", "VTT for QImage"),
            ("_ZTI6QImage", "typeinfo for QImage"),
            ("_ZTS6QImage", "typeinfo name for QImage"),
            ("_ZThn16_N6QImage3fooEv", "non-virtual thunk to QImage::foo()"),
            ("_ZTv0_n24_N6QImage3fooEv", "virtual thunk to QImage::foo()"),
            ("_ZTch0_h16_N6QImage3fooEv", "covariant return thunk to QImage::foo()"),
            ("_ZTcv0_n24_v0_n32_N6QImage3fooEv", "covariant return thunk to QImage::foo()"),
            ("_ZGVZN6QImage4dataEvE1x", "guard variable for QImage::data()::x"),
            ("_ZN6QImage6formatEv", "QImage::format()"),
        ] {
            assert_eq!(demangle(mangled), want, "{mangled}");
        }
    }

    #[test]
    fn a_brace_form_this_does_not_recognise_is_left_alone() {
        // A wrong translation is worse than an unfamiliar one.
        assert_eq!(gnu_special_name("{something new(x)}"), "{something new(x)}");
        assert_eq!(gnu_special_name("{virtual override thunk(a, b, c, d)}"), "{virtual override thunk(a, b, c, d)}");
        assert_eq!(gnu_special_name("QImage::format()"), "QImage::format()");
    }
    use super::*;

    #[test]
    fn demangles_a_legacy_rust_symbol() {
        assert_eq!(demangle("_ZN3foo3barE"), "foo::bar");
    }

    #[test]
    fn demangles_an_itanium_cpp_symbol() {
        assert_eq!(demangle("_Z3fooi"), "foo(int)");
    }

    #[test]
    fn demangles_an_msvc_symbol() {
        // `int __cdecl foo(int)`
        assert_eq!(demangle("?foo@@YAHH@Z"), "int __cdecl foo(int)");
    }

    #[test]
    fn member_function_class_identifies_only_non_static_members() {
        // A non-static member (`QEAA` = public) → its class is the `this` type.
        assert_eq!(
            member_function_class("?flush@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@XZ").as_deref(),
            Some("std::basic_ostream<char,struct std::char_traits<char> >")
        );
        // A free function (`YA`) has no `this` — must return None.
        assert_eq!(member_function_class("?uncaught_exception@std@@YA_NXZ"), None);
        assert_eq!(member_function_class("?foo@@YAHH@Z"), None);
        // A static member (`SA`) has no `this` either.
        assert_eq!(member_function_class("?max@?$numeric_limits@H@std@@SAHXZ"), None);
        // Not an MSVC symbol at all.
        assert_eq!(member_function_class("CreateFileW"), None);
    }

    #[test]
    fn an_itanium_const_member_proves_its_own_class() {
        // `QPixmap::isNull() const` — const-qualified, so never a static.
        assert_eq!(member_function_class("_ZNK7QPixmap6isNullEv").as_deref(), Some("QPixmap"));
        // Volatile counts for the same reason.
        assert!(itanium_cv_qualified("_ZNV3Foo3barEv"));
        // A plain `_ZN…` says nothing: it may be a static member.
        assert_eq!(member_function_class("_ZN15QGuiApplication7paletteEv"), None);
        assert!(!itanium_cv_qualified("_ZN7QPixmapC1Ev"));
        // A free function is not a member however it is spelled.
        assert_eq!(member_function_class("_Z8helper_fv"), None);
        // Nested classes keep their full scope.
        assert_eq!(
            member_function_class("_ZNK2ns3Out2In3getEv").as_deref(),
            Some("ns::Out::In")
        );
    }

    #[test]
    fn last_scope_splits_on_the_last_top_level_separator() {
        assert_eq!(last_scope("QPixmap::isNull"), Some(("QPixmap", "isNull")));
        assert_eq!(last_scope("Foo<ns::Bar>::get"), Some(("Foo<ns::Bar>", "get")));
        // The trap a plain rsplit_once falls into: a member function template
        // whose own template argument is scope-qualified.
        assert_eq!(last_scope("Foo::bar<ns::Baz>"), Some(("Foo", "bar<ns::Baz>")));
        assert_eq!(last_scope("QTextStream::operator<<"), Some(("QTextStream", "operator<<")));
        assert_eq!(last_scope("free_function"), None);
    }

    #[test]
    fn a_name_is_cut_at_the_list_it_ends_in() {
        assert_eq!(parameter_list("QPixmap::QPixmap(int, int)"), Some(("QPixmap::QPixmap", "int, int")));
        assert_eq!(parameter_list("ns::f(int) const"), Some(("ns::f", "int")));
        assert_eq!(parameter_list("X::operator()()"), Some(("X::operator()", "")));
        assert_eq!(parameter_list("my_operator()"), Some(("my_operator", "")));
        assert_eq!(parameter_list("X::operator()"), None);
        assert_eq!(parameter_list("ns::(anonymous namespace)"), None);
        assert_eq!(parameter_list("<A as Into<B, ()>>::into"), None);
        assert_eq!(without_parameters("outer(int)::{lambda(char)#1}::operator()(char) const"), "outer(int)::{lambda(char)#1}::operator()");
        // Both demanglers' own output, not a spelling of ours.
        assert_eq!(qualified_name_only("_ZN12_GLOBAL__N_15resetEi").as_deref(), Some("(anonymous namespace)::reset"));
        assert_eq!(parameter_list(&demangle("_Z4workPFviE.cold")).map(|(_, p)| p), Some("void (*)(int)"));
    }

    #[test]
    fn leaves_an_unrecognized_name_untouched() {
        assert_eq!(demangle("kernel32!CreateFileW"), "kernel32!CreateFileW");
        assert_eq!(demangle("sub_140001063"), "sub_140001063");
    }
}

