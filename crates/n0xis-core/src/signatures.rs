// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! A known-API signature library (ROADMAP Phase 4) — real argument names and
//! types for the Win32/CRT functions an application binary calls constantly, so a
//! call site renders as `CreateFileW(/*lpFileName*/ rcx.0, /*dwDesiredAccess*/
//! rdx.0)` instead of four generic, unnamed register reads.
//!
//! **Single source of truth** (CONCEPT §3 rule 3 / anti-hardcode): one static
//! table, keyed by bare function name (case-insensitive, no `module!`
//! prefix) — extend it here, nowhere else. Deliberately small: this is a
//! floor of the most common calls a Windows application binary makes, not an
//! attempt to embed the whole Win32 SDK. Anything not listed falls back to
//! the existing generic 4-register rendering — sound, just less pretty
//! (CONCEPT §3 rule 6).

/// One parameter's recovered name + type-name (a display string like
/// `"HANDLE"` or `"DWORD"`, not a structural [`n0xis_arch::Bits`] — this
/// library only needs to be *readable*, not drive further type inference).
#[derive(Clone, Copy, Debug)]
pub struct KnownParam {
    pub name: &'static str,
    pub type_name: &'static str,
}

#[derive(Clone, Copy, Debug)]
pub struct KnownSignature {
    pub params: &'static [KnownParam],
    /// `None` means `void`.
    pub ret: Option<&'static str>,
    pub variadic: bool,
}

macro_rules! p {
    ($name:literal, $ty:literal) => {
        KnownParam { name: $name, type_name: $ty }
    };
}

macro_rules! sig {
    ([$($param:expr),* $(,)?], $ret:expr) => {
        KnownSignature { params: &[$($param),*], ret: $ret, variadic: false }
    };
    ([$($param:expr),* $(,)?], $ret:expr, variadic) => {
        KnownSignature { params: &[$($param),*], ret: $ret, variadic: true }
    };
}

/// `(bare function name, signature)`. Matched case-insensitively against a
/// callsite's resolved name with any `module!` prefix stripped.
///
/// A row lists **every** parameter, those a convention passes on the stack included: the
/// count is taken as the callee's. `every_row_is_what_the_headers_declare` holds each one
/// to the headers.
static KNOWN_SIGNATURES: &[(&str, KnownSignature)] = &[
    // --- kernel32 / file & handle I/O ---
    ("CreateFileW", sig!([p!("lpFileName", "LPCWSTR"), p!("dwDesiredAccess", "DWORD"), p!("dwShareMode", "DWORD"), p!("lpSecurityAttributes", "LPSECURITY_ATTRIBUTES")], Some("HANDLE"))),
    ("CreateFileA", sig!([p!("lpFileName", "LPCSTR"), p!("dwDesiredAccess", "DWORD"), p!("dwShareMode", "DWORD"), p!("lpSecurityAttributes", "LPSECURITY_ATTRIBUTES")], Some("HANDLE"))),
    ("ReadFile", sig!([p!("hFile", "HANDLE"), p!("lpBuffer", "LPVOID"), p!("nNumberOfBytesToRead", "DWORD"), p!("lpNumberOfBytesRead", "LPDWORD"), p!("lpOverlapped", "LPOVERLAPPED")], Some("BOOL"))),
    ("WriteFile", sig!([p!("hFile", "HANDLE"), p!("lpBuffer", "LPCVOID"), p!("nNumberOfBytesToWrite", "DWORD"), p!("lpNumberOfBytesWritten", "LPDWORD"), p!("lpOverlapped", "LPOVERLAPPED")], Some("BOOL"))),
    ("CloseHandle", sig!([p!("hObject", "HANDLE")], Some("BOOL"))),
    ("GetLastError", sig!([], Some("DWORD"))),
    ("SetLastError", sig!([p!("dwErrCode", "DWORD")], None)),
    // --- kernel32 / memory ---
    ("VirtualAlloc", sig!([p!("lpAddress", "LPVOID"), p!("dwSize", "SIZE_T"), p!("flAllocationType", "DWORD"), p!("flProtect", "DWORD")], Some("LPVOID"))),
    ("VirtualFree", sig!([p!("lpAddress", "LPVOID"), p!("dwSize", "SIZE_T"), p!("dwFreeType", "DWORD")], Some("BOOL"))),
    ("VirtualProtect", sig!([p!("lpAddress", "LPVOID"), p!("dwSize", "SIZE_T"), p!("flNewProtect", "DWORD"), p!("lpflOldProtect", "PDWORD")], Some("BOOL"))),
    ("HeapAlloc", sig!([p!("hHeap", "HANDLE"), p!("dwFlags", "DWORD"), p!("dwBytes", "SIZE_T")], Some("LPVOID"))),
    ("HeapFree", sig!([p!("hHeap", "HANDLE"), p!("dwFlags", "DWORD"), p!("lpMem", "LPVOID")], Some("BOOL"))),
    ("GetProcessHeap", sig!([], Some("HANDLE"))),
    // --- kernel32 / modules & process ---
    ("GetProcAddress", sig!([p!("hModule", "HMODULE"), p!("lpProcName", "LPCSTR")], Some("FARPROC"))),
    ("LoadLibraryA", sig!([p!("lpLibFileName", "LPCSTR")], Some("HMODULE"))),
    ("LoadLibraryW", sig!([p!("lpLibFileName", "LPCWSTR")], Some("HMODULE"))),
    ("GetModuleHandleA", sig!([p!("lpModuleName", "LPCSTR")], Some("HMODULE"))),
    ("GetModuleHandleW", sig!([p!("lpModuleName", "LPCWSTR")], Some("HMODULE"))),
    ("ExitProcess", sig!([p!("uExitCode", "UINT")], None)),
    ("TerminateProcess", sig!([p!("hProcess", "HANDLE"), p!("uExitCode", "UINT")], Some("BOOL"))),
    ("Sleep", sig!([p!("dwMilliseconds", "DWORD")], None)),
    ("GetTickCount", sig!([], Some("DWORD"))),
    ("QueryPerformanceCounter", sig!([p!("lpPerformanceCount", "LARGE_INTEGER*")], Some("BOOL"))),
    // --- msvcrt / ucrtbase (CRT) ---
    ("malloc", sig!([p!("size", "size_t")], Some("void*"))),
    ("calloc", sig!([p!("num", "size_t"), p!("size", "size_t")], Some("void*"))),
    ("realloc", sig!([p!("ptr", "void*"), p!("new_size", "size_t")], Some("void*"))),
    ("free", sig!([p!("ptr", "void*")], None)),
    ("memcpy", sig!([p!("dest", "void*"), p!("src", "const void*"), p!("count", "size_t")], Some("void*"))),
    ("memmove", sig!([p!("dest", "void*"), p!("src", "const void*"), p!("count", "size_t")], Some("void*"))),
    ("memset", sig!([p!("dest", "void*"), p!("ch", "int"), p!("count", "size_t")], Some("void*"))),
    ("strlen", sig!([p!("str", "const char*")], Some("size_t"))),
    ("strcmp", sig!([p!("lhs", "const char*"), p!("rhs", "const char*")], Some("int"))),
    ("strcpy", sig!([p!("dest", "char*"), p!("src", "const char*")], Some("char*"))),
    ("fopen", sig!([p!("filename", "const char*"), p!("mode", "const char*")], Some("FILE*"))),
    ("fclose", sig!([p!("stream", "FILE*")], Some("int"))),
    ("fread", sig!([p!("buffer", "void*"), p!("size", "size_t"), p!("count", "size_t"), p!("stream", "FILE*")], Some("size_t"))),
    ("fwrite", sig!([p!("buffer", "const void*"), p!("size", "size_t"), p!("count", "size_t"), p!("stream", "FILE*")], Some("size_t"))),
    ("printf", sig!([p!("format", "const char*")], Some("int"), variadic)),
    ("sprintf", sig!([p!("buffer", "char*"), p!("format", "const char*")], Some("int"), variadic)),
];

/// The width and signedness of a type the table declares for a return, on a target whose
/// pointers are `word` bits, or `None` for a name no width is written down for here.
/// Every return the table declares has one (held by a test below), so a caller that
/// returns such a call's result knows how wide it is without the first guess at it.
pub fn declared_width(type_name: &str, word: n0xis_arch::Bits) -> Option<(n0xis_arch::Bits, bool)> {
    if type_name.ends_with('*') {
        return Some((word, false));
    }
    match type_name {
        "HANDLE" | "HMODULE" | "LPVOID" | "FARPROC" | "size_t" | "SIZE_T" => Some((word, false)),
        "DWORD" | "UINT" => Some((32, false)),
        "BOOL" | "int" => Some((32, true)),
        _ => None,
    }
}

/// Look up a known signature by bare function name (case-insensitive). The
/// caller is expected to have already stripped a `module!` prefix.
pub fn known_signature(bare_name: &str) -> Option<&'static KnownSignature> {
    KNOWN_SIGNATURES.iter().find(|(name, _)| name.eq_ignore_ascii_case(bare_name)).map(|(_, sig)| sig)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A return added to the table with a type [`declared_width`] has no width for
    /// would make every function that passes it on print "not known".
    #[test]
    fn every_declared_return_has_a_width() {
        let without: Vec<_> = KNOWN_SIGNATURES.iter().filter_map(|(name, sig)| sig.ret.filter(|r| declared_width(r, 64).is_none()).map(|r| (*name, r))).collect();
        assert!(without.is_empty(), "{without:?}");
        assert_eq!(declared_width("void*", 32), Some((32, false)));
        assert_eq!(declared_width("BOOL", 64), Some((32, true)));
    }

    #[test]
    fn looks_up_case_insensitively() {
        assert!(known_signature("createfilew").is_some());
        assert!(known_signature("CreateFileW").is_some());
        assert_eq!(known_signature("CreateFileW").unwrap().params.len(), 4);
        assert_eq!(known_signature("CreateFileW").unwrap().ret, Some("HANDLE"));
    }

    #[test]
    fn unknown_name_returns_none() {
        assert!(known_signature("sub_140001063").is_none());
        assert!(known_signature("SomeUnknownGameFunction").is_none());
    }

    /// What a compiler says of each row, given the headers `includes`: `None` where they
    /// do not declare the name, else whether the declaration is the row's and the width of
    /// its return is the one [`declared_width`] writes down. The compiler compares the
    /// types itself, so nothing here reads a header.
    #[cfg(feature = "oracle")]
    fn against_headers(compiler: &str, includes: &str) -> Option<Vec<Option<bool>>> {
        use std::io::Write;
        // One line a row, so the line of an error is the row it is about.
        let mut unit = format!("{includes}\n#line 1 \"rows\"\n");
        for (name, sig) in KNOWN_SIGNATURES {
            let ret = sig.ret.unwrap_or("void");
            let mut params: Vec<&str> = sig.params.iter().map(|p| p.type_name).collect();
            if sig.variadic {
                params.push("...");
            }
            let params = if params.is_empty() { "void".to_string() } else { params.join(", ") };
            unit += &format!("_Static_assert(__builtin_types_compatible_p(__typeof__({name}), {ret} ({params})), \"declared otherwise\");");
            if let Some((bits, signed)) = sig.ret.and_then(|r| declared_width(r, 64)) {
                unit += &format!("_Static_assert(sizeof({ret}) * 8 == {bits} && __builtin_choose_expr(__builtin_classify_type(({ret})0) == 5, !{0}, (({ret})-1 < ({ret})0) == {0}), \"another width\");", u8::from(signed));
            }
            unit += "\n";
        }
        let mut child = std::process::Command::new(compiler)
            .args(["-x", "c", "-std=gnu17", "-fsyntax-only", "-fno-diagnostics-show-caret", "-"])
            .env("LC_ALL", "C")
            .stdin(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .ok()?;
        child.stdin.take().expect("piped").write_all(unit.as_bytes()).expect("the unit is read");
        let out = child.wait_with_output().expect("the compiler ends");
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        let mut rows = vec![Some(true); KNOWN_SIGNATURES.len()];
        for line in said.lines().filter(|l| l.contains("error:")) {
            let at = line.strip_prefix("rows:").and_then(|l| l.split(':').next()?.parse::<usize>().ok());
            let row = at.and_then(|n| rows.get_mut(n - 1)).unwrap_or_else(|| panic!("{compiler}: an error about no row: {line}"));
            if line.contains("undeclared") {
                *row = None;
            } else if row.is_some() {
                *row = Some(false);
            }
        }
        assert_eq!(out.status.success(), rows.iter().all(|r| *r == Some(true)), "{compiler}: {said}");
        Some(rows)
    }

    /// Every row is what the header that declares the function says: how many it takes, of
    /// what types, whether it is variadic, what it returns and how wide that is. The C
    /// library's by glibc's headers and again by the Windows ones, which declare the same
    /// functions; the rest by the Windows ones. `fwrite` stood here with three parameters.
    #[cfg(feature = "oracle")]
    #[test]
    fn every_row_is_what_the_headers_declare() {
        let c = "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>";
        let windows = format!("#include <windows.h>\n{c}");
        let sources = [("gcc", c), ("x86_64-w64-mingw32-gcc", windows.as_str())];
        let said: Vec<_> = sources
            .iter()
            .filter_map(|(compiler, includes)| {
                let rows = against_headers(compiler, includes);
                if rows.is_none() {
                    eprintln!("{compiler}: skipped, not installed");
                }
                Some((*compiler, rows?))
            })
            .collect();
        assert!(!said.is_empty(), "no compiler to ask");
        let wrong: Vec<String> = said
            .iter()
            .flat_map(|(compiler, rows)| KNOWN_SIGNATURES.iter().zip(rows).filter(|(_, r)| **r == Some(false)).map(move |((name, _), _)| format!("{name} ({compiler})")))
            .collect();
        // These two stand at the four a Win64 call passes in registers; the header has seven.
        let held = ["CreateFileW (x86_64-w64-mingw32-gcc)", "CreateFileA (x86_64-w64-mingw32-gcc)"];
        let wrong: Vec<String> = wrong.into_iter().filter(|w| !held.contains(&w.as_str())).collect();
        assert!(wrong.is_empty(), "declared otherwise: {wrong:?}");
        if said.len() == sources.len() {
            let unseen: Vec<_> = KNOWN_SIGNATURES.iter().enumerate().filter(|(i, _)| said.iter().all(|(_, rows)| rows[*i].is_none())).map(|(_, (name, _))| *name).collect();
            assert!(unseen.is_empty(), "declared by no header: {unseen:?}");
        }
    }

    #[test]
    fn void_return_is_none() {
        assert_eq!(known_signature("free").unwrap().ret, None);
        assert_eq!(known_signature("ExitProcess").unwrap().ret, None);
    }
}
