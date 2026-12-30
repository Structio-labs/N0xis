// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! A function's prototype as the image declares it
//! ([`n0xis_sources::SymbolProvider::declared_prototype`]: a NativeAOT image's
//! method metadata), turned into what the passes here speak: a return type for
//! the function's own signature, and how much of the return register a call to
//! it defines. One door, so a function's printed return and what its callers
//! take from it cannot be read from the metadata in two ways.
//!
//! The metadata outranks what the code shows. A `bool` method ends in
//! `mov eax, 1` on one path and `xor eax, eax` on another, which the width
//! rule reads as 32 bits; a `void` method that last called a function returning
//! something leaves that in `rax`, which reads as a value. The table that
//! names the method states both, and nothing in the bytes can be more certain.
//! Where it names a type whose layout is not read here (a value type, a
//! generic parameter), it gives no width, and the code's answer stands.

use n0xis_arch::Bits;
use n0xis_contracts::{DeclaredPrototype, DeclaredType, Va};

use crate::ssa::Defines;
use crate::typeinfer::{CType, ReturnType};
use crate::Ctx;

/// The prototype declared for the function starting exactly at `va`.
pub(crate) fn declared_at(ctx: &Ctx, va: Va) -> Option<DeclaredPrototype> {
    ctx.symbols?.declared_prototype(va)
}

/// The register that carries `this` into the function starting at `va`, where the
/// image declares it an instance method: the first integer argument register.
///
/// A parameter by declaration, whether or not the body reads it: the prototype
/// states the signature, and every caller passes `this` there. A non-capturing
/// lambda is an instance method of the compiler's singleton whose body never
/// reads `rcx`, and its prototype printed `(void)`. One door for both what the
/// parameter list holds and what the parameter is named.
pub(crate) fn this_register(ctx: &Ctx, va: Va) -> Option<&'static str> {
    declared_at(ctx, va).filter(|d| d.instance)?;
    crate::typeinfer::abi_arg_regs(ctx).first().copied()
}

/// The return type a declaration states, on a target whose pointers are
/// `word` bits; `None` where it names a type without a width here.
pub(crate) fn return_type(ret: &DeclaredType, word: Bits) -> Option<ReturnType> {
    Some(match ret {
        DeclaredType::Void => ReturnType::Void,
        DeclaredType::Scalar(s) => {
            let bits = Bits::from(s.bits(u16::try_from(word).ok()?));
            ReturnType::Known(CType { bits, signed: s.signed(), name: Some(s.c_name().to_string()) })
        }
        DeclaredType::Pointer(to) => ReturnType::Known(CType { bits: word, signed: false, name: Some(pointer_spelling(to)) }),
        DeclaredType::Opaque(_) => return None,
    })
}

/// `String` → `String *`; a name C cannot spell (`Int32[]`, `List`1`) is made
/// an identifier the way a callee's name is.
fn pointer_spelling(to: &str) -> String {
    let ident = crate::render::c_identifier(to);
    if ident.is_empty() { "void *".to_string() } else { format!("{ident} *") }
}

/// What a call to a function so declared leaves in the integer return
/// register, `None` where the declaration says nothing about it (a float comes
/// back elsewhere; a value type's layout is not known). A narrow integer comes
/// back extended by the callee, so the bits above it are stated, not garbage:
/// on a 73 MB .NET 10 image, the return paths read of sampled `bool`, byte
/// and UTF-16 methods end in `mov eax, 0|1`, `xor eax, eax`, `setcc` then
/// `movzx eax, al`, or `movzx eax, …`, and those of signed ones in `movsx rax,
/// …`, or 32-bit arithmetic closed by `cwde`; 24 of 27 call sites of `bool`
/// methods test `eax` after the call, none `al` alone. So a `bool` is what the
/// code shows for `movzx eax, al`: 8 bits, extended.
pub(crate) fn defines(ret: &DeclaredType, word: Bits) -> Option<Defines> {
    match ret {
        DeclaredType::Scalar(s) if !s.is_float() => {
            Some(Defines { bits: Bits::from(s.bits(u16::try_from(word).ok()?)), signed: s.signed(), extended: false, whole: true, over: None })
        }
        DeclaredType::Pointer(_) => Some(Defines::full(word)),
        _ => None,
    }
}

/// A comment for the signature line where the declaration names a type the
/// line cannot show: the type printed is the code's, and the metadata's name
/// for it is said beside it.
pub(crate) fn unshown_return(ret: &DeclaredType) -> Option<&str> {
    match ret {
        DeclaredType::Opaque(name) if !name.is_empty() => Some(name),
        _ => None,
    }
}
