//! What C makes of a value the machine takes for a number.
//!
//! `add` adds bytes. C steps a pointer by the size of what it points at: of an `item *items`
//! whose items have sixteen bytes, `items + 0x10` is the sixteenth item, where the machine
//! is at the second. And a pointer has no `&`, `>>` or `*` in C at all. So an operand that is
//! a pointer to C says it is one of bytes, or a number.

use n0xis_arch::{BinOp, CallTarget, MicroExpr};

use super::{as_slot_call, c_type, stepped_address, LocalDecl, Place, RenderNames};
use crate::signatures::{known_signature, KnownSignature};

/// How C reads a value that stands in a sum.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum InC {
    #[default]
    Number,
    /// Of a type known by its name alone: `HANDLE`, an enum, a field the user defined.
    ByName,
    /// A pointer that steps by one byte.
    ToBytes,
    /// A pointer that steps by more, or by what nobody says.
    ToMore,
}

/// Types whose arithmetic is a number's.
const NUMBERS: &[&str] = &[
    "char", "short", "int", "long", "signed", "unsigned", "bool", "_Bool", "float", "double", "wchar_t", "char16_t", "char32_t",
    "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "size_t", "ssize_t", "ptrdiff_t",
    "intptr_t", "uintptr_t", "BYTE", "WORD", "DWORD", "BOOL", "INT", "UINT", "LONG", "ULONG", "LONGLONG", "ULONGLONG", "DWORD64",
    "SIZE_T", "NTSTATUS", "HRESULT",
];

/// What a pointer that steps by one byte points at.
const BYTES: &[&str] = &["void", "char", "int8_t", "uint8_t", "bool", "_Bool", "BYTE"];

impl InC {
    /// By the text of a declaration's type.
    pub(super) fn declared(ty: &str) -> InC {
        let mut words = ty
            .split(|c: char| !(c.is_alphanumeric() || c == '_' || c == ':'))
            .filter(|w| !w.is_empty() && !matches!(*w, "const" | "volatile" | "restrict"));
        if !ty.contains(['*', '&', '[', '(']) {
            return if words.all(|w| NUMBERS.contains(&w)) { InC::Number } else { InC::ByName };
        }
        let one = ty.matches('*').count() == 1 && !ty.contains(['&', '[', '(']);
        let of_a_byte = words.clone().any(|w| BYTES.contains(&w)) && words.all(|w| BYTES.contains(&w) || matches!(w, "signed" | "unsigned"));
        if one && of_a_byte { InC::ToBytes } else { InC::ToMore }
    }

    /// By the name a constant prints as, where it is an address of something: `&table`,
    /// `"text"`, `L"text"`.
    fn named(name: &str) -> InC {
        if name.starts_with('"') { InC::ToBytes } else { InC::ToMore }
    }

    pub(super) fn is_pointer(self) -> bool {
        matches!(self, InC::ToBytes | InC::ToMore)
    }
}

/// What the table of known functions says of this callee.
pub(super) fn signature_of(target: &CallTarget, names: &RenderNames) -> Option<&'static KnownSignature> {
    if let Some(name) = as_slot_call(target).and_then(|slot| names.slot_names.get(&slot)) {
        return known_signature(name.rsplit('!').next().unwrap_or(name));
    }
    match target {
        CallTarget::Direct { va } => names.known_sig_for(*va),
        CallTarget::Indirect(_) | CallTarget::Intrinsic(_) => None,
    }
}

impl RenderNames {
    /// How C reads what `e` prints as.
    pub(super) fn in_c(&self, e: &MicroExpr) -> InC {
        if self.unsaid_frame_address(e).is_some() {
            return self.slot_at(e).map_or(InC::ToMore, |slot| self.address_of_slot(slot));
        }
        match e {
            MicroExpr::Var(name) if self.typed.is_empty() => InC::Number,
            MicroExpr::Var(name) => self.typed.get(&self.user_override(self.var_display(name))).copied().unwrap_or_default(),
            MicroExpr::Const { value, .. } => self.number_name(*value).map_or(InC::Number, |name| InC::named(&name)),
            MicroExpr::Load { addr, bits, .. } => {
                let whole = self.word_bits.is_none_or(|word| word == *bits);
                match Place::of(addr, self) {
                    Some(Place::Local { offset, .. }) => match self.local_decls.as_ref().and_then(|decls| decls.get(&(offset as i64))) {
                        Some(LocalDecl::ByUser(kind)) => *kind,
                        _ => InC::Number,
                    },
                    Some(Place::NamedField(_)) if whole => InC::ByName,
                    Some(Place::VtablePointer { .. }) if whole => InC::ToMore,
                    _ => InC::Number,
                }
            }
            MicroExpr::AddrOf(inner) => match inner.as_ref() {
                MicroExpr::Const { value, .. } => self.address_name(*value).map_or(InC::ToBytes, |name| InC::named(&name)),
                other => match Place::of(other, self) {
                    Some(Place::Local { offset, .. }) => self.address_of_slot(offset as i64),
                    Some(Place::Part { .. }) => InC::ToBytes,
                    Some(_) => InC::ToMore,
                    None if matches!(other, MicroExpr::Binary(..) | MicroExpr::Unary(..) | MicroExpr::Cast { .. }) => self.in_c(other),
                    None => InC::ToMore,
                },
            },
            MicroExpr::Binary(BinOp::Add | BinOp::Sub, ..) if stepped_address(e, self).is_some() => InC::ToBytes,
            // As [`super::operation`] prints it.
            MicroExpr::Binary(BinOp::Add, l, r) if self.in_c(l).is_pointer() || self.in_c(r).is_pointer() => InC::ToBytes,
            MicroExpr::Binary(BinOp::Sub, l, r) if self.in_c(l).is_pointer() && !self.in_c(r).is_pointer() => InC::ToBytes,
            MicroExpr::Select { a, b, .. } => self.in_c(a).max(self.in_c(b)),
            MicroExpr::Call { target, .. } => signature_of(target, self).and_then(|sig| sig.ret).map_or(InC::Number, InC::declared),
            _ => InC::Number,
        }
    }

    /// Does the address of this slot step by bytes in C?
    pub(super) fn steps_by_bytes(&self, slot: i64) -> bool {
        matches!(self.address_of_slot(slot), InC::ToBytes)
    }

    /// `&local_0`. The address of a whole part prints as its first byte's in a sum
    /// ([`super::stepping`]); that of a slot no declaration is printed of steps by what
    /// nobody says.
    fn address_of_slot(&self, slot: i64) -> InC {
        let declared = self.local_decls.as_ref().and_then(|decls| decls.get(&slot));
        let of_bytes = self.parts.contains_key(&slot) || matches!(declared, Some(LocalDecl::Inferred { bits: 8, .. }));
        if of_bytes { InC::ToBytes } else { InC::ToMore }
    }

    /// `text`, which is `e`, as the number it is to the machine.
    pub(super) fn number(&self, e: &MicroExpr, text: String) -> String {
        match self.in_c(e) {
            InC::Number => text,
            _ => format!("({}){text}", c_type(self.word_bits.unwrap_or(64), false)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::render_expr;
    use super::*;
    use crate::typeinfer::{CType, LocalVar, ParamInfo, RecoveredSignature, ReturnType, TypeArtifact};

    #[test]
    fn a_declared_type_says_how_far_a_step_goes() {
        for ty in ["uint64_t", "unsigned int", "const char", "double", "DWORD"] {
            assert_eq!(InC::declared(ty), InC::Number, "{ty}");
        }
        for ty in ["void *", "const void*", "char *", "unsigned char *", "uint8_t * const"] {
            assert_eq!(InC::declared(ty), InC::ToBytes, "{ty}");
        }
        for ty in ["item*", "struct item *", "unsigned *", "uint32_t *", "char **", "void (*)(int)", "ns::Thing *", "uint8_t (*)[16]"] {
            assert_eq!(InC::declared(ty), InC::ToMore, "{ty}");
        }
        for ty in ["HANDLE", "LPVOID", "color"] {
            assert_eq!(InC::declared(ty), InC::ByName, "{ty}");
        }
    }

    /// `rdi` is an `item *` and `rdx` a `void *` in the signature, and `local_10` an `item *`
    /// by the user's word.
    fn names() -> RenderNames {
        let param = |reg, name: Option<&str>| ParamInfo { reg, name: reg.into(), ty: CType { bits: 64, signed: false, name: name.map(str::to_string) } };
        let types = TypeArtifact {
            locals: vec![LocalVar { offset: 0x10, name: "local_10".into(), size_bits: 64, signed: false, floating: false, access_count: 1, type_override: Some("item *".into()), elements: None, unbounded: false }],
            structs: vec![],
            signature: RecoveredSignature { ret: ReturnType::Unknown, params: vec![param("rdi", Some("item *")), param("rsi", None), param("rdx", Some("void *"))], ret_registers: vec![], params_known: true, variadic: false, stack_from: 0 },
        };
        RenderNames::new(&[], &crate::UnnamedFunction::Address).with_word_bits(Some(64)).with_types(&types)
    }

    /// The bytes add numbers. `rdi + (rsi << 4)` of an `item *rdi` is `rsi << 4` items on to
    /// C, and `&`, `>>` or a product of a pointer is no C at all.
    #[test]
    fn a_pointer_in_a_sum_steps_by_bytes_and_is_a_number_elsewhere() {
        let var = |v: &str| MicroExpr::var(v);
        let number = |n| MicroExpr::constant(n, 64);
        let local = || MicroExpr::load(MicroExpr::binary(BinOp::Add, var("rsp"), number(0x10)), 64, false);
        let names = names();
        for (op, l, r, text) in [
            (BinOp::Add, var("rdi.0"), var("rsi.0"), "((uint8_t*)rdi + rsi)"),
            (BinOp::Add, var("rsi.0"), var("rdi.0"), "(rsi + (uint8_t*)rdi)"),
            (BinOp::Sub, var("rdi.0"), number(8), "((uint8_t*)rdi - 0x8)"),
            (BinOp::Sub, var("rsi.0"), var("rdi.0"), "(rsi - (uint64_t)rdi)"),
            (BinOp::Sub, var("rdi.0"), var("rdx.0"), "((uint64_t)rdi - (uint64_t)rdx)"),
            (BinOp::Add, var("rdi.0"), var("rdx.0"), "((uint8_t*)rdi + (uint64_t)rdx)"),
            (BinOp::Add, var("rdx.0"), number(8), "(rdx + 0x8)"),
            (BinOp::And, var("rdx.0"), number(7), "((uint64_t)rdx & 0x7)"),
            (BinOp::Shr, var("rdi.0"), number(4), "((uint64_t)rdi >> 0x4)"),
            (BinOp::Shl, var("rdi.0"), number(4), "((uint64_t)rdi << 0x4)"),
            (BinOp::Mul, var("rdi.0"), number(3), "((uint64_t)rdi * 0x3)"),
            (BinOp::Add, local(), number(8), "((uint8_t*)local_10 + 0x8)"),
            (BinOp::And, MicroExpr::binary(BinOp::Add, var("rdi.0"), number(15)), number(-16), "((uint64_t)((uint8_t*)rdi + 0xf) & -0x10)"),
            (BinOp::Add, var("rsi.0"), number(8), "(rsi + 0x8)"),
        ] {
            assert_eq!(render_expr(&MicroExpr::binary(op, l, r), &names), text);
        }
        let access = MicroExpr::load(MicroExpr::binary(BinOp::Add, var("rdi.0"), var("rsi.0")), 32, false);
        assert_eq!(render_expr(&access, &names), "*(uint32_t*)(((uint8_t*)rdi + rsi))");
    }
}
