// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Live validation of the NativeAOT reader against a real shipped .NET
//! NativeAOT image.
//!
//! The image is **not** committed and is **not** named here: point
//! `N0XIS_AOT_TEST_DLL` at any NativeAOT-published `.dll`. An instrument that
//! needs an input from the environment, like every `oracle` test: built only
//! with the `oracle` feature, and a missing variable is a failure, not a skip
//! (`scripts/gate.py` says "not run" for it when the variable is unset). This
//! test used to return early and print "ok" when the variable was absent.
//!
//! What it holds the names to needs nothing named from the image: every name
//! is clean, both sources contribute, and every InvokeMap name's owner is
//! judged by the image's own vtables ([`n0xis_core::audit_invoke_owners`]) — a
//! virtual method's body sits in the vtable of its declaring type and of the
//! types derived from it, so a body named after any other type was named
//! wrong. Before the owner was read the way the runtime reads it, a method
//! record shared by several types was named after whichever type's list held
//! it; on a 73 MB .NET 10 image that put 12 035 of the 14 214 bodies the
//! vtables can judge under a type they contradict, and this test failed on
//! that count with the owner rule reverted to it.

#![cfg(feature = "oracle")]

use std::path::PathBuf;

fn image() -> PathBuf {
    let dll = std::env::var("N0XIS_AOT_TEST_DLL").expect("N0XIS_AOT_TEST_DLL names a NativeAOT-published .dll");
    let dll = PathBuf::from(dll);
    assert!(dll.exists(), "N0XIS_AOT_TEST_DLL names {}, which does not exist", dll.display());
    dll
}

#[test]
fn resolves_managed_names_from_a_nativeaot_image() {
    let dll = image();
    let pe = n0xis_sources::ImageSource::load(dll.as_path()).expect("load pe");
    let art = n0xis_core::parse_aot(&pe, pe.image_base()).expect("parse aot");

    eprintln!(
        "header_rva=0x{:x} version={} methods={} embedded=0x{:x}({}) map=0x{:x}({})",
        art.header_rva,
        art.version,
        art.method_count,
        art.embedded_metadata.rva,
        art.embedded_metadata.size,
        art.rva_to_token.rva,
        art.rva_to_token.size,
    );
    assert!(art.method_count > 100, "expected a populated map");

    // Every entry resolves to a clean, fully-qualified managed name.
    assert_eq!(
        art.symbols.iter().filter(|s| s.name.is_ascii()).count(),
        art.symbols.len(),
        "some names failed to resolve to clean ASCII"
    );
    eprintln!(
        "[diag] method_count={} stacktrace={} invoke={} invoke_refused={}",
        art.method_count, art.stacktrace_count, art.invoke_count, art.invoke_refused
    );
    // Both sources resolve end to end: the stack-trace table and the invoke
    // map each contribute at least one entry, and every entry is a clean,
    // fully-qualified managed name. Asserting on *counts per source* rather
    // than on particular symbols keeps the check valid for any NativeAOT image.
    assert!(art.stacktrace_count > 0, "no stack-trace names resolved");
    assert!(art.invoke_count > 0, "no invoke-map names resolved");
    assert!(
        art.symbols.iter().any(|s| s.name.contains('.')),
        "expected fully-qualified managed names"
    );
}

#[test]
fn every_invoke_name_owner_is_where_the_vtables_put_its_body() {
    let dll = image();
    let pe = n0xis_sources::ImageSource::load(dll.as_path()).expect("load pe");
    let audit = n0xis_core::audit_invoke_owners(&pe, pe.image_base()).expect("audit");
    eprintln!(
        "[audit] named={} refused={} method_tables={} with_slots={} judged={} on_chain={} off_chain={} both_sources={} sources_differ={}",
        audit.invoke_named,
        audit.invoke_refused,
        audit.method_tables,
        audit.method_tables_with_slots,
        audit.judged,
        audit.owner_on_chain,
        audit.owner_off_chain,
        audit.both_sources,
        audit.sources_differ,
    );
    for (rva, st, inv) in &audit.differ_examples {
        eprintln!("[audit] sources differ at 0x{rva:x}: stack-trace {st} / invoke {inv}");
    }
    // The audit has something to judge: a comparison that judged nothing
    // would pass whatever the names were.
    assert!(audit.method_tables_with_slots > 0, "no TypeMap MethodTable has a vtable slot");
    assert!(audit.judged > 0, "no named body sits in a vtable: nothing was judged");
    assert_eq!(
        audit.owner_off_chain, 0,
        "{} of {} judged bodies are named after a type that neither holds them in its vtable nor is a base of one that does, e.g. {:x?}",
        audit.owner_off_chain, audit.judged, audit.off_chain_examples
    );
}

/// The prototype read from each signature agrees with what the method's own
/// name fixes, which the reader of the types does not look at: a constructor
/// takes `this` and a static constructor does not; and the return type's
/// kind agrees with how the listing spells it, which is read by the
/// formatter rather than by the classifier.
#[test]
fn declared_prototypes_agree_with_what_the_names_fix() {
    use n0xis_contracts::{DeclaredType, Scalar};
    let dll = image();
    let pe = n0xis_sources::ImageSource::load(dll.as_path()).expect("load pe");
    let art = n0xis_core::parse_aot(&pe, pe.image_base()).expect("parse aot");
    let ctors: Vec<_> = art.symbols.iter().filter(|s| s.name.ends_with("..ctor")).collect();
    let cctors: Vec<_> = art.symbols.iter().filter(|s| s.name.ends_with("..cctor")).collect();
    eprintln!("[diag] constructors {} static constructors {}", ctors.len(), cctors.len());
    assert!(ctors.len() > 10 && !cctors.is_empty(), "the image has constructors of both kinds to judge by");
    let static_ctors: Vec<_> = ctors.iter().filter(|s| !s.prototype.instance).map(|s| &s.display).take(5).collect();
    assert!(static_ctors.is_empty(), "a constructor without `this`: {static_ctors:?}");
    let instance_cctors: Vec<_> = cctors.iter().filter(|s| s.prototype.instance).map(|s| &s.display).take(5).collect();
    assert!(instance_cctors.is_empty(), "a static constructor with `this`: {instance_cctors:?}");

    let mut seen = std::collections::BTreeMap::new();
    for s in &art.symbols {
        let want = match s.return_type.as_str() {
            "Void" => Some(DeclaredType::Void),
            "Boolean" => Some(DeclaredType::Scalar(Scalar::Bool)),
            "Int32" => Some(DeclaredType::Scalar(Scalar::I32)),
            "String" => Some(DeclaredType::Pointer("String".into())),
            "Object" => Some(DeclaredType::Pointer("Object".into())),
            _ => None,
        };
        if let Some(want) = want {
            *seen.entry(s.return_type.clone()).or_insert(0usize) += 1;
            assert_eq!(s.prototype.ret, want, "{}", s.display);
        }
    }
    eprintln!("[diag] return types judged: {seen:?}");
    assert_eq!(seen.len(), 5, "every judged spelling occurs in the image: {seen:?}");
}
