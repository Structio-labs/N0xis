// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! The `doctor` environment/readiness report, in one place.
//!
//! Both front doors ask the same question — "is this build ready, and what can
//! it decode?" — and must give the same answer. They did not: the MCP door
//! carried a hand-written copy that reported one decoder engine (x64 only) and
//! omitted the arm64 check and the `roadmap` field the CLI emits, so an agent
//! got a less-capable answer than a human at the CLI. This is the single
//! builder both doors now call, so the report cannot drift again.
//!
//! It reports *capabilities* (every decoder this build links) rather than a phase
//! list on purpose — same reasoning as `guide`, which is generated from the
//! clap tree rather than hand-maintained: a status baked into a binary drifts
//! from the document that owns it (ROADMAP.md).

use n0xis_arch::{Arch, Arm32, Arm64, X64};
use serde_json::{Value, json};

/// The canonical `n0xis.doctor.v1` data payload. Callers wrap it in
/// `Response::success(schema::v1::DOCTOR, ...)` and emit it their own way.
pub fn payload() -> Value {
    let x64 = X64::new();
    let arm64 = Arm64::new();
    let arm32 = Arm32::a32();
    let thumb = Arm32::thumb();
    let project = n0xis_project::resolve();
    let (proj_ok, proj_dir, proj_local) = match &project {
        Ok(p) => (true, p.dir.display().to_string(), p.is_local),
        Err(_) => (false, String::new(), false),
    };
    json!({
        "status": "ready",
        "checks": {
            "arch_x64": { "ok": true, "name": x64.name() },
            "arch_arm64": { "ok": true, "name": arm64.name() },
            "arch_arm32": { "ok": true, "name": arm32.name() },
            "arch_thumb": { "ok": true, "name": thumb.name() },
            "arch_wasm": { "ok": true, "name": "wasm" },
            "decoder": { "ok": true, "engines": ["iced-x86 (x64, x86)", "disarm64 (arm64)", "yaxpeax-arm (arm32, thumb)", "n0xis-wasm (wasm, decode only)"] },
            "project_resolves": { "ok": proj_ok, "dir": proj_dir, "local": proj_local },
        },
        // Deliberately not a phase list. The previous value ("Phases 1-7
        // complete") was stale the moment Phase 8 landed and stayed stale for
        // four more phases, because a status baked into a binary drifts from
        // the document that owns it. Same reasoning as `guide`, which is
        // generated from the clap tree rather than hand-maintained.
        "roadmap": "ROADMAP.md says what is planned and docs/SUPPORT.md what is known to be wrong; this build reports its own commands via `guide` and `capability list`",
    })
}

#[cfg(test)]
mod tests {
    /// Every instruction set `--arch` accepts, and a module's own, is in the
    /// report under the name it is asked for by. ARM32, Thumb and WebAssembly
    /// decoded for months while `doctor` listed two decoders.
    #[test]
    fn doctor_names_every_instruction_set_this_build_decodes() {
        let payload = super::payload();
        let checks = payload["checks"].as_object().expect("checks");
        let names: Vec<&str> = checks.iter().filter(|(k, _)| k.starts_with("arch_")).filter_map(|(_, v)| v["name"].as_str()).collect();
        let engines = checks["decoder"]["engines"].to_string();
        for asked in ["x64", "arm64", "arm32", "thumb"] {
            let arch = crate::resolve_arch(Some(asked)).expect("an arch this build has");
            assert!(names.contains(&arch.name()), "no check for {asked}: {names:?}");
            assert!(engines.contains(asked), "no decoder named for {asked}: {engines}");
        }
        assert!(names.contains(&"wasm") && engines.contains("wasm"), "{names:?} {engines}");
    }
}
