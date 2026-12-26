# Contributing to N0xis

N0xis is public but early (see [README.md](README.md) for current status). This
document explains how work gets found, claimed, and reviewed.

## Where the rules come from

- **[docs/PRODUCT_POLICY.md](docs/PRODUCT_POLICY.md)** — the non-negotiable
  design rules (modularity, no hardcoding, the CLI and its JSON as the interface, sound over complete).
  Read this before writing code; PRs that violate it get sent back regardless of
  how well they otherwise work.
- **[CONCEPT.md](CONCEPT.md)** — why the architecture is shaped the way it is
  (the crate boundaries, the pass model, the contract-first design).
- **[ROADMAP.md](ROADMAP.md)** — what is being worked on, what comes next, and the
  list of what is open.
- **[docs/HISTORY.md](docs/HISTORY.md)** — how it was built, phase by phase, with
  what was left out and why. Read the part about the code you are going to touch;
  it is a record of its time, so check it against the code.

## How to build and test it

See [README.md#install](README.md#install). Before opening a PR:

```
python3 scripts/gate.py          # what CI checks, in parallel: one line per step, failures in full
python3 scripts/gate.py -p n0xis-core --no-clippy --no-oracle   # one crate's tests, while working
python3 scripts/gate.py --wine   # also the Windows test suite under Wine
```

It runs the layering law (`scripts/check_boundary.sh`), the tests with the stack a Windows main
thread has, and clippy for Linux and Windows, all with warnings as errors. Then the tests behind
the `oracle` features, which CI does not run: they build their targets with gcc, clang, mingw and
the like, and check against what that build holds, so they need those tools here.
Last, `scripts/check_ledger.py` reads `docs/verification/ledger.toml`: every claim marked
`verified` names a test, and that test must have passed in this run; every `[ledger: <id>]` in
the documents must name a claim. To mark something verified, add its claim there with the
independent source it is checked against; a test that checks the tool against itself is `built`.

Zero warnings is enforced, not a suggestion — every phase in this project's
history shipped with a clean build, and that's not going to change now.

### Running the full test suite (the toolchain oracles)

CI runs the **rustc-only** subset: unit tests, checked-in-fixture tests, and
parser tests. A second class of integration tests spawns an external toolchain
at runtime — a C or cross compiler, `objdump`/`nm`/`readelf`, `qemu`, `wine` —
and checks the tool's answer against what that toolchain produces. Those are
**LOCAL verification instruments, not CI gates**: their result depends on the
runner's compiler version (an unpinned gcc can emit a construct the IR does not
yet model, and the test then rightly fails on the *runner*, not on a regression),
so they are gated behind a `oracle` feature that is OFF by default and compiled
out of CI. Run the full verification against your local, pinned toolchain with:

```
cargo test --workspace --features n0xis-core/oracle,n0xis-cli/oracle,n0xis-sources/oracle,n0xis-wasm/oracle
```

A test whose toolchain is genuinely absent (no `qemu`, no mingw, no `wine`) skips
itself and says so on stderr; one whose toolchain *is* present must run and pass.

**CI runs exactly these four** ([.github/workflows/ci.yml](.github/workflows/ci.yml)),
so a green local run is a green PR:

- **`boundary` (Linux)** — `scripts/check_boundary.sh` asserts `n0xis-contracts`,
  `n0xis-arch` and `n0xis-core` pull in no OS, file-format or frontend crate,
  then builds and tests them, and checks that `n0xis-cli` / `n0xis-mcp` still
  compile where the `live` adapter does not exist. This is CONCEPT §4's layering
  law; it used to be a claim in a doc, and now it fails the build instead.
- **`windows`** — the full workspace (including `cfg(windows)` code: live
  process, debugger) built with `RUSTFLAGS=-D warnings` and tested.
- **`clippy`** — the whole workspace, all targets, `-D warnings`.

`cargo fmt` is deliberately *not* a gate: parts of this codebase use hand-tuned
layout (register tables, single-line struct literals) that rustfmt would reflow.

## How work gets claimed

**[docs/COMMUNITY_ROADMAP.md](docs/COMMUNITY_ROADMAP.md)** is the task list: work
that is open and can be done without knowing the whole project.

- **Before anything that takes more than an evening, open an issue** that says
  what you are taking, or comment on the one that exists, so that two people do
  not build the same thing.
- A small fix needs no claim. Open the PR.
- If you stop, say so in the issue. Somebody else can then pick it up.

## Adding a capability

Two seams matter here, and both are in `n0xis-frontend`:

- **Target arguments** (`--pid`, `--file`, `--snapshot`, `--remote-cmd`,
  `--bytes`, `--arch`) resolve through `n0xis_frontend::source` /
  `::resolve_arch`. Never re-implement that in a frontend and never write
  `X64::new()` inline in one — two frontends each used to keep their own copy
  of the source seam, and they had already drifted apart (one silently
  ignored the `.n0x/` session default that `attach` writes).
- **New functionality** registers into the capability registry
  (`n0xis_frontend::registry`). Implement `Plugin`, add your `Capability` in
  its `register`, and add one line to `build_registry()` — the single
  composition point. It then shows up in `capability list` and is runnable through
  `capability run` without a frontend changing. An external process plugin registered in
  `.n0x/plugins.json` arrives through the *same* trait and dispatches through
  the same call; there is no privileged built-in path.

The older shape — a `clap` variant plus an arm in `n0xis-cli`'s `match` — still
carries most of the command surface and is fine to extend when a command needs
flags of its own. Nothing new goes into `n0xis-mcp`: it leaves in 0.4.0. Prefer the
registry for anything that is "arguments in, envelope out".

## What a good PR looks like here

- **One module, one PR.** Don't bundle an architecture port with a decompiler
  change — reviewers can't reason about coupled changes, and it makes bisecting
  a regression harder later.
- **Tests against real behavior, not just mocks.** Every phase in this
  project's history that touched a live-process or on-disk-format capability
  was verified against a real spawned process or a real system binary, not just
  synthetic bytes. New capabilities should meet the same bar — see any
  `tests/*_exit.rs` file for the pattern.
- **Honest incompleteness over a silent gap.** If a capability doesn't cover
  every case (a new architecture that doesn't yet implement `lift`, a pattern
  matcher that only catches the common form), say so in a doc comment and
  return the trait's sound default for the rest — never guess. This is
  `docs/PRODUCT_POLICY.md`'s single most important rule and the one most PRs
  get wrong on a first pass.
- **No unrelated cleanup.** A feature PR that also reformats three unrelated
  files makes review slower, not faster.

## Design discussions

For anything that changes a *contract* (a JSON schema shape, the `Arch` trait,
the wire protocol a frontend depends on) — open an issue and talk about the shape
before a PR, so that you do not build something that then has to change.

## Licensing of contributions

N0xis is [PolyForm Noncommercial 1.0.0](LICENSE), and contributions are accepted
under that same license — by opening a PR you're licensing your work to the
project under it.

By submitting a contribution, you grant Tymofii Kosovskyi a perpetual,
worldwide, royalty-free license to use, modify, sublicense and distribute
your contribution under any license, including commercial licenses.

Copyright is currently held entirely by the author, which keeps a commercial
license possible for users who need commercial terms. To preserve that, a
contributor licence agreement may be required before a non-trivial PR is
merged. There's no CLA to sign yet — if that changes it'll be stated here and
on the PR, never applied retroactively to work already merged.
