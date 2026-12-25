#!/usr/bin/env python3
"""The licenses of what is built into a released program, as one text the program can print.

    python3 scripts/licenses.py            write crates/n0xis-cli/src/third-party-licenses.txt
    python3 scripts/licenses.py --check    is that file about the libraries Cargo.lock builds in now?

MIT, BSD, ISC, Apache-2.0 and the rest allow a copy in binary form on one condition: their notice goes with it.
The text is made from what each library ships, so nothing here is typed from memory:

- the Rust libraries: `cargo metadata` for the released programs on the released targets, normal dependencies
  only, and each one's own license files from the registry;
- the Rust standard library: the notices rustc's documentation carries, for the libraries `std` links;
- the MinGW-w64 runtime of the Windows programs: the notice its package installs;
- the library prototype tables: signatures/NOTICE.

A library with no license file stops the run, unless WITHOUT_A_FILE says where its text is. One text shared by many
libraries is printed once. Of `MIT OR Apache-2.0` the MIT text is the one taken: "or" is the reader's choice, and
eighty copies of the Apache license help nobody.

`--check` needs no registry sources and no network: it compares names, versions and license expressions.
"""

import argparse
import html
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "crates" / "n0xis-cli" / "src" / "third-party-licenses.txt"
PROGRAMS = ("n0xis-cli",)
TARGETS = ("x86_64-unknown-linux-gnu", "x86_64-pc-windows-gnu")
LICENSE_FILE = re.compile(r"^(licen[sc]e|copying|copyright|unlicense|notice)", re.I)

# Libraries whose package leaves the license file out: the file of the same project that has it.
WITHOUT_A_FILE = {
    # The same repository, whose LICENSE this sibling ships.
    "disarm64": ("disarm64_defn", "LICENSE"),
    # The same author and the same license; the repository has no license file at all.
    "yaxpeax-arm": ("yaxpeax-arch", "LICENSE"),
    # https://github.com/icedland/iced/blob/master/LICENSE.txt
    "iced-x86": (None, "scripts/licenses/iced-x86.txt"),
}

# What `std` itself links on the released targets (library/std/Cargo.toml), beside its own code.
LINKED_BY_STD = ("addr2line", "adler2", "cfg-if", "foldhash", "gimli", "hashbrown", "libc", "memchr", "miniz_oxide", "object",
                 "rustc-demangle", "windows-link")
MINGW = Path("/usr/share/licenses/mingw-w64-crt/COPYING.MinGW-w64-runtime.txt")

RULE = "=" * 80


def refuse(why):
    sys.exit(f"licenses: {why}")


def linked():
    """The packages built into the released programs, by name and version."""
    platforms = [a for t in TARGETS for a in ("--filter-platform", t)]
    found = json.loads(subprocess.check_output(["cargo", "metadata", "--format-version", "1", "--locked", *platforms], cwd=ROOT, text=True))
    packages = {p["id"]: p for p in found["packages"]}
    nodes = {n["id"]: n for n in found["resolve"]["nodes"]}
    work = [i for i, p in packages.items() if p["name"] in PROGRAMS and p["source"] is None]
    if len(work) != len(PROGRAMS):
        refuse(f"{PROGRAMS} are not all in this workspace")
    seen = set()
    while work:
        at = work.pop()
        if at in seen:
            continue
        seen.add(at)
        work += [d["pkg"] for d in nodes[at]["deps"] if any(k["kind"] is None for k in d["dep_kinds"])]
    ours = [p for p in (packages[i] for i in seen) if p["source"]]
    return sorted(ours, key=lambda p: (p["name"], p["version"]))


def row(p):
    return f"{p['name']} {p['version']} ({p['license'] or 'see its text'})"


def files_of(p):
    """The license files a package ships, of which an "or" keeps the ones that are not Apache."""
    home = Path(p["manifest_path"]).parent
    places = [home] + [home / d for d in ("LICENSES", "licenses", "license") if (home / d).is_dir()]
    files = sorted(f for place in places for f in place.iterdir() if f.is_file() and (place != home or LICENSE_FILE.match(f.name)))
    if p.get("license_file") and (home / p["license_file"]).resolve() not in [f.resolve() for f in files]:
        files.append(home / p["license_file"])
    other = [f for f in files if "Apache License" not in f.read_text(errors="replace")[:400]]
    choice = re.search(r"\bOR\b|/", p["license"] or "") and re.search(r"\bMIT\b", p["license"])
    has_mit = any("Permission is hereby granted, free of charge" in f.read_text(errors="replace") for f in other)
    return other if choice and has_mit else files


def tidy(text):
    return "\n".join(line.rstrip() for line in text.replace("\r\n", "\n").replace("\f", "").strip("\n").split("\n"))


def texts_of(p, by_name):
    files = files_of(p)
    if not files:
        if p["name"] not in WITHOUT_A_FILE:
            refuse(f"{row(p)} ships no license file: find its text at {p['repository']} and say where in WITHOUT_A_FILE")
        sibling, name = WITHOUT_A_FILE[p["name"]]
        files = [Path(by_name[sibling]["manifest_path"]).parent / name if sibling else ROOT / name]
    return [tidy(f.read_text(errors="replace")) for f in files]


def of_std():
    """(library, its texts) for `std` and what it links, from the documentation of the rustc that builds."""
    home = Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip())
    # The first is of the library; what it takes from the backtrace library is only in the second, of all of Rust.
    pages = [home / "share/doc/rust" / name for name in ("COPYRIGHT-library.html", "COPYRIGHT.html")]
    if missing := [p for p in pages if not p.is_file()]:
        refuse(f"{missing[0]} is not there: `rustup component add rust-docs`")
    sections = [re.split(r"<h3>📦 ", page.read_text())[1:] for page in pages]
    out = []
    for name in LINKED_BY_STD:
        mine = next((found for page in sections if (found := [s for s in page if re.match(re.escape(name) + r"-\d", s)])), [])
        if not mine:
            refuse(f"rustc's notices say nothing of {name}, which std linked before: look at library/std/Cargo.toml")
        texts = []
        for section in mine:
            for text in re.findall(r"<pre>(.*?)</pre>", section.split("<h3>")[0], re.S):
                text = tidy(html.unescape(text))
                if "Permission is hereby granted" in text or name == "foldhash":
                    texts.append(text)
        if not texts:
            refuse(f"no text for {name} in rustc's notices")
        out.append((name, list(dict.fromkeys(texts))))
    mit = tidy((home / "share/doc/rust/licenses/MIT.txt").read_text())
    unicode = tidy((home / "share/doc/rust/licenses/Unicode-3.0.txt").read_text())
    own = ("The Rust standard library (MIT OR Apache-2.0; its Unicode tables Unicode-3.0)\n"
           "Copyright (c) The Rust Project Developers (see https://thanks.rust-lang.org)")
    return own, [mit, unicode], out


class Texts:
    """Each different text once, with a number."""

    def __init__(self):
        self.seen, self.list = {}, []

    def number(self, text):
        key = re.sub(r"\s+", " ", text)
        if key not in self.seen:
            self.list.append(text)
            self.seen[key] = len(self.list)
        return self.seen[key]

    def numbers(self, texts):
        return " ".join(f"[{n}]" for n in sorted({self.number(t) for t in texts}))


def whole():
    packages = linked()
    by_name = {p["name"]: p for p in packages}
    texts, out = Texts(), []
    out += ["What is built into the N0xis programs, and under which licenses", RULE, "",
            "N0xis itself is under the PolyForm Noncommercial License 1.0.0:",
            "https://polyformproject.org/licenses/noncommercial/1.0.0",
            (ROOT / "LICENSE").read_text().split("\n", 1)[0],
            "The libraries below keep their own licenses, which this does not change. A number in",
            "brackets is a text further down. Where a library may be had under one license or",
            "another, the text here is of the one N0xis takes it under.", "",
            "Written by scripts/licenses.py. Do not edit.", "", RULE, "Rust libraries", RULE, ""]
    for p in packages:
        out.append(f"{row(p)} {texts.numbers(texts_of(p, by_name))}")
        if p["repository"]:
            out.append(f"    {p['repository']}")
    own, own_texts, linked_by_std = of_std()
    out += ["", RULE, "The Rust standard library and what it links", RULE, "", f"{own} {texts.numbers(own_texts)}"]
    out += [f"{name} {texts.numbers(t)}" for name, t in linked_by_std]
    out += ["", RULE, "The texts", RULE]
    for n, text in enumerate(texts.list, 1):
        out += ["", f"[{n}] " + "-" * (75 - len(str(n))), "", text]
    if not MINGW.is_file():
        refuse(f"{MINGW} is not there: the notice of the MinGW-w64 runtime comes with the toolchain that builds for Windows")
    out += ["", RULE, "The MinGW-w64 runtime, in the Windows programs only", RULE, "", tidy(MINGW.read_text(errors="replace"))]
    out += ["", RULE, "Tables and signatures made from the sources of other projects", RULE, "", tidy((ROOT / "signatures" / "NOTICE").read_text())]
    return "\n".join(out) + "\n"


def check():
    """Every library built in now is in the file, and the file names no other."""
    if not OUT.is_file():
        refuse(f"{OUT.relative_to(ROOT)} is not there: run scripts/licenses.py")
    text = OUT.read_text()
    part = text.split("Rust libraries\n", 1)[1].split("The Rust standard library", 1)[0]
    said = {line.rsplit(") ", 1)[0] + ")" for line in part.split("\n") if re.match(r"\S+ \d", line)}
    now = {row(p) for p in linked()}
    problems = [f"built in and not in the file: {r}" for r in sorted(now - said)] + [f"in the file and not built in: {r}" for r in sorted(said - now)]
    if tidy((ROOT / "signatures" / "NOTICE").read_text()) not in text:
        problems.append("signatures/NOTICE has changed since")
    if problems:
        refuse("\n  ".join([f"{OUT.relative_to(ROOT)} is out of date, run scripts/licenses.py", *problems]))
    print(f"licenses: {len(now)} libraries, all of them in {OUT.relative_to(ROOT)}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="compare the file with Cargo.lock and write nothing")
    if ap.parse_args().check:
        return check()
    text = whole()
    OUT.write_text(text)
    print(f"licenses: {OUT.relative_to(ROOT)}, {len(text)} bytes")


if __name__ == "__main__":
    main()
