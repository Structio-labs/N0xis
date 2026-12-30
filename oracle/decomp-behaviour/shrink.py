#!/usr/bin/env python3
"""The smallest function that still fails: takes away from a generated one whatever the failure does not need.

Usage: shrink.py ENGINE SETDIR BUILD FUNCTION [WORKDIR]     e.g. shrink.py n0xis out/ clang-O2 gn_7_12

SETDIR is what `generate.py` left: `set.json` names the source, the builds and what each function takes. A smaller program is kept where
its source beside itself is still the same, so that it is a program with a meaning, and its printed body still is not. Taken away
in turn: whole functions, blocks, statements, then parts of expressions. WORKDIR/gen.c is the result; it is printed with the machine
code and the body. A crash may become a difference on the way: it is another symptom of a body that is wrong."""
import concurrent.futures as cf
import json, os, re, shutil, subprocess, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import behave

BAD = ("differ", "crash", "died")


def segments(lines):
    """(first, last) of each block: the line that opens it and the line that closes it, which may open the next."""
    stack, out = [], []
    for i, l in enumerate(lines):
        t = l.strip()
        if t.startswith("}") and stack:
            out.append((stack.pop(), i))
        if t.endswith("{"):
            stack.append(i)
    return sorted(out, key=lambda s: s[0] - s[1])


def reached_from(lines, fn):
    """The program without the functions `fn` never calls."""
    tops = [(a, b) for a, b in segments(lines) if re.match(r"(E|S|static|EXPORT) ", lines[a])]
    name = lambda a: re.search(r"(\w+)\(", re.sub(r"__attribute__\(\(.*?\)\)", "", lines[a])).group(1)
    code = {name(a): "\n".join(lines[a + 1:b]) for a, b in tops}
    seen, todo = {fn}, [fn]
    while todo:
        for w in set(re.findall(r"\w+", code[todo.pop()])) & set(code) - seen:
            seen.add(w), todo.append(w)
    out = {i for a, b in tops if name(a) not in seen for i in range(a, b + 1)}
    # A declaration of one that is gone may stay: it says nothing.
    return [l for i, l in enumerate(lines) if i not in out]


def without_blocks(lines):
    for a, b in segments(lines):
        head, tail = lines[a].strip(), lines[b].strip()
        if a == 0 or re.match(r"(E|S) ", head):
            yield lines[:a] + lines[b + 1:]
            continue
        if tail.startswith("} else"):
            yield lines[:a] + ([tail.replace("} else ", "", 1)] if not head.startswith("}") else [tail]) + lines[b + 1:]
        elif head.startswith("}"):
            yield lines[:a] + lines[b:]
        else:
            yield lines[:a] + lines[b + 1:]
        # The body alone, in place of the whole chain it is one way of.
        top, end, spans = a, b, segments(lines)
        while lines[top].strip().startswith("}"):
            top = next(x for x, y in spans if y == top)
        while lines[end].strip().endswith("{"):
            end = next(y for x, y in spans if x == end)
        yield lines[:top] + ["{"] + lines[a + 1:b] + ["}"] + lines[end + 1:]


def without_lines(lines):
    for n in (8, 4, 2, 1):
        for i in range(len(lines) - n, 0, -1):
            part = lines[i:i + n]
            if all(l.strip().endswith(";") and not l.strip().startswith("}") for l in part):
                yield lines[:i] + lines[i + n:]


def groups(line):
    stack, out = [], []
    for i, c in enumerate(line):
        if c == "(":
            stack.append(i)
        elif c == ")" and stack:
            out.append((stack.pop(), i + 1))
    return sorted(out, key=lambda s: s[0] - s[1])


def without_parts(lines):
    for n, l in enumerate(lines):
        if re.match(r"(E|S|#|typedef) ?", l) or "(" not in l:
            continue
        spans = groups(l)
        for a, b in spans:
            inner = [l[x:y] for x, y in spans if a < x and y < b and not re.fullmatch(r"\((u?int\d+_t|W|I|double|float)\)", l[x:y])]
            whole = l[a:b]
            if re.fullmatch(r"\((u?int\d+_t|W|I|double|float)\)", whole):
                yield lines[:n] + [l[:a] + l[b:]] + lines[n + 1:]
                continue
            for by in ["1"] + inner[:4]:
                by = "(1)" if by == "1" else by
                if len(by) < len(whole):
                    yield lines[:n] + [l[:a] + by + l[b:]] + lines[n + 1:]


class Shrinker:
    def __init__(self, engine, setdir, build, fn, work):
        s = json.load(open(setdir + "/set.json"))
        self.engine, self.fn, self.work, self.n = engine, fn, work, 0
        self.kinds, self.bits = s["held"][fn]
        cc, opt = build.removesuffix("-fwrapv").split("-", 1)
        self.lib = ("gen", cc, f"-{opt} -fwrapv")
        self.start = open(s["source"]).read().split("\n")
        shutil.rmtree(work, ignore_errors=True)
        os.makedirs(work)
        subprocess.run([sys.executable, behave.HERE + "/gen_prelude.py", work + "/prelude.h"], check=True)
        behave.CFLAGS.extend(["-I", work])

    def outcome(self, lines, where):
        """What the printed body does beside its source, or None where this is no program to ask about."""
        d = f"{self.work}/{where}"
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d + "/lib"), os.makedirs(d + "/bodies")
        src = d + "/gen.c"
        open(src, "w").write("\n".join(lines))
        name = behave.libname(*self.lib)
        so = f"{d}/lib/{name}.g.so"
        _, cc, opts = self.lib
        warn = ["-Wall", "-Werror=uninitialized", "-Werror=return-type"] + (["-Werror=maybe-uninitialized"] if cc == "gcc" else ["-Werror=sometimes-uninitialized"])
        r = subprocess.run([cc, "-g", *warn, *opts.split(), "-fPIC", "-shared", "-Wl,-Ttext-segment=0x40000000", src, "-lm", "-o", so], env=behave.ENV, capture_output=True)
        if r.returncode:
            return None
        subprocess.run(["strip", "-o", so.replace(".g.so", ".so"), so], check=True, env=behave.ENV)
        sig = behave.source_fns(src).get(self.fn)
        if sig is None:
            return None
        try:
            fair = behave.one_source((name, self.fn, sig, src, self.kinds, self.bits, so, d + "/source"))
            if fair["outcome"] != "same":
                return None
            by, table = behave.load_bodies(d, name, behave.ask_engine(self.engine, d, name))
            row = by.get(behave.dynsyms(so).get(self.fn))
            if not row or not row.get("completed"):
                return None
            self.last = row["c"]
            r = behave.compile_body(row["c"], table, self.kinds, self.bits, d + "/body")
            return behave.outcome(behave.run_body(r["tu"], so, d + "/body")) if r["level1"] else None
        except (subprocess.TimeoutExpired, KeyError, ValueError, IndexError):
            return None

    def better(self, lines, make):
        """Goes through the smaller programs `make` gives, taking each that still fails, until none does."""
        skip = 0
        with cf.ThreadPoolExecutor(6) as ex:
            while True:
                size = sum(map(len, lines))
                tried = [c for i, c in enumerate(c for c in make(lines) if sum(map(len, c)) < size) if i >= skip]
                hit = None
                for k in range(0, len(tried), 6):
                    batch = tried[k:k + 6]
                    got = list(ex.map(lambda c: self.outcome(c[1], f"t{c[0]}"), enumerate(batch)))
                    self.n += len(batch)
                    hit = next((i for i, o in enumerate(got) if o in BAD), None)
                    if hit is not None:
                        lines, skip = batch[hit], skip + k + hit
                        open(self.work + "/gen.c", "w").write("\n".join(lines) + "\n")
                        print(f"  {self.n} tried, {len(lines)} lines, {sum(map(len, lines))} characters", file=sys.stderr, flush=True)
                        break
                if hit is None:
                    return lines

    def run(self):
        lines = reached_from([l for l in self.start if l.strip()], self.fn)
        first = self.outcome(lines, "t0")
        if first not in BAD:
            sys.exit(f"{self.fn}: {first}, nothing to look for")
        while True:
            before = sum(map(len, lines))
            for make in (without_blocks, without_lines, without_parts):
                lines = self.better(lines, make)
            if sum(map(len, lines)) == before:
                return lines


def main():
    engine, setdir, build, fn = sys.argv[1:5]
    work = os.path.abspath(sys.argv[5] if len(sys.argv) > 5 else f"{setdir}/shrunk/{build}-{fn}")
    s = Shrinker(os.path.abspath(engine), setdir, build, fn, work)
    lines = s.run()
    how = s.outcome(lines, "result")
    name = behave.libname(*s.lib)
    print("\n".join(l for l in lines if not l.startswith(("#", "typedef"))), f"\n-- {how}; {s.n} programs tried\n")
    so = f"{work}/result/lib/{name}.g.so"
    dis = subprocess.run(["objdump", "-d", "--no-show-raw-insn", "-M", "intel", f"--disassemble={fn}", so], capture_output=True, text=True, env=behave.ENV).stdout
    print("\n".join(l for l in dis.split("\n") if re.match(r"\s+[0-9a-f]+:", l)), "\n")
    print(s.last)


if __name__ == "__main__":
    main()
