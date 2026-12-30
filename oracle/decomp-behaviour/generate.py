#!/usr/bin/env python3
"""Functions nobody has read: C made at random, each compiled, printed by the engine and run beside its source.

Usage: generate.py ENGINE OUTDIR SEED [COUNT=60] [--builds gcc-O2,clang-Os,...]

A set written by hand holds the mistakes its author thought of. Here the shape of each function is drawn: how many values it is
given and of what types, whole numbers of each width, `float` and `double`, buffers; branches, bounded loops, a `switch`, several
ways back, stores, calls to a function of the same file. The same SEED and COUNT give the same C. What C leaves undefined is not
written: a shift is by less than the width, a division by a constant, a conversion to a whole number of what fits one, an index
inside its buffer; signed sums wrap by -fwrapv. A number is only added, or multiplied by a constant, so none is a NaN, of which
two operations in another order give another.

Everything else is `behave.py`'s: the layer, the inputs, the outcomes, the files under OUTDIR. OUTDIR/gen.c is the source.
`shrink.py` makes the smallest function out of one that fails."""
import json, os, random, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import behave

INT = {"W": 64, "I": 64, "uint32_t": 32, "int32_t": 32, "uint16_t": 16, "uint8_t": 8}
BUFFERS = {"W": "b", "uint32_t": "b", "int32_t": "b", "uint8_t": "b", "double": "G", "float": "H"}
# Where a width or a sign changes.
EDGES = ["-1", "0x7fffffff", "0x80000000u", "0xffffffffu", "-0x7fffffff", "(-0x7fffffff - 1)", "-0x80000000ll", "0x100000000ll", "-0x80000001ll", "0x7fffffffffffffffll", "0x8000000000000000ull", "0x123456789abcdefll"]
HEAD = """#include <stdint.h>
#define E __attribute__((visibility("default")))
#define S static __attribute__((noinline))
typedef uint64_t W;
typedef int64_t I;
#define WHOLE(x) ((x) < 1e9 && (x) > -1e9 ? (I)(x) : 7)
"""


class Function:
    def __init__(self, r, name, others):
        self.r, self.name, self.others = r, name, others
        self.lines, self.made, self.budget = [], 0, r.choice([4, 7, 12, 18])
        self.params, kinds, numbers = [], "", ""
        for i in range(r.choice([1, 2, 2, 3, 3, 4])):
            t = r.choice(["W", "W", "I", "uint32_t", "int32_t", "uint8_t"])
            self.params.append((t, f"a{i}"))
            # Clang takes a narrow argument to be extended by the caller.
            kinds += "C" if t == "uint8_t" else r.choice("vvn")
        self.buffers = []
        for i in range(r.choice([0, 0, 1, 1, 2])):
            t = r.choice(list(BUFFERS))
            self.buffers.append((t, f"p{i}"))
            self.params.append((t + " *", f"p{i}"))
            kinds += BUFFERS[t]
        for i in range(r.choice([0, 0, 1, 1, 2, 3])):
            t = r.choice(["double", "double", "float"])
            self.params.append((t, f"x{i}"))
            numbers += "g" if t == "double" else "h"
        # The two kinds go in registers of their own, whatever order they are named in.
        ints, floats = [p for p in self.params if p[0] not in ("double", "float")], [p for p in self.params if p[0] in ("double", "float")]
        self.params = [(ints if (r.random() < 0.6 and ints) or not floats else floats).pop(0) for _ in range(len(ints) + len(floats))]
        self.result = r.choice(["W", "W", "I", "uint32_t", "int32_t", "uint8_t", "double", "double", "float", "void"])
        self.bits = 0 if self.result == "void" else 64 if self.result == "double" else 32 if self.result == "float" else INT[self.result]
        self.kinds = kinds + ("/" + numbers if numbers else "") + (">" if self.result in ("double", "float") else "")
        self.scope = [(t, n) for t, n in self.params if "*" not in t]

    def of(self, kinds):
        return [n for t, n in self.scope if t in kinds]

    def whole(self, depth):
        r, held = self.r, self.of(INT)
        pick = r.random()
        if depth <= 0 or pick < 0.25:
            if held and r.random() < 0.8:
                return r.choice(held)
            return str(r.choice([0, 1, 2, 3, 5, 7, 8, 16, 31, 100, 255, 1000, 65535, 0x12345678] if r.random() < 0.8 else EDGES))
        if pick < 0.62:
            return f"({self.whole(depth - 1)} {r.choice(['+', '+', '-', '*', '&', '|', '^'])} {self.whole(depth - 1)})"
        if pick < 0.70:
            t = r.choice(["W", "I", "uint32_t", "int32_t"])
            by = r.randrange(1, INT[t]) if r.random() < 0.6 else f"({self.whole(depth - 1)} & {INT[t] - 1})"
            return f"(({t}){self.whole(depth - 1)} {r.choice(['<<', '>>'])} {by})"
        if pick < 0.75:
            return f"({self.whole(depth - 1)} {r.choice(['/', '%'])} {r.choice([3, 7, 8, 10, 100])})"
        if pick < 0.80:
            return f"({r.choice(['uint8_t', 'int8_t', 'uint16_t', 'int16_t', 'uint32_t', 'int32_t', 'W', 'I'])}){self.whole(depth - 1)}"
        if pick < 0.82:
            return f"({r.choice(['~', '- ', '!'])}{self.whole(depth - 1)})"
        if pick < 0.87:
            return f"({self.test(depth - 1)} ? {self.whole(depth - 1)} : {self.whole(depth - 1)})"
        buffers = [(t, n) for t, n in self.buffers if t in INT]
        if pick < 0.95 and buffers:
            return f"{r.choice(buffers)[1]}[{self.whole(depth - 1)} & 7]"
        if self.of(("double", "float")) and pick > 0.95:
            return f"WHOLE({self.number(0)})"
        return self.test(depth - 1)

    def number(self, depth):
        r, held = self.r, self.of(("double", "float"))
        pick = r.random()
        if depth <= 0 or pick < 0.3:
            if held and r.random() < 0.85:
                return r.choice(held)
            return r.choice(["0.5", "1.0", "2.0", "0.0", "1.5", "-3.25", "100.0", "0.5f", "4.0f"])
        if pick < 0.62:
            return f"({self.number(depth - 1)} {r.choice(['+', '-'])} {self.number(depth - 1)})"
        if pick < 0.75:
            return f"({self.number(depth - 1)} * {r.choice(['0.5', '2.0', '3.0', '0.25f'])})"
        if pick < 0.83:
            return f"(double)({r.choice(['int32_t', 'uint8_t', 'uint32_t'])})({self.whole(depth - 1)})"
        buffers = [(t, n) for t, n in self.buffers if t not in INT]
        if pick < 0.93 and buffers:
            return f"{r.choice(buffers)[1]}[{self.whole(depth - 1)} & 7]"
        return f"({self.test(depth - 1)} ? {self.number(depth - 1)} : {self.number(depth - 1)})"

    def test(self, depth):
        r = self.r
        if r.random() < 0.3 and self.of(("double", "float")):
            return f"({self.number(depth)} {r.choice(['<', '>', '<=', '>=', '==', '!='])} {self.number(depth)})"
        if depth > 0 and r.random() < 0.2:
            return f"({self.test(depth - 1)} {r.choice(['&&', '||'])} {self.test(depth - 1)})"
        return f"({self.whole(depth)} {r.choice(['<', '>', '<=', '>=', '==', '!=', '&'])} {self.whole(depth)})"

    def value(self, t, depth=2):
        return self.whole(depth) if t in INT else self.number(depth)

    def give(self, pad):
        self.lines.append(pad + ("return;" if self.result == "void" else f"return {self.value(self.result)};"))

    def block(self, pad, depth, loop):
        """A few statements; what they declare is forgotten after them."""
        r, mark, given = self.r, len(self.scope), len(self.buffers)
        for _ in range(r.choice([1, 2, 2, 3])):
            if self.budget <= 0:
                break
            self.budget -= 1
            pick, own = r.random(), [(t, n) for t, n in self.scope if n[0] != "i"]
            if pick < 0.22:
                t = r.choice(["W", "I", "uint32_t", "int32_t", "double", "float"])
                line = f"{t} v{self.made} = {self.value(t)};"
                self.scope.append((t, f"v{self.made}"))
                self.made += 1
                self.lines.append(pad + line)
            elif pick < 0.26:
                # An array of its own, each element set before one is read by an index.
                t, n, i = r.choice(list(BUFFERS)), f"o{self.made}", f"i{self.made}"
                self.made += 1
                self.lines.append(pad + f"{t} {n}[8]; for (W {i} = 0; {i} < 8; {i}++) {n}[{i}] = {self.value(t, 1)}{f' + {i}' if r.random() < 0.6 else ''};")
                self.buffers.append((t, n))
            elif pick < 0.45:
                t, n = r.choice(own)
                self.lines.append(pad + f"{n} {r.choice(['=', '+=', '-='])} {self.value(t)};")
            elif pick < 0.60 and self.buffers:
                t, n = r.choice(self.buffers)
                self.lines.append(pad + f"{n}[{self.whole(1)} & 7] = {self.value(t)};")
            elif pick < 0.68 and self.others:
                self.call(pad, r.choice(self.others))
            elif depth > 0 and pick < 0.86:
                self.lines.append(pad + f"if ({self.test(1)}) {{")
                self.block(pad + "    ", depth - 1, loop)
                if r.random() < 0.3:
                    self.give(pad + "    ")
                if r.random() < 0.45:
                    self.lines.append(pad + "} else {")
                    self.block(pad + "    ", depth - 1, loop)
                    if r.random() < 0.2:
                        self.give(pad + "    ")
                self.lines.append(pad + "}")
            elif depth > 0 and pick < 0.94:
                i, self.made = f"i{self.made}", self.made + 1
                self.lines.append(pad + f"for (W {i} = 0; {i} < ({self.whole(1)} & {r.choice([3, 7, 15])}); {i}++) {{")
                self.scope.append(("W", i))
                self.block(pad + "    ", depth - 1, True)
                self.scope.pop(next(k for k, s in enumerate(self.scope) if s[1] == i))
                self.lines.append(pad + "}")
            elif depth > 0:
                self.lines.append(pad + f"switch ({self.whole(1)} & 7) {{")
                for c in sorted(r.sample(range(8), r.choice([2, 3, 5]))):
                    self.lines.append(pad + f"case {c}: {{")
                    self.block(pad + "    ", depth - 1, loop)
                    if r.random() < 0.3:
                        self.give(pad + "    ")
                    self.lines.append(pad + "}" + ("" if r.random() < 0.2 else " break;"))
                self.lines.append(pad + "}")
        del self.scope[mark:], self.buffers[given:]

    def call(self, pad, other):
        given = [n if "*" in t else self.value(t, 1) for t, n in [(t, next((b for bt, b in self.buffers if bt + " *" == t), None)) for t, _ in other.params]]
        if None in given:
            return
        into = [n for t, n in self.scope if n[0] != "i" and (t in INT) == (other.result in INT)]
        made = f"{other.name}({', '.join(given)});"
        self.lines.append(pad + (f"{self.r.choice(into)} {self.r.choice(['=', '+='])} {made}" if other.result != "void" and into else made))

    def text(self, linkage):
        # One that gives back a parameter and does nothing else is a lone `ret`, as one that gives nothing is.
        while not self.lines or len(self.lines) == 1 and self.lines[0].strip()[7:-1] in [n for _, n in self.params]:
            self.lines.clear()
            self.block("    ", 3, False)
            self.give("    ")
        # On one line, as the reader of the source's prototypes has it.
        return f"{linkage} {self.result} {self.name}({', '.join(t + ('' if t.endswith('*') else ' ') + n for t, n in self.params)}) {{\n" + "\n".join(self.lines) + "\n}\n"


def functions(seed, count):
    r, texts, made, inner = random.Random(seed), [], [], []
    for i in range(count):
        local = r.random() < 0.15
        f = Function(r, f"{'gl' if local else 'gn'}_{seed}_{i}", inner[-4:])
        texts.append(f.text("S" if local else "E"))
        (inner if local else made).append(f)
    return HEAD + "\n" + "\n".join(texts), made


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    builds = [b.split("-", 1) for b in sys.argv[sys.argv.index("--builds") + 1].split(",")] if "--builds" in sys.argv else [("gcc", "O2"), ("clang", "O2"), ("gcc", "Os"), ("clang", "O1")]
    if "--builds" in sys.argv:
        args.remove(sys.argv[sys.argv.index("--builds") + 1])
    engine, outdir, seed, count = args[0], os.path.abspath(args[1]), int(args[2]), int(args[3]) if len(args) > 3 else 60
    os.makedirs(outdir, exist_ok=True)
    text, made = functions(seed, count)
    source = outdir + "/gen.c"
    open(source, "w").write(text)
    behave.SRC["gen"] = source
    behave.HELD.update({f.name: (f.kinds, f.bits) for f in made})
    behave.ONLY["gen"] = [("gen", c, f"-{o} -fwrapv") for c, o in builds]
    json.dump({"source": source, "held": {f.name: (f.kinds, f.bits) for f in made}}, open(outdir + "/set.json", "w"))
    sys.argv = [sys.argv[0], engine, outdir, "--only", "gen"]
    behave.main()


if __name__ == "__main__":
    main()
