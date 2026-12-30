#!/usr/bin/env python3
"""What a call passes and what it returns: how many of the fixtures print right, by class.

    python3 oracle/call-args/measure.py ENGINE OUTDIR [-v] [--calibrate] [--holds FILE]

Builds call_args.c and call_args.cpp with every compiler here (gcc and clang for ELF, both for
Win64 PE through mingw's headers) at -O0, -O1 and -O2, asks ENGINE for each function with the
symbols and again without, and compares with the source, which is the answer: the registers and
stack words a prototype means on that ABI, and the constants each call passes in them.

Three verdicts, never two. `right`: every argument is there, in its place, with its value, and
nothing else. `marked`: what is not right is said to be unknown at its place (an argument that is
only a comment). `wrong`: anything else, a missing or an added argument included.
--calibrate spoils every answer judged right (an argument dropped, added, swapped, of another
value, a type changed) and says how many of those are still judged right: it must be none.
OUTDIR/verdicts.tsv has a line per question; -v prints those that are not right.
--holds FILE: exit 1 when a class listed there (a line of the table's first two columns) is not all right.
"""
import collections, concurrent.futures, json, os, re, shutil, struct, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ENV = dict(os.environ, LC_ALL="C", LANG="C")
PE = "x86_64-w64-mingw32"
REGS = {"sysv": ["rdi", "rsi", "rdx", "rcx", "r8", "r9"], "win64": ["rcx", "rdx", "r8", "r9"]}
INT = {"i8": 8, "i16": 16, "i32": 32, "i64": 64, "u64": 64}
FLOAT = {"f32": 32, "f64": 64}
FLOAT_NAME = {32: "float", 64: "double"}
# A structure by value, as the eightbytes the System V rules make of it: the widths of the
# fields each packs, and the file it goes in; None is memory.
STRUCT = {"ii": [("i", [32, 32])], "ll": [("i", [64]), ("i", [64])], "ff": [("f", [32, 32])], "dd": [("f", [64]), ("f", [64])],
          "ld": [("i", [64]), ("f", [64])], "lll": None, "sv": [("i", [64]), ("i", [64])], "il": [("i", [64]), ("i", [64])]}
SIZE = {"ii": 8, "ff": 8, "ll": 16, "dd": 16, "ld": 16, "lll": 24, "sv": 16, "il": 16}


def split(text):
    """Top-level commas, outside brackets, quotes and comments."""
    out, cur, depth, i = [], "", 0, 0
    while i < len(text):
        m = re.compile(r'/\*.*?\*/|"(?:[^"\\]|\\.)*"').match(text, i)
        if m:
            cur += m[0]
            i = m.end()
            continue
        c = text[i]
        depth += (c in "([{") - (c in ")]}")
        if c == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += c
        i += 1
    return out + [cur.strip()] if cur.strip() or out else []


def close(text, i):
    """The index past the bracket that closes the one at `i`."""
    depth = 0
    while i < len(text):
        m = re.compile(r'/\*.*?\*/|"(?:[^"\\]|\\.)*"').match(text, i)
        if m:
            i = m.end()
            continue
        depth += (text[i] in "([{") - (text[i] in ")]}")
        i += 1
        if depth == 0:
            return i
    return i


class Slot:
    """One register or stack word: its file, the width read of it, where it is and the value a call puts there."""
    def __init__(self, file, width, value=None, optional=False):
        self.file, self.width, self.value, self.optional, self.at = file, width, value, optional, None


def number(token):
    t = token.strip()
    if m := re.fullmatch(r"(-?\d+\.\d*(?:e[+-]?\d+)?)(f?)", t):
        return float(m[1])
    t = re.sub(r"^\(i64\)", "", t)
    return int(t, 0) if re.fullmatch(r"-?(0x[0-9a-fA-F]+|\d+)", t) else None


def packed(widths, values, file):
    """The fields' values as the register's bits, or None where one is not a constant."""
    bits, at = 0, 0
    for w, v in zip(widths, values):
        n = number(v) if v is not None else None
        if n is None:
            return None
        raw = struct.unpack("<I", struct.pack("<f", n))[0] if file == "f" and w == 32 else struct.unpack("<Q", struct.pack("<d", n))[0] if file == "f" else n
        bits |= (raw & ((1 << w) - 1)) << at
        at += w
    return bits


def slots(types, values, abi, variadic_from=None):
    """What these C arguments are on the ABI. `values` as the source writes them, None for a prototype."""
    out = []
    for i, t in enumerate(types):
        v = values[i] if values else None
        if t in STRUCT:
            fields = split(re.sub(r"^\(\w+\)\{(.*)\}$", r"\1", v)) if v and "{" in v else None
            if abi == "win64":
                if SIZE[t] == 8:
                    p = packed(STRUCT[t][0][1], fields, STRUCT[t][0][0]) if fields else None
                    out.append(Slot("i", 64, p if p is not None else "_"))
                else:
                    out.append(Slot("i", 64, "&"))
            elif STRUCT[t] is None:
                out += [Slot("stack", 64, number(f) if fields else "_") for f in (fields or [None] * 3)]
            else:
                k = 0
                for file, widths in STRUCT[t]:
                    p = packed(widths, fields[k:k + len(widths)], file) if fields else None
                    k += len(widths)
                    out.append(Slot(file, 64, ("bits", p) if p is not None else "_"))
        elif t in FLOAT:
            out.append(Slot("f", FLOAT[t], v))
        else:
            out.append(Slot("i", INT.get(t, 64), v))
    ints = floats = stack = 0
    for n, s in enumerate(out):
        if abi == "win64":
            s.at = (REGS[abi][n] if s.file == "i" else f"xmm{n}") if n < 4 else "stack"
        elif s.file == "i" and ints < 6:
            s.at, ints = REGS[abi][ints], ints + 1
        elif s.file == "f" and floats < 8:
            s.at, floats = f"xmm{floats}", floats + 1
        else:
            s.at = "stack"
        if s.file == "stack":
            s.file = "i"
    return out


FN = re.compile(r"^(EX|FN|static __attribute__\(\(noinline\)\)) (?:(.+?)[ ]?)??((?:[A-Z]\w+::)?~?\w+)\(((?:[^()]|\([^()]*\))*)\)( const)? \{(.*)\}\s*(//.*)?$")
PROTO = re.compile(r"^(i64|f64|void) (\w+)\(([^()]*)\);\s*(//.*)?$")


def param_type(p):
    p = re.sub(r"\bconst\b", "", p).strip()
    if re.search(r"[*&]", p) or p.split()[0] in ("ptr", "fn_ii", "fn_di"):
        return "ptr"
    return p.split()[0]


def source(path):
    """name -> what the file says of it: the types it takes and gives, and the calls it makes."""
    out = {}
    for line in open(path):
        m = FN.match(line.rstrip())
        if m:
            ret, name, params, body, note = m[2] or "void", m[3], m[4], m[6], m[7] or ""
        elif m := PROTO.match(line.rstrip()):
            ret, name, params, body, note = m[1], m[2], m[3], "", m[4] or ""
        else:
            continue
        types = [param_type(p) for p in split(params) if p not in ("void", "...")]
        own = {re.search(r"(\w+)$", p)[1]: f"${i}" for i, p in enumerate(p for p in split(params) if p not in ("void", "...")) if re.search(r"\w$", p)}
        method = "::" in name and "static" not in note
        f = dict(name=name, cls=name.split("_")[1] if "::" not in name else "method", ret=param_type(ret) if ret != "void" else "void", types=types, variadic="..." in params,
                 method=method, own=own, unread="unread" in note, body=body, said=None, regs=None)
        if n := re.search(r"//! ((?:\w+ \w+(?:, )?)+) :", note):
            f["regs"] = [p.split()[0] for p in n[1].split(", ")]
        if n := re.search(r"//= (.*)$", note):
            f["said"] = n[1]
        out[name] = f
    return out


def full_types(f):
    """`this` and the hidden result pointer are parameters like the others."""
    return ["ptr"] * f["method"] + (f["regs"] or f["types"])


def hidden(ret, abi):
    return ret in STRUCT and (SIZE[ret] > 16 if abi == "sysv" else SIZE[ret] != 8)


def expected_calls(f, fns, abi):
    """[(callee, slots)] in the order the source has them."""
    text = f["said"] or f["body"]
    out = []
    for m in re.finditer(r"(\*(?=\()|(?:[A-Z]\w+::)?~?\b[A-Za-z_]\w*)\(", text):
        name = m[1]
        if name not in fns and not f["said"]:
            continue
        args = split(text[m.end():close(text, m.end() - 1) - 1])
        if not f["said"]:
            args = ["&" if a == "g_data" else f["own"].get(a, a) for a in args]
        g = fns.get(name)
        if g and not f["said"]:
            types = full_types(g)
            types = types + ["i64" if "." not in a else "f64" for a in args[len(types):]]
        elif g and "::" not in name and not any(t in STRUCT for t in g["types"]):
            types = full_types(g)
        else:
            types = ["f64" if re.fullmatch(r"-?\d+\.\d*|@(atan)", a) else "f32" if re.fullmatch(r"-?\d+\.\d*f", a) else "i64" for a in args]
            if name in ("pow", "ldexp", "atan"):
                types[0] = "f64"
        if g and not f["said"] and hidden(g["ret"], abi):
            types, args = ["ptr"] + types, ["&"] + args
        if g and any(t in STRUCT for t in g["types"]) and abi == "win64" and f["said"]:
            # Each of these views goes by a pointer to a copy: its two words are in memory.
            flat, types2, k = [], [], 0
            for t in full_types(g):
                flat.append("&" if t in STRUCT else args[k])
                types2.append(t if t not in STRUCT else "ptr")
                k += 2 if t in STRUCT else 1
            args, types = flat, types2
        out.append((name, slots(types, args, abi)))
    return out


def strip(e):
    """An expression without the casts, brackets and parameter-name comments around it."""
    while True:
        e = e.strip()
        s = re.sub(r"^/\*(?!call-clobbered|from caller|stack arg|vector arg|argument|unknown)[^*]*\*/\s*", "", e)
        s = re.sub(r"^\(\s*(?:u?int\d+_t|void|char|float|double|size_t|FILE|int)\s*\**\s*\)\s*(?=[\w(\"&*/-])", "", s)
        if s.startswith("(") and close(s, 0) == len(s):
            s = s[1:-1]
        if s == e:
            return e
        e = s


NAME = re.compile(r"(?<![\w.])[A-Za-z_][\w.]*")


def resolve(e, before, depth=8):
    """The value behind a name: what the last assignment to it above the call gives it."""
    e = strip(re.sub(r"/\*from caller\*/", "", e))
    if depth and NAME.fullmatch(e):
        hits = re.findall(rf"(?m)^\s*(?:[\w ]+\s\**)?{re.escape(e)} = (.*);$", before)
        if hits:
            return resolve(hits[-1], before, depth - 1)
    return e


def evaluate(e, before, depth=8):
    """An integer expression over constants as its value (`(0x160200000000 | rdx.2)`), else None."""
    e = NAME.sub(lambda m: m[0] if re.match(r"0x", m[0]) else f"({resolve(m[0], before, depth)})", re.sub(r"\(\s*u?int\d+_t\s*\)", "", e))
    return eval(e) if re.fullmatch(r"(?:0x[0-9a-fA-F]+|\d+|[-+*|&^~()\s]|<<)+", e) and "**" not in e else None


def marked(arg):
    return re.fullmatch(r"\s*(/\*[^*]*\*/\s*)+", arg) is not None


def viewed(e, before):
    """A word of a `string_view` a call above built in the frame: its length is the first word and its pointer the second."""
    # By itself, or as so many bytes into a larger variable: `*(uint64_t*)&local_20[0x8]`.
    m = re.fullmatch(r"(?:\*\(uint64_t\*\)&)?local_(neg_)?([0-9a-f]+)(?:\[0x([0-9a-f]+)\])?", e)
    if not m:
        return e
    at = int(m[2], 16) * (-1 if m[1] else 1) + int(m[3] or "0", 16)
    for sign, off, pointer, length in reversed(re.findall(r"basic_string_view\(char const\*, unsigned long\)\(&local_(neg_)?([0-9a-f]+), ([^,()]+), ([^,()]+)\);", before)):
        word = at - int(off, 16) * (-1 if sign else 1)
        if word in (0, 8):
            return resolve(pointer if word else length, before)
    return e


def agrees(arg, s, before, caller, shown):
    """Does the printed argument say the value the source passes in this slot?"""
    v = s.value
    e = viewed(resolve(arg, before), before)
    if marked(e) or not e:
        return False
    if e.startswith("local_") and "&local_" in before and re.search(r"&local_[^\n]*\)", before):
        # Nothing assigns it and a call above was given the address of a local (a
        # constructor at -O0 builds the structure passed on): the value is not in the text.
        return True
    if v in ("&", "_", None):
        return True
    if isinstance(v, str) and v.startswith("$"):
        own = caller[int(v[1:])]
        if own.at == "stack":
            # The words past the registers, numbered on from them: four on Win64, six on System V.
            k = [c for c in caller if c.at == "stack"].index(own)
            return re.fullmatch(rf"arg({4 + k}|{6 + k})(\.0)?", e) is not None
        return re.fullmatch(rf"{own.at}(\.0)?", re.sub(r"^v\d+$", "", e)) is not None
    if isinstance(v, str) and v.startswith("@"):
        return any(n in e for n in shown(v[1:]))
    if not isinstance(v, (int, tuple)):
        n = number(v)
        if n is None:
            raise SystemExit(f"{v!r}: no value; state the call with //=")
        v = n
    if isinstance(v, tuple):
        v = v[1]
    if isinstance(v, float):
        raws = [struct.unpack("<Q", struct.pack("<d", v))[0]] if s.width == 64 else [struct.unpack("<I", struct.pack("<f", v))[0]]
        if re.fullmatch(r"-?[\d.]+(e[+-]?\d+)?f?", e) and "." in e:
            return float(e.rstrip("f")) == v and e.endswith("f") == (s.width == 32)
        n = number(e)
        return n in raws
    n = number(e)
    if n is None:
        n = evaluate(e, before)
    if isinstance(n, float):
        n = struct.unpack("<Q", struct.pack("<d", n))[0]
    return n is not None and (n - v) % (1 << s.width) == 0


def orders(want, abi):
    """The orders a list of arguments may stand in: the source's, and on System V, where two
    counters do not say how the two files interleave, the registers of each file, then the stack."""
    out = [want]
    if abi == "sysv":
        out.append([s for s in want if s.at in REGS[abi]] + [s for s in want if s.at.startswith("xmm")] + [s for s in want if s.at == "stack"])
    return out


MAYBE = re.compile(r"\s*/\* maybe(?: also)?: (.*?) \*/\s*$")


def judge_partial(args, possible, want, abi, before, caller, shown):
    """A list that says which of its values it is sure of and which registers may hold more: marked where each value it is
    sure of is the next one passed, and each one it leaves out is named with its register and value."""
    named = {}
    for p in split(possible):
        m = re.fullmatch(r"(.*?) in (\w+)", p)
        named[m[2] if m else p.split(".")[0]] = m[1] if m else p
    for order in orders(want, abi):
        rest = list(args)
        for s in order:
            if rest and agrees(rest[0], s, before, caller, shown):
                rest.pop(0)
            elif s.at not in named or not agrees(named[s.at], s, before, caller, shown):
                break
        else:
            if not rest:
                return "marked", ""
    return "wrong", f"sure of {args}, maybe {possible}"


def judge_call(args, want, abi, before, caller, shown):
    if args and (m := MAYBE.search(args[-1])):
        sure = args[-1][:m.start()].strip()
        return judge_partial(args[:-1] + [sure] * bool(sure), m[1], want, abi, before, caller, shown)
    best = ("wrong", f"{len(args)} for {len(want)}")
    for order in orders(want, abi):
        if len(args) != len(order):
            continue
        ok = [agrees(a, s, before, caller, shown) for a, s in zip(args, order)]
        if all(ok):
            return "right", ""
        if all(o or marked(resolve(a, before)) for o, a in zip(ok, args)):
            best = ("marked", "")
        elif best[0] == "wrong":
            k = ok.index(False)
            best = ("wrong", f"argument {k} is {args[k]!r}, not {order[k].value!r}")
    return best


def printed_calls(text, names):
    """[(arguments, text above)] of the calls to any of `names` (or through a pointer, for `*`)."""
    out = []
    # `(*p)(...)`, `(*((uint64_t*)t)[i])(...)`: a bracketed read with a list after it.
    pats = [r"\(\*"] if names == ["*"] else [r"(?<![\w:~])(?:\w+_(?:so|dll)(?:_\d+)*__)?" + re.escape(n) + r"(?=\()" for n in names]
    for p in pats:
        for m in re.finditer(p, text):
            i = close(text, m.start()) if names == ["*"] else m.end()
            groups = []
            while i < len(text) and text[i] == "(":
                j = close(text, i)
                groups.append(text[i + 1:j - 1])
                i = j
                if (k := re.match(r" const(?=\()", text[i:])):
                    i += k.end()
            if groups:
                line = text.rfind("\n", 0, m.start()) + 1
                out.append((split(groups[-1]), text[:line], text[line:text.find("\n", line)].strip()))
        if out:
            break
    return out


def judge_params(sig, f, abi, named):
    """The signature's parameters against the registers and stack words the prototype means."""
    types = ["ptr"] * hidden(f["ret"], abi) + full_types(f)
    want = slots(types, None, abi)
    i = sig.find("(")
    got = [p for p in split(sig[i + 1:close(sig, i) - 1]) if p != "void"]
    if named and not f["name"].startswith("k_"):
        # The name's own list: right as a list of C++ parameters, and it says no register.
        n = len(f["types"])
        if f["method"]:
            return "wrong", "this is not said"
        return ("marked", "the name's list") if len(want) == len(got) == n and not f["regs"] else ("wrong", f"the name's {n}, {len(want)} in truth")
    if any("/*" in p for p in got):
        return "marked", ""
    dots = "..." in got
    got = [p for p in got if p != "..."]
    regs = {re.search(r"([\w.]+)$", p)[1]: p for p in got}
    in_regs = {s.at: s for s in want if s.at != "stack"}
    if f["variadic"] != dots:
        return "wrong", f"{len(got)} fixed, variadic {dots}"
    known = {n for n in regs if n in REGS[abi] or n.startswith("xmm")}
    if extra := known - set(in_regs):
        return "wrong", f"added {sorted(extra)}"
    lost = set(in_regs) - known
    if lost and not f["unread"]:
        return "wrong", f"lost {sorted(lost)}"
    for n in known:
        s, ty = in_regs[n], regs[n][:-len(n)].strip()
        if s.file == "f" and s.width == 32 and ty != "float" or s.file == "f" and s.width == 64 and f["name"] != "c_sv_3" and ty != "double":
            return "wrong", f"{n} is {ty}"
    if len(regs) - len(known) != sum(s.at == "stack" for s in want):
        return "wrong", f"{len(regs) - len(known)} on the stack for {sum(s.at == 'stack' for s in want)}"
    # The words of the stack come last and in order; only whole words of a prototype have a type here.
    words = [s for s in want if s.at == "stack"]
    for s, p in zip(words, got[len(got) - len(words):]):
        ty = p.split()[0]
        if s.file == "f" and ty != FLOAT_NAME[s.width] or s.file == "i" and ty in FLOAT_NAME.values():
            return "wrong", f"{p} for a word that is {s.file}{s.width}"
    return "right", ""


def judge_return(sig, f, abi, named):
    if named and not f["name"].startswith("k_") and f["name"] not in ("Cls::Cls", "Cls::~Cls"):
        return "marked", "the name says none"
    head = sig[:sig.find("(")]
    ty = re.sub(r"\s*[\w:~]+$", "", head).strip()
    ret = "void" if hidden(f["ret"], abi) and ty == "void" else f["ret"]
    if "/*unknown*/" in ty:
        return "marked", ""
    if ret == "void":
        return ("right", "") if ty in ("void", "") else ("wrong", f"{ty} for void")
    if hidden(ret, abi):
        return ("right", "") if ty not in ("float", "double") else ("wrong", f"{ty} for a pointer")
    if ret in ("ll", "ld", "dd", "sv"):
        # Two registers: one type is half of it.
        return ("right", "") if re.search(r"pair|struct|,|\{", ty) else ("wrong", f"{ty} for two registers")
    want = {"f32": "float", "f64": "double"}.get(ret)
    if want or ty in ("float", "double"):
        return ("right", "") if ty == want else ("wrong", f"{ty} for {ret}")
    return ("right", "") if ty != "void" else ("wrong", f"void for {ret}")


def planted(sig, f, abi, by_name, right_calls, caller, shown):
    """Each answer judged right, spoilt in every way this file knows, must no longer be: (what, still right)."""
    i = sig.find("(")
    end = close(sig, i)
    params, tail = [p for p in split(sig[i + 1:end - 1]) if p != "void"], sig[end:]
    line = lambda ps, head=sig[:i]: f"{head}({', '.join(ps) or 'void'}){tail}"
    if judge_params(sig, f, abi, by_name)[0] == "right":
        more = "uint64_t r9" if not any(p.endswith("r9") for p in params) else "uint64_t arg_9"
        yield "a parameter added", line(params + [more]), judge_params(line(params + [more]), f, abi, by_name)[0]
        for k, p in enumerate(params):
            if not f["unread"]:
                yield "a parameter dropped", line(params[:k] + params[k + 1:]), judge_params(line(params[:k] + params[k + 1:]), f, abi, by_name)[0]
            other = {"float": "double", "double": "float"}.get(p.split()[0])
            if other and not any(t in STRUCT for t in f["types"]):
                spoilt = params[:k] + [other + p[len(p.split()[0]):]] + params[k + 1:]
                yield "a parameter of the other width", line(spoilt), judge_params(line(spoilt), f, abi, by_name)[0]
    if judge_return(sig, f, abi, by_name)[0] == "right":
        for ty in ("void", "uint64_t", "float", "double"):
            now = sig.split()[0]
            integer = lambda t: t not in ("void", "float", "double")
            if ty != now and not (integer(ty) and integer(now)) and not (hidden(f["ret"], abi) and ty == "void"):
                spoilt = line(params, re.sub(r"^.*?(?=[\w:~]+$)", ty + " ", sig[:i]))
                yield "another return", spoilt, judge_return(spoilt, f, abi, by_name)[0]
    for args, want, before in right_calls:
        for k, a in enumerate(args):
            hidden_loss = args[:k] + args[k + 1:]
            hidden_loss = hidden_loss[:-1] + [(hidden_loss[-1] if hidden_loss else "") + " /* maybe also: 0x7777 in r9 */"]
            yield "an argument lost under a maybe", hidden_loss, "wrong" if judge_call(hidden_loss, want, abi, before, caller, shown)[0] == "wrong" else "right"
            yield "an argument dropped", args, judge_call(args[:k] + args[k + 1:], want, abi, before, caller, shown)[0]
            if not any(s.value in ("&", "_", None) for s in want):
                yield "an argument of another value", args, judge_call(args[:k] + ["0x7777"] + args[k + 1:], want, abi, before, caller, shown)[0]
        for k in range(len(args) - 1):
            spoilt = args[:k] + [args[k + 1], args[k]] + args[k + 2:]
            # On System V the two files may stand either way round: `f(1, 2.0)` and `f(2.0, 1)` are one call.
            same = any(judge_call(args, o, abi, before, caller, shown)[0] == "right" and [id(s) for s in o[:k] + [o[k + 1], o[k]] + o[k + 2:]] in [[id(s) for s in q] for q in orders(want, abi)]
                       for o in orders(want, abi) if len(o) == len(args))
            if not same and resolve(args[k], before) != resolve(args[k + 1], before) and not any(s.value in ("&", "_", None) for s in want):
                yield "two arguments swapped", spoilt, judge_call(spoilt, want, abi, before, caller, shown)[0]
        yield "an argument added", args, judge_call(args + ["rcx.9"], want, abi, before, caller, shown)[0]


def images(out):
    """(label, abi, source, file with symbols, file without, nm)"""
    jobs = []
    for src in ("call_args.c", "call_args.cpp"):
        cpp = src.endswith("cpp")
        for cc, abi, cmd, nm, strip_with in (
            ("gcc", "sysv", ["g++" if cpp else "gcc"], "nm", "strip"),
            ("clang", "sysv", ["clang++" if cpp else "clang"], "nm", "strip"),
            ("mingw", "win64", [f"{PE}-g++" if cpp else f"{PE}-gcc"], f"{PE}-nm", f"{PE}-strip"),
            ("clang-pe", "win64", ["clang++" if cpp else "clang", f"--target={PE}"], f"{PE}-nm", f"{PE}-strip")):
            for o in ("-O0", "-O1", "-O2"):
                base = f"{out}/{'x' if cpp else 'c'}.{cc}{o}"
                ext = "so" if abi == "sysv" else "dll"
                full, bare = f"{base}.g.{ext}", f"{base}.{ext}"
                args = [*cmd, o, "-shared", "-w", *(["-std=c++20"] if cpp else []), *(["-fPIC", "-Wl,-Ttext-segment=0x40000000"] if abi == "sysv" else ["-Wl,--image-base=0x40000000"]), f"{HERE}/{src}", "-lm", "-o", full]
                jobs.append((f"{cc}{o}", abi, src, full, bare, nm, strip_with, args))
    made = []
    for label, abi, src, full, bare, nm, strip_with, args in jobs:
        if not shutil.which(args[0]) or not shutil.which(nm):
            print(f"skipped {label} {src}: no {args[0]}", file=sys.stderr)
            continue
        r = subprocess.run(args, capture_output=True, text=True, env=ENV)
        if r.returncode:
            print(f"skipped {label} {src}: {r.stderr.strip().splitlines()[0][:160]}", file=sys.stderr)
            continue
        subprocess.run([strip_with, "-o", bare, full], check=True, env=ENV)
        made.append((label, abi, src, full, bare, nm))
    return made


def symbols(nm, path):
    """The fixture's own functions by the name the source gives them, from nm."""
    out = {}
    for l in subprocess.run([nm, "-C", path], capture_output=True, text=True, env=ENV).stdout.splitlines():
        m = re.match(r"([0-9a-f]+) [tT] (.+)$", l)
        if m:
            name = re.sub(r"\(.*$", "", m[2])
            out.setdefault(name, int(m[1], 16))
    return out


def ask(engine, path, addrs, cwd):
    os.makedirs(cwd + "/.n0x", exist_ok=True)
    lines = "".join(f"decomp pseudo --addr {a:#x}\n" for a in addrs)
    r = subprocess.run([engine, "serve", "--file", path, "--quiet"], input=lines, capture_output=True, text=True, cwd=cwd, env=ENV)
    rows = [json.loads(l) for l in r.stdout.splitlines()]
    if len(rows) != len(addrs) + 1:
        raise SystemExit(f"{path}: {len(rows) - 1} answers for {len(addrs)} questions\n{r.stderr[-400:]}")
    return rows[1:]


def measure(engine, out, image):
    label, abi, src, full, bare, nm = image
    fns = source(f"{HERE}/{src}")
    at = symbols(nm, full)
    have = {n: at[n] for n in fns if n in at and not n.startswith("r_")}
    rows, plants = [], []
    for named, path in ((True, full), (False, bare)):
        key = f"{os.path.basename(path)}"
        answers = ask(engine, path, have.values(), f"{out}/run/{key}")
        texts = {}
        for (n, va), r in zip(have.items(), answers):
            f = dict(fns[n], cpp=src.endswith("cpp"))
            where = (abi, label, "named" if named else "stripped", f["cls"], n)
            if not r.get("ok"):
                rows.append((*where, "params", "wrong", "no answer: " + str(r.get("error"))[:80]))
                continue
            text = "\n".join(r["data"]["pseudo"])
            texts[n] = text
            sig = r["data"]["signature"]
            by_name = f["cpp"] and not re.search(r"\bsub_[0-9a-fA-F]+\(", sig)
            rows.append((*where, "params", *judge_params(sig, f, abi, by_name)))
            rows.append((*where, "return", *judge_return(sig, f, abi, by_name)))
            # A PE image's own symbol table is not read, so there a hidden callee has no name in either.
            shown = lambda callee: [callee] + ([f"sub_{at[callee]:x}", f"sub_{at[callee]:X}"] if callee in at else [])
            caller = slots(["ptr"] * hidden(f["ret"], abi) + full_types(f), None, abi)[hidden(f["ret"], abi):]
            body = text[text.find("\n") + 1:]
            right_calls = []
            for callee, want in expected_calls(f, fns, abi):
                if callee == n:
                    continue
                calls = printed_calls(body, ["*"] if callee == "*" else shown(callee))
                verdicts = [(*judge_call(a, want, abi, before, caller, shown), line) for a, before, line in calls] or [("wrong", "no such call", "")]
                verdict = min(verdicts, key=lambda v: ("right", "marked", "wrong").index(v[0]))
                rows.append((*where, "call", verdict[0], f"{callee}: {verdict[1]} | {verdict[2]}"))
                if verdict[0] == "right":
                    right_calls += [(a, want, before) for (a, before, _), v in zip(calls, verdicts) if v[0] == "right"][:1]
            plants += [(n, what, str(spoilt), v) for what, spoilt, v in planted(sig, f, abi, by_name, right_calls, caller, shown)]
        json.dump(texts, open(f"{out}/{key}.json", "w"), indent=0)
    return rows, plants


def main():
    engine, out = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
    os.makedirs(out, exist_ok=True)
    made = images(out)
    if not made:
        raise SystemExit("no compiler to build with")
    with concurrent.futures.ThreadPoolExecutor(4) as ex:
        done = list(ex.map(lambda i: measure(engine, out, i), made))
    rows = [r for rs, _ in done for r in rs]
    with open(f"{out}/verdicts.tsv", "w") as w:
        w.writelines("\t".join(r) + "\n" for r in rows)
    table = collections.defaultdict(collections.Counter)
    for abi, label, names, cls, fn, what, verdict, why in rows:
        table[abi, cls][what, verdict] += 1
        table[abi, "all"][what, verdict] += 1
        if "-v" in sys.argv and verdict != "right":
            print(f"{abi} {label} {names} {fn} {what}: {verdict} {why}")
    print(f"{'':16}" + "".join(f"{w:>22}" for w in ("parameters", "return", "calls")) + "\n" + f"{'abi   class':16}" + f"{'right marked wrong':>22}" * 3)
    for (abi, cls), c in sorted(table.items(), key=lambda t: (t[0][0], t[0][1] == "all", t[0][1])):
        print(f"{abi:6}{cls:10}" + "".join(f"{c[w, 'right']:>10}{c[w, 'marked']:>6}{c[w, 'wrong']:>6}" for w in ("params", "return", "call")))
    if "--calibrate" in sys.argv:
        seen = collections.defaultdict(collections.Counter)
        for _, plants in done:
            for fn, what, spoilt, verdict in plants:
                seen[what]["still right" if verdict == "right" else "caught"] += 1
                if verdict == "right" and "-v" in sys.argv:
                    print(f"not caught: {fn} {what}: {spoilt}")
        print("\nplanted in the answers judged right: " + "; ".join(f"{w}: {c['caught']} caught, {c['still right']} not" for w, c in sorted(seen.items())))
    if "--holds" in sys.argv:
        lost = []
        for line in open(sys.argv[sys.argv.index("--holds") + 1]):
            if line.strip() and not line.startswith("#"):
                abi, cls, what = line.split()
                c = table.get((abi, cls))
                if c is not None and (c[what, "wrong"] or c[what, "marked"]):
                    lost.append(line.strip())
        if lost:
            raise SystemExit("no longer all right: " + "; ".join(lost))


if __name__ == "__main__":
    main()
