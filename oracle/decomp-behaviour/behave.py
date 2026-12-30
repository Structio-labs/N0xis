#!/usr/bin/env python3
"""Behaviour: each body the engine prints, compiled with one prelude, run against the original on generated inputs.

Usage: behave.py ENGINE OUTDIR [--only SET]
`--only muldiv` (or `callargs`, `atomics`, `lanes`, `shapes`, `alloca`, `apart`, `copies`, `ways`) runs one set outside the default run instead (`ONLY` below).
Builds the libraries, asks ENGINE for every function of each (`function discover`, then one `decomp pseudo` per start,
each under `ulimit -v 4194304` in a project of its own), and prints the counts per set. Everything goes under OUTDIR:
results.json, functions.tsv (one line per function per build, what `report.py` reads), lib/, bodies/, runs/.

Level 0: the body exactly as printed, prelude only (does it compile).
Level 1: the same text through one mechanical layer, each rule counted per body:
  ssa      x.N -> x_N (no C identifier holds a dot)
  undecl   an identifier used and never declared gets a declaration: 128-bit for xmmN and a name the body gives sixteen bytes, the entry value for rdi..r9
           and their .0, a scratch frame for rsp/rbp, else uint64_t = 0
  star     unary * on an integer: reads as *(uint64_t*)
  bits     double/float in a signature mean the register bits the intrinsics return
           and /*unknown*/ in one is a word
  float    a floating literal (1024.0, 0.5f) and what is read through a pointer to `double` or `float` are numbers: their bits, which
           the registers hold and the intrinsics take
  as_said  an access of an integer's type is of an integer, and so is the variable it gives: where a number is wanted (an operand of a
           floating operation or relational, a `double` returned, passed or stored) its value is converted, as C does it, and a number
           stored through a pointer to an integer is cut to one. Nothing is known of an access but what the text says
  number_rel a relational with a floating number on a side compares numbers: a floating literal, a `double` parameter, what an
           operation on numbers gives, what is read as `double`, a register that no line gives an integer. A side that says it is an
           integer is converted
  callee   a callee is bound by address in the image; imports by name
  untyped_ptr `struct_x_0 *x` with no printed definition: x points at 24 bytes, and a step from it goes that far, as C has it;
           x->field_0xN reads 64 bits, N bytes from x
  subscript x[i] on an integer: elements of the width of the cast in front, else 64 bits
  call_slot (*x)(...) on an integer: a call to the value x holds, as the engine prints it; (**x)(...) and
           (*x->field_0xN)(...): a call to what is read there; x_N(...) a call to the value
Nothing else touches a body. A wrong answer here is the body's; a would-not-compile is reported with the compiler's reason.
The layer is a generous reader, so "same" is an upper bound on what a reader of the printed body gets: see README.md.
"""
import concurrent.futures as cf, json, os, re, resource, shutil, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ORACLE = os.path.dirname(HERE)
BASE = 0x40000000
INPUTS = 500
CFLAGS = ["-std=gnu11", "-O0", "-w", "-fwrapv", "-fno-strict-aliasing", "-fpermissive", "-fno-builtin"]  # + -I OUTDIR, set by main
ENV = dict(os.environ, LC_ALL="C", LANG="C")
KEYWORDS = {"if", "while", "for", "switch", "return", "sizeof", "do", "else", "case", "default", "goto", "break", "continue"}
INTS = {"bool": (8, 0), "uint8_t": (8, 0), "int8_t": (8, 1), "char": (8, 1),
        "uint16_t": (16, 0), "int16_t": (16, 1), "short": (16, 1),
        "uint32_t": (32, 0), "int32_t": (32, 1), "int": (32, 1), "unsigned int": (32, 0), "float": (32, 0),
        "uint64_t": (64, 0), "size_t": (64, 0), "long": (64, 1), "int64_t": (64, 1), "double": (64, 0)}
HELD = {  # kinds, source return bits (0 void), returns a string
    "h_strlen": ("s", 64), "h_strchr": ("sn", 64), "h_strcmp": ("ss", 32), "h_memcmp": ("BBn", 32), "h_memrev": ("bn", 0), "h_crc32": ("bn", 32), "h_fnv1a": ("s", 32), "h_popcount": ("v", 32), "h_gcd": ("vv", 64),
    "h_isqrt": ("v", 32), "h_clamp": ("vvv", 32), "h_bsearch": ("Snn", 64), "h_isort": ("bn", 0), "h_bitrev": ("v", 32), "h_atol": ("s", 64), "h_hexval": ("v", 32), "h_utf8len": ("c", 32), "h_sum32": ("bn", 64), "h_max32": ("bn", 32),
    "h_struct": ("b", 64), "h_struct_set": ("bv", 0), "h_day": ("n", 32), "h_fall": ("vv", 32), "h_trace": ("bm", 64), "h_div10": ("v", 32), "h_mod7": ("v", 32), "h_udiv1000": ("v", 32), "h_rotl": ("vv", 32), "h_cmp3": ("vv", 32), "h_abs": ("v", 32),
    "h_satadd": ("vv", 32), "h_toupper": ("c", 8), "h_ispow2": ("v", 32), "h_bswap": ("v", 64), "h_count_eq": ("Bnc", 32), "h_fill16": ("bnc", 0), "h_collatz": ("v", 64), "h_call3": ("vv", 32), "h_call_loop": ("v", 32), "h_table": ("v", 32), "h_name": ("n", 64),
    "mf_branch": ("vv", 64), "mf_signed": ("vvv", 64), "mf_three": ("vvv", 64), "mf_select": ("vvv", 64), "mf_twice": ("vvv", 64), "mf_loop": ("vv", 64), "mf_overwritten": ("bv", 64), "mf_strcmp": ("ss", 64), "mf_borrow": ("vvv", 64), "pf_two_names": ("vv", 64), "pf_part": ("v", 64), "pf_indexed": ("vv", 64), "sl_refused": ("s", 64), "sl_nested": ("sv", 64), "po_wide": ("b", 64), "po_halves": ("vv", 64), "po_astride": ("vv", 64), "po_filled": ("vv", 64), "po_first_filled": ("vv", 64), "po_by_fields": ("vv", 64), "po_first_byte": ("vv", 64), "po_by_index": ("vv", 64), "po_by_address": ("vv", 64),
    "ln_int_d": ("bv", 0), "ln_long_d": ("bv", 0), "ln_int_f": ("bv", 0), "ln_vex_int_d": ("bv", 0), "ln_vex_int_f": ("bv", 0), "ln_widen": ("b", 0), "ln_narrow": ("b", 0), "ln_root_d": ("b", 0), "ln_root_f": ("b", 0), "ln_sum_d": ("b", 0), "ln_sum_f": ("b", 0), "ln_move_d": ("b", 0), "ln_move_f": ("b", 0), "ln_move_q": ("b", 0), "ln_upper": ("bv", 64), "ln_low": ("bv", 64), "ln_alone": ("bv", 0), "ln_loaded": ("bv", 0), "ln_loop": ("bv", 0), "ln_choice": ("bv", 0),
    "ap_note": ("vv", 64), "ap_step": ("vv", 64), "ap_other": ("vv", 64), "ap_loop": ("bnv", 64), "ap_leaves": ("bnv", 64), "ap_early": ("vvv", 64), "ap_early_back": ("vv", 64),
    "ap_two_ways": ("bnv", 64), "ap_cases": ("vv", 64), "ap_keeps": ("vvv", 64), "ap_calls": ("vv", 64),
    "cp_sum": ("Bn", 64), "cp_fill": ("bnc", 0), "cp_copy": ("bBn", 0), "cp_copy_then": ("bBn", 64), "cp_zero_block": ("b", 0), "cp_copy_block": ("bB", 0), "cp_on_the_frame": ("Bn", 64), "cp_onto_the_frame": ("Bv", 64), "cp_beside": ("Bv", 64),
    "cp_ends_1": ("bBn", 64), "cp_ends_2": ("bBn", 64), "cp_ends_4": ("bBn", 64), "cp_ends_8": ("bBn", 64), "cp_fill_2": ("bvn", 64), "cp_fill_4": ("bvn", 64), "cp_fill_8": ("bvn", 64), "cp_over_itself": ("bn", 0), "cp_over_itself_8": ("bn", 0),
    "cp_over_slots": ("Bv", 64), "cp_from_slots": ("bv", 64), "cp_filled_slots": ("vn", 64),
    "cp_one_of_each": ("bB", 64), "cp_put_each": ("bv", 64), "cp_taken": ("Bn", 64), "cp_taken_wide": ("B", 64), "cp_hinted": ("bn", 64),
    "al_mix": ("bn", 64), "al_fill": ("bnv", 0), "al_one": ("n", 64), "al_array": ("n", 64), "al_many_pages": ("n", 64), "al_beside": ("nv", 64), "al_two": ("nn", 64), "al_one_way": ("nv", 64),
    "al_in_a_loop": ("nv", 64), "al_passed_on_the_stack": ("nv", 64), "al_reversed": ("bn", 64), "al_of_known_size": ("nv", 64),
    "wb_either": ("vvv", 64), "wb_of_three": ("vvn", 64), "wb_either_kept": ("vvb", 64), "wb_nearer": ("vvv", 64), "wb_either_number": ("v/gg>", 64), "wb_either_single": ("v/hh>", 32), "wb_of_three_numbers": ("n/ggg>", 64), "wb_loaded": ("vGb>", 64), "wb_loaded_single": ("vHb>", 32), "wb_capped": ("b/g>", 64), "wb_kept": ("Gv/g>", 64), "wb_kept_twice": ("GGv>", 64), "wb_as_it_came": ("v/g>", 64), "wb_by_case": ("nG/g>", 64), "wb_grown": ("v/g>", 64), "wb_summed": ("Gv>", 64), "wb_largest": ("Gm>", 64), "wb_early": ("Gmb>", 64), "wb_whole": ("vv>", 64), "wb_from_bits": ("vb>", 64), "wb_cut": ("Gv", 64), "wb_counted": ("Gv", 64), "wb_told": ("/gg", 64), "wb_nothing": ("Gv", 0), "wb_nothing_early": ("Gm", 0), "wb_later": ("Gvb", 64),
    "at_xadd8": ("bv", 64), "at_xadd16": ("bv", 64), "at_xadd32": ("bv", 64), "at_xadd64": ("bv", 64), "at_xsub32": ("bv", 64), "at_add_new32": ("bv", 64), "at_add_only32": ("bv", 0), "at_release": ("b", 64), "at_swap8": ("bv", 64), "at_swap32": ("bv", 64), "at_swap64": ("bv", 64), "at_store32": ("bv", 0), "at_store_then_swap": ("bv", 64), "at_cas32": ("bvv", 64), "at_cas64": ("bvv", 64), "at_cas_seen32": ("bvv", 64), "at_cas_found32": ("bv", 64), "at_mul32": ("bv", 64), "at_max64": ("bv", 64), "at_and32": ("bv", 64), "at_or_test64": ("bv", 64), "at_xor8": ("bv", 64), "at_nand16": ("bv", 64)}
SRC = {"emu": ORACLE + "/emu.c", "emu_fp": ORACLE + "/emu_fp.c", "emu_calls": ORACLE + "/emu_calls.c", "emu_switch": ORACLE + "/emu_switch.c", "emu_simd": ORACLE + "/emu_simd.c", "heldout": HERE + "/heldout.c", "muldiv": ORACLE + "/muldiv.c", "callargs": ORACLE + "/call-args/call_args.c", "atomics": ORACLE + "/atomics.c", "lanes": ORACLE + "/lanes.c", "shapes": ORACLE + "/shapes.c", "alloca": ORACLE + "/alloca.c", "apart": ORACLE + "/apart.c", "copies": ORACLE + "/copies.c", "ways": ORACLE + "/ways_back.c"}
LIBS = [("emu", "gcc", "-O1"), ("emu_fp", "gcc", "-O1"), ("emu_calls", "gcc", "-O1"), ("emu_switch", "gcc", "-O1"), ("emu_simd", "gcc", "-O1"),
        ("emu", "gcc", "-O2"), ("emu_fp", "gcc", "-O2"), ("emu_calls", "gcc", "-O2"), ("emu_switch", "gcc", "-O2"), ("emu_simd", "gcc", "-O2"),
        ("heldout", "gcc", "-O1"), ("heldout", "gcc", "-O2"), ("heldout", "clang", "-O2"), ("emu", "clang", "-O2"), ("emu_switch", "clang", "-O2"), ("emu_calls", "clang", "-O2")]

# Sets outside the default run, one per class of operation, each at gcc and clang -O1 and -O2. Run with `--only SET`.
ONLY = {s: [(s, c, o) for c in ("gcc", "clang") for o in ("-O1", "-O2")] for s in ("muldiv", "callargs", "atomics", "lanes", "shapes")}
# How a block is taken depends on the flag, and gcc -O0 works the size out with a division.
ONLY["alloca"] = [("alloca", c, o + p) for c in ("gcc", "clang") for o in ("-O0", "-O2") for p in (" -fno-stack-clash-protection", " -fstack-clash-protection")]
# gcc places parts of a function apart from -O2 on.
ONLY["apart"] = [("apart", c, o) for c in ("gcc", "clang") for o in ("-O2", "-O3")]
# When a compiler fills and copies by string instructions is its own choice by size and level, and an option of gcc.
ONLY["copies"] = [("copies", "gcc", "-Os"), ("copies", "gcc", "-O2 -mstringop-strategy=rep_byte"), ("copies", "gcc", "-O2 -mstringop-strategy=rep_8byte"), ("copies", "clang", "-Os -mno-avx")]
# Whether one of two values is chosen by a branch or without one is the compiler's choice by level, and an option of gcc.
ONLY["ways"] = [("ways", "gcc", o) for o in ("-O1", "-O2", "-Os", "-O1 -fno-if-conversion -fno-if-conversion2 -fno-tree-loop-if-convert")] + [("ways", "clang", o) for o in ("-O1", "-O2", "-Os")]

def libname(s, c, o):
    return f"{s}.{c}{o}".replace(" ", "")


def strip_comments(t):
    return re.sub(r"//[^\n]*", "", re.sub(r"/\*.*?\*/", "", t, flags=re.S))


def parse_sig(text, head_only=None):
    """(return type text, name, [(type, pname)], variadic). One parser for the engine's signature and the source's."""
    t = strip_comments(text)
    m = re.search(r"\(", t)
    if not m:
        return None
    depth, i = 0, m.start()
    while i < len(t):
        depth += t[i] == "("
        depth -= t[i] == ")"
        if depth == 0:
            break
        i += 1
    head, inner = t[:m.start()].strip(), t[m.start() + 1:i]
    nm = re.search(r"([A-Za-z_~][\w:~]*)\s*$", head)
    if not nm:
        return None
    ret = head[:nm.start()].strip()
    ret = re.sub(r"\b(EXPORT|EX|E|static|inline|const|__attribute__\(\(\w+\)\))\b", "", ret).strip()
    ps, d, cur = [], 0, ""
    for c in inner:
        if c == "," and d == 0:
            ps.append(cur); cur = ""
            continue
        # A template argument list is one parameter's type: `std::tuple<void (*)(T*, unsigned long), T*,
        # unsigned long>` is one `this`, which counting its commas made three (four libFuzzer
        # destructors once their class was named, read as a fall in exact parameter counts).
        d += c in "([<"
        d -= c in ")]>"
        cur += c
    if cur.strip():
        ps.append(cur)
    params, variadic = [], False
    for p in ps:
        p = p.strip()
        if p == "..." or p.endswith("..."):
            variadic = True
            continue
        if p == "void":
            continue
        q = re.match(r"(.*?)([A-Za-z_]\w*)\s*(\[[^\]]*\])?$", p, re.S)
        params.append((q[1].strip() or "?", q[2]) if q else (p, ""))
    return ret, nm[1], params, variadic


def retinfo(ret):
    r = re.sub(r"\bconst\b", "", ret).strip()
    if r == "void":
        return (0, 0, True)
    if r.endswith("*"):
        return (64, 0, False)
    return (*INTS.get(r, (64, 0)), False)


SLOTS = {"rdi": 0, "rsi": 1, "rdx": 2, "rcx": 3, "r8": 4, "r9": 5}


def slot_of(pname, pos):
    if pname in SLOTS:
        return SLOTS[pname]
    return pos


def wrapper(sig, kinds, src_bits):
    ret, name, params, _ = sig
    args, ints, numbers = [], 0, 0
    for ty, pn in params:
        t = re.sub(r"\bconst\b", "", ty).strip()
        if pn.startswith("xmm") or t in ("double", "float"):
            # Past the six of whole numbers stand those of the floating registers.
            at = int(pn[3:]) if re.fullmatch(r"xmm\d+", pn) else numbers
            numbers += 1
            v = f"a[{6 + at}]" if at < 3 else "0"
        else:
            s = slot_of(pn, ints)
            ints += 1
            v = f"a[{s}]" if s < 6 else "0x5a5a5a5a"
        if t == "double":
            args.append(f"bh_b2d({v})")
        elif t == "float":
            args.append(f"bh_b2f((uint32_t){v})")
        else:
            args.append(f"({ty}){v}")
    w, sg, void = retinfo(ret)
    call = f"{name}({', '.join(args)})"
    r = re.sub(r"\bconst\b", "", ret).strip()
    if void:
        ret_stmt = f"{call}; return 0;"
    elif r == "double":
        ret_stmt = f"return bh_d2b({call});"
    elif r == "float":
        ret_stmt = f"return bh_f2b({call});"
    else:
        ret_stmt = f"return (uint64_t){call};"
    return f'''
#undef {name}
uint64_t bh_call(uint64_t *a) {{ {ret_stmt} }}
const char *BH_NAME = "{name}", *BH_KINDS = "{kinds}";
int BH_RET_BITS = {w}, BH_RET_SIGNED = {sg}, BH_VOID = {int(void)}, BH_SRC_BITS = {src_bits}, BH_RET_STR = {int(name == "h_name")}, BH_FP = {int(name.startswith(("emu_fp", "emu_simd")))};
'''


LETTERS = {"b": "int8_t", "B": "uint8_t", "w": "int16_t", "W": "uint16_t", "d": "int32_t", "D": "uint32_t", "q": "int64_t", "Q": "uint64_t",
           "p": "uint64_t", "f": "float", "g": "double", "v": "void"}


def library_prototypes(path=os.path.join(HERE, "../../crates/n0xis-core/src/prototypes/linux.txt")):
    """name -> (parameter types, result, variadic), from the table made of glibc's headers; what it has no C type for here is left out."""
    out = {}
    for l in open(path):
        if l.startswith("#"):  # what the table was made from
            continue
        name, line = l.rstrip("\n!").split("\t")
        params, ret = line.split(">")
        if set(params.rstrip(".") + ret) <= set(LETTERS):
            out[name] = ([LETTERS[c] for c in params.rstrip(".")], LETTERS[ret], params.endswith("."))
    return out


LIBRARY = library_prototypes()


WORD = re.compile(r"arg\d+")


def printed_prototype(signature):
    """The same of a signature the engine printed. None where it states a type this does not pass."""
    sig = parse_sig(signature or "")
    if not sig or sig[3]:
        return None
    def c_type(t):
        t = re.sub(r"\bconst\b", "", t).strip()
        return t if t in INTS or t in ("float", "double") else None if t.startswith("__m") else "uint64_t"
    params, ret = [], sig[0].strip()
    for t, name in sig[2]:
        if WORD.fullmatch(name):
            # A word of the stack, which C passes there once the six registers are taken; a `double` in one goes as its bits.
            params += ["pad"] * (6 - sum(p not in ("float", "double") for p in params)) + ["word"]
        else:
            params.append(c_type(t))
    ret = "void" if ret == "void" else c_type(ret) if ret else "uint64_t"
    return None if None in params or ret is None else (params, ret, False)


def typed_call(name, address, prototype):
    """A macro that calls `address` by its prototype, the arguments as the body has them: whole registers, a floating one its bits.
    An `int` in a 64-bit register is cut and extended by the callee's type, as its caller did before the call, and a double goes where a double
    goes. A call that lists another number of arguments than the callee has does not compile: one of the two is wrong."""
    params, ret, variadic = prototype
    fp = {"double": ("bh_b2d(bh_given_sd({}))", "bh_d2b"), "float": ("bh_b2f(bh_given_ss({}))", "bh_f2b")}
    named = [f"a{i}" for i, t in enumerate(params) if t != "pad"]
    names = iter(named)
    given = ["0" if t == "pad" else fp[t][0].format(next(names)) if t in fp else f"({'uint64_t' if t == 'word' else t})({next(names)})" for t in params]
    params = ["uint64_t" if t in ("word", "pad") else t for t in params]
    call = f"(({ret}(*)({', '.join(params + ['...'] * variadic) or 'void'}))({address}))({', '.join(given)}{', ##__VA_ARGS__' if variadic else ''})"
    whole = f"({call})" if ret == "void" else f"((bh_u128){fp[ret][1]}({call}))" if ret in fp else f"((uint64_t){call})"
    return f"#undef {name}\n#define {name}({', '.join(named + ['...'] * variadic)}) {whole}"


def bindings(text, own, table, rules):
    """#defines binding callees by address. table: the engine's own name -> address in the image, and under "" the signature it prints for each address."""
    out = []
    signatures = table.get("", {})
    for n in sorted(set(re.findall(r"\b([A-Za-z_][\w]*)\s*\(", strip_comments(text)))):
        if n == own or n in KEYWORDS or n.startswith("bh_"):
            continue
        a = table.get(n) if n else None
        m = re.fullmatch(r"sub_([0-9a-fA-F]+)", n)
        if a is None and m:
            a = int(m[1], 16)
        if a is not None:
            prototype = printed_prototype(signatures.get(a))
            if prototype:
                out.append(typed_call(n, f"G_BASE+{a:#x}ull", prototype))
                rules.add("callee")
                continue
            out.append(f"#undef {n}\n#define {n} ((bh_fn)(G_BASE+{a:#x}ull))")
            rules.add("callee")
            continue
        m = re.fullmatch(r"(?:lib\w*_so(?:_\d+)*|extern)__(\w+)", n)
        if m and m[1] in LIBRARY and LIBRARY[m[1]][2]:
            # What the dots take goes where C puts it: a number in a floating register, an integer in one of the others.
            out.append(f'extern uint64_t bh_imp_{m[1]}() __asm__("{m[1]}");\n#define {n}(...) bh_imp_{m[1]}(BH_EACH(bh_dots, __VA_ARGS__))')
            rules.add("callee")
            continue
        if m and m[1] in LIBRARY:
            out.append(f'extern uint64_t bh_imp_{m[1]}() __asm__("{m[1]}");\n' + typed_call(n, f"&bh_imp_{m[1]}", LIBRARY[m[1]]))
            rules.add("callee")
            continue
        if m:
            out.append(f'extern uint64_t bh_imp_{m[1]}() __asm__("{m[1]}");\n#define {n} ((bh_fn)&bh_imp_{m[1]})')
            rules.add("callee")
    return "\n".join(out)


CAST_END = re.compile(r"\(\s*[\w ]*(?:_t|int|long|char|short|double|float)\s*\*?\s*\)$")


def binary_before(before):
    return bool(before) and (before[-1].isalnum() or before[-1] in "_)]") and not CAST_END.search(before) and not before.endswith("return")


def unary_star(line):
    """Rewrite unary * on an integer on this line: `*x` and `*(x + 8)` with no pointer cast read 64 bits."""
    def fix(m):
        before = line[:m.start()].rstrip()
        if binary_before(before):
            return m[0]
        return "*(bh_star_t*)" + m[1]
    line2 = re.sub(r"\*\s*([A-Za-z_]\w*)", fix, line)
    out, i = "", 0
    while True:
        m = re.compile(r"\*\s*\(").search(line2, i)
        if not m:
            out += line2[i:]
            break
        before = line2[:m.start()].rstrip()
        d, j = 0, m.end() - 1
        while j < len(line2):
            d += line2[j] == "("
            d -= line2[j] == ")"
            if d == 0:
                break
            j += 1
        inner = line2[m.end():j]
        out += line2[i:m.start()]
        if binary_before(before) or inner.rstrip().endswith("*"):
            out += m[0]
        else:
            out += "*(bh_star_t*)("
        i = m.end()
    return out


def subscript_fix(line):
    """x[i] on an integer: elements of the width of the cast in front of it, else 64 bits."""
    def f(m):
        return f"(({m[1] or 'bh_star_t'}*){m[2]})["
    return re.sub(r"(?:\((u?int(?:8|16|32|64)_t)\)\s*)?\b([A-Za-z_]\w*)\[", lambda m: (f"({m[1]})" if m[1] else "") + f(m), line)


def call_fix(line):
    """A call on an integer. The engine prints `(*x)(...)` for a call to the value x holds, whether x is a register or a
    local: it reads no memory. `(**x)(...)` reads a slot, and so does `(*(*(T*)(x + 8)))(...)`, what a field becomes here.
    `(*((uint64_t*)x)[i])(...)` calls the value the table's element holds, `(*(c ? a : b))(...)` the value in the parentheses."""
    line = re.sub(r"\(\s*\*\s*\*\s*([A-Za-z_]\w*)\s*\)\s*\(", r"((bh_fn)*(uint64_t*)\1)(", line)
    line = re.sub(r"\(\s*\*\s*\(\s*\*\s*\(bh_star_t\*\)\s*(\([^()]*\))\s*\)\s*\)\s*\(", r"((bh_fn)*(uint64_t*)\1)(", line)
    line = re.sub(r"\(\s*\*\s*\(?(?:uint64_t|bh_star_t)\*\)\s*([A-Za-z_]\w*)\s*\)\s*\(", r"((bh_fn)*(uint64_t*)\1)(", line)
    line = re.sub(r"\(\s*\*\s*(\(\((?:uint64_t|bh_star_t)\*\)\s*[A-Za-z_]\w*\)\[[^][]*\])\s*\)\s*\(", r"((bh_fn)\1)(", line)
    line = re.sub(r"\(\s*\*\s*([A-Za-z_]\w*)\s*\)\s*\(", r"((bh_fn)\1)(", line)
    for m in reversed(list(re.finditer(r"\(\s*\*\s*(?=\()", line))):
        end = closing(line, m.end())
        # The table may be an address or a frame array, `(*((uint64_t*)(void*)0x5d40)[i])(...)`: its element is still the value.
        while end and line[end:end + 1] == "[":
            end = closing(line, end, "[]")
        if end and re.match(r"\s*\)\s*\(", line[end:]):
            line = line[:m.start()] + "((bh_fn)" + line[m.end():]
    return re.sub(r"(?<![\w)])([a-z][a-z0-9]*_\d+)\s*\(", r"((bh_fn)\1)(", line)


def closing(text, at, pair="()"):
    """The place after the parenthesis that closes the one at `at`, or None."""
    d = 0
    for i in range(at, len(text)):
        d += (text[i] == pair[0]) - (text[i] == pair[1])
        if d == 0:
            return i + 1
    return None


# The operations on a whole vector register: `__paddd`, `__punpcklbw`, `__shufps`. `__pmovmskb` gives an integer.
WHOLE = r"__(?!pmovmskb|popcnt|prefetch|pause)(?:p[a-z]+\w*|unpck[lh]p[sd]|shufp[sd]|mov[hl]+ps|(?:add|sub|mul|div|sqrt|min|max)p[sd])"


def holds_a_vector(name, body):
    """Does the body give `name` sixteen loaded bytes, a lane put into them, what an operation on all of them leaves, or bits
    put together of registers that hold as much?"""
    wide, seen = [name], {name}
    while wide:
        for given in re.findall(rf"(?<![\w*]){re.escape(wide.pop())} = ([^;\n]*);", body):
            if re.match(rf"\*\(__m128\*\)|__movs[sd]\(|{WHOLE}\(", given):
                return True
            # Nothing but names, literals and the operators that take bits one by one: no cast, call, load, sum or order.
            if not re.sub(r"/\*[^*]*\*/|[\w()~&|^ ]", "", given) and not re.search(r"\w\s*\(|\)\s*\w", given):
                if re.search(r"\bxmm\d+", given):
                    return True
                more = {n for n in re.findall(r"\bv\d+\b", given)} - seen
                seen |= more
                wide += more
    return False


def declare(name, body=""):
    if name in SLOTS:
        return f"uint64_t {name} = G_{name.upper()};"
    # What a register held on arrival is that, parameter or not: read as 0 it hid every forwarded argument.
    if name.endswith("_0") and name[:-2] in SLOTS:
        return f"uint64_t {name} = G_{name[:-2].upper()};"
    if re.match(r"xmm\d+", name) or holds_a_vector(name, body):
        return f"bh_u128 {name} = 0;"
    if re.match(r"(rsp|rbp|esp)\b|(rsp|rbp)_\d+", name):
        return f"uint64_t {name} = (uint64_t)bh_stack + 32768;"
    return f"uint64_t {name} = BH_UNDEF;"


REL = re.compile(r"(<=|>=|(?<![<\-])<(?!<)|(?<![>\-])>(?!>))")
EQ = re.compile(r"(==|!=)")


def depth0(pattern, text):
    """The first match of `pattern` in `text` outside any parenthesis."""
    d = 0
    for m in pattern.finditer(text):
        d = text.count("(", 0, m.start()) - text.count(")", 0, m.start())
        if d == 0:
            return m
    return None


COMPUTES = r"__v?(?:(?:add|sub|mul|div|min|max|sqrt|round|fabs|neg)s|cvt\w+?2s)([sd])\("
FLOAT_RELATIONS = {"<": "olt", "<=": "ole", ">": "ogt", ">=": "oge", "==": "oeq", "!=": "une"}
# The operations that read a floating number, and the letter of its width: `s` or `d`. `__cvtsi2sd` reads an integer.
READS = re.compile(r"\b__v?(?:(?:add|sub|mul|div|min|max|sqrt|round|fabs|neg)s([sd])|cvtt?s([sd])2\w+|fcmp(?:mask)?_\w+?_s([sd]))\(")

# What an expression says it is: a floating number, by its width; else one of these.
ACCESS = "access"  # memory read as an integer: through a pointer to one, a local declared one, or a variable given nothing else
INTEGER = "integer"  # an integer otherwise: a parameter declared one, arithmetic, a constant
BITS = "bits"  # what a register holds, of what the text does not say
ZERO = "zero"  # nothing but the constant, or nothing at all
ACCESSES = re.compile(r"\*\s*\((u?int(?:8|16|32|64)_t|double|float)\s*\*\)|\(\((u?int(?:8|16|32|64)_t|double|float)\s*\*\)")
NUMBER = {"double": 64, "float": 32}
SUFFIX = {64: "sd", 32: "ss"}


def access_at(text, m):
    """Where the access that ACCESSES found ends: `*(T*)rdi`, `*(T*)(rdi + 8)`, `*(T*)&rdi->field_0x8`, `*(T*)&local_0[0x8]`, `((T*)rdi)[i]`."""
    if m[2]:
        end = closing(text, m.start())
        return closing(text, end, "[]") if end and text[end:end + 1] == "[" else None
    at = m.end()
    if text[at:at + 1] == "(":
        return closing(text, at)
    q = re.compile(r"\s*&?\s*[A-Za-z_]\w*(?:->\w+)*").match(text, at)
    if not q:
        return None
    return closing(text, q.end(), "[]") if text[q.end():q.end() + 1] == "[" else q.end()


def typed_reads(text, rules):
    """What is read as `double` or `float`: its bits, known for a number's. The access itself reads as many."""
    out, at = "", 0
    while m := ACCESSES.search(text, at):
        ty, end = m[1] or m[2], access_at(text, m)
        if ty not in NUMBER or end is None:
            out, at = out + text[at:m.end()], m.end()
            continue
        rules.add("float")
        whole = text[m.start():m.end()].replace(ty, f"uint{NUMBER[ty]}_t") + typed_reads(text[m.end():end], rules)
        out, at = out + text[at:m.start()] + f"bh_{SUFFIX[NUMBER[ty]]}({whole})", end
    return out + text[at:]


def unwrapped(e):
    """`e` without the parentheses around the whole of it."""
    e = e.strip()
    while e.startswith("(") and closing(e, 0) == len(e):
        e = e[1:-1].strip()
    return e


def choice(e):
    """`c ? a : b` at the top of `e`, as its three parts."""
    q = depth0(re.compile(r"\?"), e)
    c = q and depth0(re.compile(r":"), e)
    return (e[:q.start()], e[q.end():c.start()], e[c.end():]) if c else None


def join(kinds):
    """What a variable is that is given each of these, or a choice between them. Zero is a number and an integer alike."""
    kinds = [k for k in kinds if k != ZERO]
    if not kinds:
        return ZERO
    numbers = {k for k in kinds if k in SUFFIX}
    if numbers:
        return numbers.pop() if len(numbers) == 1 else BITS
    return BITS if BITS in kinds else ACCESS if set(kinds) == {ACCESS} else INTEGER


def kind_of(e, names):
    """What the text says `e` is."""
    e = unwrapped(strip_comments(e))
    if e in names:
        return names[e]
    m = re.fullmatch(r"-?(?:\(long long\))?(0x[0-9a-f]+|\d+)(?:LL)?", e)
    if m:
        return INTEGER if int(m[1], 0) else ZERO
    parts = choice(e)
    if parts:
        return join([kind_of(p, names) for p in parts[1:]])
    m = re.match(r"bh_s([sd])\(", e) or re.match(COMPUTES, e)
    if m and closing(e, m.end() - 1) == len(e):
        return 64 if m[1] == "d" else 32
    m = re.match(r"(?:__(double|float)_bits|fabs(f?))\(", e)
    if m and closing(e, m.end() - 1) == len(e):
        return 32 if m[1] == "float" or m[2] else 64
    if e.startswith("-") and kind_of(e[1:], names) in SUFFIX:
        return kind_of(e[1:], names)
    m = ACCESSES.match(e)
    if m and access_at(e, m) == len(e):
        return NUMBER.get(m[1] or m[2], ACCESS)
    m = re.match(r"\(\s*u?int\d+_t\s*\)", e)
    if m:
        # A register cut to its low half is still a register's bits.
        inner = kind_of(e[m.end():], names)
        return BITS if inner in SUFFIX else INTEGER if inner == ACCESS else inner
    return INTEGER if depth0(re.compile(r"(?<=\s)(?:[-+*/%]|<<|>>)(?=\s)"), e) else BITS


ASSIGNS = re.compile(r"(?<![=!<>])=(?!=)")


def statement(line):
    """(what stands before, the place written, the value, what stands after) of `place = value;` or, with no place, of `return value;`."""
    m = re.match(r"^(\s*)(return\b\s*)?(.*?);(\s*(?://.*)?)$", line)
    if not m or not m[3]:
        return None
    if m[2]:
        return m[1] + m[2], None, m[3], ";" + m[4]
    eq = depth0(ASSIGNS, m[3])
    return (m[1], m[3][:eq.start()].strip(), m[3][eq.end():].strip(), ";" + m[4]) if eq else None


def names_said(head, body):
    """What the text says each name is: a parameter and a local by the type they are declared with, any other by what the lines give it."""
    out = {}
    for m in re.finditer(r"\b(double|float|u?int\d+_t|bool)\s+(\w+)\s*(?=[,)])", head.partition("(")[2]):
        out[m[2]] = NUMBER.get(m[1], INTEGER)
    for m in re.finditer(r"^\s*(double|float|u?int\d+_t)\s+(\w+);", body, re.M):
        out[m[2]] = NUMBER.get(m[1], ACCESS)
    declared, given = set(out), {}
    for line in body.split("\n"):
        s = statement(line)
        if s and s[1] and re.fullmatch(r"[A-Za-z_]\w*", s[1]) and s[1] not in declared:
            given.setdefault(s[1], []).append(s[2])
    # A variable given another is what that one is, so round again until nothing changes; once for each is enough.
    out.update(dict.fromkeys(given, ZERO))
    for _ in given:
        was = dict(out)
        out.update({n: join([kind_of(e, was) for e in values]) for n, values in given.items()})
        if out == was:
            break
    return out


def as_number(e, width, names, rules, of=(ACCESS, INTEGER)):
    """`e` where a number of `width` is wanted. Each side of a choice for itself."""
    parts = choice(unwrapped(e))
    if parts and any(kind_of(p, names) in of for p in parts[1:]):
        return f"({parts[0]}? {as_number(parts[1], width, names, rules, of)} : {as_number(parts[2], width, names, rules, of)})"
    if spelled(e, names) not in of:
        return e
    rules.add("as_said")
    return f"bh_{SUFFIX[width]}({'bh_d2b((double)' if width == 64 else 'bh_f2b((float)'}({e})))"


def spelled(e, names):
    """[`kind_of`] what C makes of the text itself: of bits put together, `(xmm0 & 0xff) | rax`, an integer."""
    return INTEGER if depth0(re.compile(r"(?<=\s)[&|^](?=\s)"), unwrapped(e)) else kind_of(e, names)


# The text sets an operator of two operands between spaces, so a minus with what it is of right after it has one.
MINUS = re.compile(r"(?<![\w)\]-])-(?=[A-Za-z_(])")


def signs(text, names, rules):
    """`fabs(x)` and `-x` of a number, as the operation on its bits."""
    text = re.sub(r"\bfabs(f?)\(", lambda m: "__fabsss(" if m[1] else "__fabssd(", text)
    at = 0
    while m := MINUS.search(text, at):
        at = m.end()
        name = re.compile(r"\w*").match(text, at).end()
        end = closing(text, name) if text[name:name + 1] == "(" else name
        kind = end and kind_of(text[at:end], names)
        if kind in SUFFIX:
            rules.add("float")
            text = f"{text[:m.start()]}__neg{SUFFIX[kind]}({text[at:end]}){text[end:]}"
    return text


def float_relation(a, op, b, names, rules):
    """`xmm0 > 1.0` compares numbers and not the bits this layer holds them in. None where neither side is one."""
    kinds = [spelled(e, names) for e in (a, b)]
    widths = [k for k in kinds if k in SUFFIX]
    # A register no line says anything of is a number by its name.
    if not widths and not any(k in (BITS, ZERO) and re.fullmatch(r"xmm\w+", unwrapped(e)) for k, e in zip(kinds, (a, b))):
        return None
    width = widths[0] if widths else 32 if "(uint32_t*)" in a + b else 64
    rules.add("number_rel")
    return f"__fcmp_{FLOAT_RELATIONS[op]}_{SUFFIX[width]}({as_number(a, width, names, rules)}, {as_number(b, width, names, rules)})"


def arguments(text):
    """The arguments of a call, the text between its parentheses, cut at the commas."""
    out, d, cur = [], 0, ""
    for c in text:
        d += (c in "([") - (c in ")]")
        if c == "," and d == 0:
            out, cur = out + [cur.strip()], ""
        else:
            cur += c
    return out + [cur.strip()] if cur.strip() else out


CALL = re.compile(r"(?<![\w>])([A-Za-z_]\w*)\(|(?<=\))\(")


def operands(text, names, rules):
    """What each operation and each call in `text` is given: an operation reads a number, so an access that says it is an integer's gives the
    number it converts to; a call passes a number, or that integer, as such ([`typed_call`])."""
    out, at = "", 0
    while m := CALL.search(text, at):
        end = closing(text, m.end() - 1)
        name = m[1]
        if end is None or name in KEYWORDS or not name and not re.search(r"\(\*[^()]*(?:\([^()]*\)[^()]*)*\)$", text[:m.start()]):
            out, at = out + text[at:m.end()], m.end()
            continue
        given = [operands(a, names, rules) for a in arguments(text[m.end():end - 1])]
        reads = READS.match(name + "(") if name else None
        if reads:
            given = [as_number(a, 64 if "d" in reads.groups() else 32, names, rules, (ACCESS,)) for a in given]
        elif not name or not name.startswith(("__", "bh_", "alloca")):
            kinds = [kind_of(a, names) for a in given]
            given = [a if a.startswith("bh_s") else f"bh_{SUFFIX[k]}({a})" if k in SUFFIX else f"bh_int({a})" if k == ACCESS else a for k, a in zip(kinds, given)]
        out, at = out + text[at:m.end()] + ", ".join(given) + ")", end
    return out + text[at:]


STRING = re.compile(r'"(?:[^"\\\n]|\\.)*"')


def without_strings(line):
    """`line` with a name for each string in it, whose text is no expression, and what puts them back."""
    strings = STRING.findall(line)
    names = iter(range(len(strings)))
    return STRING.sub(lambda m: f"@S{next(names)}@", line), lambda text: re.sub(r"@S(\d+)@", lambda m: strings[int(m[1])], text)


def as_said(body, result, names, rules):
    """Each line with its accesses taken for what they say they are, `result` being what the function's line says it returns."""
    lines = []
    for line in body.split("\n"):
        line, whole = without_strings(line)
        s = statement(line)
        if not s:
            lines.append(whole(operands(signs(typed_reads(line, rules), names, rules), names, rules)))
            continue
        before, place, value, after = s
        value = operands(signs(typed_reads(value, rules), names, rules), names, rules)
        if place is None:
            of = (ACCESS, INTEGER) if spelled(value, names) != kind_of(value, names) else (ACCESS,)
            value = as_number(value, NUMBER[result], names, rules, of) if result in NUMBER else value
            lines.append(whole(before + value + after))
            continue
        m = ACCESSES.match(place)
        if m and access_at(place, m) == len(place):
            into = NUMBER.get(m[1] or m[2], INTEGER)
            place = re.sub(r"\b(double|float)\b", lambda q: f"uint{NUMBER[q[1]]}_t", m[0]) + operands(typed_reads(place[m.end():], rules), names, rules)
        else:
            into = names.get(place)
            place = operands(typed_reads(place, rules), names, rules)
        if into in SUFFIX:
            value = as_number(value, into, names, rules)
        elif into in (INTEGER, ACCESS) and kind_of(value, names) in SUFFIX:
            rules.add("as_said")
            value = f"bh_cut_{SUFFIX[kind_of(value, names)]}({value})"
        lines.append(whole(f"{before}{place} = {value}{after}"))
    return "\n".join(lines)


def spell_group(inner, rules, numbers={}):
    """One parenthesised group whose own groups are done: a relational of numbers at its top spelled in C."""
    m = depth0(REL, inner) or depth0(EQ, inner)
    if m and "/*u*/" not in inner[m.end():]:
        told = float_relation(inner[:m.start()].strip(), m[1], inner[m.end():].strip(), numbers, rules)
        if told:
            return told
    return inner


def number_rels(text, rules, numbers={}):
    """A relational between numbers held in registers as bits, spelled as the comparison of numbers it is. Innermost first, so that one
    inside another's operand is reached too. One between integers stays as C has it: until December 2026 this spelled them signed at the
    first operand's width, and so passed `(uint16_t)x == -0x1`, which nothing is."""
    out = []
    for line in text.split("\n"):
        masked, whole = without_strings(line)
        stack = [""]
        for ch in masked:
            if ch == "(":
                stack.append("")
            elif ch == ")" and len(stack) > 1:
                done = spell_group(stack.pop(), rules, numbers)
                stack[-1] += "(" + done + ")"
            else:
                stack[-1] += ch
        # A parenthesis never closed: the line is not an expression this reads.
        res = stack[0] if len(stack) == 1 else masked
        out.append(whole(res))
    return "\n".join(out)


FLOAT = re.compile(r'"(?:[^"\\\n]|\\.)*"|(?<![\w.])(-?\d+\.\d+(?:e-?\d+)?)(f?)\b')


def float_bits(text, rules):
    """`2.0` as C is a number, and a prelude operation takes the register's bits. A string's text is not an expression."""
    def fix(m):
        if m[1] is None:
            return m[0]
        rules.add("float")
        return f"bh_ss(bh_f2b({m[1]}f))" if m[2] else f"bh_sd(bh_d2b({m[1]}))"
    return FLOAT.sub(fix, text)


def words_on_the_stack(head):
    """A definition whose `arg6` is a word of the stack: C has it there once all six integer registers are taken."""
    i = head.find("(")
    params = head[i + 1:head.rfind(")")].split(",")
    at = next((k for k, p in enumerate(params) if re.search(r"\barg\d+\s*$", p)), None)
    if at is None:
        return head
    pads = [f"uint64_t bh_pad{k}" for k in range(6 - sum("xmm" not in p for p in params[:at]))]
    words = [re.sub(r"^\s*(?:double|float)\b", " uint64_t", p) for p in params[at:]]
    return head[:i + 1] + ", ".join(p.strip() for p in params[:at] + pads + words) + head[head.rfind(")"):]


def layer(text, sig, rules):
    t = text
    new = re.sub(r"(?<![\w.])([A-Za-z_]\w*)\.(\d+)\b", r"\1_\2", t)
    if new != t:
        rules.add("ssa")
    t = float_bits(new, rules)
    head, sep, rest = t.partition("{")
    h2 = re.sub(r"^\s*double\b", "uint64_t", re.sub(r"^\s*float\b", "uint32_t", head))
    # A return the engine says it could not determine: as C it would be int, and cut a result in half.
    h2 = re.sub(r"^\s*/\*unknown\*/\s*", "uint64_t ", h2)
    if h2 != head:
        rules.add("bits")
    names = names_said(head, rest)
    result = re.match(r"\s*(\w*)", head)[1]
    rest = number_rels(as_said(rest, result, names, rules), rules, names)
    rest = re.sub(r"^(\s*)(double|float)(\s+\w+;)", lambda m: f"{m[1]}uint{NUMBER[m[2]]}_t{m[3]}", rest, flags=re.M)
    # A floating parameter is its register, which every operation in the body takes as bits.
    h2 = re.sub(r"\b(?:double|float)\s+(xmm\d+)\b", r"bh_u128 \1", h2)
    h2 = words_on_the_stack(h2)
    h3 = re.sub(r"\bstruct_\w+(\s*\*\s*\w+)", r"bh_struct_t\1", h2)
    if h3 != h2:
        rules.add("untyped_ptr")
    r2 = re.sub(r"\b([A-Za-z_]\w*)->field_neg_(0x[0-9a-f]+)", r"(*(bh_star_t*)((uint8_t*)\1 - \2))", rest)
    r2 = re.sub(r"\b([A-Za-z_]\w*)->field_(0x[0-9a-f]+)", r"(*(bh_star_t*)((uint8_t*)\1 + \2))", r2)
    if r2 != rest:
        rules.add("untyped_ptr")
    t = h3 + sep + r2
    return t


def spell_calls(t, rules):
    """`(*x)(...)` is well-formed C on a function pointer and an error on an integer, and an error is what used to send it to a fix
    that read through x. Spell them all before the compiler sees one."""
    head, sep, rest = t.partition("{")
    new = "\n".join(call_fix(l) if "(*" in l else l for l in rest.split("\n"))
    if new != rest:
        rules.add("call_slot")
    return head + sep + new


def gcc(args, timeout=300):
    return subprocess.run(["nice", "-n", "19", "gcc", *args], capture_output=True, text=True, env=ENV, timeout=timeout, errors="replace")


def first_error(err):
    for l in err.splitlines():
        if "error:" in l:
            m = l.split("error:", 1)[1].strip()
            return re.sub(r"[‘’'`][^‘’'`]*[‘’'`]", "X", m)[:90]
    return err.strip()[:90] or "unknown"


def compile_body(raw, own_table, kinds, src_bits, workdir, stem="b"):
    """Returns dict: level0 ok/reason, level1 ok/reason, rules, path of TU."""
    os.makedirs(workdir, exist_ok=True)
    res = {"rules": []}
    sig0 = parse_sig(raw)
    if not sig0:
        return {"level0": False, "level0_why": "no signature", "level1": False, "level1_why": "no signature", "rules": []}
    # Level 0: exactly as printed. Only the prelude; callees may be implicit, as C would have it under -fpermissive.
    p0 = f"{workdir}/{stem}.l0.c"
    open(p0, "w").write('#include "prelude.h"\n' + raw + "\n")
    r = gcc([*CFLAGS, "-fsyntax-only", p0])
    res["level0"] = r.returncode == 0
    if r.returncode:
        res["level0_why"] = first_error(r.stderr)
    # Level 1.
    rules = set()
    t = spell_calls(layer(raw, sig0, rules), rules)
    sig = parse_sig(t)
    binds = bindings(t, sig[1], own_table, rules)
    decls = []
    p1 = f"{workdir}/{stem}.l1.c"
    why = ""
    for _ in range(40):
        head, sep, rest = t.partition("{")
        tu = '#include "prelude.h"\nstatic uint8_t bh_stack[65536];\n' + binds + "\n" + head + sep + "\n" + "\n".join(decls) + "\n" + rest + "\n" + wrapper(sig, kinds, src_bits)
        open(p1, "w").write(tu)
        r = gcc([*CFLAGS, "-c", p1, "-o", p1 + ".o"])
        if r.returncode == 0:
            why = ""
            break
        changed = False
        for name in sorted(set(re.findall(r"error: [‘']([\w]+)[’'] undeclared", r.stderr))):
            d = declare(name, rest)
            if d not in decls:
                decls.append(d)
                rules.add("undecl")
                changed = True
        if "invalid type argument of unary" in r.stderr or "invalid operands" in r.stderr and False:
            lines = tu.split("\n")
            prefix = '#include "prelude.h"\nstatic uint8_t bh_stack[65536];\n' + binds + "\n" + head + sep + "\n" + "\n".join(decls) + "\n"
            off = prefix.count("\n")
            body_lines = rest.split("\n")
            for m in re.finditer(r"\.c:(\d+):\d+: error: invalid type argument of unary", r.stderr):
                k = int(m[1]) - 1 - off
                if 0 <= k < len(body_lines):
                    nl = unary_star(body_lines[k])
                    if nl != body_lines[k]:
                        body_lines[k] = nl
                        changed = True
                        rules.add("star")
            t = head + sep + "\n".join(body_lines)
        for rx, fix, rule in ((r"\.c:(\d+):\d+: error: subscripted value", subscript_fix, "subscript"), (r"\.c:(\d+):\d+: error: called object", call_fix, "call_slot")):
            hits = list(re.finditer(rx, r.stderr))
            if hits:
                head, sep, rest = t.partition("{")
                prefix = '#include "prelude.h"\nstatic uint8_t bh_stack[65536];\n' + binds + "\n" + head + sep + "\n" + "\n".join(decls) + "\n"
                off = prefix.count("\n")
                body_lines = rest.split("\n")
                for m in hits:
                    k = int(m[1]) - 1 - off
                    if 0 <= k < len(body_lines):
                        nl = fix(body_lines[k])
                        if nl != body_lines[k]:
                            body_lines[k] = nl
                            changed = True
                            rules.add(rule)
                t = head + sep + "\n".join(body_lines)
        if not changed:
            why = first_error(r.stderr)
            break
    res["rules"] = sorted(rules)
    res["level1"] = not why
    if why:
        res["level1_why"] = why
    res["tu"] = p1
    res["sig"] = sig[0] + " " + sig[1] + "(" + ", ".join(p[0] + " " + p[1] for p in sig[2]) + ")"
    return res


def run_body(tu, orig_so, workdir, stem="b", defs=()):
    exe = f"{workdir}/{stem}.exe"
    h = HERE + "/harness.c"
    obj = tu + ".o"
    if defs:
        obj = f"{workdir}/{stem}.v.o"
        r = gcc([*CFLAGS, *defs, "-c", tu, "-o", obj])
        if r.returncode:
            return {"link_error": first_error(r.stderr)}
    r = gcc([*CFLAGS, obj, h, "-o", exe, "-ldl", "-lm", "-rdynamic"])
    if r.returncode:
        return {"link_error": first_error(r.stderr) if "error" in r.stderr else r.stderr.strip().splitlines()[-1][:120] if r.stderr.strip() else "?"}
    try:
        p = subprocess.run(["nice", "-n", "19", exe, orig_so, str(INPUTS)], capture_output=True, text=True, timeout=120, errors="replace")
    except subprocess.TimeoutExpired:
        return {"run_timeout": True}
    try:
        return json.loads(p.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"run_died": p.returncode, "stderr": p.stderr[-200:]}


def outcome(o):
    if not o:
        return "not_run"
    if "link_error" in o:
        return "no_link"
    if "run_timeout" in o or "run_died" in o or "harness_error" in o:
        return "died"
    if o["crash"]:
        return "crash"
    if o["differ"]:
        return "differ"
    if o.get("differ_nan"):
        return "differ_nan_only"
    if o["same_low"]:
        return "same_ext" if o["ext_only"] else "narrow"
    return "same"


def dynsyms(path):
    out = {}
    for l in subprocess.run(["readelf", "-Ws", "--dyn-syms", path], capture_output=True, text=True, env=ENV).stdout.splitlines():
        f = l.split()
        if len(f) >= 8 and f[3] == "FUNC" and f[6] != "UND":
            out[f[7].split("@")[0]] = int(f[1], 16)
    return out


def source_fns(src):
    out = {}
    t = open(src).read()
    # Of call_args.c only the functions written for this harness, `r_*`.
    for m in re.finditer(r"^(?:EXPORT|E|EX(?= u64 r_))\s+[^\n{;]*\([^\n{;]*\)\s*\{", t, re.M):
        s = parse_sig(m[0].rstrip("{ "))
        out[s[1]] = s
    return out


def one(job):
    lib, fn, raw, table, kinds, src_bits, orig, wd = job
    r = compile_body(raw, table, kinds, src_bits, wd)
    if r.get("level1"):
        r["run"] = run_body(r["tu"], orig, wd)
    r["outcome"] = "no_compile" if not r.get("level1") else outcome(r.get("run"))
    r.update(lib=lib, fn=fn, tool="n0xis")
    # A body that fails may fail on what it did not say: the width of an untyped access, the value of a name read before it is set.
    # Each other reading; a body rescued this way did not state what it needs, and is counted apart.
    if r["outcome"] in ("differ", "crash", "died", "differ_nan_only") and set(r["rules"]) & {"star", "untyped_ptr", "subscript", "undecl"}:
        for w in ("uint64_t", "uint8_t", "uint16_t", "uint32_t"):
            for u in ("0", "1"):
                if w == "uint64_t" and u == "0":
                    continue
                v = run_body(r["tu"], orig, wd, "v", (f"-DBH_STAR={w}", f"-DBH_UNDEF={u}"))
                if outcome(v) in ("same", "same_ext"):
                    r["rescued_by"] = (w, u)
                    break
            if "rescued_by" in r:
                break
    return r


def one_source(job):
    """The source itself through the same harness: must score full marks."""
    lib, fn, sig, srcpath, kinds, bits, orig, wd = job
    os.makedirs(wd, exist_ok=True)
    p = f"{wd}/b.c"
    src = open(srcpath).read()
    # The two of the prelude that the wrapper uses, and no more of it: the source declares names of its own.
    bits_of = "".join(f"static inline {t} bh_b2{k}({u} b){{{t} v;__builtin_memcpy(&v,&b,sizeof v);return v;}}\nstatic inline {u} bh_{k}2b({t} v){{{u} b;__builtin_memcpy(&b,&v,sizeof v);return b;}}\n" for t, k, u in (("double", "d", "uint64_t"), ("float", "f", "uint32_t")))
    open(p, "w").write(f'#include "{srcpath}"\nextern uint64_t G_BASE;\n{bits_of}' + wrapper(sig, kinds, bits))
    r = gcc(["-std=gnu11", "-O0", "-w", "-fwrapv", "-fno-strict-aliasing", "-fpermissive", "-c", p, "-o", p + ".o"])
    res = {"lib": lib, "fn": fn, "tool": "source", "rules": [], "level0": r.returncode == 0, "level1": r.returncode == 0, "sig": ""}
    if r.returncode:
        res["level1_why"] = first_error(r.stderr)
        res["outcome"] = "no_compile"
        return res
    res["run"] = run_body(p, orig, wd)
    res["outcome"] = outcome(res["run"])
    return res


def build_libs(outdir):
    """Every library at a fixed base, so that a literal address in a body is valid; the engine reads the stripped copy."""
    os.makedirs(f"{outdir}/lib", exist_ok=True)
    for s, c, o in LIBS:
        lib = libname(s, c, o)
        g = f"{outdir}/lib/{lib}.g.so"
        if not os.path.exists(g):
            subprocess.run(["nice", "-n", "19", c, "-g", *o.split(), "-fPIC", "-shared", "-Wl,-Ttext-segment=0x40000000", SRC[s], "-lm", "-o", g], check=True, env=ENV, capture_output=True)
            subprocess.run(["strip", "-o", f"{outdir}/lib/{lib}.so", g], check=True, env=ENV)


def ask_engine(engine, outdir, lib):
    """One `function discover`, then one `decomp pseudo` per start, as a user runs them: a project of its own, 4 GiB of address space."""
    img = f"{outdir}/lib/{lib}.so"
    cwd = f"{outdir}/bodies/{lib}.run"
    shutil.rmtree(cwd, ignore_errors=True)
    os.makedirs(cwd + "/.n0x")
    lim = lambda: resource.setrlimit(resource.RLIMIT_AS, (4194304 * 1024, 4194304 * 1024))
    run = lambda *a: subprocess.run([engine, *a, "--file", img, "--quiet"], cwd=cwd, capture_output=True, preexec_fn=lim, timeout=120, env=ENV)
    fns = json.loads(run("function", "discover").stdout)["data"]["functions"]
    with open(f"{outdir}/bodies/{lib}.jsonl", "w") as w:
        for f in fns:
            r = run("decomp", "pseudo", "--addr", f["va"])
            try:
                x = json.loads(r.stdout)
            except ValueError:
                x = {"ok": False, "error": {"code": "died", "rc": r.returncode}}
            rec = {"entry": f["va"][2:], "name": f["name"]}
            if x.get("ok"):
                rec.update(completed=True, c="\n".join(x["data"]["pseudo"]), signature=x["data"]["signature"], quality=x["data"].get("quality"))
            else:
                rec.update(completed=False, error=str(x.get("error"))[:200])
            w.write(json.dumps(rec) + "\n")
    return fns


def load_bodies(outdir, lib, fns):
    rows = [json.loads(l) for l in open(f"{outdir}/bodies/{lib}.jsonl")]
    by, table = {}, {"": {}}
    for r in rows:
        a = int(r["entry"], 16)
        by[a] = r
        table[""][a] = r.get("signature")
        table.setdefault(r["name"].split("::")[-1], a)
    for f in fns:
        table.setdefault(f["name"], int(f["va"], 16))
    return by, table


def jobs(outdir, discovered):
    js = []
    for s, c, o in LIBS:
        lib = libname(s, c, o)
        so = f"{outdir}/lib/{lib}.g.so"
        syms = dynsyms(so)
        by, table = load_bodies(outdir, lib, discovered[lib])
        for fn, sig in source_fns(SRC[s]).items():
            # Without its row a function that takes a buffer is called with numbers: the
            # source and any printed body fail alike, and that counts as the same.
            if s in ("atomics", "lanes", "shapes", "alloca", "apart", "copies", "ways") and fn not in HELD:
                sys.exit(f"{fn}: no row in HELD says what it takes")
            kinds, bits = HELD.get(fn, ("v" * 4, 64))
            js.append(("SRC", lib, fn, sig, SRC[s], kinds, bits, so, f"{outdir}/runs/source/{lib}/{fn}"))
            row = by.get(syms.get(fn))
            wd = f"{outdir}/runs/n0xis/{lib}/{fn}"
            if not row or not row.get("completed"):
                js.append((lib, fn, None, None, kinds, bits, so, wd))
            else:
                js.append((lib, fn, row["c"], table, kinds, bits, so, wd))
    return js


def main():
    engine, outdir = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
    if "--only" in sys.argv:
        LIBS[:] = ONLY[sys.argv[sys.argv.index("--only") + 1]]
    CFLAGS.extend(["-I", outdir])
    os.makedirs(f"{outdir}/bodies", exist_ok=True)
    subprocess.run([sys.executable, HERE + "/gen_prelude.py", outdir + "/prelude.h"], check=True)
    build_libs(outdir)
    libs = [libname(*l) for l in LIBS]
    with cf.ThreadPoolExecutor(4) as ex:
        discovered = dict(zip(libs, ex.map(lambda l: ask_engine(engine, outdir, l), libs)))
    js = jobs(outdir, discovered)

    def go(j):
        if j[0] == "SRC":
            return one_source(j[1:])
        if j[2] is None:
            return {"lib": j[0], "fn": j[1], "tool": "n0xis", "outcome": "no_answer", "rules": []}
        return one(j)

    with cf.ThreadPoolExecutor(4) as ex:
        res = list(ex.map(go, js))
    json.dump(res, open(outdir + "/results.json", "w"), indent=0)
    subprocess.run([sys.executable, HERE + "/report.py", outdir], check=True)


if __name__ == "__main__":
    main()
