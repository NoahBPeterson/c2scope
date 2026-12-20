"""Sprint 3: behavior-preserving single-feature perturbations of already-matched functions.

Read-only with respect to the cpp repo: sources are COPIED into work/, compiled with a byte-identical copy of the
local cl 14.00.6251 (toolchain/win32, asInvoker applied to the copy only), checked with the repo's own tools/match.py
_check() and classified with tools/ppc_diagnostics. matches.csv and src/ are only read.

usage:
  python perturb.py run  --set pilot  --funcs 8 --seed 1 [--cap 4]      -> results/pilot_raw.json
  python perturb.py run  --set ext    --funcs 120 --seed 7 [--cap 3]
"""
from __future__ import annotations

import argparse, contextlib, csv, hashlib, io, json, os, random, re, shutil, struct, sys, time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
import os
REPO = Path(Path(os.environ["LSC4_ROOT"]) / "repos/large-steal-car-4-cpp")
CL = HERE / "toolchain" / "win32" / "cl.exe"
XDK_INC = Path(os.environ["XDK_INC"])
IMAGE = os.environ["GTA4_IMAGE"]
OPERATORS_VERSION = "2"   # pilot ran with "1" (no swapstmt/splitand)

sys.path.insert(0, str(REPO / "tools"))

# ---------------------------------------------------------------- tree-sitter helpers
import tree_sitter as ts, tree_sitter_cpp as tscpp
LANG = ts.Language(tscpp.language())
PARSER = ts.Parser(LANG)

IMPURE = {"call_expression", "assignment_expression", "update_expression", "new_expression",
          "delete_expression", "co_await_expression", "throw_expression"}


def walk(n):
    yield n
    for c in n.children:
        yield from walk(c)


def pure(n):
    return not any(d.type in IMPURE for d in walk(n))


def txt(src: bytes, n) -> str:
    return src[n.start_byte:n.end_byte].decode("utf-8", "replace")


def target_function(root, src: bytes, symbol: str):
    name = symbol.split("+")[0]
    if name.startswith("?"):
        name = name[1:].split("@")[0]
    best = None
    for n in walk(root):
        if n.type == "function_definition":
            d = n.child_by_field_name("declarator")
            if d is None:
                continue
            dt = txt(src, d)
            m = re.search(r"([A-Za-z_][A-Za-z_0-9]*)\s*\(", dt)
            ident = m.group(1) if m else ""
            if ident == name or dt.split("(")[0].strip().endswith(name):
                best = n
    return best


# ---------------------------------------------------------------- operators
# each returns a list of (start_byte, end_byte, replacement_text, note)

def op_commute(src, body):
    out = []
    for n in walk(body):
        if n.type == "binary_expression":
            op = n.child_by_field_name("operator")
            if op is None or op.type not in ("+", "*", "&", "|", "^", "==", "!="):
                continue
            l, r = n.child_by_field_name("left"), n.child_by_field_name("right")
            if not (pure(l) and pure(r)):
                continue
            if txt(src, l) == txt(src, r):
                continue
            out.append((n.start_byte, n.end_byte, "(%s) %s (%s)" % (txt(src, r), op.type, txt(src, l)), op.type))
    return out


FLIP = {"<": ">", ">": "<", "<=": ">=", ">=": "<="}


def op_relflip(src, body):
    out = []
    for n in walk(body):
        if n.type == "binary_expression":
            op = n.child_by_field_name("operator")
            if op is None or op.type not in FLIP:
                continue
            l, r = n.child_by_field_name("left"), n.child_by_field_name("right")
            if not (pure(l) and pure(r)):
                continue
            out.append((n.start_byte, n.end_byte, "(%s) %s (%s)" % (txt(src, r), FLIP[op.type], txt(src, l)), op.type))
    return out


def op_ifinvert(src, body):
    out = []
    for n in walk(body):
        if n.type != "if_statement":
            continue
        if any(c.type == "constexpr" for c in n.children):
            continue
        cond = n.child_by_field_name("condition")
        cons = n.child_by_field_name("consequence")
        alt = n.child_by_field_name("alternative")
        if cond is None or cons is None or alt is None:
            continue
        val = cond.child_by_field_name("value")
        if val is None or cond.child_by_field_name("initializer") is not None or val.type == "declaration":
            continue
        altstmt = [c for c in alt.children if c.type != "else"]
        if len(altstmt) != 1:
            continue
        a = altstmt[0]
        # keep the dangling-else safe: brace both arms
        ct, at = txt(src, cons), txt(src, a)
        if cons.type != "compound_statement":
            ct = "{ " + ct + " }"
        if a.type != "compound_statement":
            at = "{ " + at + " }"
        out.append((n.start_byte, n.end_byte, "if (!(%s)) %s else %s" % (txt(src, val), at, ct), "else-if" if a.type == "if_statement" else "if-else"))
    return out


def op_zerotest(src, body):
    """`if (x)` / `while (x)` with x a plain name or field -> `(x) != 0`"""
    out = []
    for n in walk(body):
        if n.type in ("if_statement", "while_statement"):
            cond = n.child_by_field_name("condition")
            val = cond.child_by_field_name("value") if cond is not None else None
            if val is not None and val.type in ("identifier", "field_expression") and pure(val):
                out.append((val.start_byte, val.end_byte, "(%s) != 0" % txt(src, val), val.type))
    return out


def op_notzero(src, body):
    """`!x` (x plain name/field) -> `(x) == 0`"""
    out = []
    for n in walk(body):
        if n.type == "unary_expression":
            op = n.child_by_field_name("operator")
            arg = n.child_by_field_name("argument")
            if op is not None and op.type == "!" and arg is not None and arg.type in ("identifier", "field_expression", "subscript_expression") and pure(arg):
                out.append((n.start_byte, n.end_byte, "((%s) == 0)" % txt(src, arg), arg.type))
    return out


CMP_OPS = ("+=", "-=", "*=", "&=", "|=", "^=", "<<=", ">>=")


def op_compound(src, body):
    """`x op= e` <-> `x = x op (e)` with x side-effect-free"""
    out = []
    for n in walk(body):
        if n.type != "assignment_expression":
            continue
        op = n.child_by_field_name("operator")
        l, r = n.child_by_field_name("left"), n.child_by_field_name("right")
        if op is None or l is None or r is None or not pure(l):
            continue
        if op.type in CMP_OPS:
            out.append((n.start_byte, n.end_byte, "%s = %s %s (%s)" % (txt(src, l), txt(src, l), op.type[:-1], txt(src, r)), "expand " + op.type))
        elif op.type == "=" and r.type == "binary_expression":
            bop = r.child_by_field_name("operator")
            rl, rr = r.child_by_field_name("left"), r.child_by_field_name("right")
            if bop is not None and bop.type + "=" in CMP_OPS and txt(src, rl) == txt(src, l):
                out.append((n.start_byte, n.end_byte, "%s %s= %s" % (txt(src, l), bop.type, txt(src, rr)), "contract " + bop.type))
    return out


def op_preinc(src, body):
    """statement-level / for-update `i++` -> `++i` (and `++i` -> `i++`)"""
    out = []
    for n in walk(body):
        if n.type != "update_expression":
            continue
        p = n.parent
        ok = p is not None and (p.type == "expression_statement" or (p.type == "for_statement" and p.child_by_field_name("update") == n)
                                or p.type == "comma_expression")
        if not ok:
            continue
        arg = n.child_by_field_name("argument")
        op = n.child_by_field_name("operator")
        a, o = txt(src, arg), op.type
        post = n.children[0] == arg
        out.append((n.start_byte, n.end_byte, (o + a) if post else (a + o), "post->pre" if post else "pre->post"))
    return out


def op_subscript(src, body):
    """`a[i]` -> `*((a) + (i))` on raw arrays/pointers (compile fails on class operator[])"""
    out = []
    for n in walk(body):
        if n.type == "subscript_expression":
            a = n.child_by_field_name("argument")
            idx = n.child_by_field_name("indices")
            inner = [c for c in idx.children if c.type not in ("[", "]")] if idx is not None else []
            if a is None or len(inner) != 1:
                continue
            out.append((n.start_byte, n.end_byte, "(*((%s) + (%s)))" % (txt(src, a), txt(src, inner[0])), ""))
    return out


def op_arrow(src, body):
    """`p->f` -> `(*p).f` (control: expected no code change)"""
    out = []
    for n in walk(body):
        if n.type == "field_expression":
            op = n.child_by_field_name("operator")
            if op is not None and op.type == "->":
                a, f = n.child_by_field_name("argument"), n.child_by_field_name("field")
                out.append((n.start_byte, n.end_byte, "(*(%s)).%s" % (txt(src, a), txt(src, f)), ""))
    return out


def op_parens(src, body):
    """wrap a binary expression in a redundant pair of parentheses (control)"""
    return [(n.start_byte, n.end_byte, "(%s)" % txt(src, n), "") for n in walk(body) if n.type == "binary_expression"]


def func_return_type(src, fn):
    t = fn.child_by_field_name("type")
    d = fn.child_by_field_name("declarator")
    if t is None or d is None:
        return None
    tt = txt(src, t)
    stars = 0
    while d.type == "pointer_declarator":
        stars += 1
        d = d.child_by_field_name("declarator")
    if d.type not in ("function_declarator",):
        return None
    quals = " ".join(txt(src, c) for c in fn.children if c.type == "type_qualifier" and c.start_byte < t.start_byte)
    if tt == "void" and stars == 0:
        return None
    return (quals + " " + tt + "*" * stars).strip()


def op_rettemp(src, body, fn):
    """`return E;` -> `{ RT perturbRet = E; return perturbRet; }`"""
    rt = func_return_type(src, fn)
    if rt is None:
        return []
    out = []
    for n in walk(body):
        if n.type == "return_statement":
            e = [c for c in n.children if c.type not in ("return", ";")]
            if len(e) != 1 or e[0].type in ("identifier", "number_literal", "true", "false", "this", "null", "nullptr"):
                continue
            out.append((n.start_byte, n.end_byte, "{ %s perturbRet = %s; return perturbRet; }" % (rt, txt(src, e[0])), e[0].type))
    return out


def op_forwhile(src, body):
    """`for (init; c; step) S` -> `{ init; while (c) { S step; } }` when S has no `continue`"""
    out = []
    for n in walk(body):
        if n.type != "for_statement":
            continue
        if any(c.type == ":" for c in n.children):   # range-for
            continue
        s = n.child_by_field_name("body")
        if s is None or any(d.type == "continue_statement" for d in walk(s)):
            continue
        init = n.child_by_field_name("initializer")
        cond = n.child_by_field_name("condition")
        upd = n.child_by_field_name("update")
        it = txt(src, init) if init is not None else ""
        if it and not it.rstrip().endswith(";"):
            it += ";"
        ct = txt(src, cond) if cond is not None else "1"
        ut = (txt(src, upd) + ";") if upd is not None else ""
        st = txt(src, s)
        bodytxt = st[1:-1] if s.type == "compound_statement" else st
        out.append((n.start_byte, n.end_byte, "{ %s while (%s) { %s %s } }" % (it, ct, bodytxt, ut), ""))
    return out


def decl_names(src, d):
    names = []
    for c in d.children:
        if c.type == "init_declarator":
            x = c.child_by_field_name("declarator")
            while x is not None and x.type in ("pointer_declarator", "reference_declarator"):
                x = x.child_by_field_name("declarator") or (x.children[-1] if x.children else None)
            if x is not None and x.type == "identifier":
                names.append(txt(src, x))
            else:
                return None
        elif c.type in ("identifier",):
            return None   # declaration without initialiser: skip
    return names


def op_swapdecl(src, body):
    """swap two adjacent initialised local declarations whose initialisers are pure and independent"""
    out = []
    for blk in walk(body):
        if blk.type != "compound_statement":
            continue
        kids = [c for c in blk.children if c.type not in ("{", "}", "comment")]
        for a, b in zip(kids, kids[1:]):
            if a.type != "declaration" or b.type != "declaration":
                continue
            if "volatile" in txt(src, a) or "volatile" in txt(src, b) or "static" in txt(src, a) or "static" in txt(src, b):
                continue
            na, nb = decl_names(src, a), decl_names(src, b)
            if not na or not nb or not pure(a) or not pure(b):
                continue
            bt = txt(src, b)
            if any(re.search(r"\b%s\b" % re.escape(x), bt) for x in na):
                continue
            # replace the span a..b, keeping the whitespace between them
            gap = src[a.end_byte:b.start_byte].decode()
            out.append((a.start_byte, b.end_byte, bt + gap + txt(src, a), "%s<->%s" % (",".join(na), ",".join(nb))))
    return out


def op_ternary(src, body):
    """`x = c ? a : b;` -> `if (c) x = a; else x = b;`"""
    out = []
    for n in walk(body):
        if n.type != "expression_statement":
            continue
        e = [c for c in n.children if c.type != ";"]
        if len(e) != 1 or e[0].type != "assignment_expression":
            continue
        asg = e[0]
        op = asg.child_by_field_name("operator")
        l, r = asg.child_by_field_name("left"), asg.child_by_field_name("right")
        if op is None or op.type != "=" or r is None or r.type != "conditional_expression" or not pure(l):
            continue
        c, a, b = (r.child_by_field_name(k) for k in ("condition", "consequence", "alternative"))
        if None in (c, a, b):
            continue
        lt = txt(src, l)
        out.append((n.start_byte, n.end_byte, "if (%s) { %s = %s; } else { %s = %s; }" % (txt(src, c), lt, txt(src, a), lt, txt(src, b)), ""))
    return out


MEMREAD = {"field_expression", "subscript_expression", "pointer_expression"}


def local_names(src, fn):
    names = set()
    for n in walk(fn):
        if n.type in ("parameter_declaration", "declaration") and not re.match(r"\s*(static|extern)\b", txt(src, n)):
            for d in walk(n):
                if d.type == "identifier" and d.parent is not None and d.parent.type in (
                        "init_declarator", "pointer_declarator", "parameter_declaration",
                        "declaration", "array_declarator"):
                    # only the declarator identifier, not identifiers inside initialisers
                    if d.parent.type == "init_declarator" and d.parent.child_by_field_name("declarator") != d:
                        continue
                    names.add(txt(src, d))
    return names


def _asg_info(src, stmt, locs):
    e = [c for c in stmt.children if c.type != ";"]
    if stmt.type != "expression_statement" or len(e) != 1 or e[0].type != "assignment_expression":
        return None
    a = e[0]
    l, r = a.child_by_field_name("left"), a.child_by_field_name("right")
    if l is None or r is None or not pure(l) or not pure(r):
        return None
    if l.type == "identifier":
        if txt(src, l) not in locs:
            return None
        writes, base = False, None
    elif l.type == "field_expression":
        writes, base = True, txt(src, l.child_by_field_name("argument"))
    else:
        return None
    reads = any(d.type in MEMREAD for d in walk(r)) or any(d.type == "identifier" and txt(src, d) not in locs for d in walk(r))
    if "volatile" in txt(src, stmt):
        return None
    return {"left": txt(src, l), "writes": writes, "base": base, "reads": reads, "text": txt(src, stmt)}


def op_swapstmt(src, body, fn):
    """swap two adjacent assignment statements that are provably independent (no aliasing possible by the rules:
    stores only through the SAME base to DIFFERENT fields, no memory read in one when the other stores, locals only
    otherwise, and neither mentions the other's left side)"""
    ftxt = txt(src, fn)
    # a local whose address is taken can be reached through a pointer: not treated as a local
    locs = {x for x in local_names(src, fn) if not re.search(r"&\s*%s(?![A-Za-z0-9_])" % re.escape(x), ftxt)}
    out = []
    for blk in walk(body):
        if blk.type != "compound_statement":
            continue
        kids = [c for c in blk.children if c.type not in ("{", "}", "comment")]
        for a, b in zip(kids, kids[1:]):
            ia, ib = _asg_info(src, a, locs), _asg_info(src, b, locs)
            if not ia or not ib or ia["left"] == ib["left"]:
                continue
            if (ia["writes"] and ib["reads"]) or (ib["writes"] and ia["reads"]):
                continue
            if ia["writes"] and ib["writes"] and ia["base"] != ib["base"]:
                continue
            def mentions(s, name):
                return re.search(r"(?<![A-Za-z0-9_>.])%s(?![A-Za-z0-9_])" % re.escape(name), s) is not None
            ra = ia["text"].split("=", 1)[1]
            rb = ib["text"].split("=", 1)[1]
            if mentions(rb, ia["left"]) or mentions(ra, ib["left"]):
                continue
            gap = src[a.end_byte:b.start_byte].decode()
            out.append((a.start_byte, b.end_byte, ib["text"] + gap + ia["text"], "%s<->%s" % (ia["left"], ib["left"])))
    return out


def op_splitand(src, body):
    """`if (a && b) S` (no else) -> `if (a) { if (b) S }`"""
    out = []
    for n in walk(body):
        if n.type != "if_statement" or n.child_by_field_name("alternative") is not None:
            continue
        cond = n.child_by_field_name("condition")
        val = cond.child_by_field_name("value") if cond is not None else None
        if val is None or val.type != "binary_expression":
            continue
        op = val.child_by_field_name("operator")
        if op is None or op.type != "&&":
            continue
        l, r = val.child_by_field_name("left"), val.child_by_field_name("right")
        cons = n.child_by_field_name("consequence")
        out.append((n.start_byte, n.end_byte, "if (%s) { if (%s) %s }" % (txt(src, l), txt(src, r), txt(src, cons)), ""))
    return out


OPERATORS = {
    "swapstmt": (None, "swap two adjacent independent assignment statements"),
    "splitand": (op_splitand, "if (a && b) S -> if (a) { if (b) S }"),
    "commute": (op_commute, "swap the operands of a commutative/equality operator (both side-effect-free)"),
    "relflip": (op_relflip, "a<b -> b>a (mirror a relational compare)"),
    "ifinvert": (op_ifinvert, "if(c)A else B -> if(!(c))B else A"),
    "zerotest": (op_zerotest, "if(x) -> if((x)!=0)"),
    "notzero": (op_notzero, "!x -> (x)==0"),
    "compound": (op_compound, "x op= e <-> x = x op (e)"),
    "preinc": (op_preinc, "statement-level i++ <-> ++i"),
    "subscript": (op_subscript, "a[i] -> *((a)+(i))"),
    "arrow": (op_arrow, "p->f -> (*p).f (control)"),
    "parens": (op_parens, "redundant parentheses around a binary expression (control)"),
    "rettemp": (None, "return E; -> RT tmp = E; return tmp;"),
    "forwhile": (op_forwhile, "for loop -> equivalent while loop (no continue in body)"),
    "swapdecl": (op_swapdecl, "swap two adjacent independent pure initialised declarations"),
    "ternary": (op_ternary, "x = c ? a : b; -> if/else assignment"),
}

# what a recovery agent could try, by operator: the exact inverse, plus the existing reword kinds/HOW-TO-MATCH entries
# whose search space contains (or approximates) that inverse.
INVERSE_HINTS = {
    "swapstmt": "swap the two statements back (HOW-TO-MATCH: stores/loads order follows source order; 'Reordered stores -> follow listing order')",
    "splitand": "merge the nested ifs back into one && (HOW-TO-MATCH 'ifform')",
    "commute": "swap the two operands back; REGALLOC-STUDY says source operand swaps fixed 0/7 past swapped pairs, so the inverse is a literal re-swap, not a known reword kind",
    "relflip": "mirror the compare back (b>a -> a<b)",
    "ifinvert": "un-invert the if/else (HOW-TO-MATCH 'ifform' family: rewrite the same if another way)",
    "zerotest": "drop the explicit `!= 0` (HOW-TO-MATCH: `0 == x` vs `x == 0` vs bare test changes cntlzw/subf shapes)",
    "notzero": "write `!x` again instead of `x == 0`",
    "compound": "restore the original compound/expanded assignment form",
    "preinc": "restore the original increment form",
    "subscript": "restore `a[i]` indexing (HOW-TO-MATCH: p[i] vs *(p+i) matched none on 12-17)",
    "arrow": "restore `p->f`",
    "parens": "remove the redundant parentheses",
    "rettemp": "return the expression directly (reword 'droplocal'/'reread' family: drop the named local)",
    "forwhile": "rewrite the while loop back as a for loop (HOW-TO-MATCH loop-form entries)",
    "swapdecl": "swap the two declarations back (reword 'hoistdecl' family: declaration order renumbers cl's temporaries)",
    "ternary": "restore the ?: form (HOW-TO-MATCH 'Ternary adds li and b')",
}


def sites(src: bytes, symbol: str):
    tree = PARSER.parse(src)
    fn = target_function(tree.root_node, src, symbol)
    if fn is None:
        return None, {}
    body = fn.child_by_field_name("body")
    res = {}
    for k, (f, _) in OPERATORS.items():
        s = op_rettemp(src, body, fn) if k == "rettemp" else op_swapstmt(src, body, fn) if k == "swapstmt" else f(src, body)
        # dedupe identical spans
        seen, uniq = set(), []
        for e in s:
            if (e[0], e[1]) not in seen:
                seen.add((e[0], e[1])); uniq.append(e)
        res[k] = uniq
    return fn, res


def line_of(src: bytes, b: int) -> int:
    return src.count(b"\n", 0, b) + 1


# ---------------------------------------------------------------- compile + check (worker process)
_IMG = None


def _env():
    os.environ["XBOX_CL"] = str(CL)
    os.environ["INCLUDE"] = os.pathsep.join([str(XDK_INC), str(REPO / "src")])


def compile_and_check(job):
    """job: dict(addr, symbol, flags, src_path, obj_path). Returns metrics; never touches the repo."""
    global _IMG
    _env()
    import match
    from ppc_diagnostics.inputs import load_obj_comparison, parse_match_listing
    from ppc_diagnostics.classifier import classify_comparison
    if _IMG is None:
        _IMG = open(IMAGE, "rb").read()
    addr = int(job["addr"], 16)
    flags = job["flags"].split()
    buf = io.StringIO()
    t0 = time.time()
    with contextlib.redirect_stdout(buf):
        try:
            exact = match._check(_IMG, job["src_path"], job["symbol"], addr, flags, True, job["obj_path"])
        except Exception as e:  # compile ok but parse problem etc.
            print("PERTURB-DRIVER-EXCEPTION %r" % (e,))
            exact = False
    listing = buf.getvalue()
    dt = time.time() - t0
    Path(job["log_path"]).write_text(listing, encoding="utf-8")
    res = {"exact": bool(exact), "seconds": round(dt, 2), "log": job["log_path"]}
    m = re.search(r"(\d+)/(\d+) equal, mine (\d+), theirs (\d+), same order (\d+)%", listing)
    if m:
        res.update(equal=int(m.group(1)), total=int(m.group(2)), mine=int(m.group(3)), theirs=int(m.group(4)), same_order_pct=int(m.group(5)))
        res["diff_rows"] = sum(1 for l in listing.splitlines() if l.startswith("**"))
        res["compiled"] = True
    else:
        res["compiled"] = os.path.exists(job["obj_path"])
        res["error_excerpt"] = "\n".join([l for l in listing.splitlines() if "error" in l.lower()][:4])[:600]
    if res.get("compiled") and os.path.exists(job["obj_path"]):
        # function words (to detect "same code as baseline")
        try:
            secs, syms = match.coff(job["obj_path"])
            name = job["symbol"].split("+")[0]
            cand = [s for s in syms if name in s[0] and s[2] > 0 and s[3] & 0x20]
            if cand:
                _, val, sec, _ = cand[0]
                data, _ = secs[sec - 1]
                ends = sorted(s[1] for s in syms if s[2] == sec and s[1] > val and s[3] & 0x20)
                words = data[val:ends[0] if ends else len(data)]
                res["words_sha1"] = hashlib.sha1(words).hexdigest()
        except Exception as e:
            res["words_error"] = repr(e)
        try:
            c = load_obj_comparison(job["obj_path"], job["symbol"], addr, _IMG, case_id=job["case_id"], flags=job["flags"])
            r = classify_comparison(c, max_examples=6)
            res["diag_obj"] = {k: r.get(k) for k in ("category", "reason", "confidence", "caveats", "counts", "examples")}
            res["diag_obj"]["mixed_components"] = (r.get("scheduling_analysis") or {}).get("mixed_components")
            res["diag_obj"]["register_mapping"] = (r.get("register_analysis") or {}).get("forward_mapping")
        except Exception as e:
            res["diag_obj_error"] = repr(e)
        try:
            c2 = parse_match_listing(listing, case_id=job["case_id"])
            r2 = classify_comparison(c2, max_examples=0)
            res["diag_text"] = {"category": r2.get("category"), "reason": r2.get("reason"), "confidence": r2.get("confidence")}
        except Exception as e:
            res["diag_text_error"] = repr(e)
    return res


# ---------------------------------------------------------------- selection
def load_rows():
    with open(REPO / "matches.csv", newline="", encoding="utf-8") as f:
        return [r for r in csv.DictReader(f)]


def pick_functions(n, seed, exclude=(), min_sz=350, max_sz=2600):
    rows = load_rows()
    if not re.fullmatch(r"[A-Za-z0-9_-]+", setname):
        raise ValueError("invalid run name")
    rnd = random.Random(seed)
    cand = []
    for r in rows:
        a = r["address"].upper()
        p = REPO / "src" / (a + ".cpp")
        if a in exclude or "+" in r["symbol"] or not p.exists():
            continue
        sz = p.stat().st_size
        if min_sz <= sz <= max_sz:
            cand.append(r)
    rnd.shuffle(cand)
    return cand[: n * 4]   # over-provision: some will have no sites / not be EXACT here


def build_variants(row, cap, rnd, setname):
    a = row["address"].upper()
    srcp = REPO / "src" / (a + ".cpp")
    src = srcp.read_bytes()
    fn, allsites = sites(src, row["symbol"])
    if fn is None:
        return None
    wd = HERE / "work" / setname / a
    wd.mkdir(parents=True, exist_ok=True)
    base_copy = wd / "baseline" / (a + ".cpp")
    base_copy.parent.mkdir(exist_ok=True)
    shutil.copyfile(srcp, base_copy)
    variants = []
    for op, ss in allsites.items():
        chosen = ss if len(ss) <= cap else sorted(rnd.sample(range(len(ss)), cap))
        if len(ss) > cap:
            chosen = [ss[i] for i in chosen]
        for i, (s, e, rep, note) in enumerate(chosen):
            new = src[:s] + rep.encode() + src[e:]
            vid = "%s_%d" % (op, i)
            vp = wd / vid / (a + ".cpp")
            vp.parent.mkdir(exist_ok=True)
            vp.write_bytes(new)
            variants.append({
                "variant_id": vid, "operator": op, "operator_desc": OPERATORS[op][1], "site_note": note,
                "line": line_of(src, s), "byte_span": [s, e],
                "old_text": src[s:e].decode("utf-8", "replace"), "new_text": rep,
                "path": str(vp), "sites_available": len(ss),
                "inverse_edit": {"path": str(vp), "old_text": rep, "new_text": src[s:e].decode("utf-8", "replace")},
                "inverse_hint": INVERSE_HINTS[op],
            })
    return {"address": a, "symbol": row["symbol"], "flags": row["flags"], "canonical_src": str(srcp),
            "canonical_sha256": hashlib.sha256(src).hexdigest(), "baseline_copy": str(base_copy),
            "site_counts": {k: len(v) for k, v in allsites.items()}, "variants": variants}


def job_for(case, path, tag):
    a = case["address"]
    d = Path(path).parent
    return {"addr": a, "symbol": case["symbol"], "flags": case["flags"], "src_path": str(path),
            "obj_path": str(d / "m.obj"), "log_path": str(d / "match.log"), "case_id": "%s:%s" % (a, tag)}


def run(setname, nfuncs, seed, cap, workers, exclude_file=None):
    if not re.fullmatch(r"[A-Za-z0-9_-]+", setname):
        raise ValueError("invalid run name")
    rnd = random.Random(seed)
    exclude = set()
    if exclude_file and Path(exclude_file).exists():
        exclude = {c["address"] for c in json.loads(Path(exclude_file).read_text())["cases"]}
    pool_rows = pick_functions(nfuncs, seed, exclude)
    cases = []
    with ProcessPoolExecutor(workers) as ex:
        # 1) baselines, in batches until we have nfuncs EXACT ones with at least one site
        i = 0
        while len(cases) < nfuncs and i < len(pool_rows):
            batch = pool_rows[i:i + max(workers, nfuncs - len(cases))]
            i += len(batch)
            built = [b for b in (build_variants(r, cap, rnd, setname) for r in batch) if b and b["variants"]]
            outs = list(ex.map(compile_and_check, [job_for(b, b["baseline_copy"], "baseline") for b in built]))
            for b, o in zip(built, outs):
                b["baseline"] = o
                if o.get("exact") and len(cases) < nfuncs:
                    cases.append(b)
                else:
                    pass  # retain skipped inputs for inspection
                    if not o.get("exact"):
                        print("baseline not EXACT here, skipped:", b["address"], o.get("error_excerpt", "")[:200], flush=True)
        print("baselines EXACT:", len(cases), flush=True)
        # 2) variants
        jobs, refs = [], []
        for c in cases:
            for v in c["variants"]:
                jobs.append(job_for(c, v["path"], v["variant_id"])); refs.append((c, v))
        t0 = time.time()
        for (c, v), o in zip(refs, ex.map(compile_and_check, jobs, chunksize=2)):
            v["result"] = o
            v["result"]["same_code_as_baseline"] = o.get("words_sha1") is not None and o.get("words_sha1") == c["baseline"].get("words_sha1")
        print("variants: %d in %.0fs" % (len(jobs), time.time() - t0), flush=True)
    out = {"set": setname, "seed": seed, "cap_per_operator": cap, "operators_version": OPERATORS_VERSION,
           "compiler": {"path": str(CL), "sha256_cl_exe": hashlib.sha256(CL.read_bytes()).hexdigest(),
                        "version": "14.00.6251 (byte-identical copy of the local compiler directory, asInvoker manifest on the copy)",
                        "INCLUDE": [str(XDK_INC), str(REPO / "src")],
                        "command": "cl.exe /nologo /c /TP <flags from matches.csv> /Fo<variant>/m.obj <variant>/<ADDR>.cpp"},
           "checker": "tools/match.py _check() (same masks/target/value checks as match.py), classifier tools/ppc_diagnostics (obj+image mode and text mode)",
           "cases": cases}
    (HERE / "results").mkdir(exist_ok=True)
    p = HERE / "results" / ("%s_raw.json" % setname)
    p.write_text(json.dumps(out, indent=1), encoding="utf-8")
    print("wrote", p)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["run", "sites"])
    ap.add_argument("--set", default="pilot")
    ap.add_argument("--funcs", type=int, default=8)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--cap", type=int, default=3)
    ap.add_argument("--workers", type=int, default=12)
    ap.add_argument("--exclude", default=None)
    ap.add_argument("--addr", default=None)
    a = ap.parse_args()
    if a.cmd == "run":
        run(a.set, a.funcs, a.seed, a.cap, a.workers, a.exclude)
    else:
        rows = {r["address"].upper(): r for r in load_rows()}
        r = rows[a.addr.upper()]
        src = (REPO / "src" / (a.addr.upper() + ".cpp")).read_bytes()
        fn, s = sites(src, r["symbol"])
        for k, v in s.items():
            for e in v:
                print(k, line_of(src, e[0]), repr(src[e[0]:e[1]].decode()[:60]), "->", repr(e[2][:60]))
