#!/usr/bin/env python3
"""x64metrics: how far a compiled function is from the original, beyond x64check's count of differing lines.

    from x64metrics import metrics
    m = metrics(orig_rows, our_rows, our_extent)      # rows: x64check.listing() [(offset, "mnem ops"), ...]
    m = metrics_of(result)                            # from an x64check.check() result ("rows", "extent")

m = {"edits": Levenshtein distance over the instructions,
     "edits_noreg": the same over their shapes (every register R, every [rsp/rbp+off] [S]): what is left once
                    register choice and frame layout cost nothing,
     "mapcost": register choice and stack layout as a mapping (see mapping_cost), about 1 per different choice,
     "regpairs": {our register: the original's} over the shape-aligned instructions (full 64-bit names),
     "n_orig", "n_ours": instruction counts, "bad": original offsets of the instructions that differ,
     "ops": the most common shape edits ("orig => ours", count)}

edits_noreg 0 with mapcost > 0: the code is right and only registers / slots differ (regfix64's case).

Computed in Rust (tools/c2rs/crates/metrics x64.rs) over x64check's listings; this module hands the rows over."""
import json
import re


REGS = re.compile(r"\b(?:[re]?(?:ax|bx|cx|dx|si|di|bp|sp)|[abcd]l|[abcd]h|sil|dil|bpl|spl|r(?:8|9|1[0-5])[dwb]?|"
                  r"[xy]mm1[0-5]|[xy]mm[0-9])\b")
FULL = {}
for _n, _ws in (("rax", "eax ax al ah"), ("rbx", "ebx bx bl bh"), ("rcx", "ecx cx cl ch"), ("rdx", "edx dx dl dh"),
                ("rsi", "esi si sil"), ("rdi", "edi di dil"), ("rbp", "ebp bp bpl"), ("rsp", "esp sp spl")):
    for _w in [_n] + _ws.split():
        FULL[_w] = _n
for _k in range(8, 16):
    for _w in ("r%d" % _k, "r%dd" % _k, "r%dw" % _k, "r%db" % _k):
        FULL[_w] = "r%d" % _k


def _engine():
    import c2trace
    return c2trace.engine()


def lev(a, b):
    """Levenshtein distance between two sequences of str (unit cost insert / delete / substitute)."""
    return _engine().lev(a, b)


def opcodes(a, b):
    """difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes() of two sequences of str, from the Rust engine."""
    return _engine().opcodes(a, b)


def keys(rows):
    """Diff keys: jumps inside the function position-free (+L: the order already says where); direct calls one key
    (our object's call rel32 is 0 before linking: it reads as a call to the next instruction)."""
    return _engine().x64_view([k for _off, k in rows])[0]


def shape(seq):
    """Every register R, every stack slot [S]."""
    return _engine().x64_view(list(seq))[1]


def registers(seq):
    """Per diff key the registers it names, in order, as full names."""
    return [r for r, _slots in _engine().x64_view(list(seq))[2]]


def metrics(orig, mine, extent=None):
    """orig / mine: [(offset "+0x..", key)] listings (x64check.listing); extent: our function's length in bytes
    (rows past it are the next function's, the listing reads the original's length)."""
    if extent is not None:
        mine = [r for r in mine if int(r[0].lstrip("+"), 16) < extent]
    m = json.loads(_engine().x64_metrics([k for _o, k in orig], [k for _o, k in mine]))
    m["bad"] = [orig[i][0] for i in m["bad"]]
    m["ops"] = [tuple(x) for x in m["ops"]]
    return m


def metrics_of(res):
    """metrics() of an x64check.check() result that carries its listings (status 'no match' after a compare);
    None otherwise."""
    if not res.get("rows"):
        return None
    return metrics(res["rows"][0], res["rows"][1], res.get("extent"))
