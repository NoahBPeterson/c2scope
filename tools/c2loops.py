#!/usr/bin/env python3
"""Why a loop head is (or is not) padded: the loop-head flag's history and AlignmentWins.  Doc: docs/c2/layout.md 6a

usage: c2trace.py loopheads <src> --func F [--orig ORIG.s] [--asm-func DEC] [--keep DIR] [-- <cl args>]
       c2trace.py loopheads <src> --func F --search [--line N | --label NAME] [--orig ORIG.s] [--jobs N] [-- <cl args>]

A label is padded only when its symbol carries the loop-head flag (14.00 / 15.00: +0x43 & 4, the listing's
$LL / $LC labels; 13.10: +0x3f & 4) and AlignmentWins (layout.md 6a) says yes for its offset. This traces, for
every label of F:

  set      LgFindLoops (loop recognition: the head block's label; the caller and the pass are named),
           LurUnrollModuloDoLoop (14.00 / 15.00: the unrolled copy's head)
  moved    FgInsertAirlockBlock (14.00 / 15.00: an edge into the head is split by a new block, and the flag goes
           to the new block's label: an x87 stack fix-up or a landing pad)
  copied   FgCoalesceLabel / FgCoalesceLabelGroup / FgCoalesceLabelGroupBlks (two labels at one place become one;
           the kept label gets the removed one's flag)
  cleared  LoptRemoveEmptyLoop (14.00 / 15.00)
  removed  TupRemoveLabel of a flagged label that was not coalesced into another: the flag is lost
  align    AlignmentWins(o, label) and its answer (the last call is the one that counts)

and prints per label of the listing: offset, back-edge target or not, flag (from the trace), the history, and the
pad with the 6a model's numbers (o, need, F, A).

--orig ORIG.s (the original's instructions, `VA mnemonic operands`, as c2force --asm-vs): for each pad one side has
and the other not (c2force's pad_diffs), says whether it is the offset (the original's head lies where the rule
does not pad) or the flag (the rule would pad the original's head there, so the original's label had no flag: a
different loop shape in the source), with the original's o, F and A.

--search: the loop at source line N (or at our label NAME; default: the label of the first pad difference against
--orig, else the first padded loop head) is respelled (for / while / guarded do-while / for(;;) with the break at
the top or the bottom / goto forms; an inline helper called on that line is respelled in its body and inlined at
the call with each spelling), each variant compiled and traced, and the pad and flag of the loop's head reported,
with bdiff and the pad differences against --orig. Variants keep the line count (each replacement is one line) and
go to work/loopheads/<tu>-<hash>[@build]/.
"""
import argparse, os, re, shutil, sys
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2trace
from image import ROOT

c2build = c2trace.c2build

# Per build: tuple -> label symbol offset, the symbol's label number and flag word, and the trace sites.
# Each site: (kind, hook, [specs]); the specs' order is what parse() reads. Found by scanning each c2.dll for
# writes of bit 2 at symbol +0x43 (13.10: +0x3f; there in register form, `or ebp, 4` / `and ecx, ~4`); 13.10 has
# no airlock site (its x87 is FPColor, without airlock blocks).
_14 = dict(sym=0x24, num=0x3f, flag=0x43, sites=[
    ("find", "@LgFindLoops@8+0x319", ["eax>0x3f"]),                            # or [eax+0x43], 4
    ("unroll", "@LurUnrollModuloDoLoop@16+0x9f", ["ebx>0x24>0x3f"]),           # 10b942df
    ("airlock", "@FgInsertAirlockBlock@16+0x333", ["ecx>0x3f", "esi>0x24>0x3f"]),   # flag moved ecx -> new label
    ("coalesce", "@FgCoalesceLabel@8", ["eax>0x24>0x3f", "eax>0x24>0x43", "edi>0x24>0x3f"]),
    ("coalesce", "@FgCoalesceLabelGroup@12+0x68", ["esi>0x24>0x3f", "esi>0x24>0x43", "edi>0x24>0x3f"]),
    ("coalesce", "@FgCoalesceLabelGroupBlks@16+0x94", ["esi>0x24>0x3f", "esi>0x24>0x43", "eax>0x24>0x3f"]),
    ("clear", "@LoptRemoveEmptyLoop@8+0x2b5", ["eax>0x1c>0>0x24>0x3f"]),
    ("remove", "@TupRemoveLabel@4", ["s1>0x24>0x3f", "s1>0x24>0x43", "s0"]),
    ("align", "@AlignmentWins@8", ["eax", "s1>0x24>0x3f"]),
    ("loops", "@LgFindLoops@8", ["s0"]),
    ("airlock_from", "@FgInsertAirlockBlock@16", ["s0"]),
])
_15 = dict(sym=0x24, num=0x3f, flag=0x43, sites=[
    ("find", "510cdf5d", ["eax>0x24>0x3f"]),
    ("unroll", "510dda08", ["edi>0x24>0x3f"]),
    ("airlock", "51075925", ["edx>0x3f", "esi>0x24>0x3f"]),
    ("coalesce", "?FgCoalesceLabel@@YIXPAUtagTUPLE@@0@Z", ["ecx>0x24>0x3f", "ecx>0x24>0x43", "eax>0x24>0x3f"]),
    ("coalesce", "5107cc86", ["esi>0x24>0x3f", "esi>0x24>0x43", "eax>0x24>0x3f"]),
    ("clear", "51093c15", ["eax>0x1c>0>0x24>0x3f"]),
    ("remove", "?TupRemoveLabel@@YIXPAUtagTUPLE@@@Z", ["esi>0x24>0x3f", "esi>0x24>0x43", "s0"]),
    ("align", "?AlignmentWins@@YIHPAUtagTUPLE@@H@Z", ["eax", "s1>0x24>0x3f"]),
    ("loops", "?LgFindLoops@@YIHPAUtagFUNC@@H@Z", ["s0"]),
    ("airlock_from", "?FgInsertAirlockBlock@@YIPAUtagBLOCK@@PAUtagFUNC@@PAUtagARC@@PAU1@2@Z", ["s0"]),
])


def _13(v, blks="edx"):
    """13.10.3052 / 3077 (and 13.00.9466): the same code at other addresses; v = their VAs in the order below (None:
    the build has no such site; 9466 has no LurUnrollModuloDoLoop); blks = where FgCoalesceLabelGroupBlks has the
    label's symbol (9466: ecx)."""
    return dict(sym=0x1c, num=0x28, flag=0x3f, sites=[x for x in [
        ("find", v[0], ["eax>0x1c>0x28"]),
        ("coalesce", v[1], ["eax>0x28", "eax>0x3f", "edi>0x1c>0x28"]),        # FgCoalesceLabelGroup (flagged only)
        ("coalesce", v[2], ["%s>0x28" % blks, "%s>0x3f" % blks, "eax>0x1c>0x28"]),   # FgCoalesceLabelGroupBlks
        ("coalesce", v[3], ["esi>0x1c>0x28", "esi>0x1c>0x3f", "edi>0x1c>0x28"]),   # FgCoalesceLabel
        ("remove", v[4], ["s1>0x1c>0x28", "s1>0x1c>0x3f", "s0"]),
        ("align", v[5], ["eax", "s1>0x1c>0x28"]),
        ("loops", v[6], ["s0"]),
        ("unroll", v[7], ["eax>0x28"]),                                      # LurUnrollModuloDoLoop: or ebp, 4
        ("clear", v[8], ["edx>0x1c>0>0x1c>0x28"]),                           # LoptRemoveEmptyLoop: and ecx, ~4
    ] if x[1]])


BUILDS = {
    "14.00": _14,
    "15.00.30729.1": _15,
    "13.10.3052": _13(["10754112", "10728e53", "10731244", "1071baa7", "1077230f", "107b3bae", "107529b6",
                         "1080f745", "1072b37d"]),
    "13.10.3077": _13(["1074dd0f", "10728e86", "10731246", "1071ba87", "1075f185", "107a448f", "1075ea4f",
                         "1080f775", "1072b375"]),
    # 13.00.9466 (port-1300-9466.md): read in its code (the same instructions; FgCoalesceLabelGroupBlks tests the
    # flag through ecx, `mov edx, 4; test [ecx+0x3f], dl`)
    "13.00.9466": _13(["107404d4", "1070c291", "107161aa", "107793c0", "10707b2e", "107792de", "107402f9",
                         None, "10749ce7"], blks="ecx"),
}
def table():
    t = BUILDS.get(c2build.name())
    if t is None:
        why = (c2build.get("lacks") or {}).get("loopheads")
        sys.exit("loopheads: no loop-head sites for c2 %s%s (ported: %s)" % (c2build.name(), ": " + why if why else "",
                                                                             ", ".join(BUILDS)))
    return t


def hooks():
    """(the hook texts, each hook's kind). Pass markers carry the name of the function being compiled."""
    import c2il
    t = table()
    name = c2il.SPEC.lstrip("=").split(",")[0]           # gCURFUNC>0>0>4$
    out, kinds = [], []
    for kind, at, specs in t["sites"]:
        x = "/xeax" if kind == "align" else ""
        out.append("%s=%s%s" % (at, ",".join(specs), x))
        kinds.append(kind)
    for p in markers():
        out.append("%s=%s" % (p, name))
        kinds.append("pass")
    return out, kinds


def markers():
    """The pass markers: c2's dop2_* driver phases plus the per-function passes of `il` (c2il.DEFAULT) that are not
    utilities called from many places (FgCoalesceLabels runs inside the early phases too)."""
    import c2il
    from image import Image
    img = Image("c2")
    d = [r["symbol"] for r in sorted(img.rows, key=lambda r: r["va"]) if r.get("flags") != "chunk" and
         re.match(r"[@?]dop2_(?!GetInitialTuples)", r["symbol"])]
    return list(dict.fromkeys(d + [p for p in c2il.DEFAULT if "CoalesceLabels" not in p]))


def _num(v):
    try:
        return int(v, 16)
    except (TypeError, ValueError):
        return None


def parse(log, hk, kinds, img=None):
    """{function name: [event dict]} in event order. Each event: kind, pass, and its fields."""
    out, cur, pss, stack = {}, None, "?", {}
    split = c2trace._split
    delta = 0                            # c2.dll's load address minus its image base (return addresses are rebased)
    for ln in log.splitlines():
        m = re.match(r"# c2trace base ([0-9a-f]+)", ln)
        if m and img is not None:
            delta = int(m.group(1), 16) - img.base
        if not ln[:2] in ("E ", "X "):
            continue
        head, _, rest = ln.partition("|")
        f = head.split()
        k = int(f[3])
        kind = kinds[k] if k < len(kinds) else None
        vals = split(rest)
        if f[0] == "X":
            e = stack.pop(k, None)
            if e is not None and kind == "align":
                e["pad"] = (_num(f[4]) or 0) & 0xff
            continue
        if kind == "pass":
            nm = vals[0].strip('"') if vals else "?"
            cur = out.setdefault(nm, [])
            pss = hk[k]["name"]
            continue
        if cur is None:
            cur = out.setdefault("?", [])
        e = dict(kind=kind, pass_=pss, seq=int(f[1]))
        v = [_num(x) for x in vals]
        if kind in ("find", "unroll", "clear"):
            e["l"] = v[0]
        elif kind == "airlock":
            e["l"], e["to"] = v[0], v[1]
        elif kind == "coalesce":
            e["l"], e["fl"], e["to"] = v[0], v[1], v[2]
            if e["fl"] is None or not e["fl"] & 4:
                continue                    # an unflagged label coalesced: nothing moves
        elif kind == "remove":
            e["l"], e["fl"] = v[0], v[1]
            if e["fl"] is None or not e["fl"] & 4:
                continue
            fn = c2trace.containing(img, v[2] - delta) if img is not None and v[2] else None
            e["caller"] = fn["symbol"] if fn else None
        elif kind == "align":
            e["o"], e["l"] = v[0], v[1]
            stack[k] = e
        elif kind in ("loops", "airlock_from"):
            ra = v[0] - delta if v[0] else v[0]
            fn = c2trace.containing(img, ra) if img is not None and ra else None
            e["caller"] = fn["symbol"] if fn else ("%08x" % ra if ra else "?")
            e["pass_"] = pss
            cur.append(e)
            continue
        cur.append(e)
    return out


class Hist(str):
    """A history line; .to = the label the flag went to (followed when that label is not in the listing)."""
    def __new__(cls, text, to=None):
        o = str.__new__(cls, text)
        o.to = to
        return o


def history(events):
    """({label number: [history line]}, the final flag state {label number: bool})."""
    flag, hist, caller, acaller = {}, {}, None, None
    last_coal = {}
    for e in events:
        k = e["kind"]
        if k == "loops":
            caller = e["caller"]
            continue
        if k == "airlock_from":
            acaller = e["caller"]
            continue
        if k == "align":
            continue
        L = e.get("l")
        where = "in %s" % _short(e["pass_"])
        if k == "find":
            flag[L] = True
            hist.setdefault(L, []).append("set by LgFindLoops (loop recognition%s) %s" % (
                ", called from %s" % _short(caller) if caller else "", where))
        elif k == "unroll":
            flag[L] = True
            hist.setdefault(L, []).append("set by LurUnrollModuloDoLoop (the unrolled loop's head) %s" % where)
        elif k == "airlock":
            flag[L], flag[e["to"]] = False, True
            hist.setdefault(L, []).append(Hist("moved to label %d by FgInsertAirlockBlock%s (an edge into the head "
                                               "split by a new block) %s" % (
                                                   e["to"], " from %s" % _short(acaller) if acaller else "", where),
                                               e["to"]))
            hist.setdefault(e["to"], []).append("got label %d's flag from FgInsertAirlockBlock (it heads the new "
                                                "airlock block) %s" % (L, where))
        elif k == "coalesce":
            flag[e["to"]] = True
            last_coal[L] = e["to"]
            hist.setdefault(L, []).append(Hist("coalesced into label %d (its flag copied) %s" % (e["to"], where),
                                               e["to"]))
            hist.setdefault(e["to"], []).append("got label %d's flag by coalescing %s" % (L, where))
        elif k == "clear":
            flag[L] = False
            hist.setdefault(L, []).append("cleared by LoptRemoveEmptyLoop %s" % where)
        elif k == "remove":
            flag[L] = False
            if L in last_coal:
                hist.setdefault(L, []).append("removed (after coalescing into %d) %s" % (last_coal[L], where))
            else:
                hist.setdefault(L, []).append("removed by TupRemoveLabel%s while flagged: the flag is lost %s" % (
                    " (from %s)" % _short(e["caller"]) if e.get("caller") else "", where))
    return hist, flag


def _short(name):
    """A c2 function name without its decoration."""
    if not name:
        return "?"
    m = re.match(r"[@?]?([A-Za-z_]\w*)", name)
    return (m.group(1) if m else name) + (name[name.index("+"):] if "+" in name and not name.startswith("?") else "")


# ------------------------------------------------------------------ the listing
LABEL = re.compile(r"^(\$(?:L[A-Z]?|\w+\$)(\d+)(?:@\w+)?):")      # $LL3@f, $L277 (13.10), $user$88394


def listing(path, func):
    """One function's listing: dict(ins=[(offset, length, mnemonic, text, source line)], labels=[(index, name,
    number, source line)], lines=..). Source line = the last `; N :` comment before the instruction."""
    text = open(path, errors="replace").read()
    i, j = c2trace.listing_proc(text, func)
    body = text[i:j].splitlines()
    ins, labels, line = [], [], None
    k = 0
    while k < len(body):
        ln = body[k]
        m = re.match(r"^; (\d+)\s*:", ln)
        if m:
            line = int(m.group(1))
        m = LABEL.match(ln)
        if m:
            labels.append((len(ins), m.group(1), int(m.group(2)), line))
        m = re.match(r"^  ([0-9a-f]{5})\t((?:[0-9a-f]{2} ?)+)(?:\t\s*(.*))?$", ln)
        if m:
            n, txt, k2 = len(m.group(2).split()), m.group(3) or "", k + 1
            while k2 < len(body) and re.match(r"^\t(?:[0-9a-f]{2} ?)+(\t.*)?$", body[k2]):
                mm = re.match(r"^\t((?:[0-9a-f]{2} ?)+)(\t\s*(.*))?$", body[k2])
                n += len(mm.group(1).split())
                txt = mm.group(3) or txt
                k2 += 1
            txt = re.sub(r"\s+", " ", txt.split(";")[0]).strip()
            ins.append((int(m.group(1), 16), n, txt.split(" ")[0] if txt else "", txt, line))
            k = k2
            continue
        k += 1
    main = next((q for q in range(1, len(ins)) if ins[q][0] < ins[q - 1][0]), len(ins))   # EH funclets follow
    return dict(ins=ins[:main], labels=[x for x in labels if x[0] < main])


def model(o, lens):
    """layout.md 6a: (pad?, F, A) for a head at offset o (mod 16) whose first instructions are lens [(len, mn)]."""
    if o == 0:
        return False, None, None
    if o > 8:
        return True, None, None
    cum = a = f = 0
    for ln, mn in lens:
        cum += ln
        if cum > 16:
            break
        a += 1
        f += o + cum <= 16
        if mn.startswith("j") or mn in ("call", "ret") or cum >= 16:
            break
    return f < 3 and f < a, f, a


def pads(L):
    """{label index: pad bytes before it}, and the back-edge targets (label names)."""
    ins, out, back = L["ins"], {}, set()
    for k, nm, _, _ in L["labels"]:
        if k > 0 and ins[k - 1][2] == "npad":
            out[k] = int(ins[k - 1][3].split()[1])
        if any(t.startswith("j") and x.split()[-1] == nm and ins[q][0] >= ins[k][0] for q, (_, _, t, x, _) in
               enumerate(ins) if q >= k):
            back.add(nm)
    return out, back


def follow(hist, num, listed, depth=0, seen=None):
    """num's history, with the history of each label the flag went to that is not in the listing (indented)."""
    seen = seen if seen is not None else set()
    seen.add(num)
    out = []
    for h in hist.get(num, []):
        out.append("  " * depth + h)
        to = getattr(h, "to", None)
        if to is not None and to not in listed and to not in seen and depth < 6:
            sub = [x for x in follow(hist, to, listed, depth + 1, seen) if "got label %d's" % num not in x]
            out += sub or ["  " * (depth + 1) + "(label %d: no later event; still flagged)" % to]
    return out


def why(L, fev):
    """Per label: one report dict."""
    ins = L["ins"]
    pd, back = pads(L)
    hist, flag = history(fev)
    aw = {}
    for e in fev:
        if e["kind"] == "align":
            aw[e["l"]] = e                       # the last call counts
    rows = []
    for k, nm, num, line in L["labels"]:
        if k >= len(ins):
            continue
        pad = pd.get(k, 0)
        o = (ins[k][0] - pad) & 15
        fl = flag.get(num)
        if num in aw:
            fl = True
        mp, F, A = model(o, [(x[1], x[2]) for x in ins[k:]])
        h = follow(hist, num, {x[2] for x in L["labels"]})
        if pad and not fl:
            # a user (goto) label's listing number is not its symbol's: the pad says the flag was there
            fl = True
            h = h + ["(flag inferred from the pad: this label's listing number is not its symbol's number)"]
        elif fl and not h:
            h = ["flagged, but no traced site set it (a site missing from c2loops.BUILDS)"]
        rows.append(dict(k=k, name=nm, num=num, line=line, off=ins[k][0], pad=pad, o=o, back=nm in back, flag=fl,
                         hist=h, aw=aw.get(num), model=mp, F=F, A=A))
    return rows


def show_row(r, all_=False):
    if not (r["back"] or r["flag"] or r["pad"] or r["hist"]) and not all_:
        return
    fl = {True: "flag", False: "no flag", None: "never flagged"}[r["flag"]]
    need = (16 - r["o"]) & 15
    if r["flag"]:
        mod = "o=%d need %d%s -> %s" % (r["o"], need, "" if r["F"] is None else " F=%d A=%d" % (r["F"], r["A"]),
                                         "pad" if r["model"] else "no pad")
    else:
        mod = "o=%d need %d: not a candidate (no flag)" % (r["o"], need)
    aw = ""
    if r["aw"] is not None:
        aw = "  AlignmentWins(o=%d) = %d" % (r["aw"]["o"], r["aw"].get("pad", -1))
    print("  %-16s +0x%04x line %-5s %-14s %-13s pad %-2d  %s%s" % (
        r["name"], r["off"], r["line"] if r["line"] is not None else "-", "back-edge tgt" if r["back"] else "",
        fl, r["pad"], mod, aw))
    for h in r["hist"]:
        print("        %s" % h)


# ------------------------------------------------------------------ against the original
def compare(L, rows, listing_path, func, orig_path):
    """For each pad one side has: offset or flag. -> [(row or None, text)]."""
    import tsweep, c2force
    ours = tsweep.listing_instrs(listing_path, func)
    orig = tsweep.orig_instrs(orig_path)
    pdiffs, other = c2force.pad_diffs(ours, orig)
    va = list(orig.addrs or [])
    out = []
    if not pdiffs:
        return out, other, None
    # our real (non-pad) instructions aligned with the original's, as pad_diffs aligns them
    ka = [tsweep._key(x) for x in tsweep.cs_text(ours)]
    kb = [tsweep._key(x) for x in orig]
    ra = [k for k, x in enumerate(ka) if x != ("npad", ())]
    rb = [k for k, x in enumerate(kb) if x != ("npad", ())]
    import seqmatch
    sm = seqmatch.SequenceMatcher(None, [ka[k] for k in ra], [kb[k] for k in rb], autojunk=False)
    amap = {}
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            amap.update({ra[i1 + d]: rb[j1 + d] for d in range(i2 - i1)})
    base = va[0] if va else None
    note = None
    if base is not None and base & 15:
        note = ("the original's function starts at %08x, not on a 16-byte boundary: its o is taken from the "
                "absolute address (the section's alignment)" % base)
    ins = L["ins"]
    by_off = {r["off"]: r for r in rows}
    for off, na, nb in pdiffs:
        # our head: the first real instruction at or after the pad
        k = next((q for q, x in enumerate(ins) if x[0] >= off and x[2] != "npad"), None)
        r = by_off.get(ins[k][0]) if k is not None else None
        if r is None and k is not None:
            r = next((x for x in rows if x["k"] == k), None)
        j = amap.get(k) if k is not None else None
        txt = "pad at +0x%x: ours %s, the original %s" % (off, "%d byte(s)" % na if na else "none",
                                                          "%d byte(s)" % nb if nb else "none")
        if j is None or not va:
            out.append((r, txt + "; the head is not aligned with an original instruction (other code differs)"))
            continue
        ho = (va[j] - nb) & 15            # the original's head offset before its pad
        lens = [(va[q + 1] - va[q], orig[q][0]) for q in range(j, min(j + 8, len(va) - 1))]
        mp, F, A = model(ho, lens)
        need = (16 - ho) & 15
        orig_m = "the original's head at %08x: o=%d need %d%s" % (va[j], ho, need, "" if F is None else
                                                                   " F=%d A=%d" % (F, A))
        ours_o = r["o"] if r else None
        if na and not nb:
            if mp:
                v = ("FLAG: with the flag the rule pads the original's head too (%s), so its label had no loop-head "
                     "flag: a different loop shape in the source (or the flag lost as in the history)" % orig_m)
            else:
                v = "OFFSET: %s, where the rule does not pad (ours o=%s): the code before the loop differs" % (
                    orig_m, ours_o)
        elif nb and not na:
            if r and r["flag"]:
                v = "OFFSET: our label is flagged but at o=%s the rule does not pad; %s" % (ours_o, orig_m)
            else:
                v = ("FLAG: the original pads here (%s) and our label %s has no loop-head flag: see its history "
                     "(a loop spelling whose head keeps the flag)" % (orig_m, r["name"] if r else "?"))
        else:
            v = "SIZE: both pad, %d vs %d bytes: the offset differs (ours o=%s, %s)" % (na, nb, ours_o, orig_m)
        out.append((r, txt + "\n      " + v))
    return out, other, note


# ------------------------------------------------------------------ spelling search
def _match(text, i, op, cl):
    d = 0
    for k in range(i, len(text)):
        c = text[k]
        if c == op:
            d += 1
        elif c == cl:
            d -= 1
            if d == 0:
                return k
    return None


def _stmt_end(text, i):
    """End (exclusive) of the statement starting at i: a braced block, or up to the `;` at depth 0 (an if/for/while
    statement's own sub-statement included)."""
    while text[i].isspace():
        i += 1
    if text[i] == "{":
        return _match(text, i, "{", "}") + 1
    m = re.match(r"(for|while|if|switch)\s*\(", text[i:])
    if m:
        p = _match(text, i + m.end() - 1, "(", ")")
        return _stmt_end(text, p + 1)
    m = re.match(r"do\b", text[i:])
    if m:
        e = _stmt_end(text, i + 2)
        m2 = re.match(r"\s*while\s*\(", text[e:])
        p = _match(text, e + m2.end() - 1, "(", ")")
        return text.index(";", p) + 1
    d = 0
    for k in range(i, len(text)):
        c = text[k]
        d += c in "([{"
        d -= c in ")]}"
        if c == ";" and d == 0:
            return k + 1
    return len(text)


def _split3(head):
    """`init; cond; step` -> the three parts (top-level semicolons)."""
    parts, d, cur = [], 0, ""
    for c in head:
        d += c in "([{"
        d -= c in ")]}"
        if c == ";" and d == 0:
            parts.append(cur.strip())
            cur = ""
        else:
            cur += c
    parts.append(cur.strip())
    return parts if len(parts) == 3 else None


def parse_loop(text, i):
    """The loop statement starting at text[i] (for / while / do): dict(kind, init, cond, step, body, start, end)."""
    m = re.match(r"(for|while)\s*\(", text[i:])
    if m:
        p0 = i + m.end() - 1
        p1 = _match(text, p0, "(", ")")
        e = _stmt_end(text, p1 + 1)
        body = text[p1 + 1:e].strip()
        if m.group(1) == "for":
            s = _split3(text[p0 + 1:p1])
            if not s:
                return None
            return dict(kind="for", init=s[0], cond=s[1] or "1", step=s[2], body=body, start=i, end=e)
        return dict(kind="while", init="", cond=text[p0 + 1:p1].strip(), step="", body=body, start=i, end=e)
    if re.match(r"do\b", text[i:]):
        e = _stmt_end(text, i + 2)
        m2 = re.match(r"\s*while\s*\(", text[e:])
        if not m2:
            return None
        p0 = e + m2.end() - 1
        p1 = _match(text, p0, "(", ")")
        end = text.index(";", p1) + 1
        return dict(kind="do", init="", cond=text[p0 + 1:p1].strip(), step="", body=text[i + 2:e].strip(),
                    start=i, end=end)
    return None


def _one(s):
    """Text on one line (comments dropped): a variant must not change the file's line numbers."""
    s = re.sub(r"//[^\n]*", "", s)
    s = re.sub(r"/\*.*?\*/", " ", s, flags=re.S)
    return re.sub(r"\s*\n\s*", " ", s).strip()


def spellings(lp, tag):
    """[(name, text)] of the loop respelled (one line each). `tag` makes goto labels unique."""
    init = _one(lp["init"]) + ";" if lp["init"] else ""
    cond, step = _one(lp["cond"]), _one(lp["step"])
    body = _one(lp["body"])
    if not body.startswith("{"):
        body = "{ %s }" % body
    st = (step + ";") if step else ""
    cont = re.search(r"\bcontinue\b", body) is not None
    L, T, E = "rz_l%s" % tag, "rz_t%s" % tag, "rz_e%s" % tag
    out = []
    if lp["kind"] == "do":
        out += [("do-while", "do %s while (%s);" % (body, cond)),
                ("for(;;) break at bottom", "for (;;) { %s if (!(%s)) break; }" % (body, cond)),
                ("while(1) break at bottom", "while (1) { %s if (!(%s)) break; }" % (body, cond))]
        if not cont:
            out.append(("goto back-edge", "{ %s: %s if (%s) goto %s; }" % (L, body, cond, L)))
        return out
    out.append(("for", "{ for (%s %s; %s) %s }" % (init or ";", cond, step, body) if init else
                "for (; %s; %s) %s" % (cond, step, body)))
    if cont and step:
        return out                       # `continue` would skip the step in the respelled forms
    out += [("while", "{ %s while (%s) { %s %s} }" % (init, cond, body, st)),
            ("guarded do-while", "{ %s if (%s) do { %s %s} while (%s); }" % (init, cond, body, st, cond)),
            ("for(;;) break at top", "{ %s for (;;) { if (!(%s)) break; %s %s} }" % (init, cond, body, st)),
            ("guarded for(;;) break at bottom", "{ %s if (%s) for (;;) { %s %sif (!(%s)) break; } }" % (
                init, cond, body, st, cond)),
            ("goto rotated", "{ %s goto %s; %s: %s %s%s: if (%s) goto %s; }" % (init, T, L, body, st, T, cond, L)),
            ("goto test at top", "{ %s %s: if (!(%s)) goto %s; %s %sgoto %s; %s: ; }" % (
                init, L, cond, E, body, st, L, E))]
    return out


def _helper(text, name):
    """The definition of an inline helper `name` in the TU: (its `(`, body `{`, body `}`) or None."""
    for m in re.finditer(r"\b%s\s*\(" % re.escape(name), text):
        p0 = m.end() - 1
        p1 = _match(text, p0, "(", ")")
        if p1 is None:
            continue
        m2 = re.match(r"\s*(?:const\s*)?\{", text[p1 + 1:])
        if not m2:
            continue
        b0 = p1 + 1 + m2.end() - 1
        b1 = _match(text, b0, "{", "}")
        pre = text[max(0, m.start() - 200):m.start()].split(";")[-1].split("}")[-1]
        if "=" in pre or "return" in pre:
            continue                       # a call, not a definition
        return p0, b0, b1
    return None


def candidates(text, fn_span, line):
    """The variants for the loop at source `line` (1-based) inside the function body fn_span: [(name, [(start,
    end, replacement)])]."""
    a = 0
    for _ in range(line - 1):
        a = text.index("\n", a) + 1
    b = text.find("\n", a)
    b = len(text) if b < 0 else b
    seg = text[a:b]
    out = []
    m = re.search(r"\b(for|while|do)\b", seg)
    if m and fn_span[0] <= a + m.start() < fn_span[1]:
        lp = parse_loop(text, a + m.start())
        if lp:
            pad = "\n" * text.count("\n", lp["start"], lp["end"])     # keep the line count
            for nm, t in spellings(lp, "0"):
                out.append(("loop: " + nm, [(lp["start"], lp["end"], t + pad)]))
    # an inline helper called on this line: respell its loop, and inline it at the call with each spelling
    for cm in re.finditer(r"\b([A-Za-z_]\w*)\s*\(", seg):
        nm = cm.group(1)
        if nm in ("if", "for", "while", "switch", "return", "sizeof"):
            continue
        h = _helper(text, nm)
        if not h:
            continue
        p_open, b0, b1 = h
        body = text[b0 + 1:b1]
        lm = re.search(r"\b(for|while|do)\b", body)
        if not lm:
            continue
        lp = parse_loop(text, b0 + 1 + lm.start())
        if not lp:
            continue
        nl = text.count("\n", lp["start"], lp["end"])
        for sn, t in spellings(lp, "h"):
            out.append(("helper %s: %s" % (nm, sn), [(lp["start"], lp["end"], t + "\n" * nl)]))
        # this call only: a copy of the helper under another name with the respelled loop, appended to the
        # helper's last line (the line count stays), and the call renamed
        d0 = max(text.rfind(";", 0, p_open), text.rfind("}", 0, p_open), text.rfind("\n#", 0, p_open)) + 1
        if text[d0:d0 + 1] == "#":
            d0 = text.index("\n", d0) + 1                            # after a preprocessor line
        decl = text[d0:b0]
        m_nm = list(re.finditer(r"\b%s\s*\($" % re.escape(nm), text[d0:p_open + 1]))
        if not m_nm:
            continue
        k_nm = m_nm[-1].start()
        for k, (sn, t) in enumerate(spellings(lp, "c")):
            new_nm = "rz_%s_%d" % (nm, k)
            copy = _one(decl[:k_nm] + new_nm + decl[k_nm + len(nm):] + text[b0:lp["start"]] + t + text[lp["end"]:b1 + 1])
            out.append(("copy of %s for this call: %s" % (nm, sn), [(b1 + 1, b1 + 1, " " + copy),
                                                                    (a + cm.start(), a + cm.start() + len(nm), new_nm)]))
    return out


def _fn_span(text, func):
    """The body of the definition of `func` in the TU (realize's find_def), or the whole file."""
    try:
        import realize, rwsweep, helpersweep
        fn, _ = realize.find_def(text, c2trace.func_decl(func) if not func.startswith("?") else func,
                                 helpersweep, rwsweep)
        return fn[2], fn[3]
    except (SystemExit, Exception):
        return 0, len(text)


def run(src, func, cl, keep=None, quiet=True):
    hk, kinds = hooks()
    img, hooks_, rc, out, log = c2trace.run_trace(src, hk, cl, keep=keep, quiet=quiet, func=func)
    return img, hooks_, kinds, rc, out, log


def analyse_all(src, func, cl, keep, orig=None, asm_func=None):
    """Compile with the trace; -> ([(function name, rows, listing, comparison or None)], rc, cl output). func None:
    every function the trace saw that has a PROC in the listing."""
    img, hk, kinds, rc, out, log = run(src, func or False, cl, keep=keep)
    stem = os.path.splitext(os.path.basename(src))[0]
    asm = os.path.join(keep, stem + ".asm")
    if rc or not os.path.exists(asm):
        return None, rc, out
    ev = parse(log, hk, kinds, img)
    names = [n for n in ev if n != "?" and (func is None or c2trace.func_match(func, n))] or ([func] if func else [])
    res = []
    for fname in names:
        try:
            L = listing(asm, asm_func or fname)
        except (Exception, SystemExit):
            continue
        rows = why(L, ev.get(fname, []))
        cmp_ = compare(L, rows, asm, asm_func or fname, orig) if orig else None
        res.append((fname, rows, L, cmp_))
        if func is not None:
            break
    return res, rc, out


def analyse(src, func, cl, keep, orig=None, asm_func=None):
    """One function: (rows, comparison or None, listing, function name, rc, cl output)."""
    res, rc, out = analyse_all(src, func, cl, keep, orig, asm_func)
    if not res:
        return None, None, None, None, rc or 1, out
    fname, rows, L, cmp_ = res[0]
    return rows, cmp_, L, fname, rc, out


def cmd_search(a, cl):
    import tsweep
    keep0 = a.keep or os.path.join(ROOT, "work", "loopheads", tsweep.out_name(a.src, a.func))
    if c2build.table() and not a.keep:
        keep0 += "@" + c2build.name()
    shutil.rmtree(keep0, ignore_errors=True)
    os.makedirs(keep0)
    rows, cmp_, L, fname, rc, out = analyse(a.src, a.func, cl, os.path.join(keep0, "base"), a.orig, a.asm_func)
    if rows is None:
        sys.stdout.write(out)
        sys.exit("loopheads: the base compile failed (cl rc %d)" % rc)
    line, label = a.line, a.label
    if line is None:
        r = None
        if label:
            r = next((x for x in rows if x["name"] == label), None)
        elif cmp_ and cmp_[0]:
            r = cmp_[0][0][0]
        else:
            r = next((x for x in rows if x["pad"] and x["back"]), None)
        if r is None:
            sys.exit("loopheads --search: no loop to respell (give --line N or --label NAME)")
        line, label = r["line"], r["name"]
    print("%s: the loop at source line %s (our head %s)" % (fname, line, label or "?"))
    text = open(a.src, errors="replace").read()
    span = _fn_span(text, fname)
    cands = candidates(text, span, line)
    if not cands:
        print("  no loop statement or inline helper with a loop on line %s of %s (a loop in a header: copy it into "
              "the TU first)" % (line, a.src))
        return 1
    base_pad = _line_pads(rows, line)
    base_bd = _bdiff(os.path.join(keep0, "base"), a, fname)
    base_n = _line_diffs(cmp_, line)
    print("  base: pads at that line's loop heads %s%s%s" % (
        base_pad or "none", "" if base_bd is None else ", bdiff %d" % base_bd,
        "" if cmp_ is None else ", pad differences against the original there: %d%s" % (
            len(base_n), " (%s)" % "; ".join(base_n) if base_n else "")))
    stem = os.path.splitext(os.path.basename(a.src))[0]
    mute = _Mute(sys.stdout)
    sys.stdout = mute

    def one(k):
        mute.tl.on = True                  # a variant's cl errors are not printed (per worker thread)
        nm, edits = cands[k]
        t = text
        for s_, e_, r_ in sorted(edits, key=lambda x: x[0], reverse=True):
            t = t[:s_] + r_ + t[e_:]
        d = os.path.join(keep0, "v%02d" % k)
        os.makedirs(d, exist_ok=True)
        p = os.path.join(d, stem + os.path.splitext(a.src)[1])
        hdr = os.path.dirname(os.path.abspath(a.src))
        t = re.sub(r'#include "([^"/][^"]*)"', lambda m: '#include "%s"' % os.path.join(hdr, m.group(1))
                   if os.path.exists(os.path.join(hdr, m.group(1))) else m.group(0), t)
        open(p, "w").write(t)
        try:
            rws, cm, LL, fn2, rc2, _ = analyse(p, a.func, cl, d, a.orig, a.asm_func)
        except (Exception, SystemExit) as e:
            return k, nm, None, "error: " + str(e)[-100:], None, None
        if rws is None:
            return k, nm, None, "does not compile", None, None
        return k, nm, rws, None, cm, _bdiff(d, a, fn2)
    try:
        with ThreadPoolExecutor(a.jobs) as ex:
            res = list(ex.map(one, range(len(cands))))
    finally:
        sys.stdout = mute.real
    found, worse = [], []
    for k, nm, rws, err, cm, bd in res:
        if err:
            print("  v%02d %-52s %s" % (k, nm, err))
            continue
        lp = _line_pads(rws, line)
        fl = sorted({("%s %s" % (r["name"], "flag" if r["flag"] else "no flag")) for r in rws
                     if r["line"] == line and r["back"]})
        extra = ""
        if cm is not None:
            n = _line_diffs(cm, line)
            extra = "  pad differences there %d%s, elsewhere %d, other stretches %d" % (
                len(n), " (%s)" % "; ".join(n) if n else "", len(cm[0]) - len(n), cm[1])
            if base_n and not n:
                (found if base_bd is None or bd is None or bd <= base_bd else worse).append((k, nm, bd))
        print("  v%02d %-52s pads %-12s heads %s%s%s" % (k, nm, lp or "none", ", ".join(fl) or "-",
                                                        "" if bd is None else "  bdiff %d" % bd, extra))
    if a.orig:
        if not base_n:
            print("NOTHING TO FIND: the base has no pad difference against the original at line %s" % line)
        elif found:
            best = min(found, key=lambda x: (x[2] is None, x[2]))
            print("FOUND: v%02d (%s) removes the pad difference at line %s%s: %s" % (
                best[0], best[1], line, "" if best[2] is None else ", bdiff %d" % best[2],
                _where(os.path.join(keep0, "v%02d" % best[0]))))
        else:
            print("NOT FOUND: no spelling of this loop removes the pad difference at line %s without changing more "
                  "code%s (with an OFFSET verdict the code before the head differs: fix that, not the loop)" % (
                      line, "" if not worse else "; v%s remove it with a larger bdiff" % ", v".join(
                          "%02d" % x[0] for x in worse)))
    print("variants: %s" % _where(keep0))
    return 0


def _where(p):
    r = c2build.relpath(p, ROOT)
    return p if r.startswith("..") else r


class _Mute:
    """stdout that a worker thread can switch off for itself (as realize.py's)."""

    def __init__(self, real):
        import threading
        self.real, self.tl = real, threading.local()

    def write(self, text):
        return len(text) if getattr(self.tl, "on", False) else self.real.write(text)

    def __getattr__(self, name):
        return getattr(self.real, name)


def _line_diffs(cmp_, line):
    """The pad differences of a comparison whose head is at source `line`: their verdict words (OFFSET, FLAG, SIZE)."""
    if not cmp_:
        return []
    out = []
    for r, t in cmp_[0]:
        if r is not None and r["line"] == line:
            m = re.search(r"\n\s*(OFFSET|FLAG|SIZE)", t)
            out.append("%s %s" % (r["name"], m.group(1) if m else "?"))
    return out


def _line_pads(rows, line):
    return ",".join("%s:%d" % (r["name"], r["pad"]) for r in rows if r["line"] == line and r["back"] and r["pad"])


def _bdiff(d, a, fname):
    if not a.orig:
        return None
    import tsweep
    stem = [x for x in os.listdir(d) if x.endswith(".asm")]
    if not stem:
        return None
    try:
        return tsweep.bdiff(tsweep.listing_instrs(os.path.join(d, stem[0]), a.asm_func or fname),
                            tsweep.orig_instrs(a.orig))
    except Exception:
        return None


def main(argv):
    ap = argparse.ArgumentParser(prog="c2trace.py loopheads", usage=__doc__.replace("%", "%%"))
    ap.add_argument("--func", help="the function (default: every function with a loop event)")
    ap.add_argument("--orig", help="the original's instructions (VA mnemonic operands), as c2force --asm-vs")
    ap.add_argument("--asm-vs", dest="orig", help=argparse.SUPPRESS)
    ap.add_argument("--asm-func", help="the function of our listing compared with --orig (default: --func's)")
    ap.add_argument("--keep")
    ap.add_argument("--all", action="store_true", help="every label, not only loop heads and flagged ones")
    ap.add_argument("--search", action="store_true")
    ap.add_argument("--line", type=int)
    ap.add_argument("--label")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("src")
    argv, cl = c2trace.split_cl(argv)
    a = ap.parse_args(argv)
    if a.search:
        return cmd_search(a, cl)
    import tempfile
    keep = c2trace.keep_path(a.keep) if a.keep else tempfile.mkdtemp(prefix="loopheads_")
    try:
        res, rc, out = analyse_all(a.src, a.func, cl, keep, a.orig, a.asm_func)
    finally:
        if not a.keep:
            shutil.rmtree(keep, ignore_errors=True)
    if not res:
        sys.stdout.write(out)
        sys.exit("loopheads: compile failed (cl rc %d)" % rc if rc else "loopheads: no function %r traced" % a.func)
    for fname, rows, L, cmp_ in res:
        report(a, fname, rows, cmp_)
    return rc


def report(a, fname, rows, cmp_):
    print("== %s  (c2 %s; a label is padded only with the loop-head flag: docs/c2/layout.md 6a)" % (
        fname, c2build.name()))
    for r in rows:
        show_row(r, a.all)
    lost = [r for r in rows if r["back"] and not r["flag"]]
    if lost:
        print("  back-edge targets without the flag: %s (never padded)" % ", ".join(r["name"] for r in lost))
    bad = [r for r in rows if r["aw"] is not None and r["aw"].get("pad") is not None and
           bool(r["aw"]["pad"]) != bool(r["pad"])]
    for r in bad:
        print("  note: %s: AlignmentWins said %d but the listing has pad %d" % (r["name"], r["aw"]["pad"], r["pad"]))
    if cmp_ is not None:
        diffs, other, note = cmp_
        print("== against %s: %d pad difference(s), %d other differing stretch(es)" % (
            os.path.basename(a.orig), len(diffs), other))
        if note:
            print("  note: " + note)
        for r, t in diffs:
            print("  " + t)
            if r is not None and r["hist"]:
                print("      our %s: %s" % (r["name"], "; ".join(x.strip() for x in r["hist"])))
        if diffs:
            print("  next: c2trace.py loopheads %s --func %s --orig %s --search" % (a.src, a.func, a.orig))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
