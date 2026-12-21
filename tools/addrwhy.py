#!/usr/bin/env python3
"""Which c2 decision fixes the base and the index of each two-register address: cl 17.00 x64, the x86 builds (13.00.9466,
13.10, 14.00, 15.00) and the Xbox 360 builds (14.00.6251, 15.00.8153).  Doc: docs/c2/symkeys.md section 14
(`[rcx+rax*8]` against `[rax+rcx*8]`, `[rdx+rbx+0x10]` against `[rbx+rdx+0x10]`, `lwzx r3, r11, r10` against
`lwzx r3, r10, r11`).

usage: addrwhy.py SRC --func F [--asm-vs ORIG.s] [--at +OFF[,+OFF..]] [--no-sorts] [--keep DIR] [--json FILE]
                  [--c2 BUILD] [-- <cl args>]
       addrwhy.py SRC --func F [--image GAME.pe --va VA [--size N] | --asm-vs ORIG] [--regs] ... --c2 6251|xbox360

An address `[A + B*s + d]` in the code has two decisions behind it, and they are different ones for a scaled and an
unscaled index:

  scaled (s = 2, 4, 8)   codegen puts the scaled value in the index, always. Which *registers* the two values get is
                         the allocator's.  x64 (NColor, docs/c2/ncolor.md): both are usually local temporaries of one
                         block (the loaded base and the zero-extended index, `mov rcx,[r15]; movzx eax,r12w; mov
                         rbp,[rcx+rax*8]`), whose priority is nTuples - (last - first): the one with the shorter range
                         is processed first and takes the first free register of rax rcx rdx r8 ..  A base loaded as
                         part of the address is materialised (OPLOAD) right before its consumer, after the index's
                         convert, so it has the shorter range and gets rax unless its value is used again later.
                         x86: a short-lived temporary is a RegAssign pick (eax, ecx, edx by the rotation cursor, in IL
                         order: `scratch FUNC tN REG`), a longer-lived value a Color web (`reg FUNC VAR REG`).
  unscaled (s = 1)       the add folded into the address is OptLeftWeightTree's commutative sort (pass 2): the operand
                         sorted first is the base.  The weight is SU << 24 | count << 16 | hash; for two value-numbering
                         temporaries ($oN) the hash is 64 * key mod 65536, so the order follows the keys (creation
                         order: the optimiser's walk, then the assignment tail, then later passes such as the loop
                         phase's induction values) and flips at each multiple of 1024 keys.  An OPADD with a load
                         operand (`p + *q`) is placed by codegen on x64 (the load is the index of a 4- or 8-byte `mov`).
  PowerPC (Xbox 360)     indexed loads and stores (lwzx, stbx, lfsx, lvx128 ..: EA = (rA|0) + rB) have no scale: rA is
                         the first operand of the folded add's pass-2 sort, also for `p[i]` (the scaled offset `i*4` is
                         a subtree, SU1, and sorts before a leaf pointer); a 3-operand chain `j + k + p` is coded as
                         (1st + 2nd) + 3rd; rA = 0 is an address of one register (codegen).  No c2force on these builds:
                         the levers are `symkeys.py levers --site` lines; `--regs` adds the regs rows of each value.

For every two-register address in our code (or the ones --at names) the report gives the decision, the values and
what they were (NColor / Color / RegAssign rows; sort rows: the ordinal K that `c2force swap F K` takes, the
operands' keys and how they were made), the c2force lines that would force the other choice (x64 and x86), and the
source levers.  With --asm-vs (Xbox: also --image / --va) the original's instruction at the same place is shown and
the verdict says whether the base / index registers agree (same), are exchanged (swap) or differ otherwise.
DIR/ours.s is our listing in ORIG.s form (Xbox: `OFFSET WORD text` rows, which --asm-vs reads back).

Traced compiles: x64 NColor's export (ncolsim.NRun) and the symkeys / opsites bundle (`symkeys.py sites --asm-vs`)
when an unscaled address is present; x86 one compile with RegAssign's and Color's events and the final IL (c2scratch's
hooks), the sites bundle, and `regs --export` when a Color web is involved; Xbox one opsites bundle (the sort
pointers, the IL at dop2_Codegen, after lowering and at EncEmitFunc), plus `regs --export` with --regs.
"""
import argparse, difflib, json, os, re, struct, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import c2build   # noqa: E402  (--c2 is taken out of argv here)
import c2trace   # noqa: E402

REG64 = {}
for _i, _n in enumerate("rax rcx rdx rbx rsp rbp rsi rdi".split()):
    REG64[_n] = _n
    REG64["e" + _n[1:]] = _n
for _k in range(8, 16):
    for _s in ("", "d", "w", "b"):
        REG64["r%d%s" % (_k, _s)] = "r%d" % _k
INT_ORDER = ["rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "rbx", "rdi", "rsi", "rbp", "r14", "r15", "r12", "r13"]

# an IL memory leaf with two symbols: [A:ty+B:ty*S+D] (the NColor-entry IL; `@8` alignment notes allowed)
IL_ADDR = re.compile(r"\[([\w$.]+):[0-9a-f]+\+([\w$.]+):[0-9a-f]+\*(\d+)\+(-?\w+)\]")
# a capstone memory operand with base and index: [rcx + rax*8 + 0x10], [rdi + rdx + 0x10]
ASM_ADDR = re.compile(r"\[(\w+) \+ (\w+)(?:\*(\d+))? ?(?:([+-]) (0x[0-9a-f]+|\d+))?\]")


def asm_addr(ops):
    """(base, index, scale, disp) of a two-register memory operand in capstone syntax, or None."""
    m = ASM_ADDR.search(ops or "")
    if not m or m.group(1) in ("rip",) or m.group(2) not in REG64 and not m.group(2).startswith("r"):
        return None
    d = int(m.group(5), 0) if m.group(5) else 0
    return (REG64.get(m.group(1), m.group(1)), REG64.get(m.group(2), m.group(2)), int(m.group(3) or 1),
            -d if m.group(4) == "-" else d)


def il_disp(t):
    try:
        return int(t, 0) if not t.isdigit() else int(t)
    except ValueError:
        return None


def read_orig(path):
    """[(va, mnemonic, ops)] of an ORIG.s listing (`VA mnemonic operands`, capstone style)."""
    out = []
    for ln in open(path, errors="replace"):
        p = ln.strip().split(None, 2)
        if len(p) >= 2 and re.fullmatch(r"\+?(0x)?[0-9a-fA-F]+", p[0]):
            out.append((int(p[0].lstrip("+"), 16), p[1].lower(), p[2].strip() if len(p) > 2 else ""))
    return out


def shape(mn, ops):
    """An allocation-blind token: the mnemonic and the operands with registers masked."""
    s = re.sub(r"\b(r[0-9]+[dwb]?|[re]?[abcd]x|[re]?[sd]il?|[re]?[sb]pl?|[abcd][lh]|xmm\d+)\b", "R", ops or "")
    s = re.sub(r"0x[0-9a-f]+", "N", s)
    return mn + " " + s


def align(ours, orig):
    """{our index: orig index} over allocation-blind tokens (difflib, equal runs only)."""
    a = [shape(m, o) for m, o in ours]
    b = [shape(m, o) for _v, m, o in orig]
    out = {}
    for op, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if op == "equal":
            for x, y in zip(range(i1, i2), range(j1, j2)):
                out[x] = y
    return out


def cand_info(ncolsim, f, name):
    c = ncolsim._cand(f, name)
    if c is None:
        return None
    st = f.get("state") or {}
    blk = st.get("blk") or []
    local = None
    if blk and c.get("first") is not None and c.get("last") is not None and c["last"] < len(blk):
        local = blk[c["first"]] == blk[c["last"]]
    order = [x["name"] for x in f["cands"]]
    regs = [ncolsim.ALIAS.get(r["reg"], r["reg"]) for r in c.get("regions") or []]
    return dict(name=name, prio=ncolsim.traced_prio(f, name), first=c.get("first"), last=c.get("last"),
                ranges=c.get("ranges"), local=local, regs=regs, pos=order.index(c["name"]), index=c.get("index"),
                ntup=st.get("ntup"))


def fmt_cand(ci, role):
    if ci is None:
        return "%s: no NColor candidate (a variable in memory, or a register copy)" % role
    kind = "local" if ci["local"] else "global" if ci["local"] is not None else "?"
    extra = ""
    if ci["local"] and ci["ntup"] is not None and ci["first"] is not None:
        extra = " = nTuples %d - length %d" % (ci["ntup"], ci["last"] - ci["first"])
    return "%-5s %-10s %s, tuples %#x..%#x, priority %s%s, processed #%d (lifetime index %s) -> %s" % (
        role, ci["name"], kind, ci["first"], ci["last"], ci["prio"], extra, ci["pos"], ci["index"],
        "/".join(ci["regs"]) or "-")


def sort_rows(src, func, cl, orig_path, keep):
    """{listing offset: (K, status, text lines)} from `symkeys.py sites --asm-vs` (opsites)."""
    cmd = [sys.executable, os.path.join(HERE, "symkeys.py"), "sites", src, "--func", func, "--asm-vs", orig_path,
           "--c2", c2build.name()]
    if keep:
        cmd += ["--asm-save", os.path.join(keep, "sites_bundle.json")]
    cmd += ["--"] + list(cl)
    p = subprocess.run(cmd, capture_output=True, text=True)
    rows, cur = {}, None
    for ln in p.stdout.splitlines():
        m = re.match(r"K\s+(\d+|\?) line\s+(-?\d+) (\w+)\s+(\S+)\s+ours: (.*?)(?:   want: (.*))?$", ln)
        if m:
            cur = dict(K=m.group(1), line=int(m.group(2)), op=m.group(3), status=m.group(4), ops=m.group(5),
                       want=m.group(6), why="", off=None, orig=None)
            continue
        if cur is None:
            continue
        m = re.match(r"\s+ours \+0x([0-9a-f]+) (.*)", ln)
        if m:
            cur["off"] = int(m.group(1), 16)
            rows.setdefault(cur["off"], []).append(cur)
            continue
        m = re.match(r"\s+orig (\S+) (.*)", ln)
        if m:
            cur["orig"] = m.group(2)
            continue
        m = re.match(r"\s+\((.*)\)$", ln)
        if m:
            cur["why"] = m.group(1)
            m2 = re.search(r"folded into the (?:scaled )?address `([^`]*)`", cur["why"])
            if m2:
                cur.setdefault("addr", m2.group(1))
    if p.returncode and not rows:
        sys.stderr.write("addrwhy: symkeys sites failed:\n" + (p.stderr or p.stdout)[-2000:] + "\n")
    return rows


def key_notes(ops):
    """`$o194 (key 224)` -> per operand its hash as OptHashNode makes it for a temporary (64*key mod 65536)."""
    out = []
    for name, key in re.findall(r"(\$o\d+|t\d+) \(key (\d+)\)", ops or ""):
        k = int(key)
        out.append("%s key %d hash %04x%s" % (name, k, (64 * k) & 0xffff,
                                              " (wrapped: key >= 1024)" if k >= 1024 else ""))
    return out


def main(argv):
    if c2build.get("arch") == "x64":
        return main64(argv)
    if c2build.get("sched_xenon"):
        return main_ppc(argv)
    return main86(argv)


def main64(argv):
    ap = argparse.ArgumentParser(prog="addrwhy.py", usage=__doc__)
    ap.add_argument("src")
    ap.add_argument("--func", required=True)
    ap.add_argument("--asm-vs", help="the original's listing (VA mnemonic operands, capstone style)")
    ap.add_argument("--at", help="only these listing offsets (comma-separated, +0x.. as the report prints them)")
    ap.add_argument("--no-sorts", action="store_true", help="skip the sort compile (unscaled addresses unexplained)")
    ap.add_argument("--keep")
    ap.add_argument("--json")
    argv, cl = c2trace.split_cl(argv)
    a = ap.parse_args(argv)
    import ncolsim
    keep = a.keep or tempfile.mkdtemp(prefix="addrwhy")
    os.makedirs(keep, exist_ok=True)
    src = os.path.abspath(a.src)
    r = ncolsim.NRun(src, a.func, cl or ["/O2"], keep)
    f = r.f
    dec = getattr(r.instrs, "decoded", None)
    offs = getattr(r.instrs, "addrs", None)
    if not dec or not offs:
        sys.exit("addrwhy: no decoded listing of %s" % a.func)
    ours = [(d[0], d[1]) for d in dec]
    ours_s = os.path.join(keep, "ours.s")   # our listing in ORIG.s form (VA mnemonic operands), for --asm-vs edits
    with open(ours_s, "w") as fh:
        for (mn, ops), o in zip(ours, offs):
            fh.write("%x %s %s\n" % (0x140001000 + o, mn, ops))
    orig = read_orig(a.asm_vs) if a.asm_vs else None
    al = align(ours, orig) if orig else {}
    want_at = {int(x.strip().lstrip("+"), 16) for x in a.at.split(",")} if a.at else None

    # IL addresses at NColor's entry: (base symbol, index symbol, scale, disp, IL text)
    il_addrs = []
    for ln in f.get("il_fn") or []:
        if not ln.startswith("I "):
            continue
        body = ln.split("|", 1)[-1]
        for m in IL_ADDR.finditer(body):
            il_addrs.append((m.group(1), m.group(2), int(m.group(3)), il_disp(m.group(4)), ln))
    regof = {}
    for c in f["cands"]:
        rs = [ncolsim.ALIAS.get(x["reg"], x["reg"]) for x in c.get("regions") or []]
        if len(set(rs)) == 1:
            regof[c["name"]] = rs[0]
            regof.setdefault(ncolsim.short(c["name"]), rs[0])

    sites = []
    for k, (mn, ops) in enumerate(ours):
        ad = asm_addr(ops)
        if ad is None or (want_at is not None and offs[k] not in want_at):
            continue
        b, i, s, d = ad
        if b == i:          # `lea r, [x + x*2]`: a multiply, no base / index choice
            continue
        il = [x for x in il_addrs if x[2] == s and regof.get(x[0]) == b and regof.get(x[1]) == i and
              (x[3] is None or x[3] == d)]
        if not il:          # a value in several regions, or renamed: the only IL address of that scale and disp
            il = [x for x in il_addrs if x[2] == s and x[3] == d]
            if len({(x[0], x[1]) for x in il}) != 1:
                il = []
        names = sorted({(x[0], x[1]) for x in il})
        site = dict(off=offs[k], text="%s %s" % (mn, ops), base=b, index=i, scale=s, disp=d,
                    il=[x[4] for x in il][:2], vals=names[0] if len(names) == 1 else None)
        if orig and k in al:
            va, omn, oops = orig[al[k]]
            site["orig"] = "%x %s %s" % (va, omn, oops)
            oad = asm_addr(oops)
            if oad is None:
                site["verdict"] = "the original has no two-register address here"
            elif (oad[0], oad[1]) == (b, i):
                site["verdict"] = "same"
            elif (oad[0], oad[1]) == (i, b):
                site["verdict"] = "swap"
            else:
                site["verdict"] = "other registers (base %s index %s)" % (oad[0], oad[1])
        elif orig:
            site["verdict"] = "unpaired (no instruction of the original aligned with it)"
        sites.append(site)

    need_sorts = any(s_["scale"] == 1 for s_ in sites) and not a.no_sorts
    srows = {}
    if need_sorts:
        op = a.asm_vs
        if not op:       # our own code as the reference: every site `same`, the K and keys still read
            op = ours_s
        srows = sort_rows(src, a.func, cl or ["/O2"], op, keep)

    out = sys.stdout.write
    out("#### %s: two-register addresses, and the decision behind base and index (cl 17.00 x64)\n" % f["func"])
    out("# nTuples %s; register order for a local: %s\n" % ((f.get("state") or {}).get("ntup"), " ".join(INT_ORDER[:7])))
    for s_ in sites:
        out("\n+0x%x  %s\n" % (s_["off"], s_["text"]))
        if s_.get("orig"):
            out("        orig  %s   [%s]\n" % (s_["orig"], s_.get("verdict")))
        elif s_.get("verdict"):
            out("        orig  %s\n" % s_["verdict"])
        if s_["scale"] > 1:
            s_["decision"] = "ncolor"
            out("  decision: NColor (the scale fixes the roles: codegen puts the scaled value in the index)\n")
            if not s_["vals"]:
                out("  the IL at NColor's entry has no single address with these registers (%d found)\n" % len(s_["il"]))
                continue
            bn, ixn = s_["vals"]
            out("  IL: %s\n" % s_["il"][0].split("|", 1)[-1].strip())
            cb, ci = cand_info(ncolsim, f, bn), cand_info(ncolsim, f, ixn)
            out("  %s\n  %s\n" % (fmt_cand(cb, "base"), fmt_cand(ci, "index")))
            s_["cands"] = dict(base=cb, index=ci)
            if cb and ci:
                first, second = (cb, ci) if cb["pos"] < ci["pos"] else (ci, cb)
                why = ""
                if cb["local"] and ci["local"]:
                    why = (" (both local: the shorter range, %s, has the higher priority; ties go to the lower "
                           "lifetime index)" % first["name"])
                out("  %s is processed before %s%s\n" % (first["name"], second["name"], why))
                for ln in ncolsim.explain(f, bn, s_["index"]):
                    out("    why %s\n" % ln)
                out("  to exchange the registers: base %s -> %s, index %s -> %s\n" % (bn, s_["index"], ixn, s_["base"]))
                out("    c2force (oracle, not a match): `reg %s %s %s` and `reg %s %s %s`\n" % (
                    f["func"], ncolsim.short(bn), s_["index"], f["func"], ncolsim.short(ixn), s_["base"]))
                if cb["local"] and ci["local"]:
                    out("    source: the base's range must outlast the index's: a value of the base pointer used again "
                        "after the load (a later read of the same local, or an equal-arms `if ((__int64)p & 1) S; "
                        "else S;` around the next statement, merged after allocation), or the base computed into a "
                        "named local before the index is converted (it is then not re-materialised at the address); "
                        "an index used again later works the other way (docs/c2/symkeys.md 14.1)\n")
                else:
                    out("    source: ncolsim why / realize --from-ncol --want-regs %s=%s,%s=%s (global candidates: "
                        "appearances per block, lifetime index)\n" % (ncolsim.short(bn), s_["index"],
                                                                     ncolsim.short(ixn), s_["base"]))
            continue
        s_["decision"] = "sort"
        rows = srows.get(s_["off"], [])
        if not rows:
            # an address the sort report names only in its `why` (n-ary rows not paired, or not read)
            rows = [x for xs in srows.values() for x in xs if x.get("addr") and s_["base"] in x.get("addr", "")]
        out("  decision: OptLeftWeightTree's sort of the folded OPADD (pass 2): the operand sorted first is the base\n")
        if not rows:
            out("  no sort read for this instruction%s\n" % ("" if need_sorts else " (--no-sorts)"))
            continue
        for x in rows:
            s_.setdefault("sorts", []).append(x)
            out("  K %s line %s %s %s: %s%s\n" % (x["K"], x["line"], x["op"], x["status"], x["ops"],
                                                  ("   want: " + x["want"]) if x.get("want") else ""))
            for kn in key_notes(x["ops"]):
                out("    %s\n" % kn)
            if x["why"]:
                out("    (%s)\n" % x["why"])
            if x["status"] == "memory":
                out("    a load operand: codegen places it (the index of a 4- or 8-byte mov) whatever the sort; "
                    "the lever is whether the load is a separate value (symkeys.md 13, item 2)\n")
                continue
            if x["K"] != "?":
                out("    c2force (oracle, not a match): `swap %s %s`\n" % (f["func"], x["K"]))
            if x.get("want"):
                ns = [n.split(" (")[0] for n in x["want"].split(", ")]
                if len(ns) >= 2:
                    out("    source: symkeys.py levers SRC --func F --site '%d:%s>%s' --classes frame,tmp,glob,hash "
                        "(two value-numbering temps: the later-made one hashes higher until its key passes a "
                        "multiple of 1024; symkeys.md 14.2)\n" % (x["line"], ns[0], ns[1]))
    if a.json:
        json.dump(dict(func=f["func"], sites=sites), open(a.json, "w"), indent=1, default=str)
    return 0


# ---------------------------------------------------------------------------------------------- x86 (Color, RegAssign)

X86REGS = "eax ecx edx ebx esp ebp esi edi".split()
# a final-IL memory leaf with two registers: [edi=t138:1004+eax=t142:1004*1+0]
IL86_ADDR = re.compile(r"\[(\w+)=([\w$.]+):[0-9a-f]+\+(\w+)=([\w$.]+):[0-9a-f]+\*(\d+)\+(-?\w+)\]")


def asm_addr86(ops):
    """(base, index, scale, disp) of a two-register x86 memory operand in capstone syntax, or None."""
    m = ASM_ADDR.search(ops or "")
    if not m or m.group(1) not in X86REGS or m.group(2) not in X86REGS:
        return None
    d = int(m.group(5), 0) if m.group(5) else 0
    return m.group(1), m.group(2), int(m.group(3) or 1), -d if m.group(4) == "-" else d


def verdict(ad, oad):
    if oad is None:
        return "the original has no two-register address here"
    if (oad[0], oad[1]) == (ad[0], ad[1]):
        return "same"
    if (oad[0], oad[1]) == (ad[1], ad[0]):
        return "swap"
    return "other registers (base %s index %s)" % (oad[0], oad[1])


def regs_pops(src, func, cl, keep):
    """{regs name: [pop rows]} from `c2trace.py regs --export` (one more traced compile), and the snapshot's path."""
    snap = os.path.join(keep, "regs_snap.json")
    cmd = [sys.executable, os.path.join(HERE, "c2trace.py"), "regs", src, "--func", func, "--export", snap,
           "--c2", c2build.name(), "--"] + list(cl)
    p = subprocess.run(cmd, capture_output=True, text=True)
    if not os.path.exists(snap):
        sys.stderr.write("addrwhy: regs --export failed:\n" + (p.stderr or p.stdout)[-1500:] + "\n")
        return {}, None
    out = {}
    for r in json.load(open(snap)).get("pops") or []:
        out.setdefault(r["name"], []).append(r)
    return out, snap


def main86(argv):
    ap = argparse.ArgumentParser(prog="addrwhy.py", usage=__doc__)
    ap.add_argument("src")
    ap.add_argument("--func", required=True)
    ap.add_argument("--asm-vs")
    ap.add_argument("--at")
    ap.add_argument("--no-sorts", action="store_true")
    ap.add_argument("--keep")
    ap.add_argument("--json")
    argv, cl = c2trace.split_cl(argv)
    a = ap.parse_args(argv)
    if "ncol" in (c2build.get("hooks") or {}):
        sys.exit("addrwhy: %s allocates with NColor (cl 17.00 x86): not ported" % c2build.name())
    import c2scratch, regmap, tsweep
    cl = cl or ["/O2"]
    keep = a.keep or tempfile.mkdtemp(prefix="addrwhy")
    os.makedirs(keep, exist_ok=True)
    src = os.path.abspath(a.src)
    # one traced compile: RegAssign's picks (scratch --export's events), Color's allocations, the final IL
    hooks = c2scratch.HOOKS_X
    oh = c2scratch.origin_hooks()
    _img, _hk, rc, out, log = c2trace.run_trace(src, hooks + c2scratch._color_hooks() + [h for _, h in oh], cl,
                                                keep=keep)
    if rc:
        sys.stdout.write(out)
    segs, final = c2scratch.parse_segments(log, a.func, cbase=len(hooks), obase=len(hooks) + len(c2scratch._color_hooks()),
                                           oroles=[r for r, _ in oh])
    segs = [x for x in segs if x["picks"]] or segs[:1]
    if not final:
        sys.exit("addrwhy: no final IL of %s (is --func right?)" % a.func)
    seg = max(segs, key=lambda x: len(x["picks"])) if segs else {"picks": [], "color": {}}
    for x in segs:
        c2scratch.annotate(x)
    pos = c2scratch.offsets(final)
    picked = {"t%d" % p_["tmp"] for x in segs for p_ in x["picks"] if p_["tmp"] is not None}
    named = picked | {m.group(1) for x in segs for p_ in x["picks"] for m in [re.match(r"\s*(t\d+):", c2scratch._instr(p_)[2])] if m}
    rcalls = c2scratch.riscify_calls(seg, pos, final) if segs else []
    origs = c2scratch.origins(seg, final, named, rcalls) if segs else []
    sx = os.path.join(keep, "scratch_snap.json")
    if segs:
        c2scratch.export(sx, a.func, segs, pos, rcalls, origs)
    asm = os.path.join(keep, os.path.splitext(os.path.basename(src))[0] + ".asm")
    lst = tsweep.listing_cs_offsets(asm, a.func)
    offs = sorted(lst)
    ours = [(lst[o].split()[0], lst[o].split(None, 1)[1] if " " in lst[o] else "") for o in offs]
    ours_s = os.path.join(keep, "ours.s")
    with open(ours_s, "w") as fh:
        for (mn, ops), o in zip(ours, offs):
            fh.write("%x %s %s\n" % (0x401000 + o, mn, ops))
    fname = None
    m = re.search(r"^(\S+)\s+PROC\b", open(asm, errors="replace").read()[c2trace.listing_proc(
        open(asm, errors="replace").read(), a.func)[0]:], re.M)
    fname = m.group(1) if m else a.func
    orig = read_orig(a.asm_vs) if a.asm_vs else None
    al = align(ours, orig) if orig else {}
    want_at = {int(x.strip().lstrip("+"), 16) for x in a.at.split(",")} if a.at else None

    il_at = {}          # listing offset -> final IL line
    off = 0
    for l in final:
        if l.startswith("I "):
            il_at.setdefault(off, l)
            off += int(l.split()[4])
    picks = {}
    for p_ in seg["picks"]:
        nm = "t%d" % p_["tmp"] if p_["tmp"] is not None else None
        d = re.match(r"\s*(t\d+):", c2scratch._instr(p_)[2])
        for k_ in {nm, d.group(1) if d else None} - {None}:
            picks.setdefault(k_, p_)
    color = seg.get("color") or {}
    origin = {t: ph for t, _r, _o, ph, _i in origs}

    sites = []
    for k, (mn, ops) in enumerate(ours):
        ad = asm_addr86(ops)
        if ad is None or ad[0] == ad[1] or (want_at is not None and offs[k] not in want_at):
            continue
        l = il_at.get(offs[k], "")
        mm = [x for x in IL86_ADDR.finditer(l.split("|", 1)[-1]) if int(x.group(5)) == ad[2]]
        site = dict(off=offs[k], text="%s %s" % (mn, ops), base=ad[0], index=ad[1], scale=ad[2], disp=ad[3],
                    il=l.split("|", 1)[-1].split(";")[0].strip() if l else None,
                    vals=(mm[0].group(2), mm[0].group(4)) if len(mm) == 1 else None)
        if orig and k in al:
            va, omn, oops = orig[al[k]]
            site["orig"] = "%x %s %s" % (va, omn, oops)
            site["verdict"] = verdict(ad, asm_addr86(oops))
        elif orig:
            site["verdict"] = "unpaired (no instruction of the original aligned with it)"
        sites.append(site)

    def who(name):
        """(kind, text, regs name) of where the value `name` (a final-IL operand) got its register."""
        rn = regmap.regs_name(name)
        if name in picks:
            p_ = picks[name]
            return ("pick", "RegAssign pick #%d of t%s (cursor %s, %s%s)%s" % (
                p_["n"], p_["tmp"], p_["cur"], p_.get("how") or c2scratch._how(p_),
                ", preference %s" % p_["pref"] if p_["pref"] else "",
                (": " + p_["why"]) if p_.get("why") else ""), "t%s" % p_["tmp"])
        if rn in color or name in color:
            return "color", "Color web %s" % rn, rn
        if name in origin:
            return "other", origin[name], rn
        return "other", "a variable in memory or a fixed register (no pick, no Color pop)", rn

    need_color = any(s_.get("vals") and any(who(v)[0] == "color" for v in s_["vals"]) for s_ in sites)
    pops, snap = regs_pops(src, a.func, cl, keep) if need_color else ({}, None)
    need_sorts = any(s_["scale"] == 1 for s_ in sites) and not a.no_sorts
    srows = sort_rows(src, a.func, cl, a.asm_vs or ours_s, keep) if need_sorts else {}

    w = sys.stdout.write
    w("#### %s: two-register addresses, and the decision behind base and index (cl %s x86)\n" % (fname, c2build.name()))
    w("# scaled index: codegen puts the scaled value in the index; the registers are RegAssign's (a short-lived temp) "
      "or Color's (a web). Unscaled: the sort of the folded OPADD, first operand = base (symkeys.md 14.3)\n")
    for s_ in sites:
        w("\n+0x%x  %s\n" % (s_["off"], s_["text"]))
        if s_.get("orig"):
            w("        orig  %s   [%s]\n" % (s_["orig"], s_.get("verdict")))
        elif s_.get("verdict"):
            w("        orig  %s\n" % s_["verdict"])
        if s_["il"]:
            w("  IL: %s\n" % s_["il"])
        roles = []
        if s_["vals"]:
            for role, v, r in (("base", s_["vals"][0], s_["base"]), ("index", s_["vals"][1], s_["index"])):
                kind, txt, rn = who(v)
                roles.append((role, v, r, kind, rn))
                extra = ""
                if kind == "color" and pops.get(rn):
                    extra = "; " + ", ".join("pop %d prio %d -> %s" % (x["pop"], x["prio"], x.get("reg") or "-")
                                             for x in pops[rn][:3])
                w("  %-5s %-8s %-4s %s%s\n" % (role, v, r, txt, extra))
        if s_["scale"] > 1:
            s_["decision"] = "registers"
            w("  decision: codegen puts the scaled value in the index (the sort of the add does not reach it); which "
              "registers the two values get is RegAssign's / Color's\n")
            if len(roles) == 2:
                (r1, v1, g1, k1, n1), (r2, v2, g2, k2, n2) = roles
                lines, lev = [], []
                for (v, kind, rn, to) in ((v1, k1, n1, g2), (v2, k2, n2, g1)):
                    if kind == "pick":
                        lines.append("scratch %s %s %s" % (fname, rn, to))
                        lev.append("want:%s=%s" % (rn, to))
                    elif kind == "color":
                        lines.append("reg %s %s %s" % (fname, rn, to))
                    else:
                        lines.append("# %s: no directive (%s)" % (v, "not a pick or a Color web"))
                w("  to exchange the registers: base %s -> %s, index %s -> %s\n" % (v1, g2, v2, g1))
                w("    c2force (oracle, not a match): %s\n" % "; ".join("`%s`" % x for x in lines))
                if any(k == "pick" for k in (k1, k2)):
                    w("    (later rotation picks move with them: the cursor follows the picks)\n")
                    w("    source: rasim scratch %s %s (the edits that give the picks: an extra / removed temp "
                      "before them moves the rotation; regalloc.md 6.6)\n" % (sx, " ".join(lev)))
                cs = [(n, to) for (v, k, n, to) in ((v1, k1, n1, g2), (v2, k2, n2, g1)) if k == "color"]
                if cs:
                    w("    source: rasim need %s %s (Color: the edits that give both registers)\n" % (
                        snap or "SNAP", " ".join("reg:%s=%s" % x for x in cs)))
            continue
        s_["decision"] = "sort"
        rows = srows.get(s_["off"], [])
        w("  decision: OptLeftWeightTree's sort of the folded OPADD (pass 2): the operand sorted first is the base\n")
        if not rows:
            w("  no sort read for this instruction%s (symkeys.py sites SRC --func F --asm-vs ORIG.s lists the "
              "line's sorts)\n" % ("" if need_sorts else " (--no-sorts)"))
            continue
        for x in rows:
            s_.setdefault("sorts", []).append(x)
            w("  K %s line %s %s %s: %s%s\n" % (x["K"], x["line"], x["op"], x["status"], x["ops"],
                                                ("   want: " + x["want"]) if x.get("want") else ""))
            for kn in key_notes(x["ops"]):
                w("    %s\n" % kn)
            if x["why"]:
                w("    (%s)\n" % x["why"])
            if x["K"] != "?":
                w("    c2force (oracle, not a match): `swap %s %s`\n" % (fname, x["K"]))
            if x.get("want"):
                ns = [n.split(" (")[0] for n in x["want"].split(", ")]
                if len(ns) >= 2:
                    w("    source: symkeys.py levers SRC --func F --site '%d:%s>%s' --classes frame,tmp,glob,hash\n"
                      % (x["line"], ns[0], ns[1]))
    if a.json:
        json.dump(dict(func=fname, sites=sites), open(a.json, "w"), indent=1, default=str)
    return 0


# ---------------------------------------------------------------------------------------------- Xbox 360 (PowerPC)

PPC_GPR = re.compile(r"^r(\d+)$")
# a final-IL X-form memory leaf: [r11=t192:1004+r6=s:1004*1+0], [r0:1004+r9=t142:1004*1+0], [t141+r0:..+r9=t142..]
ILP_ADDR = re.compile(r"\[(?:[\w$.]+\+)?(?:(r\d+)=)?([\w$.]+):[0-9a-f]+\+(?:(r\d+)=)?([\w$.]+):[0-9a-f]+\*1\+0\]")
ILP_RAW = re.compile(r"\[(?:[\w$.]+\+)?([\w$.]+):[0-9a-f]+\+([\w$.]+):[0-9a-f]+\*1\+0\]")


def ppc_xform(text):
    """(rA, rB) of an indexed load / store / cache op (`lwzx r28, r11, r10`, `lvx128 vr13, r4, r7`, `dcbt r3, r4`) in
    its listing text, rA '0' for the zero form; None for any other instruction."""
    p = text.split(None, 1)
    if len(p) < 2:
        return None
    mn, ops = p[0].lower(), [x.strip() for x in p[1].split(",")]
    if not re.match(r"(l|st|dcb|icb)", mn) or mn in ("li", "lis", "lmw", "stmw") or "(" in p[1] or len(ops) < 2:
        return None
    ra, rb = ops[-2], ops[-1]
    if not PPC_GPR.match(rb) or not (PPC_GPR.match(ra) or ra == "0"):
        return None
    if len(ops) == 3 and PPC_GPR.match(ops[0]) is None and not re.match(r"(v|vr|f|fr)\d+$", ops[0]):
        return None
    return ("0" if ra in ("0", "r0") else ra), rb


def ppc_align(ours, orig):
    """{our index: orig index}: position for position when both have as many words, else equal runs of masked
    mnemonics (registers and numbers masked)."""
    if len(ours) == len(orig):
        return {k: k for k in range(len(ours))}

    def sh(t):
        return re.sub(r"\b(v?r|f|fr|vr)\d+\b", "R", re.sub(r"0x[0-9a-f]+|\b\d+\b", "N", t))
    out = {}
    for op, i1, i2, j1, j2 in difflib.SequenceMatcher(None, [sh(t) for t in ours], [sh(t) for t in orig],
                                                      autojunk=False).get_opcodes():
        if op == "equal":
            out.update(zip(range(i1, i2), range(j1, j2)))
    return out


def il_ops2(text):
    """The first two source operands of an IL line: [(name, is memory)] (`[t67:1004+0]:1004 t68:1004` ->
    [('t67', True), ('t68', False)])."""
    body = text.split("|", 1)[-1].split(";")[0]
    if "<-" not in body:
        return []
    out = []
    for tok in body.split("<-", 1)[1].split()[:2]:
        m = re.match(r"\[?(?:\w+=)?([\w$.]+):", tok)
        out.append((m.group(1) if m else tok, tok.startswith("[")))
    return out


def ppc_sorts(f, b, symkeys):
    """[(K, event, codegen text, [(name, mem), (name, mem)])] for the pass-2 OPADD sorts of two non-constant operands,
    A sorted first, with the source operands of the OPADD tuple the sort ordered (the IL at dop2_Codegen: `OPADD t65
    <- t64 v`): those names survive into the lowered and final IL's folded address (`[r10=t64+r3=v]`)."""
    import opsites
    ordk = symkeys.sort_ordinals(f)
    cg = {q: t for q, _m, t in opsites.il_instrs(b.get("codegen") or [])}
    sorts = [(i, e) for i, e in enumerate(f.events) if symkeys.is_sort(e)]
    out = []
    for (i, e), p in zip(sorts, b.get("ptrs") or []):
        if e[1] != 2 or e[2] != "OPADD" or opsites.nonconst(e)[:2] != [0, 1]:
            continue
        t = cg.get(p)
        if not t or t.split()[2] not in ("OPADD", "add"):
            continue
        ops = il_ops2(t)
        if len(ops) == 2:
            # an address constant (`&g`, kind 3) is materialised into a register after codegen (`lis`/`addi`, often
            # hoisted): its name in the final address is another temp, like a load's
            ops = [(n_, m_ or e[4][j]["kind"] == 3) for j, (n_, m_) in enumerate(ops)]
            out.append((ordk[i], e, t, ops, opsites.il_dst(t), p))
    return out


def ppc_names(tup, fin_line, low):
    """Name pairs (base, index) the final instruction's address has had: its own, the lowered instruction's of the same
    tuple, and through a lowered `add t <- A B` whose result is the lowered address (`[r0+t]`, folded later); and the
    tuples of those adds (an add keeps the tuple of the OPADD the sort ordered)."""
    out, tups = [], []
    lw = low.get(tup)
    line = int(lw.split()[3]) if lw and len(lw.split()) > 3 and lw.split()[3].isdigit() else None
    m = ILP_ADDR.search(fin_line.split("|", 1)[-1])
    if m:
        out.append((m.group(2), m.group(4)))
    lw = low.get(tup)
    if lw:
        m = ILP_RAW.search(lw.split("|", 1)[-1])
        if m:
            out.append((m.group(1), m.group(2)))
            if m.group(1) == "r0":
                for q, t in low.items():
                    if t.split()[2] == "add" and re.search(r"\|\s*%s:" % re.escape(m.group(2)), t):
                        ops = il_ops2(t)
                        tups.append(q)
                        if len(ops) == 2:
                            out.append((ops[0][0], ops[1][0]))
    return out, tups, line


def ppc_pair(names_tups, srt):
    """(hits, reversed, how) for an address's name pairs among the sorts: the sort whose OPADD tuple is the lowered add
    the address was folded from, exact pairs, then one operand equal in its place where the sort's other operand is a
    load (`OPADD t90 <- [t67+0] t68`, the address `[t150+t68]`)."""
    names, tups, line = names_tups
    hit = [x for x in srt if x[5] in tups]
    if len(hit) == 1:
        return hit, [], ""

    def one_line(xs):
        """Several sorts of the same operands (`t991 + [t608]` on lines 22, 29, 42): the one on the lowered access's
        source line (the codegen and lowered IL keep the line; the final IL's is the scheduler's)."""
        if len(xs) > 1 and line is not None:
            ys = [x for x in xs if x[2].split()[3] == str(line)]
            return ys if ys else xs
        return xs
    srt2 = [x for x in srt if len(x[1][4]) == 2]
    for nm in names:
        hit = one_line([x for x in srt if (x[3][0][0], x[3][1][0]) == nm])
        rev = one_line([x for x in srt if (x[3][1][0], x[3][0][0]) == nm])
        if hit or rev:
            return hit, rev, ""
    for nm in names:
        hit = one_line([x for x in srt2 if (x[3][0][1] and x[3][1][0] == nm[1]) or (x[3][1][1] and x[3][0][0] == nm[0])])
        rev = one_line([x for x in srt2 if (x[3][1][1] and x[3][0][0] == nm[1]) or (x[3][0][1] and x[3][1][0] == nm[0])])
        if len(hit) + len(rev) > 1 and line is not None:
            hl = [x for x in hit + rev if x[2].split()[3] == str(line)]
            hit, rev = [x for x in hit if x in hl], [x for x in rev if x in hl]
        if len(hit) + len(rev) == 1:
            return hit, rev, " (paired by one operand: the other is a load or an address constant)"
    # `j + k + p` sorted as one chain: codegen adds the first two (`t160 <- j k`, the tuple the sort names on 6251)
    # and the address is [t160 + p]: rA the sum of the first two sorted operands, rB the third
    for nm in names:
        hit = one_line([x for x in srt if len(x[1][4]) > 2 and x[4] == nm[0]])
        if len(hit) == 1:
            return hit, [], ""
    return [], [], ""


def main_ppc(argv):
    ap = argparse.ArgumentParser(prog="addrwhy.py", usage=__doc__)
    ap.add_argument("src")
    ap.add_argument("--func", required=True)
    ap.add_argument("--asm-vs", help="the original: a /FAsc listing of the function, or ADDRESS WORD rows")
    ap.add_argument("--image", help="the game image (x360img.py pe), with --va")
    ap.add_argument("--va", type=lambda x: int(x, 16))
    ap.add_argument("--size", type=lambda x: int(x, 0))
    ap.add_argument("--at")
    ap.add_argument("--regs", action="store_true", help="also the regs rows of every value (one more compile)")
    ap.add_argument("--keep")
    ap.add_argument("--json")
    argv, cl = c2trace.split_cl(argv)
    a = ap.parse_args(argv)
    import opsites, symkeys, x360check
    sys.path.insert(0, os.path.join(HERE, "x360"))
    import ppcalign
    cl = cl or ["/O2"]
    keep = a.keep or tempfile.mkdtemp(prefix="addrwhy")
    os.makedirs(keep, exist_ok=True)
    src = os.path.abspath(a.src)
    funcs, bundle = opsites.trace_bundle(src, cl, keep=keep, func=a.func)
    f = next((x for x in funcs if x.name and c2trace.func_match(a.func, x.name)), None)
    if f is None:
        sys.exit("addrwhy: %s not compiled" % a.func)
    b = bundle["funcs"][f.name]
    asm = os.path.join(keep, os.path.splitext(os.path.basename(src))[0] + ".asm")
    obj = os.path.splitext(asm)[0] + ".obj"
    lst = ppcalign.listing(open(asm, errors="replace").read(), f.name)
    words, _rel = ppcalign.coff(obj, f.name)
    ours = [x360check.dis_word(struct.pack(">I", w_), 4 * k) for k, w_ in enumerate(words[:len(lst)])]
    fin = [l for l in b.get("final") or [] if l.startswith("I ")]
    if len(fin) != len(ours):
        sys.stderr.write("addrwhy: %d final IL instructions for %d words: the IL is paired by mnemonic\n" % (
            len(fin), len(ours)))
    with open(os.path.join(keep, "ours.s"), "w") as fh:
        for k, (w_, t) in enumerate(zip(words, ours)):
            fh.write("%08x %08x %s\n" % (4 * k, w_, t))
    orig = None
    if a.image or a.asm_vs:
        ow, base = ppcalign.orig_words(a.asm_vs, f.name, a.image, a.va, a.size or 4 * len(ours))
        orig = [(base + 4 * k, x360check.dis_word(struct.pack(">I", w_), base + 4 * k)) for k, w_ in enumerate(ow)]
    al = ppc_align(ours, [t for _v, t in orig]) if orig else {}
    want_at = {int(x.strip().lstrip("+"), 16) for x in a.at.split(",")} if a.at else None
    srt = ppc_sorts(f, b, symkeys)
    low = {q: t for q, _m, t in opsites.il_instrs(b.get("lowered") or [])}
    pops, snap = regs_pops(src, a.func, cl, keep) if a.regs else ({}, None)

    w = sys.stdout.write
    w("#### %s: indexed (X-form) addresses, EA = (rA|0) + rB, and the decision behind rA and rB (c2 %s)\n" % (
        f.name, c2build.name()))
    w("# rA is the first operand of the add folded into the address (OptLeftWeightTree's pass-2 sort: SU, count, "
      "hash); no scale on PowerPC. rA = 0: an address of one register (symkeys.md 14.4)\n")
    sites = []
    for k, t in enumerate(ours):
        x = ppc_xform(t)
        if x is None or (want_at is not None and 4 * k not in want_at):
            continue
        il = fin[k].split("|", 1)[-1].split(";")[0].strip() if len(fin) == len(ours) else None
        m = ILP_ADDR.search(il or "")
        vals = (m.group(2), m.group(4)) if m else None
        site = dict(off=4 * k, text=t, ra=x[0], rb=x[1], il=il, vals=vals)
        if orig is not None:
            if k in al:
                ova, ot = orig[al[k]]
                ox = ppc_xform(ot)
                site["orig"] = "%08x %s" % (ova, ot)
                if ox is None:
                    site["verdict"] = "the original has no indexed address here"
                elif ox == x:
                    site["verdict"] = "same"
                elif ox == (x[1], x[0]):
                    site["verdict"] = "swap"
                elif "0" in (ox[0], x[0]) and ox[0] != x[0]:
                    site["verdict"] = "zero form on one side (rA = 0: the add is a separate instruction there)"
                else:
                    site["verdict"] = "other registers (rA %s rB %s)" % ox
            else:
                site["verdict"] = "unpaired (no word of the original aligned with it)"
        sites.append(site)
        w("\n+0x%x  %s\n" % (site["off"], t))
        if site.get("orig"):
            w("        orig  %s   [%s]\n" % (site["orig"], site["verdict"]))
        elif site.get("verdict"):
            w("        orig  %s\n" % site["verdict"])
        if il:
            w("  IL: %s\n" % il)
        if x[0] == "0":
            site["decision"] = "codegen"
            w("  decision: codegen (rA = 0: the address is one register, %s; an add with another use is kept as "
              "its own instruction and the access takes its result)\n" % (vals[1] if vals else x[1]))
            continue
        if vals and re.fullmatch(r"k-?\d+", vals[1]) and not re.fullmatch(r"k-?\d+", vals[0]):
            site["decision"] = "constant"
            w("  decision: weight: a constant (%s, kept in a register: VMX128 and X-form accesses have no displacement) "
              "sorts last, so it is rB whatever the keys\n" % vals[1])
            continue
        site["decision"] = "sort"
        w("  decision: the sort of the folded OPADD: its first operand is rA\n")
        if vals and pops:
            for role, v, r in (("rA", vals[0], x[0]), ("rB", vals[1], x[1])):
                rows = pops.get(v) or []
                w("  %-3s %-8s %-4s %s\n" % (role, v, r, ", ".join("Color pop %d prio %d -> %s" % (
                    y["pop"], y["prio"], y.get("reg") or "-") for y in rows[:3]) or
                    "no Color pop (RegSimpleAssign or a fixed register: not modelled on the Xbox builds)"))
        hit, rev, how = ppc_pair(ppc_names(int(fin[k].split()[1], 16), fin[k], low), srt) \
            if len(fin) == len(ours) else ([], [], "")
        if not hit and not rev:
            w("  no pass-2 sort paired (the add was made after the optimiser, or its operands were renamed): "
              "symkeys.py sites SRC --func F lists the line's sorts\n")
            continue
        for K, e, cgt, _o, _d, _p in hit + rev:
            ops = e[4]
            site.setdefault("sorts", []).append(dict(K=K, line=e[3], ops=[symkeys.opname(o) for o in ops[:2]]))
            w("  K %d pass 2 line %d OPADD: 1st %s | 2nd %s\n" % (K, e[3], re.sub(r"\s{2,}", "  ", symkeys.opdesc(ops[0])),
                                                                 re.sub(r"\s{2,}", "  ", symkeys.opdesc(ops[1]))))
            w("    codegen: %s%s\n" % (cgt.split("|", 1)[-1].strip(), how))
            if len(ops) > 2:
                w("    a chain of %d operands: codegen adds the first two sorted (rA) and then the third (rB); no "
                  "--site names a chain (symkeys.py whatif / levers --var on the third operand's key)\n" % len(ops))
                continue
            if rev and not hit:
                w("    the address has the sort's operands the other way round: not the sort (codegen or a later pass)\n")
                continue
            A, B = (re.sub(r"^(\S+) \(key \d+\)$", r"\1", symkeys.opname(o)) for o in ops[:2])
            su = [(o["w"] or 0) >> 24 for o in ops[:2]]
            if site.get("verdict") == "swap":
                if su[0] != su[1]:
                    w("    wanted: %s first. SU decides (SU%d against SU%d): no key edit flips it; the original's "
                      "operands differ in shape (a subtree where ours has a leaf, or the reverse: a value loaded or "
                      "computed in the expression, or kept in a variable)\n" % (B, su[0], su[1]))
                else:
                    w("    wanted: %s first. No c2force on the Xbox builds; source: symkeys.py levers SRC --func F "
                      "--site '%d:%s>%s' --classes frame,tmp,glob,hash (equal SU: the count, then the hash, which "
                      "the keys set)\n" % (B, e[3], B, A))
            else:
                w("    to flip it: symkeys.py levers SRC --func F --site '%d:%s>%s' (whatif: symkeys.py whatif)\n" % (
                    e[3], B, A))
            if site.get("verdict", "").startswith("other registers") and vals:
                w("    registers: rasim need %s reg:%s=REG reg:%s=REG (regs --export; --regs prints the rows)\n" % (
                    snap or "SNAP", vals[0], vals[1]))
    if a.json:
        json.dump(dict(func=f.name, sites=sites), open(a.json, "w"), indent=1, default=str)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
