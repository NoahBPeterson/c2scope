#!/usr/bin/env python3
"""Which c2 decision fixes the base and the index of each two-register address, cl 17.00 x64.  Doc: docs/c2/symkeys.md
section 14 (`[rcx+rax*8]` against `[rax+rcx*8]`, `[rdx+rbx+0x10]` against `[rbx+rdx+0x10]`).

usage: addrwhy.py SRC --func F [--asm-vs ORIG.s] [--at +OFF[,+OFF..]] [--no-sorts] [--keep DIR] [--json FILE]
                  --c2 17.00 [-- <cl args>]

An address `[A + B*s + d]` in the code has two decisions behind it, and they are different ones for a scaled and an
unscaled index:

  scaled (s = 2, 4, 8)   codegen puts the scaled value in the index, always. Which *registers* the two values get is
                         NColor's (docs/c2/ncolor.md): both are usually local temporaries of one block (the loaded base
                         and the zero-extended index, `mov rcx,[r15]; movzx eax,r12w; mov rbp,[rcx+rax*8]`), whose
                         priority is nTuples - (last - first): the one with the shorter range is processed first and
                         takes the first free register of rax rcx rdx r8 ..  A base loaded as part of the address is
                         materialised (OPLOAD) right before its consumer, after the index's convert, so it has the
                         shorter range and gets rax unless its value is used again later.
  unscaled (s = 1)       the add folded into the address is OptLeftWeightTree's commutative sort (pass 2): the operand
                         sorted first is the base.  The weight is SU << 24 | count << 16 | hash; for two value-numbering
                         temporaries ($oN) the hash is 64 * key mod 65536, so the order follows the keys (creation
                         order: the optimiser's walk, then the assignment tail, then later passes such as the loop
                         phase's induction values) and flips at each multiple of 1024 keys.  An OPADD with a load
                         operand (`p + *q`) is placed by codegen (the load is the index of a 4- or 8-byte `mov`).

For every two-register address in our code (or the ones --at names) the report gives the decision, the values and
what they were (NColor rows: priority, tuple range, local or global, register, processing position; sort rows: the
ordinal K that `c2force swap F K` takes, the operands' keys and how they were made), the c2force lines that would force
the other choice, and the source levers.  With --asm-vs the original's instruction at the same place is shown and the
verdict says whether the base / index registers agree (same), are exchanged (swap) or differ otherwise.

Two traced compiles: NColor's export with the IL at NColor's entry (ncolsim.NRun) and, when an unscaled address is
present, the symkeys / opsites bundle (`symkeys.py sites --asm-vs`).
"""
import argparse, difflib, json, os, re, subprocess, sys, tempfile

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
    if c2build.get("arch") != "x64":
        sys.exit("addrwhy: x64 only (--c2 17.00): on x86 the registers are Color's (c2trace.py regs) and the sort "
                 "is read by symkeys.py sites --asm-vs (opsites' sib sites)")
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


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
