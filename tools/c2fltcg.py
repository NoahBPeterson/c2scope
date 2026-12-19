#!/usr/bin/env python3
"""c2fltcg: traced compiles under /LTCG, for c2force (and anything else that calls c2trace.run_trace).

With C2TRACE_LTCG=1 in the environment, c2trace.run_trace builds the source the way tools/ltcg.py --all-internal
does (a /GL object of the source wrapped with its stand-in callers, linked /LTCG into a probe DLL) instead of a
plain /c compile. c2 then runs inside link.exe, where it gives internal functions the custom conventions c2.dll's
own functions have (registers for parameters, dead parameters dropped, callee-saved sets): the code a derive must
force is the /LTCG code, not the /c code, which has other conventions and so another shape.

The /GL object is compiled once per source (its text, its headers' and the flags as the key; it holds IL, c2 has
not run yet) and kept under work/ltcg/c2f_<key>/. Each traced compile is then one link with the traced c2 and the
trial's directive file (C2TRACE_CFG / C2TRACE_LOG / C2FORCE reach c2.dll in link.exe as they do in cl.exe).

A link writes no listing, so this writes one (unlike tools/c2ltcg.py's, relocated fields and calls as names): KEEP/<stem>.asm, a /FAsc-style listing of every function of the
probe's map (PROC / ENDP, `  OFFSET<TAB>code bytes<TAB> mnemonic<TAB> operands`, `$LNn@name:` labels on branch
targets). The text is capstone's in MASM spelling (DWORD PTR, decimal displacements, `test reg, r/m` order); a
relocated field is written as a symbol (the map's name, else `__va_XXXXXXXX`) and a rel32 call or jump out of the
function as its callee's map name, so tsweep reads them as relocations (masked) exactly as in a real listing. No
object is written: tsweep then takes relocations from the text.

C2TRACE_LTCG_CONV=FILE: `conv` lines (c2force.md "Callee conventions under /LTCG", e.g. tools/convsearch.py's
work/conv/<module>.force) added to every traced link's directive file.
"""
import hashlib, json, os, re, shutil, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("C2TRACE_LTCG_BIN", "c2.dll")


def enabled():
    return os.environ.get("C2TRACE_LTCG", "") not in ("", "0")


_PREP = {}


def prepare(src, cl):
    """The /GL objects and link arguments of src (cached). -> dict(dir, args: link args without /OUT /MAP)."""
    import ltcg
    flags = " ".join(a for a in cl if not re.match(r"(?i)[/-](c|FA|Fa|Fo|Fd|GL)", a))
    if "/O2" not in flags.split():
        flags = "/O2 " + flags
    h = hashlib.sha1()
    h.update(flags.encode())
    for p in sorted(ltcg.include_closure(src)) + [src]:
        h.update(p.encode())
        h.update(open(p, "rb").read())
    key = h.hexdigest()[:16]
    if key in _PREP:
        return _PREP[key]
    tag = "c2f_" + key
    out = os.path.join(ROOT, "work", "ltcg", tag)
    meta = os.path.join(out, "c2ltcg.json")
    if os.path.exists(meta):
        _PREP[key] = json.load(open(meta))
        return _PREP[key]
    from image import Image
    img = Image(BIN)
    defs = {src: ltcg.parse_defs(src)}
    binder = ltcg.Binder(img, [src])
    roots = ltcg.plan_roots(img, binder, defs)
    env0 = {k: os.environ.pop(k) for k in ("C2TRACE_CFG", "C2TRACE_LOG", "C2FORCE") if k in os.environ}
    try:
        _dll, _mp, _u, _c, _t = ltcg.build([src], flags, set(), tag, roots)   # untraced: objects and the plan
    finally:
        os.environ.update(env0)
    args = json.load(open(os.path.join(out, "link.json")))
    r = dict(dir=out, args=[a for a in args if not re.match(r"(?i)/(OUT|MAP):", a)], flags=flags)
    json.dump(r, open(meta, "w"))
    _PREP[key] = r
    return r


def link_traced(src, cl, d, cfg, log, ff):
    """One /LTCG link with the traced c2 into d. -> (rc, link output)."""
    import c2trace, msvc
    p = prepare(src, cl)
    dll, mp = os.path.join(d, "probe.dll"), os.path.join(d, "probe.map")
    for x in (dll, mp):
        if os.path.exists(x):
            os.remove(x)
    env = {"C2TRACE_CFG": msvc.winpath(cfg), "C2TRACE_LOG": msvc.winpath(log)}
    conv = os.environ.get("C2TRACE_LTCG_CONV")
    if ff or conv:
        f2 = os.path.join(d, "c2force_ltcg.txt")
        with open(f2, "w") as f:
            if ff:
                f.write(open(ff, errors="replace").read().rstrip("\n") + "\n")
            if conv:
                f.writelines(l for l in open(conv) if l.split()[:1] == ["conv"])
        env["C2FORCE"] = msvc.winpath(f2)
    rc, out = c2trace.run_tool(["link"] + p["args"] + ["/MAP:" + mp, "/OUT:" + dll], trace=True, extra_env=env)
    if not os.path.exists(dll) or not os.path.exists(mp):
        return rc or 1, out
    stem = os.path.splitext(os.path.basename(src))[0]
    write_listing(dll, mp, os.path.join(d, stem + ".asm"))
    return 0, out


# ------------------------------------------------------------------ the listing

SIZES = {1: "BYTE", 2: "WORD", 4: "DWORD", 6: "FWORD", 8: "QWORD", 10: "TBYTE", 16: "XMMWORD"}
_REG = r"(?:e?[abcd]x|[abcd][lh]|e?[sd]i|e?[sb]p|[cdefgs]s)"


def masm_num(v):
    return str(v)


def masm_mem(op, i, names):
    """capstone's `dword ptr [ecx + 0x10]` as MASM's `DWORD PTR [ecx+16]`; an absolute displacement as a name."""
    m = re.match(r"(?:(\w+) ptr )?(?:(\ws):)?\[(.*)\]$", op)
    if not m:
        return op
    size, seg, inner = m.groups()
    pre = (size.upper() + " PTR " if size else "") + (seg + ":" if seg else "")
    parts = [x.strip() for x in re.split(r"\s*\+\s*|\s*-\s*", inner)]
    signs = ["+"] + re.findall(r"\s[+-]\s", " " + inner + " ")[0:0]
    toks = re.findall(r"[+-]?\s*[^+-]+", inner.replace(" ", ""))
    regs, disp = [], 0
    for t in toks:
        t = t.strip()
        neg = t.startswith("-")
        t = t.lstrip("+-")
        if re.fullmatch(r"0x[0-9a-f]+|\d+", t):
            v = int(t, 16) if t.startswith("0x") else int(t)
            disp += -v if neg else v
        else:
            regs.append(t)
    name = names(disp) if disp > 0x10000 else None
    if name:
        return pre + name + ("[" + "+".join(regs) + "]" if regs else "")
    body = "+".join(regs)
    if disp or not regs:
        body += ("+" if disp >= 0 and regs else "") + (masm_num(disp) if regs else masm_num(disp & 0xffffffff))
    return pre + "[" + body + "]" if regs else pre + "ds:" + masm_num(disp & 0xffffffff)


def write_listing(dll, mp, out, zero_relocs=False):
    import capstone, ltcg
    probe = ltcg.load_probe(dll)
    syms = {}
    for line in open(mp, encoding="latin-1"):
        m = re.match(r"\s*000\d:[0-9a-f]+\s+(\S+)\s+([0-9a-f]{8})\s", line)
        if m:
            syms.setdefault(int(m.group(2), 16), m.group(1))
    funcs = sorted((va, n) for n, va, _o in ltcg.read_map(mp))
    starts = sorted(set(va for va, _n in funcs) | set(syms))
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    relocs = set(probe.relocs) if hasattr(probe, "relocs") else set()
    L = []
    for k, (va, name) in enumerate(funcs):
        if ltcg.base_ident(name).startswith("c2root_"):
            continue
        nxt = next((s for s in starts if s > va), va + 0x10000)
        code = probe.read(va, nxt - va)
        ins, end = [], va
        for i in md.disasm(code, va):           # to the last ret/jmp before int3 padding or the next symbol
            ins.append(i)
            end = i.address + i.size
            if i.mnemonic in ("ret", "jmp") and (end >= nxt or code[end - va:end - va + 1] in (b"\xcc", b"")):
                tail = code[end - va:]
                if not tail or all(b == 0xcc for b in tail[:16]):
                    break
        addrs = {i.address for i in ins}
        lab = {}
        for i in ins:
            if (i.mnemonic == "jmp" or i.mnemonic.startswith("j") or i.mnemonic in ("call", "loop")) and \
                    i.op_str.startswith("0x"):
                t = int(i.op_str, 16)
                if t in addrs and t not in lab:
                    lab[t] = "$LN%d@%s" % (len(lab) + 1, ltcg.base_ident(name)[:20])
        base = re.sub(r"^[@_]|@\d+$", "", name)

        def nm(a):
            return syms.get(a) or "__va_%08x" % a
        # a long alignment pad is a jmp over pad instructions to its own target (cl's listing: `npad N`; tsweep reads
        # the original's the same way): one npad line, so that the two sides agree
        import tsweep
        pad = lambda x: tsweep._key((x.mnemonic, x.op_str)) == ("npad", ())
        npad, k = {}, 0
        while k < len(ins):
            x = ins[k]
            if x.mnemonic == "jmp" and x.op_str.startswith("0x") and k + 1 < len(ins) and pad(ins[k + 1]):
                t, q = int(x.op_str, 16), k + 1
                while q < len(ins) and ins[q].address != t and (pad(ins[q]) or (
                        ins[q].mnemonic == "jmp" and ins[q].op_str.startswith("0x") and
                        ins[q].address < int(ins[q].op_str, 16) <= t)):
                    q += 1
                if q < len(ins) and ins[q].address == t:
                    npad[k] = q
                    k = q
                    continue
            k += 1
        L.append("_TEXT\tSEGMENT")
        L.append("%s\tPROC\t\t\t\t\t\t; COMDAT" % name)
        skip = set()
        for a, b in npad.items():
            skip.update(range(a + 1, b))
        for ix, i in enumerate(ins):
            if ix in skip:
                continue
            if ix in npad:
                if i.address in lab:
                    L.append("%s:" % lab[i.address])
                bs = b"".join(bytes(ins[q].bytes) for q in range(ix, npad[ix]))
                L.append("  %05x\t%-30s\t npad\t %d" % (i.address - va, " ".join("%02x" % b for b in bs), len(bs)))
                continue
            if i.address in lab:
                L.append("%s:" % lab[i.address])
            mn, ops = i.mnemonic, i.op_str
            rel_here = [a for a in range(i.address, i.address + i.size) if a in relocs]
            if (mn == "call" or mn == "jmp" or mn.startswith("j") or mn.startswith("loop")) and ops.startswith("0x"):
                t = int(ops, 16)
                ops = lab.get(t) or nm(t)
                if mn.startswith("j") and mn != "jmp" or (mn == "jmp" and i.size == 2):
                    ops = ("SHORT " if i.size == 2 else "") + ops
            else:
                parts = [x.strip() for x in _split(ops)]
                o2 = []
                for x in parts:
                    if "[" in x:
                        o2.append(masm_mem(x, i, nm if rel_here else (lambda a: None)))
                    elif re.fullmatch(r"0x[0-9a-f]+|\d+", x):
                        v = int(x, 16) if x.startswith("0x") else int(x)
                        o2.append("OFFSET " + nm(v) if rel_here and v >= 0x10000 and v in syms or
                                  (rel_here and v >= 0x10000) else masm_num(v))
                    else:
                        o2.append(x)
                if mn in ("test", "xchg") and len(o2) == 2 and re.fullmatch(_REG, o2[1]):
                    o2 = [o2[1], o2[0]]                  # MASM: `test reg, r/m`
                ops = ", ".join(o2)
            bb = bytearray(i.bytes)
            if zero_relocs:                              # cl's /FAsc shows a relocated field as 00 00 00 00 (judge.py
                for a in rel_here:                       # adds the symbol to the field: a real address would count twice)
                    o = a - i.address
                    bb[o:o + 4] = bytes(len(bb[o:o + 4]))
            hexb = " ".join("%02x" % b for b in bb)
            L.append("  %05x\t%-30s\t %s\t %s" % (i.address - va, hexb, mn, ops))
        L.append("%s\tENDP" % name)
        L.append("_TEXT\tENDS")
    with open(out, "w") as f:
        f.write("; c2fltcg.py: a listing written from %s and its map (not cl's)\n" % os.path.basename(dll))
        f.write("\n".join(L) + "\nEND\n")


def _split(ops):
    out, depth, cur = [], 0, ""
    for ch in ops:
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
            continue
        depth += ch == "["
        depth -= ch == "]"
        cur += ch
    return out + [cur] if cur.strip() else out




# ------------------------------------------------------------------ batch derive

BATCH_DOC = """c2fltcg.py derive ROWS.tsv [--max-aligned N] [--jobs J] [--budget SEC] [--out FILE.jsonl]

ROWS.tsv: c2judge.py lines (va, module, symbol, ...). Each module is built once (tools/ltcg.py --all-internal) for
its functions' current rows (the progress table can be stale); every function that still differs, by at most N
aligned bytes (default 30), gets a `c2force.py --ltcg` derive against the original. The directive file of a forced
match (c2force exit 0: the forced code is the original's) is kept as work/c2force_ltcg/<va>.c2force. One JSON line per
function: va, sym, module, before (MATCH or aligned bytes), exit (c2force's status), bdiff, verdict."""


def batch(argv):
    import argparse, subprocess, capstone, c2judge
    from concurrent.futures import ThreadPoolExecutor
    from image import Image
    ap = argparse.ArgumentParser(usage=BATCH_DOC)
    ap.add_argument("rows")
    ap.add_argument("--max-aligned", type=int, default=30)
    ap.add_argument("--jobs", type=int, default=2)
    ap.add_argument("--budget", type=int, default=900)
    ap.add_argument("--out", default=os.path.join(ROOT, "work", "c2force_ltcg", "derive.jsonl"))
    ap.add_argument("--flags", default="/MD /Gy /Gr /TC")
    a = ap.parse_args(argv)
    rows = [l.rstrip("\n").split("\t") for l in open(a.rows) if l.strip()]
    by_mod = {}
    for r in rows:
        by_mod.setdefault(r[1], []).append(r)
    img = Image(BIN)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    fd = os.path.join(ROOT, "work", "c2force_ltcg")
    os.makedirs(os.path.join(fd, "orig"), exist_ok=True)
    done = set()
    if os.path.exists(a.out):
        done = {json.loads(l)["va"] for l in open(a.out) if l.strip()}
    outf = open(a.out, "a")
    import threading
    lock = threading.Lock()
    env = dict(os.environ, C2_BOX="0", MSVC_REMOTE="0")

    def emit(d):
        with lock:
            outf.write(json.dumps(d) + "\n")
            outf.flush()
            print(json.dumps(d), flush=True)

    def module_rows(mod):
        r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "ltcg.py"), BIN, "src/c2/%s.c" % mod,
                            "--all-internal", "--tag", "c2fb_" + mod], cwd=ROOT, env=env, capture_output=True, text=True)
        st = {}
        for l in r.stdout.splitlines():
            m = re.match(r"([0-9a-f]{8})\s+\d+\s+(MATCH|\d+ diff\s+aligned (\d+))", l)
            if m:
                st[m.group(1)] = "MATCH" if m.group(2) == "MATCH" else int(m.group(3))
        return st

    def derive(r, before):
        va, mod, sym = r[0], r[1], r[2]
        orig = os.path.join(fd, "orig", va + ".s")
        open(orig, "w").write(c2judge.orig_listing(img, md, img.by_va[int(va, 16)]))
        keep = os.path.join(fd, "keep", va)
        dirs = os.path.join(fd, va + ".c2force")
        js = os.path.join(fd, "keep", va + ".json")
        os.makedirs(os.path.dirname(js), exist_ok=True)
        p = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "c2force.py"), "src/c2/%s.c" % mod, "--func", sym,
                            "--asm-vs", orig, "--keep", keep, "--ltcg", "--budget", str(a.budget), "--jobs", "1",
                            "--write-directives", dirs, "--json", js, "--"] + a.flags.split(),
                           cwd=ROOT, env=env, capture_output=True, text=True)
        j = json.load(open(js)) if os.path.exists(js) else {}
        if p.returncode != 0 and os.path.exists(dirs):
            os.remove(dirs)                       # only a forced match's file is kept
        tail = [l for l in (p.stdout + p.stderr).splitlines() if l.strip()][-1:] or [""]
        emit(dict(va=va, sym=sym, module=mod, before=before, exit=p.returncode, bdiff=j.get("bdiff"),
                  verdict=j.get("verdict"), residual=j.get("residual_class") or j.get("residual"),
                  last=tail[0][:200]))

    def run_mod(rs):
        st = module_rows(rs[0][1])
        todo = []
        for r in rs:
            if r[0] in done:
                continue
            s = st.get(r[0])
            if s is None or s == "MATCH" or s > a.max_aligned:
                emit(dict(va=r[0], sym=r[2], module=r[1], before=s, exit=None,
                          verdict="skipped: " + ("not built" if s is None else "already MATCH" if s == "MATCH"
                                                 else "aligned %d > %d" % (s, a.max_aligned))))
                continue
            todo.append((r, s))
        for r, s in todo:
            derive(r, s)

    with ThreadPoolExecutor(a.jobs) as ex:
        list(ex.map(run_mod, by_mod.values()))


if __name__ == "__main__" and sys.argv[1:2] == ["derive"]:
    batch(sys.argv[2:])
    sys.exit(0)


if __name__ == "__main__":
    # c2fltcg.py DLL MAP OUT.asm: the listing alone (a check)
    write_listing(*sys.argv[1:4])
