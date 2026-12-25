#!/usr/bin/env python3
"""Lift benchmark: how many functions of a program the lifter turns into C++ that compiles to the original's bytes.

usage: lbench.py run CORPUS [--status matched,residual] [--sample N] [--seed S] [--max-size B] [--jobs J]
                            [--tag NAME] [--same-as RUNDIR] [--vas FILE [--flag WORD]] [--c2 BUILD]
                            [--task lift|src|il2c|lift2il] [--search N]
       lbench.py show RUNDIR                     the summary of one run
       lbench.py compare RUNDIR_A RUNDIR_B       what changed: per status counts, new and lost matches

CORPUS is a corpus file (tools/corpus.py; work/corpus/<name>.jsonl) or its name (`mb` = work/corpus/mb.jsonl).
--vas FILE runs exactly the rows whose VAs the file lists (whitespace separated hex; --status / --max-size / --flag
narrow them, --sample N takes N of them); --c2 BUILD keeps only that compiler build's rows. --task src compiles each
row's own source instead of the lifter's unit (checks the corpus; rows without a symbol get one from the corpus's
resolver, its rule in the result's "how"). --search N tries up to N rewrites of each near miss after the run
(tools/nearmiss.py; the steps taken are the result's "search", the compiles its "search_n"). A function's versions are
compiled up to 60 in one cl process (tools/clbatch.py; CLBATCH=N in the environment: at most N, 1 = one by one). For each sampled function the lifter
(w8_emit.emit_one) writes a self-contained unit from the original's machine code; it is compiled with the
function's own compiler build (C2_BUILD) and flags and scored under spore-decomp's CI rule, with the corpus's mask
and fixups (tools/ci/fingerprint.py::check):
  MATCH      same size; every byte outside the mask equal; each of our relocations on masked bytes; each retail
             .reloc fixup covered by one of our relocations (a number where the original has an address fails)
  DIFF       compiled, differs: bdiff (differing unmasked bytes over the common length), osz/size, ins (share of
             the original's instructions aligned with ours, registers erased: w8_diff.canon_ins)
  CL-ERROR   the unit does not compile          EMIT-ERROR  the lifter raised        NO-SYMBOL  FUN_<va> missing
Functions with a known matching source (status matched) measure the lifter on ground truth: a source that matches
exists, so every DIFF there is the lifter's shortfall, not an impossible function.

The sample is stratified by status and deterministic (seed); --same-as reuses another run's functions exactly, so
two lifter versions are compared on the same set. Output: work/lbench/<corpus>/<tag>/{results.jsonl,summary.json,
src/<va>.cpp}. Nothing of the image is written beyond addresses and counts.
"""
import argparse, collections, copy, hashlib, json, os, random, re, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import seqmatch

import corpus as corpusmod

BENCH = os.path.join(ROOT, "work", "lbench")


def c2_name(b):
    """corpus build names -> c2build names (C2_BUILD)."""
    return {"15.00": "15.00", "14.00": "14.00", "13.10": "13.10", "13.10.3052": "3052", "13.10.3077": "13.10"}.get(b, b)


def band(n):
    return "a<=64" if n <= 64 else "b65-256" if n <= 256 else "c257-1K" if n <= 1024 else "d>1K"


def pick(corp, status, n, seed, max_size, min_size, bands=False):
    """n per status, or with bands n per (status, size band), so programs compare at the same sizes."""
    rows = corp.select(status=status, max_size=max_size, min_size=min_size)
    by = collections.defaultdict(list)
    for r in rows:
        by[r["status"] + ("/" + band(r["size"]) if bands else "")].append(r)
    out = []
    for st in sorted(by):
        rs = sorted(by[st], key=lambda r: r["va"])
        out += rs if not n or len(rs) <= n else random.Random("%s/%s/%d" % (corp.name, st, seed)).sample(rs, n)
    return sorted(out, key=lambda r: r["va"])


# ---- scoring (spore-decomp tools/ci/fingerprint.py::check, with the corpus's mask) ----

def obj_function(obj, sym):
    """Our function's bytes in an object (by its exact symbol name) and its relocation offsets."""
    from coff import parse_coff
    secs, syms, _ = parse_coff(obj, sizes=True)
    if sym not in syms:
        # spore-decomp manifests may name a substring of the decorated name (run_all.py's rule: a unique match)
        c = [s for s in syms if sym in s and not s.startswith(("__ehhandler", "__unwindfunclet", "__catch", "__tryend", "$"))]
        if len(c) != 1:
            raise RuntimeError(sym)
        sym = c[0]
    si, off, msz = syms[sym]
    sec = secs[si]
    if msz:
        mine = sec["data"][off:off + msz]
    else:
        starts = sorted(o for s_, o, _z in syms.values() if s_ == si and o > off)
        # trailing int3 dropped even when no symbol follows, as spore-decomp's fingerprint.py does (under /Gy a
        # function is alone in its section; cl's int3 after a noreturn call: M&B 0x40f776, a bare `throw;`)
        import w8_diff
        mine = w8_diff.unpad(sec["data"][off:starts[0] if starts else len(sec["data"])])
    # SECREL (11) and SECTION (10) give a section-relative constant (a thread-local variable's offset in .tls) that the
    # linker assigns: retail has no fixup there, and the value is not the compiler's. Returned apart, to be masked.
    rel = sorted({v - off for v, _s, t in sec["relocs"] if off <= v < off + len(mine) and t not in (10, 11)})
    mine_secrel = sorted({v - off for v, _s, t in sec["relocs"] if off <= v < off + len(mine) and t in (10, 11)})
    return mine, rel, mine_secrel, (off, len(sec["data"]))


def thunk_sym(obj):
    """The symbol a unit's `lbench-thunk <prefix>` comment names (il2c_lift.adjustor_thunk), or None. (cl writes a
    user comment into a section the COFF reader skips: the file's bytes are searched.)"""
    import coff
    raw = open(obj, "rb").read()
    if b"lbench-thunk " not in raw:
        return None
    pre = raw.split(b"lbench-thunk ", 1)[1].split(b"\0", 1)[0].decode("latin-1").strip()
    try:
        _secs, syms, _ = coff.parse_coff(obj, sizes=True)
    except Exception:
        return None
    return next((n for n in syms if n.startswith(pre)), None)


def score(obj, row, img, sym=None):
    import w8_diff
    if sym is None and os.path.exists(obj):
        sym = thunk_sym(obj)
    va, size = int(row["va"], 16), row["size"]
    if hasattr(w8_diff, "SIZE_HINT"):           # the row's size decides whether a trailing catch funclet is compared
        w8_diff.SIZE_HINT[va] = size
    try:
        mine, rels, secrel, span = obj_function(obj, sym) if sym else w8_diff.ours_bytes(obj, va) + ([], None)
        if not sym:     # a thread-local's section offset is the linker's: masked as obj_function does
            secrel = w8_diff.SECREL.get(va, [])
    except RuntimeError:
        return dict(status="NO-SYMBOL")
    mine = w8_diff.unpad(bytes(mine))          # fingerprint.py drops our trailing int3 whatever path found the bytes
    # many versions of a function have the same code: scored once (the last function's codes are kept)
    key = (id(img), va, size, mine, tuple(rels), tuple(secrel), span)
    if _SCORES.get("va") != key[:3]:
        _SCORES.clear()
        _SCORES["va"] = key[:3]
    if key not in _SCORES:
        _SCORES[key] = _score(mine, rels, secrel, span, row, img)
    s = copy.deepcopy(_SCORES[key])
    return addresses(s, obj, row, img, sym) if s["status"] == "MATCH" else s


def addresses(s, obj, row, img, sym=None):
    """The bytes match with relocations masked: do the names point where the original does (relcheck.py)? Not a match
    otherwise (Spore 00fd3c10: a version of the text with the two arms of an if swapped, each a memcpy from its own
    table). Not part of what _SCORES keeps: it depends on the names, not on our bytes."""
    import coff, relcheck, w8_diff
    va, funcs = int(row["va"], 16), coff.parse_coff(obj, sizes=True)[1]
    if sym in funcs:
        name = sym
    elif sym:
        name = next((n for n in funcs if sym in n and not n.startswith(coff.FUNCLET)), None)
    else:
        name = next((n for n in funcs if w8_diff.undecorate(n) == "FUN_%08x" % va), None)
    if name is None:
        return s
    wrong = relcheck.check(obj, name, va, row["size"], img)[0]
    if wrong:
        s.update(status="DIFF", cls="address", bdiff=len(wrong),
                 det={"wrong": [[r, n, "%08x" % h if h is not None else None, "%08x" % w] for r, n, h, w in wrong[:8]]})
    return s


_SCORES = {}


def _score(mine, rels, secrel, span, row, img):
    """score's comparison: our code, its relocations and thread-local offsets against the row's function."""
    import w8_diff
    va, size = int(row["va"], 16), row["size"]
    theirs = bytes(img.bytes_at(va, size))
    mask = corpusmod.unpack(row["mask"]) | {o + k for o in secrel for k in range(4)}
    n = min(len(mine), size)
    bdiff = sum(1 for i in range(n) if i not in mask and theirs[i] != mine[i])
    # an image without a .reloc table (an unpacked executable) gives no mask for address tables inside the function
    # (switch tables are data, not instructions): where we relocate and retail's dword there is an address in its
    # image, retail has an address too
    if not img.relocs:
        for r in rels:
            if r + 4 <= size and img.lo <= int.from_bytes(theirs[r:r + 4], "little") < img.hi:
                mask |= {r, r + 1, r + 2, r + 3}
        n = min(len(mine), size)
        bdiff = sum(1 for i in range(n) if i not in mask and theirs[i] != mine[i])
    relmask = {r + k for r in rels for k in range(4)}
    stray = sorted(r for r in relmask if r < len(mine) and r not in mask)       # we relocate where retail has none
    bare = [o for o in row.get("fixups", []) if o not in set(rels)]             # a number where retail has an address
    if bare:                                    # the fixup list is a guess (Spore's .reloc is stale): numbers in it
        import lift2il
        ce, num = lift2il.code_end(img), set()
        for i in w8_diff.dis(theirs, va):
            ops = i.operands
            if ops and ops[-1].type == 2 and getattr(i, "imm_size", 0) == 4 and \
                    lift2il.number_imm(i.mnemonic, ops[-1].imm & 0xFFFFFFFF, ce):
                num.add(i.address + i.size - 4 - va)
        bare = [o for o in bare if o not in num]
    # a rel32 call or jump that leaves the function is masked, but ours must reach it through a relocation too: raw
    # bytes there (`_emit`, a transcription) are a fixed displacement, not a call to a name (2026-11-25: five _emit
    # slices scored MATCH here that spore-decomp's check.py rejects)
    rs = set(rels)
    for i in w8_diff.dis(theirs, va):
        b = bytes(i.bytes)
        if len(b) >= 5 and (b[0] in (0xe8, 0xe9) or (b[0] == 0x0f and 0x80 <= b[1] <= 0x8f and len(b) == 6)):
            t = (i.address + len(b) + int.from_bytes(b[-4:], "little", signed=True)) & 0xffffffff
            o = i.address - va + len(b) - 4
            if not va < t < va + size and img.lo <= t < img.hi and o in mask:   # not a jump table read as code
                # unless ours reaches a place in its own section (a catch funclet after the function's end: no
                # relocation needed, M&B's _Insert_n)
                own = span and o + 4 <= len(mine) and \
                    0 <= span[0] + o + 4 + int.from_bytes(mine[o:o + 4], "little", signed=True) < span[1]
                if o < len(mine) and o not in rs and not own:
                    bare.append(o)
    rk = [w8_diff.canon_ins(i) for i in w8_diff.dis(theirs, va)]
    ok = [w8_diff.canon_ins(i) for i in w8_diff.dis(mine, va)]
    same = sum(b.size for b in seqmatch.SequenceMatcher(None, rk, ok, autojunk=False).get_matching_blocks())
    st = "MATCH" if (len(mine) == size and bdiff == 0 and not stray and not bare) else "DIFF"
    import diffclass
    if st == "MATCH":
        cls, det = "match", {}
    elif len(mine) == size and bdiff == 0:
        cls, det = "naming", {}                  # the bytes agree; a relocation is missing or extra (a name, not a number)
    else:
        cls, det = diffclass.classify(theirs, mine, va, mask)
    det = det if st != "MATCH" and cls not in ("match", "naming") else {}
    rd = w8_diff.dis(theirs, va)
    nbr = sum(1 for i in rd if i.mnemonic.startswith("j") and i.mnemonic != "jmp")
    return dict(status=st, cls=cls, det=det, bdiff=bdiff, osz=len(mine), ins=round(100.0 * same / max(1, len(rk)), 1),
                rins=len(rk), rbr=nbr,
                stray=len(stray), bare=len(bare))


def ci_verify(src, flags, row, img, sym=None, tag=None):
    """Compile `src` with `flags` and score the row's function under the CI rule (score), with the row's own compiler
    build: this process's toolchain must be that build (msvc.check_build raises otherwise; msvc.py picks its toolchain
    at import, so a row of another build is verified in a child process with C2_BUILD set). The one verdict converge
    and rwsweep --ci give; a CL-ERROR carries the compiler's last lines."""
    import msvc, w8_score
    msvc.check_build(row["c2"])
    tag = tag or "ci_%s_%s" % (row["va"], hashlib.md5(open(src, "rb").read() + flags.encode()).hexdigest()[:10])
    obj, log = w8_score.compile_one((src, flags, tag))
    if not obj:
        return dict(status="CL-ERROR", err=log[-300:])
    return score(obj, row, img, sym=sym)


ASM_RE = re.compile(r"\b(?:__asm|_asm|_emit)\b|__declspec\s*\(\s*naked\s*\)")


def asm_body(src, va, sym):
    """Whether the function's source is inline assembly (__asm, _emit, naked): a transcription, which no project
    counts as a decompile. The function's text runs from its `// @ 0x<va>` marker (spore-decomp) or its name to the
    next marker or the end of the file; without either, assembly before the file's first marker counts."""
    try:
        text = open(src, errors="replace").read()
    except OSError:
        return False
    m = re.search(r"//\s*@\w*\s+0x0*%s\b" % va.lstrip("0"), text, re.I)
    if not m and sym:
        nm = re.sub(r"^[?_@]+", "", sym).split("@")[0]
        m = re.search(r"\b%s\s*\(" % re.escape(nm), text) if nm else None
    if not m:                                     # only text outside every other function's marker region counts
        first = re.search(r"//\s*@\w*\s+0x[0-9a-f]+", text, re.I)
        return bool(ASM_RE.search(text[:first.start()] if first else text))
    nxt = re.search(r"//\s*@\w*\s+0x[0-9a-f]+", text[m.end():], re.I)
    return bool(ASM_RE.search(text[m.start():m.end() + (nxt.start() if nxt else len(text))]))


def pick_symbol(obj, r, img, found):
    """The resolver's answer for a row without a symbol -> (sym or None, how or None). A {"syms": [..], "how": H}
    answer with several candidates keeps the one with the fewest differing unmasked bytes plus the size difference
    (mountandblade-decomp chk.py's rule for overloads one marker names and for its ~size guess)."""
    if not isinstance(found, (dict, list)):
        return found, None
    syms, how = (found.get("syms") or [], found.get("how")) if isinstance(found, dict) else (found, None)
    if len(syms) <= 1:
        return (syms[0] if syms else None), how
    va, size = int(r["va"], 16), r["size"]
    theirs, mask = bytes(img.bytes_at(va, size)), corpusmod.unpack(r["mask"])
    best = None
    for s in syms:
        try:
            mine, rels, _sr, _sp = obj_function(obj, s)
        except RuntimeError:
            continue
        mine = bytes(mine)                     # (obj_function dropped the int3)
        rm = {o + k for o in rels for k in range(4)}
        d = sum(1 for i in range(min(len(mine), size)) if i not in mask and i not in rm and theirs[i] != mine[i])
        d += abs(len(mine) - size)
        if best is None or d < best[0]:
            best = (d, s)
    return (best[1] if best else None), "%s of %d" % (how, len(syms)) if how else None


def run_src(a, corp, rows, outdir):
    """--task src: compile each function's own source (once per source and flags) and score it."""
    import w8_score
    img = corp.image()
    units = collections.OrderedDict()
    for r in rows:
        if not r.get("src"):
            continue
        fl = " ".join([r["flags"]] + r.get("inc", []) + corp.head.get("src_inc", []))
        units.setdefault((r["src"], fl), []).append(r)
    keys = list(units)
    tasks = [(s, fl, "lbs_" + hashlib.md5((s + fl + r_c2(units[(s, fl)])).encode()).hexdigest()[:12]) for s, fl in keys]
    t0 = time.time()
    with ThreadPoolExecutor(a.jobs) as ex:
        built = list(ex.map(w8_score.compile_one, tasks))
    need = [(r, obj) for k, (obj, _l) in zip(keys, built) if obj for r in units[k] if not r.get("sym")]
    found = dict(zip([r["va"] for r, _o in need], corpusmod.resolve_symbols(corp.head, need)))
    res = {}
    for k, (obj, log) in zip(keys, built):
        for r in units[k]:
            if obj is None:
                lines = (log or "").strip().splitlines()
                err = next((l.strip() for l in lines if " error " in l), lines[0] if lines else "cl failed")
                res[r["va"]] = dict(status="CL-ERROR", err=err[:160])
            else:
                sym, how = r.get("sym"), None
                if not sym:
                    sym, how = pick_symbol(obj, r, img, found.get(r["va"]))
                res[r["va"]] = dict(score(obj, r, img, sym=sym), sym=sym) if sym else dict(status="NO-SYMBOL")
                if how:
                    res[r["va"]]["how"] = how
                if res[r["va"]]["status"] == "MATCH" and asm_body(r["src"], r["va"], sym):
                    res[r["va"]]["status"] = "ASM"        # the bytes match, but the source is assembly, not C++
    out = [dict(va=r["va"], size=r["size"], fstatus=r["status"], c2=r["c2"], src=r.get("src"),
                flags=" ".join([r["flags"]] + r.get("inc", []) + corp.head.get("src_inc", [])),
                **res.get(r["va"], dict(status="NO-SOURCE"))) for r in rows]
    print("  c2 %s: %d functions, %d units in %.0f s" % (rows[0]["c2"] if rows else "-", len(rows), len(keys),
                                                         time.time() - t0), file=sys.stderr)
    return out


def il2c_one(corpus_path, va, outdir):
    """Worker (one process per function, C2_BUILD set): the real source's IL at Lower's entry written back as C++ by
    il2c.emit_unit, compiled with the function's real flags, scored. Returns a result dict."""
    import il2c, shutil, tempfile, w8_score
    corp = corpusmod.Corpus(corpus_path)
    r = next(x for x in corp.rows if x["va"] == va)
    cl = r["flags"].split() + r.get("inc", []) + corp.head.get("src_inc", [])
    keep = tempfile.mkdtemp(prefix="lb-il2c-")
    try:
        try:
            unit, il, _body = il2c.emit_unit(r["src"], r["sym"], cl, keep)
        except il2c.Unsupported as e:
            return dict(status="UNSUPPORTED", err=str(e)[:120])
        except SystemExit as e:
            return dict(status="UNSUPPORTED", err=("exit: " + str(e))[:120])
        except Exception as e:
            return dict(status="EMIT-ERROR", err=("%s: %s" % (type(e).__name__, e))[:160])
    finally:
        shutil.rmtree(keep, ignore_errors=True)
    p = os.path.join(outdir, "src", va + ".cpp")
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        f.write(unit)
    fl = " ".join(cl + ["/I" + os.path.dirname(os.path.abspath(r["src"]))])
    obj, log = w8_score.compile_one((p, fl, "lbi_" + hashlib.md5((va + fl + unit).encode()).hexdigest()[:12]))
    if obj is None:
        lines = (log or "").strip().splitlines()
        return dict(status="CL-ERROR", err=next((l.strip() for l in lines if " error " in l), "cl failed")[:160])
    return dict(score(obj, r, corp.image(), sym=r["sym"]), tuples=sum(1 for l in il if l.startswith("I ")))


def run_il2c(a, corp, rows, outdir):
    """--task il2c: the ceiling of a bytes -> IL -> C++ route (exact IL from the real source, written back by il2c)."""
    rows = [r for r in rows if r.get("src") and r.get("sym")]
    t0 = time.time()

    def job(r):
        p = subprocess.run([sys.executable, os.path.abspath(__file__), "_il2c", a.corpus, r["va"], outdir],
                           capture_output=True, text=True, env=dict(os.environ), timeout=900)
        try:
            return json.loads(p.stdout.strip().splitlines()[-1])
        except Exception:
            return dict(status="EMIT-ERROR", err=(p.stderr or p.stdout or "no output")[-160:])
    with ThreadPoolExecutor(a.jobs) as ex:
        got = list(ex.map(job, rows))
    print("  c2 %s: %d functions in %.0f s" % (rows[0]["c2"] if rows else "-", len(rows), time.time() - t0),
          file=sys.stderr)
    return [dict(va=r["va"], size=r["size"], fstatus=r["status"], flags=r["flags"], c2=r["c2"], **g) for r, g in zip(rows, got)]


def r_c2(rs):
    return rs[0]["c2"]


_LIFT = {}


class EmitTimeout(BaseException):
    """(Not an Exception: the rules' `except Exception: continue` took the one alarm and the lift then had no limit.)"""


def _lift_init(head, rows, lift2il, timeout, corpus_path_):
    """A lifting process's state (run_group): the image and every row's mask."""
    import signal, w8_emit

    def _alarm(_sig, _frm):
        raise EmitTimeout()
    signal.signal(signal.SIGALRM, _alarm)
    signal.signal(signal.SIGPROF, _alarm)
    w8_emit.MASKS = {int(r["va"], 16): corpusmod.unpack(r["mask"]) for r in rows}
    eimg = w8_emit.Image(head["image"])
    if lift2il and os.environ.get("L2C_INLINE") == "1":   # opt-in: measured no gain (lift2il.md)
        import il2c_lift                          # the project's byte-exact leaf callees, re-inlined where the
        il2c_lift.INLINE_DB = il2c_lift.inline_db_for(corpusmod.Corpus(corpus_path_), eimg)   # original inlined them
    if lift2il:
        import il2c_lift
        il2c_lift.FIRST[0] = os.environ.get("L2C_FIRST") == "1"      # (_staged: nothing after the first answer)
    _LIFT.update(eimg=eimg, lift2il=lift2il, timeout=timeout)
    if lift2il and os.environ.get("L2C_AUDIT"):   # what the lifter hides, recorded per function (liftaudit.py)
        import liftaudit
        liftaudit.install()


def _lift_row(r):
    """(a result dict when the lift failed, else None; the unit's text; (goto shapes, [(strategy, text)]) or None)."""
    import signal, w8_emit
    va = int(r["va"], 16)
    gv, t0 = None, time.time()
    if _LIFT["lift2il"]:
        import il2c_lift
        il2c_lift._SOFAR[0] = None
    signal.setitimer(signal.ITIMER_PROF, _LIFT["timeout"])       # (its own CPU time: a busy machine cuts nothing off)
    signal.alarm(10 * _LIFT["timeout"])           # one function's lifting may not stall the run (2026-11-25: a quadratic pass)
    try:
        if _LIFT["lift2il"]:                      # bytes -> full IL at Lower's entry (lift2il) -> C++ (il2c)
            import il2c_lift
            text, _lf = il2c_lift.unit(_LIFT["eimg"], va, r["size"], corpusmod.unpack(r["mask"]), flags=r["flags"])
            if getattr(_lf, "goto_shapes", None):
                gv = (_lf.goto_shapes, _lf.goto_variants)
            elif getattr(_lf, "alt_variants", None):
                gv = ([], _lf.alt_variants)
        else:
            text, _fn = w8_emit.emit_one(_LIFT["eimg"], va, r["size"])
    except EmitTimeout:
        got = il2c_lift._SOFAR[0] if _LIFT["lift2il"] else None
        if got and got[0] == va and got[1]:       # the versions there were by then count
            return None, got[1][0][1], (got[2] or [], list(got[1]))
        return dict(status="TIMEOUT", err="lifting took over %d s" % _LIFT["timeout"]), None, None
    except Exception as e:                        # the lifter's own failures are a result, not a crash
        st = "UNSUPPORTED" if type(e).__name__ == "Unsupported" else "EMIT-ERROR"
        if st == "UNSUPPORTED" and (str(e).startswith("EH funclet") or hasattr(e, "parent")):
            st = "FRAGMENT"                       # an unwind funclet, a handler, a later part: covered by the function it is part of
        return dict(status=st, err="%s: %s" % (type(e).__name__, str(e)[:120])), None, None
    finally:
        signal.setitimer(signal.ITIMER_PROF, 0)
        signal.alarm(0)
        if os.environ.get("L2C_AUDIT") and _LIFT["lift2il"]:
            import liftaudit
            liftaudit.save(r["va"], time.time() - t0, locals().get("text"), gv, repr(sys.exc_info()[1]))
    return None, text, gv


_BUILD = {}
SECOND_FAR = float(os.environ.get("L2C_FAR", "60"))   # _second's early stop: regionjoin.cost of the closest text
VARIANT_BUDGET = float(os.environ.get("L2C_VARIANT_BUDGET", "60"))   # seconds (clbatch.now) of variants per row


def _first_only():
    """Is only the first answer lifted and compiled (L2C_FIRST: _staged)?"""
    return os.environ.get("L2C_FIRST") == "1"


def _ranked(vs):
    """The variants in the order they are tried. L2C_VARIANT_RANK=FILE (JSON name -> rows it matched elsewhere, from
    tools/vrank.py): the most-winning first, the lifter's own order among ties; L2C_VARIANT_MIN=N also leaves out the
    variants with fewer than N wins."""
    path = os.environ.get("L2C_VARIANT_RANK")
    if not path:
        return vs
    if "rank" not in _BUILD:
        _BUILD["rank"] = json.load(open(path))
    rank, lo = _BUILD["rank"], int(os.environ.get("L2C_VARIANT_MIN", "0"))
    return sorted((v for v in vs if rank.get(v[0], 0) >= lo), key=lambda v: -rank.get(v[0], 0))


def _build_init(corpus_path):
    os.environ.setdefault("W8_CL_TIMEOUT", "90")   # (a version some rewrite sends cl's memory into gigabytes with: 00f715d0)
    _BUILD["img"] = corpusmod.Corpus(corpus_path).image()


def _build_row(w):
    """_build_row1, a failure of which is its row's result and not the run's end."""
    try:
        got = _build_row1(w)
        return _search_row(w, *got) if os.environ.get("L2C_SEARCH", "0") != "0" and not _first_only() else got
    except Exception as e:
        import traceback
        traceback.print_exc()
        return w[0]["va"], dict(status="EMIT-ERROR", err="scoring: %s: %s" % (type(e).__name__, str(e)[:100])), None


def _vlog(r, text, sc, obj, name=None):
    """L2C_VLOG=DIR: every version compiled, with its code and score, a line each in DIR/VA.jsonl (what the search saw,
    and when: for measuring the search)."""
    d = os.environ.get("L2C_VLOG")
    if not d:
        return
    import w8_diff
    x = dict(t=round(time.time(), 2), cpu=round(sum(os.times()[:4]), 2), text=text)
    if name:
        x["name"] = name
    if obj:
        x.update(status=sc["status"], ins=sc.get("ins"), bdiff=sc.get("bdiff"))
        try:
            mine, rels = w8_diff.ours_bytes(obj, int(r["va"], 16))[:2]
            x.update(code=bytes(mine).hex(), rels=list(rels))
        except RuntimeError:
            pass
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, r["va"] + ".jsonl"), "a") as f:
        f.write(json.dumps(x) + "\n")


class _Versions:
    """A row's versions, compiled in groups ahead of the loops that ask for them (clbatch.Texts) and scored: v(text) ->
    lbench's score or None. The objects are removed once scored (the compile cache has them)."""

    def __init__(self, w, img):
        import clbatch
        r, (p, fl, _tag), _gv, name = w
        self.row, self.img = r, img
        # (the process in the tag: two runs over the same rows removed each other's objects)
        self.texts = clbatch.Texts(p[:-4], fl, lambda t: "lb%d_%s" % (os.getpid(), hashlib.md5(
            (name + r["va"] + fl + r["c2"] + t).encode()).hexdigest()[:12]))
        self.has, self.ahead, self.close = self.texts.has, self.texts.ahead, self.texts.close
        self.codes, self.scores, self.listing = {}, {}, None        # (each version's code: regionjoin)

    def _keep(self, text, obj):
        import w8_diff
        try:
            mine, rels = w8_diff.ours_bytes(obj, int(self.row["va"], 16))[:2]
            self.codes[text] = (bytes(mine).rstrip(b"\xcc"), tuple(rels))
        except RuntimeError:
            pass

    def look(self, text):
        """regionjoin.Listing.wrong of a version compiled here, or None."""
        if text not in self.codes:
            return None
        if self.listing is None:
            import regionjoin
            va, size = int(self.row["va"], 16), self.row["size"]
            self.listing = regionjoin.Listing(bytes(self.img.bytes_at(va, size)), va, corpusmod.unpack(self.row["mask"]))
        return self.listing.wrong(*self.codes[text])

    def build(self, text):
        """(score or None, cl's output)"""
        import clbatch
        if text in self.scores:
            return self.scores[text], ""
        obj, log = self.texts.build(text)
        if not obj:
            _vlog(self.row, text, None, None)
            return None, log
        try:
            sc = score(obj, self.row, self.img)
            self._keep(text, obj)
            _vlog(self.row, text, sc, obj)
            self.scores[text] = sc
            return sc, log
        finally:
            clbatch.drop(obj)

    def __call__(self, text):
        return self.build(text)[0]


class _Last:
    """The version group nearmiss compiles through, which also writes what it compiled to the version log (_vlog)."""

    def __init__(self, texts, row, start):
        self.texts, self.row, self.start, self.text, self.ahead = texts, row, start, None, texts.ahead

    def build(self, text):
        self.text = text
        return self.texts.build(text)

    def score(self, obj, img):
        sc = score(obj, self.row, img)
        if os.environ.get("L2C_VLOG"):
            _vlog(self.row, self.text, sc, obj, "near:" + hashlib.md5(self.start.encode()).hexdigest()[:8])
        return sc


def _build_row1(w):
    vers = _Versions(w, _BUILD["img"])
    try:
        return _build_row2(w, vers)
    finally:
        vers.close()


def _build_row2(w, vers):
    """Compile and score one lifted row: (va, result, the text kept when it is a variant's, else None). A lift with
    variants (goto-free rewrites, alternative readings: lift2il.md "No goto") is compiled in their order until one
    matches, else the closest is kept; a lift with gotos and no match is UNSUPPORTED unless L2C_ALLOWGOTO=1."""
    import clbatch, regionjoin, w8_score
    r, (p, fl, tag), gv, name = w
    img = _BUILD["img"]
    obj, log = w8_score.compile_one((p, fl, tag))
    if obj is None:
        lines = (log or "").strip().splitlines()
        err = next((l.strip() for l in lines if " error " in l), lines[0] if lines else "cl failed")
        first = dict(status="CL-ERROR", err=err[:160])
    else:
        first = score(obj, r, img)
        _vlog(r, gv[1][0][1] if gv else "", first, obj)
        if gv:
            vers._keep(gv[1][0][1], obj)
            vers.scores[gv[1][0][1]] = first
        os.remove(obj)
    if gv is None:
        if os.environ.get("L2C_MATRIX") == "1":
            _matrix(w, first, [("plain", open(p).read().rstrip("\n"))])
        return r["va"], first, None
    shapes, vs = gv
    best = (first, vs[0][0], vs[0][1])
    if os.environ.get("L2C_MATRIX") == "1":
        _matrix(w, first, vs)
    tried = [(first, vs[0][0], vs[0][1])] if first.get("status") == "DIFF" else []
    ntried, t0, c0, clerr, phases = 1, time.time(), clbatch.now(), [], {}
    if obj is None:
        clerr.append([vs[0][0], first["err"][-140:]])
    early = float(os.environ.get("L2C_EARLY_INS", "0"))   # first form this far off (% of instructions aligned): stop
    if regionjoin.on():                            # one limit for all that follows (near's compiles know no other)
        vers.texts.stop = c0 + max(VARIANT_BUDGET, float(os.environ.get("L2C_SECOND", "40")))
    import vorder
    order = None                                  # the versions in the order of what they are worth on this function
    if vorder.on() and not _first_only() and not os.environ.get("L2C_VARIANT_RANK"):
        order = vorder.Order(vs[1:])

    def versions(todo):
        """Compile and score these versions until one matches (True) or the time is up."""
        nonlocal ntried, best
        until = clbatch.now() + VARIANT_BUDGET
        for vname, text in vers.ahead(todo, until, **({"steps": vorder.STEPS} if order else {})):
            if clbatch.now() > until and not vers.has(text):
                break                             # (0070aed0: 30 s a variant, each an internal error of cl's)
            sc, _log = vers.build(text)
            ntried += 1
            if order:
                w_ = vers.look(text)
                order.tell(vname, w_ and w_[0], w_ and regionjoin.cost(w_))
            if sc is None:                        # (which forms cl refuses, and why: a rewrite's bug shows nowhere else)
                clerr.append([vname, next((l.split(": ", 1)[-1].strip()[:140] for l in (_log or "").splitlines()
                                           if " error " in l), "cl failed")])
                continue
            if sc["status"] == "DIFF":
                tried.append((sc, vname, text))
            if sc["status"] == "MATCH" or best[0].get("status") != "DIFF" or \
                    sc.get("bdiff", 1 << 30) < best[0].get("bdiff", 1 << 30):
                best = (sc, vname, text)
            if sc["status"] == "MATCH":
                return True
        return False
    if os.environ.get("L2C_MATRIX") != "1" and first.get("status") != "MATCH" and not _first_only() and \
            not (first.get("status") == "DIFF" and (first.get("ins") or 0) < early):
        if order and tried:
            w_ = vers.look(vs[0][1])
            order.tell(vs[0][0], w_ and w_[0], w_ and regionjoin.cost(w_))
        second = float(os.environ.get("L2C_SECOND", "40")) > 0 and "/Od" not in fl.split() and r["size"] <= 4000
        if not versions(order.items(None if second else 0) if order else _ranked(vs[1:])) and second and tried:
            def rest():
                """The versions left out so far: the best of them when one matches"""
                return best if order and versions(order.items(vorder.LAST)) else None
            got, n2 = _second(r, img, fl, tried, vers, rest, phases)
            ntried += n2
            if got and (got[0].get("status") == "MATCH" or best[0].get("status") == "DIFF"):
                best = got
    x = dict(best[0], goto=shapes, variant=best[1], nvariants=len(vs), ntried=ntried, vsecs=round(time.time() - t0, 1),
             vcpu=round(clbatch.now() - c0, 1), first_ins=first.get("ins"), first_bdiff=first.get("bdiff"))     # what early stopping / ordering is chosen from
    if clerr:
        x["clerr"] = clerr
    if phases:
        x["phases"] = phases
    if best[0].get("status") != "MATCH" and shapes and os.environ.get("L2C_ALLOWGOTO") != "1":
        x["result"] = x.get("status")
        x["status"] = "UNSUPPORTED"
        x["err"] = "goto (%s): no goto-free form matches" % ", ".join(sorted(set(shapes)))
    return r["va"], x, best[2]


def _second(r, img, fl, tried, vers, rest, phases):
    """The search after a function's versions, none of which matches: rewrites of the closest one at the instructions that
    differ (nearmiss.py), what several versions have right joined in one text (regionjoin.py), the forms for a register or a
    slot that is another one (regfix2.py) and the lifter's readings (second.py) on the closest versions; and again as long as
    that brings the code closer. rest(): the versions not tried yet, a match or None (they are added to tried).
    -> ((score, name, text) of a match, or of the closest version, or None; how many were compiled).
    phases: the seconds each part took are added to it."""
    import regfix2, regionjoin, schedfix2, second
    from clbatch import now
    va, ntried, t0 = int(r["va"], 16), 0, now()
    data = bytes(img.bytes_at(va, r["size"]))
    more = regionjoin.on()
    budget = float(os.environ.get("L2C_SECOND", "40"))
    names, pool, near_at = {}, [], collections.Counter()

    def near():
        """nearmiss.improve from the closest versions of the pool, when they are near: a little from each, more from the first,
        and further on from one that has been here before"""
        nonlocal ntried
        import nearmiss
        for at, (w, text) in enumerate(regionjoin.closest(pool, 8, 12)):
            if regionjoin.cost(w) > regionjoin.NEAR:
                break
            n = (60, 150, 0)[min(near_at[w[0]], 2)] if not at else 0 if near_at[w[0]] else \
                40 if regionjoin.cost(w) <= 12 and at < 5 else 12
            if not n:
                continue
            near_at[w[0]] += 1
            last = _Last(vers.texts, r, text)
            t, sc, steps, k = nearmiss.improve(text, va, r["size"], data, corpusmod.unpack(r["mask"]), last,
                                               lambda o: last.score(o, img), n, fast="/fp:fast" in fl)
            ntried += k
            name = ">".join([names.get(text, "")] + ["near"] + [x.split("@")[0] for x in steps])
            if sc and sc["status"] == "MATCH":
                return sc, name, t
            if steps:                              # closer: it takes part in what follows
                sc = vers(t)
                w = vers.look(t)
                if sc and w:
                    names.setdefault(t, name)
                    pool.append((w, t))
                    tried.append((sc, name, t))
        return None

    def timed(what, fn, *args):
        """fn(*args), its seconds under `what` in the row's `phases`"""
        t = now()
        try:
            return fn(*args)
        finally:
            phases[what] = round(phases.get(what, 0) + now() - t, 2)

    def both():
        nonlocal ntried
        got = timed("near", near)
        if not got:
            got, k, _p = timed("join", joined)
            ntried += k
        return got

    def joined():
        return regionjoin.join(tried, vers, vers.look, float(os.environ.get("L2C_JOIN_S", "15")), pool=pool, names=names)

    def readings():
        nonlocal tried, ntried, pool
        got = None
        if os.environ.get("L2C_REGFIX2", "1") == "1":
            got, k = regfix2.closest(tried, va, vers, data)
            ntried += k
        if not got:
            extra = None
            if os.environ.get("L2C_SCHED2", "1") == "1":
                ins = schedfix2.disasm(data, va)
                extra = lambda t: schedfix2.forms(t, ins)
            got, k, tried = second.climb(tried, va, vers, budget, extra=extra)
            ntried += k
        return got
    if not more:
        return rest() or readings(), ntried

    def add(more_):
        have = {t for _w, t in pool}
        for _s, n_, t in more_:
            names.setdefault(t, n_)
            w = None if t in have else vers.look(t)
            if w:
                pool.append((w, t))
    far = lambda: min((regionjoin.cost(w) for w, _t in pool), default=0)
    add(tried)
    phases["cost"] = [far()]                       # (how far off the closest was before each part)
    got, was = both(), None
    late = got or far() <= SECOND_FAR              # further off than that with the right parts joined: not found by what follows
    if not got:
        phases["cost"].append(far())
    if not got and late:
        n_ = len(tried)
        got = timed("rest", rest)
        if not got and len(tried) > n_:
            add(tried[n_:])
            got = both()
    while not got and late and pool and (was is None or far() < was) and now() - t0 < 2 * budget:
        was = far()
        phases["cost"].append(was)
        have = {t for _s, _n, t in tried}
        tried = tried + [x for x in ((vers(t), names.get(t, ">joined"), t) for _w, t in regionjoin.closest(pool, 5, 1 << 30)
                                      if t not in have) if x[0]]
        got = timed("readings", readings)
        if not got:
            add(tried)
            got = both()
    # the closest is what the row keeps; not a joined one: only a match shows that its parts fit together
    kept = regionjoin.closest([x for x in pool if "joined" not in names.get(x[1], "joined")], 1, 0) if not got else ()
    if kept:
        w, t = kept[0]
        sc = vers(t)
        if sc:
            got = (dict(sc, cost=regionjoin.cost(w)), names[t], t)
    return got, ntried


def _matrix(w, first, vs):
    """L2C_MATRIX=1: every variant of a row and the nested (l2c_nest) / folded (foldtmp) forms of its first ones
    compiled, none stopping at a match -> OUT/matrix/VA.json.gz [[name, status, bytes that differ, text], ..]: what each
    form would score as the lift's own text, for choosing the default."""
    import gzip, foldtmp, l2c_nest
    r, (p, fl, _tag), _gv, name = w
    img, va = _BUILD["img"], int(r["va"], 16)
    todo, extra = list(vs), []
    for n_, t_ in vs[:8]:
        for how, fn in (("nest", l2c_nest.nest), ("nargs", lambda t: l2c_nest.nest(t, "args")),
                        ("fold", lambda t: foldtmp.fold(t, "all")), ("tests", lambda t: foldtmp.fold(t, "call")),
                        ("nf", lambda t: foldtmp.fold(l2c_nest.nest(t) or t, "all"))):
            try:
                x = fn(t_)
            except Exception:
                x = None
            if x:
                extra.append((n_ + ">" + how, x))
    out, seen, t0 = [[vs[0][0], first.get("status"), first.get("bdiff"), vs[0][1]]], {vs[0][1].strip(): 0}, time.time()
    vers = _Versions(w, img)
    import clbatch
    until = clbatch.now() + float(os.environ.get("L2C_MATRIX_S", "120"))
    for vname, text in vers.ahead(todo[1:] + extra, until, seen):
        if text.strip() in seen:
            k = seen[text.strip()]
            out.append([vname, "=", k, None])
            continue
        if clbatch.now() > until and not vers.has(text):
            out.append([vname, "LATE", None, None])
            continue
        seen[text.strip()] = len(out)
        sc = vers(text) or dict(status="CL-ERROR")
        out.append([vname, sc["status"], sc.get("bdiff"), text])
    vers.close()
    d = os.path.join(os.path.dirname(os.path.dirname(p)), "matrix")
    os.makedirs(d, exist_ok=True)
    with gzip.open(os.path.join(d, r["va"] + ".json.gz"), "wt") as f:
        json.dump(out, f)


def _search_row(w, va_, x, text):
    """_build_row's result taken further (--search N): a near miss's text through nearmiss.improve."""
    import nearmiss
    r, (p, fl, _tag), gv, _name = w
    if x.get("status") not in ("DIFF", "UNSUPPORTED") or "bdiff" not in x:
        return va_, x, text
    img, va = _BUILD["img"], int(r["va"], 16)
    vers = _Versions(w, img)
    try:
        t, sc, steps, n = nearmiss.improve(text if text is not None else open(p).read().rstrip("\n"), va, r["size"],
                                           bytes(img.bytes_at(va, r["size"])), corpusmod.unpack(r["mask"]), vers.texts,
                                           lambda o: score(o, r, img), int(os.environ["L2C_SEARCH"]),
                                           max_dist=int(os.environ.get("L2C_SEARCH_DIST", "24")),
                                           starts=[t_ for _n, t_ in gv[1]] if gv else (), fast="/fp:fast" in fl)
    except Exception as ex:                       # the search's own failure leaves the row as it was
        return va_, dict(x, search_err="%s: %s" % (type(ex).__name__, str(ex)[:120])), text
    finally:
        vers.close()
    if not steps or not sc:
        return va_, dict(x, search_n=n), text
    keep = {k: x[k] for k in ("goto", "variant", "nvariants", "err", "ntried", "vsecs", "first_ins", "first_bdiff") if k in x}
    if sc["status"] == "MATCH":
        keep.pop("err", None)
    elif x["status"] == "UNSUPPORTED":
        sc = dict(sc, status="UNSUPPORTED", result=sc["status"])
    return va_, dict(keep, **dict(sc, search=steps, search_n=n)), t


def _mem_jobs(per_gb=3.0):
    """How many lift workers fit in memory: each loads the corpus and its image (2.7 GB for Spore's 89,000 rows)."""
    try:
        kb = next(int(l.split()[1]) for l in open("/proc/meminfo") if l.startswith("MemAvailable:"))
    except (OSError, StopIteration):
        return 1 << 30                            # (macOS: no /proc; the laptop and Mac runs are small)
    return max(1, int(kb / 1048576 / per_gb))


def _watched(it, work, limit=600):
    """A pool's results, until none comes for `limit` seconds: a worker the system killed (out of memory) loses its
    row and mp.Pool then waits forever. The rows left are reported TIMEOUT."""
    import multiprocessing as mp
    left = {w[0]["va"] for w in work}
    while left:
        try:
            r = it.next(limit)
        except StopIteration:
            return
        except mp.TimeoutError:
            break
        left.discard(r[0])
        yield r
    for va in sorted(left):
        print("  no result for %s (its worker died or hung)" % va, flush=True)
        yield va, dict(status="TIMEOUT", err="its worker died or hung"), None


def run_group(a, corp, rows, outdir):
    """_run_group, the lifter's rows in two goes: every row's first answer (il2c_lift.FIRST writes little more than that
    one), then all versions of the rows it does not match. Only the first go where no more is wanted
    (L2C_VARIANT_BUDGET=0 L2C_SECOND=0). A row gets the status it gets in one go; a matched one's `nvariants` counts what
    was written. L2C_STAGED=0: one go."""
    if getattr(a, "task", "lift") != "lift2il" or os.environ.get("L2C_STAGED", "1") != "1" or any(
            os.environ.get(x) for x in ("L2C_FIRST", "L2C_MATRIX", "L2C_AUDIT", "L2C_VARIANT_RANK")):
        return _run_group(a, corp, rows, outdir)
    search = str(getattr(a, "search", 0) or os.environ.get("L2C_SEARCH", "0")) != "0"
    os.environ["L2C_FIRST"] = "1"
    try:
        out = _run_group(a, corp, rows, outdir)
    finally:
        os.environ.pop("L2C_FIRST")
    if VARIANT_BUDGET == 0 and float(os.environ.get("L2C_SECOND", "40")) == 0 and not search:
        return out
    left = [r for r, x in zip(rows, out) if x.get("status") != "MATCH"]
    more = {x["va"]: x for x in _run_group(a, corp, left, outdir)} if left else {}
    return [more.get(x["va"], x) for x in out]


def _run_group(a, corp, rows, outdir):
    if getattr(a, "task", "lift") == "src":
        return run_src(a, corp, rows, outdir)
    if getattr(a, "task", "lift") == "il2c":
        return run_il2c(a, corp, rows, outdir)
    lift2il = getattr(a, "task", "lift") == "lift2il"
    import w8_score
    img = corp.image()
    import flagfix                                # a row's flags as its own code shows them (/arch:SSE, /EHsc, /GS-)
    for r in rows:
        if r["status"] not in ("matching", "matched"):
            r["flags"] = flagfix.fix(r["flags"], bytes(img.bytes_at(int(r["va"], 16), r["size"])), int(r["va"], 16),
                                     r["c2"])
    srcdir = os.path.join(outdir, "src")
    os.makedirs(srcdir, exist_ok=True)
    tasks, res = [], {}
    gvar = {}                                     # va -> (goto shapes, [(strategy, text)]): lift2il.md "No goto"
    lj = min(a.jobs, _mem_jobs(), len(rows))      # (20 rows for 24 jobs went one at a time on an idle box)
    if lj > 1:                 # lifting is plain CPU: one process per job (it was over half a run)
        import multiprocessing as mp
        pool = mp.get_context("spawn").Pool(lj, _lift_init, (corp.head, rows, lift2il, a.emit_timeout, a.corpus),
                                            maxtasksperchild=500)
        # biggest first, one at a time: a big function's minute does not end the run alone
        order = sorted(range(len(rows)), key=lambda k: -rows[k]["size"])
        it, got = pool.imap(_lift_row, [rows[k] for k in order], chunksize=1), {}
        for k in order:                           # a worker the system killed loses its row and imap waits forever
            try:                                  # (sw1212 at 30 jobs: 30 x 2.7 GB on a 61 GB box, out of memory)
                got[k] = it.next(max(600, 3 * a.emit_timeout))
            except mp.TimeoutError:
                break
        lost = [k for k in order if k not in got]
        for k in lost:
            print("  no lift for %s (its worker died or hung)" % rows[k]["va"], flush=True)
            got[k] = (dict(status="TIMEOUT", err="its lift worker died or hung"), None, None)
        if lost:
            pool.terminate()
        else:
            pool.close()
        pool.join()
        lifted = [got[k] for k in range(len(rows))]
    else:
        _lift_init(corp.head, rows, lift2il, a.emit_timeout, a.corpus)
        lifted = map(_lift_row, rows)
    for r, (bad, text, gv) in zip(rows, lifted):
        if bad is not None:
            res[r["va"]] = bad
            continue
        if gv is not None:
            gvar[r["va"]] = gv
        p = os.path.join(srcdir, r["va"] + ".cpp")
        with open(p, "w") as f:
            f.write(text + "\n")
        fl = r["flags"] + (" /Z7" if lift2il else "")
        tag = "lb%d_%s" % (os.getpid(), hashlib.md5((corp.name + r["va"] + fl + r["c2"] + text).encode()).hexdigest()[:12])
        tasks.append((r, (p, fl, tag)))
    t0 = time.time()
    # one process per job compiles a row's variants and scores them: scoring is Python (disassembly, alignment), and
    # in threads a 5,000-row run was bound by one core (2026-12-10: load 4 of 16)
    work = [(r, t_, gvar.get(r["va"]), corp.name) for r, t_ in tasks]
    os.environ["L2C_SEARCH"] = str(getattr(a, "search", 0) or os.environ.get("L2C_SEARCH", "0"))
    work.sort(key=lambda w: -(w[0]["size"] * (len(w[2][1]) if w[2] else 1)))
    if min(a.jobs, len(work)) > 1:
        import multiprocessing as mp
        pool = mp.get_context("spawn").Pool(min(a.jobs, len(work)), _build_init, (a.corpus,), maxtasksperchild=400)
        built = _watched(pool.imap_unordered(_build_row, work, chunksize=1), work)
    else:
        pool = None
        _build_init(a.corpus)
        built = map(_build_row, work)
    for va_, x, text in built:
        if text is not None:
            with open(os.path.join(srcdir, va_ + ".cpp"), "w") as f:
                f.write(text + "\n")
        res[va_] = x
    if pool is not None:
        pool.terminate()
        pool.join()
    out = []
    for r in rows:
        x = dict(va=r["va"], size=r["size"], fstatus=r["status"], flags=r["flags"], c2=r["c2"], **res[r["va"]])
        out.append(x)
    print("  c2 %s: %d functions in %.0f s" % (r["c2"], len(rows), time.time() - t0), file=sys.stderr)
    return out


def cmd_run(a):
    corp = corpusmod.Corpus(a.corpus)
    if a.same_as:
        vas = [json.loads(l)["va"] for l in open(os.path.join(a.same_as, "results.jsonl"))]
        byva = {r["va"]: r for r in corp.rows}
        rows = [byva[v] for v in vas if v in byva]
    elif a.vas:                                   # an explicit VA list (one hex VA per line), optionally narrowed
        want = set(w.lower().replace("0x", "").zfill(8) for w in open(a.vas).read().split())
        rows = [r for r in corp.rows if r["va"] in want and (not a.status or r["status"] in a.status.split(","))
                and (not a.max_size or r["size"] <= a.max_size) and (not a.min_size or r["size"] >= a.min_size)
                and (not a.flag or a.flag in r["flags"].split())]
        if a.sample and len(rows) > a.sample:
            rows = random.Random(a.seed).sample(rows, a.sample)
        rows.sort(key=lambda r: r["va"])
    else:
        rows = pick(corp, a.status.split(",") if a.status else None, a.sample, a.seed, a.max_size, a.min_size, a.bands)
    tag = a.tag or time.strftime("%m%d-%H%M")
    outdir = a.out or os.path.join(BENCH, corp.name, tag)
    os.makedirs(outdir, exist_ok=True)
    if a.c2:                                      # only this compiler build's rows (a child gets --same-as-list too)
        rows = [r for r in rows if r["c2"] == a.c2]
    builds = sorted({r["c2"] for r in rows})
    ecommit, edirty = emitter_state()
    h_start = lifter_hash()
    if edirty and a.task in ("lift", "lift2il"):
        print("WARNING: the lifters have uncommitted edits; this run measures a working tree, not commit %s"
              % ecommit, file=sys.stderr)
    print("%s: %d functions (%s), builds %s -> %s" % (corp.name, len(rows),
          dict(collections.Counter(r["status"] for r in rows)), builds, outdir), file=sys.stderr)
    with open(os.path.join(outdir, "selection.json"), "w") as f:
        json.dump([r["va"] for r in rows], f)
    for b in builds:                              # msvc.py picks its toolchain at import: one process per build
        env = dict(os.environ, C2_BUILD=c2_name(b))
        argv = [sys.executable, os.path.abspath(__file__), "run", a.corpus, "--c2", b, "--out", outdir, "--task", a.task,
                "--emit-timeout", str(a.emit_timeout), "--search", str(a.search),
                "--jobs", str(a.jobs), "--same-as-list", os.path.join(outdir, "selection.json")]
        subprocess.run(argv, env=env, check=True)
    hashes = {lifter_hash()}
    for b in builds:
        hp = os.path.join(outdir, "part-%s.hash" % b)
        if os.path.exists(hp):
            hashes |= set(open(hp).read().split())
    if len(hashes | {h_start}) > 1 or emitter_state() != (ecommit, edirty):
        print("WARNING: the lifters changed during this run (%s -> %s): its functions mix versions" %
              (ecommit, emitter_state()[0]), file=sys.stderr)
        ecommit = ecommit + "+changed"
    allr = []
    for b in builds:
        allr += [json.loads(l) for l in open(os.path.join(outdir, "part-%s.jsonl" % b))]
    allr.sort(key=lambda x: x["va"])
    with open(os.path.join(outdir, "results.jsonl"), "w") as f:
        for x in allr:
            f.write(json.dumps(x) + "\n")
    summ = summarize(allr)
    summ.update(task=a.task, corpus=corp.name, corpus_file=os.path.abspath(a.corpus), tag=tag, seed=a.seed, sample=a.sample, max_size=a.max_size, bands=a.bands,
                emitter=file_sha(os.path.join(HERE, "w8_emit.py")), emitter_commit=ecommit, emitter_dirty=edirty, when=time.strftime("%Y-%m-%d %H:%M"))
    with open(os.path.join(outdir, "summary.json"), "w") as f:
        json.dump(summ, f, indent=1)
    show(summ)


def emitter_state():
    """(commit of the last change to the lifters, True when they have uncommitted edits): a run of a half-edited emitter
    is not comparable with anything (2026-11-25: band1c measured a rule that was reverted before its commit)."""
    files = ["tools/nearmiss.py", "tools/w8_emit.py", "tools/lift2il.py", "tools/il2c_lift.py", "tools/il2c_od.py", "tools/il2c.py", "tools/w8_diff.py",
             "tools/w8_score.py", "tools/degoto.py", "tools/branchform.py", "tools/srcflow.py", "tools/rejoin.py", "tools/loopform.py", "tools/loopturn.py", "tools/loopcall.py", "tools/refptr.py", "tools/vtstores.py", "tools/iterparam.py", "tools/grouped.py", "tools/argobj.py",
             "tools/objforms.py", "tools/exprform.py", "tools/stmtorder.py", "tools/keptfold.py",
             "tools/structfix.py", "tools/argref.py", "tools/second.py", "tools/regfix2.py", "tools/schedfix2.py",
             "tools/firstpick.py", "tools/structfix2.py", "tools/regcallee.py", "tools/nullout.py", "tools/c89.py",
             "tools/grown.py", "tools/eh_scopes.py", "tools/flagfix.py", "tools/gotofix2.py", "tools/copyfix2.py",
             "tools/textmemo.py", "tools/textre.py", "tools/callregs.py", "tools/calleefacts.py", "tools/callees.py",
             "tools/crtfp.py", "tools/class_forms.py", "tools/xmmregs.py", "tools/x87flow.py", "tools/simd.py",
             "tools/sysins.py", "tools/flowform.py", "tools/iterform.py", "tools/lastform.py", "tools/stepbase.py", "tools/tailscope.py", "tools/valform.py", "tools/fpool.py", "tools/fltform.py", "tools/valplace.py", "tools/basearg.py", "tools/ilcopy.py", "tools/callfold.py", "tools/objvals.py", "tools/calleebody.py", "tools/stubregs.py", "tools/condtemp.py", "tools/insertform.py", "tools/libforms.py", "tools/vecinsert.py", "tools/vecone.py", "tools/vecrange.py", "tools/hashins.py", "tools/leafbody.py", "tools/regionjoin.py", "tools/vorder.py", "tools/vorder.json", "tools/clbatch.py"]
    head = subprocess.run(["git", "log", "-1", "--format=%h", "--"] + files, cwd=ROOT, capture_output=True, text=True).stdout.strip()
    dirty = bool(subprocess.run(["git", "status", "--porcelain", "--"] + files, cwd=ROOT, capture_output=True,
                                text=True).stdout.strip())
    return head, dirty


LIFTER_FILES = ["nearmiss.py", "rereads.py", "structret.py", "framesplit.py", "w8_emit.py", "lift2il.py", "il2c_lift.py", "il2c_od.py", "il2c.py", "w8_diff.py", "w8_score.py", "lift.py",
                "degoto.py", "branchform.py", "srcflow.py", "rejoin.py", "loopform.py", "loopturn.py", "loopcall.py", "refptr.py", "vtstores.py", "iterparam.py", "grouped.py", "argobj.py", "objforms.py", "exprform.py",
                "stmtorder.py", "keptfold.py", "structfix.py", "argref.py", "second.py", "regfix2.py", "nullout.py",
                "schedfix2.py", "firstpick.py", "structfix2.py", "regcallee.py", "c89.py", "grown.py", "eh_scopes.py",
                "flagfix.py", "gotofix2.py", "copyfix2.py", "textmemo.py", "textre.py", "callregs.py",
                "calleefacts.py", "callees.py", "crtfp.py", "class_forms.py", "xmmregs.py", "x87flow.py", "simd.py",
                "sysins.py", "flowform.py", "iterform.py", "lastform.py", "stepbase.py", "tailscope.py", "valform.py", "fpool.py", "fltform.py", "valplace.py", "basearg.py", "ilcopy.py", "callfold.py", "objvals.py", "calleebody.py", "stubregs.py", "condtemp.py", "insertform.py", "libforms.py", "vecinsert.py", "vecone.py", "vecrange.py", "hashins.py", "leafbody.py", "regionjoin.py", "vorder.py", "vorder.json", "clbatch.py"]


def lifter_hash():
    """One hash over the lifter files' bytes as they are now (catches an edit that comes and goes during a run)."""
    h = hashlib.sha256()
    for f in LIFTER_FILES:
        p = os.path.join(HERE, f)
        if os.path.exists(p):
            h.update(open(p, "rb").read())
    return h.hexdigest()[:12]


def file_sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()[:12]


def biggest(rs):
    """The largest MATCH by the original's instruction count, and the largest with at least two conditional branches
    (straight-line code, a run of calls or stores, flatters a lifter)."""
    m = [r for r in rs if r.get("status") == "MATCH" and r.get("rins")]
    top = max(m, key=lambda r: r["rins"], default=None)
    top_cf = max((r for r in m if r.get("rbr", 0) >= 2), key=lambda r: r["rins"], default=None)
    f = lambda r: r and dict(va=r["va"], ins=r["rins"], branches=r["rbr"], size=r["size"])
    return dict(any=f(top), branching=f(top_cf))


def summarize(rows):
    out = {}
    keys = sorted({r["fstatus"] for r in rows}) + sorted({r["fstatus"] + "/" + band(r["size"]) for r in rows}) + ["all"]
    for st in keys:
        rs = [r for r in rows if st == "all" or r["fstatus"] == st or r["fstatus"] + "/" + band(r["size"]) == st]
        c = collections.Counter(r["status"] for r in rs)
        d = [r for r in rs if r["status"] == "DIFF"]
        med = lambda xs: sorted(xs)[len(xs) // 2] if xs else None
        out[st] = dict(n=len(rs), **{k: c.get(k, 0) for k in ("MATCH", "DIFF", "CL-ERROR", "EMIT-ERROR", "NO-SYMBOL", "NO-SOURCE", "UNSUPPORTED", "FRAGMENT", "TIMEOUT")},
                       match_pct=round(100.0 * c.get("MATCH", 0) / max(1, len(rs)), 2),
                       med_ins=med([r["ins"] for r in d]), med_bdiff=med([r["bdiff"] for r in d]),
                       short=sum(1 for r in d if r["osz"] * 2 < r["size"]),
                       same_size=sum(1 for r in d if r["osz"] == r["size"]),
                       near=sum(1 for r in d if r["bdiff"] <= 4 and r["osz"] == r["size"]),
                       cls=dict(collections.Counter(r.get("cls", "?") for r in d).most_common()),
                       biggest=biggest(rs))
    return out


def show(summ):
    print("%s %s (lifter %s, commit %s%s)" % (summ.get("corpus"), summ.get("tag"), summ.get("emitter"),
                                            summ.get("emitter_commit"), ", UNCOMMITTED EDITS" if summ.get("emitter_dirty") else ""))
    print("  %-20s %6s %6s %6s %6s %6s %7s  %6s %6s %6s %6s %6s" % (
        "status", "n", "MATCH", "%", "DIFF", "CLERR", "EMITERR/UNS", "medins", "medbd", "short", "same", "near4"))
    for st, s in summ.items():
        if not isinstance(s, dict):
            continue
        print("  %-20s %6d %6d %6.2f %6d %6d %7d  %6s %6s %6d %6d %6d" % (
            st, s["n"], s["MATCH"], s["match_pct"], s["DIFF"], s["CL-ERROR"], s["EMIT-ERROR"] + s.get("UNSUPPORTED", 0), s["med_ins"],
            s["med_bdiff"], s["short"], s["same_size"], s["near"]))
        if s.get("cls"):
            print("  %-20s   " % "" + "  ".join("%s %d" % kv for kv in s["cls"].items()))
        if st == "all" and s.get("FRAGMENT"):
            print("  %d of the %d are EH cleanup fragments, not functions (FRAGMENT)" % (s["FRAGMENT"], s["n"]))
        b = s.get("biggest") or {}
        if st == "all" and b.get("any"):
            x, y = b["any"], b.get("branching")
            print("  biggest MATCH: %s, %d instructions (%d branches, %d B)%s" % (
                x["va"], x["ins"], x["branches"], x["size"],
                "; with control flow: %s, %d instructions (%d branches)" % (y["va"], y["ins"], y["branches"]) if y else ""))


def cmd_show(a):
    show(json.load(open(os.path.join(a.run, "summary.json"))))


def cmd_compare(a):
    A = {json.loads(l)["va"]: json.loads(l) for l in open(os.path.join(a.a, "results.jsonl"))}
    B = {json.loads(l)["va"]: json.loads(l) for l in open(os.path.join(a.b, "results.jsonl"))}
    both = sorted(set(A) & set(B))
    show(dict(json.load(open(os.path.join(a.a, "summary.json")))))
    show(dict(json.load(open(os.path.join(a.b, "summary.json")))))
    gained = [v for v in both if B[v]["status"] == "MATCH" and A[v]["status"] != "MATCH"]
    lost = [v for v in both if A[v]["status"] == "MATCH" and B[v]["status"] != "MATCH"]
    trans = collections.Counter((A[v]["status"], B[v]["status"]) for v in both if A[v]["status"] != B[v]["status"])
    print("on %d common functions: +%d MATCH, -%d MATCH (regressions)" % (len(both), len(gained), len(lost)))
    for (x, y), n in trans.most_common():
        print("  %-10s -> %-10s %d" % (x, y, n))
    if lost:
        print("  lost:", " ".join(lost[:30]))
    closer = sum(1 for v in both if A[v]["status"] == B[v]["status"] == "DIFF" and B[v]["ins"] > A[v]["ins"])
    farther = sum(1 for v in both if A[v]["status"] == B[v]["status"] == "DIFF" and B[v]["ins"] < A[v]["ins"])
    print("  DIFF both: ins up %d, down %d" % (closer, farther))
    return 1 if lost else 0


def corpus_path(c):
    """A corpus file, or a corpus name: work/corpus/<name>.jsonl (`lbench.py run mb`)."""
    if os.path.exists(c):
        return c
    p = os.path.join(corpusmod.OUTDIR, c + ".jsonl")
    if os.path.exists(p):
        return p
    sys.exit("lbench: no corpus %s (neither a file nor %s; build it with tools/corpus.py)" % (c, p))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("corpus")
    r.add_argument("--status")
    r.add_argument("--sample", type=int, default=300, help="functions per status (0 = all)")
    r.add_argument("--seed", type=int, default=1)
    r.add_argument("--max-size", type=int)
    r.add_argument("--min-size", type=int)
    r.add_argument("--jobs", type=int, default=4)
    r.add_argument("--task", choices=["lift", "src", "il2c", "lift2il"], default="lift",
                   help="lift: the lifter's unit; src: the function's own source (checks the corpus, classifies its misses)")
    r.add_argument("--emit-timeout", type=int, default=60, help="seconds one function's lifting may take (TIMEOUT)")
    r.add_argument("--search", type=int, default=0, metavar="N", help="lift2il: up to N more compiles on each near "
                   "miss, the rewrites its diff suggests (tools/nearmiss.py; 0: off, 12 is a good bound)")
    r.add_argument("--bands", action="store_true", help="sample per (status, size band): <=64, 65-256, 257-1K, >1K")
    r.add_argument("--tag")
    r.add_argument("--out")
    r.add_argument("--same-as", help="a run directory: lift exactly its functions")
    r.add_argument("--vas", help="a file of VAs (whitespace separated): run exactly those rows (--status / --max-size "
                   "/ --flag narrow them, --sample N takes a random N of them, 0 = all)")
    r.add_argument("--flag", help="with --vas: keep rows whose flags contain this word (e.g. /Od)")
    r.add_argument("--same-as-list", help=argparse.SUPPRESS)
    r.add_argument("--c2", help="only the rows of this compiler build (a corpus build name, e.g. 13.10.3052)")
    s = sub.add_parser("show")
    s.add_argument("run")
    c = sub.add_parser("compare")
    c.add_argument("a")
    c.add_argument("b")
    if sys.argv[1:2] == ["_il2c"]:                # worker: python lbench.py _il2c CORPUS VA OUTDIR
        print(json.dumps(il2c_one(*sys.argv[2:5])))
        return
    a = ap.parse_args()
    if a.cmd == "run":
        a.corpus = corpus_path(a.corpus)
    if a.cmd == "run" and a.same_as_list:
        corp = corpusmod.Corpus(a.corpus)
        byva = {x["va"]: x for x in corp.rows}
        rows = [byva[v] for v in json.load(open(a.same_as_list))]
        rows = [x for x in rows if x["c2"] == a.c2]
        h0 = lifter_hash()
        out = run_group(a, corp, rows, a.out)
        with open(os.path.join(a.out, "part-%s.jsonl" % a.c2), "w") as f:
            for x in out:
                f.write(json.dumps(x) + "\n")
        with open(os.path.join(a.out, "part-%s.hash" % a.c2), "w") as f:
            f.write("%s %s\n" % (h0, lifter_hash()))
        return
    sys.exit({"run": cmd_run, "show": cmd_show, "compare": cmd_compare}[a.cmd](a) or 0)


if __name__ == "__main__":
    main()
