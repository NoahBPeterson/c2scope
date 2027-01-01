# tsweep.bdiff's addend check: a relocated data field is masked in bdiff's keys, addend included, so a draft that reads
# another member of one global than the original (`mov edx, [g+0x84]` against `[g+0x88]`) scored bdiff 0: c2force said
# MATCH, neartriage `match`. The original's address minus our addend must be one number per symbol of ours over the
# function (tsweep.addend_diffs). Compiled: tests/data/addend.c; the originals are its own object with the relocated
# fields given addresses, some of them moved.
import subprocess as _sp, sys as _sys, tempfile as _tf


def _addend_orig(obj, sym, path, base, edit=None, va=0x401000):
    """The function sym of a compiled x86 object as an orig.s: each DIR32 field gets base[symbol] (default
    0x500000) + its addend, each call 0x402000. edit(per-symbol [field values]) may change the values first."""
    import capstone as _cs
    import coff as _coff
    ob = _coff.Object(obj)
    _n, si, off, size = next(f for f in ob.functions if f[0] == sym)
    code = bytearray(ob.sections[si]["data"][off:off + size])
    by = {}
    for r in sorted(ob.sections[si]["relocs"]):
        if off <= r[0] < off + size:
            at = r[0] - off
            if r[2] == 6:                                   # DIR32
                by.setdefault(ob.names[r[1]], []).append([at, int.from_bytes(code[at:at + 4], "little")])
            else:                                           # REL32: a call
                code[at:at + 4] = (0x402000 - (va + at + 4)).to_bytes(4, "little")
    if edit:
        edit(by)
    for name, rows in by.items():
        for at, v in rows:
            code[at:at + 4] = ((base.get(name, 0x500000) + v) & 0xffffffff).to_bytes(4, "little")
    md = _cs.Cs(_cs.CS_ARCH_X86, _cs.CS_MODE_32)
    with open(path, "w") as f:
        for i in md.disasm(bytes(code), va):
            f.write("%08x %s %s\n" % (i.address, i.mnemonic, i.op_str))
    return path


def bdiff_addend_tests():
    import tsweep
    import neartriage as N
    if tsweep.X64:
        skip("bdiff addend check", "x86 only (rip-relative fields are not checked)")
        return
    d = _tf.mkdtemp()
    src = os.path.join(HERE, "tests", "data", "addend.c")
    asm, obj = os.path.join(d, "a.asm"), os.path.join(d, "a.obj")
    _sp.run([_sys.executable, os.path.join(HERE, "tools", "msvc.py"), "cl", "/nologo", "/c", "/O2", "/Gy", "/FAsc",
             "/Fa" + asm, "/Fo" + obj, src], capture_output=True, text=True, cwd=HERE)
    base = {"_g": 0x5e2000, "_h1": 0x5e3010, "_h2": 0x5e1ffc}

    def swap(by):                                           # the first two fields of g exchanged
        by["_g"][0][1], by["_g"][1][1] = by["_g"][1][1], by["_g"][0][1]

    def third(by):                                          # the last field of g reads 4 bytes further
        by["_g"][-1][1] += 4

    def moved(by):                                          # every field of g 8 bytes further: another base, the same
        for r in by["_g"]:
            r[1] += 8

    def parts(fn, edit=None, ours=None):
        o = tsweep.orig_instrs(_addend_orig(obj, fn, os.path.join(d, "o.s"), base, edit))
        L = ours or tsweep.listing_instrs(asm, fn)
        return tsweep._bparts(L, o), L, o
    same = [parts(f)[0] for f in ("_ad_two", "_ad_three", "_ad_globals")]
    check("bdiff addends: a listing against its own object's code with addresses in the fields: 0, no addend row "
          "(three functions; two globals at offset 0 are two symbols)",
          [(p["n"], p["addends"]) for p in same], [(0, 0)] * 3)
    p, L, o = parts("_ad_two", swap)
    rows = tsweep.addend_diffs(L, o)
    check("bdiff addends: two loads of one global's members exchanged count (bdiff 2, both among fields; it was 0), "
          "the rows name the symbol and say exchanged; rdiff does not count them",
          (p["n"], p["fields"], p["addends"], tsweep.bdiff(L, o), sorted({r[0] for r in rows}), [r[5] for r in rows],
           sorted(r[3] for r in rows) == sorted(r[4] for r in rows), tsweep.rdiff(L, o)),
          (2, 2, 2, 2, ["_g"], [True, True], True, 0))
    p3, L3, o3 = parts("_ad_three", third)
    rows = tsweep.addend_diffs(L3, o3)
    check("bdiff addends: one of three fields at another offset: 1, the row has both addends (the majority's base)",
          (p3["n"], p3["addends"], [(r[0], r[4] - r[3], r[5]) for r in rows]), (1, 1, [("_g", 4, False)]))
    check("bdiff addends: every field of the symbol moved alike is another address of the symbol, not a difference",
          (parts("_ad_three", moved)[0]["n"], parts("_ad_two", moved)[0]["n"]), (0, 0))
    Lo = N.read_obj(obj, "_ad_two")[0]
    check("bdiff addends: the same from the object (the relocations' symbols)",
          (tsweep._bparts(Lo, o)["addends"], tsweep._bparts(Lo, parts("_ad_two")[2])["addends"]), (2, 0))
    L.relocs = False
    check("bdiff addends: no check where our side does not know its relocations", tsweep._bparts(L, o)["n"], 0)
    L.relocs = True
    # neartriage: `values` with the symbol and the offsets instead of `match`; two orig.s listings: no names, no check
    r = N.triage(o, L)
    r0 = N.triage(parts("_ad_two")[2], L)
    r3 = N.triage(o3, L3)
    oo = tsweep.orig_instrs(_addend_orig(obj, "_ad_two", os.path.join(d, "o2.s"), base))
    r2 = N.triage(o, oo)
    check("neartriage: a draft reading the members the other way round is `values` (bdiff 2), with the symbol and the "
          "offsets; the unchanged one stays `match`; two orig.s listings (no symbols): as before, no addend row",
          (r["class"], r["bdiff"], "_g" in r.get("addend_text", ""), "exchanged" in r.get("addend_text", ""),
           r0["class"], r0["bdiff"], r0["addends"], r3["class"], r3["components"].get("values"),
           r2["addends"], "addend_text" in r2),
          ("values", 2, True, True, "match", 0, [], "values", 1, [], False))
    # c2force: the residual's class and line; no MATCH for a draft reading another member (a traced compile)
    import c2force as C
    rc = C.residual_class(L3, o3)
    check("c2force residual: the addend difference is class `fields`, its line names the symbol",
          (rc["class"], any("_g" in x and "relocated field" in x for x in rc["detail"])), ("fields", True))
    js = os.path.join(d, "j.json")
    _addend_orig(obj, "_ad_three", os.path.join(d, "o3.s"), base, third)
    q = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), src, "--func", "_ad_three", "--asm-vs",
                 os.path.join(d, "o3.s"), "--json", js, "--derive", "scratch", "--", "/O2", "/Gy"],
                capture_output=True, text=True, cwd=HERE)
    if VERBOSE:
        print(q.stdout[-3000:], q.stderr[-2000:])
    try:
        import json as _json
        j = _json.load(open(js))
    except Exception as e:
        j = {"verdict": "%s: %s" % (type(e).__name__, e)}
    check("c2force: a draft that reads another member of the global than the original is no MATCH (it was, exit 0)",
          (q.returncode != 0, j.get("verdict") != "MATCH", (j.get("bdiff") or 0) > 0, "# verdict: MATCH" in q.stdout),
          (True, True, True, False))


bdiff_addend_tests()
