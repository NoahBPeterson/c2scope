# c2force (docs/c2/c2force.md, ticket T32): ChoosePhysReg's register forced for named webs. tests/data/c2force/force.c
# on the current C2_BUILD (the same outcomes on 15.00, 14.00, 13.10.3077 and 13.10.3052), plus the offline check of
# every build's decision point (no compile). The forced builds are linked with tests/data/c2force/driver.c and run:
# their output must equal the unforced build's.
import re as _re, subprocess as _sp, sys as _sys, tempfile as _tf


def _c2force(*args):
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py")] + list(args), capture_output=True,
                text=True, cwd=HERE)
    if VERBOSE:
        print(r.stdout[-3000:], r.stderr[-2000:])
    return r.stdout + r.stderr


def _to_end(ins):
    """The instructions up to the function's last ret: the first one no earlier jump goes past (cl 12.00 copies a short
    epilogue, so its first ret is often not the last)."""
    far = 0
    for i in ins:
        yield i
        if i.mnemonic[0] == "j" and i.op_str.startswith("0x"):
            far = max(far, int(i.op_str, 16))
        if i.mnemonic == "ret" and far <= i.address:
            return


def _orig_listing(obj, sym, path):
    """A forced object's function as an --asm-vs listing (capstone, to its end): the 'original' of a derive probe."""
    import capstone as _cs
    _sys.path.insert(0, os.path.join(HERE, "tools"))
    import coff as _coff
    secs, syms, _ = _coff.parse_coff(obj)
    si, off = syms[sym]
    md = _cs.Cs(_cs.CS_ARCH_X86, _cs.CS_MODE_32)
    with open(path, "w") as f:
        for i in _to_end(md.disasm(secs[si]["data"][off:], off)):
            f.write("%08x %s %s\n" % (i.address, i.mnemonic, i.op_str))
    return path


def _dirs(out):
    """{VAR=REG: 'applied' / 'same' / 'REFUSED <reason word>' / 'not reached'} from c2force's directive lines."""
    d = {}
    for m in _re.finditer(r"^  reg (\S+)\s+(\S+)\s+(applied|REFUSED|not reached)(.*)$", out, _re.M):
        k = "%s=%s" % (m.group(1), m.group(2))
        if m.group(3) == "REFUSED":
            w = _re.search(r"kept \S+; (\w+)", m.group(4))
            d[k] = "REFUSED " + (w.group(1) if w else "?")
        elif m.group(3) == "applied":
            d[k] = "same" if "already" in m.group(4) else "applied"
        else:
            d[k] = "not reached"
    return d


# cl 12.00 (VC6 SP5) keeps no register for sum's i and a (the loop counts a copy of n down), so its lines name other webs
V6 = c2build.name() == "12.00.8966"
NOGS = "VC6's cl has no /GS (warning D4002, the option is ignored): no buffer, no cookie"


def c2force_tests():
    import glob as _glob
    out = _c2force("--hookchk")
    rows = dict(_re.findall(r"^(\S+)\s+(ok|.+)$", out, _re.M))
    check("c2force --hookchk: the decision point of 14.00, 15.00, 13.10.3077, 13.10.3052 (offline)",
          [rows.get(b) for b in ("14.00", "15.00", "13.10.3077", "13.10.3052")], ["ok"] * 4)
    if lacking("regs") or X64 or ARCH:
        skip("c2force: forced compiles (10 checks)", lacking("regs") or "x86 Color only")
        return
    if not (_c2b.get("force") if _c2b.table() is not None else True):
        skip("c2force: forced compiles (10 checks)", "no decision point in this build's table (key \"force\")")
        return
    src = os.path.join(HERE, "tests", "data", "c2force", "force.c")
    drv = os.path.join(HERE, "tests", "data", "c2force", "driver.c")
    if V6:
        # the shift is `rasim regs SNAP pref:s:esi`'s answer on the unforced trace, checked here against it
        out = _c2force(src, "--func", "sum", "--force", "reg:s=esi", "--force", "reg:t166=eax", "--force", "reg:n=xmm0",
                       "--force", "reg:t=esp", "--force", "reg:a=ebx", "--force", "reg:zz=ebx", "--run", drv)
        check("c2force sum (12.00): s=esi applied; t166=eax interferes (t169 holds it), n=xmm0 class, t=esp reserved; a "
              "(no web), zz not reached", (_dirs(out), bool(_re.search(r"reg t166 .* interferes: t169 holds it", out))),
              ({"s=esi": "applied", "t166=eax": "REFUSED interferes", "n=xmm0": "REFUSED class", "t=esp": "REFUSED reserved",
                "a=ebx": "not reached", "zz=ebx": "not reached"}, True))
        import tempfile as _tf0
        sn = os.path.join(_tf0.mkdtemp(prefix="c2force_sum_"), "s.json")
        tool("regs", src, "--func", "sum", "--export", sn)
        r = subprocess.run([c2build.exe(os.path.join(HERE, "tools", "c2rs", "target", "release", "rasim")), "regs", sn, "pref:s:esi"], capture_output=True, text=True).stdout
        pred = dict(_re.findall(r"^\s+\d+\s+(\S+)\s+\S+\s+\S+\s.*<- was (\S+)", r, _re.M))
        m = _re.search(r"^# registers that moved \(regs, unforced -> forced\): (.*)$", out, _re.M)
        moved = dict(x.split(" ") for x in _re.findall(r"\S+ \S+->\S+", m.group(1))) if m else {}
        check("c2force sum (12.00): the others shift as rasim pref:s:esi predicts (t166 ecx, t edx), same 27 instructions",
              (moved, sorted(pred) == sorted(moved), bool(_re.search(r"bdiff \d+ \(27 -> 27 instructions\)", out))),
              ({"s": "ecx->esi", "t166": "edx->ecx", "t": "esi->edx"}, True, True))
    else:
        out = _c2force(src, "--func", "sum", "--force", "reg:i=esi", "--force", "reg:a=eax", "--force", "reg:n=xmm0",
                       "--force", "reg:t=esp", "--force", "reg:k=ebx", "--force", "reg:zz=ebx", "--run", drv)
        check("c2force sum: i=esi applied; a=eax interferes, n=xmm0 class, t=esp reserved; k, zz not reached",
              _dirs(out), {"i=esi": "applied", "a=eax": "REFUSED interferes", "n=xmm0": "REFUSED class",
                           "t=esp": "REFUSED reserved", "k=ebx": "not reached", "zz=ebx": "not reached"})
        check("c2force sum: a's eax is held by the coloured neighbour t132",
              bool(_re.search(r"reg a .* interferes: t132 holds it", out)), True)
        m = _re.search(r"^# registers that moved \(regs, unforced -> forced\): (.*)$", out, _re.M)
        check("c2force sum: the others shift as rasim pref:i:esi predicts (t132 eax, s ecx, t edx), same 28 instructions",
              (m.group(1) if m else None, bool(_re.search(r"bdiff \d+ \(28 -> 28 instructions\)", out))),
              ("i eax->esi t132 ecx->eax s edx->ecx t esi->edx", True))
    check("c2force sum: the forced program prints what the unforced one prints",
          bool(_re.search(r"^# run driver\.c: unforced rc 0, forced rc 0, outputs EQUAL", out, _re.M)), True)
    out = _c2force(src, "--func", "bytes", "--force", "reg:c=esi")
    check("c2force bytes: c (a byte value) refused esi: no byte form", _dirs(out), {"c=esi": "REFUSED byte"})
    out = _c2force(src, "--func", "bytes", "--force", "reg:c=ebx", "--run", drv)
    check("c2force bytes: c=ebx applied, and the program's output is unchanged",
          (_dirs(out), bool(_re.search(r"outputs EQUAL", out))), ({"c=ebx": "applied"}, True))
    out = _c2force(src, "--func", "across", "--force", "reg:x=eax")
    check("c2force across: x lives across a call: eax refused (clobbered, no coloured neighbour has it)",
          (_dirs(out), bool(_re.search(r"interferes: no coloured neighbour has it: a call", out))),
          ({"x=eax": "REFUSED interferes"}, True))
    out = _c2force(src, "--func", "across", "--force", "reg:y=ebp", "--", "/Oy-")
    check("c2force across /Oy-: ebp refused (the frame pointer)", _dirs(out), {"y=ebp": "REFUSED reserved"})
    # constants kept in registers (immediate candidates): named by value, k0 / k-1, as well as imm0 (every constant)
    held = "eax" if V6 else "esi"                  # a register another web holds over k-1's range: n's (12.00: g2's copy)
    out = _c2force(src, "--func", "consts", "--force", "reg:k0=ebp", "--force", "reg:k-1=" + held, "--force", "reg:k7=ebx",
                   "--force", "reg:k0#2=ecx", "--run", drv)
    check("c2force consts: the zero's web (k0) into ebp applied, run equal; k-1 esi refused interferes (n holds it); "
          "k7 (no such constant web) and k0#2 (one colouring) not reached",
          (_dirs(out), bool(_re.search(r"outputs EQUAL", out)), bool(_re.search(r"k0#2 .*k0 has 1 colourings", out))),
          ({"k0=ebp": "applied", "k-1=" + held: "REFUSED interferes", "k7=ebx": "not reached", "k0#2=ecx": "not reached"},
           True, True))
    import tempfile as _tf
    keep = _tf.mkdtemp(prefix="c2force_consts_")
    _c2force(src, "--func", "consts", "--force", "reg:k-1=ebp", "--keep", keep)
    orig = _orig_listing(os.path.join(keep, "forced", "force.obj"), "_consts", os.path.join(keep, "orig_consts.s"))
    out = _c2force(src, "--func", "consts", "--asm-vs", orig, "--derive", "reg")
    check("c2force consts --asm-vs: regmap names the constants' registers by value; `reg k-1 ebp` derived, bdiff 0",
          (bool(_re.search(r"^#   reg _consts k-1 ebp$", out, _re.M)),
           bool(_re.search(r"forced bdiff 0 rdiff 0$", out, _re.M))), (True, True))
    # M&B 0x448eb0 / 0x49fa10 (C1001 in another function): the reg hook looped over fdir to the file's line count,
    # past its 64 entries, and a reg line after line 64 was `bad`. 700 lines of other kinds, then the reg line.
    big = os.path.join(_tf.mkdtemp(prefix="c2force_big_"), "big.c2force")
    with open(big, "w") as f:
        f.writelines("slot _nosuch x%d -4\n" % i for i in range(600))
        f.writelines("scratch _nosuch t%d eax\n" % i for i in range(100))
        f.write("reg _sum %s esi\n" % ("s" if V6 else "i"))
    out = _c2force(src, "--func", "sum", "--directives", big)
    check("c2force: 701 directive lines (600 slot, 100 scratch for another function, then reg): no crash, the reg "
          "line applied", (_dirs(out), "compile failed" in out), ({"s=esi" if V6 else "i=esi": "applied"}, False))


c2force_tests()


def _slots(out):
    """{VAR=OFF: 'applied' / 'same' / 'REFUSED <reason word>' / 'not reached'} from c2force's slot lines."""
    d = {}
    for m in _re.finditer(r"^  slot (\S+)\s+(\S+)\s+(applied|REFUSED|not reached)(.*)$", out, _re.M):
        k = "%s=%s" % (m.group(1), m.group(2))
        if m.group(3) == "REFUSED":
            w = _re.search(r": (\w[\w-]*)", m.group(4))
            d[k] = "REFUSED " + (w.group(1) if w else "?")
        elif m.group(3) == "applied":
            d[k] = "same" if "already" in m.group(4) else "applied"
        else:
            d[k] = "not reached"
    return d


def c2force_slot_tests():
    """T32 M2: frame slots moved after the packer (tests/data/c2force/slots.c, slotdrv.c), every legality rule; the
    applied cases are linked with slotdrv.c and run (outputs equal)."""
    if lacking("regs") or X64 or ARCH:
        skip("c2force slots (6 checks)", lacking("regs") or "x86 only")
        return
    if not (_c2b.get("force", {}).get("slot") if _c2b.table() is not None else True):
        skip("c2force slots (6 checks)", "no slot decision point in this build's table (force.slot)")
        return
    src = os.path.join(HERE, "tests", "data", "c2force", "slots.c")
    drv = os.path.join(HERE, "tests", "data", "c2force", "slotdrv.c")
    out = _c2force(src, "--func", "apart", "--force", "slot:x=-12", "--force", "slot:n=-16", "--force", "slot:zz=-16",
                   "--run", drv)
    check("c2force slots apart: x into a's slot applied (x is dead there); n refused param; zz refused missing",
          (_slots(out), bool(_re.search(r"^# slots that moved .*: _x\$\d+ -20->-12$", out, _re.M)),
           bool(_re.search(r"outputs EQUAL", out))),
          ({"x=-12": "applied", "n=-16": "REFUSED param", "zz=-16": "REFUSED missing"}, True, True))
    out = _c2force(src, "--func", "live", "--force", "slot:x=-16")
    check("c2force slots live: x read after ext() conflicts with a: refused overlap",
          _slots(out), {"x=-16": "REFUSED overlap"})
    rs = [_slots(_c2force(src, "--func", "live", "--force", "slot:x=%d" % o)) for o in (-18, -28)]
    check("c2force slots live: x at -18 refused align (4), at -28 refused noslot (outside every colour's slot)",
          rs, [{"x=-18": "REFUSED align"}, {"x=-28": "REFUSED noslot"}])
    out = _c2force(src, "--func", "unsafe", "--force", "slot:x=8")
    check("c2force slots unsafe: x into p's home refused: p (a cdecl call argument only) never shares",
          # (12.00 has no MdmFlagUnsafeForStackPackParams: nothing sets SYM +6 & 4 before the packer; p's conflict with x
          # is in its LiveOnDef set, `slots --func unsafe` shows it)
          (_slots(out), "never shares" in out), ({"x=8": "REFUSED overlap"}, not V6))
    out = "" if V6 else _c2force(src, "--func", "gsbuf", "--force", "slot:x=-20", "--", "/GS")
    # VC7.0 (13.00.9466): /GS adds the cookie only (no buffer ordering, no /GS level in its packer's colours), so the
    # move is checked like any other: x and b are live together
    if V6:
        skip("c2force slots gsbuf /GS: refused gs", NOGS)
    else:
        check("c2force slots gsbuf /GS: refused gs (a /GS buffer; VC7.0: overlap)", _slots(out),
              {"x=-20": "REFUSED overlap" if BUILD == "13.00.9466" else "REFUSED gs"})
    out = _c2force(src, "--func", "swap", "--force", "slot:a=-4", "--force", "slot:b=-8", "--run", drv)
    one = _c2force(src, "--func", "swap", "--force", "slot:a=-4")
    check("c2force slots swap: a and b (live together) swap slots as one layout, run equal; a alone refused overlap",
          (_slots(out), bool(_re.search(r"outputs EQUAL", out)), _slots(one)),
          ({"a=-4": "applied", "b=-8": "applied"}, True, {"a=-4": "REFUSED overlap"}))
    out = _c2force(src, "--func", "swap", "--force", "sswap:a,b", "--run", drv)
    m = _re.search(r"^# sswap a b: slot (\S+) (-?\d+), slot (\S+) (-?\d+)$", out, _re.M)
    check("c2force slots sswap a,b: the pair as two slot lines (each at the other's offset), both applied, run equal",
          (bool(m) and m.group(2) != m.group(4), bool(_re.search(r"^# 2 applied$", out, _re.M)),
           bool(_re.search(r"outputs EQUAL", out))), (True, True, True))
    # a scope number an edit before the function shifted: the one element with the name's stem is taken (renumbered)
    rsrc = os.path.join(HERE, "tests", "data", "c2force", "renum.c")
    lst = _re.search(r"the \d+ elements: (.*)\)", _c2force(rsrc, "--func", "blk", "--force", "slot:zz=-16"))
    el = dict(_re.findall(r"(_a\$\d+)@(-?\d+)", lst.group(1))) if lst else {}
    if len(el) == 1:
        nm, off = next(iter(el.items()))
        old = _re.sub(r"\$(\d+)$", lambda x: "$%d" % (int(x.group(1)) + 7), nm)
        f = os.path.join(_tf.mkdtemp(prefix="c2force_renum_"), "r.c2force")
        open(f, "w").write("slot _blk %s %s\n" % (old, off))
        out = _c2force(rsrc, "--func", "blk", "--directives", f)
        check("c2force slots renumbered: `_a$N+7` (no element has it) takes the one element with the stem `_a$`, at "
              "its own offset (c2's choice), not refused missing",
              (bool(_re.search(r"^# renumbered %s -> %s " % (_re.escape(old), _re.escape(nm)), out, _re.M)),
               "missing" in out), (True, False))
    else:
        check("c2force slots renumbered: renum.c's block local is one element _a$N", sorted(el), ["_a$N"])


c2force_slot_tests()


def _colours(out):
    """{'corder a < b' / 'cwidth ch 4': 'applied' / 'same' / 'REFUSED <reason word>' / 'not reached'}."""
    d = {}
    for m in _re.finditer(r"^  (corder|cwidth) (.+?)\s+(applied|REFUSED|not reached) +(.*)$", out, _re.M):
        k = "%s %s" % (m.group(1), m.group(2))
        if m.group(3) == "REFUSED":
            w = _re.search(r"(?:^|: )([a-z][\w-]*) \(", m.group(4))
            d[k] = "REFUSED " + (w.group(1) if w else "?")
        elif m.group(3) == "applied":
            d[k] = "same" if m.group(4).startswith("already") else "applied"
        else:
            d[k] = "not reached"
    return d


def _moved(out):
    m = _re.search(r"^# slots that moved \(listing, unforced -> forced\): (.*)$", out, _re.M)
    return m.group(1) if m else None


def c2force_colour_tests():
    """Colour order / width (docs/c2/c2force.md "Colours"; tests/data/c2force/colours.c, colourdrv.c): every legality
    rule, both frame kinds, the derive path (a forced listing as the original), and the applied cases run."""
    if lacking("regs") or X64 or ARCH:
        skip("c2force colours (7 checks)", lacking("regs") or "x86 only")
        return
    if not ((_c2b.get("force", {}).get("slot") or {}).get("colour") if _c2b.table() is not None else True):
        skip("c2force colours (7 checks)", "no colour decision point in this build's table (force.slot.colour)")
        return
    src = os.path.join(HERE, "tests", "data", "c2force", "colours.c")
    drv = os.path.join(HERE, "tests", "data", "c2force", "colourdrv.c")
    import tempfile as _tf
    keep = _tf.mkdtemp(prefix="c2force_colours_")
    out = _c2force(src, "--func", "three", "--force", "corder:a<c<b", "--force", "corder:zz<a", "--force", "corder:n<a",
                   "--run", drv, "--keep", keep)
    check("c2force colours three: a<c<b applied (a and b trade places, c stays), run equal; zz missing, n param",
          (_colours(out), _moved(out), bool(_re.search(r"outputs EQUAL", out))),
          ({"corder a < c < b": "applied", "corder zz < a": "REFUSED missing", "corder n < a": "REFUSED param"},
           "_a$ -4->-12 _b$ -12->-4", True))
    out = _c2force(src, "--func", "three", "--force", "corder:b<c<a", "--force", "corder:a<c<b", "--", "/Oy-")
    check("c2force colours three /Oy- (an EBP frame, colour 0 nearest ebp): b<c<a applied in address order; then a<c<b",
          (_colours(out), _moved(out)), ({"corder b < c < a": "applied", "corder a < c < b": "applied"}, "none"))
    if V6:                       # each kind of frame also run: the offset loop's flag is bEsp there, not the step
        out = _c2force(src, "--func", "three", "--force", "corder:b<c<a", "--run", drv, "--", "/Oy-")
        check("c2force colours three /Oy- (12.00): b<c<a alone: b lowest, a highest, run equal",
              (_moved(out), bool(_re.search(r"outputs EQUAL", out))), ("_a$ -12->-4 _b$ -4->-12", True))
    out = _c2force(src, "--func", "twoin", "--force", "corder:x<y")
    check("c2force colours twoin: x and y share one colour: refused same", _colours(out), {"corder x < y": "REFUSED same"})
    out = _c2force(src, "--func", "onechar", "--force", "cwidth:ch=4", "--force", "cwidth:i=2", "--force", "cwidth:i=8",
                   "--force", "cwidth:ch=3", "--run", drv)
    check("c2force colours onechar: ch's 1-byte colour 4 wide applied (-5 -> -8), run equal; i=2 narrower, i=8 align, "
          "ch=3 bad", (_colours(out), _moved(out), bool(_re.search(r"outputs EQUAL", out))),
          ({"cwidth ch 4": "applied", "cwidth i 2": "REFUSED narrower", "cwidth i 8": "REFUSED align",
            "cwidth ch 3": "REFUSED bad"}, "_ch$ -5->-8", True))
    if V6:
        skip("c2force colours gsbuf /GS: refused gs", NOGS)
    else:
        out = _c2force(src, "--func", "gsbuf", "--force", "corder:x<b", "--force", "cwidth:x=4", "--", "/GS")
        check("c2force colours gsbuf /GS: refused gs (a /GS buffer; VC7.0: no /GS rule, both lines its layout already)",
              _colours(out), {"corder x < b": "same", "cwidth x 4": "same"} if BUILD == "13.00.9466" else
              {"corder x < b": "REFUSED gs", "cwidth x 4": "REFUSED gs"})
    # the derive path: the forced three above as "the original" (--asm-vs), from the unforced source
    _sys.path.insert(0, os.path.join(HERE, "tools"))
    import capstone as _cs, coff as _coff
    secs, syms, _ = _coff.parse_coff(os.path.join(keep, "forced", "colours.obj"))
    si, off = syms["_three"]
    md = _cs.Cs(_cs.CS_ARCH_X86, _cs.CS_MODE_32)
    orig = os.path.join(keep, "orig_three.s")
    with open(orig, "w") as f:
        for i in _to_end(md.disasm(secs[si]["data"][off:], off)):
            f.write("%08x %s %s\n" % (i.address, i.mnemonic, i.op_str))
    wd = os.path.join(keep, "three.c2force")
    out = _c2force(src, "--func", "three", "--asm-vs", orig, "--write-directives", wd)
    m = _re.findall(r"^#   (corder|cwidth) \S+ (.*?)   \(", out, _re.M)
    check("c2force colours --asm-vs: the colour order derived from the forced listing reproduces it (bdiff 0)",
          (m, bool(_re.search(r"forced bdiff 0 rdiff 0$", out, _re.M))), ([("corder", "_a$ < _c$ < _b$")], True))
    out = _c2force(src, "--func", "onechar", "--force", "cwidth:ch=4", "--keep", keep + "w")
    secs, syms, _ = _coff.parse_coff(os.path.join(keep + "w", "forced", "colours.obj"))
    si, off = syms["_onechar"]
    origw = os.path.join(keep, "orig_onechar.s")
    with open(origw, "w") as f:
        for i in _to_end(md.disasm(secs[si]["data"][off:], off)):
            f.write("%08x %s %s\n" % (i.address, i.mnemonic, i.op_str))
    out = _c2force(src, "--func", "onechar", "--asm-vs", origw)
    m = _re.findall(r"^#   (corder|cwidth) \S+ (.*?)   \(", out, _re.M)
    check("c2force colours --asm-vs: the width derived from the forced onechar reproduces it (bdiff 0)",
          (m, bool(_re.search(r"forced bdiff 0 rdiff 0$", out, _re.M))), ([("cwidth", "_ch$ 4")], True))


c2force_colour_tests()


def _orders(out):
    """{chain: 'applied' / 'PARTLY' / 'REFUSED <reason words>' / 'not reached'} from c2force's order lines (a hold
    chain's key starts with `hold `)."""
    d, last = {}, None
    for ln in out.splitlines():
        m = _re.match(r"^  (order|hold ) r(\d+)\s+(\S+)\s+(applied|REFUSED|PARTLY|not reached)", ln)
        if m:
            last = "%s%s:%s" % ("hold " if m.group(1) == "hold " else "", m.group(2), m.group(3))
            d[last] = m.group(4)
            continue
        m = _re.match(r"^      refused \S+: ([\w-]+)", ln)
        if m and last:
            d[last] += " " + m.group(1)
    return d


def c2force_sched_tests():
    """T32 M4: the list scheduler's pick forced (tests/data/c2force/sched.c, scheddrv.c): applied picks, the DAG's
    refusals (not ready), x87, a missing region; applied cases linked with scheddrv.c and run (outputs equal)."""
    if lacking("regs") or X64 or ARCH:
        skip("c2force schedule (3 checks)", lacking("regs") or "x86 only")
        return
    if not (_c2b.get("force", {}).get("sched") if _c2b.table() is not None else True):
        skip("c2force schedule (3 checks)", "no schedule decision point in this build's table (force.sched)")
        return
    src = os.path.join(HERE, "tests", "data", "c2force", "sched.c")
    drv = os.path.join(HERE, "tests", "data", "c2force", "scheddrv.c")
    out = _c2force(src, "--func", "args", "--force", "order:0:4<2", "--force", "order:0:6<2", "--run", drv)
    check("c2force order args: the [p+4] load before the [p+8] one applied; mov eax,[eax] before it refused (the DAG: "
          "it overwrites the eax lex 2 reads), run equal",
          (_orders(out), bool(_re.search(r"refused 6<2: not-ready \(lex 6 waits on unissued lex 2\)", out)),
           bool(_re.search(r"outputs EQUAL", out))),
          ({"0:4<2": "applied", "0:6<2": "REFUSED not-ready"}, True, True))
    out = _c2force(src, "--func", "stores", "--force", "order:0:2<4", "--force", "order:0:6<2", "--force",
                   "order:3:1<2", "--run", drv)
    check("c2force order stores: gx's store before gy's applied; the *p load before gx's store refused (memory edge); "
          "region 3 not reached; run equal",
          (_orders(out), bool(_re.search(r"outputs EQUAL", out))),
          ({"0:2<4": "applied", "0:6<2": "REFUSED not-ready", "3:1<2": "not reached"}, True))
    out = _c2force(src, "--func", "args", "--force", "order:0:4<6<2")
    check("c2force order args: a chain 4<6<2 holds in part (4<6), 6<2 refused", _orders(out),
          {"0:4<6<2": "PARTLY not-ready"})
    # a forced match with a chain applied in part: --write-directives keeps no refused pair (the chain trimmed to the
    # part that applied, re-verified to give the same code), so a check that requires every directive applied passes
    import tempfile as _tf, json as _json
    keep = _tf.mkdtemp(prefix="c2force_trim_")
    _c2force(src, "--func", "args", "--force", "order:0:4<6<2", "--keep", keep)
    orig = _orig_listing(os.path.join(keep, "forced", "sched.obj"), "_args", os.path.join(keep, "orig_args.s"))
    wfile = os.path.join(keep, "w.c2force")
    out = _c2force(src, "--func", "args", "--force", "order:0:4<6<2", "--asm-vs", orig, "--write-directives", wfile)
    lines = [x.split(None, 2)[2].strip() for x in open(wfile) if x.startswith("order ")]
    out2 = _c2force(src, "--func", "args", "--directives", wfile, "--asm-vs", orig)
    check("c2force order args: a forced match with 4<6<2 PARTLY writes the chain trimmed to 4<2 (re-verified), which "
          "replays all applied, bdiff 0",
          (bool(_re.search(r"^# trimmed a directive applied in part", out, _re.M)), lines, _orders(out2),
           bool(_re.search(r"forced bdiff 0 rdiff 0$", out2, _re.M))),
          (True, ["0 4 < 2"], {"0:4<2": "applied"}, True))
    # derive: a wanted order 1 6 4 2 (the traced one is 1 2 4 6) puts lex 6 before the predecessors it waits on (its
    # mov eax,[eax] overwrites the eax that 2 and 4 read): closed over them, 4 and 2 are pulled up before 6 in the
    # wanted order's own sequence, so the chain is 1<4<2<6, which applies
    code = ("import sys, os, json; sys.path.insert(0, os.path.join(%r, 'tools')); import c2force, c2fask\n"
            "os.makedirs(%r, exist_ok=True)\n"
            "r = c2fask.sched(dict(src=%r, cl=[], func='_args', keep=%r, asm_vs=None, asm_func=None, regions=[]))[0]\n"
            "w = [1, 6, 4, 2] + [x for x in r['issued'] if x not in (1, 2, 4, 6)]\n"
            "d = c2force.rs_call('sched', dict(op='derive_orders', fname='_args', regions=[[0, r['issued'], w, 'test', r['pred']]]))\n"
            "print(json.dumps([d[0][2], d[0][4][0] if d[0][4] else None, d[0][4][1] if d[0][4] else None]))"
            % (HERE, os.path.join(keep, "close"), src, os.path.join(keep, "close")))
    r = _sp.run([_sys.executable, "-c", code], capture_output=True, text=True, cwd=HERE)
    try:
        raw, closed, waits = _json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        raw = closed = waits = None
        print(r.stdout[-2000:], r.stderr[-2000:])
    out = _c2force(src, "--func", "args", "--force", "order:0:" + "<".join(map(str, closed or [0, 0])))
    check("c2force order derive: the chain 1<6<4<2<3 (lex 6 before the 4 and 2 it waits on) is closed over them to "
          "1<4<2<6, which applies",
          (raw, closed, waits, list(_orders(out).values())),
          ([1, 6, 4, 2, 3], [1, 4, 2, 6], [[6, [4, 2]]], ["applied"]))


c2force_sched_tests()


def _scratch(out):
    """{tN=REG: 'applied' / 'REFUSED <reason word>' / 'not reached'} from c2force's scratch lines."""
    d = {}
    for m in _re.finditer(r"^  scratch (\S+)\s+(\S+)\s+(applied|REFUSED|not reached)(.*)$", out, _re.M):
        k = "%s=%s" % (m.group(1), m.group(2))
        w = _re.search(r"\): (\w+)", m.group(4)) if m.group(3) == "REFUSED" else None
        d[k] = m.group(3) + (" " + w.group(1) if w else "")
    return d


def c2force_scratch_tests():
    """Scratch picks (RegAssign) forced: tests/data/c2force/sched.c (args, shl); temps named from `c2trace.py scratch`."""
    if lacking("regs") or X64 or ARCH:
        skip("c2force scratch (2 checks)", lacking("regs") or "x86 only")
        return
    if not (_c2b.get("force", {}).get("scratch") if _c2b.table() is not None else True):
        skip("c2force scratch (2 checks)", "no scratch decision point in this build's table (force.scratch)")
        return
    src = os.path.join(HERE, "tests", "data", "c2force", "sched.c")
    drv = os.path.join(HERE, "tests", "data", "c2force", "scheddrv.c")
    def picks_of(func):                  # the picks' temps as RegAssign sees them (SYM+0x1c), from --export
        import json as _json, tempfile as _tf
        snap = os.path.join(_tf.mkdtemp(prefix="c2force_scr_"), "s.json")
        _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2trace.py"), "scratch", src, "--func", func, "--export",
                 snap, "--", "/O2"], capture_output=True, text=True, cwd=HERE)
        try:
            return [p for r in _json.load(open(snap))["runs"] if r["body"] for p in r["picks"]]
        except (OSError, ValueError, KeyError):
            return []
    conf = [(p["tmp"], p["reg"]) for p in picks_of("shl") if "ecx conflict" in (p.get("why") or "")]
    if not conf:
        check("c2force scratch shl: a pick with an ecx conflict (the shift count)", None, "a pick")
        return
    t, reg = conf[0]
    out = _c2force(src, "--func", "shl", "--force", "scratch:%s=ecx" % t, "--force", "scratch:t99999=eax")
    out2 = _c2force(src, "--func", "shl", "--force", "scratch:%s=ebx" % t, "--run", drv)
    check("c2force scratch shl: %s=ecx refused conflict (ecx is the shift count while it lives), a missing temp not "
          "reached; %s=ebx applied, run equal" % (t, t),
          (_scratch(out), _scratch(out2), bool(_re.search(r"outputs EQUAL", out2))),
          ({"%s=ecx" % t: "REFUSED conflict", "t99999=eax": "not reached"}, {"%s=ebx" % t: "applied"}, True))
    ts = [p["tmp"] for p in picks_of("args")]
    out = _c2force(src, "--func", "args", "--force", "scratch:%s=edx" % ts[0], "--force", "scratch:%s=eax" % ts[1],
                   "--run", drv)
    check("c2force scratch args: the first load's temp into edx applied (the cursor moves after it); the second "
          "into eax refused busy (p is there); run equal",
          (_scratch(out), bool(_re.search(r"outputs EQUAL", out))),
          # (12.00: RegAssignSrcs 107384c2 clears _RegMap[eax] at each use of p, last or not, so eax is not `busy` there;
          # the conflict set has it, for p's last use comes while the temp lives)
          ({"%s=edx" % ts[0]: "applied", "%s=eax" % ts[1]: "REFUSED conflict" if V6 else "REFUSED busy"}, True))


c2force_scratch_tests()


def _x87dirs(out, kind):
    """{name: outcome word(s)} from c2force's swap / fpreg lines."""
    d = {}
    for m in _re.finditer(r"^  %s (\S+(?: \d+)?)\s+(?:(st|mem)\s+)?(applied|REFUSED|PARTLY|not reached)(.*)$" % kind, out,
                          _re.M):
        k = m.group(1) + ("=" + m.group(2) if m.group(2) else "")
        w = _re.search(r": (\w[\w-]*) \(", m.group(4)) if m.group(3) == "REFUSED" and kind == "swap" else None
        d[k] = m.group(3) + (" " + w.group(1) if w else "")
    return d


def c2force_x87_tests():
    """T35 M3 (docs/c2/c2force.md "x87"): tests/data/c2force/x87.c and x87drv.c. (a) operand swaps of OptLeftWeightTree's
    sorts (all four builds), (c) `order` on x87 nodes with the FP stack order re-checked (all four), (b) FPColor's
    stack-or-memory choice (`fpreg`, 13.10 only); every applied case linked with x87drv.c and run (outputs equal)."""
    if lacking("regs") or X64 or ARCH:
        skip("c2force x87 (9 checks)", lacking("regs") or "x86 only")
        return
    if not (_c2b.get("force", {}).get("swap") if _c2b.table() is not None else True):
        skip("c2force x87 (9 checks)", "no swap decision point in this build's table (force.swap)")
        return
    src = os.path.join(HERE, "tests", "data", "c2force", "x87.c")
    drv = os.path.join(HERE, "tests", "data", "c2force", "x87drv.c")
    def sorts(func):                     # [(K, pass, opcode, operands)] from symkeys.py events (K as swap takes it)
        r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "symkeys.py"), "events", src, "--func", func],
                    capture_output=True, text=True, cwd=HERE)
        out = []
        for m in _re.finditer(r"^\s+\d+ sort  K (\d+) pass (\d) line \d+ (\w+): (.*)$", r.stdout, _re.M):
            out.append((int(m.group(1)), int(m.group(2)), m.group(3), m.group(4).count(" | ") + 1))
        return out
    mul = [k for k, p, op, n in sorts("prod") if p == 2 and op == "OPMUL"]
    import tempfile as _tf
    keep = _tf.mkdtemp(prefix="c2force_x87_")
    out = _c2force(src, "--func", "prod", "--force", "swap:%d" % (mul[-1] if mul else 999), "--force", "swap:999",
                   "--run", drv, "--keep", keep)
    lst = open(os.path.join(keep, "forced", "x87.asm")).read() if os.path.isfile(os.path.join(keep, "forced", "x87.asm")) else ""
    lst = lst[lst.find("_prod\tPROC"):lst.find("_prod\tENDP")]
    check("c2force swap prod: the pass-2 OPMUL's operands swapped (q->z loaded, p->y the fmul operand), run equal; "
          "a sort the function has not: not reached",
          (_x87dirs(out, "swap"), bool(_re.search(r"fld\s+DWORD PTR \[\w+\+8\]", lst)),
           bool(_re.search(r"fmul\s+DWORD PTR \[\w+\+4\]", lst)), bool(_re.search(r"outputs EQUAL", out))),
          ({"sort %d" % (mul[-1] if mul else 999): "applied", "sort 999": "not reached"}, True, True, True))
    ss = sorts("sum3")
    three = [k for k, p, op, n in ss if p == 2 and n == 3]
    if three:                            # 13.10 flattens the float chain into one OPADD of three
        out = _c2force(src, "--func", "sum3", "--force", "swap:%d" % three[-1])
        check("c2force swap sum3: a three-operand float chain refused assoc",
              _x87dirs(out, "swap"), {"sort %d" % three[-1]: "REFUSED assoc"})
    else:                                # 14.00 / 15.00 keep it as pairs: the outer add swaps exactly
        two = [k for k, p, op, n in ss if p == 2 and n == 2]
        out = _c2force(src, "--func", "sum3", "--force", "swap:%d" % (two[-1] if two else 999), "--run", drv)
        check("c2force swap sum3: the float chain is pairs here (no three-operand sort); the outer add swapped, run equal",
              (_x87dirs(out, "swap"), bool(_re.search(r"outputs EQUAL", out))),
              ({"sort %d" % (two[-1] if two else 999): "applied"}, True))
    import capstone as _cs, coff as _coff
    _sys.path.insert(0, os.path.join(HERE, "tools"))
    secs, syms, _ = _coff.parse_coff(os.path.join(keep, "forced", "x87.obj"))
    si, off = syms["_prod"]
    md = _cs.Cs(_cs.CS_ARCH_X86, _cs.CS_MODE_32)
    orig = os.path.join(keep, "orig_prod.s")
    with open(orig, "w") as f:
        for i in _to_end(md.disasm(secs[si]["data"][off:], off)):
            f.write("%08x %s %s\n" % (i.address, i.mnemonic, i.op_str))
    out = _c2force(src, "--func", "prod", "--asm-vs", orig)
    m = _re.findall(r"^#   swap \S+ (\d+)   \(", out, _re.M)
    check("c2force swap --asm-vs: the swap derived from the forced prod (opsites) reproduces it (bdiff 0)",
          (m, bool(_re.search(r"forced bdiff 0 rdiff 0$", out, _re.M))), ([str(mul[-1]) if mul else "?"], True))
    out = _c2force(os.path.join(HERE, "tests", "data", "c2force", "sched.c"), "--func", "fp", "--force", "order:0:4<2")
    check("c2force order fp: an integer load before an x87 fld applied (x87 nodes are no longer refused)",
          _orders(out), {"0:4<2": "applied"})
    out = _c2force(src, "--func", "dot2", "--force", "order:0:7<9", "--force", "order:0:8<6", "--run", drv)
    check("c2force order dot2: the faddp before an integer load applied; the integer load before an fmul refused "
          "not-ready (eax); run equal",
          (_orders(out), bool(_re.search(r"outputs EQUAL", out))),
          ({"0:7<9": "applied", "0:8<6": "REFUSED not-ready"}, True))
    out = _c2force(src, "--func", "store3", "--force", "order:0:5<4")
    _fp = (_c2b.get("force") or {}).get("fpreg") if _c2b.table() is not None else None
    fp13 = bool(_fp) and not _fp.get("cls")   # 13.10's FPColor point (14.00 / 15.00's is Color's class 1: `cls`)
    check("c2force order store3: the second fst first: 13.10 refused x87-order (its DAG leaves two fst unordered, the "
          "FP stack order does not); 14.00 / 15.00 not-ready (their DAG orders them)", _orders(out),
          {"0:5<4": "REFUSED x87-order" if fp13 else "REFUSED not-ready"})
    if not fp13:                         # 14.00 / 15.00: Color's class 1 (tests/probes/c2force_x87.py)
        skip("c2force fpreg (3 checks)", "FPColor is 13.10's (force.fpreg; 14.00 / 15.00: probes/c2force_x87.py)")
        return
    out = _c2force(src, "--func", "nest3", "--force", "fpreg:c=st", "--run", drv)
    out2 = _c2force(src, "--func", "nest3", "--force", "fpreg:b=mem", "--force", "fpreg:zz=st", "--run", drv)
    check("c2force fpreg nest3: c (split where b ends) popped first stays on the stack; b=mem in memory; zz not "
          "reached; runs equal",
          (_x87dirs(out, "fpreg"), _x87dirs(out2, "fpreg"), bool(_re.search(r"forced: x87 stack$", out, _re.M)),
           bool(_re.search(r"outputs EQUAL", out)), bool(_re.search(r"outputs EQUAL", out2))),
          ({"c=st": "applied"}, {"b=mem": "applied", "zz=st": "not reached"}, True, True, True))
    k3 = _tf.mkdtemp(prefix="c2force_x87n_")
    _c2force(src, "--func", "nest3", "--force", "fpreg:c=st", "--keep", k3)
    secs, syms, _ = _coff.parse_coff(os.path.join(k3, "forced", "x87.obj"))
    si, off = syms["_nest3"]
    orig = os.path.join(k3, "orig_nest3.s")
    with open(orig, "w") as f:
        for i in _to_end(md.disasm(secs[si]["data"][off:], off)):
            f.write("%08x %s %s\n" % (i.address, i.mnemonic, i.op_str))
    out = _c2force(src, "--func", "nest3", "--asm-vs", orig)
    check("c2force fpreg --asm-vs: the search finds c st against the forced nest3 (bdiff 0)",
          (_re.findall(r"^#   fpreg \S+ (\S+ \w+)   \(", out, _re.M), bool(_re.search(r"forced bdiff 0 rdiff 0$", out, _re.M))),
          (["c st"], True))
    out = _c2force(src, "--func", "nest3", "--force", "fpreg:c#1=st", "--force", "fpreg:c#9=st")
    check("c2force fpreg nest3 VAR#k: c#1 (the first regs row of c, as reg VAR#k) applied as c is; c#9 not reached "
          "(names how many x87 webs c has)",
          (_x87dirs(out, "fpreg"), bool(_re.search(r"fpreg c#9 .*not reached: c has \d+ x87 web", out))),
          ({"c#1=st": "applied", "c#9=st": "not reached"}, True))
    k4 = _tf.mkdtemp(prefix="c2force_x87m_")
    _c2force(src, "--func", "nest3", "--force", "fpreg:a=mem", "--keep", k4)
    secs, syms, _ = _coff.parse_coff(os.path.join(k4, "forced", "x87.obj"))
    si, off = syms["_nest3"]
    orig = os.path.join(k4, "orig_nest3m.s")
    with open(orig, "w") as f:
        for i in _to_end(md.disasm(secs[si]["data"][off:], off)):
            f.write("%08x %s %s\n" % (i.address, i.mnemonic, i.op_str))
    out = _c2force(src, "--func", "nest3", "--asm-vs", orig, "--derive", "fpreg")
    check("c2force fpreg --asm-vs: the search tries mem for the values on the stack and finds a mem against nest3 "
          "forced with it (bdiff 0)",
          (_re.findall(r"^#   fpreg \S+ (\S+ \w+)   \(", out, _re.M), bool(_re.search(r"forced bdiff 0 rdiff 0$", out, _re.M))),
          (["a mem"], True))
    out = _c2force(src, "--func", "across", "--force", "fpreg:x=st", "--run", drv)
    check("c2force fpreg across: x lives across an external call: FPInitialRegPressure still splits it there (PARTLY: "
          "its pieces on the stack); run equal",
          (_x87dirs(out, "fpreg"), bool(_re.search(r"forced: split \(call\)", out)),
           bool(_re.search(r"outputs EQUAL", out))), ({"x=st": "PARTLY"}, True, True))


c2force_x87_tests()


def c2force_sib_tests():
    """M&B F16 papercut 1 (docs/c2/c2force.md "Address-folded adds"): tests/data/c2force/sib.c. An integer OPADD folded
    into an address (`[base + index]`) is no instruction of its own; opsites reads its order off the SIB pair, so the
    derive emits the swap that turns the forced compile back into the original's (the forced sib as the original)."""
    if lacking("regs") or X64 or ARCH:
        skip("c2force sib (2 checks)", lacking("regs") or "x86 only")
        return
    if not (_c2b.get("force", {}).get("swap") if _c2b.table() is not None else True):
        skip("c2force sib (2 checks)", "no swap decision point in this build's table (force.swap)")
        return
    src = os.path.join(HERE, "tests", "data", "c2force", "sib.c")
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "symkeys.py"), "events", src, "--func", "sib"],
                capture_output=True, text=True, cwd=HERE)
    ss = [(int(m.group(1)), m.group(2), m.group(3), m.group(4)) for m in
          _re.finditer(r"^\s+\d+ sort  K (\d+) pass (\d) line \d+ (\w+): (.*)$", r.stdout, _re.M)]
    k = [i for i, p, op, ops in ss if p == "2" and op == "OPADD" and "iconst" not in ops]
    if not k:
        skip("c2force sib (2 checks)", "no pass-2 OPADD of the two loads in this build")
        return
    import tempfile as _tf, capstone as _cs, coff as _coff
    keep = _tf.mkdtemp(prefix="c2force_sib_")
    _c2force(src, "--func", "sib", "--force", "swap:%d" % k[-1], "--keep", keep)
    secs, syms, _ = _coff.parse_coff(os.path.join(keep, "forced", "sib.obj"))
    si, off = syms["_sib"]
    md = _cs.Cs(_cs.CS_ARCH_X86, _cs.CS_MODE_32)
    orig = os.path.join(keep, "orig_sib.s")
    with open(orig, "w") as f:
        for i in _to_end(md.disasm(secs[si]["data"][off:], off)):
            f.write("%08x %s %s\n" % (i.address, i.mnemonic, i.op_str))
    out = _c2force(src, "--func", "sib", "--asm-vs", orig, "--derive", "swap")
    check("c2force swap --asm-vs sib: the add folded into `[base + index]` is read off the SIB pair (opsites), the "
          "derived swap reproduces the forced code (bdiff 0)",
          (_re.findall(r"^#   swap \S+ (\d+)   \(", out, _re.M), bool(_re.search(r"forced bdiff 0 rdiff 0$", out, _re.M))),
          ([str(k[-1])], True))
    # M&B F17: `sites` and opsites (symkeys.py sites --asm-vs) print K exactly as `swap FUNC K` takes it
    sym = os.path.join(HERE, "tools", "symkeys.py")
    r1 = _sp.run([_sys.executable, sym, "sites", src, "--func", "sib", "--pass", "2"], capture_output=True, text=True, cwd=HERE)
    r2 = _sp.run([_sys.executable, sym, "sites", src, "--func", "sib", "--asm-vs", orig], capture_output=True, text=True,
                 cwd=HERE)
    check("symkeys sites / opsites: the sib OPADD of the two loads prints the derived swap's K (as `swap FUNC K` "
          "takes it) in both",
          (str(k[-1]) in _re.findall(r"^K +(\d+) pass 2 line +\d+ OPADD ", r1.stdout, _re.M),
           _re.findall(r"^K +(\d+) line +\d+ OPADD ", r2.stdout, _re.M)[-1:]), (True, [str(k[-1])]))


c2force_sib_tests()


def _ins(listing, proc):
    """[(mnemonic, operands)] of one PROC of a /FAsc listing."""
    m = _re.search(_re.escape(proc) + r"\s+PROC\b(.*?)" + _re.escape(proc) + r"\s+ENDP", listing, _re.S)
    body = m.group(1) if m else ""
    return [(m.group(1), m.group(2).strip()) for m in _re.finditer(r"\t (\w+)\t ([^;\n]*)", body)]


def c2force_addrfold_tests():
    """M&B F17 (docs/c2/c2force.md "Mount & Blade F17"): `mov eax, [esi+edx+32]; add esi, edx` is the 13.10 scheduler's
    dependence break of a two-address add (an issue order: `order` keeps the use after the add), and the original's
    `lea esi, [eax+ecx]; mov eax, [esi+32]` is a source spelling (the address also read as an expression), not a
    choice. tests/data/c2force/addrfold.cpp; 13.10 only (14.00 / 15.00 keep `add esi, [mem]`: nothing to break)."""
    if lacking("regs") or X64 or ARCH:
        skip("c2force addrfold (2 checks)", lacking("regs") or "x86 only")
        return
    if not c2build.v13(BUILD):
        skip("c2force addrfold (2 checks)", "13.10 / 13.00.9466 only: Riscify's load split and the break of `add r, r2`")
        return
    import tempfile as _tf
    src = os.path.join(HERE, "tests", "data", "c2force", "addrfold.cpp")
    keep = _tf.mkdtemp(prefix="c2force_addrfold_")
    out = _c2force(src, "--func", "?fold@@YAXPAUG@@PAHH@Z", "--force", "order:2:7<8", "--keep", keep)
    rd = lambda d: open(os.path.join(keep, d, "addrfold.asm")).read() if os.path.isfile(os.path.join(keep, d, "addrfold.asm")) else ""
    base, forced = _ins(rd("base"), "?fold@@YAXPAUG@@PAHH@Z"), _ins(rd("forced"), "?fold@@YAXPAUG@@PAHH@Z")
    def pair(ins, a, b):
        return any(ins[k] == a and ins[k + 1] == b for k in range(len(ins) - 1))
    check("c2force addrfold fold: the field load issued before `add esi, edx` reads [esi+edx+32] (SchmdBreakDep); "
          "`order 2 7<8` keeps it after the add, as `[esi+32]`",
          (pair(base, ("mov", "eax, DWORD PTR [esi+edx+32]"), ("add", "esi, edx")),
           bool(_re.search(r"^  order r2\s+7<8\s+applied", out, _re.M)),
           pair(forced, ("add", "esi, edx"), ("mov", "eax, DWORD PTR [esi+32]"))), (True, True, True))
    keep2 = _tf.mkdtemp(prefix="c2force_addrfold_")
    _c2force(src, "--func", "?lea@@YAXPAUG@@PAHH@Z", "--force", "flowlog:", "--keep", keep2)
    lea = _ins(open(os.path.join(keep2, "base", "addrfold.asm")).read()
               if os.path.isfile(os.path.join(keep2, "base", "addrfold.asm")) else "", "?lea@@YAXPAUG@@PAHH@Z")
    check("c2force addrfold lea: the field read through the array expression gives the original's "
          "`lea esi, [eax+ecx]; mov eax, [esi+32]` (stock c2, no directive)",
          pair(lea, ("lea", "esi, DWORD PTR [eax+ecx]"), ("mov", "eax, DWORD PTR [esi+32]")), True)


c2force_addrfold_tests()


def _spills(out):
    """{VAR: 'applied' / 'same' / 'PARTLY' / 'not reached'} from c2force's spill lines."""
    d = {}
    for m in _re.finditer(r"^  spill (\S+)\s+(applied|PARTLY|not reached)(.*)$", out, _re.M):
        d[m.group(1)] = "same" if "already in memory" in m.group(3) else m.group(2)
    return d


def c2force_spill_tests():
    """`spill FUNC VAR` (docs/c2/c2force.md "Spill"; tests/data/c2force/spill.c, spilldrv.c): a value Color would give
    a register kept in memory by c2's own path for a web not worth one (all four builds); applied cases run equal."""
    if lacking("regs") or X64 or ARCH:
        skip("c2force spill (3 checks)", lacking("regs") or "x86 only")
        return
    if not (_c2b.get("force", {}).get("spill") if _c2b.table() is not None else True):
        skip("c2force spill (3 checks)", "no spill decision point in this build's table (force.spill)")
        return
    src = os.path.join(HERE, "tests", "data", "c2force", "spill.c")
    drv = os.path.join(HERE, "tests", "data", "c2force", "spilldrv.c")
    out = _c2force(src, "--func", "walk", "--force", "spill:p", "--force", "spill:zz", "--run", drv)
    check("c2force spill walk: p (a callee-saved register across the calls) in memory, every use reads its home; zz "
          "not reached; run equal",
          (_spills(out), bool(_re.search(r"^  spill p .*forced: spill/defer", out, _re.M)),
           bool(_re.search(r"outputs EQUAL", out))),
          ({"p": "applied", "zz": "not reached"}, True, True))
    out = _c2force(src, "--func", "walk", "--force", "spill:p#1", "--force", "spill:p#9", "--run", drv)
    check("c2force spill walk VAR#k: p#1 (the first regs row of p, as reg VAR#k) applied as p is; p#9 not reached "
          "(names how many webs p has); run equal",
          (_spills(out), bool(_re.search(r"spill p#9 .*not reached: p has \d+ web", out)),
           bool(_re.search(r"outputs EQUAL", out))), ({"p#1": "applied", "p#9": "not reached"}, True, True))
    out = _c2force(src, "--func", "span", "--force", "spill:lo", "--force", "spill:hi", "--run", drv)
    check("c2force spill span: lo and hi (one loop, no call) in memory; run equal",
          (_spills(out), bool(_re.search(r"outputs EQUAL", out))), ({"lo": "applied", "hi": "applied"}, True))
    import tempfile as _tf
    k = _tf.mkdtemp(prefix="c2force_spill_")
    var = "i" if V6 else "p"      # 12.00: with p in memory k takes a register (it had none), more than one spill line says
    _c2force(src, "--func", "walk", "--force", "spill:" + var, "--keep", k)
    _sys.path.insert(0, os.path.join(HERE, "tools"))
    import capstone as _cs, coff as _coff
    secs, syms, _ = _coff.parse_coff(os.path.join(k, "forced", "spill.obj"))
    si, off = syms["_walk"]
    md = _cs.Cs(_cs.CS_ARCH_X86, _cs.CS_MODE_32)
    orig = os.path.join(k, "orig_walk.s")
    with open(orig, "w") as f:
        for i in _to_end(md.disasm(secs[si]["data"][off:], off)):
            f.write("%08x %s %s\n" % (i.address, i.mnemonic, i.op_str))
    out = _c2force(src, "--func", "walk", "--asm-vs", orig, "--derive", "spill")
    check("c2force spill --asm-vs: the derive finds p against the forced walk (bdiff 0)",
          (_re.findall(r"^#   spill \S+ (\S+)   \(", out, _re.M), bool(_re.search(r"forced bdiff 0 rdiff 0$", out, _re.M))),
          ([var], True))


c2force_spill_tests()


def c2force_unspill_tests():
    """`unspill FUNC VAR` (docs/c2/c2force.md "Constants": unspill; tests/data/c2force/force.c, driver.c): kzero's
    zero (two stores, benefit 0: spilled, each store an immediate) kept in a register by Color's own path for a web
    worth one; the derive of unspill, and of a value whose votes are mixed over its colourings (twowebs i#2, the
    web search of M&B 0x5284a0's t1211#1)."""
    if lacking("regs") or X64 or ARCH:
        skip("c2force unspill (4 checks)", lacking("regs") or "x86 only")
        return
    if not (_c2b.get("force", {}).get("spill") if _c2b.table() is not None else True):
        skip("c2force unspill (4 checks)", "no spill decision point in this build's table (force.spill)")
        return
    import tempfile as _tf
    src = os.path.join(HERE, "tests", "data", "c2force", "force.c")
    drv = os.path.join(HERE, "tests", "data", "c2force", "driver.c")
    out = _c2force(src, "--func", "kzero", "--force", "reg:k0=edx")
    out2 = _c2force(src, "--func", "kzero", "--force", "unspill:k0", "--force", "reg:k0=edx", "--run", drv)
    check("c2force unspill kzero: reg k0 edx alone not reached (its one web spilled; the reason names unspill); with "
          "unspill k0 the web takes a register (spill/defer -> edx, `xor`, the stores from it), reg applied; run equal",
          (bool(_re.search(r"^  reg k0 +edx +not reached: k0 has 1 web\(s\), none coloured \(spill/defer\).*`unspill "
                           r"k0`", out, _re.M)),
           bool(_re.search(r"^  unspill k0 +applied .*unforced: spill/defer; forced: edx$", out2, _re.M)), _dirs(out2),
           bool(_re.search(r"outputs EQUAL", out2))),
          (True, True, {"k0=edx": "applied"}, True))
    k = _tf.mkdtemp(prefix="c2force_unspill_")
    _c2force(src, "--func", "kzero", "--force", "unspill:k0", "--keep", k)
    orig = _orig_listing(os.path.join(k, "forced", "force.obj"), "_kzero", os.path.join(k, "orig_kzero.s"))
    out = _c2force(src, "--func", "kzero", "--asm-vs", orig, "--derive", "unspill")
    check("c2force unspill --asm-vs: the derive finds `unspill _kzero k0` against the forced kzero (bdiff 0)",
          (bool(_re.search(r"^#   unspill _kzero k0   \(bdiff 0 rdiff 0\)$", out, _re.M)),
           bool(_re.search(r"forced bdiff 0 rdiff 0$", out, _re.M))), (True, True))
    k = _tf.mkdtemp(prefix="c2force_webs_")
    # (12.00 counts the first loop down, so i has one web; s has two there, before and after the call)
    web, to = ("s#2", "ebp") if V6 else ("i#2", "edx")
    out = _c2force(src, "--func", "twowebs", "--force", "reg:%s=%s" % (web, to), "--keep", k, "--run", drv)
    check("c2force twowebs: reg i#2 edx moves the second loop's i only; run equal",
          (_dirs(out), bool(_re.search(r"outputs EQUAL", out))), ({"%s=%s" % (web, to): "applied"}, True))
    orig = _orig_listing(os.path.join(k, "forced", "force.obj"), "_twowebs", os.path.join(k, "orig_twowebs.s"))
    out = _c2force(src, "--func", "twowebs", "--asm-vs", orig, "--derive", "reg")
    check("c2force twowebs --asm-vs: i's votes are mixed (its first web agrees), the web search finds i#2 edx "
          "(bdiff 0)",
          (bool(_re.search(r"^#   skip %s: mixed votes" % web[0], out, _re.M)),
           bool(_re.search(r"^#   reg _twowebs " + web + " " + to + r"   \(bdiff 0 rdiff 0\)$", out, _re.M)),
           bool(_re.search(r"forced bdiff 0 rdiff 0$", out, _re.M))), (True, True, True))


c2force_unspill_tests()


def c2force_spill_ordinal_tests():
    """`spill VAR#k` numbering (offline, no compile; M&B 0x4b7460 F18): the DLL counts every SpillObvious sighting of
    a name, a constant's under k<value>; spill_ordinals maps the k-th regs row to that count. GLOBREGs are reused
    across Color passes (pass 1's g_game web at the address of pass 2's zero), so a constant's k-name comes from the
    sighting's pass, and a web cut before its pop (pass 1's zero, no regs row) still counts. The derive's overlap skip
    tells a shared offset from a partial overlap (a smaller element: M&B 0x51a420's pt)."""
    _sys.path.insert(0, os.path.join(HERE, "tools"))
    import c2force as _cf
    k0 = {"kind": "const", "value": 0}
    fn = {"dec": [dict(t="so", npass=1, gr=0x100, num=1, name="imm0"),        # pass 1's zero: no row (split)
                  dict(t="so", npass=1, gr=0x200, num=35, name="g_game"),     # its GLOBREG reused below
                  dict(t="so", npass=2, gr=0x200, num=35, name="imm0")],
          "rows": [dict(name="imm0", gr=0x200, id=35, npass=2, cls=0, imm=k0, out="ebp")],
          "immof": [[1, 0x100, k0], [2, 0x200, k0]]}
    ordinals = lambda f: {(n, k): v for n, k, v in _cf.rs_call("regs", dict(op="spill_ordinals", classes=[0, None], fn=f))["k"]}
    seen = lambda f: dict(_cf.rs_call("regs", dict(op="spill_ordinals", classes=[0, None], fn=f))["seen"])
    o, n1 = ordinals(fn), seen(fn)
    fn2 = dict(fn, dec=fn["dec"][1:])                                         # the reused GLOBREG alone
    o2, n2 = ordinals(fn2), seen(fn2)
    check("c2force spill ordinals: k0#1 is the DLL's 2nd k0 sighting with pass 1's row-less zero, its 1st without "
          "it (g_game's sighting at the reused GLOBREG is not a k0 one: it counted before, and k0#1 was sent as #2, "
          "never reached); 2 k0 sightings for 1 row (the not-reached note)",
          (o.get(("k0", 1)), n1.get("k0"), o2.get(("k0", 1)), n2.get("k0")), (2, 2, 1, 1))


c2force_spill_ordinal_tests()


def c2force_pad_tests():
    """`pad FUNC OFF N`, TEST ONLY (docs/c2/c2force.md "pad"): a hole of N bytes below OFF, never an equivalent: the
    report counts it as `test-only pad`, prints the PAD note instead of the oracle line, and exits 3."""
    if lacking("regs") or X64 or ARCH:
        skip("c2force pad (2 checks)", lacking("regs") or "x86 only")
        return
    if not ((_c2b.get("force", {}).get("slot") or {}).get("colour") if _c2b.table() is not None else True):
        skip("c2force pad (2 checks)", "no colour decision point in this build's table (force.slot.colour)")
        return
    src = os.path.join(HERE, "tests", "data", "c2force", "colours.c")
    drv = os.path.join(HERE, "tests", "data", "c2force", "colourdrv.c")
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), src, "--func", "three", "--force",
                 "pad:-8=4", "--run", drv], capture_output=True, text=True, cwd=HERE)
    out = r.stdout + r.stderr
    check("c2force pad three: 4 bytes below c (-8): b -12 -> -16, the hole is test-only (rc 3, PAD note, counted "
          "`test-only pad`), run equal",
          (r.returncode, _moved(out), "PAD (TEST ONLY)" in out, bool(_re.search(r"^# 1 test-only pad$", out, _re.M)),
           bool(_re.search(r"outputs EQUAL", out))), (3, "_b$ -12->-16", True, True, True))
    out = _c2force(src, "--func", "three", "--force", "pad:-8=4", "--", "/Oy-")
    out2 = _c2force(src, "--func", "three", "--force", "pad:-200=4")
    check("c2force pad three /Oy- (EBP frame): the colour at -8 (c) grows at its bottom, a -12 -> -16; OFF below every "
          "colour refused noboundary", (_moved(out), bool(_re.search(r"^  pad -200 +4 +REFUSED  noboundary", out2, _re.M))),
          ("_a$ -12->-16", True))


c2force_pad_tests()


def _members(out):
    """{'csplit d' / 'cjoin b a': 'applied' / 'same' / 'REFUSED <reason word>' / 'not reached'}."""
    d = {}
    for m in _re.finditer(r"^  (csplit|cjoin) (.+?)\s+(applied|REFUSED|not reached):? *(.*)$", out, _re.M):
        k = "%s %s" % (m.group(1), m.group(2))
        if m.group(3) == "REFUSED":
            w = _re.search(r"(?:^|: )([a-z][\w-]*) \(", m.group(4))
            d[k] = "REFUSED " + (w.group(1) if w else "?")
        elif m.group(3) == "applied":
            d[k] = "same" if m.group(4).startswith("already") else "applied"
        else:
            d[k] = "not reached"
    return d


def c2force_member_tests():
    """Colour membership, `csplit` / `cjoin` (docs/c2/c2force.md "Frame elements"; colours.c three2): colorElemental's
    choice of colour forced, c2's own size and conflict tests kept; the frame grows by the new colour; run equal; the
    derive (the forced listing as the original) finds the csplit by a search."""
    if lacking("regs") or X64 or ARCH:
        skip("c2force colour membership (3 checks)", lacking("regs") or "x86 only")
        return
    if not ((_c2b.get("force", {}).get("slot") or {}).get("elem") if _c2b.table() is not None else True):
        skip("c2force colour membership (3 checks)", "no colour-membership point in this build's table (force.slot.elem)")
        return
    src = os.path.join(HERE, "tests", "data", "c2force", "colours.c")
    drv = os.path.join(HERE, "tests", "data", "c2force", "colourdrv.c")
    import tempfile as _tf
    keep = _tf.mkdtemp(prefix="c2force_members_")
    out = _c2force(src, "--func", "three2", "--force", "csplit:d", "--force", "cjoin:b,a", "--force", "csplit:zz",
                   "--run", drv, "--keep", keep)
    check("c2force members three2: csplit d applied (a colour of its own: the frame grows 4, a b c move down), run "
          "equal; cjoin b a refused conflict; zz not reached",
          (_members(out), _re.sub(r"\$\d+", "$", _moved(out) or ""), bool(_re.search(r"outputs EQUAL", out))),
          ({"csplit d": "applied", "cjoin b a": "REFUSED conflict", "csplit zz": "not reached"},
           "_a$ -8->-12 _b$ -4->-8 _c$ -8->-12", True))
    out2 = _c2force(src, "--func", "three2", "--force", "cjoin:d,c", "--force", "csplit:c", "--run", drv)
    check("c2force members three2: cjoin d c applied (d with c and a instead of b's newer colour), run equal; csplit c "
          "same (the first coloured: a colour of its own already)",
          (_members(out2), _re.sub(r"\$\d+", "$", _moved(out2) or ""), bool(_re.search(r"outputs EQUAL", out2))),
          ({"cjoin d c": "applied", "csplit c": "same"}, "_d$ -4->-8", True))
    orig = _orig_listing(os.path.join(keep, "forced", "colours.obj"), "_three2", os.path.join(keep, "orig_three2.s"))
    out = _c2force(src, "--func", "three2", "--asm-vs", orig, "--derive", "slot,colour")
    check("c2force members --asm-vs: the membership search finds csplit d against the forced three2 (bdiff 0)",
          (bool(_re.search(r"^#   csplit _three2 _d\$\d+ ", out, _re.M)),
           bool(_re.search(r"forced bdiff 0 rdiff 0$", out, _re.M))), (True, True))


c2force_member_tests()


def c2force_hold_tests():
    """`hold FUNC R L1 < L2` (docs/c2/c2force.md "Schedule"): an order chain whose later node waits while an earlier
    one is not ready, c2 issuing other ready nodes meanwhile (tests/data/c2force/sched.c args: lex 5, the push of
    p[1], waits on the push 3 and the load 4; lex 6, the load of p[0], is ready first)."""
    if lacking("regs") or X64 or ARCH:
        skip("c2force hold (2 checks)", lacking("regs") or "x86 only")
        return
    if not (_c2b.get("force", {}).get("sched") if _c2b.table() is not None else True):
        skip("c2force hold (2 checks)", "no schedule decision point in this build's table (force.sched)")
        return
    src = os.path.join(HERE, "tests", "data", "c2force", "sched.c")
    drv = os.path.join(HERE, "tests", "data", "c2force", "scheddrv.c")
    out0 = _c2force(src, "--func", "args", "--force", "order:0:5<6")
    out = _c2force(src, "--func", "args", "--force", "hold:0:5<6", "--run", drv)
    check("c2force hold args: order 5<6 refused not-ready (5 waits on the push 3); hold 5<6 holds 6 back, the push 3 "
          "issues, then 5 before 6: applied, run equal",
          (_orders(out0), _orders(out), bool(_re.search(r"1 hold\(s\): 6 for 5 \(issued 3\)", out)),
           bool(_re.search(r"outputs EQUAL", out))),
          ({"0:5<6": "REFUSED not-ready"}, {"hold 0:5<6": "applied"}, True, True))
    import tempfile as _tf
    keep = _tf.mkdtemp(prefix="c2force_hold_")
    out = _c2force(src, "--func", "args", "--force", "hold:0:5<4", "--keep", keep)
    out1 = _c2force(src, "--func", "args", "--force", "order:0:5<4")
    log = open(os.path.join(keep, "forced", "c2trace.log"), errors="replace").read()
    issued = lambda o: _re.findall(r"issued ([\d ]+)$", o, _re.M)       # noqa: E731
    check("c2force hold args: 5<4 (5 reads the register 4 loads) refused not-ready and nothing held: the DLL sees 5 wait "
          "on 4 through the DAG; the issue order is order 5<4's",
          (_orders(out), bool(_re.search(r"hold \S+ r 0 lex 4 for 5: it waits on this node through the DAG", log)),
           issued(out) == issued(out1)), ({"hold 0:5<4": "REFUSED not-ready"}, True, True))


c2force_hold_tests()


def _flow(out):
    """{KIND SITE ONOFF: 'applied' / 'same' / 'not reached' / 'BAD'} from c2force's flow lines."""
    return {"%s %s %s" % (m.group(1), m.group(2), m.group(3)): m.group(4) for m in _re.finditer(
        r"^  (tailmerge|codemotion|blockmove|headmerge|ftail|crossjump|copyprop|cse) +(\S+) +(on|off) +(applied|same|not reached|BAD)",
        out, _re.M)}


def _flow_sites(keep):
    """{kind: [site name without #k]} of a flowlog compile kept in KEEP (its `# c2force flow` lines)."""
    d = {}
    for m in _re.finditer(r"^# c2force flow \S+ (\w+) (\S+?)#\d+ (walk|size|call)", open(
            os.path.join(keep, "forced", "c2trace.log"), errors="replace").read(), _re.M):
        d.setdefault(m.group(1), [])
        if m.group(2) not in d[m.group(1)]:
            d[m.group(1)].append(m.group(2))
    return d


def c2force_flow_tests():
    """Cross-block placement (docs/c2/c2force.md "Flow"; tests/data/c2force/flow.c, flowdrv.c): the sites a flowlog
    compile lists, then each choice the other way: a merged tail kept apart, a short tail merged (with the copy back
    turned off), a small join not copied, a big one copied, the skippable calls; every forced build run against the
    unforced one; the derive finds the line that made an "original"."""
    if lacking("regs") or X64 or ARCH:
        skip("c2force flow (6 checks)", lacking("regs") or "x86 only")
        return
    if not (_c2b.get("force", {}).get("flow") if _c2b.table() is not None else True):
        skip("c2force flow (6 checks)", "no flow points in this build's table (force.flow)")
        return
    src = os.path.join(HERE, "tests", "data", "c2force", "flow.c")
    drv = os.path.join(HERE, "tests", "data", "c2force", "flowdrv.c")
    import tempfile as _tf
    kp = _tf.mkdtemp(prefix="c2force_flow_")
    sites = {}
    for f in ("tshort", "tlong", "cjoin", "cbig"):
        _c2force(src, "--func", f, "--force", "flowlog:", "--keep", os.path.join(kp, f))
        sites[f] = _flow_sites(os.path.join(kp, f))
    check("c2force flow: each probe's sites (one tail pair in tshort and tlong; one copy test in cjoin and cbig)",
          [len(sites[f].get("tailmerge", [])) for f in ("tshort", "tlong")] +
          [len(sites[f].get("codemotion", [])) for f in ("cjoin", "cbig")], [1, 1, 1, 1])
    ins = lambda o: _re.search(r"forced listing against the unforced one: bdiff \d+ \((\d+) -> (\d+)", o)   # noqa: E731
    tl = (sites["tlong"].get("tailmerge") or ["L0,L0"])[0]
    out = _c2force(src, "--func", "tlong", "--force", "tailmerge:%s=off" % tl, "--run", drv)
    m = ins(out)
    check("c2force flow tlong: the merged 24-byte tail kept in both arms (tailmerge off: 4 more instructions), run equal",
          (_flow(out), m and int(m.group(2)) - int(m.group(1)), bool(_re.search(r"outputs EQUAL", out))),
          ({"tailmerge %s off" % tl: "applied"}, 4, True))
    ts = (sites["tshort"].get("tailmerge") or ["L0,L0"])[0]
    cms = [y for x in sites["tshort"].get("codemotion", []) for y in ("--force", "codemotion:%s=off" % x)]
    out = _c2force(src, "--func", "tshort", "--force", "tailmerge:%s=on" % ts, *(cms + ["--run", drv]))
    m = ins(out)
    check("c2force flow tshort: the 15-byte tail merged (tailmerge on, and codemotion off so FgCodeMotion does not copy "
          "it back): one instruction fewer, run equal",
          (_flow(out).get("tailmerge %s on" % ts), m and int(m.group(1)) - int(m.group(2)),
           bool(_re.search(r"outputs EQUAL", out))), ("applied", 1, True))
    cj, cb = (sites["cjoin"].get("codemotion") or ["L0"])[0], (sites["cbig"].get("codemotion") or ["L0"])[0]
    out = _c2force(src, "--func", "cjoin", "--force", "codemotion:%s=off" % cj, "--run", drv)
    out2 = _c2force(src, "--func", "cbig", "--force", "codemotion:%s=on" % cb, "--run", drv)
    check("c2force flow cjoin / cbig: the small join not copied (2 instructions fewer), the 30-byte one copied (4 more); "
          "runs equal", ([int(m.group(2)) - int(m.group(1)) for m in (ins(out), ins(out2)) if m],
                         len(_re.findall(r"outputs EQUAL", out + out2))), ([-2, 4], 2))
    # the skippable calls that did something in skips (their return value is logged): each turned off on its own
    _c2force(src, "--func", "skips", "--force", "flowlog:", "--keep", os.path.join(kp, "skips"))
    did = sorted(set((m.group(1), m.group(2)) for m in _re.finditer(
        r"^# c2force flow \S+ (ftail|headmerge|crossjump|blockmove) (\S+?)#\d+ call ([0-9a-f]+)$",
        open(os.path.join(kp, "skips", "forced", "c2trace.log"), errors="replace").read(), _re.M) if m.group(3) != "0"))
    res = []
    for k, x in did:
        o = _c2force(src, "--func", "skips", "--force", "%s:%s=off" % (k, x), "--run", drv)
        b = _re.search(r"forced listing against the unforced one: bdiff (\d+)", o)
        res.append((k, _flow(o).get("%s %s off" % (k, x)), bool(b and int(b.group(1)) > 0),
                    bool(_re.search(r"outputs EQUAL", o))))
    check("c2force flow skips: the fall-through tail, both head merges and the cross jump c2 made, each turned off "
          "(the call skipped: the code changes), runs equal",
          (sorted(k for k, _, _, _ in res), all(r[1:] == ("applied", True, True) for r in res)),
          (["crossjump", "ftail", "headmerge", "headmerge"], True))
    orig = _orig_listing(_keep_obj(src, tl, os.path.join(kp, "orig")), "_tlong", os.path.join(kp, "orig_tlong.s"))
    wfile = os.path.join(kp, "w.c2force")
    out = _c2force(src, "--func", "tlong", "--asm-vs", orig, "--derive", "flow", "--write-directives", wfile)
    check("c2force flow derive: against tlong forced with its tail kept apart, `--derive flow` finds `tailmerge ... off` "
          "(bdiff 0) and writes it",
          (bool(_re.search(r"forced bdiff 0 rdiff 0$", out, _re.M)),
           [x.strip() for x in open(wfile) if x.startswith("tailmerge ")]), (True, ["tailmerge _tlong %s off" % tl]))
    # M&B F18: the derive ranks the flips by their distance from the differing code and says how far each is
    check("c2force flow derive: each trial says its distance from the differing code (`N from a difference`)",
          bool(_re.search(r"tailmerge \S+ %s off +\(\d+ matched, \d+ from a difference: bdiff" % tl, out)), True)
    # no `on` where c2 makes no size test: refused with the reason, nothing compiled
    o = _c2force(src, "--func", "skips", "--force", "crossjump:L5=on")
    o2 = _c2force(src, "--func", "skips", "--force", "headmerge:L3=on")
    check("c2force flow: `crossjump on` / `headmerge on` refused (no size or profitability rule in FgCrossJumpRemove / "
          "FgTryHeadMerge)", ("crossjump:L5=on: refused: c2 has no size rule there" in o, "headmerge:L3=on: refused: c2 has no size rule there" in o2),
          (True, True))
    # c2trace.py merges --pairs: every cross jump c2 did not make and every jcc head with nothing matched says why
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2trace.py"), "merges", "--func", "tshort", "--pairs",
                 src], capture_output=True, text=True, cwd=HERE)
    cx = _re.findall(r"^cross jump \(FgCrossJumpRemove\) at .*: no(.*)$", r.stdout, _re.M)
    hd = _re.findall(r"^head of a jcc \(FgTryHeadMerge\) at .*: no, 0 instruction\(s\) matched(.*)$", r.stdout, _re.M)
    check("c2trace.py merges --pairs (tshort): a reason on each cross jump not made and each jcc head with nothing "
          "matched", (bool(cx and hd), all(x.startswith(": ") for x in cx + hd)), (True, True))
    # the order chains of one compile renamed to the regions of another (a flow flip added a region before them)
    _sys.path.insert(0, os.path.join(HERE, "tools"))
    import c2force as _cf
    before = [(0, {0: "a", 1: "b"}), (1, {0: "x", 1: "y", 2: "x"}), (2, {0: "p", 1: "q"})]
    after = [(0, {0: "a", 1: "b"}), (1, {0: "z", 1: "w"}), (2, {0: "x", 1: "x", 2: "y"}), (3, {0: "p", 1: "q"})]
    r = _cf.rs_call("sched", dict(op="remap_orders", before=before, after=after, odirs=[
        ["f", 1, [2, 1], False], ["f", 2, [1, 0], True], ["f", 0, [1, 0], False], ["f", 9, [0, 1], False]]))
    got, gone = r["out"], r["gone"]
    check("c2force remap_orders: a chain follows its region's instructions (r1 -> r2, lex by text and rank; a hold stays a "
          "hold); a chain of no known region is dropped",
          (got, [x[1] for x in gone]), ([["f", 2, [1, 2], False], ["f", 3, [1, 0], True], ["f", 0, [1, 0], False]], [9]))


def c2force_written_set_tests():
    """--write-directives keeps no line a replay would refuse: a refused order line is written as a `# REFUSED:`
    comment with the reason, a chain applied in part is trimmed (with or without a match), and the kept set is
    re-verified to give the forced code; the derive tries `hold` on order pairs refused not-ready; progress lines on
    stderr and --budget; the failure messages that name the construct or tool (a stale temp name, ebp as the frame
    pointer, what kind of difference is left, mixed votes per web). tests/data/c2force/sched.c, force.c."""
    if lacking("regs") or X64 or ARCH:
        skip("c2force written sets (6 checks)", lacking("regs") or "x86 only")
        return
    if not (_c2b.get("force", {}).get("sched") if _c2b.table() is not None else True):
        skip("c2force written sets (6 checks)", "no schedule decision point in this build's table (force.sched)")
        return
    import tempfile as _tf, json as _json
    src = os.path.join(HERE, "tests", "data", "c2force", "sched.c")
    keep = _tf.mkdtemp(prefix="c2force_wset_")
    # (1) a refused line is left out, written as a comment with why; the kept set replays all applied, same code
    wfile = os.path.join(keep, "w1.c2force")
    out = _c2force(src, "--func", "args", "--force", "order:0:4<2", "--force", "order:0:6<2", "--keep",
                   os.path.join(keep, "k1"), "--write-directives", wfile)
    text = open(wfile).read() if os.path.exists(wfile) else ""
    orig = _orig_listing(os.path.join(keep, "k1", "forced", "sched.obj"), "_args", os.path.join(keep, "o1.s"))
    out2 = _c2force(src, "--func", "args", "--directives", wfile, "--asm-vs", orig)
    check("c2force written set: the refused `order 6<2` is a `# REFUSED:` comment with its not-ready pair, the kept "
          "set is re-verified (one compile) and replays all applied with the same code (bdiff 0 against the first "
          "forced compile); progress lines on stderr",
          ([x for x in text.splitlines() if not x.startswith(("# c2force", "#   order r0", "#   (dagdiff"))],
           bool(_re.search(r"re-verified \(one compile\)", out)), _orders(out2),
           bool(_re.search(r"forced bdiff 0 rdiff 0$", out2, _re.M)),
           bool(_re.search(r"^c2force: \[[\d.]+ s\] forced compile \(\d+ compile\(s\), \d+ cached\)$", out, _re.M))),
          (["order _args 0 4 < 2", "# REFUSED: order _args 0 6 < 2",
            "#   refused 6<2: not-ready (lex 6 waits on unissued lex 2)"],
           True, {"0:4<2": "applied"}, True, True))
    # (2) a chain applied in part is trimmed without a match too (no --asm-vs): 4<6<2 -> 4<2, re-verified
    wfile = os.path.join(keep, "w2.c2force")
    out = _c2force(src, "--func", "args", "--force", "order:0:4<6<2", "--write-directives", wfile)
    lines = [x.strip() for x in open(wfile)] if os.path.exists(wfile) else []
    check("c2force written set: a chain applied in part (4<6<2, 6<2 not ready) is trimmed to 4<2 without a match, "
          "and the trimmed comment says which pair was refused",
          ([x for x in lines if x.startswith("order ")], "#   refused 6<2: not-ready (lex 6 waits on unissued lex 2)"
           in lines, bool(_re.search(r"^# trimmed a directive applied in part", out, _re.M))),
          (["order _args 0 4 < 2"], True, True))
    # (3) hold on a pair refused not-ready: the "original" is args forced with `hold 5<6` (5, the push of p[1], waits
    # on the push 3; 6 is not one of 3's predecessors); a derived `order 5<6` is refused, the derive's hold trial
    # keeps it as hold (bdiff 4 -> 0)
    _c2force(src, "--func", "args", "--force", "hold:0:5<6", "--keep", os.path.join(keep, "k3"))
    orig = _orig_listing(os.path.join(keep, "k3", "forced", "sched.obj"), "_args", os.path.join(keep, "o3.s"))
    given, wfile = os.path.join(keep, "h.c2force"), os.path.join(keep, "w3.c2force")
    with open(given, "w") as f:
        f.write("order _args 0 5 < 6\n")
    out = _c2force(src, "--func", "args", "--asm-vs", orig, "--directives", given, "--derive", "scratch", "--revise",
                   "--write-directives", wfile)
    got = [x.strip() for x in open(wfile) if not x.startswith("#")] if os.path.exists(wfile) else None
    check("c2force derive: an order pair refused not-ready whose blocking node does not wait on the later one is tried "
          "as hold and kept (args `order 5<6` -> `hold 5<6`, the original's code)",
          (got, bool(_re.search(r"order pairs refused not-ready in the derived chains: r0 5<6 \(lex 5 waits on 3\)",
                                out))), (["hold _args 0 5 < 6"], True))
    # (4) --budget: past the deadline no kind is derived; the report and the file say what was left out
    wfile = os.path.join(keep, "w4.c2force")
    out = _c2force(src, "--func", "args", "--asm-vs", orig, "--budget", "0", "--write-directives", wfile)
    check("c2force --budget 0: every kind skipped (`# budget: the swap derive not done`), the file says so",
          (bool(_re.search(r"^# budget: the swap derive not done", out, _re.M)),
           bool(_re.search(r"^# budget: the derive stopped at the --budget deadline", open(wfile).read(), _re.M))
           if os.path.exists(wfile) else None), (True, True))
    # (5) messages: a temp name of another compile lists the nearest temps; ebp as the frame pointer (/Oy-)
    fsrc = os.path.join(HERE, "tests", "data", "c2force", "force.c")
    out = _c2force(fsrc, "--func", "sum", "--force", "reg:t99999=esi", "--force", "reg:%s=ebp" % ("s" if V6 else "i"),
                   "--", "/Oy-")
    check("c2force messages: `reg t99999` not reached says temp names are per compile and lists the nearest temps; "
          "`reg i ebp` under /Oy- refused reserved, ebp is the frame pointer",
          (_dirs(out), bool(_re.search(r"temp names are per source and per compile .* nearest temps with a web here: "
                                       r"t\d+", out)),
           bool(_re.search(r"ebp is this function's frame pointer in our compile", out))),
          ({"t99999=esi": "not reached", ("s" if V6 else "i") + "=ebp": "REFUSED reserved"}, True, True))
    # (6) offline: what kind of difference is left (frame size, frame kind, instructions on one side), mixed votes
    code = ("import sys, os, json; sys.path.insert(0, os.path.join(%r, 'tools')); import c2force\n"
            "ours = [('push', 'ebp'), ('mov', 'ebp, esp'), ('sub', 'esp, 8'), ('mov', 'eax, dword ptr [ebp + 8]'),"
            " ('add', 'eax, 1'), ('mov', 'esp, ebp'), ('pop', 'ebp'), ('ret', '')]\n"
            "orig = [('sub', 'esp, 0xc'), ('mov', 'eax, dword ptr [esp + 0x10]'), ('inc', 'eax'),"
            " ('add', 'esp, 0xc'), ('ret', '')]\n"
            "side = c2force.tsweep._rs_side\n"
            "k = c2force.rs_call('score', dict(x64=False, va0=None, win=8, want=['residual'], ours=side(ours, ours),"
            " orig=side(orig, orig), frame_point=False))['residual']['lines']\n"
            "k = [x[1] for x in k]\n"
            "fn = {'rows': [{'name': 'a', 'out': 'eax'}, {'name': 'a', 'out': 'esi'}]}\n"
            "m = c2force.rs_call('regs', dict(op='mixed_note', fn=fn, name='a', searched=True, note="
            "'mixed votes (esi->edi:3 eax->ecx:1): not derived'))\n"
            "print(json.dumps([[x.split(':')[0] for x in k], m]))" % HERE)
    r = _sp.run([_sys.executable, "-c", code], capture_output=True, text=True, cwd=HERE)
    try:
        kinds, note = _json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        kinds = note = None
        print(r.stdout[-2000:], r.stderr[-2000:])
    check("c2force rest_kinds: frame size, frame kind and instructions on one side named; mixed votes name each web "
          "and `VAR#k`",
          (kinds[:2] if kinds else None, any("on one side only" in x for x in kinds or []),
           bool(note and "#2 (esi) wants edi (3 votes)" in note and "`reg FUNC a#k REG`" in note)),
          (["frame size", "frame kind"], True, True))


c2force_written_set_tests()


def _keep_obj(src, site, keep):
    """The object of flow.c forced with `tailmerge SITE off` on tlong (the "original" of the derive check)."""
    _c2force(src, "--func", "tlong", "--force", "tailmerge:%s=off" % site, "--keep", keep)
    return os.path.join(keep, "forced", "flow.obj")


def c2force_opt_tests():
    """T40 M1 (docs/c2/c2force.md "Copy propagation and CSE"; tests/data/c2force/opt.c, optdrv.c): GlobalOptimize's
    CSE and copy-propagation sites in a flowlog compile, `cse off` recomputing the second a * b, `copyprop off` at a
    site that found a value; every forced build run against the unforced one; `on` refused."""
    pts = _c2b.get("force", {}).get("flow", {}) if _c2b.table() is not None else {"cv": 1, "cantcse": 1}
    if lacking("regs") or X64 or ARCH or not (pts.get("cv") and pts.get("cantcse")):
        skip("c2force copyprop / cse (4 checks)", lacking("regs") or "no cv / cantcse points in this build's table")
        return
    src = os.path.join(HERE, "tests", "data", "c2force", "opt.c")
    drv = os.path.join(HERE, "tests", "data", "c2force", "optdrv.c")
    import tempfile as _tf
    kp = _tf.mkdtemp(prefix="c2force_opt_")
    _c2force(src, "--func", "cse", "--force", "flowlog:", "--keep", os.path.join(kp, "cse"))
    log = open(os.path.join(kp, "cse", "forced", "c2trace.log"), errors="replace").read()
    cs = _re.findall(r"^# c2force flow \S+ cse (L\d+)#\d+ call 0$", log, _re.M)
    check("c2force cse: flowlog lists the CSE'd second a * b (GoptCantCse said 0) and copy-propagation sites",
          (len(cs) >= 1, "copyprop" in log), (True, True))
    out = _c2force(src, "--func", "cse", "--force", "cse:%s=off" % (cs[0] if cs else "L0"), "--run", drv)
    m = _re.search(r"forced listing against the unforced one: bdiff \d+ \((\d+) -> (\d+)", out)
    check("c2force cse off: the product recomputed (more instructions), run equal",
          (_flow(out).get("cse %s off" % (cs[0] if cs else "L0")), bool(m and int(m.group(2)) > int(m.group(1))),
           bool(_re.search(r"outputs EQUAL", out))), ("applied", True, True))
    _c2force(src, "--func", "copy", "--force", "flowlog:", "--keep", os.path.join(kp, "copy"))
    log = open(os.path.join(kp, "copy", "forced", "c2trace.log"), errors="replace").read()
    cp = _re.findall(r"^# c2force flow \S+ copyprop (L\d+#\d+) call (?!0$)[0-9a-f]+$", log, _re.M)
    out = _c2force(src, "--func", "copy", "--force", "copyprop:%s=off" % (cp[0] if cp else "L0"), "--run", drv)
    check("c2force copyprop off at a site that found a value: applied, run equal",
          (bool(cp), _flow(out).get("copyprop %s off" % (cp[0] if cp else "L0")), bool(_re.search(r"outputs EQUAL", out))),
          (True, "applied", True))
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2force.py"), src, "--func", "cse", "--force",
                 "cse:L3=on"], capture_output=True, text=True, cwd=HERE)
    check("c2force cse on / copyprop on: refused (only `off` is built)", "refused" in r.stdout + r.stderr, True)


c2force_flow_tests()
c2force_opt_tests()
