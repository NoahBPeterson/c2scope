"""What a function's own code says about the flags it was built with, against the flags a corpus row guesses (an
unmatched function's are its module's default).  Doc: docs/c2/lift2il.md, "Flags the code shows".

    fix(flags, code, va) -> the flags with /arch:SSE, /EHsc and /GS- set as the code shows

- scalar SSE arithmetic or float moves: cl 14.00 / 15.00 x86 writes them only under /arch:SSE or SSE2;
- scalar SSE arithmetic (mulss ..): /fp:fast too. Under /fp:precise cl 15.00 computes on x87 even with /arch:SSE: of
  Spore's matched /arch:SSE functions with SSE arithmetic, 1244 are /fp:fast and 9 are not;
- a C++ EH frame (fs:[0] linked at the entry): /EHsc (the weakest of /EHs, /EHa, /EHsc);
- no stack cookie anywhere (`mov r, [cookie]; xor r, esp / ebp`): /GS-, which changes nothing but a cookie's absence;
  a cookie: no /GS-.
- an ebp frame and slots everywhere: /Od, whatever the row says (od_code);
- /Od: /Ob1 (10,257 of Spore's 10,266 matched /Od functions have it; without it nothing is inlined), /arch:SSE and
  /fp:fast as above.
13.10 builds are left alone (no /arch there changes x87). L2C_FLAGFIX=0: off.
"""
import os, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

SSE = re.compile(r"^(movss|mulss|addss|subss|divss|comiss|ucomiss|cvtsi2ss|cvttss2si)$")
SSE2 = re.compile(r"^(movsd|mulsd|addsd|subsd|divsd|comisd|ucomisd|cvtsi2sd|cvttsd2si|cvtss2sd|cvtsd2ss)$")


def evidence(code, va):
    import w8_diff
    ins = [(i.mnemonic, i.op_str) for i in w8_diff.dis(code, va)]
    sse = any(SSE.match(m) for m, _o in ins)
    sse2 = any(SSE2.match(m) and "xmm" in o for m, o in ins)
    arith = any(re.match(r"^(mul|add|sub|div)s[sd]$", m) for m, _o in ins)
    eh = any(o.endswith("fs:[0]") for _m, o in ins[:16])
    cookie = False
    for (m0, o0), (m1, o1) in zip(ins[:40], ins[1:41]):
        r = re.match(r"^(e\w\w), dword ptr \[0x[0-9a-f]+\]$", o0)
        if m0 == "mov" and r and m1 == "xor" and o1 in ("%s, esp" % r.group(1), "%s, ebp" % r.group(1)):
            cookie = True
    math = any(m in ("fabs", "fsqrt", "fsin", "fcos") for m, _o in ins)
    return dict(math=math, arith=arith, sse=sse, sse2=sse2, eh=eh, cookie=cookie)


def od_code(code, va):
    """The code is an unoptimized (/Od) function's: an ebp frame, 3 in 10 instructions or more on its slots, none of
    its callee-saved registers used to hold a value across statements (`mov [ebp - n], ecx` for `this`, reloads).
    Spore: 137 unmatched rows the corpus calls /O2 are such; lifted as /Od 75 of them match at once."""
    import w8_diff
    ins = [(i.mnemonic, i.op_str) for i in w8_diff.dis(code, va)]
    n = len(ins)
    if n < 6 or ins[0] != ("push", "ebp") or ins[1] != ("mov", "ebp, esp"):
        return False
    if any(m == "and" and o.startswith("esp,") for m, o in ins[:8]):
        return False
    return sum(1 for _m, o in ins if "ebp -" in o or "ebp +" in o) / n > 0.30


def fix(flags, code, va, c2=""):
    if os.environ.get("L2C_FLAGFIX", "1") != "1":
        return flags
    fl = flags.split()
    if "/O2" in fl and not str(c2).startswith("13") and od_code(code, va):
        fl = ["/Od" if f == "/O2" else f for f in fl if f != "/GS-"]
    if "/Od" in fl and not str(c2).startswith("13"):
        if not any(f.startswith("/Ob") for f in fl):
            fl.insert(fl.index("/Od") + 1, "/Ob1")
        e = evidence(code, va)
        if (e["sse"] or e["sse2"]) and not any(f.startswith("/arch:") for f in fl):
            fl.append("/arch:SSE2" if e["sse2"] else "/arch:SSE")
        if e["arith"] and not any(f.startswith("/fp:") for f in fl):
            fl.append("/fp:fast")
        if e["math"] and "/Oi" not in fl:                        # fabs written in place: at /Od only /Oi does that
            fl.append("/Oi")
        return " ".join(fl)
    if "/Od" in fl or str(c2).startswith("13") or not any(f in ("/O2", "/O1", "/Ox") for f in fl):
        return flags
    e = evidence(code, va)
    if not any(f.startswith("/arch:") for f in fl):
        if e["sse2"]:
            fl.append("/arch:SSE2")
        elif e["sse"]:
            fl.append("/arch:SSE")
    if e["arith"] and not any(f.startswith("/fp:") for f in fl):
        fl.append("/fp:fast")
    if e["eh"] and not any(f.startswith("/EH") for f in fl):
        fl.append("/EHsc")
    if e["cookie"]:
        fl = [f for f in fl if f != "/GS-"]
    elif "/GS-" not in fl:
        fl.append("/GS-")
    return " ".join(fl)
