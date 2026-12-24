#!/usr/bin/env python3
"""liftcalls.py: does the lifter read every way cl passes values between functions? One small caller and its callee per way.

  liftcalls.py run [--only REGEX] [--jobs N] [--all] [--keep DIR]
                                 build the pairs (c2's own inline assembler), lift every function (lift2il.py), run each
                                 function's IL beside its code (ilcheck.py), then the pair's IL as one program (the
                                 caller's IL calling the callee's) beside the real code; prints what is not right
  liftcalls.py run --cpp [..]    the C++ of each function from the lifter, compiled: the caller's calling the original
                                 callee, and the callee's called by the original caller. `no C++` counts the functions
                                 of a register convention no C++ declaration has
  liftcalls.py run --cpp --form general [..]    the same with the general form (il2c_lift.runnable), which has every convention
  liftcalls.py seeds [--only ..] is the lift the same under every hash seed of Python: the IL and the C++ of each function
                                 under PYTHONHASHSEED 1, 2 and 3 (a set of strings that numbers or picks something)
  liftcalls.py run --cl [--flags "/O1 /fp:fast"]
                                 the cases of liftcalls_cl.py instead: both sides in C++, compiled by cl itself (C2_BUILD's;
                                 --flags after /O2, default /arch:SSE2)
  liftcalls.py show NAME         one case: its code, its IL and the verdicts
  liftcalls.py list              the groups of cases, with how many of each

The pair run is the strict part. ilcheck.py makes up what a call returns and cannot see an argument that is missing where
the caller cleans the stack; here the callee's IL gets what the caller's IL passes and nothing else (a register or a stack
slot that was not passed holds garbage), so an argument lost on either side, a result read that is not returned, or two
sides that disagree about a register show as another value in memory.

A case that is known to fail is listed in KNOWN with the reason and what it fails with; it is reported as `known`, counts as
not right in the totals, and is an error when it starts to pass (the list is then out of date) or fails in another way.

Needs what liftforms.py needs: cl and link, and a Python with unicorn (LIFTCHECK_PYTHON).
"""
import argparse, collections, json, os, re, struct, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import callcases, callcases_callee, callcases_frame, callcases_seen, liftforms                                                            # noqa: check_python, FLOATS

# ---- the cases ------------------------------------------------------------------------------------------------------
# A case: name -> {role: [instructions]}. Role c is the caller, `void __cdecl c(char* p, int a, int b)`; e and f are what it
# calls (`@e`, `@f` in the code). What p points at:
INT = lambda n: "[esi+%d]" % (4 * n)                  # +0   16 dwords, any value
FLT = lambda n: "[esi+%d]" % (64 + 4 * n)             # +64  8 floats
DBL = lambda n: "[esi+%d]" % (96 + 8 * n)             # +96  4 doubles
OBJ, PE, PF = "[esi+128]", "[esi+132]", "[esi+136]"    # an object (its first dword a table: e f e f ..), &e, &f
RES = lambda n=0: "[esi+%d]" % (192 + 4 * n)          # results go here; an object's members are its dwords 1..15
CASES, GROUP, RETS, PASSED = collections.OrderedDict(), {}, {}, {}
KNOWN = {                       # a case that does not pass yet -> (why, what it fails with now: a regular expression over "verdict: message")
    "second result in ecx": ("refused: a result in ecx beside eax (cl makes none; assembly does)", "refused: "),
    "tail call of the caller itself": ("nothing calls the caller, so nothing says that what the jump comes back with is a result",
                                       "wrong: return: .* the IL's None"),
    "o->get()->m(x): x pushed before the virtual get()": ("`o->get(x)->m()` is the same code: only the methods themselves tell", r"wrong: store: at p\+192"),
    "a vector passed in xmm0": ("refused: vector arguments are not supported", "refused: .*a vector argument in xmm0"),
    "a conditional jump out of the function": ("refused on purpose: the function list has cut one function in two", "refused: .*a conditional jump out of the function"),
}
KNOWN_CPP = {
    "a vector passed in xmm0 / c": KNOWN["a vector passed in xmm0"],
    "a conditional jump out of the function / e": KNOWN["a conditional jump out of the function"],
    "an int of two paths shifted left as 64 bits / c": ("a count of 64 or more: C++ does not say what such a shift gives", r"wrong: at p\+192: \w+, the C\+\+'s 0{8}"),
}
KNOWN_CPP["a vector passed in xmm0 / e"] = KNOWN["a vector passed in xmm0"]
KNOWN_GENERAL = {k + " / c": KNOWN[k] for k in ("o->get()->m(x): x pushed before the virtual get()",)}       # (--form general alone)
KNOWN_GENERAL["o->get()->m(x): x pushed before the virtual get() / c"] = (KNOWN["o->get()->m(x): x pushed before the virtual get()"][0], "wrong: the recompiled code fails")
KNOWN_CPP["second result in ecx / c"] = KNOWN["second result in ecx"]
KNOWN_CPP["second result in ecx / e"] = ("the callee's own code does not show that ecx is a result; its C++ returns eax alone", r"wrong: at p\+196")
OWN = "the caller goes on with a value in a register that it knows this callee leaves alone"


for _k in ("a dividend of 64 bits", "a signed dividend of 64 bits"):
    KNOWN_CPP[_k + " / e"] = ("its C++ is an __int64 division, which cl calls the library for: the test links none", r"cl error: the object needs __a(?:u)?lldvrm")


def known(table, k, v, m):
    """a case's verdict against the table of known failures: `known` only for the failure that is recorded"""
    if k not in table or v == "right" and CL and (CL_FLAGS != ["/arch:SSE2"] or k in ELSEWHERE or os.environ.get("C2_BUILD", "14.00")[:5] != "14.00"):
        return v, m                                       # (--cl: not every known case fails with every compiler and flag)
    if v == "right":
        return "passes", "is in the list of known failures: take it out"
    return ("known", table[k][0]) if re.match(table[k][1], "%s: %s" % (v, m), re.S) else (v, "%s (known to fail, but with %s)" % (m, table[k][1]))

_G = [""]
IN, UP = "push esi|mov esi, [esp+8]", "pop esi|ret"
R32 = ("eax", "ecx", "edx", "ebx", "esi", "edi")


def lines(s):
    return [x.strip() for x in s.split("|") if x.strip()]


def case(name, c, e="ret", f=None, h=None, frame=True, ret=None, passed=None):
    """c, e, f, h: the functions' code; frame: c gets the standard entry (esi = p) and exit; ret: what the caller itself
    returns ("i1", "i2", "i4", "i8", "f8"), compared as well; passed: how many arguments c's IL passes
    in all (one too many does no harm when the two run)"""
    assert name not in CASES, name
    CASES[name] = {"c": lines(IN + "|" + c + "|" + UP) if frame else lines(c), "e": lines(e)}
    if f:
        CASES[name]["f"] = lines(f)
    if h:
        CASES[name]["h"] = lines(h)
    GROUP[name], RETS[name] = _G[0], ret
    if passed is not None:
        PASSED[name] = passed


def mix(srcs, ld="mov"):
    """eax = a value every source and their order change"""
    out = []
    for n, s in enumerate(srcs):
        out.append("mov eax, %s" % s if n == 0 else "lea eax, [eax+eax*2]|add eax, %s" % s)
    return "|".join(out) or "mov eax, 77h"


# one argument of each kind: (what the caller writes for argument n, its bytes)
def put(kind, n, style="r"):
    if kind == "i":
        return ("push dword ptr " + INT(n) if style == "m" else "mov eax, %s|push eax" % INT(n)), 4
    if kind == "k":
        return "push %d" % (n + 5), 4
    if kind == "b":
        return "mov al, byte ptr %s|push eax" % INT(n), 4
    if kind == "w":
        return "movzx eax, word ptr %s|push eax" % INT(n), 4
    if kind == "q":
        return "mov eax, %s|push eax|mov eax, %s|push eax" % (INT(n + 1), INT(n)), 8
    if kind == "f":
        return "fld dword ptr %s|push ecx|fstp dword ptr [esp]" % FLT(n), 4
    if kind == "fm":
        return "mov eax, %s|push eax" % FLT(n), 4                       # (a float moved as an integer)
    if kind == "d":
        return "fld qword ptr %s|sub esp, 8|fstp qword ptr [esp]" % DBL(n % 4), 8
    if kind == "fx":
        return "movss xmm0, dword ptr %s|push ecx|movss dword ptr [esp], xmm0" % FLT(n), 4
    if kind == "dx":
        return "movsd xmm0, qword ptr %s|sub esp, 8|movsd qword ptr [esp], xmm0" % DBL(n % 4), 8
    if kind == "s8":
        return "sub esp, 8|mov eax, esp|mov ecx, %s|mov [eax], ecx|mov ecx, %s|mov [eax+4], ecx" % (INT(n), INT(n + 1)), 8
    if kind == "s12":
        return ("sub esp, 12|mov eax, esp|mov ecx, %s|mov [eax], ecx|mov ecx, %s|mov [eax+4], ecx|mov ecx, %s|"
                "mov [eax+8], ecx" % (INT(n), INT(n + 1), INT(n + 2))), 12
    if kind == "s24":
        return "sub esp, 24|mov ecx, 6|mov edi, esp|rep movsd|mov esi, ebx", 24
    raise KeyError(kind)


def take(kinds, first=4, regs=(), this=False):
    """the callee's body for these stack arguments (from [esp+first] on): everything mixed into eax, or into st0 when a
    float is among them. -> (code, floats?)"""
    at, ints, fl = first, list(regs), []
    if this:
        ints.append("[ecx+4]")
    for k in kinds:
        a = "[esp+%d]" % at
        if k in ("i", "k"):
            ints.append(a)
        elif k == "b":
            ints.append("b" + a)
        elif k == "w":
            ints.append("w" + a)
        elif k in ("q", "s8", "s12", "s24"):
            ints += ["[esp+%d]" % (at + 4 * j) for j in range({"q": 2, "s8": 2, "s12": 3, "s24": 6}[k])]
        else:
            fl.append(("dword" if k[0] == "f" else "qword") + " ptr " + a)
        at += {"q": 8, "d": 8, "dx": 8, "s8": 8, "s12": 12, "s24": 24}.get(k, 4)
    out = []
    for n, s in enumerate(ints):
        if s[0] in "bw" and s[1] == "[":
            s = ("movzx edx, byte ptr " if s[0] == "b" else "movsx edx, word ptr ") + s[1:]
            out.append(s + ("|mov eax, edx" if n == 0 else "|lea eax, [eax+eax*2]|add eax, edx"))
        else:
            out.append("" if n == 0 and s == "eax" else "mov eax, %s" % s if n == 0 else "lea eax, [eax+eax*2]|add eax, %s" % s)
    if fl:
        out.append("fld " + fl[0])
        out += ["%s %s" % (("fsub", "fmul")[n % 2], s) for n, s in enumerate(fl[1:])]
        if ints:
            out.append("and eax, 0fffh|push eax|fiadd dword ptr [esp]|add esp, 4")
    return "|".join(x for x in out if x) or "mov eax, 77h", bool(fl)


def convs():
    """every standard convention with 0 to 6 dwords, and with each kind of argument"""
    def pair(name, conv, kinds, style="r"):
        regs, stack = [], list(enumerate(kinds))
        if conv == "fastcall":
            for r in ("ecx", "edx"):
                q = next((x for x in stack if x[1] in ("i", "k")), None)
                if q:
                    regs.append((r, q))
                    stack.remove(q)
        elif conv == "thiscall":
            regs = [("ecx", None)]
        code, size = [], 0
        for n, k in reversed(stack):
            t, b = put(k, n, style)
            code.append(t)
            size += b
        for r, q in reversed(regs):
            code.append("mov %s, %s" % (r, OBJ if q is None else INT(q[0]) if q[1] == "i" else str(q[0] + 5)))
        code.append("call @e")
        if conv == "cdecl" and size:
            code.append("add esp, %d" % size if size > 4 or style == "m" else "pop ecx")
        body, fl = take([k for _n, k in stack], regs=[r for r, q in regs if q], this=conv == "thiscall")
        code.append("fstp qword ptr %s" % RES() if fl else "mov %s, eax" % RES())
        if "s24" in kinds:                                            # (p kept in ebx)
            code = ["push ebx|push edi|mov ebx, esi"] + code + ["pop edi|pop ebx"]
        case(name, "|".join(code), body + ("|ret %d" % size if conv != "cdecl" and size else "|ret"))
    for conv in ("cdecl", "stdcall", "fastcall", "thiscall"):
        _G[0] = "%s: 0 to 6 dwords" % conv
        for n in range(7):
            pair("%s(%s)" % (conv, ",".join("i" * n)), conv, ["i"] * n)
            if n:
                pair("%s(%s) push m" % (conv, ",".join("i" * n)), conv, ["i"] * n, "m")
        _G[0] = "%s: kinds of argument" % conv
        for ks in ("k", "b", "w", "q", "f", "fm", "d", "fx", "dx", "s8", "s12", "s24", "b i", "i b", "w w", "i q", "q i", "i f",
                   "f i", "f f", "f f f", "d d", "d i", "i d", "i f d", "fx fx", "i fx", "dx i", "i s12", "s12 i", "k k k",
                   "s8 s8", "q q", "b w i"):
            ks = ks.split()
            pair("%s(%s)" % (conv, ",".join(ks)), conv, ks)


def results():
    """what comes back, and where it is read"""
    _G[0] = "results"
    x = "mov eax, %s|push eax|call @e|" % INT(0)
    a = "mov eax, [esp+4]"
    for nm, pre, post in (("cdecl", "", "add esp, 4|"), ("stdcall", " 4", "")):
        e = lambda body: body + "|ret" + pre
        t = " (%s)" % nm
        case("result al, tested" + t, x + post + "test al, al|je skip|mov dword ptr %s, 1|skip:" % RES(), e(a + "|cmp eax, 3|setg al"))
        case("result al, widened" + t, x + post + "movzx eax, al|mov %s, eax" % RES(), e("mov al, [esp+4]|xor al, 5"))
        case("result al, stored" + t, x + post + "mov byte ptr %s, al" % RES(), e("mov al, [esp+4]|inc al"))
        case("result al, zeroed eax" + t, x + post + "mov %s, eax" % RES(), e("mov ecx, [esp+4]|xor eax, eax|cmp ecx, 3|setg al"))
        case("result ax, sign extended" + t, x + post + "movsx eax, ax|mov %s, eax" % RES(), e("mov ax, [esp+4]|add ax, 7"))
        case("result ax, stored" + t, x + post + "mov word ptr %s, ax" % RES(), e("movzx eax, word ptr [esp+4]|add eax, 7"))
        case("result eax, tested" + t, x + post + "test eax, eax|jle skip|mov %s, eax|skip:" % RES(), e(a + "|sub eax, 9"))
        case("result eax, unused" + t, x + post + "mov dword ptr %s, 1" % RES(1), e("mov ecx, [esp+4]|mov eax, @g|mov [eax], ecx"))
        case("result none" + t, x + post + "mov dword ptr %s, 1" % RES(1), e("mov ecx, [esp+4]|mov dword ptr @g, ecx"))
        case("result edx:eax, stored" + t, x + post + "mov %s, eax|mov %s, edx" % (RES(), RES(1)), e(a + "|cdq|add eax, 5|adc edx, 1"))
        case("result edx:eax, low read" + t, x + post + "mov %s, eax" % RES(), e(a + "|cdq"))
        case("result edx:eax, high read" + t, x + post + "mov %s, edx" % RES(), e(a + "|imul eax, 77h|cdq"))
        case("result edx:eax, added" + t, x + post + "add eax, %s|adc edx, %s|mov %s, eax|mov %s, edx" % (INT(2), INT(3), RES(), RES(1)),
             e(a + "|cdq"))
        case("result 8-byte struct" + t, x + post + "mov %s, eax|mov %s, edx" % (RES(), RES(1)), e(a + "|lea edx, [eax+eax*4]"))
        case("result st0, float stored" + t, x + post + "fstp dword ptr %s" % RES(), e("fild dword ptr [esp+4]"))
        case("result st0, double stored" + t, x + post + "fstp qword ptr %s" % RES(), e("fild dword ptr [esp+4]|fmul st(0), st(0)"))
        case("result st0, unused" + t, x + post + "fstp st(0)|mov dword ptr %s, 1" % RES(), e("fild dword ptr [esp+4]"))
        case("result st0, used in a sum" + t, x + post + "fadd qword ptr %s|fstp qword ptr %s" % (DBL(1), RES()), e("fild dword ptr [esp+4]"))
        case("result st0, compared" + t, x + post + "fcomp dword ptr %s|fnstsw ax|test ah, 5|jp skip|mov dword ptr %s, 1|skip:" % (FLT(1), RES()),
             e("fild dword ptr [esp+4]"))
        y = x.replace(INT(0), INT(1))
        case("result kept across a call" + t, "push edi|" + x + post + "mov edi, eax|" + y + post + "sub eax, edi|pop edi|mov %s, eax" % RES(),
             e(a + "|lea eax, [eax+eax*2+1]"))
        case("result passed on" + t, x + post + "push eax|call @e|" + post + "mov %s, eax" % RES(), e(a + "|lea eax, [eax+eax*2+1]"))
        case("float result passed on" + t, x + post + "push ecx|fstp dword ptr [esp]|call @f|" + post + "fstp dword ptr %s" % RES(),
             e("fild dword ptr [esp+4]"), "fld dword ptr [esp+4]|fadd st(0), st(0)|ret" + pre)
        case("hidden result pointer" + t, "sub esp, 12|mov eax, %s|push eax|lea ecx, [esp+4]|push ecx|call @e|" % INT(0) +
             ("add esp, 8|" if post else "") + "mov ecx, [eax]|mov %s, ecx|mov edx, [eax+4]|mov %s, edx|mov eax, [eax+8]|mov %s, eax|add esp, 12"
             % (RES(), RES(1), RES(2)), "mov eax, [esp+4]|mov ecx, [esp+8]|mov [eax], ecx|inc ecx|mov [eax+4], ecx|neg ecx|mov [eax+8], ecx|ret" +
             (" 8" if pre else ""))
        case("hidden result pointer, the local read" + t, "sub esp, 12|mov eax, %s|push eax|lea ecx, [esp+4]|push ecx|call @e|" % INT(0) +
             ("add esp, 8|" if post else "") + "mov ecx, [esp]|mov %s, ecx|mov edx, [esp+4]|mov %s, edx|mov eax, [esp+8]|mov %s, eax|add esp, 12"
             % (RES(), RES(1), RES(2)), "mov eax, [esp+4]|mov ecx, [esp+8]|mov [eax], ecx|inc ecx|mov [eax+4], ecx|neg ecx|mov [eax+8], ecx|ret" +
             (" 8" if pre else ""))
    case("hidden result pointer (thiscall)", "sub esp, 8|lea eax, [esp]|push eax|mov ecx, %s|call @e|mov ecx, [eax]|mov %s, ecx|mov edx, [eax+4]|"
         "mov %s, edx|add esp, 8" % (OBJ, RES(), RES(1)), "mov eax, [esp+4]|mov edx, [ecx+4]|mov [eax], edx|mov ecx, [ecx+8]|mov [eax+4], ecx|ret 4")
    case("result xmm0 (a private convention)", x + "add esp, 4|movss dword ptr %s, xmm0" % RES(), "cvtsi2ss xmm0, dword ptr [esp+4]|ret")
    # a second result, or a register the caller knows the callee leaves alone (whole-program code)
    for r, o in (("ecx", "edx"), ("edx", "ecx")):
        case("second result in " + r, x + "add esp, 4|mov %s, eax|mov %s, %s" % (RES(), RES(1), r),
             "mov eax, [esp+4]|lea %s, [eax+eax*2+1]|ret" % r)
        case("%s alive across the call" % r, "mov eax, %s|mov %s, %s|push eax|call @e|add esp, 4|mov %s, eax|mov %s, %s" % (
            INT(0), r, INT(1), RES(), RES(1), r), "mov eax, [esp+4]|lea %s, [eax+eax*2+1]|mov eax, %s|ret" % (o, o))
        case("%s and eax alive across a call that returns nothing" % r, "mov eax, %s|mov %s, %s|call @e|mov %s, eax|mov %s, %s" % (
            INT(0), r, INT(1), RES(), RES(1), r), "mov %s, 5|mov dword ptr @g, %s|ret" % (o, o))


def custom():
    """conventions cl makes for functions whose callers it sees all of: arguments in any registers"""
    def pair(regs, nst, clean):
        saved = [r for r in regs if r in ("ebx", "edi")]
        pushes, k = "", 0
        c = "".join("push %s|" % r for r in saved)
        for j in reversed(range(nst)):
            c += "mov eax, %s|push eax|" % INT(8 + j)
        order = [r for r in regs if r != "esi"] + [r for r in regs if r == "esi"]
        p = "esi"
        if "esi" in regs:                                             # p itself in edi, or in ebp
            q = "ebp"
            c = "push ebp|mov ebp, esi|" + c.replace("[esi", "[ebp")
        for j, r in enumerate(order):
            c += "mov %s, %s|" % (r, INT(j).replace("esi", "ebp") if "esi" in regs else INT(j))
        c += "call @e|" + ("add esp, %d|" % (4 * nst) if nst and clean == "caller" else "")
        c += "mov %s, eax|" % (RES().replace("esi", "ebp") if "esi" in regs else RES())
        c += "".join("pop %s|" % r for r in reversed(saved)) + ("pop ebp|" if "esi" in regs else "")
        e = mix(sorted(regs, key=lambda r: r != "eax") + ["[esp+%d]" % (4 + 4 * j) for j in range(nst)]).replace("mov eax, eax|", "")
        if e == "mov eax, eax":
            e = "lea eax, [eax+eax*2+1]"
        name = "args in %s%s" % (" ".join(regs), " + %d on the stack, the %s cleans" % (nst, clean) if nst else "")
        case(name, c, e + ("|ret %d" % (4 * nst) if nst and clean == "callee" else "|ret"))
    sets = [(r,) for r in R32] + [(a, b) for n, a in enumerate(R32) for b in R32[n + 1:]] + \
        [("eax", "ecx", "edx"), ("eax", "ecx", "esi"), ("ecx", "edx", "esi"), ("eax", "esi", "edi"), ("ecx", "esi", "edi"),
         ("ebx", "esi", "edi"), ("eax", "ecx", "edx", "esi")]
    for nst in (0, 1, 2):
        for clean in ("caller", "callee") if nst else ("",):
            _G[0] = "private conventions: %d on the stack%s" % (nst, ", the %s cleans" % clean if clean else "")
            for s in sets if nst < 2 else sets[:6] + sets[-7:]:
                pair(s, nst, clean)


def areas():
    """how the outgoing arguments are written, and who takes them off when"""
    _G[0] = "argument areas"
    two = "mov eax, [esp+4]|lea eax, [eax+eax*2]|add eax, [esp+8]|ret"
    three = "mov eax, [esp+4]|lea eax, [eax+eax*2]|add eax, [esp+8]|lea eax, [eax+eax*2]|sub eax, [esp+12]|ret"
    one = "mov eax, [esp+4]|lea eax, [eax+eax*4+3]|ret"
    ff = "fld dword ptr [esp+4]|fsub dword ptr [esp+8]|ret"
    get = "mov eax, dword ptr @g|add eax, 3|ret"
    P = lambda n: "mov eax, %s|push eax|" % INT(n)
    R = "mov %s, eax" % RES()
    case("room for two floats at once", "fld dword ptr %s|sub esp, 8|fstp dword ptr [esp+4]|fld dword ptr %s|fstp dword ptr [esp]|call @e|add esp, 8|"
         "fstp dword ptr %s" % (FLT(0), FLT(1), RES()), ff)
    case("room for two floats at once (stdcall)", "fld dword ptr %s|sub esp, 8|fstp dword ptr [esp+4]|fld dword ptr %s|fstp dword ptr [esp]|call @e|"
         "fstp dword ptr %s" % (FLT(0), FLT(1), RES()), ff + " 8")
    case("room for two doubles at once", "sub esp, 16|fld qword ptr %s|fstp qword ptr [esp+8]|fld qword ptr %s|fstp qword ptr [esp]|call @e|add esp, 16|"
         "fstp qword ptr %s" % (DBL(0), DBL(1), RES()), "fld qword ptr [esp+4]|fsub qword ptr [esp+12]|ret")
    case("dwords moved into room made first", "sub esp, 8|mov eax, %s|mov ecx, %s|mov [esp], eax|mov [esp+4], ecx|call @e|add esp, 8|%s" % (INT(0), INT(1), R), two)
    case("an int pushed over a float's room", "fld dword ptr %s|push ecx|fstp dword ptr [esp]|%scall @e|add esp, 8|fstp dword ptr %s" % (FLT(0), P(0), RES()),
         "fild dword ptr [esp+4]|fsub dword ptr [esp+8]|ret")
    case("a float into a pushed int's place", "%sfld dword ptr %s|fstp dword ptr [esp]|call @e|add esp, 4|fstp dword ptr %s" % (P(0), FLT(0), RES()),
         "fld dword ptr [esp+4]|fadd st(0), st(0)|ret")
    case("a push scheduled among the loads", "mov eax, %s|mov ecx, %s|push eax|mov edx, %s|push ecx|push edx|call @e|add esp, 12|%s" % (INT(0), INT(1), INT(2), R), three)
    case("g(f(x), y): y pushed before f's call", P(1) + P(0) + "call @e|add esp, 4|push eax|call @f|add esp, 8|" + R, one, two)
    case("g(f(x), y): one cleanup", P(1) + P(0) + "call @e|mov [esp], eax|call @f|add esp, 8|" + R, one, two)
    case("g(f(x), y): f pops its own", P(1) + P(0) + "call @e|push eax|call @f|add esp, 8|" + R, one + " 4", two)
    case("g(f(x), y): both pop their own", P(1) + P(0) + "call @e|push eax|call @f|" + R, one + " 4", two + " 8")
    case("g(get(), y): get without arguments", P(1) + "call @e|push eax|call @f|add esp, 8|" + R, get, two)
    case("g(get(), y): get without arguments, g pops", P(1) + "call @e|push eax|call @f|" + R, get, two + " 8")
    case("g(o->m(), y): a method between the pushes", P(1) + "mov ecx, %s|call @e|push eax|call @f|add esp, 8|" % OBJ + R, "mov eax, [ecx+4]|inc eax|ret", two)
    case("o->m(o->n(), y)", P(1) + "mov ecx, %s|call @e|mov ecx, %s|push eax|call @f|" % (OBJ, OBJ) + R, "mov eax, [ecx+4]|inc eax|ret",
         "mov eax, [esp+4]|lea eax, [eax+eax*2]|add eax, [esp+8]|sub eax, [ecx+8]|ret 8")
    case("g(x, f(y), z)", P(2) + P(1) + "call @e|add esp, 4|push eax|" + P(0) + "call @f|add esp, 12|" + R, one, three)
    case("g(f(x), f(y))", P(1) + "call @e|add esp, 4|push eax|" + P(0) + "call @e|add esp, 4|push eax|call @f|add esp, 8|" + R, one, two)
    case("g(f(x), f(y)), one cleanup", P(1) + "call @e|mov [esp], eax|" + P(0) + "call @e|mov [esp], eax|call @f|add esp, 8|" + R, one, two)
    for n in (2, 3, 4):
        case("%d calls, one add esp" % n, "push edi|xor edi, edi|" + "".join(P(q) + "call @e|add edi, eax|" for q in range(n)) +
             "add esp, %d|mov %s, edi|pop edi" % (4 * n, RES()), one)
    case("2 calls of 2 and 1, one add esp", "push edi|" + P(1) + P(0) + "call @f|mov edi, eax|" + P(2) + "call @e|sub edi, eax|add esp, 12|mov %s, edi|pop edi" % RES(), one, two)
    case("a cleanup two instructions later", P(0) + "call @e|mov ecx, %s|xor eax, ecx|add esp, 4|" % INT(3) + R, one)
    case("the cleanup in the epilogue's pop", "push ecx|" + P(0) + "call @e|mov %s, eax|add esp, 8" % RES(), one)
    case("the cleanup merged with the frame", "sub esp, 8|" + P(0) + "lea ecx, [esp+4]|push ecx|call @e|mov eax, [esp+8]|mov %s, eax|mov eax, [esp+12]|mov %s, eax|add esp, 16" % (
        RES(), RES(1)), "mov eax, [esp+4]|mov ecx, [esp+8]|mov [eax], ecx|inc ecx|mov [eax+4], ecx|ret")
    case("two pop ecx", P(1) + P(0) + "call @e|pop ecx|pop ecx|" + R, two)
    case("a local's address passed", "push ecx|lea eax, [esp]|push eax|call @e|add esp, 4|mov eax, [esp]|mov %s, eax|pop ecx" % RES(), "mov eax, [esp+4]|mov dword ptr [eax], 1234h|ret")
    case("a parameter's address passed", "mov eax, [esp+8+4]|and eax, 0ffh|mov [esp+12], eax|lea eax, [esp+12]|push eax|call @e|add esp, 4|mov eax, [esp+12]|" + R,
         "mov eax, [esp+4]|add dword ptr [eax], 9|ret")
    case("a parameter's slot reused as a local", "mov eax, [esp+12]|add eax, %s|mov [esp+12], eax|" % INT(0) + P(1) + "call @e|add esp, 4|add eax, [esp+12]|" + R, one)
    case("a parameter's slot reused for a float", "fld dword ptr %s|fadd st(0), st(0)|fstp dword ptr [esp+12]|" % FLT(0) + P(1) + "call @e|add esp, 4|fld dword ptr [esp+12]|fstp dword ptr %s|mov %s, eax" % (RES(1), RES()), one)
    case("the callee writes its own argument slots", P(1) + P(0) + "call @e|add esp, 8|" + R, "mov eax, [esp+8]|add [esp+4], eax|mov eax, [esp+4]|lea eax, [eax+eax*2]|ret")
    case("the callee copies its argument to a local", P(0) + "call @e|add esp, 4|" + R, "push ecx|mov eax, [esp+8]|mov [esp], eax|inc dword ptr [esp]|mov eax, [esp]|pop ecx|ret")
    case("the callee with an ebp frame", P(1) + P(0) + "call @e|add esp, 8|" + R, "push ebp|mov ebp, esp|sub esp, 8|mov eax, [ebp+8]|mov [ebp-4], eax|mov eax, [ebp+12]|sub eax, [ebp-4]|mov esp, ebp|pop ebp|ret")
    case("the callee ignores an argument", P(1) + P(0) + "call @e|add esp, 8|" + R, "mov eax, [esp+8]|inc eax|ret")
    case("the callee ignores its last argument (stdcall)", P(1) + P(0) + "call @e|" + R, "mov eax, [esp+4]|inc eax|ret 8")
    case("the callee ignores every argument (stdcall)", P(1) + P(0) + "call @e|" + R, "mov eax, 5|ret 8")
    case("the callee is empty", P(1) + P(0) + "call @e|add esp, 8|mov dword ptr %s, 1" % RES(), "ret")
    case("a register saved around the call by push and pop", "mov ecx, %s|push ecx|" % INT(1) + P(0) + "call @e|add esp, 4|pop ecx|add eax, ecx|" + R, one)


def indirect():
    _G[0] = "through pointers and tables"
    P = lambda n: "mov eax, %s|push eax|" % INT(n)
    R = "mov %s, eax" % RES()
    for n in range(4):
        ar = "".join("mov eax, %s|push eax|" % INT(q) for q in reversed(range(n)))
        sts = ["[esp+%d]" % (4 + 4 * q) for q in range(n)]
        cl = "add esp, %d|" % (4 * n) if n else ""
        rt = "|ret %d" % (4 * n) if n else "|ret"
        case("call [p->f] cdecl, %d" % n, ar + "call dword ptr %s|" % PE + cl + R, mix(sts) + "|ret")
        case("call reg cdecl, %d" % n, ar + "mov ecx, %s|call ecx|" % PE + cl + R, mix(sts) + "|ret")
        case("call [global] cdecl, %d" % n, ar + "call dword ptr @pe|" + cl + R, mix(sts) + "|ret")
        case("call [global] stdcall, %d" % n, ar + "call dword ptr @pe|" + R, mix(sts) + rt)
        for slot in (0, 1, 4):
            if slot == 1 and n != 1:
                continue
            fn = "f" if slot % 2 else "e"
            kw = {"e": mix(["[ecx+4]"] + sts) + rt} if fn == "e" else {"e": "mov eax, 9|ret", "f": mix(["[ecx+4]"] + sts) + rt}
            case("virtual, slot %d, %d arguments" % (slot, n), ar + "mov ecx, %s|mov edx, [ecx]|call dword ptr [edx+%d]|" % (OBJ, 4 * slot) + R, **kw)
        case("virtual through a register, %d arguments" % n, "mov ecx, %s|mov edx, [ecx]|" % OBJ + ar + "mov eax, [edx+8]|call eax|" + R, mix(["[ecx+4]"] + sts) + rt)
        case("virtual, stdcall (COM), %d arguments" % n, "mov ecx, %s|mov edx, [ecx]|" % OBJ + ar.replace("eax", "edi").replace("mov edi", "mov eax").replace("push edi", "push eax") +
             "push ecx|call dword ptr [edx+8]|" + R, "mov ecx, [esp+4]|" + mix(["[ecx+4]"] + ["[esp+%d]" % (8 + 4 * q) for q in range(n)]) + "|ret %d" % (4 * n + 4))
    case("two virtual calls on one object", "push edi|mov edi, %s|mov eax, [edi]|mov ecx, edi|call dword ptr [eax]|mov edx, [edi]|push eax|mov ecx, edi|call dword ptr [edx+4]|pop edi|" % OBJ + R,
         "mov eax, [ecx+4]|inc eax|ret", "mov eax, [esp+4]|sub eax, [ecx+8]|ret 4")
    case("virtual, float argument and result", "fld dword ptr %s|mov ecx, %s|mov eax, [ecx]|push ecx|fstp dword ptr [esp]|call dword ptr [eax]|fstp dword ptr %s" % (FLT(0), OBJ, RES()),
         "fld dword ptr [esp+4]|fadd st(0), st(0)|ret 4")
    E2, SET = "lea eax, [ecx+edx*2]|", "mov ecx, %s|mov edx, %s|" % (INT(0), INT(1))
    case("call [global] fastcall", SET + "call dword ptr @pe|" + R, E2 + "ret")
    case("call [p->f] fastcall", SET + "call dword ptr %s|" % PE + R, E2 + "ret")
    case("call reg fastcall", SET + "mov eax, %s|call eax|" % PE + R, E2 + "ret")
    case("call [global] fastcall, 1 more on the stack", P(2) + SET + "call dword ptr @pe|" + R, E2 + "sub eax, [esp+4]|ret 4")
    case("call [global] fastcall, twice", "push ebx|" + SET + "call dword ptr @pe|mov ebx, eax|mov edx, 7|mov ecx, eax|call dword ptr @pe|add eax, ebx|pop ebx|" + R, E2 + "ret")
    case("call [global] fastcall, edx picked by a branch", SET + "test ecx, 1|je L1|mov edx, 5|L1:|call dword ptr @pe|" + R, E2 + "ret")
    case("call [global] cdecl, edx stored too", "mov edx, %s|mov %s, edx|push 3|call dword ptr @pe|add esp, 4|" % (INT(1), RES(4)) + R, "mov eax, [esp+4]|xor eax, 5|ret")
    case("a function pointer passed and called", "mov eax, offset @f|push eax|" + P(0) + "call @e|add esp, 8|" + R, "mov eax, [esp+4]|push eax|call dword ptr [esp+12]|add esp, 4|inc eax|ret",
         "mov eax, [esp+4]|xor eax, 5|ret")
    case("a function pointer tail called", "mov eax, offset @f|push eax|" + P(0) + "call @e|add esp, 8|" + R, "jmp dword ptr [esp+8]", "mov eax, [esp+4]|xor eax, 5|ret")


def thunks():
    _G[0] = "thunks and tail calls"
    P = lambda n: "mov eax, %s|push eax|" % INT(n)
    R = "mov %s, eax" % RES()
    for n in range(4):
        ar = "".join(P(q) for q in reversed(range(n)))
        sts = ["[esp+%d]" % (4 + 4 * q) for q in range(n)]
        cl = "add esp, %d|" % (4 * n) if n else ""
        rt = "|ret %d" % (4 * n) if n else "|ret"
        case("jmp f, cdecl %d" % n, ar + "call @e|" + cl + R, "jmp @f", mix(sts) + "|ret")
        case("jmp f, stdcall %d" % n, ar + "call @e|" + R, "jmp @f", mix(sts) + rt)
        case("jmp f, thiscall %d" % n, ar + "mov ecx, %s|call @e|" % OBJ + R, "jmp @f", mix(["[ecx+4]"] + sts) + rt)
        case("adjustor: sub ecx, 8; jmp, %d" % n, ar + "mov ecx, %s|add ecx, 8|call @e|" % OBJ + R, "sub ecx, 8|jmp @f", mix(["[ecx+4]"] + sts) + rt)
        case("adjustor: add ecx, 4; jmp, %d" % n, ar + "mov ecx, %s|call @e|" % OBJ + R, "add ecx, 4|jmp @f", mix(["[ecx+4]"] + sts) + rt)
        case("a member's method: mov ecx, [ecx+N]; jmp, %d" % n, ar + "mov ecx, %s|sub ecx, 12|mov eax, %s|mov %s, eax|mov ecx, esi|call @e|" % (OBJ, OBJ, RES(4)) + R,
             "mov ecx, [ecx+208]|jmp @f", mix(["[ecx+4]"] + sts) + rt)
        if n:
            case("virtual tail call from a cdecl function, %d" % n, ar + "mov eax, %s|push eax|call @e|add esp, %d|" % (OBJ, 4 * n + 4) + R,
                 "mov ecx, [esp+4]|mov eax, [ecx]|jmp dword ptr [eax+4]", mix(["[ecx+4]"]) + "|ret")
        case("virtual tail call, %d" % n, ar + "mov ecx, %s|call @e|" % OBJ + R, "mov eax, [ecx]|jmp dword ptr [eax+4]", mix(["[ecx+4]"] + sts) + rt)
    case("tail call, the slot rewritten", P(0) + "call @e|add esp, 4|" + R, "mov eax, [esp+4]|lea eax, [eax+eax*2]|mov [esp+4], eax|jmp @f", "mov eax, [esp+4]|xor eax, 5|ret")
    case("tail call, the slot increased in place", P(0) + "call @e|add esp, 4|" + R, "add dword ptr [esp+4], 7|jmp @f", "mov eax, [esp+4]|xor eax, 5|ret")
    case("tail call, this from an argument", "mov eax, %s|push eax|call @e|add esp, 4|" % OBJ + R, "mov ecx, [esp+4]|jmp @f", "mov eax, [ecx+4]|inc eax|ret")
    case("tail call, this from a global", "mov eax, %s|mov dword ptr @g, eax|call @e|" % OBJ + R, "mov ecx, dword ptr @g|jmp @f", "mov eax, [ecx+4]|inc eax|ret")
    case("tail call in one arm", P(0) + "call @e|add esp, 4|" + R, "mov eax, [esp+4]|test eax, eax|jne L1|mov eax, 5|ret|L1:|mov [esp+4], ebx|mov [esp+4], eax|jmp @f", "mov eax, [esp+4]|xor eax, 5|ret")
    case("tail calls in both arms", P(1) + P(0) + "call @e|add esp, 8|" + R, "cmp dword ptr [esp+4], 0|je L1|jmp @f|L1:|jmp @f", "mov eax, [esp+4]|sub eax, [esp+8]|ret")
    case("tail call after a call", P(0) + "call @e|add esp, 4|" + R, "mov dword ptr @g, 5|mov eax, [esp+4]|push eax|call @f|add esp, 4|mov [esp+4], eax|jmp @f", "mov eax, [esp+4]|lea eax, [eax+eax*2+1]|ret")
    case("tail call of the caller itself", "mov eax, [esp+4]|mov ecx, [esp+8]|add ecx, [eax]|mov [esp+4], ecx|jmp @e", "mov eax, [esp+4]|xor eax, 5|ret", frame=False, ret="i4")
    case("call; ret with a float result", P(0) + "call @e|add esp, 4|fstp dword ptr %s" % RES(), "jmp @f", "fild dword ptr [esp+4]|ret")
    case("call; ret without a tail jump", P(0) + "call @e|add esp, 4|" + R, "mov eax, [esp+4]|push eax|call @f|add esp, 4|ret", "mov eax, [esp+4]|xor eax, 5|ret")
    case("bool result handed through", P(0) + "call @e|add esp, 4|test al, al|sete cl|mov byte ptr %s, cl" % RES(), "mov eax, [esp+4]|push eax|call @f|add esp, 4|ret", "cmp dword ptr [esp+4], 3|setg al|ret")
    case("tail call forwarding eax", "mov eax, %s|call @e|" % INT(0) + R, "jmp @f", "lea eax, [eax+eax*2+1]|ret")
    case("tail call, fastcall both", "mov ecx, %s|mov edx, %s|call @e|" % (INT(0), INT(1)) + R, "jmp @f", "mov eax, ecx|sub eax, edx|ret")
    case("tail call, edx set for a fastcall", "mov ecx, %s|call @e|" % INT(0) + R, "mov edx, 5|jmp @f", "mov eax, ecx|sub eax, edx|ret")


def joins():
    _G[0] = "calls and branches"
    P = lambda n: "mov eax, %s|push eax|" % INT(n)
    R = "mov %s, eax" % RES()
    T = "mov eax, %s|test eax, eax|" % INT(3)
    one, two = "mov eax, [esp+4]|lea eax, [eax+eax*4+3]|ret", "mov eax, [esp+4]|lea eax, [eax+eax*2]|add eax, [esp+8]|ret"
    case("a call in both arms", T + "je L1|" + P(0) + "call @e|add esp, 4|jmp L2|L1:|" + P(1) + "call @f|add esp, 4|L2:|" + R, one, "mov eax, [esp+4]|neg eax|ret")
    case("a call in both arms, one cleanup", T + "je L1|" + P(0) + "call @e|jmp L2|L1:|" + P(1) + "call @f|L2:|add esp, 4|" + R, one, "mov eax, [esp+4]|neg eax|ret")
    case("a call in both arms (stdcall)", T + "je L1|" + P(0) + "call @e|jmp L2|L1:|" + P(1) + "call @f|L2:|" + R, one + " 4", "mov eax, [esp+4]|neg eax|ret 4")
    case("a call in one arm", T + "je L1|" + P(0) + "call @e|add esp, 4|L1:|" + R, one)
    case("an argument picked by a branch", T + "je L1|mov ecx, %s|jmp L2|L1:|mov ecx, %s|L2:|push ecx|call @e|add esp, 4|" % (INT(0), INT(1)) + R, one)
    case("an argument pushed in both arms", T + "je L1|" + P(0) + "jmp L2|L1:|" + P(1) + "L2:|call @e|add esp, 4|" + R, one)
    case("an argument pushed in both arms, one before", P(2) + T + "je L1|" + P(0) + "jmp L2|L1:|" + P(1) + "L2:|call @e|add esp, 8|" + R, two)
    case("a constant or a value pushed", T + "je L1|push eax|jmp L2|L1:|push 7|L2:|call @e|add esp, 4|" + R, one)
    A = "mov eax, %s|mov ecx, %s|test byte ptr %s, 1|" % (INT(0), INT(1), INT(2))
    case("pushed in both arms, one then changes the register", A + "je L1|push eax|mov eax, ecx|jmp L2|L1:|push ecx|L2:|push eax|call @e|add esp, 8|" + R, two)
    case("pushed in both arms, one then loads the register", A + "je L1|push eax|mov eax, %s|jmp L2|L1:|push %s|L2:|push eax|call @e|add esp, 8|" % (INT(3), INT(4)) + R, two)
    case("pushed in two of three arms' jumps", A + "je L1|push eax|jmp L3|L1:|test ecx, 2|je L2|push ecx|jmp L3|L2:|push 9|L3:|push ecx|call @e|add esp, 8|" + R, two)
    case("pushed, then the register changes in a loop", A + "push edi|mov edi, 3|xor edx, edx|L1:|push eax|add eax, ecx|push eax|call @e|add esp, 8|mov ecx, edi|dec edi|jne L1|pop edi|" + R, two)
    case("pushed from memory, then the memory changes", "push %s|mov dword ptr %s, 9|push 3|call @e|add esp, 8|" % (INT(0), INT(0)) + R, two)
    case("pushed from memory, then a call changes it", "push %s|push esi|call @f|add esp, 4|push eax|call @e|add esp, 8|" % INT(0) + R, two, "mov eax, [esp+4]|add dword ptr [eax], 5|mov eax, [eax+4]|ret")
    case("pushed before the branch, called in both arms", P(0) + T + "je L1|call @e|add esp, 4|jmp L2|L1:|call @f|add esp, 4|L2:|" + R, one, "mov eax, [esp+4]|neg eax|ret")
    case("the callee picked by a branch", T + "mov ecx, offset @e|jne L1|mov ecx, offset @f|L1:|" + P(0) + "call ecx|add esp, 4|" + R, one, "mov eax, [esp+4]|neg eax|ret")
    case("this picked by a branch", T + "mov ecx, %s|je L1|add ecx, 4|L1:|call @e|" % OBJ + R, "mov eax, [ecx+4]|inc eax|ret")
    case("this or null", "mov eax, %s|test eax, eax|je L1|lea ecx, [eax-4]|jmp L2|L1:|xor ecx, ecx|L2:|call @e|" % OBJ + R, "mov eax, [ecx+8]|inc eax|ret")
    case("a float result in both arms", T + "je L1|" + P(0) + "call @e|add esp, 4|jmp L2|L1:|" + P(1) + "call @f|add esp, 4|L2:|fstp dword ptr %s" % RES(), "fild dword ptr [esp+4]|ret",
         "fild dword ptr [esp+4]|fchs|ret")
    case("a float result or a constant", T + "je L1|" + P(0) + "call @e|add esp, 4|jmp L2|L1:|fldz|L2:|fstp dword ptr %s" % RES(), "fild dword ptr [esp+4]|ret")
    case("a float argument picked by a branch", T + "je L1|fld dword ptr %s|jmp L2|L1:|fld1|L2:|push ecx|fstp dword ptr [esp]|call @e|add esp, 4|fstp dword ptr %s" % (FLT(0), RES()),
         "fld dword ptr [esp+4]|fadd st(0), st(0)|ret")
    case("a call in a loop", "push edi|push ebx|mov edi, 4|xor ebx, ebx|L1:|mov eax, [esi+edi*4]|push eax|call @e|add ebx, eax|add esp, 4|dec edi|jne L1|mov %s, ebx|pop ebx|pop edi" % RES(), one)
    case("a method called in a loop", "push edi|push ebx|mov edi, 4|xor ebx, ebx|L1:|mov eax, [esi+edi*4]|push eax|mov ecx, %s|call @e|add ebx, eax|dec edi|jne L1|mov %s, ebx|pop ebx|pop edi" % (OBJ, RES()),
         "mov eax, [esp+4]|xor eax, [ecx+4]|ret 4")
    case("the callee returns early", P(1) + P(0) + "call @e|add esp, 8|" + R, "mov eax, [esp+4]|cmp eax, 3|jl L1|mov eax, [esp+8]|ret|L1:|xor eax, eax|ret")
    case("the callee returns early (stdcall)", P(1) + P(0) + "call @e|" + R, "mov eax, [esp+4]|cmp eax, 3|jl L1|mov eax, [esp+8]|ret 8|L1:|xor eax, eax|ret 8")
    case("a void callee on one path", P(0) + "call @e|add esp, 4|mov dword ptr %s, 1" % RES(), "mov eax, [esp+4]|test eax, eax|je L1|mov dword ptr @g, eax|L1:|ret")
    case("x and y tested by calls", P(0) + "call @e|add esp, 4|test al, al|je L1|" + P(1) + "call @e|add esp, 4|test al, al|je L1|mov dword ptr %s, 1|L1:" % RES(), "cmp dword ptr [esp+4], 3|setg al|ret")


def forwards():
    _G[0] = "forwarded registers"
    P = lambda n: "mov eax, %s|push eax|" % INT(n)
    R = "mov %s, eax" % RES()
    TH = "mov ecx, %s|" % OBJ
    m1 = "mov eax, [ecx+4]|xor eax, 5|ret"
    m2 = "mov eax, [esp+4]|xor eax, [ecx+4]|ret 4"
    case("this forwarded, untouched", TH + "call @e|" + R, "call @f|inc eax|ret", m1)
    case("this forwarded with an argument", P(0) + TH + "call @e|" + R, "mov eax, [esp+4]|push eax|call @f|inc eax|ret 4", m2)
    case("this forwarded with a new argument", TH + "call @e|" + R, "push 7|call @f|inc eax|ret", m2)
    case("this kept in esi, two calls", P(0) + TH + "call @e|" + R, "push esi|mov esi, ecx|mov eax, [esp+8]|push eax|call @f|mov ecx, esi|push eax|call @f|pop esi|ret 4", m2)
    case("this read and forwarded", TH + "call @e|" + R, "mov eax, [ecx+8]|push eax|call @f|inc eax|ret", m2)
    case("this passed as an argument", TH + "call @e|" + R, "push ecx|call @f|add esp, 4|inc eax|ret", "mov eax, [esp+4]|mov eax, [eax+4]|ret")
    case("this passed as an argument (push ecx; call; pop ecx)", TH + "call @e|" + R, "push ecx|call @f|pop ecx|ret", "mov eax, [esp+4]|mov eax, [eax+4]|ret")
    case("a member's address as this", TH + "call @e|" + R, "add ecx, 8|call @f|inc eax|ret", m1)
    case("a member pointer as this", "mov eax, %s|mov %s, eax|mov ecx, esi|call @e|" % (OBJ, RES(4)) + R, "mov ecx, [ecx+208]|call @f|inc eax|ret", m1)
    case("this and edx forwarded (fastcall)", "mov edx, %s|" % INT(0) + TH + "call @e|" + R, "call @f|inc eax|ret", "mov eax, [ecx+4]|sub eax, edx|ret")
    case("edx forwarded alone", "mov edx, %s|call @e|" % INT(0) + R, "call @f|inc eax|ret", "lea eax, [edx+edx*2+1]|ret")
    for r in ("eax", "ecx", "edx", "ebx", "edi", "esi"):
        sv = r in ("ebx", "edi")
        c = ("push %s|" % r if sv else "") + ("mov %s, %s|call @e|" % (r, INT(0)) if r != "esi" else "push esi|mov esi, %s|call @e|pop esi|" % INT(0)) + ("pop %s|" % r if sv else "") + R
        case("%s forwarded to its reader" % r, c, "call @f|inc eax|ret", "lea eax, [%s+%s*2+1]|ret" % (r, r))
        case("%s read, then forwarded" % r, c, "push %s|call @f|add esp, 4|xor eax, 3|ret" % r if r in ("ecx", "edx") else "mov dword ptr @g, %s|call @f|inc eax|ret" % r,
             "mov eax, [esp+4]|lea eax, [eax+eax*2+1]|ret" if r in ("ecx", "edx") else "lea eax, [%s+%s*2+1]|ret" % (r, r))
    case("ecx left over from this, a cdecl callee", TH + P(0) + "call @e|" + R, "mov eax, [ecx+4]|push eax|call @f|add esp, 4|ret 4", "mov eax, [esp+4]|xor eax, 5|ret")
    case("ecx left over, a callee without arguments", TH + "call @e|" + R, "mov eax, [ecx+4]|mov dword ptr @g, eax|call @f|ret", "mov eax, dword ptr @g|xor eax, 5|ret")
    case("a method that ignores its this", P(0) + TH + "call @e|" + R, "mov eax, [esp+4]|xor eax, 5|ret 4")
    case("a method that ignores this, called between", P(0) + TH + "call @e|" + R, "mov eax, [esp+4]|push eax|call @f|ret 4", "mov eax, [esp+4]|xor eax, 5|ret 4")


def varargs():
    _G[0] = "variable arguments"
    P = lambda n: "mov eax, %s|push eax|" % INT(n)
    R = "mov %s, eax" % RES()
    walk = "push esi|mov ecx, [esp+8]|lea edx, [esp+12]|xor eax, eax|test ecx, ecx|jle L2|L1:|lea eax, [eax+eax*2]|add eax, [edx]|add edx, 4|dec ecx|jne L1|L2:|pop esi|ret"
    for n in range(5):
        case("a count and %d dwords" % n, "".join(P(q) for q in reversed(range(n))) + "push %d|call @e|add esp, %d|" % (n, 4 * n + 4) + R, walk)
    case("a count and doubles", "sub esp, 16|fld qword ptr %s|fstp qword ptr [esp+8]|fld qword ptr %s|fstp qword ptr [esp]|push 2|call @e|add esp, 20|fstp qword ptr %s" % (DBL(0), DBL(1), RES()),
         "mov ecx, [esp+4]|lea edx, [esp+8]|fldz|L1:|fadd st(0), st(0)|fadd qword ptr [edx]|add edx, 8|dec ecx|jne L1|ret")
    case("the list's address handed on (vsprintf)", P(1) + P(0) + "push 2|call @e|add esp, 12|" + R, "lea eax, [esp+8]|push eax|mov ecx, [esp+8]|push ecx|call @f|add esp, 8|ret",
         "mov ecx, [esp+8]|mov eax, [ecx]|lea eax, [eax+eax*2]|sub eax, [ecx+4]|add eax, [esp+4]|ret")
    case("an int, a double and an int", P(2) + "fld qword ptr %s|sub esp, 8|fstp qword ptr [esp]|" % DBL(0) + P(0) + "call @e|add esp, 16|fstp qword ptr %s" % RES(),
         "fld qword ptr [esp+8]|fiadd dword ptr [esp+4]|fisub dword ptr [esp+16]|ret")


def seen():
    """shapes the lifter once read wrong in programs, each written small"""
    _G[0] = "shapes seen in programs"
    P = lambda n: "mov eax, %s|push eax|" % INT(n)
    R = "mov %s, eax" % RES()
    T = "mov eax, %s|test eax, eax|" % INT(3)
    TH = "mov ecx, %s|" % OBJ
    one, two = "mov eax, [esp+4]|lea eax, [eax+eax*4+3]|ret", "mov eax, [esp+4]|lea eax, [eax+eax*2]|add eax, [esp+8]|ret"
    # registers
    case("a filler lea ecx, [ecx] reads nothing", P(0) + "call @e|add esp, 4|" + R, "lea ecx, [ecx]|mov eax, [esp+4]|mov ecx, 3|L1:|lea eax, [eax+eax*2]|dec ecx|jne L1|ret")
    case("push ecx makes room for a float", "fld dword ptr %s|push ecx|fstp dword ptr [esp]|call @e|add esp, 4|fstp dword ptr %s" % (FLT(0), RES()),
         "push ecx|fld dword ptr [esp+8]|fstp dword ptr [esp]|call @f|add esp, 4|ret", "fld dword ptr [esp+4]|fadd st(0), st(0)|ret")
    case("three registers of its own", "push ebx|mov eax, %s|mov ebx, %s|push esi|mov esi, %s|call @e|pop esi|pop ebx|" % (INT(0), INT(1), INT(2)) + R, "add eax, esi|add eax, ebx|ret")
    case("a callee that saves every register it uses", P(0) + "call @e|add esp, 4", "push eax|push ebx|push edx|mov eax, [esp+16]|mov edx, 3|mov ebx, eax|imul ebx, edx|mov dword ptr @g, ebx|pop edx|pop ebx|pop eax|ret")
    get = "xor eax, eax|cmp dword ptr @g, eax|je L1|ret|L1:|mov eax, [ecx+8]|ret"
    case("f(o->get(), y): get reads ecx on its second way only", P(0) + TH + "call @e|push eax|call @f|add esp, 8|" + R, get, two)
    case("eax lives over a call that never writes it", "mov eax, %s|call @e|" % INT(0) + R, "mov dword ptr @g, 5|ret")
    # aligned frames
    case("this in ebp, the frame aligned", P(0) + TH + "call @e|" + R, "push ebp|mov ebp, esp|and esp, -8|sub esp, 8|mov eax, [ebp+8]|push ebp|mov ebp, ecx|mov [esp+4], eax|"
         "mov eax, [ebp+4]|sub eax, [esp+4]|pop ebp|mov esp, ebp|pop ebp|ret 4")
    case("the frame aligned to 16, ebx its arguments", P(1) + P(0) + "call @e|" + R, "push ebx|mov ebx, esp|sub esp, 8|and esp, -16|add esp, 4|push ebp|mov ebp, [ebx+4]|mov [esp+4], ebp|"
         "mov ebp, esp|sub esp, 24|mov eax, [ebx+8]|mov [ebp-4], eax|mov eax, [ebx+12]|sub eax, [ebp-4]|mov esp, ebp|pop ebp|mov esp, ebx|pop ebx|ret 8")
    # which call a push belongs to
    four = "mov eax, [esp+4]|lea eax, [eax+eax*2]|add eax, [esp+8]|lea eax, [eax+eax*2]|add eax, [esp+12]|lea eax, [eax+eax*2]|add eax, [esp+16]|ret 16"
    case("four arguments pushed in both arms, others each", T + "je L1|" + P(4) + P(5) + "push 9|" + P(6) + "jmp L2|L1:|push 0|" + P(7) + P(8) + "push 2|L2:|call @e|" + R, four)
    case("room for a float made in both arms", T + "je L1|fld dword ptr %s|push ecx|fstp dword ptr [esp]|jmp L2|L1:|fld dword ptr %s|push ecx|fstp dword ptr [esp]|L2:|call @e|add esp, 4|"
         "fstp dword ptr %s" % (FLT(0), FLT(1), RES()), "fld dword ptr [esp+4]|fadd st(0), st(0)|ret")
    case("o->get()->m(x): x pushed before the virtual get()", "fld dword ptr %s|push ecx|fstp dword ptr [esp]|mov ecx, %s|mov eax, [ecx]|call dword ptr [eax]|mov edx, [eax]|mov ecx, eax|"
         "call dword ptr [edx+4]|fstp dword ptr %s" % (FLT(0), OBJ, RES()), "mov eax, ecx|ret", "fld dword ptr [esp+4]|fadd st(0), st(0)|ret 4")
    case("two calls through a pointer, one add esp", "push edi|" + P(0) + "call dword ptr @pe|mov edi, eax|" + P(1) + "call dword ptr @pe|sub edi, eax|add esp, 8|mov %s, edi|pop edi" % RES(), one)
    case("a float read before a call that changes it", "fld dword ptr %s|push esi|call @e|add esp, 4|fstp dword ptr %s" % (FLT(0), RES()), "mov eax, [esp+4]|mov dword ptr [eax+64], 3f800000h|ret")
    case("an int result under a live float", "fld dword ptr %s|" % FLT(0) + P(0) + "call @e|add esp, 4|mov %s, eax|fstp dword ptr %s" % (RES(1), RES()), one)
    case("an int result divided, then loaded as a float", P(0) + "call @e|add esp, 4|cdq|mov ecx, 7|idiv ecx|push edx|fild dword ptr [esp]|add esp, 4|fstp dword ptr %s" % RES(), one)
    case("a float result through two jumps", P(0) + "call @e|add esp, 4|fstp dword ptr %s" % RES(), "mov eax, [esp+4]|test eax, eax|jne L1|jmp @f|L1:|jmp @f", "fild dword ptr [esp+4]|ret")
    case("a float result from a call on one way, a constant on the other", P(0) + "call @e|add esp, 4|fstp dword ptr %s" % RES(), "mov eax, [esp+4]|test eax, 1|je L1|push eax|"
         "mov ecx, offset @f|call ecx|add esp, 4|jmp L2|L1:|fld1|L2:|ret", "fild dword ptr [esp+4]|ret")
    # flags
    case("two float compares share a jump", T + "movss xmm0, dword ptr %s|je L1|comiss xmm0, dword ptr %s|jmp L2|L1:|comiss xmm0, dword ptr %s|L2:|jbe L3|" % (FLT(0), FLT(1), FLT(2)) +
         P(0) + "call @e|add esp, 4|" + R + "|L3:", one)
    case("a 64-bit and compared with zero", P(3) + P(2) + P(1) + P(0) + "call @e|add esp, 16|" + R, "mov eax, [esp+4]|and eax, [esp+12]|mov ecx, [esp+8]|and ecx, [esp+16]|jne L1|test eax, eax|jne L1|"
         "xor eax, eax|ret|L1:|mov eax, 1|ret")
    case("a memcmp and a compare share a jump", P(3) + "lea ecx, %s|push ecx|call @e|add esp, 8|" % INT(0) + R, "push esi|push edi|mov edx, [esp+12]|test dword ptr [esp+16], 1|jne L1|mov ecx, 8|mov esi, edx|"
         "lea edi, [edx+4]|repe cmpsb|jmp L2|L1:|mov ecx, [edx+4]|cmp [edx+8], ecx|L2:|je L3|mov eax, 1|jmp L4|L3:|mov eax, 2|L4:|pop edi|pop esi|ret")
    case("push 100; cdq; pop ebx between push ebx and pop ebx", P(0) + "call @e|add esp, 4|" + R, "mov eax, [esp+4]|push ebx|push 100|cdq|pop ebx|idiv ebx|mov eax, edx|pop ebx|ret")
    shl = "cmp cl, 64|jae L1|cmp cl, 32|jae L2|shld edx, eax, cl|shl eax, cl|ret|L2:|mov edx, eax|xor eax, eax|and cl, 31|shl edx, cl|ret|L1:|xor eax, eax|xor edx, edx|ret"
    case("a computed int shifted left as 64 bits", "mov ecx, %s|lea eax, [ecx+1]|mov ecx, %s|cdq|call @e|" % (INT(0), INT(1)) + R + "|mov %s, edx" % RES(1), shl)
    case("an int of two paths shifted left as 64 bits", T + "mov eax, %s|je L1|mov eax, %s|L1:|mov ecx, %s|xor edx, edx|call @e|" % (INT(0), INT(2), INT(1)) + R + "|mov %s, edx" % RES(1), shl)
    case("cdq for a callee that reads edx itself", "mov ecx, %s|lea eax, [ecx+1]|mov ecx, 5|cdq|call @e|" % INT(0) + R, "imul eax, ecx|xor eax, edx|ret")
    # what is not code, or not the whole function
    case("data that reads as pushes between a jump and a loop", P(0) + "call @e|add esp, 4|" + R, "mov ecx, [esp+4]|and ecx, 7|xor eax, eax|jmp L1|_emit 57h|_emit 4Ch|_emit 50h|_emit 50h|L1:|"
         "add eax, ecx|dec ecx|jns L1|ret")
    case("data that does not decode between a jump and a loop", P(0) + "call @e|add esp, 4|" + R, "mov ecx, [esp+4]|and ecx, 7|xor eax, eax|jmp L1|_emit 0FFh|_emit 0FFh|_emit 0|L1:|add eax, ecx|dec ecx|jns L1|ret")
    case("a conditional jump out of the function", P(0) + "call @e|add esp, 4|" + R, "mov eax, [esp+4]|test eax, eax|jne @f|mov eax, 5|ret", "mov eax, [esp+4]|xor eax, 5|ret")
    case("a vector passed in xmm0", "movups xmm0, [esi]|call @e|movss dword ptr %s, xmm0" % RES(), "addps xmm0, xmm0|movups xmm1, [esp-32]|xorps xmm1, xmm1|addps xmm0, xmm1|ret")


def crossings():
    """one thing pushed on two paths and what is done between the pushes, a float stored over a pushed ecx, x87 values kept
    over calls"""
    _G[0] = "pushes on two paths, floats over a pushed ecx, x87 over calls"
    case("both arms push a register, one then changes it",
         "mov eax, [esi]|mov ecx, [esi+4]|test byte ptr [esi+8], 1|je L1|push eax|mov eax, ecx|jmp L2|L1:|push ecx|L2:|push eax|call @e|add esp, 8|mov [esi+192], eax",
         "mov eax, [esp+4]|lea eax, [eax+eax*2]|sub eax, [esp+8]|ret")
    case("both arms push a register, one then loads it",
         "mov eax, [esi]|mov ecx, [esi+4]|test byte ptr [esi+8], 1|je L1|push eax|mov eax, [esi+12]|jmp L2|L1:|push [esi+16]|L2:|push eax|call @e|add esp, 8|mov [esi+192], eax",
         "mov eax, [esp+4]|lea eax, [eax+eax*2]|sub eax, [esp+8]|ret")
    case("arg in ecx for a call by pointer, edx too",
         "mov ecx, [esi]|mov edx, [esi+4]|call dword ptr @pe|mov [esi+192], eax",
         "lea eax, [ecx+edx*2]|ret")
    case("printf without extras",
         "push offset @g|push esi|call @e|add esp, 8|mov [esi+192], eax",
         "mov ecx, [esp+8]|lea eax, [esp+12]|push eax|push ecx|push 3|call @f|add esp, 12|mov ecx, [esp+4]|add eax, [ecx]|ret",
         "mov eax, [esp+4]|add eax, 5|ret")
    case("float stored over ecx, then p pushed",
         "fld dword ptr [esi+68]|push ecx|fstp dword ptr [esp]|push esi|call @e|add esp, 8",
         "mov eax, [esp+4]|fld dword ptr [esp+8]|fstp dword ptr [eax+192]|ret")
    case("float stored over ecx, then p pushed, no saves",
         "mov eax, [esp+4]|fld dword ptr [eax+68]|push ecx|fstp dword ptr [esp]|push eax|call @e|add esp, 8|ret",
         "mov eax, [esp+4]|fld dword ptr [esp+8]|fstp dword ptr [eax+192]|ret", frame=False)
    case("int stored over ecx, then p pushed, no saves",
         "mov eax, [esp+4]|mov edx, [eax+68]|push ecx|mov dword ptr [esp], edx|push eax|call @e|add esp, 8|ret",
         "mov eax, [esp+4]|mov ecx, [esp+8]|mov dword ptr [eax+192], ecx|ret", frame=False)
    case("movss over ecx, pops by callee",
         "mov eax, [esp+4]|movss xmm0, dword ptr [eax+68]|push ecx|movss dword ptr [esp], xmm0|push eax|call @e|ret",
         "mov eax, [esp+4]|fld dword ptr [esp+8]|fstp dword ptr [eax+192]|ret 8", frame=False)
    case("x87 value on the stack over a loop and a call",
         "fld dword ptr [esi+64]|push edi|mov edi, 3|L1:|fadd dword ptr [esi+edi*4+64]|push edi|call @e|add esp, 4|add [esi+196], eax|dec edi|jne L1|fstp dword ptr [esi+192]|pop edi",
         "mov eax, [esp+4]|imul eax, eax|ret")
    case("two x87 values swapped by the call's arms",
         "fld dword ptr [esi+64]|fld dword ptr [esi+68]|test byte ptr [esi], 1|je L1|fxch|L1:|push 5|call @e|add esp, 4|fsubp st(1), st(0)|fstp dword ptr [esi+192]|mov [esi+196], eax",
         "mov eax, [esp+4]|imul eax, eax|ret")
    case("fcomp status kept over a store",
         "fld dword ptr [esi+64]|fcomp dword ptr [esi+68]|mov ecx, [esi]|fnstsw ax|mov [esi+196], ecx|test ah, 5|jp L1|push 1|call @e|add esp, 4|mov [esi+192], eax|L1:|",
         "mov eax, [esp+4]|ret")
    case("float left in st0 by callee over int moves, dropped",
         "push esi|call @e|mov ecx, [esi]|add esp, 4|mov [esi+196], ecx|fstp st(0)",
         "mov eax, [esp+4]|fld dword ptr [eax+64]|fst dword ptr [eax+200]|ret")


def programs():
    """shapes the strict checker found read wrong in Mount & Blade and Spore"""
    _G[0] = "read wrong in programs, found by the strict checker"
    case("ecx left alone by one call, taken by the next",
         "mov ecx, [esi]|push [esi+4]|call @e|add esp, 4|mov [esi+192], eax|call @f|mov [esi+196], eax",
         "mov eax, [esp+4]|lea eax, [eax+eax*2+7]|ret", "lea eax, [ecx+ecx*4]|ret")
    case("ecx and edx left alone by one call, taken by the next",
         "mov ecx, [esi]|mov edx, [esi+4]|call @e|mov [esi+192], eax|push [esi+8]|call @f|add esp, 4|mov [esi+196], eax",
         "lea eax, [ecx+edx*2]|ret", "lea eax, [ecx+edx*4]|sub eax, [esp+4]|ret")
    case("args in eax edi, `test edi, edi` first, eax set again by a call",
         "push edi|mov eax, esi|mov edi, [esi+4]|call @e|pop edi",
         "test edi, edi|push esi|mov esi, eax|je L1|mov [esi+192], edi|push esi|call @f|add esp, 4|L1:|pop esi|ret",
         "mov ecx, [esp+4]|mov eax, [ecx+8]|mov [ecx+196], eax|ret")
    case("a stdcall and a cdecl through pointers, one after the other",
         "mov eax, @pe|push 6|push [esi]|call eax|mov [esi+192], eax|mov eax, @pf|push 8|push [esi+4]|call eax|add esp, 8|mov [esi+196], eax",
         "mov eax, [esp+4]|imul eax, [esp+8]|ret 8", "mov eax, [esp+4]|lea eax, [eax+eax*2]|sub eax, [esp+8]|ret")
    case("cdecl through pointers, results pushed for the next, one cleanup",
         "push edi|mov edi, @pf|lea eax, [esi+200]|push eax|push [esi+4]|call edi|push [esi]|call dword ptr @pe|lea edx, [esi+192]|push edx|push eax|call edi|add esp, 20|mov [esi+196], eax|pop edi",
         "mov eax, [esp+4]|add eax, 5|ret", "mov eax, [esp+4]|mov ecx, [esp+8]|mov [ecx], eax|neg eax|ret")
    case("cdecl through a pointer inside another call's arguments, ecx left over",
         "mov eax, @pe|push edi|mov [esi+204], eax|lea edi, [esi+200]|mov ecx, [esi+4]|mov edx, [edi+4]|push [esi+8]|push [esi]|mov [esi+200], ecx|call edx|add esp, 4|push eax|lea ecx, [esi+192]|call @f|pop edi",
         "mov eax, [esp+4]|lea eax, [eax+eax*2]|ret", "mov eax, [esp+4]|sub eax, [esp+8]|mov [ecx], eax|ret 8")
    case("a getter and a method inside a cdecl call's arguments, one cleanup",
         "mov eax, @pf|mov [esi+200], eax|lea eax, [esi+200]|mov [esi], eax|push 0|push -1|lea ecx, [esi+4]|call @e|mov edx, [esi]|push eax|mov eax, [edx]|push 1|push 7|mov ecx, esi|call eax|push eax|call @h|add esp, 16|mov [esi+192], eax",
         "push esi|mov esi, ecx|push 1|push 2|push 3|push 4|call dword ptr @ph|add esp, 16|mov eax, [esi+4]|pop esi|ret",
         "mov eax, [ecx+8]|add eax, [esp+4]|sub eax, [esp+8]|ret 8",
         "mov eax, [esp+4]|sub eax, [esp+8]|sub eax, [esp+12]|sub eax, [esp+16]|ret")
    case("a cleanup of a dword less, a float stored over it for the next call",
         "push 1|push [esi]|call @e|push 2|push [esi+4]|mov [esi+192], eax|call @e|fld dword ptr [esi+64]|add esp, 12|fstp dword ptr [esp]|push [esi+8]|call @f|fstp dword ptr [esi+196]|add esp, 8",
         "mov eax, [esp+4]|imul eax, [esp+8]|ret",
         "push ebp|mov ebp, esp|sub esp, 8|lea eax, [ebp-4]|push eax|call dword ptr @ph|add esp, 4|fild dword ptr [ebp+8]|fadd dword ptr [ebp+12]|mov esp, ebp|pop ebp|ret",
         "mov eax, [esp+4]|mov dword ptr [eax], 3|ret")
    case("a method's two floats stored in the slots of two calls before it",
         "fld dword ptr [esi+64]|sub esp, 8|fstp qword ptr [esp]|call @e|fld dword ptr [esi+68]|push ecx|fxch st(1)|fstp dword ptr [esp+8]|fstp qword ptr [esp]|call @e|add esp, 4|lea ecx, [esi+192]|fstp dword ptr [esp]|call @f",
         "fld qword ptr [esp+4]|fadd st(0), st(0)|ret", "fld dword ptr [esp+4]|fsub dword ptr [esp+8]|fstp dword ptr [ecx]|ret 8")
    case("ecx and edx pushed on by the callee, a float over a pushed ecx first",
         "fld dword ptr [esi+64]|push 9|push ecx|mov edx, [esi+4]|mov ecx, [esi]|fstp dword ptr [esp]|call @e|add esp, 8|mov [esi+192], eax",
         "fld dword ptr [esp+4]|sub esp, 32|push ebx|mov ebx, [esp+44]|push esi|push edi|push 0|push 512|lea eax, [esp+20]|push eax|push ecx|fstp dword ptr [esp]|push ecx|push edx|call @f|add esp, 24|add eax, ebx|pop edi|pop esi|pop ebx|add esp, 32|ret",
         "mov eax, [esp+12]|add eax, [esp+4]|lea eax, [eax+eax*2]|sub eax, [esp+8]|add eax, [esp+20]|sub eax, [esp+24]|mov ecx, [esp+16]|mov [ecx], eax|ret")


UNITS = {}                                             # name -> (C++ text, flags): the cases cl compiles (callcases.py)


def unit(group, name, text, roles="ce", flags="/O2", ret=None):
    assert name not in CASES, name
    CASES[name], UNITS[name] = {r: [text] for r in roles}, (text, flags)
    GROUP[name], RETS[name] = group, ret


for _f in (convs, results, custom, areas, indirect, thunks, joins, forwards, varargs, seen, crossings, programs):
    _f()
_G[0] = "stack and flags"
callcases_frame.written(case)
callcases_seen.written(case)
callcases.fill(unit)
callcases_frame.fill(unit)
callcases_callee.fill(unit)
callcases_seen.fill(unit)


# ---- building -------------------------------------------------------------------------------------------------------
CL = {}                                               # name -> its C++ (`--cl`: liftcalls_cl.py)
CL_FLAGS = ["/arch:SSE2"]
ELSEWHERE = set()                                     # known failures of other flags than the default


def cl_cases():
    """The C++ cases in the place of the naked ones."""
    import liftcalls_cl
    for t in (CASES, GROUP, RETS, KNOWN, KNOWN_CPP):
        t.clear()
    for name, text in liftcalls_cl.CASES:
        roles = [r for r in "cefght" if re.search(r"\b%s\(" % r.upper(), text)] + re.findall(r"(?:NI|virtual|inline) [\w ]+\*? ?([mn])\(", text)
        CL[name], CASES[name], GROUP[name], RETS[name] = text.strip(), {r: ["(C++: liftcalls_cl.py)"] for r in roles}, "cl", None
    KNOWN.update(liftcalls_cl.KNOWN)
    ELSEWHERE.update(liftcalls_cl.ELSEWHERE)


def cl_source(names):
    out = ["// written by tools/liftcalls.py --cl", "int main() { return 0; }", "#define NI __declspec(noinline)"]
    for n, k in enumerate(names):
        t = re.sub(r"\b(V|S|W|tE|tF)\b", lambda m: "%s_%04d" % (m[1], n), CL[k])
        out += ["// " + k, re.sub(r"""(?<!["\w])([CEFGHT])\b(?!")""", lambda m: "f%04d_%s" % (n, m[1].lower()), t)]
    return "\n".join(out) + "\n"


def source(names):
    if CL:
        return cl_source(names)
    out = ["// written by tools/liftcalls.py: naked callers and callees, one pair per way of passing values",
           'extern "C" __declspec(naked) void _aullshr() { __asm {'] + lines(   # (the library's unsigned __int64 >> cl)
               "cmp cl, 40h|jae L2|cmp cl, 20h|jae L1|shrd eax, edx, cl|shr edx, cl|ret|L1:|mov eax, edx|xor edx, edx|and cl, 1fh|shr eax, cl|ret|"
               "L2:|xor eax, eax|xor edx, edx|ret") + ["} }"]
    fn = lambda n, r: "f%04d_%s" % (n, r)
    for n, k in enumerate(names):
        if k in UNITS:
            continue
        out.append("// %s" % k)
        out += ['extern "C" void %s();' % fn(n, r) for r in CASES[k]]
        out.append('extern "C" { int g%04d = 0; void (*pe%04d)() = %s; }' % (n, n, fn(n, "e")))
        for r in "fh":                                     # (@pf, @ph: as @pe, for the case that calls through it)
            if any(re.search(r"@p%s\b" % r, l) for b in CASES[k].values() for l in b):
                out.append('extern "C" { void (*p%s%04d)() = %s; }' % (r, n, fn(n, r)))
        for r, body in CASES[k].items():
            out.append('extern "C" __declspec(naked) void %s() { __asm {' % fn(n, r))
            for l in body:
                l = re.sub(r"@p([efh])\b", lambda m: "[p%s%04d]" % (m[1], n), l)
                l = re.sub(r"dword ptr @g\b", "dword ptr [g%04d]" % n, l)
                l = re.sub(r"@g\b", "offset g%04d" % n, l)
                l = re.sub(r"@([efh])\b", lambda m: fn(n, m[1]), l)
                out.append("    " + l)
            out.append("} }")
    return "\n".join(out) + "\n"


def unit_sources(names):
    """{flags: the C++ cases with them as one source}"""
    out = {}
    for n, k in enumerate(names):
        if k in UNITS:
            text, flags = UNITS[k]
            o = out.setdefault(flags, ["// written by tools/liftcalls.py from tools/callcases.py", "#include <stdarg.h>",
                                       "#define N __declspec(noinline)", "#define S static __declspec(noinline)"])
            o += ["// %s" % k] + ["#define %s f%04d_%s" % (r.upper(), n, r) for r in CASES[k]]
            o += ["namespace n%04d { %s }" % (n, text)] + ["#undef %s" % r.upper() for r in CASES[k]]
    return {f: "\n".join(o) + "\n" for f, o in out.items()}


def build(names, d):
    """the pairs as a DLL image and its corpus file. -> (image, corpus file, {case: {role: va}})"""
    import corpus, msvc
    src, obj, img, mp = (os.path.join(d, "calls" + x) for x in (".cpp", ".obj", ".dll", ".map"))
    with open(src, "w") as f:
        f.write(source(names))
    rc, txt = msvc.run("cl", ["/nologo", "/c", "/O2", "/TP", "/Gy"] + CL_FLAGS + ["/Fo" + obj, src], capture=True)
    if rc:
        sys.exit("liftcalls: cl refuses the cases:\n" + "\n".join(l for l in txt.splitlines() if "error" in l)[:3000])
    objs = [obj]
    for n, (flags, text) in enumerate(sorted(unit_sources(names).items())):
        objs.append(os.path.join(d, "unit%d.obj" % n))
        open(objs[-1][:-4] + ".cpp", "w").write(("" if n else 'extern "C" int _fltused = 0;\n') + text)
        rc, txt = msvc.run("cl", ["/nologo", "/c", "/TP", "/Gy", "/GS-"] + flags.split() + ["/Fo" + objs[-1], objs[-1][:-4] + ".cpp"], capture=True)
        if rc:
            sys.exit("liftcalls: cl refuses the cases of callcases.py:\n" + "\n".join(l for l in txt.splitlines() if "error" in l)[:3000])
    rc, txt = msvc.run("link", ["/nologo", "/DLL", "/NOENTRY", "libcmt.lib" if CL else "/NODEFAULTLIB", "/OPT:NOREF", "/OPT:NOICF", "/SAFESEH:NO", "/MAP:" + mp,
                                "/OUT:" + img] + objs, capture=True)
    if rc:
        sys.exit("liftcalls: link fails:\n" + txt[:2000])
    at = {}
    for l in open(mp, errors="replace"):
        m = re.match(r"\s*\d{4}:[0-9a-f]{8}\s+[_@?]f(\d{4})_([a-z])(?:@\S*)?\s+([0-9a-f]{8})\s", l)
        q = re.match(r"\s*\d{4}:[0-9a-f]{8}\s+\?([mn])@[VSW]_(\d{4})@@\S*\s+([0-9a-f]{8})\s", l)       # (a method: its own name)
        if q:
            at[int(q[3], 16)] = (names[int(q[2])], q[1])
        if m and m.group(2) in CASES[names[int(m.group(1))]]:
            at[int(m.group(3), 16)] = (names[int(m.group(1))], m.group(2))
    im = corpus.Image(img)
    vas, where = sorted(at), collections.defaultdict(dict)
    path = os.path.join(d, "calls.jsonl")
    with open(path, "w") as f:
        f.write(json.dumps({"corpus": "calls", "image": img, "arch": "x86", "c2": "15.00", "flags": "/O2 /TP"}) + "\n")
        for va, nx in zip(vas, vas[1:] + [vas[-1] + 0x100]):
            b = bytes(im.bytes_at(va, nx - va)).rstrip(b"\xcc")          # (the last byte of a `ret 4` is a zero)
            if nx == vas[-1] + 0x100:
                b = b.rstrip(b"\0") + (b"\0" if re.search(rb"\xc2.\0+$", b, re.S) else b"")
            k, r = at[va]
            where[k][r] = va
            f.write(json.dumps({"va": "%08x" % va, "size": len(b), "status": "matched", "mask": corpus.pack(im.mask(va, len(b))),
                                "fixups": [], "sym": "%s / %s" % (k, r)}) + "\n")
    return img, path, where


def disasm(img, at):
    """{role: its instructions} of a case cl compiled"""
    import corpus, w8_emit
    im, out = w8_emit.Image(img), {}
    for r, va in at.items():
        out[r] = []
        for i in im.insns(va, 0x400):
            if i.mnemonic == "int3" or i.bytes[:2] == b"\0\0":
                break
            out[r].append("%x  %s %s" % (i.address, i.mnemonic, i.op_str))
    return out


def _init(corp):
    global E
    os.environ["CORPUS"] = corp
    import ilexport as E
    E.CORPUS = corp
    E.init(os.environ.get("C2_BUILD") or "15.00")
    E.own_sweep(E.img)


def _lift(va):
    return E.one(va)


# ---- the pair's IL as one program (needs unicorn: a process of its own) ------------------------------------------------
DATA, STK, RET, TR = 0x30000800, 0x20040000, 0x40000000, 0x40000800
ROOM, DEEP = 0x1C00, 0x38000                          # the stack of one function of a pair, of all
SEEDS = 16


def world(seed, tab):
    """p's memory: 1024 bytes. tab: the addresses of e and f"""
    import random
    rn = random.Random(seed)
    ints = (0, 1, 2, 3, 4, 5, 9, 31, 0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0xFFFFFF80)
    w = lambda: rn.choice(ints) if rn.random() < 0.6 else rn.getrandbits(32)
    fl = lambda: rn.choice((0.0, 1.0, -1.0, 0.5, 2.5, -3.25, 0.75, rn.randint(-999, 999) / 8.0))
    m = bytearray(struct.pack("<256I", *(w() for _ in range(256))))
    struct.pack_into("<8f4d", m, 64, *(fl() for _ in range(12)))
    struct.pack_into("<3I", m, 128, DATA + 0x200, tab[0], tab[1])
    struct.pack_into("<I", m, 0x200, DATA + 0x300)
    struct.pack_into("<8I", m, 0x300, *(tab * 4))
    return bytes(m), (DATA, w(), w())


def _same(x, y):
    """two memories: equal, floats up to rounding. -> the offset of the first difference or None"""
    import math
    for o in range(0, len(x), 4):
        if x[o:o + 4] == y[o:o + 4]:
            continue
        ok = False
        for c, q in (("<f", o), ("<d", o & ~7)):
            u, v = struct.unpack_from(c, x, q)[0], struct.unpack_from(c, y, q)[0]
            ok |= math.isfinite(u) and math.isfinite(v) and 1e-20 < abs(u) < 1e20 and abs(u - v) <= 1e-6 * abs(u)
        if not ok:
            return o
    return None


class Machine:
    """the image (and other code) in an emulator, run as it is"""
    def __init__(self, path):
        import pefile
        from unicorn import Uc, UC_ARCH_X86, UC_MODE_32
        pe = pefile.PE(path, fast_load=True)
        self.uc, self.base = Uc(UC_ARCH_X86, UC_MODE_32), pe.OPTIONAL_HEADER.ImageBase
        self.size = (pe.OPTIONAL_HEADER.SizeOfImage + 0xFFF) & ~0xFFF
        self.uc.mem_map(self.base, self.size)
        self.mem = bytearray(self.size)
        for x in pe.sections:
            b = x.get_data()[:max(x.Misc_VirtualSize, 1)]
            self.mem[x.VirtualAddress:x.VirtualAddress + len(b)] = b
        for a, n in ((STK - 0x40000, 0x42000), (DATA & ~0xFFF, 0x2000), (RET, 0x1000)):
            self.uc.mem_map(a, n)

    def run(self, va, mem, args, ret):
        """-> (p's memory, the image's memory, the result) after the call"""
        from unicorn import UcError
        from unicorn import x86_const as R
        uc = self.uc
        uc.mem_write(self.base, bytes(self.mem))
        uc.mem_write(DATA, mem)
        uc.mem_write(STK - 0x400, b"\xdb" * 0x800)
        uc.mem_write(STK, struct.pack("<4I", RET, *args))
        keep = {R.UC_X86_REG_EBX: 0x1B1B1B1B, R.UC_X86_REG_ESI: 0x2B2B2B2B, R.UC_X86_REG_EDI: 0x3B3B3B3B, R.UC_X86_REG_EBP: 0x4B4B4B4B}
        for r, v in list(keep.items()) + [(R.UC_X86_REG_ESP, STK), (R.UC_X86_REG_EFLAGS, 0x202), (R.UC_X86_REG_FPCW, 0x27F),
                (R.UC_X86_REG_FPTAG, 0xFFFF), (R.UC_X86_REG_FPSW, 0), (R.UC_X86_REG_MXCSR, 0x1F80),
                (R.UC_X86_REG_EAX, 0x5A5A5A5A), (R.UC_X86_REG_ECX, 0x6B6B6B6B), (R.UC_X86_REG_EDX, 0x7C7C7C7C)]:
            uc.reg_write(r, v)
        uc.emu_start(va, RET, count=20000)
        if uc.reg_read(R.UC_X86_REG_EIP) != RET:
            raise UcError(0)
        if uc.reg_read(R.UC_X86_REG_ESP) != STK + 4 or any(uc.reg_read(r) != v for r, v in keep.items()):
            raise ValueError("the stack or a saved register is not restored")
        r = None
        if ret:
            a, dx = uc.reg_read(R.UC_X86_REG_EAX), uc.reg_read(R.UC_X86_REG_EDX)
            r = (a | dx << 32) & ((1 << 8 * int(ret[1])) - 1)
        elif uc.reg_read(R.UC_X86_REG_FPTAG) & 0xFFFF != 0xFFFF:
            raise ValueError("a value is left on the x87 stack")
        return bytes(uc.mem_read(DATA, 1024)), bytes(uc.mem_read(self.base, self.size)), r


def _helper(self, va, mem, sp, regs):
    """run the function at va on the regions `mem` {base: bytes}, its return address at sp. -> (eax, edx, st0)"""
    from unicorn import x86_const as R
    uc = self.uc
    for b, m in mem.items():
        uc.mem_write(b, bytes(m))
    uc.mem_write(sp, struct.pack("<I", RET))
    for r, v in list(regs.items()) + [("esp", sp)]:
        uc.reg_write(getattr(R, "UC_X86_REG_" + r.upper()), v)
    for r, v in ((R.UC_X86_REG_FPTAG, 0xFFFF), (R.UC_X86_REG_FPSW, 0), (R.UC_X86_REG_FPCW, 0x27F)):
        uc.reg_write(r, v)
    uc.emu_start(va, RET, count=20000)
    for b, m in mem.items():
        m[:] = uc.mem_read(b, len(m))
    man, exp = uc.reg_read(R.UC_X86_REG_FP0 + (uc.reg_read(R.UC_X86_REG_FPSW) >> 11 & 7))
    st = 0.0 if not man else (-1.0 if exp & 0x8000 else 1.0) * man * 2.0 ** max(min((exp & 0x7FFF) - 16446, 900), -1000)
    return uc.reg_read(R.UC_X86_REG_EAX), uc.reg_read(R.UC_X86_REG_EDX), st


Machine.helper = _helper
def signatures(fs):
    """One callee, one signature: do the calls of a function in a case (the plain ones, the tail jumps, its own) all pass
    the same registers in the same order, by the same convention? -> None, or the verdict"""
    import ilcheck as K
    seen = {}
    for o in fs.values():
        for x in K.IL(o).L:
            if x["op"] != "OPCALL" or "FUN_" not in x["n"].get("s0", ""):
                continue
            regs = [r for r in (o.get("regargs") or {}).get(str(x["a"]), ()) if r]
            regs = regs if "thiscall" not in x["n"] or regs[:1] == ["ecx"] else ["ecx"] + regs
            seen.setdefault(x["n"]["s0"], set()).add((next((c for c in ("thiscall", "fastcall") if c in x["n"]), "cdecl / stdcall"), *regs))
    bad = [" / ".join(" ".join(q) for q in sorted(v)) for v in seen.values() if len(v) > 1]
    return ("wrong", "two signatures of one callee: " + bad[0]) if bad else None


def pair_runs(img, todo):
    """todo: [(case, {role: exported function}, ret)]. The caller's IL run with its calls going to the callees' IL, beside
    the real code. -> {case: (verdict, why)}"""
    os.environ["ILCHECK_IMAGE"] = img
    import ilcheck as K
    A = Machine(img)

    class Mem:
        """plain memory: p's, the image's, a stack"""
        def __init__(s, data):
            s.r = {DATA: bytearray(data), A.base: bytearray(A.mem), STK - DEEP: bytearray(b"\xdb" * (DEEP + 0x1000))}
            s.w, s.g = {}, 0

        def at(s, a, n):
            for b, m in s.r.items():
                if b <= a and a + n <= b + len(m):
                    return m, a - b
            raise K.Wrong("memory", "the IL reads or writes %x" % a)

        def rd(s, a, n):
            m, o = s.at(a, n)
            return bytes(m[o:o + n])

        def byte(s, a):
            return s.rd(a, 1)[0]

        def wr(s, a, b, flt=False):
            m, o = s.at(a, len(b))
            m[o:o + len(b)] = b
            for k in range(len(b)):
                s.w[a + k] = 1

        def segment(s):
            return None

    class Run(K.Run):
        """one function's IL, its frame at sp; a call runs the callee's"""
        def __init__(s, prog, va, mem, sp, regs, depth=0):
            K.Run.__init__(s, prog[va][0], 0, lambda a, ch: None, mem)
            s.prog, s.sp, s.depth, s.copy = prog, sp, depth, False
            s.regs0 = regs
            for t, rs in (prog[va][1].get("entry_regs") or {}).items():
                if rs[0] not in regs:
                    raise K.Wrong("call", "%s is read and the caller passes nothing in it" % rs[0])
                s.v[t] = regs[rs[0]]

        def narrow(s, t):
            """how many low bytes of a value read at 4 are its own: what a narrower write into the variable left"""
            s.copy = True
            n, ty = t.rsplit(":", 1)
            return 4 if K.TY.get(ty, ("i", 4))[1] < 4 or t[0] == "[" else s.nar.get(n, 4)

        def put(s, t, v):
            K.Run.put(s, t, v)
            kind, sz, _s = K.TY[t.rsplit(":", 1)[1]]
            if t[0] != "[" and (sz < 4 or not s.copy):
                s.nar[t.rsplit(":", 1)[0]] = min(sz, 4)
            s.copy = False

        def faddr(s, n):
            m = re.match(r"^_([al])(-?\d+)$", n)
            return None if not m else s.sp + (1 if m[1] == "a" else -1) * int(m[2])

        def link(s, x, tg, dst):
            if tg not in s.prog and not CL and A.mem[tg - A.base:tg - A.base + 3] != b"\x80\xf9\x40":      # (_aullshr: source())
                raise K.Wrong("call", "a call of %x" % tg)
            if s.depth > 20:
                raise K.NotJudged("recursion")
            n, il = x["n"], s.il
            regs = {r: 0xBAD00000 + 0x1111 * k for k, r in enumerate(R32 + ("ebp",))}
            passed = {k: r for k, r in enumerate(s.prog["regs"].get(str(x["a"]), ())) if r}
            if "thiscall" in n:
                passed[0] = "ecx"
            words, sp, copies = b"", s.sp - ROOM - 0x100, []
            if "sret" in n:
                words += struct.pack("<I", sp - 0x200)
            for k, q in enumerate(x["s"][1:]):
                nm = q.split(":")[0]
                w = s.v[nm] if nm in il.argty and nm in s.v else s.src(q, x)
                if "bc%d" % k in n:                                   # a class with a copy constructor: it runs on the argument's place
                    z, c = n["bc%d" % k].split(".")
                    copies.append((int(c, 16), len(words), w & K.M32))
                    words += b"\xdb" * int(z)
                    continue
                if "bv%d" % k in n or "bs%d" % k in n:
                    z = int(n.get("bv%d" % k) or n["bs%d" % k])
                    words += s.m.rd(w & K.M32, z)
                    continue
                ty = il.argty.get(nm, q.rsplit(":", 1)[1])
                kind, sz, _s = K.TY.get(ty, ("i", 4, 0))
                if kind == "f" and isinstance(w, int):
                    w = struct.unpack("<f", struct.pack("<I", w & K.M32))[0]
                if kind == "f":
                    b = struct.pack("<f", K.f32(w)) if sz == 4 else struct.pack("<d", w)
                elif isinstance(w, float):
                    b = struct.pack("<f", K.f32(w))
                else:
                    b = (w & ((1 << 8 * max(sz, 4)) - 1)).to_bytes(max(sz, 4), "little")
                    if sz < 4 or s.nar.get(nm, 4) < 4:                # only the low bytes are the argument's
                        z = min(sz, s.nar.get(nm, 4))
                        b = b[:z] + b"\xdb" * (4 - z)
                if passed.get(k, "").startswith("xmm"):
                    if kind != "f" or sz != (s.prog[tg][1].get("entry_xmm") or {}).get(passed[k]):
                        raise K.Wrong("call", "a value of type %s in %s" % (ty, passed[k]))
                    regs[passed[k]] = float(w)
                elif k in passed:
                    if len(b) != 4:
                        raise K.Wrong("call", "%d bytes in %s" % (len(b), passed[k]))
                    regs[passed[k]] = struct.unpack("<I", b)[0]
                else:
                    words += b
            s.m.wr(sp - ROOM + 0x200, b"\xdb" * (ROOM - 0x200))
            s.m.wr(sp, struct.pack("<I", 0) + words + b"\xdb" * (0x200 - len(words)))
            for a in range(sp - ROOM + 0x200, sp + 0x204):
                s.m.w.pop(a, None)
            for c, o, w in copies:
                s.m.wr(sp - 0x80, struct.pack("<II", 0, w))
                Run(s.prog, c, s.m, sp - 0x80, {**regs, "ecx": sp + 4 + o}, s.depth + 1).go()
            if tg not in s.prog:                                     # (the runtime library's: __allmul, __ftol2)
                got = A.helper(tg, s.m.r, sp, regs)
                got = (got[2], "5008") if dst and K.TY[dst.rsplit(":", 1)[1]][0] == "f" else (got[0] | got[1] << 32, "1008")
            else:
                r = Run(s.prog, tg, s.m, sp, regs, s.depth + 1)
                r.go()
                got = r.ev[-1][2]
            if "sret" in n:
                return sp - 0x200
            if not dst:
                return None
            kind, sz, _s = K.TY[dst.rsplit(":", 1)[1]]
            if got is None:                                          # (cl's own IL may name a result nobody reads)
                return -777.25 if kind == "f" else 0xDBDBDBDBDBDBDBDB & ((1 << 8 * sz) - 1)
            v, ty = got
            if tg in s.prog and s.prog[tg][1].get("xret", 0) != int(n.get("xret", 0)):
                raise K.Wrong("result", "in xmm0 for one side only")
            ty = ty.split(":")[-1]
            fk = K.TY.get(ty, ("i", 4, 0))
            if (fk[0] == "f") != (kind == "f"):
                raise K.Wrong("result", "the caller reads a result of type %s, the callee returns %s" % (dst.rsplit(":", 1)[1], ty))
            if kind == "f":
                return float(v)
            v &= (1 << 8 * fk[1]) - 1
            if fk[1] < sz:                                           # what is above an al / ax result is not a value
                v |= 0xDBDBDBDBDBDBDBDB & ~((1 << 8 * fk[1]) - 1) & ((1 << 8 * sz) - 1)
            return v
    out = {}
    for name, fs, ret in todo:
        v = signatures(fs) or ("right", "")
        if v[0] != "right":
            out[name] = v
            continue
        prog, ok = {"regs": {}}, 0
        for r, o in fs.items():
            il = K.IL(o)
            il.argty = {}
            for x in il.L:
                if x["op"] == "OPARG":
                    y, z = x["s"][0].rsplit(":", 1)[1], x["d"][0].rsplit(":", 1)[1]
                    il.argty[x["d"][0].split(":")[0]] = y if K.TY.get(y, ("i", 4))[0] == "f" else z
            prog[int(o["va"], 16)] = (il, o)
            prog["regs"].update(o.get("regargs") or {})
        at = {r: int(o["va"], 16) for r, o in fs.items()}
        tab = (at["e"], at.get("f", at["e"]))
        for seed in range(SEEDS):
            mem, args = world(seed, tab)
            try:
                want = A.run(at["c"], mem, args, ret)
            except Exception as ex:
                v = ("bad case", "the code itself fails: %s" % ex)
                break
            m = Mem(mem)
            m.wr(STK, struct.pack("<4I", RET, *args))
            try:
                run = Run(prog, at["c"], m, STK, {r: 0xBAD00000 + 0x1111 * k for k, r in enumerate(R32 + ("ebp",))})
                run.go()
                for a, b, w in ((bytes(m.r[DATA]), want[0], "p"), (bytes(m.r[A.base]), want[1], "the image")):
                    o = _same(b, a)
                    if o is not None:
                        x, y = b[o:o + 4][::-1].hex(), a[o:o + 4][::-1].hex()
                        raise K.Wrong("store", "at %s+%d: %s, the IL's %s%s (seed %d)" % (
                            w, o, x, y, ", a result its callee's IL does not return" if y in ("dbdbdbdb", "c4425000") else "", seed))
                if ret:
                    got = run.ev[-1][2]
                    if got is None or int(got[0]) & ((1 << 8 * int(ret[1])) - 1) != want[2]:
                        raise K.Wrong("return", "%x, the IL's %s" % (want[2], got))
                ok += 1
            except K.Wrong as ex:
                v = ("wrong", "%s: %s" % (ex.kind, ex.msg))
                break
            except K.Stop:
                continue
            except (K.NotJudged, KeyError, TypeError, ValueError, AttributeError) as ex:
                v = ("not judged", "%s %s" % (type(ex).__name__, ex))
                break
        if v[0] == "right" and not ok:
            v = ("not judged", "no run")
        out[name] = v
    return out


def run(names, jobs, d):
    """-> {case: {"funs": {role: (verdict, why)}, "pair": (verdict, why), "il": {role: export}}}"""
    from concurrent.futures import ProcessPoolExecutor
    py = liftforms.check_python()
    if not py:
        sys.exit("liftcalls: no Python with unicorn: `uv sync --extra liftcheck`, or set LIFTCHECK_PYTHON")
    img, corp, where = build(names, d)
    if len(names) == 1 and names[0] in UNITS:
        code = disasm(img, where[names[0]])
    who = {"%08x" % va: (k, r) for k, rs in where.items() for r, va in rs.items()}
    ex, res, tf, rf = (os.path.join(d, x) for x in ("export.jsonl", "result.jsonl", "pairs.json", "ran.json"))
    out = {k: {"funs": {}, "il": {}, "pair": None} for k in names}
    with open(ex, "w") as f, ProcessPoolExecutor(jobs, initializer=_init, initargs=(corp,)) as pool:
        for o in pool.map(_lift, sorted(who), chunksize=16):
            f.write(json.dumps(o) + "\n")
            k, r = who[o["va"]]
            out[k]["il"][r] = o
    subprocess.run([py, os.path.join(HERE, "ilcheck.py"), ex, res, str(jobs)], check=True, stdout=subprocess.DEVNULL,
                   env=dict(os.environ, ILCHECK_IMAGE=img))
    for l in open(res):
        r = json.loads(l)
        k, role = who[r["va"]]
        v, m = liftforms.why(dict(out[k]["il"][role], **r))
        out[k]["funs"][role] = (v, m)
    todo = []
    for k in names:
        no = [(r, o) for r, o in out[k]["il"].items() if "il" not in o]
        if no:
            out[k]["pair"] = ("refused", "%s: %s" % (no[0][0], no[0][1].get("refused") or no[0][1].get("error")))
        else:
            todo.append((k, out[k]["il"], RETS[k]))
    json.dump(todo, open(tf, "w"))
    subprocess.run([py, os.path.abspath(__file__), "_pairs", tf, "--keep", rf, "--image", img] + ["--cl"] * bool(CL), check=True)
    for k, v in json.load(open(rf)).items():
        out[k]["pair"] = tuple(v)
        n = sum(l.split()[2] == "OPARG" for l in out[k]["il"]["c"]["il"] if l[0] == "I") if k in PASSED else None
        if v[0] == "right" and n != PASSED.get(k):
            out[k]["pair"] = "wrong", "c passes %d arguments, not %d" % (n, PASSED[k])
    for k in names:
        out[k]["unit"] = k in UNITS
    for k in names if len(names) == 1 and names[0] in UNITS else ():
        out[k]["code"] = code
    return out


# ---- the way back: IL -> C++ -> cl -> run ------------------------------------------------------------------------------
_IMG = [None]


def fast(sym):
    """the flag beside /O2 a case's C++ is lifted and compiled with"""
    return " /fp:fast" if "/fp:fast" in UNITS.get(sym.rsplit(" / ", 1)[0], ("", ""))[1] else ""


def _general(row):
    """one function in the general form (il2c_lift.runnable). -> like _unit; the third is {"own": {va: [registers, bytes the
    callee pops, does the C++ pop its own]}} where registers of no C++ convention are in it"""
    import corpus, il2c_lift
    t, lf = il2c_lift.runnable(_IMG[0], int(row["va"], 16), row["size"], corpus.unpack(row["mask"]), "/O2 /TP" + fast(row["sym"]), form="general")
    own = {a: [list(r), lf.callee_pop(a) or 0, "__stdcall FUNr_%08x(" % a in t] for a, r in (getattr(lf, "own_words", None) or {}).items()}
    kept = [lf.ins[k].operands[0].imm & 0xFFFFFFFF for k in getattr(lf, "kept_calls", ())]
    return row["sym"], t, {"own": own} if own else None, kept


def _unit(job):
    """(worker) one function's C++ from the lifter. -> (its name, the text or None, why not)"""
    img, row, form = job
    import corpus, il2c_lift, w8_emit
    if _IMG[0] is None:
        _IMG[0] = w8_emit.Image(img)
        import ilexport
        ilexport.own_sweep(_IMG[0])
    try:
        if form == "general":
            return _general(row)
        t, lf = il2c_lift.unit(_IMG[0], int(row["va"], 16), row["size"], corpus.unpack(row["mask"]),
                              flags="/O2 /TP" + fast(row["sym"]))
        kept = [lf.ins[k].operands[0].imm & 0xFFFFFFFF for k in getattr(lf, "kept_calls", ())]
        # (a callee the lift put a stand-in for: what the unit calls is not the original's, by the lifter's own word)
        stand = [va for va in getattr(lf, "custom_calls", None) or () if re.search(r"static [^\n]*FUN_%08x\([^\n]*il2c_y\(" % va, t)]
        c = re.search(r"il2c_caller_%s\((.*)\)$" % row["va"], t, re.M)       # (a static function: its caller, and what goes where)
        if c:
            web, via = getattr(lf, "entry_web_regs", {}), []
            for p in [x for x in c[1].split(", ") if x != "void"]:
                ty, nm = re.match(r"(.*?)(\w+)$", p).groups()
                m = re.match(r"a(\d+)$", nm)
                via.append(int(m[1]) if m else "ecx" if nm in ("self", "this_") else nm[3:] if nm.startswith("v_a") else web[nm][0])
                via += [via[-1] + 4] if m and ty.strip() in ("double", "__int64", "unsigned __int64") else []
            return row["sym"], t, {"via": via, "pop": lf.callee_pop(lf.va) or 0}, kept
        return row["sym"], t, "a stand-in for FUN_%08x, which takes registers of its own" % stand[0] if stand else None, kept
    except Exception as e:
        return row["sym"], None, "%s: %s" % (type(e).__name__, str(e)[:160]), []


R32, WORDS = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"), 24


def to_registers(to, here, regs, pop, pops):
    """FUNr_<to>(registers.., stack words..) called by C++ -> the original at `to`, those words in its registers"""
    n = len(regs)
    c = bytes([0x55, 0x53, 0x56, 0x57]) + (b"\xff\xb4\x24" + struct.pack("<I", 16 + 4 * n + 4 * WORDS)) * WORDS
    c += b"".join(b"\x8b" + bytes([0x84 + 8 * R32.index(r), 0x24]) + struct.pack("<I", 4 * WORDS + 20 + 4 * q) for q, r in enumerate(regs))
    c += b"\xe8" + struct.pack("<I", to - here - len(c) - 5 & 0xFFFFFFFF) + b"\x81\xc4" + struct.pack("<I", 4 * WORDS - pop)
    return c + bytes([0x5F, 0x5E, 0x5B, 0x5D]) + (b"\xc2" + struct.pack("<H", 4 * n + pop) if pops else b"\xc3")


def from_registers(to, here, regs, pop, pops):
    """the original's caller, its values in registers -> the C++ at `to`, which takes them as its first words"""
    c = (b"\xff\xb4\x24" + struct.pack("<I", 4 * WORDS)) * WORDS + bytes(0x50 + R32.index(r) for r in reversed(regs))
    c += b"\xe8" + struct.pack("<I", to - here - len(c) - 5 & 0xFFFFFFFF)
    c += b"\x81\xc4" + struct.pack("<I", 4 * WORDS + (-pop if pops else 4 * len(regs)))
    return c + (b"\xc2" + struct.pack("<H", pop) if pop else b"\xc3")


class Obj:
    """a compiled unit, put into an emulator's memory at `base`: its names FUN_<va> and g_<va> that it does not define are
    the original image's own addresses"""
    HELP = {"_memcpy": bytes.fromhex("56578b7c240c8b7424108b4c241489f8f3a45f5ec3"), "__fltused": b"\0" * 4, "__allshl": bytes.fromhex("80f940731580f92073060fa5c2d3e0c38bd033c080e11fd3e2c333c033d2c3"),
            "__allshr": bytes.fromhex("80f92073060fadd0d3fac38bc2c1fa1f80e11fd3f8c3"),
            "__aullshr": bytes.fromhex("80f940731580f92073060fadd0d3eac38bc233d280e11fd3e8c333c033d2c3"),
            "_memset": bytes.fromhex("578b7c24088a44240c8b4c2410f3aa8b4424085fc3")}

    def __init__(self, path, base, own=None):
        d = open(path, "rb").read()
        _m, ns, _t, sy, n, opt, _f = struct.unpack_from("<HHIIIHH", d)
        names = d[sy + 18 * n:]
        self.code, self.defs, self.names, where, self.missing = bytearray(), {}, {}, {}, set()
        secs = [struct.unpack_from("<8sIIIIIIHHI", d, 20 + opt + 40 * q) for q in range(ns)]
        for q, x in enumerate(secs):
            if x[9] & 0xA00 or x[0].startswith((b".debug", b".drectve")):      # (a comment, removed by the linker)
                continue
            self.code += b"\xcc" * (-len(self.code) % 16)
            where[q + 1] = len(self.code)
            self.code += (d[x[4]:x[4] + x[3]] if x[4] else b"").ljust(x[3], b"\0")
        syms, k = {}, 0
        while k < n:
            nm, v, sec, _ty, _c, aux = struct.unpack_from("<8sIhHBB", d, sy + 18 * k)
            nm = names[struct.unpack("<I", nm[4:])[0]:].split(b"\0")[0] if nm[:4] == b"\0" * 4 else nm.rstrip(b"\0")
            nm = nm.decode("latin-1")
            f = re.search(r"(?:FUN(?:r[0-9a-f]{6}|r)?|g|ga)_([0-9a-f]{8})", nm)
            if sec > 0 and sec in where:
                syms[k] = self.names[nm] = base + where[sec] + v
                if f and ("FUN_" in nm or "FUNr_" in nm):
                    self.defs[int(f[1], 16)] = syms[k]
            elif sec == 0 and "FUNr_" in nm:                          # (the original takes these words in registers)
                self.code += b"\xcc" * (-len(self.code) % 16)
                syms[k] = base + len(self.code)
                self.code += to_registers(int(f[1], 16), syms[k], *own[f[1]])
            elif sec == 0 and f:
                syms[k] = int(f[1], 16)
            elif sec == 0 and (nm in self.HELP or v):
                self.code += b"\xcc" * (-len(self.code) % 16)
                syms[k] = base + len(self.code)
                self.code += self.HELP.get(nm, b"\0" * v)
            elif sec == 0 and not nm.startswith("??_7"):             # (type_info's vtable: nothing runs it)
                self.missing.add(nm)
            k += 1 + aux
        for q, x in enumerate(secs):
            for e in range(x[7] if q + 1 in where else 0):
                a, si, ty = struct.unpack_from("<IIH", d, x[5] + 10 * e)
                at = where[q + 1] + a
                add = struct.unpack_from("<I", self.code, at)[0]
                to = syms.get(si, 0) + add - (base + at + 4 if ty == 0x14 else 0)     # (REL32, else DIR32)
                struct.pack_into("<I", self.code, at, to & 0xFFFFFFFF)


def cpp_runs(img, todo):
    """(needs unicorn) todo: [(case, role, object file, {role: va}, ret, via)]. via: the function has a register convention
    of its own, so the C++ is a static function and `il2c_caller_`; the values go to that one from where they are. The recompiled function in the original's place,
    the others as they are, beside the original. -> {"case / role": (verdict, why)}"""
    A, UNIT, out = Machine(img), 0x50000000, {}
    for name, role, path, at, ret, via in todo:
        key, v = "%s / %s" % (name, role), ("right", "")
        own = (via or {}).get("own") or {}
        o = Obj(path, UNIT, {"%08x" % int(a): x for a, x in own.items()})
        th = re.search(r'"lbench-thunk (\S+)"', open(path[:-4] + ".cpp").read())      # (an adjustor thunk cl makes itself)
        o.defs.update({at[role]: a for n, a in o.names.items() if th and n.startswith(th[1])})
        if at[role] not in o.defs or o.missing:
            out[key] = ("cl error", "the object needs %s" % ", ".join(sorted(o.missing)) if o.missing else "no function of its name")
            continue
        B = Machine(img)                                             # (a new one: an old one keeps the code it translated)
        B.uc.mem_map(UNIT, 0x20000)
        off = at[role] - B.base
        if str(at[role]) in own:
            here = UNIT + len(o.code)
            o.code += from_registers(o.defs[at[role]], here, *own[str(at[role])])
            o.defs[at[role]] = here
        elif via and not own:
            to, code, depth = o.names.get("_il2c_caller_%08x" % at[role]), b"", 0
            for x in reversed(via["via"]):
                code += b"\xff\xb4\x24" + struct.pack("<I", x + depth) if isinstance(x, int) else bytes([0x50 + ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi").index(x)])
                depth += 4
            here = UNIT + len(o.code)
            code += b"\xe8" + struct.pack("<i", to - here - len(code) - 5) + b"\x81\xc4" + struct.pack("<I", depth) + b"\xc2" + struct.pack("<H", via["pop"])
            o.code += code
            o.defs[at[role]] = here
        B.mem[off:off + 5] = b"\xe9" + struct.pack("<i", o.defs[at[role]] - at[role] - 5)
        for seed in range(SEEDS):
            mem, args = world(seed, (at["e"], at.get("f", at["e"])))
            want = A.run(at["c"], mem, args, ret)
            try:
                B.uc.mem_write(UNIT, bytes(o.code))
                got = B.run(at["c"], mem, args, ret)
            except Exception as ex:
                v = ("wrong", "the recompiled code fails: %s (seed %d)" % (ex, seed))
                break
            image = got[1][:off] + want[1][off:off + 5] + got[1][off + 5:]
            for a, b, w in ((want[0], got[0], "p"), (want[1], image, "the image")):
                q = _same(a, b)
                if q is not None and v[0] == "right":
                    v = ("wrong", "at %s+%d: %s, the C++'s %s (seed %d)" % (w, q, a[q:q + 4][::-1].hex(), b[q:q + 4][::-1].hex(), seed))
            if v[0] == "right" and want[2] != got[2]:
                v = ("wrong", "returns %x, the C++ %x (seed %d)" % (want[2], got[2], seed))
            if v[0] != "right":
                break
        out[key] = v
    return out


def cpp(names, jobs, d, form="source"):
    """The cases through the whole lifter. -> {"case / role": (verdict, why)}: right / wrong / refused (no C++) / cl error"""
    from concurrent.futures import ProcessPoolExecutor
    import il2c_lift, regcallee
    py = liftforms.check_python()
    if not py:
        sys.exit("liftcalls: no Python with unicorn: `uv sync --extra liftcheck`, or set LIFTCHECK_PYTHON")
    img, corp, where = build(names, d)
    rows = [json.loads(l) for l in open(corp)][1:]
    os.environ.setdefault("C2_BUILD", "14.00")
    out, files, at, own, via = {}, [], {}, {}, {}
    with ProcessPoolExecutor(jobs) as ex:
        for n, (sym, text, err, keeps) in enumerate(ex.map(_unit, [(img, r, form) for r in rows], chunksize=16)):
            if isinstance(err, dict):
                via[sym] = err
            elif text is not None and err:
                own[sym] = err
            # (its caller goes on with a value in eax, ecx or edx, knowing that the callee leaves it there)
            case_ = sym.rsplit(" / ", 1)[0]
            own.update({"%s / %s" % (case_, r): OWN for r, a in where[case_].items() if a in keeps or
                        keeps and r != sym.rsplit(" / ", 1)[1] and r != "c"})             # (or a function that one calls)
            if text is None:
                q = err.find(il2c_lift.OWN_REGS)             # (the writer's own word that it cannot say the convention)
                out[sym] = ("no C++", err[q:]) if q >= 0 else ("refused", err)
                continue
            q = text.find(regcallee.STANDIN[:20])
            if q >= 0:                                       # (a static callee's stand-in that says itself what it lacks)
                own.setdefault(sym, text[q:text.index("*/", q) + 2])
            at["u%04d" % n] = sym
            files.append(os.path.join(d, "u%04d.cpp" % n))
            open(files[-1], "w").write(text)
        sets = {f: [x for x in files if fast(at[os.path.basename(x)[:-4]]) == f] for f in ("", " /fp:fast")}
        for bad in ex.map(liftforms._compile, [(d, x[q:q + 60], *f.split()) for f, x in sets.items() for q in range(0, len(x), 60)]):
            out.update({at[stem]: ("cl error", e) for stem, e in bad.items()})
    todo = []
    for f in files:
        sym = at[os.path.basename(f)[:-4]]
        if sym not in out:
            k, r = sym.rsplit(" / ", 1)
            todo.append((k, r, f[:-4] + ".obj", where[k], RETS[k], via.get(sym)))
    tf, rf = os.path.join(d, "cpp.json"), os.path.join(d, "cppran.json")
    json.dump(todo, open(tf, "w"))
    subprocess.run([py, os.path.abspath(__file__), "_cpp", tf, "--keep", rf, "--image", img], check=True)
    out.update({k: tuple(v) for k, v in json.load(open(rf)).items()})
    out.update({k: ("no C++", why) for k, why in own.items() if out[k][0] in ("wrong", "cl error")})
    return out


def verdict(r):
    """one case's: right when the pair is and every function's own run agrees"""
    if r["pair"][0] != "right":
        return r["pair"]
    for role, (v, m) in sorted(r["funs"].items()):
        if v == "agrees" and "instructions ran" in m and r.get("unit"):
            continue                                                 # (a case of a switch the made up arguments do not reach)
        if v != "agrees" or m:
            return ("wrong" if v == "wrong" else "alone: " + v if v != "agrees" else "not all run", "%s: %s" % (role, m))
    return "right", ""


def report_cpp(C, every, form="source"):
    n, bad = collections.Counter(), 0
    for k in sorted(C):
        v, m = C[k]
        v, m = known(dict(KNOWN_CPP, **KNOWN_GENERAL) if form == "general" else KNOWN_CPP, k, v, m)
        bad += v not in ("right", "known", "no C++")
        n[v] += 1
        if every or v not in ("right", "no C++"):
            print("%-11s %-62s %s" % (v, k, m[:150]))
    print("%d functions through C++ and back: %s" % (len(C), ", ".join("%d %s" % (c, k) for k, c in n.most_common())))
    return 1 if bad else 0


def seed_texts(corp, out):
    """{function: [its IL, its C++]} of a corpus file"""
    _init(corp)
    img, rows = json.loads(open(corp).readline())["image"], [json.loads(l) for l in open(corp)][1:]
    got = {}
    for r in rows:
        o = _lift(r["va"])
        got[r["sym"]] = [o.get("il") or o.get("refused") or o.get("error"), _unit((img, r, "source"))[1:]]
    json.dump(got, open(out, "w"))


def seeds(names, d):
    corp = build(names, d)[1]
    runs = [(os.path.join(d, "seed%d.json" % n), dict(os.environ, PYTHONHASHSEED=str(n))) for n in (1, 2, 3)]
    ps = [subprocess.Popen([sys.executable, os.path.abspath(__file__), "_seed", corp, "--keep", f], env=e) for f, e in runs]
    if any([p.wait() for p in ps]):
        sys.exit("liftcalls: a run failed")
    a, *more = [json.load(open(f)) for f, _e in runs]
    bad = 0
    for k, v in a.items():
        what = [w for n, w in enumerate(("IL", "C++")) if any(m[k][n] != v[n] for m in more)]
        bad += bool(what)
        if what:
            print("another %-10s %s" % (" and ".join(what), k))
    print("%d functions under 3 hash seeds: %d differ" % (len(a), bad))
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser(usage=__doc__, add_help=True)
    ap.add_argument("cmd", choices=("run", "seeds", "show", "list", "_pairs", "_cpp", "_seed"))
    ap.add_argument("name", nargs="?")
    ap.add_argument("--cpp", action="store_true")
    ap.add_argument("--form", choices=("source", "general"), default="source", help="--cpp: which of il2c_lift.runnable's two texts")
    ap.add_argument("--cl", action="store_true")
    ap.add_argument("--flags", default="/arch:SSE2")
    ap.add_argument("--only")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--keep")
    ap.add_argument("--image")
    a = ap.parse_args()
    if a.cl and a.cpp:
        ap.error("--cl and --cpp do not go together")
    if a.cl:
        cl_cases()
        CL_FLAGS[:] = a.flags.split()
    if a.cmd == "list":
        for g, n in collections.Counter(GROUP.values()).items():
            print("%4d  %s" % (n, g))
        print("%4d  cases, %d known not to pass" % (len(CASES), len(KNOWN)))
        return 0
    if a.cmd in ("_pairs", "_cpp"):
        json.dump((pair_runs if a.cmd == "_pairs" else cpp_runs)(a.image, json.load(open(a.name))), open(a.keep, "w"))
        return 0
    if a.cmd == "_seed":
        return seed_texts(a.name, a.keep)
    if a.cl:
        os.environ.setdefault("ILCHECK_SEEDS", "60")                  # (a switch with a case per seed)
    names = [n for n in CASES if (n == a.name if a.cmd == "show" else not a.only or re.search(a.only, n) or re.search(a.only, GROUP[n]))]
    if not names:
        sys.exit("liftcalls: no such case")
    with tempfile.TemporaryDirectory(prefix="liftcalls-") as t:
        d = a.keep or t
        os.makedirs(d, exist_ok=True)
        if a.cmd == "seeds":
            return seeds(names, d)
        if a.cpp:
            return report_cpp(cpp(names, a.jobs, d, a.form), a.all, a.form)
        R = run(names, a.jobs, d)
    if a.cmd == "show":
        r = R[names[0]]
        for role, body in CASES[names[0]].items():
            o = r["il"][role]
            print("%s:  %s" % ({"c": "the caller", "e": "@e", "f": "@f"}.get(role, role), "%s  %s" % r["funs"][role]))
            print("\n".join("    " + l for l in (r["code"][role] if names[0] in UNITS else body)))
            print("\n".join(o.get("il") or ["refused: %s" % (o.get("refused") or o.get("error"))]))
        print("the pair:  %s  %s" % tuple(r["pair"]))
        return 0
    n, bad = collections.Counter(), 0
    for k in names:
        v, m = verdict(R[k])
        v, m = known(KNOWN, k, v, m)
        n[v] += 1
        bad += v not in ("right", "known")
        if a.all or v != "right":
            print("%-11s %-62s %s" % (v, k, m[:150]))
    print("%d cases: %s" % (len(names), ", ".join("%d %s" % (c, k) for k, c in n.most_common())))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
