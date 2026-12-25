"""il2c_lift: C++ from LIFTED IL (lift2il.py), with no source to read a signature or names from (T31, milestone 2).

usage: il2c_lift.py unit CORPUS.jsonl VA       print the C++ unit for one function (lift2il -> il2c's emitter)
       il2c_lift.py run CORPUS.jsonl VA        C++ that behaves as the function does, whatever its shape (runnable()): the
                                               first line says which form it is; `lift BINARY VA --size N --runs` the same

il2c.Emitter writes the body; this module supplies what il2c otherwise reads from the original source:
  - names: incoming arguments `_aN` -> parameters aN, `_this` -> self, register webs `_vN` -> locals;
  - globals by address: `?g_<va>@@3HA` -> `extern "C" unsigned char g_<va>[]`, read and written as `*(T*)g_<va>`;
  - callees by address: `?FUN_<va>@@YAXXZ` -> `extern "C" int __cdecl FUN_<va>(...)`; a call whose `this` was set
    in ecx (lift2il's `thiscall=1` note) -> a stand-in struct member `((C_<va>*)(this))->FUN_<va>(args)`, one fixed-arity
    member per argument count (w8_emit's convention, so the callee pops its arguments);
  - the signature from the bytes: `ret N` and the argument slots read give the parameter count; `this` read from ecx
    makes it `__fastcall(char* self, int edx_unused, ...)` (thiscall's code under a free function's name), else
    `__stdcall` with `ret N`, else `__cdecl`; int when some ret returns eax, else void.
il2c.py itself is not changed.
"""
import collections, json, os, struct, sys
import textre as re

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import il2c
import lift2il
import textmemo
import degoto
import nullout
import foldtmp
import callfold
import ilshape
import reloads
import cursorcopy
import structcopy
import unspill
import whileloop
import srcflow
import swtree
import rotnames
import joinret
import unsched
import retforms
import unfold
import paramslots
import scaled
import reread
import layout
import taken
import grown
import found
import floats
import swaps
import atomic
import sassign
import sysins
import c2build
import objforms
from il2c import CTYPE, Unsupported, strip_reg
import simd

CTYPE.update(simd.VEC)                         # __m128i, __m128d, __m64 (__m128 is there)
VTYPES = set(simd.VEC.values())



def _x87(op, n):
    ld = "".join(" __asm { fld qword ptr [%s] }" % "ab"[k] for k in reversed(range(n)))     # st0 = a, st1 = b
    drop = " __asm { fstp st(0) }" if op in ("fprem", "fprem1", "fscale") else ""
    return "double", ["double"] * n, "double r;%s __asm { %s } __asm { fstp qword ptr [r] }%s return r;" % (ld, op, drop)


# lift2il's helpers for instructions with no C++ operator: name -> (result type, parameter types, body of a, b, c)
HELPERS = {op: _x87(op, n) for op, n in (("frndint", 1), ("f2xm1", 1), ("fyl2x", 2), ("fyl2xp1", 2), ("fprem", 2),
                                         ("fprem1", 2), ("fscale", 2), ("fldpi", 0), ("fldl2e", 0), ("fldl2t", 0),
                                         ("fldlg2", 0), ("fldln2", 0))}
HELPERS.update({
    "x87round16": ("int", ["double"], "short r; __asm { fld qword ptr [a] } __asm { fistp word ptr [r] } return r;"),
    "x87round64": ("__int64", ["double"],
                   "__int64 r; __asm { fld qword ptr [a] } __asm { fistp qword ptr [r] } return r;"),
    "x87load80": ("double", ["unsigned int", "unsigned int", "unsigned short"],
                  "double r; struct { unsigned int lo, hi; unsigned short se; } t; t.lo = a; t.hi = b; t.se = c; "
                  "__asm { fld tbyte ptr [t] } __asm { fstp qword ptr [r] } return r;"),
    "bsf": ("int", ["int"], "unsigned long r; _BitScanForward(&r, a); return (int)r;"),
    "bsr": ("int", ["int"], "unsigned long r; _BitScanReverse(&r, a); return (int)r;"),
    # b: what the destination held, which a source of 0 leaves in it
    "bsf2": ("int", ["int", "int"], "unsigned long r; return _BitScanForward(&r, a) ? (int)r : b;"),
    "bsr2": ("int", ["int", "int"], "unsigned long r; return _BitScanReverse(&r, a) ? (int)r : b;"),
    "cvtss2si": ("int", ["float"], "return _mm_cvtss_si32(_mm_set_ss(a));"),
    "asfloat": ("float", ["int"], "return *(float*)&a;"),
    "asint": ("int", ["float"], "return *(int*)&a;"),
    "cvtsd2si": ("int", ["double"], "return _mm_cvtsd_si32(_mm_set_sd(a));"),
    "memcmp": ("int", ["const void*", "const void*", "unsigned int"],
               "const unsigned char *p = (const unsigned char*)a, *q = (const unsigned char*)b; "
               "for (; c; --c, ++p, ++q) if (*p != *q) return *p < *q ? -1 : 1; return 0;"),
    "scasb": ("int", ["const char*", "char", "unsigned int"],
              "while (c) { --c; if (*a++ == b) break; } return (int)c;")})
for _op in ("and", "andn", "or", "xor"):          # the bits of floats
    _i = {"andn": "andnot"}.get(_op, _op)
    HELPERS["f%s4" % _op] = ("float", ["float", "float"], "float r; _mm_store_ss(&r, _mm_%s_ps(_mm_set_ss(a), "
                             "_mm_set_ss(b))); return r;" % _i)
    HELPERS["f%s8" % _op] = ("double", ["double", "double"], "double r; _mm_store_sd(&r, _mm_%s_pd(_mm_set_sd(a), "
                             "_mm_set_sd(b))); return r;" % _i)


for _op, _i in (("min4", "min"), ("max4", "max")) + tuple(("fcmp%s4" % c, "cmp" + c) for c in (
        "eq", "lt", "le", "neq", "nlt", "nle", "ord", "unord")):      # scalar minss, maxss, cmp??ss, cmp??sd
    HELPERS[_op] = ("float", ["float", "float"], "float r; _mm_store_ss(&r, _mm_%s_ss(_mm_set_ss(a), _mm_set_ss(b))); return r;" % _i)
    if _i[0] == "c":
        HELPERS[_op[:-1] + "8"] = ("double", ["double", "double"], "double r; _mm_store_sd(&r, _mm_%s_sd(_mm_set_sd(a), "
                                   "_mm_set_sd(b))); return r;" % _i)
SLOT_BITS = {(a, b) for a in ("__int64", "unsigned __int64", "double", "float") for b in ("int", "unsigned int", "float", "double")
             if (a, b) in (("float", "double"), ("double", "float"), ("double", "int"), ("double", "unsigned int")) or
             a.endswith("64") and b in ("float", "double")}


_INT_BYTES = {CTYPE[t]: int(t[-1]) for t in ("1001", "1002", "1004", "1008", "2001", "2002", "2004", "2008", "b001")}


class LiftEmitter(il2c.Emitter):
    many = None
    signed_cc = os.environ.get("L2C_SIGNEDCC", "1") == "1"

    def __init__(self, il, params, ret, glob=None, calls=None):
        super().__init__(il, params, ret, False)
        self.gl = glob                       # set of global VAs referenced
        self.fnaddr = set()                  # function addresses used as values (`&FUN_<va>`)
        self.calls = calls                   # callee va -> {"arities": set, "this": bool, "ret": bool}
        self.needs_string = False            # a memcpy: <string.h>
        self.prelude_late = []               # helpers that use an intrinsic's declaration
        self.needs_math = False              # sqrt: <math.h>
        self.intrin = set()                  # compiler intrinsics used (declared and #pragma intrinsic)
        self.lang_c = False                  # a /TC unit: no extern "C", no member stand-ins
        self.argty = {}                      # OPARG temporary -> the type code of the value it carries
        self.copyof = {}                     # temporary -> the temporary it copies (`mov ecx, esi`)
        self.tls = set()                     # __declspec(thread) offsets read or written
        self.ptypes = {}                     # parameter name -> its C type (unit() fills it)
        self.cc_helpers = set()              # /Od: (cc, unsigned) compare helpers used (inlined bool functions)
        self.inl = True                      # the flags let c2 inline (/Ob1, /Ob2): helpers that rely on it are usable
        self.od = False                      # /Od: the object of a virtual call is evaluated twice (canon)
        self.defsrc = {}                     # temporary -> the frame slot / argument it copies
        self.addk = {}                       # temporary -> (base, N) of `t = base + N` (a member's address)
        self.vc_this = {}                    # OPARG temporary -> (t, `base + N`): a virtual call's object (vcall_member)
        self.whole = False                   # (the general form) a temporary written narrower than it is read changes whole

    def canon(self, t, depth=0):
        """The expression a temporary stands for, through register copies and loads (two temporaries loaded the
        same way from the same slot are one value: /Od's `p->f()` evaluates p for the vtable and again for `this`)."""
        if depth > 12:
            return t
        def one(m):
            x = m.group(0)
            if x in self.copyof:
                return self.canon(self.copyof[x], depth + 1)
            if x in self.defsrc:
                return self.defsrc[x]
            if x in self.loads:
                return "(" + self.canon(strip_reg(self.loads[x]), depth + 1) + ")"
            return x
        return re.sub(r"\bt\d+\b", one, t)

    def name_of(self, n):
        if n == "_this":
            return "self"
        if n.startswith("_a") and n[1:] in self.params:
            return n[1:]
        return super().name_of(n)

    def _gva(self, n):
        m = re.match(r"^\?g_([0-9a-f]{8})@@3HA$", n)
        return int(m.group(1), 16) if m else None

    def vec_as(self, e, have, want):
        """a vector expression of C type `have` as `want`: the same bits (_mm_cast*; heads() has them for the headers
        that lack them)"""
        t = {v: k for k, v in simd.VEC.items()}
        if have == want:
            return e
        if (t.get(have), t.get(want)) not in simd.CASTS:
            raise Unsupported("a %s as a %s" % (have, want))
        self.simd_compat = self.sse2 = True
        return "_mm_%s(%s)" % (simd.CASTS[t[have], t[want]], e)

    def vec_types(self):
        """The C type of each variable that holds a vector: the one most of its reads and writes have. (A register is
        one variable whatever kinds of vector the instructions take it for.) A frame slot: the first."""
        votes = collections.defaultdict(collections.Counter)
        for l_ in self.raw if hasattr(self, "raw") else ():
            for n_, t_ in re.findall(r"(?<![\w])(_l\d+|t\d+):(f010|e010|e016|c008)\b", l_):
                votes[n_][simd.VEC[t_]] += 1
        for n_, c_ in votes.items():
            self.decl.setdefault(self.name_of(n_), c_.most_common(1)[0][0])

    def int_types(self):
        """self.whole: a temporary some instructions read as a byte and others as a dword is declared as wide as its widest
        mention (`mov ebx, [..]; test bl, 16; test ebx, 0x80000`), whichever comes first"""
        wide = {}
        for l_ in self.raw if hasattr(self, "raw") else ():
            for n_, t_ in re.findall(r"(?<![\w])(t\d+):([0-9a-f]{4})\b", l_):
                wide.setdefault(n_, set()).add(t_)
        for n_, ts in wide.items():
            if len({t_[-1] for t_ in ts}) > 1 and all(t_ in CTYPE and t_[0] in "12b" for t_ in ts):
                w = max(ts, key=lambda t_: (int(t_[-1]), t_[0] == "1"))
                self.decl.setdefault(n_, CTYPE[w])

    def var(self, n, ty):
        if ty in simd.VEC and re.match(r"^t\d+$", n):
            return self.vec_as(n, self.decl.setdefault(n, CTYPE[ty]), CTYPE[ty])
        mt = re.match(r"^\?gt_([0-9a-f]+)@@3HA$", n)
        if mt:                                   # a __declspec(thread) variable at that TLS offset
            o = int(mt.group(1), 16)
            self.tls.add(o)
            return "(%s)(*(%s*)&tls_%x)" % (CTYPE.get(ty, "int"), CTYPE.get(ty, "int"), o)
        m = re.match(r"^\?ga_([0-9a-f]{8})@@3HA$", n)
        if m:                                    # an address constant (lift2il: a relocated immediate)
            va = int(m.group(1), 16)
            img = getattr(self, "img", None)
            if img is not None and hasattr(img, "is_code") and img.is_code(va) and not self.lang_c:
                # a function's address (a constructor passed to `eh vector constructor iterator`, a callback):
                # resolved in unit() to &FUN_<va> once the callees' declarations are known
                self.fnaddr.add(va)
                return "(%s)@@FA%08x@@" % (CTYPE.get(ty, "int"), va)
            self.gl.add(va)
            return "(%s)g_%08x" % (CTYPE.get(ty, "int"), va)
        va = self._gva(n)
        if va == 0 and os.environ.get("L2C_NULLDEREF", "1") == "1":
            # `mov edx, [0]` (a dead `if (0)` arm at /Od): a constant address, no relocation (Spore 0051aaa0)
            return "(%s)(*(%s*)0)" % (CTYPE.get(ty, "int"), CTYPE.get(ty, "int"))
        if va is not None:
            self.gl.add(va)
            return "(%s)(*(%s*)g_%08x)" % (CTYPE.get(ty, "int"), CTYPE.get(ty, "int"), va)
        if n.startswith("_l") and ty in CTYPE and self.slot_at(n, ty):
            return "(" + self.slot_at(n, ty) + ")"
        nm = self.name_of(n)
        if n.startswith("_l") and ty in CTYPE:
            if ty in simd.VEC:
                self.decl.setdefault(nm, CTYPE[ty])
            if nm in self.decl and (self.decl[nm] in VTYPES or ty in simd.VEC) and self.decl[nm] != CTYPE[ty]:
                return "(*(%s*)&%s)" % (CTYPE[ty], nm)    # a vector's slot read by its floats, or the reverse
            if ty in simd.VEC:
                return nm
        if nm == "self":
            return "(%s)(self)" % CTYPE.get(ty, "int")
        if n.startswith("_a") and ty in simd.VEC and nm in self.params:
            return "(*(%s*)&%s)" % (CTYPE[ty], nm)
        if n.startswith("_a") and ty in ("1004", "2004") and self.ptypes.get(nm) in ("float",):
            return "(%s)(*(%s*)&%s)" % (CTYPE[ty], CTYPE[ty], nm)     # a float argument's bits, copied as a dword
        if n.startswith("_a") and CTYPE.get(ty) in ("float", "double") and nm in self.ptypes and \
                self.ptypes.get(nm) not in ("float", "double"):
            return "(*(%s*)&%s)" % (CTYPE[ty], nm)   # a float stored over an int argument's slot, read back: its
            #                                         bits (`fld [esp+0x14]`), not a conversion (fild: Spore 00f1aa10)
        if n.startswith("_l") and ty in ("1008", "2008"):
            # an __int64 read of a frame slot (`fild qword [esp+0x34]`, `params[i]`): its 8 bytes, not the
            # declared dword widened (lift2il makes such a slot a 2-dword aggregate, so the halves stay adjacent)
            self.decl.setdefault(nm, "int")      # (a slot only ever read so: still declared)
            return "(*(%s*)&%s)" % (CTYPE[ty], nm)
        if n.startswith("_l") and ty in CTYPE and nm in self.decl and os.environ.get("L2C_SLOTBITS", "1") == "1" and \
                ((self.decl[nm] == "float" and CTYPE[ty] in ("int", "unsigned int")) or
                 (self.decl[nm] in ("int", "unsigned int") and CTYPE[ty] == "float")):
            # a frame slot stored as one 4-byte type and read as the other: its bits (`movss [esp+8], xmm0; mov
            # eax, [esp+8]`), not a conversion (cvttss2si / cvtsi2ss are their own instructions; Spore 00e8d0e0:
            # 1.0f stored as 0x3f800000). Both readings are compiled (unit: alt_variants), the closer kept: where
            # the slot's declared type came from a read, the address taken costs more than the cast
            self.slotbits_used = True
            return "(*(%s*)&%s)" % (CTYPE[ty], nm)
        if n.startswith("_l") and ty in CTYPE and (self.decl.get(nm), CTYPE[ty]) in SLOT_BITS:
            return "(*(%s*)&%s)" % (CTYPE[ty], nm)      # the same slot stored as 8 bytes and read as 4, or the reverse
        return super().var(n, ty)

    def lvalue(self, tok):
        t = strip_reg(tok)
        m = re.match(r"^([^:\[]+):([0-9a-f]+)$", t)
        mt = re.match(r"^\?gt_([0-9a-f]+)@@3HA:([0-9a-f]+)$", t)
        if m and m.group(1).startswith("_l") and m.group(2) in CTYPE and self.slot_at(m.group(1), m.group(2)):
            return self.slot_at(m.group(1), m.group(2))
        if mt:
            self.tls.add(int(mt.group(1), 16))
            return "*(%s*)&tls_%x" % (CTYPE.get(mt.group(2), "int"), int(mt.group(1), 16))
        if m:
            if self.whole and re.match(r"^t\d+$", m.group(1)) and m.group(2)[0] in "12b" and m.group(2) in CTYPE and \
                    _INT_BYTES.get(self.decl.get(m.group(1)), 0) > int(m.group(2)[-1]):
                return m.group(1)                       # (the IL's narrow value fills it: the bits above are 0)
            va = self._gva(m.group(1))
            if va is not None:
                self.gl.add(va)
                return "*(%s*)g_%08x" % (CTYPE.get(m.group(2), "int"), va)
            if m.group(1) == "_this":                   # `ecx = ecx->next`: this is a cursor (a plain int parameter)
                self.self_assigned = True
                return "self"
            if m.group(1).startswith("_l") and (m.group(2) in simd.VEC or self.decl.get(self.name_of(m.group(1))) in VTYPES):
                nm = self.name_of(m.group(1))
                self.decl.setdefault(nm, CTYPE.get(m.group(2), "int"))
                if self.decl[nm] != CTYPE.get(m.group(2), "int"):
                    return "*(%s*)&(%s)" % (CTYPE.get(m.group(2), "int"), nm)
                return nm
        return super().lvalue(tok)

    def rvalue(self, tok, line, want=None):
        t = strip_reg(tok)
        if line["notes"].get("s0") == "&" and re.match(r"^_[al]\d+:", t):
            n = t.rsplit(":", 1)[0]
            nm = self.name_of(n)
            if n.startswith("_l"):
                self.decl.setdefault(nm, "int")
            return "(%s)&%s" % (CTYPE.get(want, "int"), nm)          # a frame slot's address (lift2il's lea)
        if line["notes"].get("rl") == "1" and re.match(r"^_[al]\d+:(1004|2004)$", t) and not self.od:
            n = t.rsplit(":", 1)[0]
            nm = self.name_of(n)
            if n.startswith("_l"):
                self.decl.setdefault(nm, "int")
            return "(%s)*(volatile int*)&(%s)" % (CTYPE.get(want, "int"), nm)
        if line["notes"].get("rl") == "1" and (t.startswith("[") or t.startswith("?g_")):
            # a location read before with nothing in between that writes it (reloads.mark): a volatile read
            return re.sub(r"\*\(((?:unsigned |signed )?(?:int|char|short|float|bool))\*\)", r"*(volatile \1*)",
                          super().rvalue(tok, line, want), count=1)
        return super().rvalue(tok, line, want)

    def _stmt0(self, L):
        if not getattr(self, "partial", False):
            return self.stmt1(L)
        try:
            return self.stmt1(L)
        except Exception as ex:                  # partial mode: a tuple il2c cannot write becomes a comment
            return ("stmt", "/* lift2il: not emitted (%s: %s) at %s */" % (
                type(ex).__name__, str(ex)[:60].replace("*/", "* /"), L["text"].split()[1]))

    def stmt(self, L):
        self.vcall_vp = None
        r = self._stmt0(L)
        if L["op"] == "OPCALL":
            r = self.vt_first(L, r)
            self.ncall = getattr(self, "ncall", 0) + 1
        elif L["op"] == "OPASSIGN" and L["dsts"] and L["srcs"] and strip_reg(L["srcs"][0]).startswith("["):
            self.load_at = getattr(self, "load_at", None) or {}
            self.load_at[strip_reg(L["dsts"][0]).rsplit(":", 1)[0]] = getattr(self, "ncall", 0)
        if L["op"] == "OPCALL" and L["notes"].get("nested") == "1":   # a call nested in the next one's arguments
            if isinstance(r, str) and r.endswith(";"):
                return r + "/*nested*/"
            if isinstance(r, tuple) and r[0] == "stmt" and isinstance(r[1], str) and r[1].endswith(";"):
                return (r[0], r[1] + "/*nested*/") + tuple(r[2:])
        return r

    def vt_first(self, L, r):
        """A virtual call whose vtable pointer the code loads before calls made for its arguments: marked with how many
        calls, and with the same call through that pointer (vtable_first writes one or the other)."""
        vp = self.vcall_vp
        n = getattr(self, "ncall", 0) - (getattr(self, "load_at", None) or {}).get(vp and vp[0], 1 << 30)
        t = r if isinstance(r, str) else r[1] if isinstance(r, tuple) and r[0] == "stmt" and isinstance(r[1], str) else ""
        if n <= 0 or self.od or self.lang_c or os.environ.get("L2C_VTFIRST", "1") != "1" or not t.endswith(";"):
            return r
        d = [x for x in L["dsts"] if not re.match(r"^pas\d+", x)]
        srcs = [x for x in L["srcs"] if not re.match(r"^pas\d+", x)]
        if not calls_since(self.raw, vp[0], strip_reg(srcs[1]).rsplit(":", 1)[0]):
            return r                                           # (the calls before it in the text are on other ways)
        rty, tys, k = self.ctype_of(d[0]) if d else "void", [self.arg_ctype(a) for a in srcs[2:]], len(self.prelude)
        t += "/*vtfirst %d %d %s %s %s|%s*/" % (n, k, vp[0], vp[1], rty.replace(" ", "_"), ", ".join(tys))
        self.prelude.append("struct il2c_gm%d { %s m(%s); };\ntypedef %s (il2c_gm%d::*il2c_gp%d)(%s);\n" % (
            k, rty, ", ".join(tys), rty, k, k, ", ".join(tys)))
        return t if isinstance(r, str) else (r[0], t) + tuple(r[2:])

    def stmt1(self, L):
        if L["op"] == "OPASSIGN" and L["dsts"] and self.ty(L["dsts"][0]) in simd.VEC:        # a vector moved
            d, ty = strip_reg(L["dsts"][0]), CTYPE[self.ty(L["dsts"][0])]
            self.vectors = True
            e = self.rvalue(L["srcs"][0], L)
            if re.match(r"^t\d+:", d):
                n = d.split(":")[0]
                return "%s = %s;" % (n, self.vec_as(e, ty, self.decl.setdefault(n, ty)))
            return "%s = %s;" % (self.lvalue(d), e)
        if L["op"] == "OPBRANCH" and L["notes"].get("fneg") == "1":   # jump when !(x cc y) (a float, NaN included)
            r = super().stmt(L)
            if isinstance(r, tuple) and r[0] == "br":
                return ("br", r[2], r[1], r[3])
        if L["op"] == "OPASSIGN" and L["dsts"] and L["srcs"] and len(L["srcs"]) == 1:
            dn, sn = strip_reg(L["dsts"][0]).rsplit(":", 1)[0], strip_reg(L["srcs"][0]).rsplit(":", 1)[0]
            if re.match(r"^(t\d+|_this)$", sn) and re.match(r"^t\d+$", dn):
                self.copyof[dn] = sn
            elif self.od and re.match(r"^_[al]\d+$", sn) and re.match(r"^t\d+$", dn):
                self.defsrc[dn] = sn
            elif re.match(r"^_a\d+$", sn) and re.match(r"^t\d+$", dn):
                self.copyof[dn] = sn             # (a parameter read where it is used: its virtual calls)
        for w in L["dsts"]:
            w = strip_reg(w).rsplit(":", 1)[0]
            if re.match(r"^_a\d+$", w):
                self.copyof = {x: y for x, y in self.copyof.items() if y != w}
        for w in L["dsts"]:                       # a write to a member address's base (or to it) ends its entry
            w = strip_reg(w).rsplit(":", 1)[0]
            if not w.startswith("[") and self.addk:
                for t_ in [t_ for t_, (b_, _n) in self.addk.items() if t_ == w or b_ == w]:
                    del self.addk[t_]
        if L["op"] in ("add", "OPADD") and L["dsts"] and len(L["srcs"]) == 2:
            dn, sn = strip_reg(L["dsts"][0]).rsplit(":", 1)[0], strip_reg(L["srcs"][0]).rsplit(":", 1)[0]
            mk = re.match(r"^(-?\d+):1004$", strip_reg(L["srcs"][1]))
            if mk and re.match(r"^(t\d+|_this)$", sn) and re.match(r"^t\d+$", dn):
                self.addk[dn] = (sn, mk.group(1))     # `lea / add r, N`: a member's address (vcall_member)
        if L["op"] == "OPASMBLK":                # an inline-asm block in compiled code (lift2il.find_asm_blocks)
            text = bytes.fromhex(L["notes"]["asm"]).decode()
            names = []
            for x in L["srcs"]:
                nm = self.lvalue(x)
                if not re.match(r"^[A-Za-z_]\w*(\.[A-Za-z_]\w*)?$", nm):
                    raise Unsupported("inline asm on %s" % nm)
                names.append(nm)
            body = []
            for ln in text.split(" ; "):
                ln = re.sub(r"@(\d+)", lambda m: names[int(m.group(1))], ln)
                if re.match(r"^(rep[a-z]* )?(movs|stos|lods|scas|cmps)[bwd]\b", ln):
                    ln = ln.split(" ")[0] if not ln.startswith("rep") else " ".join(ln.split(" ")[:2])
                body.append(ln)
            return ("stmt", "__asm { %s }" % " }\n    __asm { ".join(body))
        if L["op"] == "OPASM":                   # inline asm on a named local (lift2il: fnstcw / fldcw)
            x = L["dsts"][0] if L["dsts"] else L["srcs"][0]
            nm = self.lvalue(x)
            nm = re.sub(r"^\*\(\w[\w ]*\*\)&\(?([A-Za-z_]\w*)\)?$", r"\1", nm)   # (a slot declared as another type)
            if not re.match(r"^[A-Za-z_]\w*(\.[A-Za-z_]\w*)?$", nm):    # (no variable: a word of the general form's frame)
                w, asm = "*(unsigned short*)&(%s)" % nm, "__asm { %s word ptr [il2c_cw] }" % L["notes"]["asm"]
                return ("stmt", "{ unsigned short il2c_cw%s; %s%s }" % (
                    ("", asm, " %s = il2c_cw;" % w) if L["dsts"] else (" = " + w, asm, "")))
            return ("stmt", "__asm { %s word ptr [%s] }" % (L["notes"]["asm"], nm))
        if L["op"] == "OPEHSTATE":
            return ("stmt", "__EH(%s);" % L["srcs"][0].split(":")[0])
        if L["op"] == "OPEHLEAVE":               # (ehwrite.py: the __finally blocks a `return` leaves)
            return ("stmt", "eh_unwind(fr, %s);" % L["srcs"][0].split(":")[0])
        if L["op"] == "OPEHRESUME":
            return ("stmt", "__EHRESUME;")
        if L["op"] == "OPINLINE":                # an inlined callee's body: its call (inline_sites)
            tys = [t.replace("_", " ") for t in L["notes"]["tys"].split(",")] if L["notes"]["tys"] != "-" else []
            e = "%s(%s)" % (L["notes"]["fn"], ", ".join("(%s)(%s)" % (t, self.rvalue(a, L))
                                                       for t, a in zip(tys, L["srcs"])))
            d = [x for x in L["dsts"] if x]
            if d:
                return ("stmt", "%s = (%s)%s;" % (self.lvalue(d[0]), self.ctype_of(d[0]), e))
            return ("stmt", e + ";")
        if L["op"] == "OPSETCC":                 # setcc: the comparison's value
            cc = L["notes"]["cc"]
            uns = cc in ("b", "be", "a", "ae")
            ty = "unsigned int" if uns else "int"
            a, b = (self.rvalue(x, L) for x in L["srcs"][:2])
            op = {"e": "==", "ne": "!=", "l": "<", "le": "<=", "g": ">", "ge": ">=", "b": "<", "be": "<=", "a": ">",
                  "ae": ">="}[cc]
            fty = [CTYPE.get(self.ty(x) or "") for x in L["srcs"][:2]]
            if "float" in fty or "double" in fty:        # comiss / fcomi and a setcc
                ty = "double" if "double" in fty else "float"
            if L["notes"].get("pre0") == "1" and self.od and self.inl:      # `xor r, r; cmp; setcc r8`: an inlined bool-returning compare
                self.cc_helpers.add((cc, uns))
                return ("stmt", "%s = (unsigned char)(il2c_cc_%s%s((%s)(%s), (%s)(%s)));" % (
                    self.lvalue(L["dsts"][0]), cc, "u" if uns else "", ty, a, ty, b))
            if L["notes"].get("nsn") == "1" and self.od and not self.lang_c:
                # /Od `neg x; sbb r, r; neg r`: cl's conversion of x to bool (`x != 0` is a setne)
                # (a bool store of `x != 0` compiles so; an inline helper returning it keeps that inside any
                # expression the /Od folds build)
                self.nz_helper = True
                return ("stmt", "%s = (unsigned char)il2c_nz((int)(%s));" % (self.lvalue(L["dsts"][0]), a))
            if L["notes"].get("neg") == "1":     # sbb r, r: 0 or -1
                return ("stmt", "%s = (int)(-(int)((%s)(%s) %s (%s)(%s)));" % (self.lvalue(L["dsts"][0]), ty, a, op,
                                                                             ty, b))
            return ("stmt", "%s = (unsigned char)((%s)(%s) %s (%s)(%s));" % (self.lvalue(L["dsts"][0]), ty, a, op, ty, b))
        if L["op"] == "OPSELECT":                # c ? x : y (cl's sbb / and select)
            cc = L["notes"]["cc"]
            ty = "unsigned int" if cc in ("b", "be", "a", "ae") else "int"
            a, b, x, y = (self.rvalue(t, L) for t in L["srcs"][:4])
            fty = {"float", "double"}
            if CTYPE.get(self.ty(L["srcs"][0]) or "") in fty:
                ty = CTYPE[self.ty(L["srcs"][0])]
            to = CTYPE.get(self.ty(L["dsts"][0]) or "")
            if ty in fty or to in fty:               # fcmovcc, minsd / maxsd
                to = to if to in fty else "int"
                op = {"e": "==", "ne": "!=", "l": "<", "le": "<=", "g": ">", "ge": ">=", "b": "<", "be": "<=", "a": ">",
                      "ae": ">="}[cc]
                return ("stmt", "%s = ((%s)(%s) %s (%s)(%s)) ? (%s)(%s) : (%s)(%s);" % (
                    self.lvalue(L["dsts"][0]), ty, a, op, ty, b, to, x, to, y))
            op = {"e": "==", "ne": "!=", "l": "<", "le": "<=", "g": ">", "ge": ">=", "b": "<", "be": "<=", "a": ">",
                  "ae": ">="}[cc]
            return ("stmt", "%s = (int)(((%s)(%s) %s (%s)(%s)) ? (int)(%s) : (int)(%s));" % (
                self.lvalue(L["dsts"][0]), ty, a, op, ty, b, x, y))
        if L["op"] == "OPUNSUP":                 # partial mode: what lift2il could not lift, as a comment
            return ("stmt", "/* lift2il: unsupported %s at %x */" % (L["notes"].get("why", "?").replace("*/", "* /"),
                                                                   int(L["text"].split()[1], 16)))
        if L["op"] == "OPARG" and L["dsts"] and L["srcs"]:
            self.argty[strip_reg(L["dsts"][0]).rsplit(":", 1)[0]] = "bpar" if L["notes"].get("bpar") == "1" else \
                "i64p" if L["notes"].get("i64p") == "1" else \
                self.ty(strip_reg(L["srcs"][0])) or "1004"         # (bpar: byte_args)
        if L["op"] == "OPSWITCH":
            idx = self.rvalue(L["srcs"][0], L, "1004" if L["notes"].get("sgn") == "1" else "2004")
            cases = [c.split(":") for c in L["notes"]["sw"].split(",")]
            byt = collections.defaultdict(list)
            for v, lab in cases:
                byt[lab].append(int(v))
            lines = ["switch (%s) {" % idx]
            for lab, vs in byt.items():
                lines.append("".join("case %d: " % v for v in sorted(vs)) + "goto %s;" % lab)
            # (no default: every way to the switch has checked the range, so the commonest case may stand for it)
            d_ = L["notes"].get("def") or max(byt, key=lambda q: len(byt[q]))
            lines.append("default: goto %s;" % d_)
            lines.append("}")
            return ("switch", " ".join(lines), sorted(set(byt) | {d_}))
        return super().stmt(L)

    def body(self):
        """il2c's body(), with a switch: the statement, then one unreachable `goto` per case label, so il2c's
        structuring counts those labels as referenced (it reads references only from branches and gotos)."""
        orig = self.stmt
        pending = []
        self.vec_types()                                           # a vector's frame slot is one whatever reads it first
        if self.whole:
            self.int_types()
        self.slot_groups()

        def stmt2(L):
            r = orig(L)
            if isinstance(r, tuple) and r[0] == "switch":
                pending.append(r)
                return ("stmt", "__SWITCH%d__" % (len(pending) - 1))
            return r
        self.stmt = stmt2
        saved = il2c.structure

        def structure2(items):
            out = []
            for it in items:
                if it[0] == "stmt" and it[1].startswith("__SWITCH"):
                    n = int(it[1][8:-2])
                    out.append(("stmt", pending[n][1]))
                    out += [("goto", lab) for lab in pending[n][2]]
                elif it == ("stmt", ("stmt", it[1][1] if isinstance(it[1], tuple) else None)):
                    out.append(it)
                else:
                    out.append(it)
            return saved(out)
        il2c.structure = structure2
        try:
            return super().body()
        finally:
            il2c.structure = saved
            self.stmt = orig

    def slot_groups(self):
        """Frame slots the code reaches at two widths (a bool stored as a byte and pushed as a dword, the four bytes
        of a colour whose address is passed): one int, its bytes by address. As separate locals cl drops the
        stores it cannot see read, and a dword read of a byte local is a movzx."""
        self.slot_in = {}                        # slot -> (the dword slot that holds it, offset)
        if (self.od and os.environ.get("L2C_ODGROUPS", "1") != "1") or getattr(self, "partial", False) or \
                os.environ.get("L2C_SLOTGROUPS", "1") != "1" or not hasattr(self, "raw"):
            return
        wide, narrow, other = set(), set(), set()
        for l in self.raw:
            for n, t in re.findall(r"(?<!\w)_l(\d+):([0-9a-f]{4})\b", l):
                n = int(n)
                if re.search(r"<- _l%d:" % n, l) and re.search(r"\bs0=&", l):
                    wide.add(n)
                elif t in ("1004", "2004", "5004", "4004", "e004"):    # (a float too: read by its bits, var())
                    wide.add(n)
                elif t in ("2001", "2002", "1001", "1002", "b001"):
                    narrow.add(n)
                else:
                    other.add(n)
        # a slot whose address a call gets and that is read as a double: a double, not an int converted
        read = collections.defaultdict(set)
        for l in self.raw:
            for n, t in re.findall(r"(?<!\w)_l(\d+):([0-9a-f]{4})\b", l):
                read[int(n)].add("&" if re.search(r"<- _l%s:" % n, l) and re.search(r"\bs0=&", l) else t)
        for n, ts in read.items():
            if "&" in ts and ts & {"4008", "5008"} and not self.od:
                self.decl["v_l%d" % n] = "double"
        # a register set as a byte on one way and as a dword on another (`mov al, 1`, `call f`): an int. As a byte the
        # dword's store runs over its neighbours, and a pointer read back is its low byte (M&B 00429890)
        sets = collections.defaultdict(set)
        for l in self.raw:
            m = re.match(r"^I \S+ \S+ \S+ \S+ \| (t\d+):([0-9a-f]{4}) <-", l)
            if m:
                sets[m.group(1)].add(m.group(2))
        for t, ty in sets.items():
            if ty & {"1004", "2004"} and ty & {"2001", "2002", "1001", "1002"} and not self.od:
                self.decl[self.name_of(t)] = "int"
        for b in sorted(wide - other):
            ins = [n for n in narrow if b - 4 < n <= b]
            if b % 4 or not ins or any(b - 4 < n < b for n in other | wide):
                continue
            self.decl["v_l%d" % b] = "int"
            for n in ins:
                if n != b:
                    self.slot_in[n] = (b, b - n)

    def slot_at(self, n, ty):
        m = re.match(r"^_l(\d+)$", n)
        at = getattr(self, "slot_in", {}).get(int(m.group(1))) if m else None
        return at and "*(%s*)((char*)&v_l%d + %d)" % (CTYPE[ty], at[0], at[1])

    def arg_ctype(self, tok):
        t = self.ty(strip_reg(tok)) or "1004"
        if t in ("args",):
            return "unsigned int"
        base = strip_reg(tok).rsplit(":", 1)[0]
        if base in self.args:                       # an OPARG temporary: the type of what it carries
            t = self.argty.get(base, t)
        return {"5004": "float", "4004": "float", "e004": "float", "5008": "double", "4008": "double",
                "e008": "double", "1008": "__int64", "bpar": "unsigned char", "i64p": "__int64"}.get(t, "unsigned int")

    def bn_collapse(self, L, argv, tys):
        """lift2il's `bnQ=ii_ff` (an inline copy constructor whose member has its own, building a by-value argument
        in place): argument Q is the source's address, passed as `*(il2c_bvn_ii_ff*)addr`."""
        for key, n in L["notes"].items():        # a nested copy built in place (lift2il `bnQ=ii_ff`)
            mb = re.match(r"^bn(\d+)$", key)
            if mb and int(mb.group(1)) < len(argv):
                q = int(mb.group(1))
                if self.lang_c:
                    raise Unsupported("a by-value object built in place in a C unit")
                so, si = n.split("_")
                ct = lambda c_: "float" if c_ == "f" else "int"
                inn, st = "il2c_bvni_%s" % si, "il2c_bvn_%s" % n
                if not any(("struct %s " % inn) in x for x in self.prelude):
                    self.prelude.append("struct %s { %s %s(const %s& o) : %s {} };\n" % (
                        inn, " ".join("%s m%d;" % (ct(c_), j) for j, c_ in enumerate(si)), inn, inn,
                        ", ".join("m%d(o.m%d)" % (j, j) for j in range(len(si)))))
                if not any(("struct %s " % st) in x for x in self.prelude):
                    self.prelude.append("struct %s { %s %s n; %s(const %s& o) : %s, n(o.n) {} };\n" % (
                        st, " ".join("%s m%d;" % (ct(c_), j) for j, c_ in enumerate(so)), inn, st, st,
                        ", ".join("m%d(o.m%d)" % (j, j) for j in range(len(so)))))
                tys[q] = st
                argv[q] = "*(%s*)(%s)" % (st, argv[q])
        return argv, tys

    def bi_collapse(self, L, argv, tys):
        """/Od: a by-value object an inline constructor builds in place in the argument area (lift2il's note
        `biQ=SIG`: arguments Q.. are its members, `f` float / `i` int): one argument `il2c_bi_SIG(m0, m1, ..)` of a
        class with that constructor and a declared copy constructor (without one cl builds a temporary and copies it)."""
        for key, n in L["notes"].items():        # lift2il's by-value struct: its address, passed as `*(S12*)addr`
            mb = re.match(r"^bv(\d+)$", key)
            if mb and int(mb.group(1)) < len(argv):
                q, n = int(mb.group(1)), int(n)
                st = "il2c_bv%d" % n
                if not any(("struct %s " % st) in x for x in self.prelude):
                    self.prelude.append("struct %s { int d[%d]; };\n" % (st, n // 4))
                tys[q] = st
                argv[q] = "*(%s*)(%s)" % (st, argv[q])
        argv, tys = self.bn_collapse(L, list(argv), list(tys))
        for key, n in sorted(L["notes"].items(), key=lambda kv: -int(kv[0][2:]) if re.match(r"^bi\d+$", kv[0]) else 0):
            mb = re.match(r"^bi(\d+)$", key)
            if mb and int(mb.group(1)) + len(n) <= len(argv):
                q, k_ = int(mb.group(1)), len(n)
                if self.lang_c:
                    raise Unsupported("a by-value object built in place in a C unit")
                st = "il2c_bi_%s" % n
                if not any(("struct %s " % st) in x for x in self.prelude):
                    mt = [{"f": "float", "c": "char", "h": "short"}.get(c_, "int") for c_ in n]
                    self.prelude.append("struct %s { %s __forceinline %s(%s) { %s } %s(const %s&); };\n" % (
                        st, " ".join("%s m%d;" % (t_, j) for j, t_ in enumerate(mt)), st,
                        ", ".join("%s p%d" % (t_, j) for j, t_ in enumerate(mt)),
                        " ".join("m%d = p%d;" % (j, j) for j in range(k_)), st, st))
                vals = ["(%s)(%s)" % ({"f": "float", "c": "char", "h": "short"}.get(c_, "int"), a_)
                        for c_, a_ in zip(n, argv[q:q + k_])]
                argv[q:q + k_] = ["%s(%s)" % (st, ", ".join(vals))]
                tys[q:q + k_] = [st]
        return argv, tys

    @staticmethod
    def system_helper(name):
        """the function around instruction name, for a compiler without its intrinsic"""
        tys, rty, _call, _since, asm = sysins.CXX[name]
        return "#pragma warning(disable : 4035)\n__forceinline %s il2c_%s(%s) %s" % (
            rty or "void", name, ", ".join("%s %s" % (t, "abc"[n]) for n, t in enumerate(tys)) or "void", asm)

    def system(self, name, srcs, d, L):
        """A system instruction (sysins.py): the call of its intrinsic, or of a small function around the instruction
        where this compiler has no intrinsic for it"""
        if name == "cpuidex" and cl_major() >= 15 and srcs[2].startswith("0:"):
            name, srcs = "cpuid", srcs[:2]       # (this __cpuid clears ecx itself, 14.00's does not)
        tys, rty, call, since, asm = sysins.CXX[name]
        argv = ["(%s)(%s)" % (t, self.rvalue(a, L)) for t, a in zip(tys, srcs)]
        if call and cl_major() >= since:
            if name in sysins.XMMINTRIN:
                self.vectors = True
                self.sse2 = getattr(self, "sse2", False) or name in ("movnti", "clflush", "pause", "lfence", "mfence")
            else:
                fn = call.split("(")[0]
                self.intrin.add(fn)
                INTRIN.setdefault(fn, 'extern "C" %s __cdecl %s(%s);\n#pragma intrinsic(%s)' % (
                    rty or "void", fn, ", ".join((["int"] if "(%s" % name[-1] in call and name[1:3] == "dr" else []) + tys) or "void", fn))
            e = call.format(*argv)
        elif asm:
            fn = "il2c_" + name
            if not any((" %s(" % fn) in x for x in self.prelude_late):
                self.prelude_late.append(self.system_helper(name))
            e = "%s(%s)" % (fn, ", ".join(argv))
        else:
            raise Unsupported("this compiler has no intrinsic for %s" % name)
        return ("%s = (%s)%s;" % (self.lvalue(d[0]), self.ctype_of(d[0]), e)) if d else e + ";"

    def by_value(self, L, srcs):
        """(a call's arguments, their types), a block passed by value being one"""
        return self.bi_collapse(L, [self.rvalue(a, L) for a in srcs[1:]], [self.arg_ctype(a) for a in srcs[1:]])

    @staticmethod
    def passed(ty, a):
        return a if ty.startswith("il2c_b") else "(%s)(%s)" % (ty, a)

    def indirect_conv(self, L, d, srcs, tgt):
        """A call through a pointer that is no virtual call, with the callee's convention from the bytes: the callee
        pops its stack arguments (`stdcall=1`: `p->vt->f(p, x)` of a COM-style interface, Spore 011fd6f0) through a
        `__stdcall` pointer; `this` in ecx (`mov edx, [esi]; mov ecx, ebx; call edx`, a delegate / a member
        pointer: Spore 00dddb10, 00545220) through a pointer to member of a one-member class (single inheritance:
        4 bytes, the same call). A register target is read through the slot it was loaded from, else as the variable."""
        th, sc = L["notes"].get("thiscall") == "1", L["notes"].get("stdcall") == "1"
        if not th and not sc:
            return None
        if tgt.startswith("["):
            loc = self.mem(strip_reg(srcs[0]))
        elif tgt in self.loads:
            loc = self.mem(self.loads[tgt])
        elif re.match(r"^t\d+$", tgt):              # a pointer in a register that no load gave (GetProcAddress's
            loc = self.lvalue(srcs[0])              # result, Spore 0092b5f0): not the __cdecl call with `this` pushed
        else:
            return None
        rty = self.ctype_of(d[0]) if d else "void"
        if th:
            if len(srcs) < 2:
                return None
            argv, tys = self.by_value(L, srcs)
            tys = tys[1:]
            n = len(self.prelude)
            self.prelude.append("struct il2c_gm%d { %s m(%s); };\ntypedef %s (il2c_gm%d::*il2c_gp%d)(%s);\n" % (
                n, rty, ", ".join(tys), rty, n, n, ", ".join(tys)))
            e = "(((il2c_gm%d*)(%s))->*(*(il2c_gp%d*)&(%s)))(%s)" % (n, argv[0], n, loc, ", ".join(
                self.passed(t, a) for t, a in zip(tys, argv[1:])))
        else:
            argv, tys = self.by_value(L, srcs)
            e = "((%s (__stdcall*)(%s))(%s))(%s)" % (rty, ", ".join(tys) or "void", loc, ", ".join(
                self.passed(t, a) for t, a in zip(tys, argv)))
        return ("%s = (%s)%s;" % (self.lvalue(d[0]), rty, e)) if d else e + ";"

    def vcall_member(self, vp, a0):
        """`mov eax, [ecx+N]; mov edx, [eax+D]; add ecx, N; call edx`: the vtable read through the object's base
        before its `this` (base + N) is formed, `p->m.f()` for a member m at N (Spore 00c24430). The vtable load
        then reads `[this+0]`."""
        mb = re.match(r"^\[(t\d+|_this):1004\+(-?\d+)\]:1004$", self.loads[vp])
        if not mb or mb.group(2) == "0":
            return
        x, seen = self.argsrc.get(a0, a0), set()
        while x not in self.addk and x in self.copyof and x not in seen:
            seen.add(x)
            x = self.copyof[x]
        if self.addk.get(x) == (mb.group(1), mb.group(2)):
            self.loads[vp] = "[%s:1004+0]:1004" % x
            self.argsrc[a0] = x
            # the object as the expression `base + N` at the call (cl reads the vtable through the base before it
            # forms `this`; a named `this` computed before an intervening store would be a lea first, read through)
            b_ = "(int)(self)" if mb.group(1) == "_this" else mb.group(1)
            self.vc_this[a0] = (x, "(%s + (int)(%s))" % (b_, mb.group(2)))

    def vc_inline(self, r, srcs):
        """The virtual call r with its object written as vcall_member's expression."""
        if len(srcs) > 1:
            a0 = strip_reg(srcs[1]).rsplit(":", 1)[0]
            if a0 in self.vc_this:
                x, e = self.vc_this.pop(a0)
                r = re.sub(r"(\(il2c_vc\d+\*\)\()(\(int\)\(%s\)|%s)\)" % (x, x), lambda m: m.group(1) + e + ")", r,
                           count=1)
        return r

    def simd_call(self, name, d, srcs, L):
        """An intrinsic of mmintrin.h / xmmintrin.h / emmintrin.h (simd.py): each operand at the type its token has, a
        place in memory as a pointer to it, an immediate as itself."""
        fn = "_" + name
        self.sse2 = True
        if fn == "_mm_cvtsd_f64":
            self.simd_compat = True
        if fn in ("_mm_cvtss_sd", "_mm_cvtsd_ss"):
            self.simd_low = True
        ms = re.match(r"^_mm_s(ll|rl|ra)i_(?:epi|pi|si)(16|32|64)$", fn)
        if ms and int(srcs[1].split(":")[0]) >= int(ms.group(2)):       # (cl takes such a count modulo 32)
            v = self.ctype_of(srcs[0]) == "__m64"
            fn = fn.replace("i_", "_", 1)
            srcs = [srcs[0], "_mm_cvtsi32_%s(%s)" % ("si64" if v else "si128", srcs[1].split(":")[0])]
        place, pt = simd.PLACE.get(name[3:], (None, None))
        argv = []
        for n, a in enumerate(srcs):
            t = strip_reg(a)
            if a.startswith("_mm_"):
                argv.append(a)
            elif n == place:
                e = self.lvalue(t)
                m = re.match(r"^\*\([\w ]+\*\)(.*)$", e, re.S)
                argv.append("(%s*)%s" % (pt, m.group(1) if m else "&" + e))
            elif re.match(r"^-?\d+:1004$", t):
                argv.append(t.split(":")[0])
            elif self.ty(t) in simd.VEC:
                argv.append(self.rvalue(t, L))
            else:
                argv.append("(%s)(%s)" % (self.ctype_of(t), self.rvalue(t, L)))
        e = "%s(%s)" % (fn, ", ".join(argv))
        if not d:
            return e + ";"
        dt, n = self.ty(d[0]), strip_reg(d[0]).rsplit(":", 1)[0]
        if dt not in simd.VEC:
            return "%s = (%s)%s;" % (self.lvalue(d[0]), self.ctype_of(d[0]), e)
        return "%s = %s;" % (n, self.vec_as(e, CTYPE[dt], self.decl.setdefault(n, CTYPE[dt])))

    def call(self, L):
        d = [t for t in L["dsts"] if not re.match(r"^pas\d+", t)]
        srcs = [t for t in L["srcs"] if not re.match(r"^pas\d+", t)]
        tgt = strip_reg(srcs[0]).rsplit(":", 1)[0]
        if _GENERAL[0] and not self.lang_c and self._gva(tgt) is None and L["notes"].get("thiscall") == "1" and len(srcs) > 1 and (
                re.match(r"^t\d+$", tgt) or tgt.startswith("[")):
            # (the address the original calls, read when it reads it; `p->f()` would read the vtable at the call)
            argv, tys = self.by_value(L, srcs)
            n, rty, sig = len(self.prelude), self.ctype_of(d[0]) if d else "void", ", ".join(tys[1:])
            if not self.prelude_late or not any("il2c_pm(" in x for x in self.prelude_late):
                self.prelude_late.insert(0, "template<class T> __forceinline T il2c_pm(int p) { return *(T*)&p; }")
            self.prelude.append("struct il2c_gm%d { %s m(%s); };\ntypedef %s (il2c_gm%d::*il2c_gp%d)(%s);\n" % (n, rty, sig, rty, n, n, sig))
            e = "(((il2c_gm%d*)(%s))->*il2c_pm<il2c_gp%d>(%s))(%s)" % (n, argv[0], n, self.rvalue(srcs[0], L, "1004"), ", ".join(
                self.passed(t, a) for t, a in zip(tys[1:], argv[1:])))
            return ("%s = (%s)%s;" % (self.lvalue(d[0]), rty, e)) if d else e + ";"
        mmem = re.match(r"^\[(t\d+|_this):1004(?:\+(\d+))?\]$", tgt)
        if self.many is None:
            self.many = _targets(getattr(self, "raw", None) or ())
        for x in self.many:                                    # (loaded from more than one slot: the variable)
            self.loads.pop(x, None)
        if mmem and L["notes"].get("thiscall") == "1" and mmem.group(1) in self.loads and not self.lang_c:
            # `call [eax+D]` with eax = [this]: a virtual call in real IL's form once the load reads `+0`
            vp = mmem.group(1)
            mv = re.match(r"^\[([^+\]]+):1004\]:1004$", self.loads[vp])
            if mv:
                self.loads[vp] = "[%s:1004+0]:1004" % mv.group(1)
            if len(srcs) > 1:
                self.vcall_member(vp, strip_reg(srcs[1]).rsplit(":", 1)[0])
            base = re.match(r"^\[([^+\]]+):", self.loads[vp]).group(1)
            if len(srcs) > 1:
                a0 = strip_reg(srcs[1]).rsplit(":", 1)[0]
                x, seen = self.argsrc.get(a0, a0), set()
                while x in self.copyof and x not in seen and x != base:
                    seen.add(x)
                    x = self.copyof[x]
                if x == base or (self.od and self.canon(x) == self.canon(base)):
                    self.argsrc[a0] = base
            r = super().indirect(L, d, ["[%s:1004+%s]:1004" % (vp, mmem.group(2) or "0")] + srcs[1:])
            if "il2c_vc" in r:
                self.vcall_vp = vp, mmem.group(2) or "0"
                return self.vc_inline(r, srcs)
        if re.match(r"^t\d+$", tgt) and L["notes"].get("thiscall") == "1" and tgt in self.loads and \
                not self.lang_c:
            # `mov eax, [ecx]; mov edx, [eax+D]; call edx` with ecx = this: a virtual call. il2c writes one from
            # real IL's form (the callee `[vp+D]`, vp loaded from `[this+0]`); lift2il loads the slot into a register
            mm = re.match(r"^\[(t\d+|_this):1004(?:\+(\d+))?\]:1004$", self.loads[tgt])
            if mm and mm.group(1) in self.loads:
                vp, disp = mm.group(1), mm.group(2) or "0"
                mv = re.match(r"^\[([^+\]]+):1004\]:1004$", self.loads[vp])
                if mv:
                    self.loads[vp] = "[%s:1004+0]:1004" % mv.group(1)
                if len(srcs) > 1:
                    self.vcall_member(vp, strip_reg(srcs[1]).rsplit(":", 1)[0])
                base = re.match(r"^\[([^+\]]+):", self.loads[vp]).group(1)
                if len(srcs) > 1:                     # `this` passed through a register copy of the object
                    a0 = strip_reg(srcs[1]).rsplit(":", 1)[0]
                    x = self.argsrc.get(a0, a0)
                    seen = set()
                    while x in self.copyof and x not in seen and x != base:
                        seen.add(x)
                        x = self.copyof[x]
                    if x == base or (self.od and self.canon(x) == self.canon(base)):
                        self.argsrc[a0] = base
                r = super().indirect(L, d, ["[%s:1004+%s]:1004" % (vp, disp)] + srcs[1:])
                if "il2c_vc" in r:
                    self.vcall_vp = vp, disp
                    return self.vc_inline(r, srcs)
        g = self._gva(tgt)
        if g is not None and L["notes"].get("thiscall") == "1":
            # `mov ecx, X; call [g]`: a __thiscall through a global pointer. C++ has no __thiscall function pointer;
            # a pointer to member of a single-inheritance class is 4 bytes and calls the same way.
            if self.lang_c:
                raise Unsupported("thiscall through a global pointer in a C unit")
            self.gl.add(g)
            argv, tys = self.by_value(L, srcs)
            tys = tys[1:]
            rty = self.ctype_of(d[0]) if d else "void"
            n = len(self.prelude)
            self.prelude.append("struct il2c_gm%d { %s m(%s); };\ntypedef %s (il2c_gm%d::*il2c_gp%d)(%s);\n" % (
                n, rty, ", ".join(tys), rty, n, n, ", ".join(tys)))
            e = "(((il2c_gm%d*)(%s))->*(*(il2c_gp%d*)g_%08x))(%s)" % (n, argv[0], n, g, ", ".join(
                self.passed(t, a) for t, a in zip(tys, argv[1:])))
            return ("%s = (%s)%s;" % (self.lvalue(d[0]), rty, e)) if d else e + ";"
        mf = re.match(r"^\?__lift_(sqrt|abs|sin|cos|tan|atan2|exp|log|log10|asin|acos|atan|sinh|cosh|tanh|pow|"
                      r"fmod)@@YAXXZ$", tgt)
        if mf:                                   # x87 fsqrt / fabs / fsin / fcos / fpatan: intrinsics at /O2
            self.needs_math = True
            fn = {"abs": "fabs"}.get(mf.group(1), mf.group(1))
            vs = ", ".join("(double)(%s)" % self.rvalue(x, L) for x in srcs[1:])
            return "%s = (%s)%s(%s);" % (self.lvalue(d[0]), self.ctype_of(d[0]), fn, vs)
        if g is not None and L["notes"].get("stdcall") == "1":   # `call [import]`, the callee pops: __stdcall
            self.gl.add(g)
            argv, tys = self.by_value(L, srcs)
            rty = self.ctype_of(d[0]) if d else "void"
            e = "((%s (__stdcall*)(%s))(*(int*)g_%08x))(%s)" % (rty, ", ".join(tys), g, ", ".join(
                self.passed(t, a) for t, a in zip(tys, argv)))
            return ("%s = (%s)%s;" % (self.lvalue(d[0]), rty, e)) if d else e + ";"
        if g is not None:                    # `call [g]`: through a global function pointer (an import, a hook)
            self.gl.add(g)
            argv, tys = self.by_value(L, srcs)
            rty = self.ctype_of(d[0]) if d else "void"
            fast = L["notes"].get("fastcall") == "1"
            typed = fast or "float" in tys               # (`...` would pass a float as a double)
            e = "((%s (__%s*)(%s))(*(int*)g_%08x))(%s)" % (rty, "fastcall" if fast else "cdecl", ", ".join(tys) if typed
                                                           else "...", g, ", ".join(self.passed(t, a) if typed and not fast else a
                                                                                    for t, a in zip(tys, argv)))
            return ("%s = (%s)%s;" % (self.lvalue(d[0]), rty, e)) if d else e + ";"
        mv = re.match(r"^\?__lift_(mm_\w+)@@YAXXZ$", tgt)
        if mv:                                   # a vector instruction: its intrinsic (lift2il vec)
            self.vectors = True
            if any(self.ty(x) in (simd.I, simd.D, simd.M) or self.ty(x) == "e008" for x in d + srcs[1:]) or \
                    mv.group(1)[3:] in simd.PLACE and simd.PLACE[mv.group(1)[3:]][1] != "float" or mv.group(1) == "mm_empty":
                return self.simd_call(mv.group(1), d, srcs[1:], L)
            fn, argv = "_" + mv.group(1), []
            if fn in ("_mm_loadu_ps", "_mm_storeu_ps", "_mm_stream_ps"):
                a0 = self.lvalue(srcs[1])
                srcs = srcs[:1] + srcs[2:]
                argv.append("(float*)&%s" % a0 if not a0.startswith("*") else
                            "(float*)" + re.sub(r"^\*\(\w[\w ]*\*\)", "", a0))
            elif re.match(r"_mm_(load|store)[lh]_pi$", fn):
                n = 1 if "store" in fn else 2
                a0 = self.lvalue(srcs[n])
                pt = "(__m64*)&%s" % a0 if not a0.startswith("*") else "(__m64*)" + re.sub(r"^\*\(\w[\w ]*\*\)", "", a0)
                v = self.rvalue(srcs[3 - n], L)
                if n == 1:
                    return "%s(%s, %s);" % (fn, pt, v)
                return "%s = %s(%s, %s);" % (self.lvalue(d[0]), fn, v, pt)
            elif fn == "_mm_load_ss":
                fn = "_mm_set_ss"
            for a in srcs[1:]:
                e = self.rvalue(a, L)
                argv.append(e if self.ctype_of(a) in VTYPES else re.sub(r"^\(int\)(\d+)$", r"\1", e) if
                            fn == "_mm_shuffle_ps" else "(float)(%s)" % e)
            e = "%s(%s)" % (fn, ", ".join(argv))
            if not d:
                return e + ";"
            if self.ctype_of(d[0]) in VTYPES:
                n = strip_reg(d[0]).rsplit(":", 1)[0]
                return "%s = %s;" % (n, self.vec_as(e, self.ctype_of(d[0]), self.decl.setdefault(n, self.ctype_of(d[0]))))
            return "%s = (%s)%s;" % (self.lvalue(d[0]), self.ctype_of(d[0]), e)
        ms = re.match(r"^\?__lift_(Sse\w+|X87RoundToInt64)@@YAXXZ$", tgt)
        if ms:                                   # Spore's vetted inline-asm helpers (sse_helpers.h)
            self.sse_helpers = True
            argv = ", ".join("(float)(%s)" % self.rvalue(a, L) for a in srcs[1:])
            e = "%s(%s)" % (ms.group(1), argv)
            return ("%s = (%s)%s;" % (self.lvalue(d[0]), self.ctype_of(d[0]), e)) if d else e + ";"
        if tgt == "?__lift_strlen@@YAXXZ":       # lift2il's inlined strlen loop: the strlen intrinsic
            self.needs_string = True
            return "%s = (int)strlen((const char*)(%s));" % (self.lvalue(d[0]), self.rvalue(srcs[1], L))
        if tgt == "?__lift_wcslen@@YAXXZ":
            self.needs_string = True
            return "%s = (int)wcslen((const wchar_t*)(%s));" % (self.lvalue(d[0]), self.rvalue(srcs[1], L))
        if tgt == "?__lift_iabs@@YAXXZ":
            self.intrin.add("abs")
            return "%s = (int)abs((int)(%s));" % (self.lvalue(d[0]), self.rvalue(srcs[1], L))
        if tgt == "?__lift_bswap@@YAXXZ":
            self.intrin.add("_byteswap_ulong")
            return "%s = (int)_byteswap_ulong((unsigned long)(%s));" % (self.lvalue(d[0]), self.rvalue(srcs[1], L))
        if tgt == "?__lift_alloca@@YAXXZ":       # the stack probe called with a size: _alloca
            self.intrin.add("_alloca")
            return "%s = (int)_alloca((unsigned int)(%s));" % (self.lvalue(d[0]), self.rvalue(srcs[1], L))
        mh = re.match(r"^\?__lift_(\w+)@@YAXXZ$", tgt)
        if mh and mh.group(1) in sysins.CXX and mh.group(1) != "rdtsc":     # a system instruction: its intrinsic
            return self.system(mh.group(1), srcs[1:], d, L)
        if mh and mh.group(1) in HELPERS:        # an instruction C++ has no operator for: a helper of this unit
            hn = mh.group(1) + ("2" if mh.group(1) in ("bsf", "bsr") and len(srcs) == 3 else "")
            rty, ptys, body = HELPERS[hn]
            fn = "il2c_" + hn
            self.intrin.update(x for x in ("_BitScanForward", "_BitScanReverse") if x in body)
            if "_mm_" in body:
                self.vectors = True
            if "_sd(" in body or "_pd(" in body or "_sd32" in body or "sd_si32" in body:
                self.sse2 = True
            if not any((" %s(" % fn) in x for x in self.prelude_late):
                self.prelude_late.append("__forceinline %s %s(%s) { %s }" % (
                    rty, fn, ", ".join("%s %s" % (t, "abc"[n]) for n, t in enumerate(ptys)), body))
            e = "%s(%s)" % (fn, ", ".join("(%s)(%s)" % (t, self.rvalue(a, L)) for t, a in zip(ptys, srcs[1:])))
            return ("%s = (%s)%s;" % (self.lvalue(d[0]), self.ctype_of(d[0]), e)) if d else e + ";"
        if tgt == "?__lift_x87round@@YAXXZ":     # `fld; fistp dword`: round to nearest through inline asm
            if not any("il2c_x87round(" in x for x in self.prelude):
                self.prelude.append("__forceinline int il2c_x87round(float f) { int r; __asm { fld dword ptr [f] } "
                                    "__asm { fistp dword ptr [r] } return r; }\n")
            return "%s = (int)il2c_x87round((float)(%s));" % (self.lvalue(d[0]), self.rvalue(srcs[1], L))
        if tgt == "?__lift_cas@@YAXXZ":          # lock cmpxchg
            self.intrin.add("_InterlockedCompareExchange")
            return "%s = (int)_InterlockedCompareExchange((long volatile*)(%s), (long)(%s), (long)(%s));" % ((
                self.lvalue(d[0]),) + tuple(self.rvalue(a, L) for a in srcs[1:]))
        if tgt == "?__lift_cas64@@YAXXZ":        # lock cmpxchg8b, its zero flag the result
            cas = "_InterlockedCompareExchange64"
            if cl_major() >= 14:
                self.intrin.add(cas)
            else:                                # 13.10 has no such intrinsic
                cas = "il2c_casq"
                if not any(" il2c_casq(" in x for x in self.prelude_late):
                    self.prelude_late.append(self.system_helper("casq"))
            if not any("il2c_cas64(" in x for x in self.prelude_late):
                self.prelude_late.append(
                    "__forceinline int il2c_cas64(int p, int lo, int hi, int nlo, int nhi) { __int64 c = ((__int64)hi << 32)"
                    " | (unsigned int)lo; return " + cas + "((__int64 volatile*)p, ((__int64)nhi << 32) | "
                    "(unsigned int)nlo, c) == c; }")
            return "%s = il2c_cas64(%s);" % (self.lvalue(d[0]), ", ".join("(int)(%s)" % self.rvalue(a, L) for a in srcs[1:]))
        mz = re.match(r"^\?__lift_newsz(\d+)@@YAXXZ$", tgt)
        if mz:                                   # `new T[n]`'s size with its overflow check: the size an inline
            st = "il2c_ns%s" % mz.group(1)       # operator new[] is passed
            if self.lang_c:
                raise Unsupported("new T[n] in a C unit")
            if not any(("struct %s " % st) in x for x in self.prelude):
                self.prelude.append("struct %s { char d[%s]; static __forceinline void* operator new[](unsigned int n, "
                                    "int) { return (void*)n; } };\n" % (st, mz.group(1)))
            return "%s = (int)new (0) %s[(unsigned int)(%s)];" % (self.lvalue(d[0]), st, self.rvalue(srcs[1], L))
        if tgt == "?__lift_strcmp@@YAXXZ":       # lift2il's inlined strcmp loop: the strcmp intrinsic
            self.needs_string = True
            return "%s = (int)strcmp((const char*)(%s), (const char*)(%s));" % (
                self.lvalue(d[0]), self.rvalue(srcs[1], L), self.rvalue(srcs[2], L))
        if tgt == "?__lift_wcscmp@@YAXXZ":       # lift2il's inlined wcscmp loop (/Oi): the wcscmp intrinsic
            self.needs_string = True
            self.intrin_pragma = getattr(self, "intrin_pragma", set()) | {"wcscmp"}   # also without /Oi
            return "%s = (int)wcscmp((const wchar_t*)(%s), (const wchar_t*)(%s));" % (
                self.lvalue(d[0]), self.rvalue(srcs[1], L), self.rvalue(srcs[2], L))
        if tgt == "?__lift_memcpy@@YAXXZ":       # lift2il's block copy (rep movsd): the memcpy intrinsic
            argv = [self.rvalue(a, L) for a in srcs[1:]]
            self.needs_string = True
            return "memcpy((void*)(%s), (const void*)(%s), (unsigned int)(%s));" % tuple(argv)
        mr = re.match(r"^\?__lift_movs([bd])@@YAXXZ$", tgt)
        if mr:                                   # a copy onto itself, further up: the string instruction repeats a pattern
            ty = "unsigned char" if mr.group(1) == "b" else "unsigned long"
            e = [self.rvalue(a, L) for a in srcs[1:]]
            if cl_major() < 14:
                return "{ %s* il2c_p = (%s*)(%s); %s* il2c_q = (%s*)(%s); for (unsigned int il2c_n = (unsigned int)(%s); " \
                       "il2c_n; --il2c_n) *il2c_p++ = *il2c_q++; }" % (ty, ty, e[0], ty, ty, e[1], e[2])
            self.intrin.add("__movs" + mr.group(1))
            return "__movs%s((%s*)(%s), (%s const*)(%s), (unsigned int)(%s));" % (mr.group(1), ty, e[0], ty, e[1], e[2])
        mr = re.match(r"^\?__lift_rot([lr])@@YAXXZ$", tgt)
        if mr:                                   # lift2il's rol / ror by a constant: the rotate intrinsics
            fn = "_rot" + mr.group(1)
            self.intrin.add(fn)
            x, n = [self.rvalue(a, L) for a in srcs[1:3]]
            e = "%s((unsigned int)(%s), (int)(%s))" % (fn, x, n)
            return ("%s = (%s)%s;" % (self.lvalue(d[0]), self.ctype_of(d[0]), e)) if d else e + ";"
        if tgt == "?__lift_rdtsc@@YAXXZ" and cl_major() < 14:
            return self.system("rdtsc", [], d, L)
        mi = re.match(r"^\?__lift_(xadd|xchg|rdtsc|inc|dec)@@YAXXZ$", tgt)
        if mi:                                   # lift2il's lock xadd / xchg / rdtsc: the compiler intrinsics
            argv = [self.rvalue(a, L) for a in srcs[1:]]
            fn = {"xadd": "_InterlockedExchangeAdd", "xchg": "_InterlockedExchange", "rdtsc": "__rdtsc",
                  "inc": "_InterlockedIncrement", "dec": "_InterlockedDecrement"}[mi.group(1)]
            self.intrin.add(fn)
            e = "%s(%s)" % (fn, "(long volatile*)(%s), (long)(%s)" % tuple(argv) if len(argv) == 2 else
                            "(long volatile*)(%s)" % argv[0] if argv else "")
            return ("%s = (%s)%s;" % (self.lvalue(d[0]), self.ctype_of(d[0]), e)) if d else e + ";"
        mfl = re.match(r"^\?__lift_fill(16|32)@@YAXXZ$", tgt)
        if mfl:                                  # a variable-count rep stos: the fill loop cl turns back into it
            ty = "short" if mfl.group(1) == "16" else "int"
            p, v, n = [self.rvalue(a, L) for a in srcs[1:]]
            return "{ %s* il2c_p = (%s*)(%s); for (unsigned int il2c_n = (unsigned int)(%s); il2c_n; --il2c_n, " \
                   "++il2c_p) *il2c_p = (%s)(%s); }" % (ty, ty, p, n, ty, v)
        if tgt == "?__lift_memset@@YAXXZ":       # rep stos: the memset intrinsic
            argv = [self.rvalue(a, L) for a in srcs[1:]]
            self.needs_string = True
            return "memset((void*)(%s), (int)(%s), (unsigned int)(%s));" % tuple(argv)
        m = re.match(r"^\?FUN_([0-9a-f]{8})@@YAXXZ$", tgt)
        if not m and re.match(r"^_[al]\d+$", tgt) and os.environ.get("L2C_CALLARG", "1") == "1":
            # `call [esp+0x18]`: through a function pointer in an argument or a local
            argv, tys = self.by_value(L, srcs)
            rty = self.ctype_of(d[0]) if d else "void"
            fv = self.rvalue(srcs[0], L, "1004")
            if L["notes"].get("thiscall") == "1" and not self.lang_c and argv:
                n = len(self.prelude)
                sig = ", ".join(tys[1:])
                self.prelude.append("struct il2c_gm%d { %s m(%s); };\ntypedef %s (il2c_gm%d::*il2c_gp%d)(%s);\n" % (
                    n, rty, sig, rty, n, n, sig))
                e = "(((il2c_gm%d*)(%s))->*(*(il2c_gp%d*)&%s))(%s)" % (n, argv[0], n, self.name_of(tgt), ", ".join(
                    self.passed(t, a) for t, a in zip(tys[1:], argv[1:])))
                if tgt.startswith("_l"):
                    self.decl.setdefault(self.name_of(tgt), "int")
            else:
                e = "((%s (%s*)(%s))(%s))(%s)" % (rty, "__fastcall" if L["notes"].get("fastcall") == "1" else
                                                         "__stdcall" if L["notes"].get("stdcall") == "1" else "__cdecl",
                                                 ", ".join(tys) or "void", fv, ", ".join(
                                                     self.passed(t, a) for t, a in zip(tys, argv)))
            return ("%s = (%s)%s;" % (self.lvalue(d[0]), rty, e)) if d else e + ";"
        if not m and not self.lang_c and self._gva(tgt) is None and (
                re.match(r"^t\d+$", tgt) or tgt.startswith("[")):
            r_ = self.indirect_conv(L, d, srcs, tgt)
            if r_ is not None:
                return r_
        if not m:
            return super().call(L)
        va = int(m.group(1), 16)
        if L["notes"].get("noreturn") == "1" and L["notes"].get("stdcall") == "1" and not d and not self.lang_c \
                and len(srcs) == 3 and all(self.rvalue(a, L).strip("()").replace("int", "").strip("() ") == "0"
                                           for a in srcs[1:]):
            return "throw;"                      # `push 0; push 0; call _CxxThrowException`: a rethrow
        argv = [self.rvalue(a, L) for a in srcs[1:]]
        # parameter types from the argument tokens: a float stays a float (an `unsigned int` parameter would convert
        # it, a `...` one would promote it to double)
        tys = [self.arg_ctype(a) for a in srcs[1:]]
        for key, n in L["notes"].items():        # a by-value class: FUN_<ctor> with that copy constructor
            mb = re.match(r"^bc(\d+)$", key)
            if mb and int(mb.group(1)) < len(argv):
                q = int(mb.group(1))
                nb, cv = n.split(".")
                st = "FUN_%08x" % int(cv, 16)
                if self.lang_c:
                    raise Unsupported("a by-value class argument in a C unit")
                if not any(("struct %s " % st) in x for x in self.prelude):
                    self.prelude.append("struct %s { int d[%d]; %s(const %s&); };\n" % (st, int(nb) // 4, st, st))
                tys[q] = st
                argv[q] = "*(%s*)(%s)" % (st, argv[q])
        for key, n in L["notes"].items():        # a by-value class whose copy constructor is inline around C's
            mb = re.match(r"^bw(\d+)$", key)
            if mb and int(mb.group(1)) < len(argv):
                q = int(mb.group(1))
                nb, cv = n.split(".")
                st, w = "FUN_%08x" % int(cv, 16), "il2c_bw_%08x" % int(cv, 16)
                if self.lang_c:
                    raise Unsupported("a by-value class argument in a C unit")
                if not any(("struct %s " % w) in x for x in self.prelude):
                    if not any(("struct %s " % st) in x for x in self.prelude):
                        self.prelude.append("struct %s { int d[%d]; %s(const %s&); };\n" % (st, int(nb) // 4, st, st))
                    self.prelude.append("struct %s { %s b; __forceinline %s(const %s& o) : b(o.b) {} };\n" % (
                        w, st, w, w))
                tys[q] = w
                argv[q] = "*(%s*)(%s)" % (w, argv[q])
        for key, n in L["notes"].items():        # lift2il's struct returned into this argument's slot (sret)
            mb = re.match(r"^bs(\d+)$", key)
            if mb and int(mb.group(1)) < len(argv):
                q = int(mb.group(1))
                v_ = re.search(r"\bt\d+\b", argv[q])
                ex_ = getattr(self, "sret_expr", {}).pop(v_.group(0), None) if v_ else None
                if ex_ is None:
                    raise Unsupported("a returned struct argument without its call")
                tys[q] = "il2c_sr%d" % int(n)
                self._sret_ph = getattr(self, "_sret_ph", {})
                ph_ = "@@SRET%d@@" % len(self._sret_ph)
                self._sret_ph[ph_] = (tys[q], ex_)
                argv[q] = ph_                    # put back below, without the cast the argument gets
        argv, tys = self.bi_collapse(L, argv, tys)
        c = self.calls.setdefault(va, {"sigs": set(), "this_sigs": set(), "ret": False})
        if L["notes"].get("noreturn") == "1":
            c["noreturn"] = True
        if L["notes"].get("thiscall") == "1":
            if not argv:
                raise Unsupported("thiscall without this")
            this, rest = argv[0], argv[1:]
            if self.lang_c:                      # C has no members: a static callee with an argument in ecx
                if os.environ.get("L2C_CFAST", "0") != "1" or rest:
                    raise Unsupported("thiscall in a C unit")
                c["fast"] = True
                c["sigs"].add(("unsigned int",))
                e = "FUN_%08x((unsigned int)(%s))" % (va, this)
            else:
                c["this_sigs"].add(tuple(tys[1:]))
                e = "((C_%08x*)(%s))->FUN_%08x(%s)" % (va, this, va, ", ".join(
                    "(%s)(%s)" % (t, a) for t, a in zip(tys[1:], rest)))
        else:
            if L["notes"].get("stdcall") == "1":
                c["std"] = True
            fast_ = L["notes"].get("fastcall") == "1"   # its first two arguments in ecx and edx
            c.setdefault("fast_sigs", set()).update([tuple(tys)] * fast_)
            c["sigs"].update([tuple(tys)] * (not fast_))
            e = "FUN_%08x(%s)" % (va, ", ".join("(%s)(%s)" % (t, a) for t, a in zip(tys, argv)))
            if va == getattr(self, "self_va", None) and (fast_ or len(argv) != len(self.params)):
                # a recursive call with another argument count than the definition reads (or whose first parameter it
                # writes char* self): through a cast (cl still calls it directly)
                e = "((%s (__%s*)(%s))&FUN_%08x)(%s)" % (CTYPE.get(self.ty(d[0]), "int") if d else "void",
                                                         "fastcall" if fast_ else "cdecl", ", ".join(tys), va, ", ".join(
                    "(%s)(%s)" % (t, a) for t, a in zip(tys, argv)))
        for st in set(t for t in tys if t.startswith(("il2c_bv", "FUN_", "il2c_bw_"))):
            e = e.replace("(%s)(*(%s*)(" % (st, st), "(*(%s*)(" % st)   # the object itself, no functional cast
        for st in set(t for t in tys if t.startswith("il2c_bi_")):
            e = e.replace("(%s)(%s(" % (st, st), "(%s(" % st)
        for ph_, (st_, ex_) in list(getattr(self, "_sret_ph", {}).items()):
            if ph_ in e:                         # the returned struct itself, no cast (C-style or functional)
                e = e.replace("(%s)(%s)" % (st_, ph_), ph_).replace("%s(%s)" % (st_, ph_), ph_).replace(ph_, ex_)
                del self._sret_ph[ph_]
        for st in set(t for t in tys if t.startswith("il2c_sr")):
            e = e.replace("(%s)(FUN_" % st, "(FUN_")           # the returned struct itself, no functional cast
        if L["notes"].get("sret"):
            # a call returning a struct by value (its hidden pointer the outgoing slot of the argument it becomes):
            # the expression waits for that call (`g(f(x))`: cl builds the result in g's argument area)
            n_ = int(L["notes"]["sret"])
            st = "il2c_sr%d" % n_
            if not any(("struct %s " % st) in x for x in self.prelude):
                # a copy constructor (not called): cl builds a non-POD result in place, in the argument's slot,
                # where a POD one is returned into a temporary and copied (rep movsd)
                self.prelude.append("struct %s { int d[%d]; %s(const %s&); };\n" % (st, n_ // 4, st, st))
            c["ret"] = True
            c["fret"] = st
            if not hasattr(self, "sret_expr"):
                self.sret_expr = {}
            self.sret_expr[strip_reg(d[0]).rsplit(":", 1)[0]] = e
            return None
        if d:
            rt = CTYPE.get(self.ty(d[0]), "int")
            c["ret"] = True
            c.setdefault("rts", set()).add(rt)
            if rt in ("float", "double"):        # an x87 result (lift2il saw st0 read after the call)
                c["fret"] = rt
            elif rt == "__int64" and os.environ.get("L2C_I64RET", "1") == "1" and c.get("fret") in (None, rt):
                c["fret"] = rt                   # edx:eax read as one __int64: the callee returns one (no cdq)
            return "%s = (%s)%s;" % (self.lvalue(d[0]), rt, e)
        return e + ";"


def alias_this(il):
    """EH units: a temporary that only copies `_this` (`mov esi, ecx`) is `_this` itself, so the constructor /
    destructor body reads `self` and a subobject's address is visibly `self + K`."""
    defs = collections.Counter()
    for l in il:
        if l.startswith("I ") and "|" in l:
            for d in l.split("|", 1)[1].split("<-")[0].split():
                defs[d.split(":")[0]] += 1
    al = set()
    for l in il:
        m = re.match(r"^I \S+ OPASSIGN \S+ \S+ \| (t\d+):1004 <- _this:1004\s*$", l)
        if m and defs[m.group(1)] == 1:
            al.add(m.group(1))
    out = []
    for l in il:
        m = re.match(r"^I \S+ OPASSIGN \S+ \S+ \| (t\d+):1004 <- _this:1004\s*$", l)
        if m and m.group(1) in al:
            continue
        out.append(re.sub(r"\b(t\d+):", lambda mm: "_this:" if mm.group(1) in al else mm.group(0), l))
    return out, al


def sub_switch(il, lf):
    """`sub eax, K1; je L1; sub eax, K2; je L2; ...` (each difference read only by its test and the next sub) is cl's
    lowering of a switch with a few sparse cases [M: probe, 15.00: `switch (x) { case K: .. case K + 8: .. }` gives
    `sub eax, K; je; sub eax, 8; je`, the if-chain `x == K .. x == K + 8` gives `cmp eax, K; jne` and the differences
    spelled out give `sub eax, K; jne; add eax, -8`] (Spore 00ea2670, 00a52840, 008aec30): a switch on the first
    sub's operand, case K1, K1+K2, ...; a last `jne D` makes D the default and the fall-through that case."""
    out = list(il)
    occ = collections.Counter()                     # reads (a register web's other definitions do not count:
    for l in out:                                   # Spore 00a52840's eax web, defined again by a later call)
        if l.startswith("I ") and "|" in l:
            occ.update(re.findall(r"\b(t\d+):", l.split("|", 1)[1].split("<-", 1)[-1]))
    refs = collections.Counter(re.findall(r"s0=(L[0-9a-f]+)", "\n".join(out)))
    ks = collections.defaultdict(set)               # `mov ecx, 1; .. sub eax, ecx`: the constant in a register (00854d40)
    for l in out if os.environ.get("L2C_SUBREG", "1") == "1" else ():
        if l.startswith("I ") and "|" in l:
            mk = re.match(r"^I \S+ OPASSIGN \S+ \S+ \| (t\d+):1004 <- (-?\d+):1004\s*$", l)
            for d in re.findall(r"\b(t\d+):", l.split("|", 1)[1].split("<-")[0]):
                ks[d].add(mk.group(2) if mk and mk.group(1) == d else None)

    def lit(l):
        m_ = re.match(r"^(I \S+ sub .*:1004 )(t\d+)(:1004\s*)$", l)
        v = m_ and len(ks.get(m_.group(2), ())) == 1 and next(iter(ks[m_.group(2)]))
        return m_.group(1) + v + m_.group(3) if v else l
    n = 0
    while n < len(out):
        m = re.match(r"^I ([0-9a-f]+) sub \S+ \S+ \| (t\d+):1004 <- (t\d+|_[a-z]\w*|_this):1004 (-?\d+):1004\s*$", lit(out[n]))
        if not m:
            n += 1
            continue
        x, cur, cum = m.group(3), m.group(2), int(m.group(4))
        chain, keep, q, end, uses = [], [], n, None, collections.Counter()
        cases = []
        while True:
            j = q + 1
            mid = []
            while j < len(out) and out[j].startswith("I ") and not re.search(r"\b%s:" % cur, out[j]) and \
                    " OPBRANCH " not in out[j] and " OPCALL " not in out[j]:
                mid.append(j)
                j += 1
            if j + 1 >= len(out):
                break
            mc = re.match(r"^I \S+ OPCMP \S+ \S+ \| (t\d+):9000 <- %s:1004 0:1004\s*$" % cur, out[j])
            mb = re.match(r"^I \S+ OPBRANCH \S+ \S+ \|\s+<- s0:0 (t\d+):9000 -> ; cc=(e|ne) s0=(L[0-9a-f]+)\s*$",
                          out[j + 1])
            if not mc or not mb or mb.group(1) != mc.group(1):
                break
            uses[cur] += 1
            keep += mid
            chain += [q, j, j + 1]
            lab = out[j + 2] if j + 2 < len(out) and out[j + 2].startswith("L ") else None
            if mb.group(2) == "ne":
                if lab is None:
                    break
                cases.append(((cum + 2 ** 31) % 2 ** 32 - 2 ** 31, "L" + lab.split()[1]))
                end = (j + 2, mb.group(3))
                break
            cases.append(((cum + 2 ** 31) % 2 ** 32 - 2 ** 31, mb.group(3)))
            if lab is None:
                break
            nx = re.match(r"^I \S+ sub \S+ \S+ \| (t\d+):1004 <- %s:1004 (-?\d+):1004\s*$" % cur, lit(out[j + 3])) \
                if j + 3 < len(out) else None
            if not nx or refs["L" + lab.split()[1]]:
                end = (j + 2, "L" + lab.split()[1])
                break
            chain.append(j + 2)
            uses[cur] += 1                              # read by the next sub
            cur, cum, q = nx.group(1), cum + int(nx.group(2)), j + 3
        last0 = None
        if end is not None and mb and mb.group(2) == "ne" and mb.group(3) == end[1] and occ[cur] > 1:
            last0 = cur                                 # read on in the last case, where it is 0 (`push eax` for `push 0`)
        if end is None or len(cases) < 2 or x in uses or not _sub_chain_dead(lf, [out[k] for k in chain], bool(last0)):
            n += 1
            continue
        a0 = m.group(1)
        sw = "I %s OPSWITCH 0 0 | <- %s:1004 ; sw=%s def=%s" % (
            a0, x, ",".join("%d:%s" % (v, t) for v, t in cases), end[1])
        new = [out[k] for k in keep] + [sw]
        lo, hi = n, end[0]
        if last0 and hi < len(out) and out[hi].startswith("L "):
            out.insert(hi + 1, "I %s OPASSIGN 0 0 | %s:1004 <- 0:1004" % (a0, last0))
        out[lo:hi] = new
        n = lo + len(new)
    return out


def _sub_chain_dead(lf, lines, last_read=False):
    """Each sub of the chain is read by the next sub alone (its test reads the flags): the lifter's reaching
    definitions, since a register web's name also covers later, unrelated definitions."""
    idx = {i.address: k for k, i in enumerate(lf.ins)}
    subs = [idx.get(int(l.split()[1], 16)) for l in lines if " sub " in l]
    if None in subs:
        return False
    for n, ks in enumerate(subs):
        i = lf.ins[ks]
        if i.mnemonic not in ("sub", "dec") or not i.operands or i.operands[0].type != 1:
            return False
        r = lift2il.full(lf.md.reg_name(i.operands[0].reg))
        uses = {ku for (ku, rr), ds in lf.reach_defs.items() if rr == r and any(d[0] == ks for d in ds) and
                not (lf.ins[ku].mnemonic == "ret" and (not lf.fn_value or (
                    lf.value_rets and lf.byte_rets == lf.value_rets)))}   # (a void function's ret reads no eax, a
        #                                                                       bool function's only the al it wrote)
        def partial(ku):                            # `xor al, al` / `mov al, 1` / `setcc al`: a byte write, not a read
            j = lf.ins[ku]
            o = j.op_str.split(", ")
            return j.operands and j.operands[0].type == 1 and j.operands[0].size < 4 and \
                lift2il.full(o[0]) == r and (j.mnemonic.startswith("set") or (j.mnemonic == "mov" and r not in
                                             lift2il.full(o[-1])) or (j.mnemonic in ("xor", "sub") and o[0] == o[-1]))
        uses = {ku for ku in uses if not partial(ku)}
        if last_read and n + 1 == len(subs):
            continue
        if not uses <= ({subs[n + 1]} if n + 1 < len(subs) else set()):
            return False
    return True


_NESTED_V = set()                                  # the results of virtual calls nest_calls found nested but could not move


_ACALL = re.compile(r"\bFUN_\w+\(|->s\d+\(|->\*\(|->f\(|\*\)\([^()]*\)\)\(")


def vtable_first(body):
    """The virtual calls vt_first marked. `p->f(q->g())` loads p's vtable, calls g, then f; as two statements it is
    loaded after g, which may have changed it. The calls between are written into the arguments, right to left as cl
    evaluates them; where that cannot be, the call goes through the pointer loaded before them."""
    lines = body.split("\n")
    for n, l in enumerate(lines):
        m = re.search(r";/\*vtfirst (\d+) (\d+) (\w+) (-?\d+) (\w+)\|([^*]*(?:\*(?!/)[^*]*)*)\*/", l)
        if not m:
            continue
        cnt, k, vp, off = int(m.group(1)), m.group(2), m.group(3), m.group(4)
        l = lines[n] = l[:m.start() + 1] + l[m.end():]
        use = lambda v, ls: sum(len(re.findall(r"\b%s\b" % v, x)) for x in ls if x is not None and not DECL.match(x))
        new, gone, q, last, inner = l, [], n, None, set()       # inner: what an inlined virtual call reads
        ok = True
        while cnt > 0 and ok:
            q -= 1
            if q < 0:
                ok = False
                break
            x = lines[q]
            if x is None:
                continue
            a = re.match(r"^(\s*)(t\d+) = (.*?);(?:/\*nested\*/)?$", x)
            if not a or a.group(1) != l[:len(l) - len(l.lstrip())]:
                ok = False
                break
            t, e = a.group(2), a.group(3)
            calls = len(_ACALL.findall(e))
            if not calls and not use(t, lines[:q] + lines[q + 1:] + [new]):
                continue                                        # (the slot's own load: nobody reads it in this form)
            # the value is read once, in the call's arguments
            at = [y.start() for y in re.finditer(r"\b%s\b" % t, new)]
            head = re.search(r"->s\d+\(", new[len(new) - len(new.lstrip()):])
            head = head and head.end() + len(new) - len(new.lstrip())
            once = head and len(at) == 1 and at[0] >= head and use(t, lines[:q] + lines[q + 1:n] + lines[n + 1:]) == sum(
                len(re.findall(r"\b%s\b" % t, lines[g])) for g in gone) and use(t, [x]) == 1
            if calls:
                # (an argument further left than the one before it: evaluated earlier; an argument beside it that
                # reads memory would now be read on the other side of the call)
                # (nor one inside a virtual call unmarked itself: its table is read after this call)
                if not once or t in inner or last is not None and at[0] < last or calls > cnt or re.search(
                        r"\*\(", re.sub(r"\((?:unsigned )?\w+\*\)", "", new[head:]) if not gone else ""):
                    ok = False
                    break
                cnt -= calls
                last = at[0]
                if "->s" in e or "->*" in e:
                    inner |= set(re.findall(r"\bt\d+\b", e))
            elif t != vp and (re.search(r"\*\((?:unsigned )?\w+\*\)", e) or any(
                    re.search(r"&\(?%s\b" % v, body) for v in re.findall(r"\b(?:v_l|a)\d+\b", re.sub(r"&\(?v_l\d+", "", e)))):
                ok = False                                      # (a load after the call: it must stay after it)
                break
            elif not once:
                continue
            new = new[:at[0]] + e + new[at[0] + len(t):]
            gone.append(q)
        if ok and not any(re.search(r"\b%s\b" % re.match(r"^\s*(t\d+)", lines[g]).group(1), new) for g in gone):
            for g in gone:
                lines[g] = None
            lines[n] = new
            continue
        a = re.match(r"^(.*?)\(\(il2c_vc\d+\*\)\((.*?)\)\)->s\d+\((.*)$", l)
        if a and a.group(2).count("(") == a.group(2).count(")"):
            lines[n] = "%s(((il2c_gm%s*)(%s))->*(*(il2c_gp%s*)&(*(int*)((char*)(%s) + %s))))(%s" % (
                a.group(1), k, a.group(2), k, vp, off, a.group(3))
    return "\n".join(l for l in lines if l is not None)


def nest_calls(body):
    """lift2il's `nested=1` calls (a cleanup that pops only the call's own arguments while an outer call's pushes wait
    above them): `t = f(..);` right before the call that passes t once, and t read nowhere else, is `g(f(..), x)`, so
    cl pushes x before calling f as retail does (Spore 010527f0). The marker goes in any case."""
    lines = vtable_first(body).split("\n")
    for n, l in enumerate(lines):
        if l is None:
            continue
        m = re.match(r"^(\s*)(t\d+) = \(((?:unsigned )?int|float|double)\)(.*);/\*nested\*/$", l)
        if not m:
            lines[n] = l.replace("/*nested*/", "")
            continue
        t, e, ty = m.group(2), m.group(4), m.group(3)

        def uses_of(v):
            return [q for q, l2 in enumerate(lines) if l2 is not None and re.search(r"\b%s\b" % v, l2) and
                    not re.match(r"^\s*(?:int|unsigned int) %s;$" % v, l2)]
        copied = []
        nx, pure = n + 1, []                        # the outer callee's own load may come between (`mov ecx,
        while nx < len(lines) and lines[nx] is not None:   # [esi+4]` after the inner call): it goes into the
            mp = re.match(r"^\s*(t\d+) = (\(int\)\(\*\(int\*\)\(\(char\*\)\((?:t\d+|\(int\)\(self\))\)"
                          r"(?: \+ \d+)?\)\));$", lines[nx])   # call too
            if not mp and os.environ.get("L2C_NESTOBJ", "1") == "1":
                mp = re.match(r"^\s*(t\d+) = (\(int\)\((?:t\d+|v_l\d+|a\d+|\(int\)\(self\))\));$", lines[nx])
                if mp and mp.group(2) == "(int)(%s)" % t:
                    # the result's own copy (`mov ecx, eax`): the copy is what the call passes
                    if uses_of(t) == [n, nx] and os.environ.get("L2C_NESTCOPY", "1") == "1" and not copied:
                        copied.append((t, nx))
                        t = mp.group(1)
                        nx += 1
                        continue
                    mp = None
            if not mp:
                break
            pure.append((nx, mp.group(1), mp.group(2)))
            nx += 1
        ok = nx < len(lines) and uses_of(t) == ([copied[0][1], nx] if copied else [n, nx]) and len(re.findall(r"\b%s\b" % t, lines[nx])) == 1 and \
            re.search(r"\((?:unsigned int|int|float|double)\)\(%s\)|\w\*\)\(%s\)\)->" % (t, t), lines[nx]) and \
            (re.search(r"\b(?:FUN_[0-9a-f]{8}|s\d+)\(", lines[nx]) or
             re.search(r"\((?:unsigned )?int\)\(%s\)" % t, lines[nx])) and \
            all(uses_of(v) == [q, nx] and len(re.findall(r"\b%s\b" % v, lines[nx])) == 1 for q, v, _e in pure)
        if ok and n > 0 and lines[n - 1] is not None:   # the inner callee's own load right before it, too
            mp = re.match(r"^\s*(t\d+) = (\(int\)\(\*\(int\*\)\(\(char\*\)\((?:t\d+|\(int\)\(self\))\)"
                          r"(?: \+ \d+)?\)\));$", lines[n - 1])
            if mp and uses_of(mp.group(1)) == [n - 1, n] and len(re.findall(r"\b%s\b" % mp.group(1), e)) == 1:
                e = re.sub(r"\b%s\b" % mp.group(1), lambda _m: mp.group(2), e)
                lines[n - 1] = None
        if ok:
            for q, v, pe in pure:
                lines[nx] = re.sub(r"\b%s\b" % v, lambda _m: pe, lines[nx])
                lines[q] = None
            lines[nx] = re.sub(r"\b%s\b" % t, lambda _m: "(%s)%s" % ("int" if "int" in ty else ty, e), lines[nx])
            lines[n] = None
            if copied:
                lines[copied[0][1]] = None
        else:
            lines[n] = l.replace("/*nested*/", "")
            if re.search(r"\(\(il2c_vc\d+\*\)\([^;]*\)\)->s\d+\(\)$", m.group(4)):
                _NESTED_V.add(m.group(2))          # (nest_getters may: a getter's call is in the way)
    return "\n".join(l for l in lines if l is not None)


def param_args(body):
    """A parameter copied to a temporary that is only ever passed as a stack argument (`t = a4; f(t, &x); g(t)`)
    passes the parameter itself: c2's stack packing gives a dead cdecl parameter's home to a local only when the
    parameter is read by something other than a call argument (frame.md rule 9, MdmFlagUnsafeForStackPackParams),
    and the copy is such a read, so cl put an address-taken local in the home where retail has its own slot
    (Spore 00f39130: `sub esp, 0xc` for retail's 0x10)."""
    if not re.search(r"&v_l\w", body):
        return body                                  # (no address-taken local: the home decides nothing, and a
        #                                              copy loaded early is what retail has: Spore 00804f80)
    for m in re.finditer(r"(?m)^    (t\d+) = \(int\)\(\(int\)\((a\d+)\)\);$", body):
        t, a = m.groups()
        if re.search(r"(?m)^\s*%s = |&%s\b|\b%s\b\s*(\+\+|--|[-+*/&|^]?=[^=])" % (a, a, a), body) or \
                len(re.findall(r"(?m)^\s*%s = " % t, body)) != 1 or not re.search(r"(?m)^    int %s;$" % t, body):
            continue
        uses = [l for l in body.split("\n") if re.search(r"\b%s\b" % t, l) and not re.match(r"^\s*(int )?%s( = |;)" % t, l)]
        if not uses or not all(re.search(r"(FUN_[0-9a-f]{8}|->s\d+)\(", l) and
                               len(re.findall(r"\b%s\b" % t, l)) ==
                               len(re.findall(r"[(,] ?\((?:unsigned )?int\)\(%s\)" % t, l)) and
                               not re.search(r"\(\((?:C_[0-9a-f]{8}|il2c_vc\d+)\*\)\(%s\)\)" % t, l) for l in uses):
            continue
        body = body.replace(m.group(0) + "\n", "", 1)
        body = re.sub(r"\b%s\b" % t, a, body)
        body = re.sub(r"(?m)^    int %s;\n" % a, "", body)
    return body


def dup_calls(il, lf):
    """An argument two arms push for one call (lift2il.phi_pushes: `push a; jmp L; K: push b; L: ..; call f`): the
    source calls f in both arms and cl merged the tails (a `?:` argument is a register, pushed once: Spore 00645260).
    The code from L through the call is copied into the arm that jumps there."""
    out = list(il)
    for cell in {id(c): c for c in getattr(lf, "phi", {}).values()}.values():
        if cell[0] is None:
            continue
        t = cell[0].rsplit(":", 1)[0]
        for n in [q for q, l in enumerate(out) if re.match(r"^I \S+ OPASSIGN .*\| %s:\w+ <- " % t, l)]:
            # (one copy per pass: the indices move)
            n = next((q for q, l in enumerate(out) if re.match(r"^I \S+ OPASSIGN .*\| %s:\w+ <- " % t, l) and
                      q + 1 < len(out) and " OPGOTO " in out[q + 1]), None)
            if n is None:
                break
            lab = re.search(r"\bs0=L([0-9a-f]+)", out[n + 1])
            at = lab and next((q for q, l in enumerate(out) if l == "L " + lab.group(1)), None)
            if at is None or at < n:
                break
            e = at + 1
            while e < len(out) and out[e].startswith("I ") and not re.search(r" (OPCALL|OPBRANCH|OPGOTO|OPRET|OPSWITCH) ",
                                                                             out[e]):
                e += 1
            if e >= len(out) or " OPCALL " not in out[e] or not any(re.search(r"\b%s:" % t, x) for x in out[at + 1:e + 1]):
                break
            new = "%s%d" % (lab.group(1), 1)
            while "L " + new in out:
                new += "1"
            body = out[at + 1:e + 1]
            # each copy its own argument temporary
            ta = lf.temp().rsplit(":", 1)[0]
            head = re.sub(r"\b%s:" % t, ta + ":", out[n])
            copy = [re.sub(r"\b%s:" % t, ta + ":", x) for x in body]
            out = out[:n] + [head] + copy + [out[n + 1].replace("s0=L" + lab.group(1), "s0=L" + new)] + \
                out[n + 2:e + 1] + ["L " + new] + out[e + 1:]
    return out


def calls_since(il, t, arg):
    """is there a call on a way from where t is loaded to the call that gets the argument temporary arg?"""
    at = next((k for k, l in enumerate(il) if " OPCALL " in l and re.search(r"\b%s\b" % arg, l)), None)
    if at is None:
        return True
    todo, seen = [at - 1], set()
    while todo:
        k = todo.pop()
        while k >= 0 and k not in seen:
            seen.add(k)
            l = il[k]
            if l.startswith("L "):
                todo += [j for j, x in enumerate(il) if re.search(r"\bL%s\b" % l.split()[1], x)]
                if k and re.search(r" OP(?:GOTO|RET|SWITCH) ", il[k - 1]):
                    break
            elif " OPCALL " in l:
                return True
            elif re.search(r"\| %s:\w+ <-" % t, l):
                break
            k -= 1
    return False


def _targets(il):
    """{a callee's temporary: its definitions' lines} for those loaded from different slots on different ways to the call"""
    called = {m.group(1) for l in il if " OPCALL " in l for m in [re.search(r"<- (t\d+):1004", l)] if m}
    defs = collections.defaultdict(list)
    for k, l in enumerate(il):
        m = re.match(r"^I \S+ \S+ \S+ \S+ \| (t\d+):", l)
        if m and m.group(1) in called:
            defs[m.group(1)].append(k)
    slot = lambda l: (re.search(r"<- \[[^\]+]+(?:\+(-?\d+))?\]:1004\s*$", l) or [None, l])[1]
    return {t: ks for t, ks in defs.items() if len(ks) > 1 and len({slot(il[k]) for k in ks}) > 1}


def split_calls(il):
    """Two virtual calls whose ends c2 merged (`mov edx, [eax+52]; jmp L; .. mov edx, [eax+4]; L: call edx`): one call on
    each way again. As one it is a call through a pointer, or taken for a call of the last slot loaded."""
    if os.environ.get("L2C_SPLITCALLS", "1") != "1":
        return il
    for _ in range(8):
        many = _targets(il)
        hit = None
        for c, l in enumerate(il):
            m = re.search(r" OPCALL .*<- (t\d+):1004", l)
            if not m or m.group(1) not in many:
                continue
            t, a = m.group(1), c - 1
            while a >= 0 and il[a].startswith("I ") and not re.search(r" OP(?:GOTO|BRANCH|CALL|RET|SWITCH|EH\w*) ", il[a]):
                a -= 1
            if a < 1 or not il[a].startswith("L ") or c - a > 12 or c + 1 >= len(il):
                continue
            lab = "L" + il[a].split()[1]
            refs = [k for k, x in enumerate(il) if re.search(r"\b%s\b" % lab, x)]
            falls = not re.search(r" OP(?:GOTO|RET|SWITCH) ", il[a - 1])
            if not refs or len(refs) > 3 or not all(re.match(r"^I \S+ OPGOTO .*; s0=%s\s*$" % lab, il[k]) for k in refs):
                continue

            def sets(k):                                       # the way's own block loads the slot
                while k >= 0 and il[k].startswith("I ") and not re.search(r" OP(?:GOTO|BRANCH|RET|SWITCH) ", il[k]):
                    if k in many[t]:
                        return k + 1
                    k -= 1
                return 0
            if all(sets(k - 1) for k in refs) and (not falls or sets(a - 1)):
                hit = a, c, refs, falls, t, {k: sets(k - 1) - 1 for k in refs}
                break
        if not hit:
            return il
        a, c, refs, falls, t, at = hit
        seg, out = il[a + 1:c + 1], list(il)
        nxt = il[c + 1].split()[1]
        have = {x.split()[1] for x in il if x.startswith("L ")}
        if not il[c + 1].startswith("L ") and nxt in have:
            return il
        inside = {m.group(1) for x in seg for m in re.finditer(r"\b(t\d+):", x.split("<-")[0])}
        own = {x for x in inside if not any(re.search(r"\b%s\b" % x, l) for k, l in enumerate(il) if not a < k <= c)}
        top = max(int(x) for l in il for x in re.findall(r"\bt(\d+)\b", l))
        if not il[c + 1].startswith("L "):
            out[c] += "\0L " + nxt
        for q, k in enumerate(refs if falls else refs[1:]):
            names = {x: "t%d" % (top + 1 + j + q * len(own)) for j, x in enumerate(sorted(own))}
            if len([1 for l in il if re.search(r"\b%s\b" % t, l)]) == len(many[t]) + 1:     # (a target of its own)
                names[t] = "t%d" % (top + 1 + len(refs) * len(own) + q)
                out[at[k]] = re.sub(r"\b%s\b" % t, names[t], out[at[k]])
            copy = [re.sub(r"\bt\d+\b", lambda m: names.get(m.group(0), m.group(0)), x) for x in seg]
            out[k] = "\0".join(copy + [re.sub(r"s0=L\w+", "s0=L" + nxt, il[k])])
        il = [y for x in out for y in x.split("\0")]
    return il


def zero_blocks(il, lf):
    """A register zeroed only for a run of dword stores to one object while another register already holds 0
    (`xor ecx, ecx; mov [eax+4], ecx; mov [eax+8], ecx; mov [eax+0xc], ecx` in a constructor with ebx = 0: Spore
    006dd310, 00e9e750): cl's inline memset, the source's value-initialised member (`mAnchor()` of a plain struct).
    A dword of the run stored again right after it has no store of its own in the run."""
    defs, zero = collections.Counter(), {}
    for n, l in enumerate(il):
        for t in re.findall(r"(?:^|\s)(t\d+):[0-9a-f]{4}", re.sub(r"\[[^\]]*\]:\w+", "", l.split("|", 1)[-1].split("<-")[0])):
            defs[t] += 1
        m = re.match(r"^I \S+ OPASSIGN \S+ \S+ \| (t\d+):1004 <- 0:1004\s*$", l)
        if m:
            zero[m.group(1)] = n
    zero = {t: n for t, n in zero.items() if defs[t] == 1}
    out = list(il)
    for t, n0 in zero.items():
        uses = [n for n, l in enumerate(il) if n != n0 and re.search(r"\b%s:" % t, l)]
        st = [re.match(r"^I (\S+) OPASSIGN \S+ \S+ \| \[(t\d+|_this):1004(?:\+(\d+))?\]:1004 <- %s:1004\s*$" % t, il[n])
              for n in uses]
        if len(st) < 2 or not all(st) or len({m.group(2) for m in st}) != 1:
            continue
        a, b = n0, max(uses)
        if not any(z != t and zn < n0 and any(re.search(r"\b%s:" % z, l) for l in il[b:]) for z, zn in zero.items()):
            continue                                   # (the only zero: a constant cl keeps in a register)
        B = st[0].group(2)
        if any(l.startswith("L ") or re.search(r" (OPCALL|OPBRANCH|OPGOTO|OPRET|OPSWITCH) ", l) for l in il[a:b]):
            continue
        offs = {int(m.group(3) or 0) for m in st}
        after = set()                                  # dwords of the object stored later in the straight run
        for l in il[n0:]:
            if l.startswith("L ") or re.search(r" (OPCALL|OPBRANCH|OPGOTO|OPRET|OPSWITCH) ", l):
                break
            m = re.match(r"^I \S+ OPASSIGN \S+ \S+ \| \[%s:1004(?:\+(\d+))?\]:1004 <- " % B, l)
            if m:
                after.add(int(m.group(1) or 0))
        lo, hi = min(offs), max(offs)
        if any(o not in offs and o not in after for o in range(lo, hi + 4, 4)):
            continue
        if lo == 4 and 0 in after:
            lo = 0
        if hi + 4 - lo < 12:
            continue
        ad = st[0].group(1)
        ta, t1, t2, t3 = lf.temp(), lf.temp(), lf.temp(), lf.temp()
        ta, t1, t2, t3 = (x.split(":")[0] for x in (ta, t1, t2, t3))
        new = ["I %s add 0 0 | %s:1004 <- %s:1004 %d:1004" % (ad, ta, B, lo)] if lo else []
        new += ["I %s OPARG 0 0 | %s:1004 <- %s:1004" % (ad, t1, ta if lo else B),
                "I %s OPARG 0 0 | %s:1004 <- 0:1004" % (ad, t2),
                "I %s OPARG 0 0 | %s:1004 <- %d:1004" % (ad, t3, hi + 4 - lo),
                "I %s OPCALL 0 0 |  <- ?__lift_memset@@YAXXZ:1004 %s:1004 %s:1004 %s:1004 ; s0=?__lift_memset@@YAXXZ" % (
                    ad, t1, t2, t3)]
        for n in uses:
            out[n] = None
        out[n0] = None
        out[min(uses)] = new
    flat = []
    for x in out:
        if isinstance(x, list):
            flat += x
        elif x is not None:
            flat.append(x)
    return flat


def cdq_args(il, lf):
    """`cdq; push edx; push eax`: an int passed to an __int64 parameter. The two argument slots are one argument."""
    hi = {}
    for k, i in enumerate(lf.ins):
        if i.mnemonic == "cdq" and k not in getattr(lf, "divs", {}):
            h = lf.var_written(k, "edx")
            lo = lf.var_read(k, "eax")
            hi[h] = None if hi.get(h, lo) != lo else lo
    if not hi:
        return il
    out = list(il)
    while k + 1 < len(out):
        a = re.match(r"^(I \S+ OPARG \S+ \S+ \| (t\d+):1004 <- (\w+):1004)\s*$", out[k])
        b = a and re.match(r"^I \S+ OPARG \S+ \S+ \| (t\d+):1004 <- (\w+):1004\s*$", out[k + 1])
        if b and hi.get(b.group(2)) and not any(
                re.search(r"\| %s:\w+ <-" % b.group(2), x) and
                not re.search(r" sar .*<- %s:1004 31:1004" % hi[b.group(2)], x) for x in out):
            c = next((q for q in range(k + 2, len(out)) if re.search(r" OPCALL .* %s:1004" % b.group(1), out[q])), None)
            if c is not None:
                out[k] = a.group(1) + " ; i64p=1"
                out[c] = out[c].replace(" %s:1004" % b.group(1), "", 1)
                del out[k + 1]
        k += 1
    return out


def byte_args(il):
    """`setcc cl; movzx edx, cl; push edx` (also `and bl, 1; movzx ebx, bl`): an argument of a byte or bool
    parameter. Passed to an int parameter cl widens the value before it (`xor ecx, ecx; setcc cl`; `and ebx, 1`:
    Spore 00edde30, 00c898f0). Not for a plain cdecl callee called twice in the unit (one declaration)."""
    out = list(il)
    txt = "\n".join(il)
    for n, l in enumerate(il):
        m = re.match(r"^I \S+ OPASSIGN \S+ \S+ \| (t\d+):1004 <- (t\d+):2001\s*$", l)
        if not m or len(re.findall(r"\b%s:" % m.group(1), txt)) != 2:
            continue
        q = next((q for q in range(n + 1, min(n + 25, len(il))) if re.search(r"\b%s:" % m.group(1), il[q])), None)
        a = q is not None and re.match(r"^(I \S+ OPARG \S+ \S+ \| )(t\d+):1004( <- )%s:1004(.*)$" % m.group(1), il[q])
        if not a or any(x.startswith("L ") or re.search(r"\| %s:" % m.group(2), x) for x in il[n + 1:q]):
            continue
        c = next((x for x in il[q + 1:] if " OPCALL " in x), "")
        f = re.search(r"<- (\?FUN_\w+@@YAXXZ):", c)
        if not re.search(r"\b%s:" % a.group(2), c) or (f and "thiscall=1" not in c and txt.count(f.group(1) + ":") > 1):
            continue
        d = next((x for x in reversed(il[max(0, n - 8):n]) if re.search(r"\| %s:" % m.group(2), x)), "")
        if not re.search(r"^I \S+ (OPSETCC|and|or|xor) ", d):
            continue                                    # (a call's byte result widened is an int parameter: 00ea0200)
        out[n] = None
        out[q] = "%s%s:1004%s%s:2001%s" % (a.group(1), a.group(2), a.group(3), m.group(2), a.group(4) + (
            " ; bpar=1" if ";" not in a.group(4) else " bpar=1"))
    return [x for x in out if x is not None]


def select_add(il):
    """`c ? K : 0` (cl's neg / sbb / and) with a constant added is `c ? K + N : N`, the select the source has: the
    sum written out compiles to `sub r, -N` (Spore 00e46210, 00e49a40: `and ecx, K; add ecx, 0xff737373`)."""
    out = list(il)
    for n, l in enumerate(out):
        m = l and re.match(r"^I \S+ add \S+ \S+ \| (t\d+):1004 <- (t\d+):1004 (-?\d+):1004\s*$", l)
        if not m:
            continue
        t2, t1, N = m.group(1), m.group(2), int(m.group(3))
        q = next((q for q in range(n - 1, -1, -1) if out[q] and re.search(r"\| %s:1004 <- " % t1, out[q])), None)
        ms = q is not None and re.match(r"^(I \S+ OPSELECT .*\| )%s:1004( <- \S+ \S+ )(-?\d+):1004 (-?\d+):1004( ; .*)$" % t1,
                                        out[q])
        if not ms or (t1 != t2 and sum(len(re.findall(r"\b%s:" % t1, x)) for x in out if x) != 2) or \
                (t1 == t2 and any(x and re.search(r"\b%s:" % t1, x) for x in out[q + 1:n])) or \
                any(x and (x.startswith("L ") or re.search(r"\| %s:" % t2, x) or
                           re.search(r" (OPBRANCH|OPGOTO|OPSWITCH|OPRET) ", x)) for x in out[q + 1:n]):
            continue
        k = [((int(v) + N + (1 << 31)) & 0xFFFFFFFF) - (1 << 31) for v in ms.group(3, 4)]
        out[q] = "%s%s:1004%s%d:1004 %d:1004%s" % (ms.group(1), t2, ms.group(2), k[0], k[1], ms.group(5))
        out[n] = None
    return [x for x in out if x]


def member_base(il, lf):
    """`mov ebx, [esi+0x18]; mov edi, [esi+0x1c]; add esi, 0x18` (Spore 006a2b20): retail forms a member's address
    in place, in the base's own register, after loads at that member's offsets. The source read the member
    through its address (`v = &this->m; v->a; v->b`): cl folded the address back into the loads and gave the
    pointer the base's register. Written as loads through the base (`this->m.a`) and a later `&this->m`, cl keeps
    both and forms the pointer with a lea into another register. So: when the add rewrites its own register
    (`add r, N`, not a lea) and the base's web ends there, the loads of [base + N + k] (k >= 0) before it in the same
    block, past every other read of the base, read through the pointer, which is formed before the first of them."""
    out = list(il)
    byaddr = {i.address: i for i in lf.ins}
    for n, l in enumerate(out):
        m = re.match(r"^I ([0-9a-f]+) add \S+ \S+ \| (t\d+):1004 <- (t\d+|_this):1004 (\d+):1004\s*$", l)
        if not m:
            continue
        i = byaddr.get(int(m.group(1), 16))
        if i is None or i.mnemonic != "add" or i.operands[0].type != 1:
            continue                                   # (X86_OP_REG = 1: `add r, N`; a lea keeps its base)
        tn, tb, N = m.group(2), m.group(3), int(m.group(4))
        late = [q for q in range(n + 1, len(out)) if out[q].startswith("I ") and re.search(r"\b%s:" % tb, out[q])]
        if late and late[-1] < n + 12 and tb != tn and not any(
                x.startswith("L ") or re.search(r" (OPBRANCH|OPCALL|OPRET|OPGOTO) ", x) for x in out[n + 1:late[-1]]) \
                and all(re.search(r"\[%s:1004\+\d+\]:[45]00[48]" % tb, out[q]) and
                        len(re.findall(r"\b%s:" % tb, out[q])) == 1 and
                        N <= int(re.search(r"\[%s:1004\+(\d+)\]" % tb, out[q]).group(1)) for q in late):
            # (an x87 load is emitted where its value is stored, after the add it came before: a read of the
            # member through its pointer, Spore 009b61f0)
            for q in late:
                out[q] = re.sub(r"\[%s:1004\+(\d+)\]" % tb,
                                lambda m_: "[%s:1004+%d]" % (tn, int(m_.group(1)) - N), out[q])
            continue
        if late:
            continue                                   # the base is read later: not the web's end
        loads, first = [], None
        for q in range(n - 1, -1, -1):
            x = out[q]
            if not x.startswith("I ") or re.search(r" (OPBRANCH|OPSWITCH|OPCALL|OPARG|OPRET) ", x):
                break                                  # the block's straight-line run since the last call
            dst = x.split("|", 1)[1].split("<-")[0].strip() if "|" in x else ""
            if re.match(r"^(%s|%s):" % (tb, tn), dst):
                break                                  # the base (or the pointer) written here
            if re.search(r"\b%s:" % tn, x):
                break
            src = x.split("<-", 1)[1] if "<-" in x else ""
            ks = [int(k_) for k_ in re.findall(r"\[%s:1004\+(\d+)\]" % tb, src)]
            if ks and all(N <= k_ < N + 64 for k_ in ks) and len(re.findall(r"\b%s:" % tb, x)) == len(ks) and \
                    not re.search(r"\b%s:" % tb, dst):
                loads.append((q, None, ks))            # a load (or an operation's memory operand: `sub edi,
                first = q                              # [esi+0x18]`) at the member's offsets
                continue
            if re.search(r"\b%s:" % tb, x):
                break                                  # another read of the base: the loads stop here
        if not loads:
            continue
        for q, _d, ks in loads:
            out[q] = re.sub(r"\[%s:1004\+(\d+)\]" % tb, lambda m_: "[%s:1004+%d]" % (tn, int(m_.group(1)) - N), out[q])
        mv = out.pop(n)
        out.insert(first, mv)
    return out


PURE_CALL = re.compile(r"[A-Za-z_]\w*\(|->")


def pure(rhs):
    """No call in the expression: a named call, a member call, or a call through a function-pointer expression
    (`((int (__cdecl*)(int))(p))(x)`: after the plain casts go, a `)(` is left)."""
    r = rhs
    if "__cdecl" in r or "__stdcall" in r or "__thiscall" in r or "->*" in r:
        return False
    for c in ("(int)", "(char*)", "(unsigned short)", "(unsigned char)", "(unsigned int)", "(float)", "(double)",
              "(short)", "(int*)", "(float*)", "(double*)", "(unsigned short*)", "(unsigned char*)", "(short*)",
              "(char)", "(bool)", "(void*)", "(signed char)", "(__int64)", "(unsigned __int64)"):
        r = r.replace(c, "")
    return not PURE_CALL.search(r) and not re.search(r"\)\s*\(", r)


def dec_test(body):
    """`t = x + K; *p = t; if (t == 0)` with t read nowhere else is `*p = x + K; if (x + K == 0)`: cl CSEs the
    expression written twice into one `add r, K` (an inlined `if (--rc == 0)`, spelled `rc = m - 1; if (m - 1 ==
    0)`), where a named local is `sub r, -K` (Spore 008138e0, 00813ca0, 00d2d3d0, 00ed0400: EA's refcount release)."""
    pat = re.compile(r"(?m)^( +)(t\d+) = \(int\)\(((?:t|a|v_l)\d+) \+ \(int\)\((-?\d+)\)\);\n"
                     r"\1(\*\(int\*\)\([^;\n]*\)) = \(int\)\(\2\);\n"
                     r"\1if \(\2 == \(int\)0\) \{\n")
    def rep(m):
        ind, t, x, k, lv = m.groups()
        # t's value reaches nothing else: its next mention after the if is a write, and no loop encloses the def
        # (a back edge would carry it to an earlier read); t may be a shared web's variable read elsewhere
        if len(re.findall(r"\b%s\b" % t, body)) == 4:   # (declared, set, stored, tested)
            e = "%s + (int)(%s)" % (x, k)
            return "%s%s = (int)(%s);\n%sif (%s == (int)0) {\n" % (ind, lv, e, ind, e)
        nxt = re.search(r"\b%s\b" % t, body[m.end():])
        if nxt and not re.match(r" = (?!=)", body[m.end() + nxt.end():m.end() + nxt.end() + 4]):
            return m.group(0)
        lvl = len(ind)
        for ln in reversed(body[:m.start()].split("\n")):
            li = len(ln) - len(ln.lstrip(" "))
            if ln.strip() and li < lvl:
                if re.match(r"(?:for|while) \(|do \{", ln.strip()):
                    return m.group(0)
                lvl = li
        e = "%s + (int)(%s)" % (x, k)
        return "%s%s = (int)(%s);\n%sif (%s == (int)0) {\n" % (ind, lv, e, ind, e)
    return pat.sub(rep, body)


def merge_returns(body):
    """`if (c) { S; tA = V; return tA; } tB = V; return tB;` (the if has no else) is `if (c) { S } tB = V; return
    tB;`: cl tail-duplicates the one epilogue, and on the fall-through path a separate return lets it fold what it
    knows of V there (`xor al, al` for retail's `mov al, bl`: Spore 005995d0, `bool r = f(); if (r) {..} return r;`)."""
    pat = re.compile(r"(?m)^(?P<i> +)(?P<a>t\d+) = (?P<v>[^;\n]+);\n(?P=i)return (?P=a);\n(?P<o> +)\}\n"
                     r"(?P=o)(?P<b>t\d+) = (?P=v);\n(?P=o)return (?P=b);\n")
    def rep(m):
        if len(m.group("i")) != len(m.group("o")) + 4:
            return m.group(0)
        # the block must be an if / else arm (falling out of it reaches the return), not a loop or a switch: the
        # nearest line above at the brace's indentation opens it
        o = m.group("o")
        for ln in reversed(m.string[:m.start()].split("\n")):
            if ln.strip() and len(ln) - len(ln.lstrip(" ")) <= len(o):
                if len(ln) - len(ln.lstrip(" ")) < len(o) or not re.match(r"(?:if \(|\} else)", ln.strip()):
                    return m.group(0)
                break
        return "%s}\n%s%s = %s;\n%sreturn %s;\n" % (m.group("o"), m.group("o"), m.group("b"), m.group("v"),
                                                     m.group("o"), m.group("b"))
    out = pat.sub(rep, body)
    return out


def static_conv(text, va, regs, first=True):
    """A function reading registers no standard convention passes (`regs`: its webs, in parameter order) as a
    `static` function taking them as parameters, with an extern caller in the unit: cl 15.00 gives a static
    function whose callers it sees a register convention of its own (without /GL), the parameters in the registers
    it picks [M: probes, 15.00; Spore 008e2580: (a, b) in eax, esi, a MATCH]. `first`: the register webs before the
    stack parameters. None when the shape does not fit (a this-call, a recursive call, a forward declaration)."""
    m = re.search(r'(?m)^(extern "C" )?(.+?) (__cdecl|__stdcall|__fastcall) FUN_%08x\((.*)\)$' % va, text)
    if not m or text.count("FUN_%08x(" % va) != 1:
        return None
    ret, conv, old = m.group(2), m.group(3), m.group(4)
    old = [] if old.strip() in ("", "void") else [p.strip() for p in old.split(",")]
    if conv == "__fastcall":
        # a this-call written __fastcall (self in ecx, edx unused): static, self an ordinary parameter (cl picks
        # its register with the others'), the unused edx dropped
        if re.search(r"\bedx_unused\b", text[m.end():]):
            return None
        old = [p for p in old if not p.endswith(" edx_unused")]
        conv = "__cdecl"
    body = text[m.end():]
    for n, p in enumerate(old):                   # (an entry register declared a second time, as a local: that type)
        d = re.search(r"(?m)^    ([\w ]+\*?) (v_a[a-z]+);\n", body)
        if d and re.fullmatch(r"[\w ]+\*? \*?%s" % d.group(2), p):
            old[n] = "%s %s" % (d.group(1).strip(), d.group(2))
            body = body[:d.start()] + body[d.end():]
    new = []
    for t in regs:
        d = re.search(r"(?m)^    ([\w ]+\*?) %s;\n" % t, body)
        if not d:
            return None
        if re.search(r"(?m)^\s*%s = " % t, body):
            # set again later: a parameter copied to the variable first (what follows counts a temporary's assignments)
            new.append("%s t9%s" % (d.group(1).strip(), t[1:]))
            at = re.match(r"\s*\{\n(?:    (?!return\b|goto\b)[\w ]+\*? \w+(?:\[\d+\])*;\n)*", body).end()
            body = body[:at] + "    %s = (%s)(t9%s);\n" % (t, d.group(1).strip(), t[1:]) + body[at:]
            continue
        new.append("%s %s" % (d.group(1).strip(), t))
        body = body[:d.start()] + body[d.end():]
    for d in re.findall(r"(?m)^    [\w ]+\*? v_a(?:e[abcd]x|esi|edi|ebp);\n", body):   # (edx beside them: given, too)
        new.append(d.strip().rstrip(";"))
        body = body.replace(d, "", 1)
    params = new + old if first else old + new
    names = [p.rsplit(" ", 1)[1].lstrip("*") for p in params]
    sig = "static %s %sFUN_%08x(%s)" % (ret, "__stdcall " if conv == "__stdcall" else "", va, ", ".join(params))
    caller = '\nextern "C" %s __cdecl il2c_caller_%08x(%s)\n{\n    %sFUN_%08x(%s);\n}\n' % (
        ret if ret != "bool" else "int", va, ", ".join(params), "" if ret == "void" else "return ", va,
        ", ".join(names))
    return text[:m.start()] + sig + body.rstrip("\n") + "\n" + caller


def drop_unused_decls(body):
    """A declared local nothing reads or writes (a call's dropped result): at /Od every declared local gets a
    frame slot (`push ecx`, an `mov esp, ebp` epilogue: Spore 012538b0), so leave none behind."""
    occ = collections.Counter(re.findall(r"\b(?:t|v_l)\d+\b", body))
    drop = [m.group(0) for m in re.finditer(r"(?m)^    (?!return\b)[\w ]+?\*? ((?:t|v_l)\d+)(?:\[\d+\])?;\n", body)
            if occ[m.group(1)] == 1]
    for d in drop:
        body = body.replace(d, "", 1)
    return body


def escaped_objects(body, lf):
    """/O2: a local whose address leaves (`&v_lN` passed or kept) and the named slots above it up to the next such
    local or the frame's top are one object (an out-structure the callee fills, read back member by member): as
    separate ints cl would keep the members it sees stored or read in registers and drop their stores."""
    decl = {int(m.group(1)) for m in re.finditer(r"(?m)^    int v_l(\d+);$", body)}
    esc = sorted({int(n) for n in re.findall(r"&v_l(\d+)\b", body)} & decl, reverse=True)
    for q, N in enumerate(esc):
        stop = esc[q + 1] if q + 1 < len(esc) else 0
        members = [M for M in decl if stop < M < N]
        if not members or any((-N, n) in lf.aggregates for n in range(4, N + 1)):
            continue
        lo = min(members)
        if not stop:                              # the frame's top object: to the first local slot
            pro = sorted(getattr(lf, "pro", ()))
            sub = next((x for x in pro if lf.ins[x].mnemonic == "sub"), None)
            pushes = sum(1 for x in pro if lf.ins[x].mnemonic == "push" and lf.ins[x].op_str in lift2il.CALLEE_SAVED
                         and (sub is None or x < sub))
            if lo > 4 + 4 * pushes:
                lo = 4 + 4 * pushes
        if any(N > M2 > lo and M2 not in decl for M2 in range(lo, N, 4)):
            # a hole: what the callee fills and this function reads (members it never writes itself) is one
            # object up to the next one; else the object is the members next to it, and ends at the next
            if os.environ.get("L2C_ESCHOLE", "1") != "1":
                continue
            wr = [M for M in members if re.search(r"(?m)^\s*(?:\*\([\w ]+\*\)&\(?)?v_l%d\)? = " % M, body)]
            if wr:
                M2 = N
                while M2 - 4 in members and M2 - 4 not in wr:
                    M2 -= 4
                if M2 == N:
                    continue
                lo = max([M for M in members if M < M2], default=M2 - 4) + 4
                if lo > M2 or lo < 4:
                    continue
        lf.aggregates.add((-N, N - lo + 4))
    if os.environ.get("L2C_UNSETSLOTS", "1") == "1" and not getattr(lf, "eh", None):
        unset_slots(body, lf)
    return body


def unset_slots(body, lf):
    """A slot that is read and never written lies in the object below it whose address a callee got: as a local of its
    own it reads an uninitialised value (499 of Spore's 5,000 benchmark lifts had one). The object reaches past the
    last such slot to the next slot that is a variable of its own, or the frame's top."""
    decl = {int(m.group(2)): m.group(1) for m in re.finditer(r"(?m)^    (int|float|unsigned int|char\*) v_l(\d+);$", body)}
    named = set(decl) | {int(x) for x in re.findall(r"\bv_l(\d+)\b", body)}
    esc = {N for N in decl if any(not re.search(r"\*\([\w ]+\*\)$", body[max(0, m.start() - 24):m.start()])
                                  for m in re.finditer(r"&\(?v_l%d\b" % N, body))}
    unset = {M for M in decl if M not in esc and not re.search(
        r"\bv_l%d (?:[-+*/&|^]|<<|>>)?= |&\(?v_l%d\b|(?:\+\+|--)v_l%d\b|\bv_l%d(?:\+\+|--)" % (M, M, M, M), body)
        and len(re.findall(r"\bv_l%d\b" % M, body)) > 1}
    pro = sorted(getattr(lf, "pro", ()))
    sub = next((x for x in pro if lf.ins[x].mnemonic == "sub"), None)
    top = 4 * sum(1 for x in pro if lf.ins[x].mnemonic == "push" and lf.ins[x].op_str in lift2il.CALLEE_SAVED
                  and (sub is None or x < sub))
    if getattr(lf, "eh", None):
        top = max(top, -lf.eh["node"])
    for N in sorted(esc, reverse=True):
        stop = max([x for x in esc if x < N] + [top])
        mine = [M for M in unset if stop < M < N and (N - M) % 4 == 0]
        if not mine:
            continue
        lo = min(mine)
        if any(M % 4 != N % 4 for M in named if lo < M < N) or any(
                off <= -lo and -N < off + n for off, n in lf.aggregates):
            continue
        end = max([x for x in named if x < lo] + [top])
        size = N - end if (N - end) % 4 == 0 else N - lo + 4
        for a in [a for a in lf.aggregates if a[0] == -N]:
            lf.aggregates.discard(a)
        lf.aggregates.add((-N, size))


def dead_slot_stores(il, live=None, unset=None):
    """The frame slots {N: 1} the IL stores where no path reads the value again. c2 drops a dead store to a local, so
    such a slot lies in an object whose address a callee has (M&B 00529130 fills `{x, y}` again for each call).
    live: a set that gets the addresses of the other slot stores (liftrun.py); unset: one that gets the slots a path
    reads before it stores them (the slot's own address or a callee sets those)."""
    use = re.compile(r"(?<![\w?])_l(\d+):([0-9a-f]{4})")
    code, at = [], {}
    for l in il:
        m = re.match(r"^L ([0-9a-f]+)", l)
        if m:
            at[m.group(1)] = len(code)
            continue
        m = re.match(r"^I (\S+) (\S+) [^|]*\|(.*)$", l)
        if not m:
            continue
        rest, _, notes = m.group(3).partition(" ; ")
        dst, arrow, src = rest.partition("<-")
        if not arrow:
            dst, src = "", rest
        w = re.match(r"^\s*_l(\d+):([0-9a-f]{4})\s*$", dst)
        rng = lambda n, t: {int(n) - k for k in range(max(1, int(t[1:], 10) if t[1:].isdigit() else 4))}
        rd = set()
        if not (w is None and "s0=&" in notes and re.match(r"^\s*_l\d+:\w+\s*$", src)):
            for n, t in use.findall(src + ("" if w else " " + dst)):
                rd |= rng(n, t)
        code.append((m.group(2), rng(*w.groups()) if w else set(), rd, w and int(w.group(1)), notes, "_this:" in src, m.group(1)))
    succ = []
    for k, (op, _w, _r, _n, notes, _t, _a) in enumerate(code):
        to = [at.get(x) for x in re.findall(r"(?:s0=|def=|:)L([0-9a-f]+)", notes)] if op in ("OPBRANCH", "OPGOTO", "OPSWITCH") else []
        if None in to:
            return {}
        succ.append(to + ([k + 1] if op not in ("OPGOTO", "OPSWITCH", "OPRET") and k + 1 < len(code) else []))
    now, more = [frozenset()] * (len(code) + 1), True
    while more:
        more = False
        for k in range(len(code) - 1, -1, -1):
            x = frozenset().union(*(now[j] for j in succ[k])) - code[k][1] | code[k][2]
            if x != now[k]:
                now[k], more = x, True
    if unset is not None:
        unset |= {n for _o, w, _r, n, *_x in code if n and n in now[0]}
    if live is not None:
        live |= {a for k, (op, w, _r, n, _s, _t, a) in enumerate(code) if n and any(w & now[j] for j in succ[k])}
    return {n: 1 for k, (op, w, _r, n, _s, this, _a) in enumerate(code)
            if n and not this and not any(w & now[j] for j in succ[k])}


def frame_objects(body, lf):
    """/O2: escaped_objects, for slots of any type and objects the code does not touch whole. An object starts at a
    slot whose address leaves, or that an unwind funclet destroys (EH), and takes the slots above it

    - without a hole, up to the next such slot (as escaped_objects does: int slots only);
    - with holes, up to the last slot that is certainly a member: one that is stored and never read (cl drops such a
      store to a local of its own), or read and never stored (a callee fills it), or that the object's destructor
      reaches (dtor_info.py);

    and then the room up to the next slot the code names: cl leaves no gap in a frame."""
    if os.environ.get("L2C_FRAMEOBJ", "1") != "1":
        return escaped_objects(body, lf)
    if objforms.ON:
        objforms.frame_joins(body, lf)
    W_ = {"char": 1, "short": 2, "int": 4, "float": 4, "double": 8, "__int64": 8, "bool": 1}
    decl = {int(m.group(2)): m.group(1) for m in re.finditer(r"(?m)^    ([\w ]+?) v_l(\d+);$", body)}
    wid = {N: W_.get(ty.split()[-1], 0) for N, ty in decl.items()}
    esc = {int(n) for n in re.findall(r"(?<!\*\))&v_l(\d+)\b", body)} & set(decl)   # (not `*(int*)&v`: its bits)
    eh = getattr(lf, "eh", None)
    dies = {}
    if eh:
        import dtor_info
        for x in eh["states"]:
            if x["kind"] == "local" and x["off"] < 0 and -x["off"] in decl:
                try:
                    n_ = dtor_info.extent(lf.img, x["dtor"])[0]
                except Exception:
                    n_ = 0
                dies[-x["off"]] = max(dies.get(-x["off"], 0), n_)
    pro = sorted(getattr(lf, "pro", ()))
    sub = next((x for x in pro if lf.ins[x].mnemonic == "sub"), None)
    top = 4 * sum(1 for x in pro if lf.ins[x].mnemonic == "push" and lf.ins[x].op_str in lift2il.CALLEE_SAVED and
                  (sub is None or x < sub))
    if eh:
        top = max(top, -eh["node"])
    dead = getattr(lf, "dead_slots", {}) if os.environ.get("L2C_DEADSLOTS", "1") == "1" else {}
    if os.environ.get("L2C_DEADSLOTS", "1") == "1":   # read before it is set: a callee set it
        dead = {**dead, **{N: 1 for N in getattr(lf, "unset_slots", ()) if N in decl and N not in esc}}
    wr, rd = {}, {}
    code_ = "\n".join(l for l in body.split("\n") if not re.match(r"^    [\w ]+? v_l\d+;$", l))
    for N in decl:
        occ = len(re.findall(r"\bv_l%d\b" % N, code_))
        wr[N] = len(re.findall(r"(?m)^\s+(?:v_l%d|\*\([\w ]+\*\)&\(v_l%d\)) = " % (N, N), code_))
        rd[N] = occ - wr[N]
    if os.environ.get("L2C_DEADSLOTS", "1") == "1":
        for N in sorted(esc):                                 # `lock` / `xchg` on it in place: no address leaves
            at = r"\(int\)\(*(?:\(int\)\(*)?&v_l%d\)*" % N
            tm = "|".join(set(re.findall(r"(?m)^\s+(t\d+) = %s;$" % at, code_))) or "-"
            us = [l for l in code_.split("\n") if re.search(r"(?<!\*\))&v_l%d\b|\b(?:%s)\b" % (N, tm), l) and not DECL.match(l) and
                  not re.match(r"^\s+t\d+ = %s;$" % at, l)]
            if us and any(x > N for x in esc) and N + 4 in decl and all(re.search(
                    r"_Interlocked\w+\(\(long volatile\*\)\([(int) ]*(?:&v_l%d|%s)\)+, [^&]*$" % (N, tm), l) for l in us):
                esc.discard(N)
                lf.aggregates -= {a for a in lf.aggregates if a[0] == -N}
    for N in sorted(esc & set(dead), reverse=True):
        # stored and never read, its address only compared: a member of the object below it (a tree's end node in a map)
        at = r"\(int\)\(*(?:\(int\)\(*)?&v_l%d\)*" % N
        tm = set(re.findall(r"(?m)^\s+(t\d+) = %s;$" % at, code_))
        us = [l for l in code_.split("\n") if re.search(r"&v_l%d\b|\b(?:%s)\b" % (N, "|".join(tm) or "-"), l)
              and not re.match(r"^\s+t\d+ = %s;$" % at, l) and not DECL.match(l) and not re.search(r"\*\([\w ]+\*\)&\(?v_l%d\b" % N, l)]
        if any(x > N for x in esc) and all(re.match(r"^\s*(?:\} else )?(?:if|while) \(|^\s*\} while \(", l) and "->" not in l and
                                           not re.search(r"\bFUN_\w+\(", l) for l in us):
            esc.discard(N)
            lf.aggregates -= {a for a in lf.aggregates if a[0] == -N}
    for N in sorted(esc, reverse=True) if os.environ.get("L2C_DEADSLOTS", "1") == "1" else ():
        # read before anything sets it or gets its address (`p = o.ptr; if (!p) p = o.room;` after a method of o): a member
        l = next((l for l in code_.split("\n") if re.search(r"\bv_l%d\b" % N, l)), "")
        if wid[N] == 4 and any(x > N for x in esc) and re.match(r"^\s+t\d+ = \((?:int|float)\)\(v_l%d\);$" % N, l) and not any(
                a[0] == -N and a[1] > 4 for a in lf.aggregates):
            esc.discard(N)
            dead = {**dead, N: 1}
    # its address with a variable added, and the next slot named by itself (or itself so used): an array of at least the
    # two (`float next[2]; .. next[i] = x; .. if (next[0] < next[1])`; an unrolled loop's `a[i]`, `a[i + 1]`, `a[i + 2]`)
    var, walk, into, held = set(), set(), {}, 0
    for N in sorted(esc) if os.environ.get("L2C_DEADSLOTS", "1") == "1" else ():
        tm = set(re.findall(r"(?m)^\s+(t\d+) = \(int\)\(*(?:\(int\)\(*)?&v_l%d\)*;$" % N, code_))
        if tm and re.search(r"\(char\*\)\((?:%s)\) \+ \(?t\d+\)" % "|".join(tm), code_):
            var.add(N)
        elif tm and (re.search(r"\(char\*\)\((?:%s)\) \+ \(*(?:\(int\))?\(*t\d+" % "|".join(tm), code_) or any(re.search(
                r"(?m)^\s+%s = \(int\)\(%s \+ " % (x, x), code_) for x in tm)):
            var.add(N)                                        # (scaled, or a pointer that walks it: an array of structures)
            walk.add(N)
            # a walk that also reaches below its start (`p[-4] = ..; p[0] = ..; p++`): it starts inside the object there
            low = max([int(x) for x in re.findall(r"\(char\*\)\((?:%s)\) - (\d+)" % "|".join(tm), code_)], default=0)
            M = min([x for x in esc if N < x <= N + low], default=None)
            if M:
                into[N] = M
    for N, M in sorted(into.items()):
        E = max([x for x in decl if x < N and x in esc] + [top])
        if any(E < x < N and wid[x] in (0, 8) for x in decl):
            continue
        esc.discard(N)
        var.discard(N)
        lf.aggregates -= {a for a in lf.aggregates if N <= -a[0] <= M}
        lf.aggregates.add((-M, M - E))
    size = lambda N: max([4] + [n for off, n in lf.aggregates if off == -N])
    for N in sorted(esc, reverse=True) if os.environ.get("L2C_DEADSLOTS", "1") == "1" else ():
        # its address only used to pass the block by value, and nothing here ever set the block: a callee did, so it is a
        # member of the escaped object below it (`matrix m; get(&m); draw(m.row[2], m.row[3])`)
        M, n = min([x for x in esc if x > N], default=None), size(N)
        tm = set(re.findall(r"(?m)^\s+(t\d+) = \(int\)\(*(?:\(int\)\(*)?&v_l%d\)*;$" % N, code_))
        if M is None or n < 8 or not tm or any(wr[x] or wid[x] in (0, 8) for x in decl if N - n < x <= N) or any(
                N < x < M and wid[x] in (0, 8) for x in decl) or any(x < N and x > N - n for x in esc):
            continue
        us = re.findall(r"(.{0,24})\b(?:%s|&v_l%d)\b(?! = )(.?)" % ("|".join(tm), N), "\n".join(
            l for l in code_.split("\n") if not DECL.match(l) and not re.match(r"^\s+(?:%s) = \(int\)\(*(?:\(int\)\(*)?&v_l%d\)*;$" % (
                "|".join(tm), N), l)))
        if us and all(re.search(r"\*\(il2c_bv\d+\*\)\($", a) and b == ")" for a, b in us):
            esc.discard(N)
            lf.aggregates -= {a for a in lf.aggregates if N - n < -a[0] <= M}
            lf.aggregates.add((-M, M - N + n))
    for N in sorted(var, reverse=True):
        if held and N >= held or wid.get(N) != 4 or wid.get(N - 4) != 4 or size(N) > 4 and N - 4 not in var:
            continue
        e, end = N - 4, min(N - size(N), N - 4 - size(N - 4))
        while e in var and (e - 4 in var or size(e) == 4) and wid.get(e - 4) == 4:
            e -= 4
            end = min(end, e - size(e))
        if walk & set(range(e, N + 1)):                       # (more elements than the code names: the room after it)
            end = max([M for M in decl if M <= end] + [top])
        held = max(end, 0) + 1                                # (the lowest slot number inside it)
        esc -= set(range(e, N))
        lf.aggregates -= {a for a in lf.aggregates if held <= -a[0] <= N}
        lf.aggregates.add((-N, N - held + 1))
    # A slot stored once, with the address of another slot, and read later: c2 puts such an address in place of the reads of
    # a plain local, so it is a member of the object below it, which a callee may change. Where it points just above the
    # members, that is the object's own room (`struct { T* begin; T* end; T* limit; .. T room[N]; }`), up to its `limit`.
    hold = {}
    for m in re.finditer(r"(?m)^\s+v_l(\d+) = \(int\)\(*(?:\(int\)\(*)?(t\d+|&v_l\d+)\)*;$", code_) if os.environ.get("L2C_DEADSLOTS", "1") == "1" else ():
        k = m.group(2) if m.group(2)[0] == "&" else None
        if k is None:
            d = re.findall(r"(?m)^\s+%s = (.*);$" % m.group(2), code_)
            q = re.match(r"^\(int\)\(*(?:\(int\)\(*)?(&v_l\d+)\)*$", d[0]) if len(d) == 1 else None
            k = q and q.group(1)
        M = int(m.group(1))
        if k and wr.get(M) == 1 and rd.get(M) and wid.get(M) == 4 and int(k[4:]) < M:
            hold[M] = int(k[4:])
    for N in sorted(esc, reverse=True):
        ms = [M for M in hold if M <= N and not any(M <= x < N for x in esc)]
        if not ms or any(a[0] == -N and a[1] > 4 for a in lf.aggregates):
            continue
        dead = {**dead, **{M: 1 for M in ms if M < N}}
        ks = sorted({hold[M] for M in ms if hold[M] < min(ms)}, reverse=True)
        if not ks or any(ks[0] < x < min(ms) for x in esc):
            continue
        K, n = ks[0], max([n for off, n in lf.aggregates if off == -ks[0]], default=0)
        E = ks[1] if len(ks) > 1 else K - n if n else max([M for M in decl if M < K] + [top])
        if (N - E) % 4 or E < top or any(E < x < K for x in esc) or any(wid[M] in (0, 8) for M in decl if E < M <= N):
            continue
        if len(ks) > 1:                                       # (its end: an address inside or just past it)
            for v in {m.group(1) for m in re.finditer(r"(?m)^\s+(t\d+) = \(int\)\(*(?:\(int\)\(*)?&v_l%d\)*;$" % E, body)
                      if re.search(r"(?m)^\s+v_l(?:%s) = \(int\)\(*%s\)*;$" % ("|".join(map(str, ms)), m.group(1)), body)}:
                body = re.sub(r"(?m)^(\s+%s = ).*;$" % v, lambda q: "%s(int)((char*)&v_l%d + %d);" % (q.group(1), N, N - E), body)
            body = re.sub(r"(?m)^(\s+v_l(?:%s) = \(int\)).*&v_l%d\)*;$" % ("|".join(map(str, ms)), E),
                          lambda q: "%s((char*)&v_l%d + %d);" % (q.group(1), N, N - E), body)
        esc -= set(range(E + 1, N))
        lf.aggregates -= {a for a in lf.aggregates if E < -a[0] <= N}
        lf.aggregates.add((-N, N - E))
    copied = {}                                               # {N: size}: only the target of a copy, nothing reads it
    for N in sorted(esc, reverse=True) if dead else ():
        m = re.search(r"(?m)^\s+(t\d+) = \(int\)\(*(?:\(int\)\(*)?&v_l%d\)*;$" % N, code_)
        c = m and re.search(r"memcpy\(\(void\*\)\(%s\), [^\n]*, \(unsigned int\)\(\(int\)(\d+)\)\);" % m.group(1), code_)
        if c and N + 4 in dead and any(x > N + 4 for x in esc) and len(re.findall(r"\bv_l%d\b" % N, code_)) == 1 and len(
                re.findall(r"\b%s\b" % m.group(1), code_)) - len(re.findall(r"(?m)^    int %s;$" % m.group(1), code_)) == 2:
            copied[N] = int(c.group(1))
            esc.discard(N)
            lf.aggregates -= {a for a in lf.aggregates if a[0] == -N}
    src = {}                                                  # {slot: (base, offset) its one store copies}
    ld = dict(re.findall(r"(?m)^\s+(t\d+) = \(int\)\(\*\(int\*\)(\(\(char\*\)\(t\d+\)(?: \+ \d+)?\))\);$", code_))
    for M, v in re.findall(r"(?m)^\s+v_l(\d+) = \(int\)\((t\d+)\);$", code_):
        q = re.match(r"^\(\(char\*\)\((t\d+)\)(?: \+ (\d+))?\)$", ld.get(v, ""))
        if q and wr.get(int(M)) == 1:
            src[int(M)] = (q.group(1), int(q.group(2) or 0))
    starts = sorted(esc | set(dies), reverse=True)
    named = sorted(set(decl) | {-o for o in lf.frame_offsets() if o < 0}, reverse=True)
    for q, N in enumerate(starts):
        stop = max(starts[q + 1] if q + 1 < len(starts) else 0, top)
        members = [M for M in decl if stop < M < N]
        # (a double stored and never read is a member too: 14.00 on copies a string through an xmm register, 8 bytes a time)
        wide = lambda M: wid[M] == 0 or wid[M] == 8 and not (M in dead and N in dead and decl[M] == "double")
        big = [M for M in members if wide(M)]
        if big and dead:                          # (a vector or a double in the frame: the object ends before it)
            stop = max([stop] + big)
            members = [M for M in members if M > stop]
        n = max([n for off, n in lf.aggregates if off == -N], default=0)
        more = [M for M in members if M in dead and M <= N - n]
        if n and more:                            # a known part of the object: with the slots only a callee can want
            lf.aggregates -= {(-N, n)}
            lf.aggregates.add((-N, max(n, (N - min(more) + wid[min(more)] + 3) // 4 * 4)))
            n = max([n for off, n in lf.aggregates if off == -N])
        if n and N in esc and os.environ.get("L2C_DEADSLOTS", "1") == "1":
            # written on past the block copied into it (`strcpy(buf, "..")`: dwords, then the last bytes): a buffer, whose
            # room is what the frame has there
            tm = set(re.findall(r"(?m)^\s+(t\d+) = \(int\)\(*(?:\(int\)\(*)?&v_l%d\)*;$" % N, code_))
            past = set(re.findall(r"(?m)^\s+(t\d+) = \(int\)\((?:%s) \+ \(int\)%d\);$" % ("|".join(tm) or "-", n), code_))
            if past and re.search(r"(?m)^\s+\*\([\w ]+\*\)\(\(char\*\)\((?:%s)\)\) = " % "|".join(past), code_):
                lf.aggregates -= {(-N, n)}
                lf.aggregates.add((-N, N - max([M for M in named if M <= N - n] + [top])))
                continue
        if n and N in esc and members and wid.get(N - n) == 4:
            # an array whose own address is stored in the slot after it: a buffer and the pointer to it, one object
            # (a string or vector with room inside: `char room[N]; char* p; ..`), which its methods get and change
            own = {m.group(1) for m in re.finditer(r"(?m)^\s+(t\d+) = \(int\)\(+(?:int\)\()?&v_l%d\)+;$" % N, code_)} | {"&v_l%d" % N}
            v = re.search(r"(?m)^\s+v_l%d = \(int\)\(*(?:\(int\)\(*)?(t\d+|&v_l\d+)\)*;$" % (N - n), code_)
            if v and v.group(1) in own:
                e = N - n
                while e > stop and wid.get(e) == 4:
                    e -= 4
                lf.aggregates -= {(-N, n)}
                lf.aggregates.add((-N, N - e))
        if any((-N, n) in lf.aggregates for n in range(1, N + 1)) or any(wide(M) for M in members + [N]):
            continue
        end = N - wid[N]                          # the lowest slot number the object does not reach: its end is -end
        if members and all(decl[M] == "int" for M in members + [N]):
            lo = min(members)
            if not any(N > M2 > lo and M2 not in decl for M2 in range(lo, N, 4)):
                end = min(end, lo - 4)
        if N in esc and decl[N] == "float" and dead is not None and os.environ.get("L2C_DEADSLOTS", "1") == "1":
            # floats stored one after the other, the first one's address given away: a vector
            ls_ = code_.split("\n")
            st = lambda M: [k for k, l in enumerate(ls_) if re.match(r"^\s+v_l%d = " % M, l)]
            M = N - 4
            while M in members and decl[M] == "float" and any(0 < abs(x - y) <= 4 for x in st(M) for y in st(M + 4)):
                end, M = min(end, M - 4), M - 4
        if N in esc and os.environ.get("L2C_DEADSLOTS", "1") == "1":
            # its words copied from as many next to each other somewhere else (`o = p->o;`): one object
            M = N - 4
            while M in members and src.get(N) and (src.get(M) or (0, 0)) == (src[N][0], src[N][1] + N - M) and wid[M] == 4:
                end, M = min(end, M - 4), M - 4
        sure = [M for M in members if (wr[M] and not rd[M]) or (rd[M] and not wr[M]) or M in dead or M in copied]
        if sure:
            end = min(end, min(M - copied.get(M, wid[M]) for M in sure))
        if N in dies:
            end = min(end, N - dies[N])
        if end == N - wid[N] and not (N in dies and dies[N] > 4):
            continue
        end = max(min(end, N - 4), 0)
        nxt = max([M for M in named if M <= end] + [top])     # the next named slot, or the frame's top
        end = nxt if nxt <= end else end
        n = N - max(end, stop)
        n = (n + 3) // 4 * 4 if n % 4 and N - ((n + 3) // 4 * 4) >= stop else n // 4 * 4
        if n > 4:
            lf.aggregates.add((-N, n))
    if objforms.ON:
        objforms.frame_order(body, lf, top)
    return body


def fold_aggregates(body, lf):
    """lift2il's aggregates (a block copy's frame source / destination of a known size): the slots inside become
    elements of one array declared at the lowest one (`int v_l36[9]`; `v_l32` -> `*(float*)&v_l36[1]`)."""
    big = {}
    for off, n in getattr(lf, "aggregates", ()):              # (one slot as an __int64 here and a vector there: the larger)
        big[off] = max(n, big.get(off, 0))
    for off, n in sorted(big.items()):
        N = -off
        if n % 4 or n > N:
            continue
        base = "v_l%d" % N
        decl = dict((m.group(2), m.group(1)) for m in re.finditer(r"(?m)^    ([\w ]+?\*?) (v_l\d+);$", body))
        if base not in decl:
            continue
        inner = [M for M in range(N, N - n, -1) if "v_l%d" % M in decl]
        if any(decl["v_l%d" % M] in VTYPES for M in inner[1:]):
            inner = [M for M in range(N, N - n, -4) if "v_l%d" % M in decl]
        if decl[base] in VTYPES:                 # a vector in the frame: its floats by offset
            if n != (8 if decl[base] == "__m64" else 16) or any(decl["v_l%d" % M] in VTYPES for M in inner[1:]):
                continue
            out = []
            for l in body.split("\n"):
                m = re.match(r"^    [\w ]+?\*? (v_l\d+);$", l)
                if m and m.group(1) in ["v_l%d" % M for M in inner[1:]]:
                    continue
                for M in inner[1:]:
                    v, ty = "v_l%d" % M, decl["v_l%d" % M]
                    at = "((char*)&%s + %d)" % (base, N - M)
                    l = re.sub(r"\*\(([\w ]+\*?)\*\)&\(%s\)" % v, lambda q: "*(%s*)%s" % (q.group(1), at), l)
                    l = re.sub(r"&%s\b" % v, lambda q: at, l)
                    l = re.sub(r"(?<![\w&])%s\b" % v, lambda q: "(*(%s*)%s)" % (ty, at), l)
                out.append(l)
            body = "\n".join(out)
            continue
        lines = body.split("\n")
        out = []
        # a byte or word inside it at no dword boundary (a by-value object's bool member)
        odd = [M for M in range(N, N - n, -1) if (N - M) % 4 and "v_l%d" % M in decl] \
            if os.environ.get("L2C_AGGBYTES", "1") == "1" else []
        for l in lines:
            m = re.match(r"^    [\w ]+?\*? (v_l\d+);$", l)
            if m and m.group(1) in ["v_l%d" % M for M in odd]:
                continue
            for M in odd:
                v, at = "v_l%d" % M, "((char*)&%s[0] + %d)" % (base, N - M)
                l = re.sub(r"\*\(([\w ]+\*?)\*\)&\(%s\)" % v, lambda q: "*(%s*)%s" % (q.group(1), at), l)
                l = re.sub(r"&%s\b" % v, lambda q: at, l)
                l = re.sub(r"(?<![\w&])%s\b" % v, lambda q: "(*(%s*)%s)" % (decl[v], at), l)
            if m and m.group(1) in ["v_l%d" % M for M in inner]:
                if m.group(1) == base:
                    out.append("    int %s[%d];" % (base, n // 4))
                continue
            for M in inner:
                v, k, ty = "v_l%d" % M, (N - M) // 4, decl["v_l%d" % M]
                el = "%s[%d]" % (base, k)
                if (N - M) % 4:                          # a short or a byte inside: by its offset
                    at = "((char*)&%s + %d)" % (base, N - M)
                    l = re.sub(r"\*\(([\w ]+\*?)\*\)&\(%s\)" % v, lambda q: "*(%s*)%s" % (q.group(1), at), l)
                    l = re.sub(r"&%s\b" % v, lambda q: at, l)
                    l = re.sub(r"(?<![\w&])%s\b" % v, lambda q: "(*(%s*)%s)" % (ty, at), l)
                    continue
                l = re.sub(r"\*\(([\w ]+\*?)\*\)&\(%s\)" % v, r"*(\1*)&%s" % el, l)
                if M == N:
                    l = re.sub(r"(?<![\w&])%s\b(?!\[)" % v, "(*(%s*)&%s)" % (ty, el), l)
                else:
                    l = re.sub(r"&%s\b" % v, "&%s" % el, l)
                    l = re.sub(r"(?<![\w&])%s\b(?!\[)" % v, "(*(%s*)&%s)" % (ty, el), l)
            out.append(l)
        body = "\n".join(out)
    return body


def size_addressed_locals(body, lf):
    """A local used only through its address (`&v_lN`: a buffer or out-structure passed to a callee) is as big as
    the room up to the next frame item above it; declared `int v_lN;` it would shrink the frame."""
    offs = sorted(lf.frame_offsets())
    pro = sorted(getattr(lf, "pro", ()))
    sub = next((q for q in pro if lf.ins[q].mnemonic == "sub"), None)
    top = -4 * sum(1 for q in pro if lf.ins[q].mnemonic == "push" and lf.ins[q].op_str in lift2il.CALLEE_SAVED
                   and (sub is None or q < sub))   # pushes after the `sub esp` are below the locals
    if getattr(lf, "eh", None):
        top = min(top, lf.eh["node"])            # the EH registration record is above the locals
    for m in re.finditer(r"(?m)^    int (v_l(\d+));$", body):
        name, n = m.group(1), int(m.group(2))
        uses = re.findall(r"(&?)\b%s\b" % name, body)
        read = r"\((unsigned char|unsigned short)\)\(%s\)" % name     # `char buf[N]`: filled by a call, its first element read
        if len(uses) >= 3 and os.environ.get("L2C_BUFREAD", os.environ.get("L2C_W2STRUCT", "1")) == "1" and any(u == "&" for u in uses[1:]) and \
                sum(1 for u in uses[1:] if u != "&") == len(re.findall(read, body)):
            part = read
        elif len(uses) < 2 or any(u != "&" for u in uses[1:]):
            continue
        else:
            part = None
        above = [o for o in offs if o > -n] + [top]
        size = min(above) + n
        if size > 4 and size % 4 == 0:
            body = body.replace("    int %s;" % name, "    int %s[%d];" % (name, size // 4), 1)
            if part:
                body = re.sub(part, lambda q: "(*(%s*)&%s)" % (q.group(1), name), body)
    return body


def drop_dead(text):
    """Assignments of a pure value to a temporary nobody reads (lift2il's register copies, and the vtable loads
    a virtual call rewrites away), with their declarations: they can sway the register allocator. A call whose
    result nobody reads keeps the call and loses the assignment. Linear: token counts kept per temporary
    (dead stays dead, so the fixpoint does not depend on the order)."""
    lines = text.split("\n")
    alive = [True] * len(lines)
    TOK = re.compile(r"\bt\d+\b")
    DEF = re.compile(r"^\s+(t\d+) = ([^;]*);$")
    CALLDEF = re.compile(r"^(\s+)(t\d+) = \([\w ]+\*?\)(.*\(.*\));$")
    DCL = re.compile(r"^(?!\s+return\b)\s+[\w ]+\*? (t\d+);$")
    toks = [TOK.findall(l) for l in lines]
    occ, defs, decl = collections.Counter(), collections.Counter(), collections.defaultdict(list)
    for k, l in enumerate(lines):
        occ.update(toks[k])
        m = re.match(r"^\s+(t\d+) = ", l)
        if m:
            defs[m.group(1)] += 1
        md = DCL.match(l)
        if md:
            decl[md.group(1)].append(k)
    dead = lambda t: occ[t] == defs[t] + len([q for q in decl[t] if alive[q]])
    while True:
        changed = False
        for k, l in enumerate(lines):
            if not alive[k]:
                continue
            m = DEF.match(l)
            if not m or not pure(m.group(2)) or not dead(m.group(1)):
                continue
            t = m.group(1)
            alive[k] = False
            occ.subtract(toks[k])
            defs[t] -= 1
            if defs[t] == 0:
                for q in decl[t]:
                    if alive[q]:
                        alive[q] = False
                        occ[t] -= 1
            changed = True
        if changed:
            continue
        for k, l in enumerate(lines):
            if not alive[k]:
                continue
            m = CALLDEF.match(l)
            if m and not pure(m.group(3)) and dead(m.group(2)):
                lines[k] = m.group(1) + m.group(3) + ";"
                occ[m.group(2)] -= 1
                defs[m.group(2)] -= 1
                toks[k] = TOK.findall(lines[k])
                changed = True
        if not changed:
            return "\n".join(l for k, l in enumerate(lines) if alive[k])


def eh_tidy(stmts):
    """Undo what scheduling does around the state stores: a temporary assigned once from a constant or from
    `self` is that value; a pure load into a temporary just before a state store, all of whose uses follow it,
    moves after the store (cl hoists loads over the store; the source reads them later)."""
    text = "\n".join(stmts)
    once = lambda t: len(re.findall(r"\b%s = " % t, text)) == 1
    for _ in range(6):
        for l in list(stmts):
            mk = re.match(r"^\s+(t\d+) = \(([\w ]+)\)\(\(int\)(-?\d+)\);$", l)   # a constant of any type
            if mk and mk.group(2) != "int" and once(mk.group(1)) and not re.search(r"&\(?%s\b" % mk.group(1), text):
                stmts = [re.sub(r"\b%s\b" % mk.group(1), "(%s)(%s)" % (mk.group(2), mk.group(3)), x)
                         for x in stmts if x is not l]
                text = "\n".join(stmts)
                continue
            m = re.match(r"^\s+(t\d+) = \(int\)\(\(int\)(\(self\)|\(a\d+\)|g_[0-9a-f]{8}|-?\d+)\);$", l)
            mc = re.match(r"^\s+(t\d+) = \(int\)\((t\d+)\);$", l)        # a copy of a temporary
            if mc and once(mc.group(1)) and once(mc.group(2)):
                stmts = [re.sub(r"\b%s\b" % mc.group(1), mc.group(2), x) for x in stmts if x is not l]
                text = "\n".join(stmts)
                continue
            if not m or not once(m.group(1)):
                continue
            if m.group(2).startswith("(a") and re.search(r"&\(?%s\b" % m.group(2)[1:-1], text):
                continue                          # the argument's slot is written: the copy keeps the argument
            val = "(int)%s" % m.group(2) if m.group(2).startswith(("(", "g_")) else "(int)(%s)" % m.group(2)
            stmts = [re.sub(r"\b%s\b" % m.group(1), val, x) for x in stmts if x is not l]
            text = "\n".join(stmts)
    out = list(stmts)
    changed = True
    while changed:
        changed = False
        for k in range(len(out) - 1, 0, -1):
            if not re.match(r"^    __EH\(-?\d+\);$", out[k]):
                continue
            m = re.match(r"^    (t\d+) = ([^;]*);$", out[k - 1])
            if not m or re.search(r"[A-Za-z_]\w*\(", m.group(2).replace("(int)", "").replace("(char*)", "")
                                  .replace("(unsigned short)", "").replace("(unsigned char)", "")):
                continue
            t = m.group(1)
            if any(re.search(r"\b%s\b" % t, x) for x in out[:k - 1]):
                continue
            out[k - 1], out[k] = out[k], out[k - 1]
            changed = True
    return out


DECL = re.compile(r"^    (?:unsigned |signed )?(?:int|char|short|float|double|bool|__int64|__m128[id]?|__m64)\*? (t\d+|v_l\d+)(?:\[\d+\])?;$")


def body_lead(seg, add, em, state):
    """A destructor's statements before the first that names a byte of its last member with a state (at `add`, as big
    as that member's own destructor shows): (the body's, the rest). Members above it without one are destroyed first."""
    try:
        import dtor_info
        n = max(4, dtor_info.extent(em.img, state["dtor"])[0])
    except Exception:
        return [], seg
    us = []
    for l in seg:
        if us and (l.startswith("     ") or l.strip().startswith(("}", "else"))):
            us[-1].append(l)
        else:
            us.append([l])
    def names(u):
        tx = "\n".join(u)
        os_ = [int(x) for x in re.findall(r"\(int\)\(self\)\) \+ (\d+)\)", tx)] + \
            [int(x) for x in re.findall(r"\(int\)\(self\) \+ \(int\)(\d+)\)", tx)] + \
            ([0] if re.search(r"\(char\*\)\(\(int\)\(self\)\)\)", tx) else [])
        return any(add <= o < add + n for o in os_)
    k = next((k for k, u in enumerate(us) if names(u)), None)
    if not k:
        return [], seg
    return [l for u in us[:k] for l in u], [l for u in us[k:] for l in u]


def whole_tail(lead, seg):
    """The body and the member's destructor share a temporary (`for (p = begin; p < end; ++p) ..` reads the member's own
    words first: Spore 007b6b60): cut at the last statement from which nothing before is read."""
    tok = lambda ls: set(re.findall(r"\b(?:t\d+|v_l\d+)\b", "\n".join(ls)))
    us = []
    for l in lead + seg:
        if us and (l.startswith("     ") or l.strip().startswith(("}", "else"))):
            us[-1].append(l)
        else:
            us.append([l])
    flat_ = lambda q: [l for u in q for l in u]
    if not tok(lead) & tok(seg) and not any(re.match(r"^\s+(?:do|while)\b", l) for l in seg):
        return lead, seg
    for k in range(len(us) - 1, 0, -1):
        a, b = flat_(us[:k]), [l for l in flat_(us[k:]) if not re.match(r"^    return\b", l)]
        if b and not tok(a) & tok(b) and "(self)" in "\n".join(b) and any(re.search(r"->\w+\(|\bFUN_", l) for l in b):
            return a, flat_(us[k:])
    return lead, seg


def own_temps(segs, decls):
    """A temporary that each of several segments sets before reading (eax left over, a register used again): one of
    its own in each. (segs, decls)"""
    segs, decls = [list(s) for s in segs], list(decls)
    tok = lambda ls: set(re.findall(r"\bt\d+\b", "\n".join(ls)))

    def fresh(seg, x):
        """Is x set, at the top level, before anything in seg reads it?"""
        if not any(re.search(r"\b%s\b" % x, re.sub(r"^\s+%s = " % x, "", l)) for l in seg):
            return True                                # (set and never read: eax left over)
        for k, l in enumerate(seg):
            if re.search(r"\b%s\b" % x, l):
                m = re.match(r"^( +)%s = (.*);$" % x, l)
                if not m or re.search(r"\b%s\b" % x, m.group(2)):
                    return False
                d = len(m.group(1))               # every other use lies in the block it is set in
                end = next((q for q in range(k + 1, len(seg)) if seg[q].strip() and
                            len(seg[q]) - len(seg[q].lstrip()) < d), len(seg))
                return not any(re.search(r"\b%s\b" % x, l2) for l2 in seg[end:])
        return True
    num = 70000
    for j in range(1, len(segs)):
        for x in sorted(tok(segs[j])):
            if not any(x in tok(s) for s in segs[:j]) or not fresh(segs[j], x) or \
                    not all(fresh(s, x) for s in segs[j + 1:] if x in tok(s)):
                continue
            num += 1
            d = next((d for d in decls if re.search(r" %s;$" % x, d)), None)
            if d is None:
                continue
            decls.append(re.sub(r" %s;$" % x, " t%d;" % num, d))
            segs[j] = [re.sub(r"\b%s\b" % x, "t%d" % num, l) for l in segs[j]]
    return segs, decls


def cross_segments(segs):
    for _ in range(4):
        new = _cross_segments(segs)
        if new == segs:
            break
        segs = new
    return segs


def _cross_segments(segs):
    """eh_unit's segments (the statements between two state stores) with what cl scheduled over a store put back: a
    value computed before a store and read only after it, and the tail of a segment with no call in it, from the
    first statement that sets a variable the later code reads, go after the store (cl never moves a call over one)."""
    segs = [list(s) for s in segs]
    tok = lambda ls: re.findall(r"\b(?:t\d+|v_l\d+)\b", "\n".join(ls))
    # 0. arithmetic on the parameters: computed again in each later segment that reads it
    whole = "\n".join(l for s in segs for l in s)
    ok = {}
    for k, s in enumerate(segs):
        for l in s:
            m = re.match(r"^    (t\d+) = (\(int\)\([^*;]*\));$", l)
            if not m or len(re.findall(r"(?m)^\s+%s = " % m.group(1), whole)) != 1 or not pure(m.group(2)) or \
                    re.search(r"&|\bv_l\d|\bg_", m.group(2)) or re.search(r"&\(?%s\b" % m.group(1), whole) or any(
                        x not in ok for x in re.findall(r"\bt\d+\b", m.group(2))):
                continue
            ok[m.group(1)] = (k, l)
    for j in range(len(segs) - 1, 0, -1):
        need, add = [x for x in ok if ok[x][0] < j and x in tok(segs[j])], []
        while need:
            x = need.pop(0)
            if ok[x][1] in add:
                continue
            ps = re.findall(r"\ba\d+\b", ok[x][1])
            if any(re.search(r"(?:&\(%s\)|^\s+%s) = " % (p_, p_), l) for p_ in ps for s in segs[:j] for l in s):
                add = None
                break
            add.insert(0, ok[x][1])
            need += [y for y in re.findall(r"\bt\d+\b", ok[x][1].split(" = ", 1)[1])]
        if add:
            order = {ok[x][1]: n for n, x in enumerate(ok)}
            segs[j] = sorted(set(add), key=lambda l: order[l]) + segs[j]

    def tops(seg):
        out = []
        for l in seg:
            if out and (l.startswith("     ") or l.strip().startswith(("}", "else"))):
                out[-1].append(l)
            else:
                out.append([l])
        return out
    for k in range(len(segs) - 1):
        us = tops(segs[k])
        later = set(x for s in segs[k + 1:] for x in tok(s))
        move = []
        for q in range(len(us) - 1, -1, -1):             # 1. a pure value read only after the store
            m = re.match(r"^    (t\d+) = ([^;]*);$", us[q][0]) if len(us[q]) == 1 else None
            if not m or not pure(m.group(2)) or m.group(1) not in later:
                continue
            x = m.group(1)
            rest = [l for j, u in enumerate(us) if j != q for l in u] + [l for s in segs[:k] for l in s]
            if x in tok(rest) or any(not (len(u) == 1 and re.match(r"^    [^=;]+ = [^;]*;$", u[0]) and
                                          pure(u[0].split(" = ", 1)[1].rstrip(";"))) for u in us[q + 1:]):
                continue
            move.insert(0, us.pop(q))
        segs[k] = [l for u in us for l in u]
        segs[k + 1] = [l for u in move for l in u] + segs[k + 1]
        later = set(x for s in segs[k + 1:] for x in tok(s))
        sets = [q for q, u in enumerate(us) if any(
            m.group(1) in later for l in u for m in [re.match(r"^\s+(?:\(?\*\([\w ]+\*\)&\(?)?(t\d+|v_l\d+)\b[^=]*? = ", l)] if m)]
        # 2. from the first statement that sets something read later, when no call follows it
        for q in sets:
            tail = us[q:]
            if all(len(u) == 1 and pure(u[0].split(" = ", 1)[-1].rstrip(";")) for u in tail):
                segs[k] = [l for u in us[:q] for l in u]
                segs[k + 1] = [l for u in tail for l in u] + segs[k + 1]
                break
    return segs


def eh_tail(lines):
    """Where the last statements on their own begin: the shortest end of a body with a call in it that shares no
    temporary with what is before it (0: none)."""
    ls = lines[:-1] if lines and re.match(r"^    return\b", lines[-1]) else lines
    for k in range(len(ls) - 1, 0, -1):
        if re.match(r"^    [^ }]", ls[k]) and "(" in "".join(ls[k:]) and re.search(r"\bFUN_|->", "".join(ls[k:])):
            t = set(re.findall(r"\b(?:t\d+|v_l\d+)\b", "".join(ls[k:])))
            if not t & set(re.findall(r"\b(?:t\d+|v_l\d+)\b", "".join(ls[:k]))):
                return k
    return 0


def eh_unit(lf, em, va, params, typed, head):
    """A function with a C++ EH frame (destructor states only), as the C++ that makes one. All states name
    subobjects of one object: a global (a static initialiser: the inline constructor of a stand-in class called
    on it) or `this` (the function is that class's constructor, or its destructor). The body splits at the state
    stores: in a constructor the code before store s builds subobject s (one out-of-line constructor call, or
    inline code), what follows the last store is the body; in a destructor the body comes first and each store
    after it is followed by the teardown of one subobject. Each subobject is a stand-in member at the unwind
    funclet's offset whose destructor (out of line) is what the funclet calls."""
    st = lf.eh["states"]
    kinds = {x["kind"] for x in st}
    if lf.eh["tries"]:
        return eh_try(lf, em, va, params, typed, head)
    if kinds == {"local"}:
        return eh_local(lf, em, va, params, typed, head)
    if kinds == {"delete"}:
        return eh_new(lf, em, va, params, typed, head)
    if kinds == {"pdelete"}:
        return eh_placement(lf, em, va, params, typed, head)
    if kinds == {"glob"} and len({x["addr"] for x in st}) == 1:
        obj = "glob"
    elif kinds == {"slot"} and len({x["off"] for x in st}) == 1:
        vals = lf.eh_slot_vals.get(st[0]["off"], [])
        if not vals and not any(re.search(r" OPEHSTATE ", l) for l in lf.lines):
            vals = ["_this:1004"]                # no store, no state: cl dropped both (nothing in it can throw)
        if not vals or any(v.split(":")[0] not in ("_this",) and v.split(":")[0] not in em.this_alias for v in vals):
            raise Unsupported("EH: the funclet's object is not this")
        obj = "this"
    else:
        raise Unsupported("EH: states on %s" % "/".join(sorted(kinds)))
    if any(x["to"] != n - 1 for n, x in enumerate(st)):
        raise Unsupported("EH: unwind map is not a chain")
    adds = [x["add"] for x in st]
    if any(b <= a for a, b in zip(adds, adds[1:])):
        raise Unsupported("EH: subobject offsets not increasing")
    body = drop_dead(em.body())
    if os.environ.get("L2C_EHCROSS", "1") == "1":
        body = size_addressed_locals(fold_aggregates(frame_objects(body, lf), lf), lf)
    lines = body.split("\n")
    assert lines[0] == "{" and lines[-1] == "}", body[:40]
    lines = lines[1:-1]
    decls = [l for l in lines if DECL.match(l)]
    stmts = eh_tidy([l for l in lines if not DECL.match(l)])
    tail_ = None
    if obj == "this" and len(params) == 1 and os.environ.get("L2C_W2STRUCT", "1") == "1":
        # `~T(); if (flags & 1) operator delete(this); return this;`, cl's scalar deleting destructor, on a T whose
        # destructor is inline
        tx_ = "\n".join(stmts)
        md_ = re.search(r"(?m)^    (?:(t\d+) = \(unsigned char\)\(\(unsigned char\)\(%s\) & \(unsigned char\)1\);\n    if \(\1|"
                        r"    if \([^\n]*\(%s\) & \(unsigned char\)1\)?) != \(unsigned char\)0\) \{\n"
                        r"        (FUN_[0-9a-f]{8}\()[^\n]*\(self\)\)\);\n    \}\n    return[^\n]*;$" % (params[0], params[0]), tx_)
        if md_ and not re.search(r"\b%s\b" % params[0], tx_[:md_.start()]):
            tail_ = "    if (%s & 1) %s(unsigned int)(self));\n    return (int)(self);" % (params[0], md_.group(2))
            stmts = (tx_[:md_.start()].rstrip("\n") + "\n    return;").split("\n")
            if sum("__EH(" in x_ for x_ in stmts) == 0:
                raise Unsupported("EH: a deleting destructor without states")
    segs, marks = [[]], []
    for l in stmts:
        m = re.match(r"^(\s*)__EH\((-?\d+)\);$", l)
        if m:
            if len(m.group(1)) != 4:
                raise Unsupported("EH: a state change inside a branch")
            marks.append(int(m.group(2)))
            segs.append([])
        else:
            segs[-1].append(l)
    n = len(st)
    def by_offset(seg, states):
        """A segment holding several subobjects' code (the stores between them dropped), split: each top-level
        statement goes to the subobject whose bytes it names, in order. {state: lines}."""
        out_, cur_, alias_ = {x: [] for x in states}, 0, {}
        us_, acc_ = [], []
        for l in seg:
            if l.startswith("    ") and not l.startswith("     ") and not l.strip().startswith("}"):
                us_.append([l])
            elif us_:
                us_[-1].append(l)
        pend = []
        for u in us_:
            t_ = "\n".join(u)
            offs = [int(x) for x in re.findall(r"\(int\)\(self\)\) \+ (\d+)\)", t_)] + \
                [int(x) for x in re.findall(r"\(int\)\(self\) \+ \(int\)(\d+)\)", t_)] + \
                ([0] if re.search(r"\(int\)\(self\)\)\)", t_) else []) + \
                [alias_[x] for x in re.findall(r"\bt\d+\b", t_) if x in alias_]
            md = re.match(r"^    (t\d+) = ", u[0])
            if offs:
                o = offs[0]
                hit = [k for k, x in enumerate(states) if adds[x] <= o and (x + 1 >= n or o < adds[x + 1])]
                if hit:
                    if md:
                        alias_[md.group(1)] = o
                    cur_ = max(cur_, hit[0])
            elif md and len(u) == 1:
                pend.append(u)                   # (a value for the statement after it)
                continue
            for q in pend:
                out_[states[cur_]] += q
            pend = []
            out_[states[cur_]] += u
        for q in pend:
            out_[states[cur_]] += q
        return out_

    up, down = (all(a < b for a, b in zip(marks, marks[1:])), all(a > b for a, b in zip(marks, marks[1:])))
    rets_self = obj == "this" and bool(stmts) and bool(re.match(
        r"^    return \(int\)\((?:\(int\)\(self\)|t\d+)\);$", stmts[-1])) and (
        "(self)" in stmts[-1] or bool(re.search(r"(?m)^    %s = \(int\)\(\(int\)\(self\)\);$" % re.search(
            r"t\d+", stmts[-1]).group(0), "\n".join(stmts))))
    partial_dtor = quiet = False
    VPO = re.compile(r"^    \*\(int\*\)\(\(char\*\)\(\(int\)\(self\)\)(?: \+ (\d+))?\) = \(int\)\(\(int\)g_[0-9a-f]{8}\);$")
    ends_vp = [int(m_.group(1) or 0) for l in (segs[-1][:-1] if segs[-1] and re.match(r"^    return\b", segs[-1][-1])
                                               else segs[-1]) for m_ in [VPO.match(l)] if m_]
    if obj == "this" and n == 1 and marks == [0] and not rets_self and adds[0] in ends_vp and not params and \
            os.environ.get("L2C_EHCROSS", "1") == "1":
        mode, partial_dtor = "dtor", True
        cut_ = next((k_ for k_, l in enumerate(segs[1]) if VPO.match(l)), len(segs[1]))
        late_ = ["    il2c_late:;"]               # (where the store was)
        own_vt = any(VPO.match(l) for l in segs[0]) and os.environ.get("L2C_OWNVT", "1") == "1"
        segs = [[], segs[0] + late_ + segs[1][:cut_] + [l for l in segs[1][cut_:] if not VPO.match(l)]]
    elif obj == "this" and n == 1 and marks == [0] and not rets_self and not params and eh_tail(
            segs[0] + segs[1]) and os.environ.get("L2C_W2STRUCT", "1") == "1":
        # a constructor leaves `this` in eax: this is a destructor, its last member's own code last (nothing in it
        # throws, so cl dropped the store before it)
        mode, marks, quiet = "dtor", [0, -1], True
        k_ = eh_tail(segs[0] + segs[1])
        segs = [[], (segs[0] + segs[1])[:k_], (segs[0] + segs[1])[k_:]]
    elif obj == "this" and n == 1 and marks == [0] and not rets_self and not params and stmts and \
            re.match(r"^    return;$|^(?!    return\b)", stmts[-1]) and os.environ.get("L2C_EHDTOR1", "1") == "1":
        mode, partial_dtor = "dtor", True        # a constructor returns `this`; this returns nothing: a destructor
        #                                          whose last state store (-1) was dropped (Spore 0067e830, 00841fd0)
    elif marks == list(range(n)):
        mode = "ctor"
    elif (up and rets_self or (obj == "glob" and up)) and all(m >= 0 for m in marks):
        mode = "ctor"                            # some stores dropped: no throwing call after them
        full_, lo_ = {x: [] for x in range(n)}, 0
        for at_, m_ in enumerate(marks):
            if m_ > lo_:
                full_.update(by_offset(segs[at_], list(range(lo_, m_ + 1))))
            else:
                full_[m_] = segs[at_]
            lo_ = m_ + 1
        segs = [full_[x] for x in range(n)] + [segs[len(marks)]]
    elif obj == "this" and down and not rets_self and (not marks or marks[0] < n) and \
            marks != list(range(n - 1, -2, -1)):
        mode, partial_dtor = "dtor", True
    elif obj == "this" and marks == list(range(n - 1, -2, -1)):
        mode = "dtor"
    else:
        raise Unsupported("EH: state sequence %s" % marks)
    if obj == "glob" and mode != "ctor":
        raise Unsupported("EH: a global's destructor")
    segs, changed_ = [list(x) for x in segs], True
    while changed_:                              # a temporary two segments use that is arithmetic on the parameters:
        changed_, all_ = False, "\n".join("\n".join(x) for x in segs)          # computed in each
        for l_ in [l for x in segs for l in x]:
            m_ = re.match(r"^    (t\d+) = (\(int\)\([^*;]*\));$", l_)
            if not m_ or len(re.findall(r"(?m)^\s+%s = " % m_.group(1), all_)) != 1 or not pure(m_.group(2)) or \
                    re.search(r"\bt\d+|\bv_l\d+|&", m_.group(2)) or sum(
                        bool(re.search(r"\b%s\b" % m_.group(1), "\n".join(x))) for x in segs) < 2 or any(
                        re.search(r"&\(?%s\b" % a_, all_) for a_ in re.findall(r"\ba\d+\b", m_.group(2))):
                continue
            segs = [[re.sub(r"\b%s\b" % m_.group(1), lambda _q: "(%s)" % m_.group(2), l) for l in x if l is not l_]
                    for x in segs]
            changed_ = True
            break
    if os.environ.get("L2C_EHCROSS", "1") == "1":
        if mode == "dtor":
            segs = [[re.sub(r"^(\s+)return [^;]*;$", r"\1return;", l) for l in sg] for sg in segs]
            keep_ = drop_dead("\n".join(l if k_ is None else l for sg in [sg + ["    __EH(%d);" % k2_] for k2_, sg in
                                                                  enumerate(segs)] for k_, l in [(None, x) for x in sg]))
            segs = [x.split("\n")[:-1] if x.endswith("\n") else x.split("\n") for x in
                    re.split(r"    __EH\(\d+\);\n?", keep_)[:len(segs)]]
            segs = [[l for l in sg if l.strip()] for sg in segs]
        segs, decls = own_temps(cross_segments(segs), decls)
    decl_of = {DECL.match(l).group(1): l for l in decls}
    temps_in = lambda seg: set(re.findall(r"\b(t\d+|v_l\d+)\b", "\n".join(seg)))
    G = "g_%08x" % st[0]["addr"] if obj == "glob" else None
    if G:
        em.gl.add(st[0]["addr"])
    base_e = "(int)(self)" if obj == "this" else "(int)%s" % G

    def single_call(seg, add):
        """`[tN = self + K;] ((C_x*)(E))->FUN_x(args);` on the subobject: (callee va, args text, its decl)."""
        seg = [l for l in seg if l.strip()]
        alias = None
        if len(seg) >= 2 and not seg[0].lstrip().startswith("(("):
            m = re.match(r"^\s+(t\d+) = \(int\)\(%s \+ \(int\)%d\);$" % (re.escape(base_e), add), seg[0])
            if not m:
                return None
            alias, seg = m.group(1), seg[1:]
        if len(seg) != 1:
            return None
        m = re.match(r"^\s+(?:(t\d+) = \(int\))?\(\(C_([0-9a-f]{8})\*\)\((.+?)\)\)->FUN_\2\((.*)\);$", seg[0])
        if not m or (m.group(1) and used[m.group(1)] > 1):   # a result assigned to a temporary nobody reads
            return None
        callee, e, args = m.group(2), m.group(3), m.group(4)
        if not (e == alias or (add == 0 and e == base_e)):
            return None
        if re.search(r"\b(t\d+|v_l\d+)\b", args):
            return None
        return int(callee, 16), args
    # segments: which belong to which subobject
    deep = []
    poly, polys, novt, calm, vpn = False, set(), "", set(), []
    if mode == "ctor":

        build = {s: segs[s] for s in range(n)}
        bodyseg, tear = segs[n], {}
    else:
        if partial_dtor:                         # some stores dropped: the code after store m is ~S(m+1) and those
            by_ = {m_: segs[k_ + 1] for k_, m_ in enumerate(marks)}        # below it, down to the next store
            if not marks or marks[0] != n - 1:
                first_ = segs[0]
                segs = [[]] + [first_] + [by_.get(m_, []) for m_ in range(n - 2, -2, -1)]
            else:
                tear_ = {x: [] for x in range(n)}
                ms_ = marks + ([] if marks[-1] == -1 else [None])
                for k_ in range(1, len(marks)):          # after store m: ~S(m+1) down to ~S(m'+2), m' the next store
                    hi_ = marks[k_] + 1
                    lo2_ = marks[k_ + 1] + 2 if k_ + 1 < len(marks) else 0
                    if hi_ > lo2_:
                        tear_.update(by_offset(segs[k_ + 1], list(range(hi_, lo2_ - 1, -1))))
                    else:
                        tear_[hi_] = segs[k_ + 1]
                # (a member above the last state's, destroyed under it: the body)
                while segs[1] and (m_ := re.match(r"^    \(\(C_\w+\*\)\(\((?:int)\)\(\(int\)\(self\) \+ \(int\)"
                                                  r"(\d+)\)\)\)->", segs[1][0])) and int(m_.group(1)) > adds[-1]:
                    tear_.setdefault("body", []).append(segs[1].pop(0))
                lead_ = []
                # between the first store and the second: the body, then ~S(n-1) .. ~S(marks[1]+2)
                if len(marks) > 1 and marks[1] < n - 2 or len(marks) == 1 and (n > 1 or (
                        not ends_vp and os.environ.get("L2C_EHDTOR1", "1") == "1")):
                    lead_, segs[1] = body_lead(segs[1], adds[-1], em, st[-1])
                    if n == 1 and os.environ.get("L2C_EHDTOR1", "1") == "1":
                        lead_, segs[1] = whole_tail(lead_, segs[1])
                    tear_.setdefault("body", []).extend(lead_)
                if len(marks) > 1 and marks[1] < n - 2:
                    tear_.update(by_offset(segs[1], list(range(n - 1, marks[1] + 1, -1))))
                    segs[1] = []
                elif len(marks) == 1 and (n > 1 or lead_):
                    tear_.update(by_offset(segs[1], list(range(n - 1, -1, -1))))
                    segs[1] = []
                segs = [segs[0], tear_.pop("body", []) + segs[1]] + [tear_[x] for x in range(n - 1, -1, -1)]
        pre = [l for l in segs[0] if l.strip()]
        VP = re.compile(r"^\s+\*\(int\*\)\(\(char\*\)\(%s\)\) = \(int\)\(\(int\)g_[0-9a-f]{8}\);$"
                        % re.escape(base_e))
        if len(pre) == 1 and VP.match(pre[0]) and adds[0] == 0:
            poly = True                      # cl's own vptr store at a polymorphic class's destructor entry
            segs[0] = []
        elif pre and all(VPO.match(l) for l in pre) and adds[:len(pre)] == sorted(
                int(VPO.match(l).group(1) or 0) for l in pre) and adds[0] == 0 and \
                os.environ.get("L2C_EHCROSS", "1") == "1":
            polys = set(range(len(pre)))     # several polymorphic bases, each with its vptr
            segs[0] = []
        elif len(pre) > 1 and all(VPO.match(l) for l in pre) and adds[0] == 0 and os.environ.get(
                "L2C_W2STRUCT", "1") == "1" and int(VPO.match(pre[0]).group(1) or 0) == 0 and (
                n == 1 or max(int(VPO.match(l).group(1) or 0) for l in pre) < adds[1]):
            poly = True                      # the first base has several vptrs of its own (0073aae0)
            deep = sorted({int(VPO.match(l).group(1) or 0) for l in pre})
        elif len(pre) > 1 and n == 1 and all(VPO.match(l) for l in pre) and adds[0] == 0 and \
                int(VPO.match(pre[0]).group(1) or 0) == 0 and os.environ.get("L2C_EHVPN", "1") == "1":
            # one base with several vptrs of its own (Spore 0073aae0)
            poly, vpn = True, [int(VPO.match(l).group(1) or 0) for l in pre]
            segs[0] = []
        elif pre:
            raise Unsupported("EH: code before a destructor's first state")
        bodyseg = segs[1]
        last = segs[-1]
        while last and re.match(r"^    return[^;]*;$", last[-1]):
            last.pop()                       # a destructor returns nothing (eax at its ret is left over)
        segs = [[re.sub(r"^(\s+)return [^;]*;$", r"\1return;", l) for l in sg] for sg in segs]
        bodyseg = segs[1]
        tear = {n - 1 - j: segs[2 + j] if 2 + j < len(segs) else [] for j in range(n)}
        build = {}
        if ends_vp and not poly and not polys and adds[0] == 0 and set(ends_vp) <= set(adds) and \
                adds[:len(set(ends_vp))] == sorted(set(ends_vp)) and os.environ.get("L2C_EHCROSS", "1") == "1":
            polys = set(range(len(set(ends_vp))))        # (its own vptr stores at the entry were dead)
            if not (os.environ.get("L2C_W2STRUCT", "1") == "1" and {int(VPO.match(l).group(1) or 0) for l in bodyseg
                                                                   if VPO.match(l)} >= set(ends_vp)):
                novt = "" if own_vt else "__declspec(novtable) "           # (or it has none: the class is abstract)
        if quiet:
            calm |= set(re.findall(r"\bFUN_[0-9a-f]{8}\b", re.sub(r"\(C_\w+\*\)", "", "\n".join(segs[-1]))))
        for m_ in range(n - 1):                          # a store cl dropped: ~S(m+1) throws nothing
            if m_ not in marks and partial_dtor:
                calm |= set(re.findall(r"\bFUN_[0-9a-f]{8}\b", "\n".join(
                    re.sub(r"\(C_\w+\*\)", "", l) for l in tear.get(m_ + 1, []))))
        if polys or poly:
            # a base's destructor starts by storing its vptr: cl writes that one itself
            vp_ = {adds[x] for x in polys or {0}}
            strip_ = lambda ls: [l for l in ls if not (VPO.match(l) and int(VPO.match(l).group(1) or 0) in vp_)]
            if os.environ.get("L2C_EHCROSS", "1") == "1":
                tear = {x: strip_(ls) for x, ls in tear.items()}
                if polys:
                    bodyseg = strip_(bodyseg)
    used = collections.Counter()
    for sg in segs:
        for t in temps_in(sg):
            used[t] += 1
    plain = ", ".join(typed)
    pnames = ", ".join(params)
    cls = "FUN_%08x" % va if obj == "this" else "EW_%08x" % va
    sub, inits = [], []
    for s in range(n):
        add, nxt = adds[s], (adds[s + 1] if s + 1 < n else adds[s] + 4)
        name = "S%d_%08x" % (s, va)
        parts = ["char pad[%d];" % (nxt - add)]
        b = build.get(s, [])
        if any(l.strip() for l in b):
            sc = single_call(b, add)
            if sc:
                cva, args = sc
                nargs = len([a for a in re.split(r",\s*(?![^()]*\))", args) if a.strip()]) if args.strip() else 0
                parts.append("%s(%s);" % (name, ", ".join(["unsigned int"] * nargs)))
                inits.append("m%d(%s)" % (s, args))
                pass                                     # (an unused callee declaration is harmless)
            else:
                if any(used[t] > 1 for t in temps_in(b)):
                    raise Unsupported("EH: a temporary crosses a subobject's construction")
                ds = [decl_of[t] for t in sorted(temps_in(b)) if t in decl_of]
                parts.append("__forceinline %s(%s) {\n%s\n%s\n    }" % (
                    name, ", ".join(["char* self"] + [re.sub(r" (a\d+)$", r"& \1", p_) if re.search(
                        r"&\(?%s\b" % p_.split()[-1], "\n".join(b)) else p_ for p_ in typed]),
                    "\n".join("    " + d for d in ds),
                    "\n".join("    " + l for l in b)))
                inits.append("m%d(%s)" % (s, ", ".join(["(char*)this"] + params)))
        t = tear.get(s)
        if t is not None and any(l.strip() for l in t) and not single_call(t, add):
            if any(used[x] > 1 for x in temps_in(t)):
                raise Unsupported("EH: a temporary crosses a subobject's destruction")
            ds = [decl_of[x] for x in sorted(temps_in(t)) if x in decl_of]
            parts.append("__forceinline ~%s() {\n        char* self = (char*)this - %d;\n%s\n%s\n    }" % (
                name, add, "\n".join("    " + d for d in ds), "\n".join("    " + l for l in t)))
        else:
            if t is not None and any(l.strip() for l in t):
                pass                                     # (an unused callee declaration is harmless)
            parts.append("~%s();" % name if s not in polys else "__forceinline ~%s() {}" % name)
        if poly and s == 0:                  # the vptr is the first 4 bytes
            if nxt - add < 4:
                raise Unsupported("EH: a polymorphic base with no room")
            parts[0] = "char pad[%d];" % (nxt - add - 4) if nxt - add > 4 else ""
            parts.insert(0, "virtual void v0();")
            if len(deep) > 1:
                for q_, o_ in enumerate(deep):
                    e_ = deep[q_ + 1] if q_ + 1 < len(deep) else o_ + 4
                    sub.append("struct V%d_%08x { virtual void v%d();%s };" % (
                        q_, va, q_, " char pad[%d];" % (e_ - o_ - 4) if e_ - o_ > 4 else ""))
                parts[0] = "".join("virtual void v%d(); " % q_ for q_ in range(len(deep)))
                parts[1] = "char pad[%d];" % (nxt - add - deep[-1] - 4) if nxt - add > deep[-1] + 4 else ""
            if vpn:
                at_, bs_ = 0, []
                for o_ in vpn:                   # (each vptr in a base class of its own)
                    sub.append("struct I%d_%08x { %svirtual void i%d(); };" % (
                        o_, va, "", o_))
                    if o_ - at_:
                        sub.append("struct J%d_%08x { char p[%d]; };" % (o_, va, o_ - at_))
                        bs_.append("J%d_%08x" % (o_, va))
                    bs_.append("I%d_%08x" % (o_, va))
                    at_ = o_ + 4
                parts[0], parts[1] = " ".join("virtual void i%d();" % o_ for o_ in vpn), ""
                name += " : " + ", ".join("public " + b_ for b_ in bs_)
        if s in polys:
            if nxt - add < 4:
                raise Unsupported("EH: a polymorphic base with no room")
            parts[0] = "char pad[%d];" % (nxt - add - 4) if nxt - add > 4 else ""
            parts.insert(0, "virtual void v%d();" % s)
        sub.append("struct %s%s { %s };" % (name, " : " + ", ".join(
            "public V%d_%08x" % (q_, va) for q_ in range(len(deep))) if s == 0 and len(deep) > 1 else "", " ".join(parts)))
    owned = set()
    for sgs in list(build.values()) + list(tear.values()):
        owned |= temps_in(sgs) if any(l.strip() for l in sgs) else set()
    bdecls = [d for d in decls if DECL.match(d).group(1) not in owned or used[DECL.match(d).group(1)] > 1]
    blines = [re.sub(r"^(\s+)return [^;]*;$", r"\1return;", l) for l in bodyseg]
    members = (["char p0[%d];" % adds[0]] if adds[0] else []) + ["S%d_%08x m%d;" % (s, va, s) for s in range(n)]
    bases = ""
    if poly:
        members = (["virtual void v%d();" % q_ for q_ in range(len(deep))] if len(deep) > 1 else
                   ["virtual void w0();"]) + members[1:]
        members[:1] = ["virtual void i%d();" % o_ for o_ in vpn] or members[:1]
        bases = " : public S0_%08x" % va
        inits = [("S0_%08x" % va) + x[2:] if x.startswith("m0(") else x for x in inits]
    elif polys:
        members = ["virtual void v%d();" % s for s in sorted(polys)] + members[len(polys):]
        bases = " : " + ", ".join("public S%d_%08x" % (s, va) for s in sorted(polys))
    if "    il2c_late:;" in blines:
        # two members destroyed one after the other, the first while nothing can throw: cl numbers states for both
        # and keeps the second's store only
        at_ = blines.index("    il2c_late:;")
        one, two = blines[:at_], [l for l in blines[at_ + 1:] if not re.match(r"^    return;$", l)]
        if any(used[x] > 1 for x in temps_in(one) & temps_in(two)) or temps_in(one) & temps_in(two):
            raise Unsupported("EH: a temporary crosses a subobject's destruction")
        for k_, (nm_, ls_) in enumerate((("X1", two), ("X2", one))):
            sub.append("struct %s_%08x { char c; __forceinline ~%s_%08x() {\n        char* self = (char*)this - %d;\n%s\n%s\n    } };" % (
                nm_, va, nm_, va, 4 + k_, "\n".join("    " + d for d in decls if DECL.match(d).group(1) in temps_in(ls_)),
                "\n".join("    " + l for l in ls_)))
            members.append("%s_%08x x%d;" % (nm_, va, k_))
        blines, bdecls = [], []
    if not marks:
        # no state store and still a frame: an inlined call that never runs (cl decides the frame before it goes)
        keep_ = "    il2c_eh(0);"
        blines = blines[:-1] + [keep_, blines[-1]] if blines and re.match(r"^    return\b", blines[-1]) else \
            blines + [keep_]
        sub.insert(0, "void il2c_q();\n__forceinline void il2c_eh(int x) { if (x) il2c_q(); }")
    inner = "\n".join(["    char* self = (char*)this;"] * (obj == "this") + bdecls + blines)
    init = (" : " + ", ".join(inits)) if inits else ""
    if obj == "glob":
        if params:
            raise Unsupported("EH: a static initialiser with parameters")
        cdecl = "struct %s%s { %s __forceinline %s()%s {\n%s\n    } };" % (cls, bases, " ".join(members), cls, init,
                                                                       inner)
        fn = 'void __cdecl FUN_%08x(void)\n{\n    ((%s*)%s)->%s::%s();\n}' % (va, cls, G, cls, cls)
    elif mode == "ctor":
        cdecl = "struct %s%s { %s %s(%s); };" % (cls, bases, " ".join(members), cls, plain)
        fn = "%s::%s(%s)%s\n{\n%s\n}" % (cls, cls, plain, init, inner)
    else:
        if params and not tail_:
            raise Unsupported("EH: a destructor with parameters")
        cdecl = "struct %s%s%s { %s ~%s(); };" % (novt, cls, bases, " ".join(members), cls)
        fn = "%s::~%s()\n{\n%s\n}" % (cls, cls, inner)
        if tail_:
            cdecl = "struct %s%s%s { %s __forceinline ~%s() {\n%s\n    } };" % (novt, "D_%08x" % va, bases, " ".join(
                members), "D_%08x" % va, inner)
            fn = "int __fastcall FUN_%08x(char* self, int edx_unused, int %s)\n{\n    ((D_%08x*)(self))->D_%08x::~D_%08x();\n%s\n}" % (
                va, params[0], va, va, va, tail_)
    hd_ = head(em)
    for f_ in calm:
        hd_ = [re.sub(r"^((?:struct C_\w+ \{ )?\w+ (?:__\w+ )?%s\([^;)]*\));" % f_, r"\1 throw();", h_) for h_ in hd_]
    return "\n".join(hd_ + sub + [cdecl]) + "\n\n" + fn + "\n"


def _placement_copies(stmts, off, state):
    """The statements without cl's stores of a placement address in the home of the parameter at off: the last one in
    front of a mark that enters the state, no call between. Any other store there is the source's: a variable that
    shares the home (`end = move(..)` in a vector's insertion; it was dropped with them, and the parameter's old value read)."""
    store, last = re.compile(r"^\s+\*\(int\*\)&\(a%d\) = \(int\)\(t\d+\);$" % off), None
    gone = set()
    for k, l in enumerate(stmts):
        if store.match(l):
            last = k
        elif re.match(r"^\s*__EH\(%d\);$" % state, l):
            if last is not None:
                gone.add(last)
            last = None
        elif re.search(r"\bFUN_|->|\)\(|__EH\(", l):
            last = None
    return [l for k, l in enumerate(stmts) if k not in gone]


def eh_scoped(lf, il, this_alias, img, va, params, ret, typed):
    """The general writer of EH states as scopes (eh_scopes.py), for what eh_unit refuses: the C++, or None with the
    reason in lf.eh_scope_why. L2C_EHSCOPES=0: off."""
    global _LAST_EM
    if os.environ.get("L2C_EHSCOPES", "1") != "1" or lf.eh["tries"]:
        return None
    import eh_scopes
    em = LiftEmitter(il, params, ret, set(), {})
    em.img = img
    em.lang_c, em.this_alias, em.self_va = False, this_alias, va
    em.ptypes = {p: t.rsplit(" ", 1)[0] for p, t in zip(params, typed)}
    body = em.body()
    body = re.sub(r"(?m)^(\s*)__EH\((-?\d+)\);$", r"\1/* EH state \2 */;", body)
    body = drop_dead(nest_calls(body))
    body = drop_unused_decls(size_addressed_locals(fold_aggregates(frame_objects(body, lf), lf), lf))
    body = re.sub(r"(?m)^(\s*)/\* EH state (-?\d+) \*/;?$", r"\1__EH(\2);", body)
    lines = body.split("\n")
    stmts = eh_tidy([l for l in lines[1:-1] if not DECL.match(l)])
    decls = [l for l in lines[1:-1] if DECL.match(l)]
    if any(x["kind"] == "pdelete" for x in lf.eh["states"]):
        for n_, x in enumerate(lf.eh["states"]):         # cl's own copy of the placement address
            if x.get("off2"):
                stmts = _placement_copies(stmts, x["off2"], n_)
        stmts, decls = _params_for_copies(stmts, decls, True)
    body = "\n".join(["{"] + decls + stmts + ["}"])
    if os.environ.get("L2C_EHDEGOTO", "0") != "0" and degoto.HAS_GOTO.search(body):
        # the gotos first, the scopes after (the k-th rewrite): the destructors' copies come out as plain ifs
        try:
            vs_ = degoto.variants("void f()\n" + body + "\n")
            body = vs_[min(int(os.environ["L2C_EHDEGOTO"]), len(vs_)) - 1][1].split("\n", 1)[1].rstrip("\n")
        except degoto.Fail as ex:
            lf.eh_scope_why = str(ex)
            return None
    keep, _LAST_EM = _LAST_EM, em
    try:
        t = eh_scopes.scopes(lf, em, va, params, typed, lambda e: heads(e, False, cxx=True), body,
                             dict(pure=pure, sig=_eh_sig, drop_dead=lambda b: drop_unused_decls(drop_dead(b)), split=lambda s: [x.strip() for x in re.split(
                                    r",\s*(?![^()]*\))", s) if x.strip()]),
                             guards=os.environ.get("L2C_EHGUARD") == "1")
        if getattr(em, "self_assigned", False):
            t = re.sub(r"(?m)^(\w+ __fastcall FUN_%08x\()char\* self" % va, r"\1int self", t)
        if ret == "bool":
            m = re.search(r"(?m)^bool __\w+ FUN_%08x\(" % va, t)
            t = bool_vars(t[:m.start()] + 'extern "C" ' + t[m.start():])     # (the callees' declarations too)
            at = t.index('extern "C" bool ', m.start() - 40 if m.start() > 40 else 0)
            t = t[:at] + bool_flags(t[at + len('extern "C" '):])
        return t
    except eh_scopes.Fail as ex:
        lf.eh_scope_why, _LAST_EM = str(ex), keep
        return None


def eh_local_nested(lf, em, va, typed, head, stmts, decls, name, off):
    """eh_local's object inside a block (`if (c) { L v(args); ..; }`: Spore 00719c60): both state marks at one
    indentation, the constructor the last call before state 0 (cl schedules arithmetic between them), its
    result (`this`) the object's address, the destructor right after state -1 and the block's last statement, so
    the block's end is the object's scope. None when the shape differs."""
    mk = [(k, re.match(r"^(\s+)__EH\((-?\d+)\);$", l)) for k, l in enumerate(stmts)]
    mk = [(k, m) for k, m in mk if m]
    if [m.group(2) for _k, m in mk] != ["0", "-1"] or mk[0][1].group(1) != mk[1][1].group(1):
        return None
    ind = mk[0][1].group(1)
    (k0, _m0), (k1, _m1) = mk
    CALL = r"^%s(?:(t\d+) = \(int\))?\(\(C_([0-9a-f]{8})\*\)\(\(int\)\(&%s\)\)\)->FUN_\2\((.*)\);$" % (ind, name)
    c = None
    for q in range(k0 - 1, -1, -1):
        l = stmts[q]
        if len(l) - len(l.lstrip(" ")) != len(ind):
            return None                                # left the block (or entered a nested one)
        if re.match(CALL, l):
            c = q
            break
        if not pure(l):
            return None                                # another call between: not the object's construction
    if c is None:
        return None
    ctor = re.match(CALL, stmts[c])
    if re.search(r"\b(t\d+|v_l\d+)\b", ctor.group(3)):
        return None
    dtor = re.match(CALL, stmts[k1 + 1]) if k1 + 1 < len(stmts) else None
    if not dtor or dtor.group(3).strip() or dtor.group(1):
        return None
    nxt = stmts[k1 + 2] if k1 + 2 < len(stmts) else ""
    if len(ind) == 4:
        if any(not re.match(r"^    return[^;]*;$", l) for l in stmts[k1 + 2:] if l.strip()):
            return None
    elif not (nxt.strip().startswith("}") and len(nxt) - len(nxt.lstrip(" ")) < len(ind)):
        return None                                    # the destructor ends its block: the object's scope
    above = sorted(o for o in lf.frame_offsets() if o > off) + [lf.eh["node"]]
    size = min(o for o in above if o > off) - off
    args = ctor.group(3)
    nargs = len([a for a in re.split(r",\s*(?![^()]*\))", args) if a.strip()]) if args.strip() else 0
    cls = "L_%08x" % va
    pad = "int pad[%d];" % (size // 4) if size % 4 == 0 else "short pad[%d];" % (size // 2) if size % 2 == 0 else \
        "struct { int a; } pad[%d]; char pb[%d];" % (size // 4, size % 4)
    sub = "struct %s { %s %s(%s); ~%s(); };" % (cls, pad, cls, ", ".join(["unsigned int"] * nargs), cls)
    decl = "%s%s %s%s;" % (ind, cls, name, "(%s)" % args if nargs else "")
    out = stmts[:c] + [decl] + stmts[c + 1:k0] + stmts[k0 + 1:k1] + stmts[k1 + 2:]
    if ctor.group(1):                                  # the constructor's result is `this`: the object's address
        out = [re.sub(r"\b%s\b" % ctor.group(1), "(int)(&%s)" % name, l) for l in out]
        decls = [d for d in decls if DECL.match(d).group(1) != ctor.group(1)]
    decls = [d for d in decls if DECL.match(d).group(1) != name]
    sig = _eh_sig(lf, va, typed)
    return "\n".join(head(em) + [sub]) + "\n\n" + sig + "{\n" + "\n".join(decls + out) + "\n}\n"


def eh_local(lf, em, va, params, typed, head):
    """One state on a local object: `((C_x*)&v_lN)->ctor(args); [state 0] ... [state -1] ((C_y*)&v_lN)->dtor();
    return;` is `{ L v_lN(args); ... }` with L's constructor and destructor out of line (stand-ins whose calls
    are relocations). The object's size is the gap to the next frame item above it."""
    st = lf.eh["states"]
    if len(st) != 1 or st[0]["off"] >= 0:
        raise Unsupported("EH: %d local states%s" % (len(st), " (a by-value argument)" if st[0]["off"] >= 0 else ""))
    off = st[0]["off"]
    name = "v_l%d" % -off
    body = drop_dead(em.body())
    lines = body.split("\n")[1:-1]
    decls = [l for l in lines if DECL.match(l)]
    stmts = eh_tidy([l for l in lines if not DECL.match(l)])
    text = "\n".join(stmts)
    # temporaries that only hold &v_lN are the object's address
    for m in re.finditer(r"(?m)^\s+(t\d+) = \(int\)\(\(int\)&%s\);$" % name, text):
        t = m.group(1)
        if len(re.findall(r"\b%s = " % t, text)) == 1:
            stmts = [x for x in stmts if not re.match(r"^\s+%s = \(int\)\(\(int\)&%s\);$" % (t, name), x)]
            stmts = [re.sub(r"\b%s\b" % t, "(int)(&%s)" % name, x) for x in stmts]
    marks = [k for k, l in enumerate(stmts) if re.match(r"^    __EH\(-?\d+\);$", l)]
    if [stmts[k].strip() for k in marks] == ["__EH(0);"] or (
            [stmts[k].strip() for k in marks] == ["__EH(0);", "__EH(-1);"] and
            not re.match(r"^    (?:(t\d+) = \(int\))?\(\(C_", stmts[marks[1] + 1] if marks[1] + 1 < len(stmts) else "")):
        return eh_local_inline(lf, em, va, params, typed, head, stmts, decls, marks, off)
    if [stmts[k].strip() for k in marks] != ["__EH(0);", "__EH(-1);"]:
        nested = eh_local_nested(lf, em, va, typed, head, stmts, decls, name, off)
        if nested:
            return nested
        raise Unsupported("EH: local state sequence")
    k0, k1 = marks
    CALL = r"^    (?:(t\d+) = \(int\))?\(\(C_([0-9a-f]{8})\*\)\(\(int\)\(&%s\)\)\)->FUN_\2\((.*)\);$" % name
    ctor = re.match(CALL, stmts[k0 - 1]) if k0 else None
    if not ctor or re.search(r"\b(t\d+|v_l\d+)\b", ctor.group(3)):
        raise Unsupported("EH: a local's construction is not one call")
    dtor = re.match(CALL, stmts[k1 + 1]) if k1 + 1 < len(stmts) else None
    rest = [l for l in stmts[k1 + 2:] if l.strip()]
    if not dtor or dtor.group(3).strip() or any(not re.match(r"^    return[^;]*;$", l) for l in rest):
        raise Unsupported("EH: a local's destruction is not one call before the return")
    above = sorted(o for o in lf.frame_offsets() if o > off) + [lf.eh["node"]]
    size = min(o for o in above if o > off) - off
    nargs = len([a for a in re.split(r",\s*(?![^()]*\))", ctor.group(3)) if a.strip()]) if ctor.group(3).strip() else 0
    cls = "L_%08x" % va
    pass                                     # (an unused callee declaration is harmless)
    pass                                     # (an unused callee declaration is harmless)
    # an int array: a char array in a local is a /GS buffer (cl adds a cookie)
    pad = "int pad[%d];" % (size // 4) if size % 4 == 0 else "short pad[%d];" % (size // 2) if size % 2 == 0 else \
        "struct { int a; } pad[%d]; char pb[%d];" % (size // 4, size % 4)
    sub = "struct %s { %s %s(%s); ~%s(); };" % (cls, pad, cls, ", ".join(["unsigned int"] * nargs), cls)
    decl = "    %s %s%s;" % (cls, name, "(%s)" % ctor.group(3) if nargs else "")
    out = stmts[:k0 - 1] + [decl] + stmts[k0 + 1:k1] + rest
    decls = [d for d in decls if DECL.match(d).group(1) != name]
    sig = _eh_sig(lf, va, typed)
    return "\n".join(head(em) + [sub]) + "\n\n" + sig + "{\n" + "\n".join(decls + out) + "\n}\n"


def eh_new(lf, em, va, params, typed, head):
    """One state on a `delete` of a frame slot: `p = H->Alloc(SIZE); [state 0] if (p) { r = p->ctor(args);
    [*(int*)p = &vtable; r = p;] } else r = 0; [state -1]` is `r = new N(args)`, N having an inline class
    `operator new` that calls the allocator (cl passes sizeof(N) = SIZE), an out-of-line `operator delete` (the
    funclet's callee; cl calls it if the constructor throws), and an out-of-line constructor (with a derived
    class's inline constructor storing the vptr, when one follows the call)."""
    st = lf.eh["states"]
    if len(st) != 1:
        raise Unsupported("EH: %d delete states" % len(st))
    body = drop_dead(em.body())
    lines = body.split("\n")[1:-1]
    decls = [l for l in lines if DECL.match(l)]
    stmts = eh_tidy([l for l in lines if not DECL.match(l)])
    marks = [k for k, l in enumerate(stmts) if re.match(r"^    __EH\(-?\d+\);$", l)]
    if not marks or stmts[marks[0]].strip() != "__EH(0);" or \
            [stmts[k].strip() for k in marks[1:]] not in ([], ["__EH(-1);"]):
        raise Unsupported("EH: new state sequence")
    k0 = marks[0]
    k1 = marks[1] if len(marks) > 1 else len(stmts)
    A = re.match(r"^    (t\d+) = \(int\)\(\(C_([0-9a-f]{8})\*\)\((\(int\)g_[0-9a-f]{8})\)\)->FUN_\2\("
                 r"\(unsigned int\)\(\(int\)(\d+)\)\);$", stmts[k0 - 1]) if k0 else None
    # or a direct allocator call with the size first and extra arguments: `new (extra..) N(..)`, N's operator
    # new / delete out of line with that many extra parameters
    B = re.match(r"^    (t\d+) = \(int\)FUN_([0-9a-f]{8})\(\(unsigned int\)\(\(int\)\(?(\d+)\)?\)((?:, [^;]*)?)\);$",
                 stmts[k0 - 1]) if k0 and not A else None
    extras = []
    if A:
        p, alloc, heap, size = A.group(1), int(A.group(2), 16), A.group(3), int(A.group(4))
    elif B and st[0].get("extra") is not None:
        p, alloc, heap, size = B.group(1), int(B.group(2), 16), None, int(B.group(3))
        extras = [x.strip() for x in re.split(r",\s*(?![^()]*\))", B.group(4)[2:]) if x.strip()] if B.group(4) else []
        if len(extras) != st[0]["extra"] or re.search(r"\bt\d+\b", B.group(4) or ""):
            raise Unsupported("EH: new's allocator arguments")
        pass                                     # (an unused callee declaration is harmless)
    else:
        raise Unsupported("EH: new without a class allocator call before state 0")
    reg = stmts[k0 + 1:k1]
    txt = "\n".join(reg)
    P = re.escape(p)
    CT = r"(?:(t\d+) = \(int\))?\(\(C_(?P<cv>[0-9a-f]{8})\*\)\(%s\)\)->FUN_(?P=cv)\(([^;]*)\);" % P
    VPS = r"\*\(int\*\)\(\(char\*\)\(%s\)\) = \(int\)\(\(int\)(g_[0-9a-f]{8})\);" % P
    forms = [  # (regex over the region, kind)
        (r"^    (t\d+) = \(int\)\(\(int\)0\);\n    if \(%s != \1\) \{\n        %s\n(?:        %s\n)?"
         r"        \1 = \(int\)\(%s\);\n    \}(?:\n|$)" % (P, CT, VPS, P), "zero"),
        (r"^    if \(%s != \(int\)0\) \{\n        %s\n(?:        %s\n)?(?:        (t\d+) = \(int\)\(%s\);\n)?"
         r"    \} else \{\n        (t\d+) = \(int\)\(\(int\)0\);\n    \}(?:\n|$)" % (P, CT, VPS, P), "else"),
        (r"^    if \(%s != \(int\)0\) \{\n(?:        (t\d+) = \(int\)\(%s\);\n)?        %s\n    \}(?:\n|$)"
         % (P, P, CT.replace("\\(%s\\)\\)->" % P, "\\((?:%s|t\\d+)\\)\\)->" % P)), "stmt"),
        (r"^    if \(%s != \(int\)0\) \{\n        %s\n(?:        %s\n)?        return;\n    \}\n"
         r"    return \(int\)\(\(int\)\(0\)\);(?:\n|$)" % (P, CT, VPS), "ret"),
        # the constructor's result (or p) returned, 0 when p is null: `return new N(..);`
        (r"^    if \(%s != \(int\)0\) \{\n        %s\n(?:        %s\n)?        return(?:;| \(int\)\((?:\1|%s)\);)\n"
         r"    \}\n    return(?:;| \(int\)\(\(int\)\(0\)\);)(?:\n|$)" % (P, CT, VPS, P), "ret"),
    ]
    for rx, kind in forms:
        m = re.match(rx, txt)
        if m:
            break
    else:
        raise Unsupported("EH: new region shape")
    g = m.groups()
    if kind == "zero":
        res, cres, ctor, args, vt = g[0], g[1], g[2], g[3], g[4]
    elif kind == "else":
        cres, ctor, args, vt, res2, res = g[0], g[1], g[2], g[3], g[4], g[5]
        if (res2 or cres) != res:
            raise Unsupported("EH: new result")
    elif kind == "stmt":                     # `if (p) p->ctor(..);`, the result unused: a new statement
        cres, ctor, args, vt, res = g[1], g[2], g[3], None, None
    else:
        cres, ctor, args, vt, res = g[0], g[1], g[2], g[3], None
    if re.search(r"\bt\d+\b", args):
        raise Unsupported("EH: new arguments read temporaries")
    nargs = len([a for a in re.split(r",\s*(?![^()]*\))", args) if a.strip()]) if args.strip() else 0
    pass                                     # (an unused callee declaration is harmless)
    n_ = "N_%08x" % va
    ps = ", ".join(["unsigned int"] * nargs)
    if heap:
        if not any(re.search(r"->FUN_%08x\(" % alloc, l) for l in stmts[:k0 - 1] + stmts[k1:]):
            em.calls[alloc] = em.calls.get(alloc) or {"sigs": set(), "this_sigs": set(), "ret": True}
        em.calls[alloc]["this_sigs"].add(("unsigned int",))
        em.calls[alloc]["ret"] = True
        sub = ["struct %s { int pad[%d]; %s(%s); __forceinline static void* operator new(unsigned int n) { return "
               "(void*)((C_%08x*)(%s))->FUN_%08x(n); } static void operator delete(void*); };" % (
                   n_, size // 4, n_, ps, alloc, heap, alloc)]
    else:
        xp = ", ".join(["unsigned int"] * len(extras))
        sub = ["struct %s { int pad[%d]; %s(%s); static void* operator new(unsigned int, %s); "
               "static void operator delete(void*, %s); };" % (n_, size // 4, n_, ps, xp, xp)]
    if size % 4:
        raise Unsupported("EH: new of %d bytes" % size)
    cls = n_
    if vt:
        cls = "D_%08x" % va
        pl = ", ".join("unsigned int x%d" % q for q in range(nargs))
        sub.append("struct %s : %s { __forceinline %s(%s) : %s(%s) { *(int*)this = (int)%s; } };" % (
            cls, n_, cls, pl, n_, ", ".join("x%d" % q for q in range(nargs)), vt))
        em.gl.add(int(vt[2:], 16))
    e = "(int)(new %s%s(%s))" % ("(%s) " % ", ".join("(unsigned int)(%s)" % x for x in extras) if extras else "",
                                 cls, args)
    sig = _eh_sig(lf, va, typed)
    if kind == "ret" and sig.startswith("void "):
        kind = "stmt"                            # (the function's value not returned: the void reading)
    new_lines = ["    return %s;" % e] if kind == "ret" else ["    %s;" % e] if kind == "stmt" else \
        ["    %s = %s;" % (res, e)]
    tail = [l for l in txt[m.end():].split("\n") if l.strip()]
    out = stmts[:k0 - 1] + new_lines + tail + stmts[k1 + 1:]
    used = set(re.findall(r"\b(t\d+)\b", "\n".join(out)))
    decls = [d for d in decls if DECL.match(d).group(1) in used]
    return "\n".join(head(em) + sub) + "\n\n" + sig + "{\n" + "\n".join(decls + out) + "\n}\n"


def eh_try(lf, em, va, params, typed, head):
    """try / catch without destructor states: the code between the store of the try's state and the store of -1
    is `try { .. } catch (...) { handler }`. Only rethrowing catch(...) handlers so far (`throw;`)."""
    tries, st = lf.eh["tries"], lf.eh["states"]
    if len(tries) != 1 or any(x["kind"] != "none" for x in st):
        raise Unsupported("EH: %d try blocks with %s states" % (len(tries), "/".join(sorted({x["kind"] for x in st}))))
    t = tries[0]
    # the caught type is in FuncInfo, not in the function's bytes: any catch is written catch (...); a bound
    # catch object (dispCatchObj) would be a frame slot of its own
    if t["low"] != t["high"] or len(t["catches"]) != 1 or t["catches"][0]["disp"]:
        raise Unsupported("EH: a try other than one catch without an object")
    hd = t["catches"][0]["handler"]
    body = drop_dead(em.body())
    lines = body.split("\n")[1:-1]
    decls = [l for l in lines if DECL.match(l)]
    stmts = eh_tidy([l for l in lines if not DECL.match(l)])
    # a catch that resumes at code of its own (`catch (...) { return false; }`): that code is the catch body
    catch_code = []
    rm = next((k for k, l in enumerate(stmts) if l.strip() == "__EHRESUME;"), None)
    if rm is not None:
        if stmts[rm] != "    __EHRESUME;" or not any(re.match(r"^    return\b", l) for l in stmts[rm + 1:]):
            raise Unsupported("EH: a catch's own code that does not return")
        catch_code = [l for l in stmts[rm + 1:] if l.strip()]
        stmts = stmts[:rm]
        if not any(l.strip() == "__EH(-1);" for l in stmts):
            stmts = stmts + ["    __EH(-1);"]       # the try returns from inside: it ends with the function
    marks = [k for k, l in enumerate(stmts) if re.match(r"^\s*__EH\(-?\d+\);$", l)]
    if [stmts[k].strip() for k in marks] != ["__EH(%d);" % t["low"], "__EH(-1);"]:
        raise Unsupported("EH: try state sequence %s" % [stmts[k].strip() for k in marks])
    ind = lambda l: len(l) - len(l.lstrip())
    k0, k1 = marks
    if ind(stmts[k1]) < ind(stmts[k0]):
        # the try is inside a block and cl merged its -1 store to after the join (`if (..) { try {..} catch }`):
        # end the try with that block, when only closing braces lie between
        j = next(q for q in range(k0 + 1, len(stmts)) if ind(stmts[q]) < ind(stmts[k0]))
        if any(stmts[q].strip() != "}" for q in range(j, k1)):
            raise Unsupported("EH: a try's end is not its block's end")
        stmts = stmts[:j] + [" " * ind(stmts[k0]) + "__EH(-1);"] + stmts[j:k1] + stmts[k1 + 1:]
    elif ind(stmts[k1]) != ind(stmts[k0]):
        raise Unsupported("EH: try state stores at different depths")
    # a variable live across the try lives in memory; a copy of a parameter written back to the parameter's
    # home (`*(int*)&(a8) = t1008;`) is the parameter itself in the source
    text = "\n".join(stmts)
    for m in re.finditer(r"(?m)^\s+\*\(int\*\)&\((a\d+)\) = \(int\)\((t\d+)\);$", text):
        a, tx = m.group(1), m.group(2)
        if re.search(r"(?m)^\s+%s = \(int\)\(\(int\)\(%s\)\);$" % (tx, a), text):
            stmts = [x for x in stmts if not re.match(r"^\s+(\*\(int\*\)&\(%s\) = \(int\)\(%s\)|%s = \(int\)\(\(int\)"
                                                     r"\(%s\)\));$" % (a, tx, tx, a), x)]
            stmts = [re.sub(r"\b%s\b" % tx, a, x) for x in stmts]
    # `v_lN = self;` once: cl's own spill of `this` for the handler, not a source variable
    text = "\n".join(stmts)
    for m in re.finditer(r"(?m)^\s+(v_l\d+) = \(int\)\(\(int\)\(self\)\);$", text):
        v = m.group(1)
        if len(re.findall(r"\b%s = " % v, text)) == 1 and not re.search(r"&\(?%s\b" % v, text):
            stmts = [x for x in stmts if x.strip() != m.group(0).strip()]
            stmts = [re.sub(r"\b%s\b" % v, "(int)(self)", x) for x in stmts]
            decls = [d for d in decls if not re.search(r" %s;$" % v, d)]
            lf.eh["self_spill"] = -int(v[3:])
    stmts, decls = _inline_single(stmts, decls)
    marks = [k for k, l in enumerate(stmts) if re.match(r"^\s*__EH\(-?\d+\);$", l)]
    k0, k1 = marks
    used = set(re.findall(r"\b(t\d+)\b", "\n".join(stmts + catch_code)))
    decls = [d for d in decls if DECL.match(d).group(1) in used or not DECL.match(d).group(1).startswith("t")]
    pad = " " * (len(stmts[k0]) - len(stmts[k0].lstrip()))
    # a temporary assigned in the try, not read after it, is a variable of its own there (lift2il's webs join
    # the zero register with a call result that reaches the same ret): one variable live across the try would
    # get a memory home
    region, after = stmts[k0 + 1:k1], "\n".join(stmts[k1 + 1:])
    for tq in sorted(set(re.findall(r"(?m)^\s+(t\d+) = ", "\n".join(region)))):
        if re.search(r"\b%s\b" % tq, after):
            continue
        first = next(q for q, l in enumerate(region) if re.search(r"\b%s\b" % tq, l))
        if not re.match(r"^\s+%s = " % tq, region[first]) or re.search(r"\b%s\b" % tq,
                                                                      region[first].split("=", 1)[1]):
            continue                         # read before written in the try: the outer value
        region = [re.sub(r"\b%s\b" % tq, tq + "e", l) for l in region]
        decls.append("    int %se;" % tq)
    # `t = load; v1 = t; v2 = t; .. f(.., t)` in a try: the source's values are the frame copies (an iterator
    # returned, then passed by value): `v1 = load; v2 = v1; f(.., v2)`. A variable t would get its own home.
    changed = True
    while changed:
        changed = False
        for q, l in enumerate(region):
            m = re.match(r"^(\s+)(t\d+e?) = (\(int\)\(\*\(int\*\)[^;]*\));$", l)
            if not m or not pure(m.group(3)):
                continue
            tq = m.group(2)
            if re.search(r"\b%s\b" % tq, after) or len(re.findall(r"(?m)^\s+%s = " % tq, "\n".join(region))) != 1:
                continue
            j, copies = q + 1, []
            while j < len(region) and re.match(r"^%s(v_l\d+) = \(int\)\(%s\);$" % (re.escape(m.group(1)), tq), region[j]):
                copies.append(re.match(r"^\s+(v_l\d+)", region[j]).group(1))
                j += 1
            if not copies:
                continue
            new = [m.group(1) + "%s = %s;" % (copies[0], m.group(3))] + \
                [m.group(1) + "%s = (int)(%s);" % (c, p_) for p_, c in zip(copies, copies[1:])]
            region = region[:q] + new + [re.sub(r"\b%s\b" % tq, copies[-1], x) for x in region[j:]]
            decls = [d for d in decls if not re.search(r" %s;$" % tq, d)]
            changed = True
            break
    stmts = stmts[:k0 + 1] + region + stmts[k1:]
    stmts, decls = _inline_single(stmts, decls)
    marks = [k for k, l in enumerate(stmts) if re.match(r"^\s*__EH\(-?\d+\);$", l)]
    k0, k1 = marks
    inner = ["    " + l for l in stmts[k0 + 1:k1]]
    # the handler reads these frame slots: the variables whose memory homes they are (EH internals excluded)
    internal = {lf.eh["node"] + d for d in (-4, 0, 4, 8, 12)}
    alltext = "\n".join(stmts + decls)
    names, own = [], []
    for off in hd["reads"]:
        if off in internal:
            continue
        nm = "a%d" % off if off >= 4 else "v_l%d" % -off
        if off == lf.eh.get("self_spill"):
            names.append("(int)(self)")
        elif nm in params or re.search(r"\b%s\b" % nm, alltext):
            names.append("(int)(%s)" % nm)
        elif off < 0:
            own.append(nm)                   # a slot only the handler uses: the catch block's own local
            names.append("(int)&%s" % nm)
        else:
            raise Unsupported("EH: the catch reads an argument slot %d" % off)
    use = ["        int %s;" % n for n in own] + \
        (["        __lift_catch_use(%s);" % ", ".join(names)] if names else [])
    handler = use + (["        throw;"] if hd["kind"] == "rethrow" else ["    " + l for l in catch_code])
    handler = [pad[4:] + h for h in handler]
    out = stmts[:k0] + [pad + "try {"] + inner + [pad + "} catch (...) {"] + handler + [pad + "}"] + stmts[k1 + 1:]
    em_head = head(em) + (["void __lift_catch_use(...);"] if names else [])
    sig = _eh_sig(lf, va, typed)
    text = "\n".join(decls + out)
    # named automatics are laid out in name order, the first name lowest (frame.md): name each frame variable so
    # the order of names is the order of the retail slots, lowest address first
    text = re.sub(r"\bv_l(\d+)\b", lambda m: "vf_%04d" % (5000 - int(m.group(1))), text)
    return "\n".join(em_head) + "\n\n" + sig + "{\n" + text + "\n}\n"
    sig = _eh_sig(lf, va, typed)
    return "\n".join(head(em)) + "\n\n" + sig + "{\n" + "\n".join(decls + out) + "\n}\n"


def _inline_single(stmts, decls):
    """A temporary written and then read once, by the next statement at the same depth: the source has the
    expression there (a temporary live in a try gets a memory home). A pure value goes into any use; a call only
    into a store of exactly its result."""
    changed = True
    while changed:
        changed = False
        text = "\n".join(stmts)
        for q in range(len(stmts) - 1):
            m = re.match(r"^(\s+)(t\d+e?) = (\(int\)[^;]*);$", stmts[q])
            if not m:
                continue
            tq = m.group(2)
            nxt = stmts[q + 1]
            if len(re.findall(r"\b%s\b" % tq, text)) != 2 + len(re.findall(r"(?m)^\s+int %s;$" % tq, text)) or \
                    len(re.findall(r"\b%s\b" % tq, nxt)) != 1 or len(nxt) - len(nxt.lstrip()) != len(m.group(1)):
                continue
            if pure(m.group(3)):
                if nxt.lstrip().startswith("*") and re.search(r"\b%s\b" % tq, nxt.split("=", 1)[0]):
                    continue
            elif not (nxt.lstrip().startswith("*") and re.search(r"= \(int\)\(%s\);$" % tq, nxt)):
                continue                     # a call: only into a store of exactly its result
            stmts[q + 1] = re.sub(r"\b%s\b" % tq, m.group(3), stmts[q + 1])
            stmts.pop(q)
            decls = [d for d in decls if not re.search(r" %s;$" % tq, d)]
            changed = True
            break
    return stmts, decls


def eh_local_inline(lf, em, va, params, typed, head, stmts, decls, marks, off):
    """A local whose constructor and destructor are inline (an RAII guard: `saved = x; x = v; .. x = saved;`).
    The code before state 0 is the constructor, the object's frame slots its members; the stores at the end
    that read what the constructor saved (after the -1 store if there is one, else the last statements before
    the return: cl drops the -1 store when nothing after can throw) are the destructor."""
    k0 = marks[0]
    above = sorted(o for o in lf.frame_offsets() if o > off) + [lf.eh["node"]]
    size = min(o for o in above if o > off) - off
    fields = sorted({-int(n) for n in re.findall(r"\bv_l(\d+)\b", "\n".join(stmts)) if off <= -int(n) < off + size})
    if not fields or any((f - off) % 4 for f in fields):
        raise Unsupported("EH: an inline local's members")
    # the code before state 0, as top-level statements with their nested blocks; the object's construction is the
    # trailing ones that touch its members (or a temporary stored in one), the rest is the function's own code
    units = []
    for l in stmts[:k0]:
        if not l.strip():
            continue
        if l.startswith("    ") and not l.startswith("     ") and not (units and l.strip().startswith("}")):
            units.append([l])
        elif units:
            units[-1].append(l)
        else:
            raise Unsupported("EH: an inline local's construction is not straight-line")
    saved = {}                                # constructor temporary -> the member it was stored in
    for u in units:
        m = re.match(r"^    v_l(\d+) = \(int\)\((t\d+)\);$", u[0])
        if m and len(u) == 1 and off <= -int(m.group(1)) < off + size:
            saved[m.group(2)] = -int(m.group(1))
    touches = lambda u: any(re.search(r"\bv_l%d\b" % -f, l) for f in fields for l in u) or \
        any(re.search(r"\b%s\b" % t, l) for t in saved for l in u)
    j = len(units)
    while j and touches(units[j - 1]):
        j -= 1
    pre = [l for u in units[:j] for l in u]
    ctor = [l for u in units[j:] for l in u]
    if not ctor:
        raise Unsupported("EH: an inline local's construction is not straight-line")
    if not pre and any(not l.startswith("    ") or l.startswith("     ") for l in ctor) and \
            not re.match(r"^    (t\d+) = \(int\)\(", ctor[0]):
        raise Unsupported("EH: an inline local's construction is not straight-line")
    # `t = (int)(expr); v_lN = (int)(t); ...` with expr reading the function's values: the constructor's argument
    # (`L obj(expr)`, a smart pointer taking ownership of a value: `intrusive_ptr<T> p(x)`)
    carg = None
    m = re.match(r"^    (t\d+) = \(int\)\((.*)\);$", ctor[0])
    if m and m.group(1) in saved and re.search(r"\b(a\d+|self|t\d+)\b", m.group(2)) and \
            len(re.findall(r"(?m)^\s+%s = " % m.group(1), "\n".join(stmts))) == 1:
        carg = m.group(2)
        ctor = ["    %s = (int)(p0);" % m.group(1)] + ctor[1:]
    rest = stmts[k0 + 1:]
    if len(marks) > 1:
        k1 = marks[1] - k0 - 1
        tail = [l for l in rest[k1 + 1:] if l.strip()]
        body = rest[:k1]
        dtor = [l for l in tail if not re.match(r"^    return\b", l)]
        ret = [l for l in tail if re.match(r"^    return\b", l)]
        # the return value loaded after the destructor's call (`call ~L; mov al, [esp+0xb]`): the function's
        # `return v;`, not the destructor's (Spore 006bcd70)
        while dtor and ret:
            m = re.match(r"^    (t\d+) = (.*);$", dtor[-1])
            if not m or not re.fullmatch(r"[()\w ]*", m.group(2)) or \
                    re.search(r"[A-Za-z_]\w*\s*\((?!\s*\w+\s*\))", m.group(2)) or \
                    not any(re.search(r"\b%s\b" % m.group(1), l) for l in ret):
                break
            ret = [re.sub(r"\b%s\b" % m.group(1), lambda _m: "(" + m.group(2) + ")", l) for l in ret]
            dtor.pop()
    else:
        if not rest or not re.match(r"^    return\b", rest[-1]):
            raise Unsupported("EH: an inline local without a final return")
        ret, body, dtor = [rest[-1]], rest[:-1], []
        refs = set(saved) | {"v_l%d" % -f for f in fields}
        while body and body[-1].startswith("    *") and not body[-1].startswith("     ") and \
                any(re.search(r"\b%s\b" % x, body[-1].split("=", 1)[1]) for x in refs) and \
                not PURE_CALL.search(body[-1].split("=", 1)[1]):
            dtor.insert(0, body.pop())
    if not dtor:
        raise Unsupported("EH: an inline local's destruction not found")
    mem = lambda f: "m%d" % (f - off)
    # the destructor's own temporaries: fresh names, declared in it
    dt = sorted(set(re.findall(r"\b(t\d+)\b", "\n".join(dtor))) - set(saved))
    dtor = [re.sub(r"\b(%s)\b" % "|".join(dt), r"\1d", l) for l in dtor] if dt else dtor
    ddecls = ["        int %sd;" % t for t in dt]
    def to_member(l):
        for t, f in saved.items():
            l = re.sub(r"\b%s\b" % t, mem(f), l)
        return re.sub(r"\bv_l(\d+)\b", lambda m: mem(-int(m.group(1))) if off <= -int(m.group(1)) < off + size
                      else m.group(0), l)
    ctemps = set(re.findall(r"\b(t\d+)\b", "\n".join(ctor)))
    outside = "\n".join(pre + body + ret)
    obj = "v_l%d" % -off
    for t in sorted(ctemps):
        # a temporary the constructor stored in a member and nothing writes again: the function reads the member
        if t in saved and re.search(r"\b%s\b" % t, outside) and \
                len(re.findall(r"(?m)^\s+%s = " % t, "\n".join(stmts))) == 1:
            body = [re.sub(r"\b%s\b" % t, "v_l%d" % -saved[t], l) for l in body]     # the member's slot: named
            ret = [re.sub(r"\b%s\b" % t, "v_l%d" % -saved[t], l) for l in ret]       # obj.mN below
            outside = "\n".join(pre + body + ret)
    if any(re.search(r"\b%s\b" % t, outside) for t in ctemps) or re.search(r"\b(a\d+|self)\b", "\n".join(ctor + dtor)) or \
            any(not off <= -int(n) < off + size for n in re.findall(r"\bv_l(\d+)\b", "\n".join(ctor + dtor))):
        raise Unsupported("EH: an inline local's code reads the function's values")
    cdecls = ["        int %s;" % t for t in sorted(ctemps - set(saved))] if ctemps - set(saved) else []
    cls = "L_%08x" % va
    members = []
    for q in range(0, size, 4):
        members.append("int %s;" % mem(off + q))
    cbody = [to_member(l) for l in ctor]
    cbody = [l for l in cbody if not re.match(r"^\s*(m\d+) = \(int\)\(\1\);$", l)]
    sub = "struct %s {\n    %s\n    __forceinline %s(%s) {\n%s\n    }\n    __forceinline ~%s() {\n%s\n    }\n};" % (
        cls, " ".join(members), cls, "int p0" if carg else "", "\n".join(cdecls + ["    " + l for l in cbody]),
        cls, "\n".join(ddecls + ["    " + to_member(l) for l in dtor]))
    body = [re.sub(r"\bv_l(\d+)\b", lambda m: "%s.%s" % (obj, mem(-int(m.group(1)))) if off <= -int(m.group(1)) <
                   off + size else m.group(0), l) for l in body + ret]
    used = set(re.findall(r"\b(t\d+)\b", "\n".join(pre + body + ([carg] if carg else []))))
    decls = [d for d in decls if (DECL.match(d).group(1) in used) or (DECL.match(d).group(1).startswith("v_l") and
             not off <= -int(DECL.match(d).group(1)[3:]) < off + size)]
    sig = _eh_sig(lf, va, typed)
    return "\n".join(head(em) + [sub]) + "\n\n" + sig + "{\n" + "\n".join(decls + pre + ["    %s %s%s;" % (cls, obj, "(%s)" % carg if carg else "")] + body) + \
        "\n}\n"


def eh_placement(lf, em, va, params, typed, head):
    """One state on a placement delete (`push where; push p; call D`): `[state 0] if (p) p->ctor(args);` is
    `new ((void*)p) P(args)`, P with an inline placement operator new (throw() when cl null-checks the result)
    and an out-of-line placement operator delete (the funclet's callee: cl calls it if the constructor
    throws)."""
    st = lf.eh["states"]
    if len(st) != 1:
        raise Unsupported("EH: %d placement states" % len(st))
    body = drop_dead(em.body())
    lines = body.split("\n")[1:-1]
    decls = [l for l in lines if DECL.match(l)]
    stmts = eh_tidy([l for l in lines if not DECL.match(l)])
    stmts, decls = _params_for_copies(stmts, decls)
    marks = [k for k, l in enumerate(stmts) if re.match(r"^\s*__EH\(-?\d+\);$", l)]
    if not marks or stmts[marks[0]].strip() != "__EH(0);" or \
            [stmts[k].strip() for k in marks[1:]] not in ([], ["__EH(-1);"]):
        raise Unsupported("EH: placement state sequence")
    k0 = marks[0]
    I = re.match(r"^(\s*)", stmts[k0]).group(1)
    CT = r"^%s\(\(C_(?P<cv>[0-9a-f]{8})\*\)\((?P<p>t\d+|a\d+|\(int\)\(a\d+\))\)\)->FUN_(?P=cv)\((?P<args>[^;]*)\);$" % I
    nxt = stmts[k0 + 1:k0 + 4]
    m0 = re.match(r"^%sif \((t\d+|a\d+|\(int\)\(a\d+\)) == \(int\)0\) goto (L\w+);$" % I, nxt[0]) if nxt else None
    m1 = re.match(r"^%sif \((t\d+|a\d+|\(int\)\(a\d+\)) != \(int\)0\) \{$" % I, nxt[0]) if nxt else None
    if m0 and len(nxt) > 1 and re.match(CT, nxt[1]) and re.match(CT, nxt[1]).group("p") == m0.group(1):
        c, n_used, check = re.match(CT, nxt[1]), 2, True
    elif m1:
        # `if (p) { [t = p;] t->ctor(args); }`
        inner = stmts[k0 + 2:]
        cp = re.match(r"^%s    (t\d+) = \(int\)\(%s\);$" % (I, m1.group(1)), inner[0]) if inner else None
        ctl = inner[1] if cp else inner[0] if inner else ""
        c = re.match(CT.replace("^%s" % I, "^%s    " % I, 1), ctl)
        n_used = (3 if cp else 2) + 1
        if not c or c.group("p") not in (m1.group(1), cp.group(1) if cp else None) or \
                stmts[k0 + n_used] != I + "}":
            raise Unsupported("EH: placement shape")
        check = True
        if cp:                               # write it on p itself
            c = re.match(CT.replace("^%s" % I, "^%s    " % I, 1), ctl.replace("(%s)" % cp.group(1), "(%s)" % m1.group(1)))
    elif nxt and re.match(CT, nxt[0]):
        c, n_used, check = re.match(CT, nxt[0]), 1, False
    else:
        raise Unsupported("EH: placement shape")
    args = c.group("args")
    if re.search(r"\bt\d+\b", args):
        raise Unsupported("EH: placement arguments read temporaries")
    nargs = len([a for a in re.split(r",\s*(?![^()]*\))", args) if a.strip()]) if args.strip() else 0
    pass                                     # (an unused callee declaration is harmless)
    cls = "P_%08x" % va
    sub = "struct %s { int pad[1]; %s(%s); __forceinline static void* operator new(unsigned int, void* w)%s " \
          "{ return w; } static void operator delete(void*, void*); };" % (
              cls, cls, ", ".join(["unsigned int"] * nargs), " throw()" if check else "")
    out = stmts[:k0] + [I + "new ((void*)(%s)) %s(%s);" % (c.group("p"), cls, args)] + \
        [l for l in stmts[k0 + 1 + n_used:] if l.strip() != "__EH(-1);"]
    sig = _eh_sig(lf, va, typed)
    used = set(re.findall(r"\b(t\d+)\b", "\n".join(out)))
    decls = [d for d in decls if DECL.match(d).group(1) in used or not DECL.match(d).group(1).startswith("t")]
    return "\n".join(head(em) + [sub]) + "\n\n" + sig + "{\n" + "\n".join(decls + out) + "\n}\n"


def _params_for_copies(stmts, decls, returns=False):
    """`t = aN;` with aN never read again: t is the parameter (the source's loop advances the parameter; a
    separate variable gets its own home where EH keeps values in memory)."""
    text = "\n".join(stmts)
    for m in list(re.finditer(r"(?m)^\s+(t\d+) = \(int\)\(\(int\)\((a\d+)\)\);$", text)):
        t, a = m.group(1), m.group(2)
        k_ = len(re.findall(r"\b%s\b" % a, text))
        if returns:                              # `return aN;` before the loop too: still the parameter
            k_ -= len(re.findall(r"(?m)^\s+return \(int\)\(\(int\)\(%s\)\);$" % a, text))
        if k_ != 1 or re.search(r"\b%s\b" % a, "\n".join(decls)):
            continue
        stmts = [x for x in stmts if x.strip() != m.group(0).strip()]
        stmts = [re.sub(r"\b%s\b" % t, a, x) for x in stmts]
        decls = [d for d in decls if not re.search(r" %s;$" % t, d)]
        text = "\n".join(stmts)
    return stmts, decls


def bool_callees(text):
    """A callee whose result every call reads as a byte (`(bool)f()`) returns bool: as an int cl tests all of eax
    (`test eax, eax; setne al`)."""
    for m in list(re.finditer(r"(?m)^(?:extern \"C\" |struct C_[0-9a-f]{8} \{ )?int (?:__\w+ )?(FUN_[0-9a-f]{8})\(", text)):
        f = m.group(1)
        calls = re.findall(r"(?:(\(bool\))(?:\(\(C_[0-9a-f]{8}\*\)\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)\)->)?)?(?<!::)\b%s\(" % f,
                           text[m.end():])
        if calls and all(calls):
            text = text[:m.start()] + re.sub(r"\bint ", "bool ", m.group(0), count=1) + text[m.end():]
            return bool_callees(text)
    return text


def arg_loads(text):
    """/O2: the values a call's arguments are, written in the call: `t1 = [p+20]; t2 = p + 28; f(t1, t2)` with t1
    and t2 read there only is `f([p+20], p + 28)`: cl then loads each where it pushes it. None when nothing changes."""
    out, changed = [], False
    occ = collections.Counter(re.findall(r"\bt\d+\b", text))
    DEF = re.compile(r"^(\s+)(t\d+) = (.*);$")
    for l in text.split("\n"):
        m = re.match(r"^(\s+)(?:t\d+ = |v_l\d+ = |return )?.*(?:->\w+|\bFUN_[0-9a-f]{8})\(.*\);$", l)
        if m and not re.match(r"^\s*(extern|struct|virtual)\b", l):
            run = []                                         # the pure assignments right before it
            while out and DEF.match(out[-1]) and pure(DEF.match(out[-1]).group(3)) and \
                    DEF.match(out[-1]).group(1) == m.group(1):
                run.insert(0, out.pop())
            keep = []
            for r in reversed(run):
                t_, e = DEF.match(r).group(2), DEF.match(r).group(3)
                for k_ in reversed(keep):                    # a step of its base between (`p -= 32`): the load from
                    e = e and _past_step(e, k_)              # the stepped pointer (00b5e380), any other write: stays
                if e is None:
                    keep.insert(0, r)
                    continue
                arg = re.search(r"(?<=[(,] )\((?:unsigned )?int\)\(%s\)|(?<=\()\((?:unsigned )?int\)\(%s\)(?=[,)])" % (t_, t_), l)
                # (three occurrences: the declaration, the definition, the argument)
                if occ[t_] == 3 and arg and not any(re.search(r"\b%s\b" % t_, k) for k in keep) and len(e) < 300 and \
                        not (os.environ.get("L2C_ARGREDEF", "1") == "1" and
                             # (`a = [p - 28]; p = p - 32; f(a)`: the load is of the old p, 00b5e380)
                             any(re.search(r"\b%s\b" % DEF.match(k).group(2), e) for k in keep)) and \
                        not re.search(r"\(\((?:il2c_vc\d+|C_\w+)\*\)\(%s\)" % t_, l):
                    l = l[:arg.start()] + arg.group(0).replace("(%s)" % t_, "(%s)" % e) + l[arg.end():]
                    changed = True
                else:
                    keep.insert(0, r)
            out += keep
        out.append(l)
    return drop_unused_decls("\n".join(out)) if changed else None


def _past_step(e, stmt):
    """Expression e as it reads after stmt, an assignment made before it: the same when stmt writes nothing e reads;
    a `[p + N]` in it as `[p + N + K]` for `p = p - K`; None for another write."""
    m = re.match(r"^\s+(\w+) = (.*);$", stmt)
    x = m.group(1) if m else None
    if x is None or not re.search(r"\b%s\b" % x, e):
        return e
    s = re.match(r"^\(int\)\(%s ([-+]) \(int\)\(?(-?\d+)\)?\)$" % x, m.group(2))
    uses = re.findall(r"\(char\*\)\(%s\)(?: [-+] \d+)?(?=\))" % x, e)
    if not s or len(uses) != len(re.findall(r"\b%s\b" % x, e)):
        return None
    k = int(s.group(2)) * (1 if s.group(1) == "+" else -1)

    def g(h):
        n = int((h.group(1) or "0").replace(" ", "")) - k
        return "(char*)(%s)" % x + (" %s %d" % ("-" if n < 0 else "+", abs(n)) if n else "")
    return re.sub(r"\(char\*\)\(%s\)( [-+] \d+)?(?=\))" % x, g, e)


def nothrow_frees(text):
    """An EH unit: the function a container's destructor frees its buffer with (`if (p) if (p[-1]) F(p);`, `if (cap -
    begin > 1) if (begin) F(begin);`) is an operator delete: it throws nothing, so cl stores no state around it."""
    lines, fs = text.split("\n"), set()
    plain = lambda s: re.sub(r"\(int\)|[()]", "", s)
    for k, l in enumerate(lines):
        m = re.match(r"^\s+(?:t\d+ = \(int\))?(FUN_[0-9a-f]{8})\(\(unsigned int\)\((.*)\)\);$", l)
        if not m or k < 2 or "," in m.group(2):
            continue
        arg = plain(m.group(2))
        tests = [plain(x.strip()) for x in (lines[k - 1], lines[k - 2]) if x.strip().startswith("if ") and x.endswith("{")]
        if len(tests) == 2 and any(x.startswith("if %s != " % arg) for x in tests) and any(
                re.search(r"> [12] \{$| - 4 != ", x) or (x.startswith("if %s != " % arg) and not x.endswith("!= 0 {"))
                for x in tests):
            fs.add(m.group(1))
    for f in fs:
        text = re.sub(r"(?m)^(\w+ __cdecl %s\([^;)]*\));$" % f, r"\1 throw();", text)
    return text


def param_homes(text, va):
    """/O2 (and EH) units: a parameter's stack slot that the code stores something else into (`mov edi, [a8]; ..; mov
    [a8], eax; lea eax, [a8]`: cl keeps the parameter in a register and gives its dead home to a local) is a local of
    its own, not an assignment to the parameter: as one the parameter's address leaves, and cl reloads it. Taken where
    the parameter's value lives on in a copy made before the store, or is never read before it. None when no
    parameter has the shape."""
    m = re.search(r"(?m)^[^\n;]*\bFUN_%08x\(([^)]*)\)[^;{]*\n\{\n" % va, text)
    if not m:
        return None
    lines = text[m.end():].split("\n")
    end = next((k for k, l in enumerate(lines) if l == "}"), len(lines))
    ind_ = lambda l: len(l) - len(l.lstrip(" "))
    done = False
    for decl in m.group(1).split(","):
        q = re.match(r"^\s*(int|float) (a\d+)$", decl)
        if not q:
            continue
        a = q.group(2)
        use = re.compile(r"\b%s\b" % a)
        W = next((k for k in range(end) if re.match(r"^\s+(?:\*\([\w ]+\*\)&\(%s\)|%s) = " % (a, a), lines[k])), None)
        if W is None or any(re.search(r"&\(?%s\b" % a, l) for l in lines[:W]):
            continue
        d = ind_(lines[W])
        # W reaches every later read: they lie before its block closes
        close = next((k for k in range(W + 1, end) if lines[k].strip() and ind_(lines[k]) < d), end)
        if any(use.search(l) for l in lines[close:end]):
            continue
        # a read before it that a loop around both makes a later one
        before = [k for k in range(W) if use.search(lines[k])]
        st = []
        for k in range(W):
            s = lines[k].strip()
            while s and st and ind_(lines[k]) <= st[-1][1]:
                st.pop()
            if re.match(r"^(do|while|for)\b.*\{$", s):
                st.append((k, ind_(lines[k])))
        st = [x for x in st if x[1] < d]
        if st and any(k > st[0][0] for k in before):
            continue
        jumps = [k for k in range(end) if re.search(r"\bgoto \w+;", lines[k])]
        if jumps and (d > 4 or jumps[0] < W):
            continue
        copies = [c.group(1) for k in before for c in [re.match(
            r"^\s+(t\d+) = \(\w+\)\((?:\(\w+\)\()?%s\)?\);$" % a, lines[k])] if c]
        if before and not any(re.search(r"\b%s\b" % c, l) for c in copies for l in lines[W + 1:end]):
            continue
        x = "x" + a[1:]
        lhs, rhs = lines[W].split(" = ", 1)
        lines[W] = use.sub(x, lhs) + " = " + rhs
        for k in range(W + 1, end):
            lines[k] = use.sub(x, lines[k])
        lines.insert(0, "    %s %s;" % (q.group(1), x))
        end += 1
        done = True
    return text[:m.end()] + "\n".join(lines) if done else None


def _x87_ret(lf):
    """the type of a function that returns st0: a double shows only where cl would round a float (not under /fp:fast)"""
    return "double" if lift2il.PRECISE[0] and lift2il.x87flow.wide_result(lf.img, lf.va) else "float"


REG_ORDER = ("eax", "ecx", "edx", "ebx", "esi", "edi", "ebp")


def reg_words(img, lf, va):
    """The registers a function takes arguments in where C++ has no such convention (own_regs), in REG_ORDER, or (). The
    general form writes such a function as FUNr_<va>, those registers its first parameters and the stack's words after them,
    and every call of it the same way: caller and callee agree, whoever writes them. A float in xmm0 is "xmm0", a double there
    "xmm0d" (xmmregs.py); a result in xmm0 is the C++ function's own, in st0."""
    if not hasattr(img, "insns"):
        return ()
    import xmmregs
    r = own_regs(img, lf, va, False)
    got = {} if getattr(lf, "od_ret", False) or not lf.xmm_on() else xmmregs.takes(img, va)
    if 16 in got.values():
        raise Unsupported(OWN_REGS + "a vector in an xmm register")
    return tuple(x for x in REG_ORDER if x in r) + tuple(x + "d" * (z == 8) for x, z in got.items())


def still_there(lf, at, r):
    """What register r holds at the call at `at` when the IL does not say: the value the function was entered with, where
    nothing before changes it (the callee takes over an argument of its caller's), else nobody knows"""
    for i in lf.ins:
        if i.address < at and (i.mnemonic == "call" and r in ("eax", "ecx", "edx") or i.mnemonic not in ("push", "pop", "call") and
                               any(lift2il.full(i.reg_name(x)) == r for x in i.regs_access()[1])):
            return "0:1004"
    return "_this:1004" if r == "ecx" else "_a%s:1004" % r


def own_calls(lf, img, il):
    """(the IL with each call of such a function in that order, {callee: its registers})"""
    out, own = [], {}
    for l in il:
        m = re.match(r"^I (\S+) OPCALL (.*?<- )\?FUN_([0-9a-f]{8})@@YAXXZ:1004(.*?)((?: ;.*)?)$", l)
        t = int(m[3], 16) if m else None
        regs = reg_words(img, lf, t) if m and not lf.inside(t) or m and t == lf.va else ()
        if regs:
            args, at = m[4].split(), list(lf.call_regs.get(int(m[1], 16), ()))
            at += [""] * (len(args) - len(at))
            if any(x and x not in REG_ORDER and x[:3] != "xmm" for x in at):
                raise Unsupported(OWN_REGS + "FUN_%08x is given values in %s" % (t, " and ".join(x for x in at if x)))
            has = {x: a for x, a in zip(at, args) if x}
            if any(x[:3] == "xmm" and x[:4] not in has for x in regs):
                raise Unsupported(OWN_REGS + "FUN_%08x is given a float in an xmm register that nothing here says" % t)
            new = [has.get(x[:4]) or still_there(lf, int(m[1], 16), x) for x in regs] + [a for x, a in zip(at, args) if not x]
            by, notes = len(regs) - len(has), []
            for n in m[5].replace(";", " ").split():
                b = re.match(r"^(b[a-z])(\d+)=(.*)$", n)
                if b:
                    n = "%s%d=%s" % (b[1], int(b[2]) + by, b[3])
                if n not in ("thiscall=1", "fastcall=1", "ecxfirst=1", "stdcall=1"):
                    notes.append(n)
            if len(new) > len(regs) and lf.callee_pop(t):
                notes.append("stdcall=1")
            own[t] = regs
            l = "I %s OPCALL %s?FUN_%s@@YAXXZ:1004 %s ; %s" % (m[1], m[2], m[3], " ".join(new), " ".join(notes))
        out.append(l)
    return out, own


def frame_reads(il):
    """the ends of the stack arguments read or written through the address of a local: [t:1004+K] where t is &_lN"""
    at, n = {}, collections.Counter(d.split(":")[0] for l in il if "|" in l for d in l.split("|", 1)[1].split("<-")[0].split())
    for l in il:
        m = re.match(r"^I \S+ OPASSIGN \S+ \S+ \| (t\d+):1004 <- _([al])(\d+):1004 ;.*\bs0=&", l)
        if m and n[m[1]] == 1:
            at[m[1]] = int(m[3]) * (1 if m[2] == "a" else -1)
    ends = {at[t] + int(k) + 4 for l in il for t, k in re.findall(r"\[(t\d+):1004\+(-?\d+)\]", l) if t in at}
    return {e for e in ends if 8 <= e < 0x400}


def wide_temps(il):
    """A register that holds an int here and half of edx:eax there is one temporary with two sizes; in C++ two variables."""
    small = {t for l in il for t in re.findall(r"\b(t\d+):(?:[12]00[124])\b", l)}
    both = {t for l in il for t in re.findall(r"\b(t\d+):[12]008\b", l)} & small
    out = []
    for l in il:
        m = re.match(r"^(I \S+) \S+ \S+ \S+ \| (t\d+):([12])00([1248])\b", l) if both else None
        l = re.sub(r"\b(t\d+)(:[12]008)\b", lambda x: "%s%s" % (x[1] + "8" * 4 if x[1] in both else x[1], x[2]), l)
        out.append(l)
        if m and m[2] in both:
            w = m[2] + "8888"
            out.append("%s OPASSIGN 0 0 | %s:1004 <- %s:1008" % (m[1], m[2], w) if m[4] == "8" else "%s OPASSIGN 0 0 | %s:1008 <- %s:1004" % (m[1], w, m[2]))
    return out


def late_loads(il):
    """(bcN: an object passed by value, its copy constructor called while the arguments are pushed.) An argument the code
    reads after that call is read there in the C++ too: its load goes into the argument, not into a statement before the call."""
    n = collections.Counter(re.findall(r"\bt\d+(?=:)", "\n".join(il)))
    out, k = list(il), 0
    for q, l in enumerate(il):
        m = re.match(r"^I (\S+) OPCALL .*?<- \S+ (.*?) ;.*\bb[cw]\d+=", l)
        if not m:
            continue
        args, k = {a.split(":")[0] for a in m[2].split()}, q - 1
        given = {}                                            # OPARG's temporary: (its line, what it is)
        while k >= 0 and il[k].startswith("I "):
            a = re.match(r"^I \S+ OPARG \S+ \S+ \| (t\d+):\S+ <- (\S+)$", il[k])
            if a and a[1] in args:
                given[a[2].split(":")[0]] = k
            elif " OPCALL " in il[k]:
                break
            k -= 1
        k += 1
        late = [x for x in range(k, q) if il[x].split()[2] != "OPARG"]
        for x in reversed(late):
            a = re.match(r"^I \S+ OPASSIGN \S+ \S+ \| (t\d+):1004 <- (\[\S+\]:1004|\?g_\S+)$", il[x])
            if not a or n[a[1]] != 2 or a[1] not in given:
                break
            out[given[a[1]]] = out[given[a[1]]].replace("<- %s:1004" % a[1], "<- " + a[2])
            out[x] = None
    return [l for l in out if l is not None]


def eh_general(lf, img, va, params, ret, typed, lang_c, od, inl):
    """What the writers above refuse: ehwrite.py, which keeps the behaviour and not the source's shape."""
    global _LAST_EM
    import ehwrite
    # every word of the stack arguments a dword, stored into the frame as it came: which of them are one double, and which are
    # only read through an address the IL works out itself (`lea ebp, [esp-0x70]; mov esi, [ebp+0x7c]`), does not matter then
    top = max([int(p[1:]) + (8 if t.startswith(("double ", "__int64 ")) else 4) for p, t in zip(params, typed)] + [4 + lf.ret_pop] + [
        8 + 4 * w for w in (taken(img, va)[1] if hasattr(img, "insns") else ())] + [o + 4 & ~3 for o in frame_reads(lf.eh_il)])
    params = ["a%d" % o for o in range(4, top, 4)]
    typed = ["int " + p for p in params]
    types = dict.fromkeys(params, "int")
    if ret == "float":
        ret = "double"                               # (st0 as it is)
    first = []

    def emitter(il, params_, ret_):
        em = LiftEmitter(lift2il.temp_names(il, lf), params_, ret_, set(), {})
        em.img, em.lang_c, em.od, em.inl, em.self_va, em.ptypes, em.this_alias = img, lang_c, od, inl, va, types, set()
        em.whole = True
        if first:                                # one unit: what the parts need is declared once
            for k, v in first[0].__dict__.items():
                if k in ("gl", "fnaddr", "calls", "prelude", "prelude_late", "intrin", "tls", "cc_helpers", "intrin_pragma"):
                    setattr(em, k, v)
        first.append(em)
        return em
    ret = "unsigned char" if ret == "bool" else ret
    lf.eh_il, own = own_calls(lf, img, late_loads(wide_temps(lift2il.argument_area(lf, lf.eh_il))))
    mine = reg_words(img, lf, va)
    used = {rs[0] for t, rs in lf.entry_web_regs.items() if len(rs) == 1 and rs[0] in REG_ORDER and any(
        re.search(r"\b(%s|_a%s):" % (t, rs[0]), l) for l in lf.eh_il)}
    used |= {x for x in REG_ORDER if x not in ("ecx", "edx") and any(re.search(r"\b_a%s:" % x, l) for l in lf.eh_il)}
    if used - set(mine) or mine and "ecx" not in mine and any(re.search(r"\b_this:", l) for l in lf.eh_il):
        # (`push ebx; call f`: an argument callregs takes for a saved register)
        mine = tuple(x for x in REG_ORDER if x in used or x in mine or x in ("ecx", "edx") and any(
            ("_this:" if x == "ecx" else "_aedx:") in l for l in lf.eh_il)) + tuple(x for x in mine if x[:3] == "xmm")
    w = ehwrite.Writer(lf, img, va, params, emitter)
    lf.lines = lf.eh_il                              # (`this` may be there for a funclet alone)
    sig = re.sub(r"^\w+ ", ret + " ", _eh_sig(lf, va, typed))              # (ret knows a tail call's result too)
    if mine:
        own[va] = mine
        webs = {rs[0]: t for t, rs in lf.entry_web_regs.items() if len(rs) == 1 and rs[0] in mine and re.match(r"^t\d+$", t)}
        lf.eh_il = [re.sub(r"\b_a(e\w\w)(?=:)", lambda m: webs.get(m[1], m[0]), l) for l in lf.eh_il]
        w = ehwrite.Writer(lf, img, va, params, emitter)
        w.entry = ["    %s = v_a%s;" % (t, x) for x, t in webs.items() if any(re.search(r"\b%s:" % t, l) for l in lf.eh_il)]
        this = any(re.search(r"\b_this:", l) for l in lf.lines)
        sig = "%s %s FUN_%08x(%s)\n" % (sig.split(" __")[0], "__stdcall" if lf.ret_pop else "__cdecl", va, ", ".join(
            ["int self" if x == "ecx" and this else ("int" if x[:3] != "xmm" else "float" if x[4:] == "" else "double") + " v_a" + x[:4]
             for x in mine] + typed))
    head, text = w.write(sig.replace("bool ", "unsigned char ", 1), ret, types)
    for x in mine:
        text = re.sub(r"(?m)^    [\w* ]+ v_a%s;\n" % x[:4], "", text)
    em = _LAST_EM = first[0]
    for q in first[1:]:
        for k, v in q.__dict__.items():
            if v is True and k not in ("od", "inl", "lang_c", "partial"):
                setattr(em, k, True)
            elif isinstance(v, set) and v is not getattr(em, k, None) and k in ("intrin_pragma",):
                setattr(em, k, getattr(em, k, set()) | v)
    if ret != "void":
        text = re.sub(r"\breturn;", "return 0;", text)
    if getattr(em, "self_assigned", False):
        text = re.sub(r"(?m)^(\w[\w ]* __fastcall FUN_%08x\()char\* self" % va, r"\1int self", text)
    if not mine and "int edx_unused" in text and re.search(r"\bv_aedx\b", text):           # (its edx is read: a __fastcall's second argument)
        text = re.sub(r"(?m)^    int v_aedx;\n", "", text).replace("int edx_unused", "int v_aedx", 1)
    ccs = {"e": "==", "ne": "!=", "l": "<", "le": "<=", "g": ">", "ge": ">=", "b": "<", "be": "<=", "a": ">", "ae": ">="}
    helpers = ["__forceinline bool il2c_cc_%s%s(%s a, %s b) { return a %s b; }" % (c, "u" if u else "", t, t, ccs[c])
               for c, u in sorted(em.cc_helpers) for t in ["unsigned int" if u else "int"]]
    if getattr(em, "nz_helper", False):
        helpers.append("template<class T> __forceinline bool il2c_nz(T v) { return v != 0; }")
    lf.eh_general = True
    head = heads(em, lang_c, cxx=not lang_c) + helpers + head
    for f in sorted({int(x, 16) for x in re.findall(r"@@FA([0-9a-f]{8})@@", "\n".join(head) + text)}):
        c = em.calls.get(f)                      # a function's address: declared here when nothing calls it
        if c is None:
            head.insert(0, "void __cdecl FUN_%08x(...);" % f)
        elif c["this_sigs"] and not c["sigs"]:   # (a method's: the bits of the pointer to member)
            r = c.get("fret") or ("bool" if c.get("rts") == {"bool"} else "int" if c["ret"] else "void")
            e = "il2c_mfa((%s (C_%08x::*)(%s))&C_%08x::FUN_%08x)" % (r, f, ", ".join(sorted(c["this_sigs"])[0]), f, f)
            if not any("il2c_mfa(T" in h for h in head):
                head.insert(0, "template<class T> __forceinline int il2c_mfa(T p) { return *(int*)&p; }")
            text, head = text.replace("@@FA%08x@@" % f, e), [h.replace("@@FA%08x@@" % f, e) for h in head]
            continue
        text, head = text.replace("@@FA%08x@@" % f, "&FUN_%08x" % f), [h.replace("@@FA%08x@@" % f, "&FUN_%08x" % f) for h in head]
    text = "\n".join(head) + "\n\n" + text
    for t in own:
        text = re.sub(r"\bFUN_%08x\b" % t, "FUNr_%08x" % t, text)
    lf.own_words = own
    return text


def _eh_sig(lf, va, typed):
    """A plain function's signature in an EH unit: C++ linkage (an extern "C" function is nothrow under /EHsc)."""
    ret = CTYPE[lf.vec_ret_ty] if getattr(lf, "vec_ret_ty", None) else _x87_ret(lf) if lf.float_ret else "__int64" if getattr(lf, "i64_ret", False) else \
        "bool" if (lf.value_rets and lf.byte_rets == lf.value_rets) else "int" if lf.value_ret else "void"
    if any(re.search(r"\b_this:", l) for l in lf.lines):
        return "%s __fastcall FUN_%08x(%s)\n" % (ret, va, ", ".join(["char* self", "int edx_unused"] + typed))
    return "%s %s FUN_%08x(%s)\n" % (ret, "__stdcall" if lf.ret_pop else "__cdecl", va, ", ".join(typed) or "void")


# ---- inlined callee bodies (/O2): a region of the original that is a known leaf callee's body (invert/inlining.py's
# ---- shape match) becomes a call of that callee, defined __forceinline in the unit, so c2 inlines it again ----

INLINE_DB = None          # {"bodies": {shape text: callee va}, "size": {va: size}}: set by the caller (lbench)


def _ins_shape(i):
    m, ops = i.mnemonic, i.op_str
    ops = re.sub(r"\[esp[^]]*\]", "[S]", ops)
    ops = re.sub(r"\b(e?[abcd]x|[abcd][lh]|e?[sd]i|ebp)\b", "R", ops)
    return m + " " + ops


def _callee_body(ins):
    """The callee's body (the instructions an inlined copy keeps) and its inputs: [(register, argument index or
    'this')], from its stack-argument loads and an ecx read before any write."""
    body, inputs, pushes, written = [], [], 0, set()
    for i in ins:
        m = i.mnemonic
        if m == "push":
            pushes += 1
            continue
        if m in ("pop", "ret"):
            continue
        mm = re.match(r"^(e[a-d]x|e[sd]i), dword ptr \[esp(?: \+ (0x[0-9a-f]+|\d+))?\]$", i.op_str)
        if m == "mov" and mm:
            off = int(mm.group(2) or "0", 0) - 4 * pushes
            if off < 4 or off % 4:
                return None, None
            inputs.append((mm.group(1), (off - 4) // 4))
            written.add(mm.group(1))
            continue
        regs = re.findall(r"\b(e[a-d]x|e[sd]i)\b", i.op_str)
        if "ecx" in regs and "ecx" not in written and not (m == "mov" and i.op_str.startswith("ecx,")):
            if ("ecx", "this") not in inputs:
                inputs.append(("ecx", "this"))
        if regs and (m in ("mov", "lea", "movzx", "movsx") or m.startswith("set")) and not i.op_str.startswith("dword ptr") \
                and not i.op_str.startswith(("byte", "word")):
            written.add(regs[0])
        body.append(i)
    return body, inputs


def inline_db_for(corp, img):
    """build_inline_db over a corpus's byte-exact rows (status matched), cached under work/cache."""
    path = os.path.join(os.path.dirname(HERE), "work", "cache", "inlinedb_%s.json" % corp.name)
    key = "%d" % len(corp.rows)
    if os.path.exists(path):
        d = json.load(open(path))
        if d.get("key") == key:
            return d
    d = build_inline_db(img, [r for r in corp.rows if r["status"] == "matched"])
    d["key"] = key
    os.makedirs(os.path.dirname(path), exist_ok=True)
    json.dump(d, open(path, "w"))
    return d


def build_inline_db(img, rows, lo=6, hi=40):
    """Leaf callees (no call, no x87, lo..hi body instructions) among byte-exact rows: their body shapes."""
    bodies, size, masks = {}, {}, {}
    for r in rows:
        if r["size"] > 200:
            continue
        va = int(r["va"], 16)
        ins = img.insns(va, r["size"])
        if not ins or any(i.mnemonic == "call" or i.mnemonic.startswith(("f", "j")) or "xmm" in i.op_str or
                          "fs:" in i.op_str for i in ins):
            continue
        body, inputs = _callee_body(ins)
        if body is None or not lo <= len(body) <= hi:
            continue
        bodies.setdefault("\n".join(_ins_shape(i) for i in body), r["va"])
        size[r["va"]] = r["size"]
        masks[r["va"]] = r["mask"]
    return {"bodies": bodies, "size": size, "mask": masks}


def inline_sites(lf, il, img, flags):
    """Rewrite il: each region of lf's instructions matching a known callee body becomes OPINLINE (the callee's
    lifted C++ as a __forceinline helper). Returns (il, helpers)."""
    db = INLINE_DB
    if not db or not db.get("bodies"):
        return il, []
    shapes = [_ins_shape(i) for i in lf.ins]
    text = "\n".join(shapes) + "\n"
    helpers, done = [], []
    for btxt, cva in sorted(db["bodies"].items(), key=lambda kv: (-kv[0].count("\n"), kv[1])):   # longest first
        if cva == "%08x" % lf.va or (btxt + "\n") not in text:
            continue
        n = btxt.count("\n") + 1
        bl = btxt.split("\n")
        for k0 in range(len(shapes) - n + 1):
            if shapes[k0:k0 + n] != bl or any(a <= k0 < b or a < k0 + n <= b for a, b in done):
                continue
            if len([i for i in lf.ins if i.mnemonic not in ("ret", "push", "pop")]) <= n + 2:
                continue                          # the whole function is that body: nothing to gain
            import corpus as corpusmod
            site = _one_site(lf, il, img, k0, n, int(cva, 16), db["size"][cva], flags,
                             corpusmod.unpack(db["mask"][cva]) if db.get("mask", {}).get(cva) else None)
            if site is None:
                continue
            il, helper = site
            done.append((k0, k0 + n))
            if helper not in helpers:
                helpers.append(helper)
    return il, helpers


INL_WHY = []


def _why(k):
    INL_WHY.append(k)
    return None


def _one_site(lf, il, img, k0, n, cva, csize, flags, cmask=None):
    cins = img.insns(cva, csize)
    body, inputs = _callee_body(cins)
    if body is None or len(body) != n:
        return _why(1)
    reg = {}                                     # callee register -> the caller's, first occurrence
    for ci, i in zip(body, lf.ins[k0:k0 + n]):
        a = re.findall(r"\b(e[a-d]x|e[sd]i|ebp)\b", ci.op_str)
        b = re.findall(r"\b(e[a-d]x|e[sd]i|ebp)\b", i.op_str)
        if len(a) != len(b):
            return _why(2)
        for x, y in zip(a, b):
            if reg.setdefault(x, y) != y:
                pass                              # a callee register reused for another value
    global INLINE_DB
    db, INLINE_DB = INLINE_DB, None
    try:
        ctext, clf = unit(img, cva, csize, cmask, flags=flags)
    except Exception:
        return _why(3)
    finally:
        INLINE_DB = db
    if clf.eh or clf.float_ret:
        return _why(4)
    msig = re.search(r'(?m)^(?:extern "C" )?(\w[\w ]*?) (__\w+) FUN_%08x\((.*)\)\n\{\n' % cva, ctext)
    if not msig:
        return _why(5)
    ret, params = msig.group(1), [p for p in msig.group(3).split(", ") if p and p != "void" and p != "int edx_unused"]
    cbody = ctext[msig.end():].rstrip()
    gdecl = re.findall(r'(?m)^extern "C" unsigned char g_[0-9a-f]{8}\[\];$', ctext[:msig.start()])
    if not cbody.endswith("}") or re.search(r"\bFUN_[0-9a-f]{8}\b|il2c_", cbody):
        return _why(6)                               # (a leaf with no globals: the helper needs no declarations)
    cbody = cbody[:-1]
    # the caller's values of the callee's inputs, at the first region instruction that reads each
    args = []
    for p in params:
        pn = p.split()[-1]
        if pn == "self":
            src = next((r for r, a in inputs if a == "this"), None)
        else:
            src = next((r for r, a in inputs if a == (int(pn[1:]) - 4) // 4), None)
        if src is None:
            args.append("0:1004")                 # a parameter the body does not read
            continue
        if src not in reg:
            return _why(7)
        cr = reg[src]
        k = next((q for q in range(k0, k0 + n) if re.search(r"\b%s\b" % cr, lf.ins[q].op_str)), None)
        if k is None:
            return _why(8)
        args.append("%s:1004" % lf.var_read(k, cr))
    addrs = {i.address for i in lf.ins[k0:k0 + n]}
    lines = [l for l in il]
    pos = [q for q, l in enumerate(lines) if l.startswith("I ") and int(l.split()[1], 16) in addrs]
    if not pos:
        return _why(9)
    defs = set()
    for q in pos:
        mm = re.match(r"^I \w+ \w+ \S+ \S+ \| (.*?) <-", lines[q])
        if mm:
            defs |= {x.split(":")[0] for x in mm.group(1).split() if re.match(r"^t\d+:\w+$", strip_reg(x))}
    dst = ""
    rest = "\n".join(l for q, l in enumerate(lines) if q not in pos)
    if ret != "void":                             # eax's last write in the body: the caller's register there
        j = max((q for q, ci in enumerate(body) if ci.op_str.startswith("eax,")), default=None)
        cw = re.match(r"^(e[a-d]x|e[sd]i)\b", lf.ins[k0 + j].op_str) if j is not None else None
        if cw:
            w = lf.var_written(k0 + j, cw.group(1))
            if re.search(r"\b%s:" % w, rest):
                dst = "%s:1004" % w
    if any(re.search(r"\b%s:" % d, rest) for d in defs if not dst.startswith(d + ":")):
        return _why(11)                               # a value the region computes is read after it
    name = "il2c_inl_%08x" % cva
    a0 = lines[pos[0]].split()[1]
    tys = ",".join(" ".join(p.split()[:-1]).replace(" ", "_") for p in params)
    new = "I %s OPINLINE 0 0 | %s <- %s ; fn=%s tys=%s ret=%s" % (a0, dst, " ".join(args), name, tys or "-",
                                                               ret.replace(" ", "_"))
    out = [l for q, l in enumerate(lines) if q not in pos[1:]]
    out[pos[0]] = new
    helper = "".join(g + "\n" for g in gdecl) + "__forceinline %s %s(%s)\n{%s}" % (
        ret, name, ", ".join(params) or "void", cbody)
    return out, helper



def _float_lit(v, single):
    """The shortest decimal that reads back as v (as float when single); None for nan / inf."""
    if v != v or v in (float("inf"), float("-inf")):
        return None
    for n in range(1, 18):
        t = "%.*g" % (n, v)
        # near FLT_MAX a short decimal can lie past it: cl refuses that float literal (C2177) even where it would
        # round down, so a single's literal must itself be within FLT_MAX (3.402823466e38f)
        if single and abs(float(t)) > 3.4028234663852886e38:
            continue
        if (struct.unpack("<f", struct.pack("<f", float(t)))[0] if single else float(t)) == v:
            break
    t = repr(float(t))                                      # 1000.0, not 1e+03 (same digits, fixed when short)
    if "e" in t:
        m, e = t.split("e")
        t = ("%s.0" % m if "." not in m else m) + "e" + str(int(e))
    elif "." not in t:
        t += ".0"
    return t + ("f" if single else "")


_CONSTMEM = re.compile(r"(?:^|, )dword ptr \[0x([0-9a-f]+)\]$")


def const_ops(ins):
    """The addresses of the floats an operation of two constants reads (`movss xmm0, [a]; subss xmm0, [b]`): as literals
    cl computes `1.0f - 1.19e-7f` itself, so the source read two variables (a dynamic initializer: 0122c390)."""
    out = set()
    if os.environ.get("L2C_CONSTOPS", os.environ.get("L2C_W2STRUCT", "1")) != "1":
        return out
    for k, i in enumerate(ins):
        a = _CONSTMEM.search(i.op_str)
        if not a or i.mnemonic not in ("movss", "fld"):
            continue
        reg = i.op_str.split(",")[0] if i.mnemonic == "movss" else None
        for j in ins[k + 1:k + 4]:
            b = _CONSTMEM.search(j.op_str)
            if b and (j.mnemonic in ("addss", "subss", "mulss", "divss") and j.op_str.startswith(str(reg) + ",") or
                      reg is None and j.mnemonic in ("fadd", "fsub", "fmul", "fdiv", "fsubr", "fdivr")):
                out |= {int(a.group(1), 16), int(b.group(1), 16)}
            elif j.mnemonic == "xorps" and "xmmword ptr [0x" in j.op_str and j is ins[k + 1] and j.op_str.startswith(str(reg) + ","):
                out.add(int(a.group(1), 16))               # `-x` of a variable: cl negates a literal itself (00409c00)
                break
            else:
                break
    return out


def rdata_floats(text, img, keep=()):
    """A float / double read from a global in a read-only data section (`fmul dword [0x39e148]`): the compiler's
    pooled constant of a literal (`m * 1000.0f`, Scarface xb 000d84c0); as a global cl reads it through a name of
    its own. Spelled as the literal, the global's declaration dropped when nothing else uses it."""
    pe = getattr(img, "pe", None)
    if pe is None:
        return text
    base = img.base

    def ro(va):
        for sc in pe.sections:
            a = base + sc.VirtualAddress
            if a <= va < a + max(sc.Misc_VirtualSize, sc.SizeOfRawData):
                return not sc.Characteristics & 0xA0000020    # not writable, not code
        return False

    def sub(m):
        ty, va = m.group(1), int(m.group(2), 16)
        n = 4 if ty == "float" else 8
        if not ro(va) or va in keep:
            return m.group(0)
        try:
            raw = img.data[img.off(va):img.off(va) + n]
        except Exception:                                   # noqa: BLE001 - outside the file: leave it
            return m.group(0)
        if len(raw) != n:
            return m.group(0)
        lit = _float_lit(struct.unpack("<f" if n == 4 else "<d", raw)[0], n == 4)
        return "(%s)" % lit if lit else m.group(0)

    text = re.sub(r"\(\*\((float|double)\*\)g_([0-9a-f]{8})\)", sub, text)
    text = re.sub(r"(?<![(\w])\*\((float|double)\*\)g_([0-9a-f]{8})\b", sub, text)
    for g_ in set(re.findall(r"(?m)^extern \"C\" unsigned char (g_[0-9a-f]{8})\[\];$", text)):
        if len(re.findall(r"\b%s\b" % g_, text)) == 1:
            text = re.sub(r"(?m)^extern \"C\" unsigned char %s\[\];\n" % g_, "", text)
    return text.lstrip("\n")

_FOLDING = [False]
_ODFIX = [False]                  # unit: inside an /Od unit's own readings
_SECOND = [False]                  # unit: a further lift, for its first readings only
_KEEP = [False]                   # unit: loads the original keeps in a register read as volatile (reloads.keep)
_SWCHAINS = [False]               # (None: no switch trees either)
#                                  unit: a chain of three or more equality tests as a switch (swtree)
_UNSPILL = [False]                # _unit: spill slots back to their variables (unspill)
_RELOADS = [False]                # _unit: mark the reads c2 would join with an earlier one (reloads.mark)


_T0 = [0.0]
_SOFAR = [None]                  # (va, the versions finished so far, goto shapes): what a lift cut off by the clock still has


def _late(limit=15):
    """Did this function already take much work (textmemo.spent: seconds, but counted, not measured)? Then no further
    readings: lbench gives a lift 60 seconds."""
    return bool(_T0[0]) and textmemo.spent() - _T0[0] > limit


def _wider(bases, done, fold_, skip):
    """The late rewrites on the readings the counts in unit() leave out (each is tried there on the first three or four
    readings only: 00a1c120 matches as the folded calls of its nested reading, 00fb9fc0 as the early returns of its
    fifth goto-free form). bases: the readings before any of them; skip: how many the plain rules took; done: the
    texts there are. Last of all, so it changes nothing a reading before it decides."""
    import ilcopy, inplace, sinkstep
    out, have = [], set(done)

    def add(n, t):
        if t and t not in have:
            have.add(t)
            out.append((n, t))
    for name, t in bases[skip:skip + int(os.environ.get("L2C_WIDE", "24"))]:
        if _late(25):                             # (lbench gives a lift 60 seconds)
            break
        for tag, fn in (("+sink", sinkstep.sink), ("+callin", lambda t_: sinkstep.sink_all(t_, plain=True, calls=True)),
                        ("+gread", callfold.globals_read), ("+inplace", inplace.in_place), ("+reread", inplace.reread),
                        ("+inplace2", lambda t_: inplace.in_place(t_, True))):
            try:
                add(name + tag, fn(t))
            except Exception:
                continue
        for n_, t_ in ilshape.shapes([(name, t)], (lambda x: foldtmp.fold(x, "all")) if fold_ else None) + \
                [(name + tag, t_) for tag, t_ in ilcopy.variants(t)]:
            add(n_, t_)
    return [(n_, t_) for n_, t_ in ilshape.variants(out) if t_ not in done]


def _od_unit(img, va, size, mask, flags, partial, od):
    """unit0 with the /Od readings of schedfix2, regfix2 and structfix2."""
    text, lf = unit0(img, va, size, mask, flags, partial, od)
    isod = flags and "/Od" in flags.split() and not partial
    if not _FOLDING[0] and not partial and not od and os.environ.get("L2C_SCHED2", "1") == "1":
        import schedfix2
        text, lf = schedfix2.od_unit(text, lf)
    if isod:
        import regfix2
        text = regfix2.od_forms(text, lf)
    if isod and not _FOLDING[0] and os.environ.get("L2C_STRUCTFIX2", os.environ.get("L2C_W2STRUCT", "1")) == "1":
        import structfix2
        at = "goto_variants" if getattr(lf, "goto_shapes", None) else "alt_variants"
        vs = list(getattr(lf, at, None) or [("plain", text)])
        more = structfix2.od_variants(vs, va, lf, {t_ for _n, t_ in vs})
        if more:
            setattr(lf, at, vs + more)
    return text, lf


def _dressed(text, lf, size):
    """text through the steps _settled takes with the version that goes first: objects, loops, ways out."""
    import flowform, loopform
    for fn in (lambda t: objforms.forms(t, lf) if objforms.ON else t,
               lambda t: loopform.undo(t) if os.environ.get("L2C_LOOPFORM", "1") == "1" and size <= 4500 else t, flowform.first):
        try:
            x = fn(text)
        except Exception:
            continue
        if x and x != text and _compiles(x):
            text = x
    return text


def _settled(vs, text, lf, va, size, flags):
    """unit's last steps, which see every version: what the instructions leave no doubt about, callees with a register
    convention of their own, and the order the versions are tried in."""
    if os.environ.get("L2C_STRUCTFIX2", os.environ.get("L2C_W2STRUCT", "1")) == "1" and size <= 4000:
        import structfix2
        vs = structfix2.settle(vs, va, lf)
    import regcallee                                # callees with a register convention of their own, into the unit
    asc_ = bool(flags) and "/TC" in flags.split()
    if _RAW[0] and size <= 4500 and not asc_ and not (flags and "/Od" in flags.split()):
        import refptr, argobj                    # reference-counted pointers as objects (refptr.py): the version that goes first
        try:
            x = refptr.raised(argobj.unslot(_RAW[0], lf) or _RAW[0], lf)
            x = x and refptr.mend(first_form(x, lf, va, flags))
        except Exception:
            x = None
        if x and _compiles(x):
            vs = vs + [("refptr", x)]
    if asc_ and regcallee.on():                                        # (a rule after c89 wrote a C++ declaration)
        vs = [(n_, t_.replace('extern "C" ', "")) for n_, t_ in vs]
    at_ = [(n_, regcallee.attach(t_, c=asc_)) for n_, t_ in vs]
    if any(a_ != b_ for (_n, a_), (_m, b_) in zip(at_, vs)):
        vs = [x for (n_, t_), (_n, a_) in zip(vs, at_) for x in (
            [(n_, a_)] + ([(n_ + "+reglast", regcallee.attach(t_, True, asc_))] if a_ != t_ and regcallee.attach(t_, True, asc_) != a_ else []))]
    for f_, rs_ in getattr(lf, "reg_callees", {}).items():
        if regcallee.on() and not regcallee.cpp_of(f_):
            lf.custom_calls.setdefault(f_, rs_)     # (no C++ for it: a stand-in, as for any other)
    if getattr(lf, "custom_calls", None):
        import copyfix2                         # callees with registers of their own: static stand-ins
        vs = [(n_, copyfix2.conv_stub(t_, lf.custom_calls, bool(flags) and "/TC" in flags.split())) for n_, t_ in vs]
    vs = [(n_, squares_in_place(t_)) for n_, t_ in vs]     # (a square whose copies a later step removed: 00c88870)
    if not (flags and "/Od" in flags.split()):
        import stmtorder                         # (a parameter's own value stored back: its type is settled only now)
        vs = [(n_, stmtorder.last(t_)) for n_, t_ in vs]
    if os.environ.get("L2C_FIRSTPICK", "1") == "1":
        import firstpick                         # the versions the machine code speaks for first (firstpick.py): last
        vs = firstpick.order(vs, lf, va, flags)
    vs = [v for v in vs if v[0] == "refptr"] + [v for v in vs if v[0] != "refptr"]
    if objforms.ON and not asc_:                  # the version that goes first, once more: later rules wrote stores anew
        try:
            t_ = objforms.forms(vs[0][1], lf)
        except Exception:
            t_ = vs[0][1]
        if t_ != vs[0][1]:
            vs = [(vs[0][0] + "+obj", t_)] + [x for x in vs if x[1] != t_]
    if os.environ.get("L2C_LOOPFORM", "1") == "1" and size <= 4500:
        import loopform                          # the loops as the source has them (loopform.py), the reading as it was next
        try:
            x = loopform.undo(vs[0][1])
        except Exception:
            x = None
        k_ = 0
        if x and _compiles(x):
            vs, k_ = [(vs[0][0] + "+loop", x)] + [v for v in vs if v[1] != x], 1
        import flowform                          # branches and loops with two ways out (flowform.py)
        x = flowform.first(vs[0][1])
        if x and _compiles(x):
            vs, k_ = [(vs[0][0] + "+flow", x)] + [v for v in vs if v[1] != x], k_ + 1
        if not FIRST[0]:
            vs = vs + loopform.variants(vs[k_:])
    if not asc_ and not (flags and "/Od" in flags.split()):
        import libforms                          # a library's algorithm as the library writes it, the reading as it was next
        whole = None
        for n_, t_ in vs[:2] if vs[0][0].startswith("refptr") else vs[:1]:
            try:                                 # (counted pointers made objects hide an algorithm: the reading behind them too)
                whole = libforms.first(t_ if t_ is vs[0][1] else _dressed(t_, lf, size), getattr(lf, "img", None), va, flags)
            except Exception:
                if os.environ.get("L2C_RULERR"):
                    raise
            if whole:
                vs = [(n_ + "+lib", whole)] + vs
                break
    if not asc_ and not (flags and "/Od" in flags.split()) and not whole:       # (a whole algorithm is as its library has it)
        import refptr, iterparam, grouped, argobj
        for n_, f_ in (("+val", refptr.by_value), ("+arg", lambda t: argobj.rewrite(t, lf)), ("+tail", lambda t: refptr.tail_calls(t, lf)), ("+iter", lambda t: iterparam.rewrite(t, lf, va)),
                       ("+group", lambda t: grouped.rewrite(t, lf))):
            x = f_(vs[0][1])
            if x and x != vs[0][1]:
                vs = [(vs[0][0] + n_, x)] + vs
        import objvals                           # small objects as values (objvals.py), the reading as it was next
        try:
            x = objvals.first(vs[0][1], lf)
        except Exception:
            x = vs[0][1]
        if x != vs[0][1] and _compiles(x):
            vs = [(vs[0][0] + "+obv", x)] + vs
        if "/TC" not in (flags or "").split():
            import lastform                      # the version that goes first against the instructions (lastform.py)
            t_ = lastform.forms(vs[0][1], lf, _compiles)
            if t_ != vs[0][1]:
                vs = [(vs[0][0] + "+last", t_)] + [x for x in vs if x[1] != t_]
        import valform                           # which form a value had, read off the code (valform.py): the last word on
        x = valform.apply(vs[0][1], lf, flags, _compiles)          # the first version, the one without it next
        if x != vs[0][1]:
            vs = [(vs[0][0] + "+vf", x)] + [v for v in vs if v[1] != x]
        import valplace                          # a vector's components, a pointer stepped before its uses (valplace.py)
        x = valplace.first(vs[0][1])
        if x != vs[0][1] and _compiles(x):
            vs = [(vs[0][0] + "+vp", x)] + vs
        if not FIRST[0]:
            vs = vs + [(vs[0][0] + "+" + n_, x) for n_, x in valplace.versions(vs[0][1])]
        import fltform                           # two constants the code multiplies by one after the other
        x = fltform.chains(vs[0][1], flags)
        if x != vs[0][1]:
            vs = [(vs[0][0] + "+fc", x)] + vs
        import basearg                           # an object passed as its second base class (basearg.py)
        x = basearg.rewrite(vs[0][1], lf)
        if x != vs[0][1] and _compiles(x):
            vs = [(vs[0][0] + "+ba", x)] + vs
    if not asc_ and not (flags and "/Od" in flags.split()) and not whole and size <= 4500:
        import loopturn, loopcall                # loops with several ways out (loopturn.py), searches as inline functions
        for n_, f_ in (("+turn", loopturn.first), ("+call", loopcall.calls)):
            try:
                x = f_(vs[0][1])
            except Exception:
                if os.environ.get("L2C_RULERR"):
                    raise
                x = None
            if x and x != vs[0][1] and _compiles(x):
                vs = [(vs[0][0] + n_, x)] + [v for v in vs if v[1] != x]
    if objforms.ON and not FIRST[0] and "*)" in vs[0][1] and "il2c_so" in vs[0][1]:
        x = objforms.as_fields(vs[0][1])          # (a copy the source may have written member by member)
        if x not in {t_ for _n, t_ in vs}:
            vs = vs[:2] + [(vs[0][0] + "+fields", x)] + vs[2:]
    if len(vs) > 1 or vs[0][1] != text:
        setattr(lf, "goto_variants" if getattr(lf, "goto_shapes", None) else "alt_variants", vs)
    return vs[0][1], lf


def _as_c(vs):
    """The readings' C++ spellings as C (a version cl refuses is never tried)."""
    import c89
    have, out = set(), []
    for n_, t_ in vs:
        t_ = c89.unit(t_) or t_
        if t_ not in have:
            have.add(t_)
            out.append((n_, t_))
    return out


def _no_default_cases(vs):
    """Without the cases that are a jump table's filled gaps."""
    import copyfix2
    have, out = set(), []
    for n_, t_ in vs:
        t_ = copyfix2.default_cases(t_)
        if t_ not in have:
            have.add(t_)
            out.append((n_, t_))
    return out


FIRST = [False]                   # unit: only the version that is tried first is wanted (lbench without variants)


def _known(vs, text, lf, va, size, flags, still, bases=None):
    """FIRST: unit's answer when the versions still to come cannot be the first one, else None. They only come after
    those in vs, so the first one is vs[0] or one firstpick moves there; still: the steps the coming stages write into
    the names it looks for; bases: the readings _wider has yet to go through (None: it is counted in `still`). vs has
    been through every step that changes the versions there are, but those of the end."""
    import firstpick
    if not FIRST[0]:
        return None
    want = firstpick.wanted(lf) if os.environ.get("L2C_FIRSTPICK", "1") == "1" else set()
    if want is None or want & still:
        return None
    if os.environ.get("L2C_COPYO2", "1") == "1" and os.environ.get("L2C_DFLCASE", "1") == "1" and "default:" in text:
        vs = _no_default_cases(vs)
    if bases and want & firstpick.WIDER and (len(vs) < 3 or any(
            n in {"plain", "regs"} | {m for m, _t in vs[:3]} for n, _t in bases)):
        return None                               # (_with: the steps count on the first readings only)
    return _settled(list(vs), text, lf, va, size, flags)


def _first_form_first(vs, lf, va, flags):
    """vs (at least the first) as the stages up to structfix leave its first version."""
    t = _EMPTY_LABEL.sub(r"\1;\2", vs[0][1])
    x = first_form(t, lf, va, flags) if os.environ.get("L2C_ROTNAMES", "1") == "1" else t
    vs = ilshape.variants([(vs[0][0], t) if x == t else ("regs", x)])[:1]
    return _as_c(vs) if flags and "/TC" in flags.split() and os.environ.get("L2C_C89", "1") == "1" else vs


OWN_REGS = "a register convention the C++ writer has no declaration for: "


def own_regs(img, lf, va, sure=True):
    """The registers the function at va takes arguments in that no declaration of the writer's passes (sorted), or ():
    eax, ebx, esi, edi, ebp; edx without ecx; ecx or edx beside stack arguments the caller cleans."""
    r, words, pop = taken(img, va, sure)
    if r - {"ecx", "edx"} or r == {"edx"} or r and words and pop == 0:
        return tuple(sorted(r))
    return ()


def taken(img, va, sure=True):
    """(registers, stack argument words, bytes popped) of the function at va, as two readings of its code agree on them
    (callregs, calleefacts); nothing for an address no function starts at (a call the linker's image leaves open). sure=False: what the lifter's
    IL gives a call: callregs alone for eax, ebx, esi, edi (and for all of them where calleefacts lost count of the stack)."""
    import callregs, calleefacts
    try:
        f = calleefacts.facts(img, va)
    except Exception:
        return frozenset(), frozenset(), None
    r = callregs.entry_reads(img, va)
    if not sure:
        if f.get("lost") or "ebp" in f["mod"]:           # (then calleefacts names no register at all)
            return r, f["words"], f["pop"]
        have = f["regs"] | {"eax", "ebx", "esi", "edi"}
        cache = img.__dict__.setdefault("_taken_on", {})
        if r - have and va not in cache:                 # (ecx, edx: handed on to a callee that takes them)
            cache[va], was = set(), None
            for i in img.insns(va, 0x400):
                t = callregs._target(i) if i.mnemonic in ("call", "jmp") else None
                if t is not None and i.mnemonic == "call" and was and was.mnemonic == "mov" and was.op_str.startswith("eax, 0x"):
                    break                                # (`mov eax, N; call __chkstk`, which keeps ecx)
                was = i
                if t is not None and t != va:
                    cache[va] |= taken(img, t, False)[0]
                if i.mnemonic in ("call", "ret", "int3") or i.mnemonic == "jmp":
                    break                                # (the first call: a later one's ecx is not this function's)
        return r & (have | cache.get(va, set())), f["words"], f["pop"]
    return r & f["regs"], f["words"], f["pop"]


def check_regs(img, va, lf, text):
    """Raise Unsupported when the text loses a register argument: a local that stands for a register the function is given
    a value in (nothing sets it), or a call of such a function declared with a convention that passes it elsewhere. A
    callee defined in the unit as a static function is all right: cl gives that one the registers itself."""
    if not hasattr(img, "insns") or not getattr(lf, "ins", None):
        return
    # (a static function and a caller for it: cl's choice again)
    own = not re.search(r"(?m)^static [^\n;]*\bFUN_%08x\(|\bFUNr_%08x\(" % (va, va), text)
    m = own and re.search(r"(?m)^\s+[\w ]+[ *]v_a(e[abcd]x|esi|edi|ebp);$", text)
    if m:
        raise Unsupported(OWN_REGS + "it is given a value in %s" % m[1])
    r, words, pop = taken(img, va) if own else (frozenset(), None, None)
    if r - {"ecx", "edx"}:
        raise Unsupported(OWN_REGS + "it is given a value in %s" % " and ".join(sorted(r - {"ecx", "edx"})))
    if r and r <= {"ecx", "edx"} and words and pop == 0 and re.search(
            r"(?m)^(?:extern \"C\" )?[^\n;]*(__fastcall|__thiscall) FUN_%08x\(char\* self, int \w+, \w[^\n;]*\)$" % va, text):
        raise Unsupported(OWN_REGS + "it is given a value in %s and leaves its stack arguments to the caller" % " and ".join(sorted(r)))
    for t in sorted({int(x, 16) for x in re.findall(r"\bFUN(?:r[0-9a-f]{6})?_([0-9a-f]{8})\(", text)} - {va}):
        if lf.inside(t) or \
                re.search(r"(?m)^(?:__declspec\(noinline\) )?static [^\n;]*\bFUN(?:r[0-9a-f]{6})?_%08x\([^\n;]*\)(?: \{.*)?$" % t, text):
            continue
        r = own_regs(img, lf, t)
        if r and not re.search(r"\bFUN_%08x\(" % t, text):
            continue                                     # (called in a static callee's stand-in alone: see regcallee)
        if r:
            raise Unsupported(OWN_REGS + "FUN_%08x is given values in %s" % (t, " and ".join(r)))


_ALWAYS = [False]         # unit_runs: also for a function whose frame needs no array
_GENERAL = [False]        # an EH function by ehwrite.py: the behaviour, not the source's shape


def unit(img, va, size, mask=None, flags=None, partial=None, od=None):
    """(C++ text, lifter): unit_fit; a function with exception handling whose shape the writers there refuse: unit_runs"""
    try:
        text, lf = unit_fit(img, va, size, mask, flags, partial, od)
        for at in ("goto_variants", "alt_variants"):
            if getattr(lf, at, None):
                setattr(lf, at, [(n, c_loops(case_decls(byte_calls(v)), flags)) for n, v in getattr(lf, at)])
        return c_loops(case_decls(byte_calls(text)), flags), lf
    except Exception as ex:
        if type(ex).__name__ != "Unsupported" or partial or _GENERAL[0] or _SECOND[0] or hasattr(ex, "parent") or \
                os.environ.get("L2C_EHWRITE", "1") != "1" or not eh_function(img, va, size):
            raise
        return unit_runs(img, va, size, mask, flags, od)


class PlainFrame(Exception):
    """nothing in the function needs ehwrite.py"""


def unit_runs(img, va, size, mask=None, flags=None, od=None, always=False):
    """(C++ text, lifter) to run and not to match: a function with exception handling keeps all that it does (ehwrite.py).
    unit() looks for the source's own shape there; it has stand-ins (an undefined destructor, `__lift_catch_use`) that give
    the original's bytes and cannot run. A function that hands out the address of a local gets the same frame, one array:
    unit() declares each local by itself, and how large the one behind an address is, is a guess. Any other function goes to
    unit(); always: it is written this way too, the frame an array and a jump that has no structured form a goto."""
    keep, _FOLDING[0], _GENERAL[0], _ALWAYS[0] = _FOLDING[0], False, True, always
    try:
        text, lf = _unit(img, va, size, mask, flags, None, od)
        check_regs(img, va, lf, text)
        return text, lf
    except PlainFrame:
        _GENERAL[0], _FOLDING[0] = False, keep
        return unit(img, va, size, mask, flags, None, od)
    finally:
        _GENERAL[0], _FOLDING[0], _ALWAYS[0] = False, keep, False


def forms(img, va, size):
    """the forms runnable() tries, in order. The general one first where unit()'s has stand-ins that cannot run: exception
    handlers, and registers no C++ convention passes values in (a static function there, whose convention cl chooses)"""
    import callregs
    lf = lift2il.Lifter.__new__(lift2il.Lifter)
    lf.va, lf.img = va, img
    if eh_function(img, va, size) or own_regs(img, lf, va, False):
        return ["general", "source"]
    calls = {t for t in (callregs._target(i) for i in img.insns(va, size) if i.mnemonic in ("call", "jmp")) if t is not None and not va <= t < va + size}
    return ["general", "source"] if any(own_regs(img, lf, t, False) for t in calls) else ["source", "general"]


def runnable(img, va, size, mask=None, flags=None, od=None, form=None):
    """(C++ text, lifter) for any function whose code lifts to IL. lf.form says which C++ it is:
      source    unit()'s, which looks for the source's own shape;
      general   unit_runs(always=True): the IL written down as it is, with gotos, the frame one array of bytes: where forms()
                has it first, and for every function unit() refuses (lf.form_why: why).
    form: only that one. What neither can write raises Unsupported."""
    why = None
    order = [form] if form else forms(img, va, size)
    for k, f in enumerate(order):
        try:
            if f == "general":
                text, lf = unit_runs(img, va, size, mask, flags, od, always=True)
            else:
                text, lf = unit(img, va, size, mask, flags, None, od)
        except Exception as ex:
            if hasattr(ex, "parent") or k == len(order) - 1:
                raise
            why = "%s: %s" % (type(ex).__name__, ex)
            continue
        lf.form, lf.form_why = f, why
        return c_loops(byte_calls(one_object(text)), flags), lf


_BLOCK = re.compile(r"\bmem(?:cpy|set|move)\(\((?:const )?void\*\)\((\w+|\(int\)g_\w+)\), "
                    r"(?:\((?:const )?void\*\)\((\w+|\(int\)g_\w+)\)|[^;]*?), \(unsigned int\)\(\(int\)(\d+)\)\)")
_GDECL = 'extern "C" unsigned char %s[];\n'


def overlaid(text):
    """A global read or written whole (*(int*)g_005e2470) and one of its bytes by a name of its own (*(unsigned char*)
    g_005e2473): one object, (g_005e2470 + 3). As two, cl moves a load of the one over a store to the other."""
    size = {"char": 1, "bool": 1, "short": 2, "int": 4, "float": 4, "double": 8, "__int64": 8}
    wide = {}
    for ty, x in re.findall(r"\*\((?:unsigned )?(\w+)\*\)(g_[0-9a-f]{8})\b", text):
        wide[x] = max(wide.get(x, 0), size.get(ty, 0))
    for x, n in sorted(wide.items()):
        for d in range(1, n):
            y = "g_%08x" % (int(x[2:], 16) + d)
            if _GDECL % y in text and _GDECL % x in text:
                text = re.sub(r"\b%s\b" % y, "(%s + %d)" % (x, d), text.replace(_GDECL % y, ""))
    return text


def one_object(text):
    """Globals inside a block the function copies or clears whole (memcpy(g_005aa138, p, 64); .. g_005aa148 ..) are parts of
    that one object: written so, (g_005aa138 + 16). As objects of their own cl takes them for untouched by the copy, and
    reads them before it."""
    text = overlaid(text)
    if "mem" not in text:
        return text
    at = {}
    for m in re.finditer(r"^\s*(\w+) = \(int\)\(\(int\)(g_[0-9a-f]{8})\);", text, re.M):
        at.setdefault(m.group(1), set()).add(m.group(2))
    spans = []
    for m in _BLOCK.finditer(text):
        for p in m.group(1, 2):
            g = {p[5:]} if p and p.startswith("(int)g_") else at.get(p, ())
            spans += [(int(x[2:], 16), int(m.group(3)), x) for x in g if re.fullmatch(r"g_[0-9a-f]{8}", x) and _GDECL % x in text]
    for lo, n, x in sorted(spans, key=lambda z: (z[0], -z[1])):
        for y in sorted(set(re.findall(r"\bg_[0-9a-f]{8}\b", text))):
            d = int(y[2:], 16) - lo
            if 0 < d < n and _GDECL % y in text and _GDECL % x in text:
                text = re.sub(r"\b%s\b" % y, "(%s + %d)" % (x, d), text.replace(_GDECL % y, ""))
    return text


def with_form(text, lf):
    """the text with a first line that says which form it is"""
    why = " (no source form: %s)" % str(lf.form_why).replace("\n", " ")[:200] if lf.form_why else ""
    return "// %s form%s\n%s\n" % (lf.form, why, text.rstrip("\n"))


def eh_function(img, va, size):
    import ehtables
    return bool(ehtables.tables(img, img.insns(va, min(size, 200))))


def unit_fit(img, va, size, mask=None, flags=None, partial=None, od=None):
    """(C++ text, lifter): _unit1's, refused when it loses an argument in a register (check_regs; `partial`: kept)"""
    text, lf = _unit1(img, va, size, mask, flags, partial, od)
    if not partial and not _FOLDING[0]:
        check_regs(img, va, lf, text)
    return text, lf


def _unit1(img, va, size, mask=None, flags=None, partial=None, od=None):
    """(C++ text, lifter): unit0, then (an /O2 unit) every reading again with its single-use temporaries written at
    their use (foldtmp), as variants a caller that compiles them (lbench) tries after the plain ones."""
    textmemo.begin(va)
    _RAW[0] = None
    if _FOLDING[0] or partial or od or (flags and "/Od" in flags.split()):
        if not _FOLDING[0]:
            _T0[0] = 0.0
        if partial or _FOLDING[0] or _ODFIX[0] or os.environ.get("L2C_COPYOD", "1") != "1":
            return _od_unit(img, va, size, mask, flags, partial, od)
        _ODFIX[0] = True                          # /Od: values the code never gave a slot (copyfix2.py), last
        try:
            text, lf = _od_unit(img, va, size, mask, flags, partial, od)
        finally:
            _ODFIX[0] = False
        import copyfix2
        at = "goto_variants" if getattr(lf, "goto_shapes", None) else "alt_variants"
        vs = list(getattr(lf, at, None) or [("plain", text)])
        if os.environ.get("L2C_ODSWITCH", os.environ.get("L2C_COPYOD", "1")) == "1" and "switch (" in text:
            vs = [(n_, copyfix2.switch_slot(t_)) for n_, t_ in vs]
            text = copyfix2.switch_slot(text)
        have, more = {t_ for _n, t_ in vs}, []
        for n_, t_ in vs[:24]:
            for tag, x in copyfix2.od_variants(t_, lf.ins, flags):
                if x not in have:
                    have.add(x)
                    more.append((n_ + "+" + tag, x))
        if more or getattr(lf, at, None):
            setattr(lf, at, vs + more)
        if not _FOLDING[0] and not partial and not od and os.environ.get("L2C_GOTOFIX2", "1") == "1":
            import gotofix2                      # /Od: cl's own jumps and temporaries as the expressions they come from
            at = "goto_variants" if getattr(lf, "goto_shapes", None) else "alt_variants"
            vs = getattr(lf, at, None) or [("plain", text)]
            more = gotofix2.od_variants(vs, lf)
            import il2c_od
            vs, seen_ = list(vs) + list(more or []), set()
            vs = [(n_, il2c_od.od_forms(t_, lf.ins)) for n_, t_ in vs]    # (the loops and tests come out only here)
            setattr(lf, at, [(n_, t_) for n_, t_ in vs if not (t_ in seen_ or seen_.add(t_))])
            text = il2c_od.od_forms(text, lf.ins)
        if not _FOLDING[0] and not partial and os.environ.get("L2C_FIRSTPICK", "1") == "1":
            import firstpick                     # (an /Od unit's versions: the same ordering, firstpick.od)
            return firstpick.od(text, lf, va)
        return text, lf
    _T0[0] = textmemo.spent() or 1e-9
    if size > 4500:                              # (the structuring alone takes most of lbench's 60 seconds)
        _FOLDING[0], keep = True, lift2il.VOID_RET
        lift2il.VOID_RET = "0"
        try:
            return unit0(img, va, size, mask, flags, partial, od)
        finally:
            _FOLDING[0], lift2il.VOID_RET = False, keep
    vs, seen = [], set()
    _SOFAR[0] = (va, vs, None)                   # (add() fills this same list)

    def add(name, t):
        if t not in seen:
            seen.add(t)
            vs.append((name, t))

    trees = True

    def lift(reload=False, value=False, spill=False, sw=False, kept=False):
        keep = lift2il.VOID_RET
        _SWCHAINS[0] = sw if trees is not None else None
        _KEEP[0] = kept
        _FOLDING[0], _RELOADS[0], _UNSPILL[0] = True, reload, not spill and os.environ.get("L2C_UNSPILL", "1") == "1"
        if value:
            lift2il.VOID_RET = os.environ["L2C_RETREAD"] = "0"
        try:
            return unit0(img, va, size, mask, flags, partial, od)
        finally:
            _FOLDING[0], _RELOADS[0], _UNSPILL[0], lift2il.VOID_RET = False, False, False, keep
            if value:
                os.environ["L2C_RETREAD"] = "1"
            _SWCHAINS[0] = _KEEP[0] = False

    def read(text, lf):
        got = list((getattr(lf, "goto_variants", None) if getattr(lf, "goto_shapes", None) else
                    getattr(lf, "alt_variants", None)) or [("plain", text)])
        if os.environ.get("L2C_NULLOUT", "1") == "1" and nullout.outline(lf.ins):
            got = [(n_, nullout.arms(t_) or t_) for n_, t_ in got]   # `p = c ? make() : 0; if (p) use(p);`
        return got

    def post(t):
        t = reloads.empties(reloads.int64s(reloads.vtstores(reloads.deadstores(reloads.ranges(reloads.element(reloads.joinzero(reloads.twice(reloads.registrar(reloads.selfsub(t))))))))))
        if os.environ.get("L2C_MULS", "1") == "1":
            t = reloads.muls(t)
        return t
    on = os.environ.get("L2C_RELOADS", "1") == "1"
    try:
        text, lf = lift(reload=on)
    except Exception as ex:
        if "no structured form" not in str(ex):
            raise
        trees = None                               # the switch tree's jumps have no goto-free form: as compares
        text, lf = lift(reload=on)
    if not hasattr(lf, "ins"):                   # the original is an __asm block (asmlift): one reading only (00fd1e10)
        return text, lf
    if trees and not _late() and getattr(lf, "goto_shapes", None) and all("goto" in n_ for n_, _t in lf.goto_variants):
        trees = None
        text, lf = lift(reload=on)
    first = read(text, lf)
    n = getattr(lf, "reloads", 0)
    for name, t in first:
        t = post(t)
        if n:
            x = reloads.sizes(t)
            if x != t:
                add(name + "+size", x)
            add(name + "+reload", t)
        else:
            add(name, t)
    if FIRST[0]:
        import firstpick
        got_ = firstpick.wanted(lf) == set() and _known(_first_form_first(vs, lf, va, flags), text, lf, va, size, flags, set())
        if got_:
            return got_
    fold_ = os.environ.get("L2C_FOLDTMP", "1") == "1"
    if os.environ.get("L2C_STRUCTCOPY", "1") == "1":
        for name, t in list(vs)[:3]:
            x = structcopy.copies(t)
            if x != t:
                add(name + "+sc", x)
    for name, t in list(vs)[:2]:
        x = reloads.params(t, va)
        add(name + "+param", x)
        if cursorcopy.rewrite(x, va) != x:
            add(name + "+cursor", cursorcopy.rewrite(x, va))
    if os.environ.get("L2C_WHILE", "1") == "1":
        for name, t in list(vs)[:2]:
            x = whileloop.whiles(t)
            if x != t:
                add(name + "+while", x)
    for name, t in list(vs)[:2]:
        if fold_:
            add(name + "+tests", foldtmp.fold(t, "call"))
    folds = [x for x in vs if not x[0].endswith("+tests")]
    own = [x for x in folds if re.match(r"(plain|natural|structured|wrapped|flag|swapped|tails|guard|goto|conv-|slot)", x[0])]
    for name, t in own[:8] + [x for x in folds if x not in own][:3]:
        if fold_:
            add(name + "+fold", foldtmp.fold(t, "all"))
    for kw, tag, want in ((dict(reload=on, kept=True), "+keep", getattr(lf, "kept", 0)),
                          (dict(reload=on, sw=True), "+switch", getattr(lf, "swchains", False)), (dict(), "", n), (dict(reload=on, spill=True), "+spill", getattr(lf, "unspilled", 0)),
                          (dict(reload=on, value=True), "+value", getattr(lf, "void_ret", False))):
        if want and size <= 4000 and not _late(10):                # without the reloads; with eax returned
            try:
                _SECOND[0] = True
                rs_ = read(*lift(**kw))
                for name, t in rs_[:2] + [x for x in rs_[2:] if tag == "+value" and (x[0].startswith("structured") or x[0] == rs_[0][0] + "+void")]:
                    t = post(t)
                    add(name + tag, t)
                    if fold_ and tag in ("", "+keep"):
                        add(name + "+fold", foldtmp.fold(t, "all"))
            except Exception:
                pass
            finally:
                _SECOND[0] = False
    if not _late(10) and size <= 4000:          # every reading without the reloads and with the spill slots
        # (and with the plainer stack and web rules: what each of them misreads now and then)
        off = {x: os.environ.get(x) for x in ("L2C_CALLEECONV", "L2C_ARGEDGES", "L2C_BYTEWEBS", "L2C_BVBUILD", "L2C_SWCONST")}
        os.environ.update(dict.fromkeys(off, "0"))
        keep, lift2il.VOID_RET, _SWCHAINS[0], _FOLDING[0] = lift2il.VOID_RET, "0", None, True
        try:
            for name, t in read(*unit0(img, va, size, mask, flags, partial, od)):
                if name != "goto":
                    add(name, t)
        except Exception:
            pass
        finally:
            lift2il.VOID_RET, _SWCHAINS[0], _FOLDING[0] = keep, False, False
            for x, v in off.items():
                os.environ.pop(x)
                if v is not None:
                    os.environ[x] = v
    if os.environ.get("L2C_RAISEVAR", "1") == "1" and not os.environ.get("L2C_RAISE") and not _late(10) and size <= 4000:
        # the lift with ilraise's rules (lifted IL closer to MSVC's): last, kept only where it matches
        os.environ["L2C_RAISE"] = "1"
        try:
            for name, t in read(*lift(reload=on))[:2]:
                t = post(t)
                add(name + "+raise", t)
                if fold_:
                    add(name + "+raise+fold", foldtmp.fold(t, "all"))
        except Exception:
            pass
        finally:
            os.environ.pop("L2C_RAISE", None)
    if os.environ.get("L2C_C1WVAR", "0") == "1" and os.environ.get("L2C_C1W") != "1" and not _late(10) and size <= 4000:
        # the front-end writer's body (c1lift.py: c1w's folding and spellings, il2c's structure): after the plain
        # readings, so it adds matches without taking any (it wins some rows and loses others when it replaces them)
        os.environ["L2C_C1W"] = "1"
        try:
            for name, t in read(*lift(reload=on))[:2]:
                add(name + "+c1w", post(t))
        except Exception:
            pass
        finally:
            os.environ.pop("L2C_C1W", None)
    bases = [x for x in vs if not x[0].endswith(("+tests", "goto"))]
    carg = os.environ.get("L2C_CALLFOLD", "1") == "1"
    if carg:                                    # a call's result passed straight to the next call, nested (callfold)
        for name, t in list(vs):                # (every reading: most functions have no such call, and lbench
            add(name + "+carg", callfold.fold(t))   # tries these last)
    if os.environ.get("L2C_SINK", "1") == "1":   # single-use loads folded into their use across steps (sinkstep.py)
        import sinkstep
        for name, t in list(vs)[:4]:
            try:
                x = sinkstep.sink(t)
            except Exception:
                x = None
            if x:
                add(name + "+sink", x)
            try:                                # call results and plain arithmetic used in place, repeated (0072ac10)
                x = sinkstep.sink_all(t, plain=True, calls=True)
            except Exception:
                x = None
            if x:
                add(name + "+callin", x)
    gread = os.environ.get("L2C_GLOBREAD", "1") == "1"
    if gread:                                   # a global's value read again at each reader (callfold.globals_read)
        for name, t in list(vs)[:4]:
            x = callfold.globals_read(t)
            if x != t:
                add(name + "+gread", x)
                add(name + "+gread+carg", callfold.fold(x))
    if os.environ.get("L2C_INPLACE", "1") == "1" and not _late(10):
        # loads written where the source read them (inplace.py): a value read at each use, a copy read again
        import inplace
        for name, t in list(vs)[:2] + [x for x in vs if x[0].endswith("+fold")][:2]:
            for tag, fn in (("+inplace", inplace.in_place), ("+reread", inplace.reread),
                            ("+inplace+reread", lambda t_: inplace.reread(inplace.in_place(t_))),
                            ("+inplace2", lambda t_: inplace.in_place(t_, True))):
                try:
                    x = fn(t)
                except Exception:
                    continue
                if x != t:
                    add(name + tag, x)
    if os.environ.get("L2C_FCALLNEST", "1") == "1" and re.search(r"(?m)^ +(?:float|double) t\d+;$", vs[0][1]):
        # an x87 call's result written where it is used (l2c_nest "fcall"), in each form kept so far
        import l2c_nest
        for name, t in list(vs)[:6] + [x for x in vs if x[0].endswith(("+raise", "+raise+fold"))]:
            x = l2c_nest.nest(t, "fcall")
            if x:
                add(name + "+fnest", x)
    vs = [(n_, _EMPTY_LABEL.sub(r"\1;\2", t_)) for n_, t_ in vs]
    _SOFAR[0] = (va, vs, getattr(lf, "goto_shapes", None))
    if os.environ.get("L2C_ROTNAMES", "1") == "1":
        x = first_form(vs[0][1], lf, va, flags)
        named = list(_NAMED)
        if x != vs[0][1]:
            vs = [("regs", x)] + [v for v in vs if v[1] != x]
            for nm_, on_, fn_ in (("regs+carg", carg, callfold.fold), ("regs+gread", gread, callfold.globals_read),
                                  ("regs+gread+carg", carg and gread,
                                   lambda t_: callfold.fold(callfold.globals_read(t_)))):
                y = on_ and _EMPTY_LABEL.sub(r"\1;\2", fn_(x))
                if y and y not in [v[1] for v in vs]:
                    vs.append((nm_, y))
            if os.environ.get("L2C_SINK", "1") == "1":   # sinkstep on the register-model form too (0072ac10's is one)
                import sinkstep
                for nm_, fn_ in (("regs+sink", sinkstep.sink), ("regs+callin",
                                 lambda t_: sinkstep.sink_all(t_, plain=True, calls=True))):
                    try:
                        y = fn_(x)
                    except Exception:
                        y = None
                    if y and y not in [v[1] for v in vs]:
                        vs.append((nm_, y))
            if os.environ.get("L2C_INPLACE", "1") == "1":
                import inplace
                have = {t_ for _n, t_ in vs}
                for tag, fn in (("+inplace", inplace.in_place), ("+reread", inplace.reread),
                                ("+inplace2", lambda t_: inplace.in_place(t_, True))):
                    try:
                        y = fn(x)
                    except Exception:
                        continue
                    if y not in have:
                        have.add(y)
                        vs.append(("regs" + tag, y))
            for nm_, y in (("regs-named", named[0]), ("regs-expr", named[1])):
                if y and y not in [v[1] for v in vs]:
                    vs.insert(1, (nm_, y))
    if os.environ.get("L2C_MEMBERPTR", "1") == "1" and not _late(10):
        # a member's fields through a pointer to the member (memberptr.py): last, kept where they match
        import memberptr
        have = {t_ for _n, t_ in vs}
        for name, t in [x for x in vs if x[0] == "regs"] + [x for x in vs if x[0] != "regs"][:2] + \
                [x for x in vs if x[0].endswith("+fold")][:1] + [x for x in vs if x[0].endswith("+inplace")][:2]:
            for tag, fn in (("+mrun", lambda t_: memberptr.runs(t_, "%08x" % va)),
                            ("+mrun-v", lambda t_: memberptr.runs(t_, "%08x" % va, drop_volatile=True)),
                            ("+vsize", lambda t_: memberptr.vsize(t_, "%08x" % va))):
                try:
                    x = fn(t)
                except Exception:
                    continue
                if x != t and x not in have:
                    have.add(x)
                    vs.append((name + tag, x))
        k_ = 0
        for name, t in list(vs):                # end - begin as v.size() in every other reading (rare: cheap)
            if k_ >= 24 or name.endswith(("+mrun", "+mrun-v", "+vsize")):
                continue
            try:
                x = memberptr.vsize(t, "%08x" % va)
            except Exception:
                continue
            if x != t and x not in have:
                have.add(x)
                k_ += 1
                vs.append((name + "+vsize", x))
    if getattr(lf, "x87_f4", None) and flags and "/fp:fast" not in flags.split() and not _late(10) and size <= 4000 and \
            os.environ.get("L2C_X87F4VAR", "1") == "1" and not os.environ.get("L2C_X87F4VARS"):
        # x87 floats read at fixed addresses as variables, not literals (as the main text: lost 0108dbb0): a variant
        import l2c_nest
        os.environ["L2C_X87F4VARS"] = "1"
        try:
            got = read(*lift(reload=on))[:2]
            if os.environ.get("L2C_RAISEVAR", "1") == "1":
                os.environ["L2C_RAISE"] = "1"
                try:
                    got += [(n_ + "+raise", t_) for n_, t_ in read(*lift(reload=on))[:2]]
                except Exception:
                    pass
                finally:
                    os.environ.pop("L2C_RAISE", None)
            for name, t in got:
                t = post(t)
                for tag, x in (("+x87var", t), ("+x87var+fold", foldtmp.fold(t, "all") if fold_ else None)):
                    if x:
                        add(name + tag, x)
                        y = l2c_nest.nest(x, "fcall")
                        if y:
                            add(name + tag + "+fnest", y)
        except Exception:
            pass
        finally:
            os.environ.pop("L2C_X87F4VARS", None)
    if os.environ.get("L2C_SHAPES", "1") == "1" and not _late(10) and size <= 4000:
        have = {t_ for _n, t_ in vs}           # early returns, a bool function (ilshape): last, kept where they match
        vs = vs + [x for x in ilshape.shapes(vs, (lambda t_: foldtmp.fold(t_, "all")) if fold_ else None)
                   if x[1] not in have]
    if os.environ.get("L2C_ILCOPY", "1") == "1" and not _late(10) and size <= 4000:
        import ilcopy                           # values the source wrote again / read back (ilcopy.py): last
        have = {t_ for _n, t_ in vs}
        for name, t in list(vs)[:3]:
            for tag, x in ilcopy.variants(t):
                if x not in have:
                    have.add(x)
                    vs.append((name + tag, x))
    vs = ilshape.variants(vs)
    _SOFAR[0] = (va, vs, getattr(lf, "goto_shapes", None))
    if os.environ.get("L2C_CONDCALL", "1") == "1" and not _late(10):
        # a call's result tested once, the call written in the test (condcall.py): last, kept where they match
        import condcall
        have = {t_ for _n, t_ in vs}
        for name, t in list(vs)[:4] + [x for x in vs if x[0].endswith(("+raise", "+raise+fold"))][:2]:
            for tag, b_ in (("+condcall", True), ("+condcall2", False)):
                try:
                    x = condcall.rewrite(t, b_)
                except Exception:
                    continue
                if x not in have:
                    have.add(x)
                    vs.append((name + tag, x))
    have = {t_ for _n, t_ in vs}                 # fields squared in place (squares_in_place): last
    for name, t in list(vs)[:6]:
        x = squares_in_place(t)
        if x not in have:
            have.add(x)
            vs.append((name + "+sq", x))
    if getattr(lf, "goto_shapes", None) and os.environ.get("L2C_ADDRORD", "1") == "1" and size <= 4000 and not _late(20):
        vs += addr_forms(lambda: read(*lift(reload=on)), post, lf, va, flags, {t_ for _n, t_ in vs})
    if flags and "/TC" in flags.split() and os.environ.get("L2C_C89", "1") == "1":
        vs = _as_c(vs)
    _SOFAR[0] = (va, vs, getattr(lf, "goto_shapes", None))
    import firstpick
    got_ = _known(vs, text, lf, va, size, flags, firstpick.STRUCTFIX, bases[3:])
    if got_:
        return got_
    if os.environ.get("L2C_STRUCTFIX", "1") == "1" and size <= 4000:
        import structfix                         # source structures behind machine-code shapes (structfix.py): last
        vs = vs + structfix.variants(vs, va, img, {t_ for _n, t_ in vs}, lf, lambda t_: first_form(t_, lf, va, flags))
    _SOFAR[0] = (va, vs, getattr(lf, "goto_shapes", None))
    got_ = _known(vs, text, lf, va, size, flags, set(), bases[3:])
    if got_:
        return got_
    if os.environ.get("L2C_BRANCHFORM", "1") == "1" and not _late(25) and size <= 4000:
        import branchform                       # branches and joins as c2 found them (branchform.py): last
        vs = vs + branchform.variants(vs, late=lambda: _late(42))
    _SOFAR[0] = (va, vs, getattr(lf, "goto_shapes", None))
    if os.environ.get("L2C_ARGREF", "1") == "1" and not _late(35) and not (flags and "/TC" in flags.split()):
        # what the code's order says of its source (argref.py: addresses held through a reference, accesses through a
        # member's pointer, barriers): last, every reading; then structures copied by member, stores kept in order
        import argref
        base_, more_ = list(vs), []
        for k_, (name, t) in enumerate(base_[:130]):
            if _late(35):
                break
            got = argref.forms(t, lf)
            for tag, x in got[:1] if k_ > 2 else got:
                more_.append((name + "+" + tag, x))
        more_.sort(key=lambda v: not v[0].endswith("+sched"))     # (all the readings together first)
        for name, t in more_[:2] + base_[:2] + [v for v in base_[2:] if v[0].startswith("plain")][:1]:
            y = argref.this_ref(t)
            more_ += [(name + "+mcopy", argref.member_copies(t, va)), (name + "+vst", argref.volatile_stores(t)),
                      (name + "+retp", argref.returned_param(t, lf)),
                      (name + "+tref", y), (name + "+tref+vst", argref.volatile_stores(y)),
                      (name + "+fields", argref.struct_fields(t))]
            more_ += [(name + "+oref", x) for x in argref.operand_refs(t)]
        for name, x in more_:
            if x not in have:
                have.add(x)
                vs.append((name, x))
    if os.environ.get("L2C_COPYO2", "1") == "1" and os.environ.get("L2C_DFLCASE", "1") == "1" and "default:" in text:
        import copyfix2                         # the jump table's filled gaps are no cases
        vs, text = _no_default_cases(vs), copyfix2.default_cases(text)
    if os.environ.get("L2C_COPYO2", "1") == "1" and not _late(40):
        import copyfix2                         # register copies the source's own variables explain (copyfix2.py)
        try:
            vs = vs + copyfix2.o2_variants(vs, va, lf, flags, {t_ for _n, t_ in vs})
        except Exception:                       # (the versions before them still count; L2C_RULERR=1 shows the error)
            if os.environ.get("L2C_RULERR"):
                raise
    _SOFAR[0] = (va, vs, getattr(lf, "goto_shapes", None))
    if os.environ.get("L2C_SCHED2", "1") == "1" and size <= 4000 and not _late(35):
        import schedfix2                        # the source's statement order and structures (schedfix2.py): last; lbench
        vs = vs + schedfix2.variants(vs, lf.ins)        # writes them on the closest versions as well (second.py)
    if os.environ.get("L2C_STRUCTFIX2", os.environ.get("L2C_W2STRUCT", "1")) == "1" and size <= 4000 and not _late(42):
        import structfix2                           # shapes the original's own instructions show
        vs += structfix2.variants(vs, va, lf, {t for _n, t in vs})
    if os.environ.get("L2C_GOTOFIX2", "1") == "1" and not _late(42):       # (last round's shapes without a rule: loops with two ways out, ..)
        try:
            import gotofix2
            vs = vs + gotofix2.o2_variants(vs, lf)
        except Exception:
            if os.environ.get("GF2_DEBUG"):
                raise
    _SOFAR[0] = (va, vs, getattr(lf, "goto_shapes", None))
    if os.environ.get("L2C_WIDE", "24") != "0" and size <= 4000 and not _late(10):
        vs = vs + _wider(bases, {t_ for _n, t_ in vs}, fold_, 3)
    return _settled(vs, text, lf, va, size, flags)


def addr_forms(lift, post, lf, va, flags, have):
    """The readings of a function whose jumps degoto rewrites, once more with every if's arms and every switch's cases
    in the order the code has them (degoto.addr_order): last, kept where they match."""
    out = []

    def add(name, t):
        t = t and _EMPTY_LABEL.sub(r"\1;\2", t)
        if t and t not in have:
            have.add(t)
            out.append((name, t))
    degoto.ADDR[0] = True
    try:
        rs = [(n_, post(t_)) for n_, t_ in lift()]
    except Exception:
        return out
    finally:
        degoto.ADDR[0] = False
    base = next((t_ for n_, t_ in rs if n_.endswith("+addr")), "")
    ends = next((t_ for n_, t_ in rs if n_.startswith("ends-")), "")
    srch = next((t_ for n_, t_ in rs if n_.startswith("search-")), "")
    joined = next((t_ for n_, t_ in rs if re.match(r"(?:swg-|sw-)?join-", n_)), "")
    for tag, t, keep in (("addr-regs", base, False), ("addr-rets", base, True), ("ends-rets", ends, True),
                         ("search-regs", srch, False), ("search-rets", srch, True), ("join-regs", joined, False)):
        if not t:
            continue
        _NOJOIN[0] = keep
        try:
            x = first_form(t, lf, va, flags)
        except Exception:
            continue
        finally:
            _NOJOIN[0] = False
        add(tag, x)
        for nm_, fn_ in (("+carg", callfold.fold), ("+gread", callfold.globals_read),
                         ("+fold", lambda t_: foldtmp.fold(t_, "all"))):
            try:
                add(tag + nm_, fn_(x))
            except Exception:
                pass
    for n_, t_ in rs:
        add(n_, t_)
    for n_, t_ in rs[:3]:
        for nm_, fn_ in (("+fold", lambda t_: foldtmp.fold(t_, "all")), ("+size", reloads.sizes), ("+carg", callfold.fold)):
            try:
                add(n_ + nm_, fn_(t_))
            except Exception:
                pass
    return out


_EMPTY_LABEL = re.compile(r"(?m)^(\s*(?:case [^\n:]*|default):)(\s*\n\s*\})")      # (a label needs a statement)


_NOJOIN = [False]


def first_form(text, lf, va, flags=None):
    """The form a lift is written in first (lift-alone is scored on it): values written where they are used when their
    register says so (rotnames), one return for the ways out that return the same value (joinret), inlined member
    functions as member functions, and what c2 may take to overlap. Each step that fails leaves the text as it was."""
    import class_forms
    if _RAW[0] is None:
        _RAW[0] = text                           # (what refptr.py reads: see _settled)
    steps = [lambda t: srcflow.one_store(t) if os.environ.get("L2C_SRCFLOW", "1") == "1" else None, grown.growth, joinret.null_arm, step_down, lambda t: retforms.ranges(t, lf), retforms.ftou,
             lambda t: retforms.scope(t, lf), lambda t: rotnames.in_place(t, lf), _NOJOIN[0] and (lambda t: None) or (lambda t: joinret.join(t, trivial=not getattr(lf, "src_returns", False))), lambda t: reloads.params(t, va, reloads.copied_params(getattr(lf, "ins", None) or [])), lambda t: None if os.environ.get("C2_BUILD", "").startswith("13") else in_place_sub(t), block_locals,
             step_first, lambda t: rot_order(t, lf)]
    objs = objforms.ON and not (flags and {"/Od", "/TC"} & set(flags.split()))
    if objs:
        steps.append(lambda t: objforms.struct_copies(t, early=True))     # (before methods: a copy it takes into a member function is one there too)
    if not (flags and "/TC" in flags.split()):
        steps.append(lambda t: objforms.own_methods(class_forms.methods(t, va, "sd"), objs) if len(t) < 40000 else None)
    old_cl = os.environ.get("C2_BUILD", "").startswith(("13", "3052", "9466", "vc70"))     # (no __restrict)
    def pointers(t):
        """The scheduler's own rules (unsched.solve) say which accesses go through a pointer of their own; what they
        cannot place in the text, the older readings of the same thing."""
        x = unsched.member_pointers(t, lf)
        if x == t and unsched.hidden(lf):
            x = vt_plain(vt_ptrs(ptr_loads(t)))
        import vtstores
        return vtstores.plain(x, lf)
    for fn in steps + ([] if old_cl else [lambda t: restrict_calls(t, lf)]) + [pointers, lambda t: by_value(t, va),
                                                             lambda t: unsched.own_pointers(t, lf), lambda t: retforms.returned_compare(t, lf),
                                                             unfold.pointers, lambda t: paramslots.slots(t, va), lambda t: paramslots.copies(t, lf, va), scaled.inline,
                                                             retforms.returned_copy, retforms.int64_store, retforms.object_result,
                                                             lambda t: retforms.kept_call(t, lf, va), joinret.null_arm, reread.plain,
                                                             lambda t: retforms.base_destructor(t, lf, va),
                                                             retforms.copied_result, layout.common_tail, layout.cases, layout.retried,
                                                             retforms.compared_value,
                                                             lambda t: None if _NOJOIN[0] else layout.arrange(t, lf), lambda t: taken.inside(t, lf),
                                                             lambda t: rotnames.defined_first(t, lf), lambda t: paramslots.arm_copy(t, va), grown.stored, found.found] + ([] if flags and "/Od" in flags.split() else [found.inner, found.refs, floats.in_place, found.one_ret, found.dblstore, found.slot_first, lambda t: swaps.containers(t, va), grown.copy_back, grown.source, grown.source_block, atomic.steps, lambda t: grown.call_args(t, lf), lambda t: grown.ucopy(t, lf), found.room, sassign.fields, sassign.local, grown.reserve, unfold.member, lambda t: None if old_cl else unfold.early_object(t, lf)]) + ([lambda t: objforms.forms(t, lf)] if objs else []):
        try:
            new = fn(text)
        except Exception:
            continue
        if new and _compiles(new):
            text = new
    if os.environ.get("L2C_KEPTFOLD", "1") == "1" and not (flags and "/Od" in flags.split()):
        import keptfold                          # single-use values c2 cannot fold, written at their use (keptfold.py)
        try:
            new = keptfold.fold(text)
        except Exception:
            new = None
        if new and _compiles(new):
            text = new
        try:
            new = keptfold.and1_returns(text)
        except Exception:
            new = None
        if new and _compiles(new):
            text = new
    if os.environ.get("L2C_REREAD1", "1") == "1" and not (flags and "/Od" in flags.split()):
        import inplace                           # `b = a` of a value just loaded: the load again (inplace.reread)
        try:                                     # (2026-12-20: 3 gained, none lost on 1,198 solved + 4,663 benchmark texts)
            new = inplace.reread(text)
        except Exception:
            new = None
        if new and new != text and _compiles(new):
            text = new
    if not (flags and "/Od" in flags.split()):
        import stmtorder                         # statements where the scheduler and the scratch picks put them
        for fn in stmtorder.rules():
            try:
                new = fn(text, lf)
            except Exception:
                continue
            if new and new != text and _compiles(new):
                text = new
    _NAMED[:] = None, None
    if os.environ.get("L2C_EXPRFORM", "1") == "1" and not (flags and "/Od" in flags.split()):
        import exprform                          # steps only cl makes, back in the source's expressions (exprform.py)
        every = exprform.source(text)
        new = every and exprform.source(text, exprform.SURE)
        if new and _compiles(new):
            _NAMED[0], text = text, new
        if every and every != text and _compiles(every):
            _NAMED[1] = every
    return text


_RAW = [None]                                   # the text first_form got first in this unit
_NAMED = [None, None]                           # versions to try too: the form before exprform, and with all its rules
_STEPD = re.compile(r"^( +)(t\d+|a\d+) = \(int\)\(\2 - \(int\)(\d+)\);$")


def step_down(text):
    """`x = *(p - 24); p = p - 24;` where the code has `sub p, 24`: `p = p - 24; x = *p;`. The scheduler moves a load
    above the step of its pointer, taking the step into the load's offset (sched.md rule 8); cl given the load first
    computes p - 24 once for both, as `add p, -24`."""
    ls = text.split("\n")
    k = 0
    while k < len(ls):
        m = _STEPD.match(ls[k])
        k += 1
        if not m:
            continue
        ind, v, n = m.group(1), m.group(2), int(m.group(3))
        at = re.compile(r"\(char\*\)\(%s\)(?: ([-+]) (\d+))?\)|\(%s\)\*([248])(?: ([-+]) (\d+))?\)" % (v, v))
        top, seen, q = None, False, k - 2
        new = {}
        while q >= 0 and re.match(r"^ +t\d+ = [^;]*;$", ls[q]) and ls[q].startswith(ind) and ls[q][len(ind)] != " " and \
                "FUN_" not in ls[q] and "->" not in ls[q] and not re.match(r"^ +%s = " % v, ls[q]):
            if re.search(r"\b%s\b" % v, ls[q]):
                hit = [0]

                def f(h):
                    sc = int(h.group(3) or 1)
                    sg, d = (h.group(4), h.group(5)) if h.group(3) else (h.group(1), h.group(2))
                    off = (int(d or 0) * (-1 if sg == "-" else 1)) + n * sc
                    hit[0] = 2 if off == 0 else max(hit[0], 1)
                    tail = " %s %d)" % ("+" if off > 0 else "-", abs(off)) if off else ")"
                    return ("(%s)*%d" % (v, sc) if h.group(3) else "(char*)(%s)" % v) + tail
                y = at.sub(f, ls[q])
                if len(re.findall(r"\b%s\b" % v, ls[q])) != len(at.findall(ls[q])) or not hit[0]:
                    break
                new[q], top = y, q
                seen = seen or hit[0] == 2
            q -= 1
        if top is None or not seen:
            continue
        for q, y in new.items():
            ls[q] = y
        ls.insert(top, ls.pop(k - 1))
    return "\n".join(ls)


_VTRUN = re.compile(r"(?m)^(?P<pre>[^\n]*\n)(?P<st> +\*\(int\*\)\(\(char\*\)\(\w+\)\) = \(int\)\(\(int\)g_[0-9a-f]{8}\);\n)"
                    r"(?P<run>(?: +int\* vp\d+ = [^\n]*\n +\*vp\d+ = [^\n]*\n)+)(?P<nx>[^\n]*)")


def vt_plain(text):
    """vt_ptrs' pointers taken back where the code computes an address ahead of the vtable stores (`lea ecx, [esi +
    0x30]; mov [esi], vt; mov [esi + 4], vt2; call`): there the stores are plain ones, moved down by the scheduler."""
    def f(m):
        if not re.match(r"\s+t\d+ = \(int\)\(\w+(?: \+ \(int\)\d+)?\);", m.group("pre")) and \
                not re.match(r"\s+\(\(C_[0-9a-f]{8}\*\)", m.group("nx")):
            return m.group(0)
        if re.match(r"\s+t\d+ = \(int\)\(\(int\)\(self\)\);", m.group("pre")):
            return m.group(0)
        run = re.sub(r"(?m)^( +)int\* (vp\d+) = \(int\*\)(\(.*\));\n\1\*\2 = ", r"\1*(int*)\3 = ", m.group("run"))
        return m.group("pre") + m.group("st") + run + m.group("nx")
    return _VTRUN.sub(f, text)


def by_value(text, va):
    """A function that fills what its first argument points to and returns it, as one returning a class by value."""
    import nearmiss
    u = nearmiss.Unit(text, va)
    return next((t for _tag, t in nearmiss.rw_sret(u)), None) if u.ok else None


_STEPF = re.compile(r"(?m)^( +(t\d+) = \(int\)\((t\d+)\);\n)((?: +t\d+ = \(\w[\w ]*\)\(\*\(\w[\w ]*\*\)\(\(char\*\)\(\2\)"
                    r"(?: \+ \d+)?\)\);\n)+)( +\3 = \(int\)\(\*\(int\*\)\(\(char\*\)\((?:\3|\2)\)(?: \+ \d+)?\)\);\n)")


def step_first(text):
    """`cur = node; v = cur->value; node = node->next;`: the code reads the value through cur, which c2 would not keep
    apart from node unless node had changed by then (Spore 0070fd00)."""
    return _STEPF.sub(r"\1\5\4", text)


def rot_order(text, lf):
    """Two values computed one after the other and read together next (`a < b`), in registers against the rotation
    (ecx, then eax): the source computed them the other way round and the scheduler swapped them (Spore 007f87e0)."""
    import l2c_nest
    no = {"eax": 0, "ecx": 1, "edx": 2}
    got = collections.defaultdict(set)
    for k in range(len(lf.ins)):
        for r in lf.acc[k][1]:
            if r in no:
                got[lf.var_written(k, r)].add(r)
    def busy(x, y, r):
        kx = next((k for k in range(len(lf.ins)) if any(lf.var_written(k, q) == x for q in lf.acc[k][1] if q in no)), None)
        ky = next((k for k in range(len(lf.ins)) if r in lf.acc[k][1] and lf.var_written(k, r) == y), None)
        return kx is not None and ky is not None and any(r in lf.acc[k][0] for k in range(kx + 1, ky + 1))
    ls, pat = text.split("\n"), re.compile(r"^( +)(t\d+) = (.*);$")
    for k in range(len(ls) - 2):
        a, b = pat.match(ls[k]), pat.match(ls[k + 1])
        if not a or not b or a.group(1) != b.group(1) or "volatile" in ls[k] + ls[k + 1]:
            continue
        x, y = a.group(2), b.group(2)
        if len(got[x]) != 1 or len(got[y]) != 1 or no[min(got[x])] <= no[min(got[y])]:
            continue
        if os.environ.get("L2C_ROTBUSY", "1") == "1" and busy(x, y, min(got[y])):
            continue                                     # (y's register held another value: x had to skip it, 0067aee0)
        if l2c_nest.has_call(a.group(3)) or l2c_nest.has_call(b.group(3)) or re.search(r"\b%s\b" % x, b.group(3)) or \
                re.search(r"\b%s\b" % y, a.group(3)):
            continue
        if re.search(r"\b%s\b" % x, ls[k + 2]) and re.search(r"\b%s\b" % y, ls[k + 2]):
            ls[k], ls[k + 1] = ls[k + 1], ls[k]
    return "\n".join(ls)


_SUBRMW = re.compile(r"(?m)^( +)(t\d+) = \(int\)\(\(?\(?(?:\(int\))?\(*((?:\(int\))?\(?\*\(int\*\)[^;\n]*?)\)* - \(int\)(\d+)\);\n"
                     r"\1(\*\(int\*\)[^;=\n]*) = \(int\)\(\2\);$")


def in_place_sub(text):
    """`t = *p - K; *p = t;` where the code has `sub r, K`: `*p = *p - K; t = *p;`. c2 writes sub for an update of
    memory and `add r, -K` for a difference taken into a variable."""
    bare = lambda x: re.sub(r"[()\s]", "", x)

    def f(m):
        ind, t, src, k, dst = m.groups()
        if bare(dst) not in bare(src):
            return m.group(0)
        return "%s%s = (int)(%s - (int)%s);\n%s%s = (int)(%s);" % (ind, dst, dst, k, ind, t, dst)
    return _SUBRMW.sub(f, text)


def block_locals(text):
    """A local in memory that one block alone uses, declared in that block: its life ends there, so a call after the
    block can be a jump (Spore 00c50eb0). A use of its address (a temporary set to it: `p = &lo; .. f(p)`) is a use."""
    out = text
    for m in re.finditer(r"(?m)^    ((?:unsigned |signed )?\w+ (v_l\d+)(?:\[\d+\])?;)\n", text):
        ls = out.split("\n")
        ind = lambda q: len(ls[q]) - len(ls[q].lstrip())
        d = next((k for k, l in enumerate(ls) if l.strip() == m.group(1)), None)
        held, size = {m.group(2)}, 0
        while len(held) != size:
            size, ad = len(held), "|".join(sorted(held - {m.group(2)}) + ["&%s" % m.group(2)])
            held |= {x.group(1) for l in ls for x in [re.match(r"^\s+(t\d+|v_l\d+) = \((?:int|unsigned int|char\*)\)\(*(?:\((?:int|char\*)\)\(*)*"
                                                               r"(?:%s)\)*(?: [+-] [^;*]*)?;$" % ad, l)] if x}
        us = [k for k, l in enumerate(ls) if k != d and re.search(r"\b(?:%s)\b" % "|".join(held), l) and not re.match(
            r"^\s+(?:unsigned |signed )?\w+ \w+(?:\[\d+\])?;$", l)]
        if d is None or not us:
            continue
        q, lvl = us[0], ind(us[0])
        while q > d:
            q -= 1
            if not ls[q].strip() or ind(q) >= lvl:
                continue
            lvl = ind(q)
            if lvl < 4 or re.match(r"(?:for|while|do|switch)\b", ls[q].strip()):
                break                                    # (a loop's body: the value may be kept from one turn to the next)
            e = next((z for z in range(q + 1, len(ls)) if ls[z].strip() and ind(z) <= lvl), None)
            if ls[q].rstrip().endswith("{") and e and e > us[-1]:
                ls.insert(q + 1, " " * (lvl + 4) + m.group(1))
                del ls[d]
                out = "\n".join(ls)
                break
    return out


def _compiles(t):
    """Not one of the ways a rewrite in first_form is known to leave text that cl refuses."""
    if re.search(r"\(int\)this\s*=(?!=)", t):                  # a cursor's `self = ..`, its function made a member
        return False
    for part in re.split(r"(?m)^(?=struct il2c_m|extern \"C\" .*\)$)", t):      # code moved away from its label / declaration
        if set(re.findall(r"\bgoto (L\w+);", part)) - set(re.findall(r"(?m)^\s*(L\w+):", part)):
            return False
        for v in set(re.findall(r"\b[ov][pq]\d+\b", part)):
            if not re.search(r"(?m)^\s*\w[\w ]*\* %s = " % v, part):
                return False
            depth = None                       # (the depth of the block it is declared in: a use behind that block is outside)
            for l in part.split("\n"):
                if not l.strip():
                    continue
                n = len(l) - len(l.lstrip())
                if depth is not None and n < depth:
                    depth = None
                if re.match(r"\s*\w[\w ]*\* %s = " % v, l):
                    depth = n
                elif depth is None and re.search(r"\b%s\b" % v, l):
                    return False
        for v in set(re.findall(r"\bil2c_[ev]\d+\b", part)):
            if not re.search(r"(?m)^\s*char\s*\*\s*(?:__restrict\s+)?%s;|struct %s\b" % (v, v), part) and \
                    not re.search(r"(?m)^struct %s\b" % v, t):
                return False
    if os.environ.get("L2C_SRCPTR", "1") == "1" and any(
            t.find(v) < t.find("char* %s = " % v) for v in set(re.findall(r"\bil2c_s\d+(?= = \(char\*\))", t))):
        return False                               # (grown.source's pointer read above its declaration: 005c4390)
    return not (re.search(r"(?m)^\s*case ", t) and re.search(r"\b[lr]q1 =", t))    # its initialisation skipped by a case


def adjustor_thunk(img, va, size):
    """`sub ecx, N; jmp f` is cl's adjustor thunk: what it makes for a class whose override of f is inherited from
    two bases, the second at offset N. No source function has those bytes, so the unit declares that class; the
    object's .comment names the thunk's symbol for lbench (`lbench-thunk <prefix>`)."""
    b = bytes(img.bytes_at(va, size)) if hasattr(img, "bytes_at") else img.data[img.off(va):img.off(va) + size]
    if size == 8 and b[:2] == b"\x83\xe9" and b[3] == 0xe9:
        n, rel = b[2], int.from_bytes(b[4:8], "little", signed=True)
    elif size == 11 and b[:2] == b"\x81\xe9" and b[6] == 0xe9:
        n, rel = int.from_bytes(b[2:6], "little"), int.from_bytes(b[7:11], "little", signed=True)
    else:
        return None
    if n < 4 or n % 4 or n > 0x10000:
        return None
    tgt = va + size + rel
    f, cls = "FUN_%08x" % tgt, "C_%08x" % tgt
    pad = "    char pad[%d];\n" % (n - 4) if n > 4 else ""
    return ("struct TB1_%08x {\n    virtual void %s();\n%s};\n" % (va, f, pad) +
            "struct TB2_%08x {\n    virtual void %s();\n};\n" % (va, f) +
            "struct %s : TB1_%08x, TB2_%08x {\n    void %s();\n    %s();\n};\n" % (cls, va, va, f, cls) +
            "%s::%s() {}\n" % (cls, cls) +
            "#pragma comment(user, \"lbench-thunk ?%s@%s@@W\")\n" % (f, cls))


_SPILLCVT = re.compile(rb"\xf3\x0f\x11(\x04\x24|\x44\x24.)\xf3\x0f\x2c(?:\x04\x24|\x44\x24.)", re.S)


def spill_convert(img, va, size, text):
    """`movss [esp+k], xmm; cvttss2si r, [esp+k]`: the float went through memory before the conversion. cl does that
    for a volatile store read back plainly (`*(volatile float*)&y = x; return (int)y;`): the one-use float local the
    conversion reads is written that way. Text unchanged when the bytes lack the pair or no local fits."""
    b = bytes(img.bytes_at(va, size)) if hasattr(img, "bytes_at") else img.data[img.off(va):img.off(va) + size]
    m = _SPILLCVT.search(b)
    if not m or b[m.start() + 3:m.start() + 3 + len(m.group(1))] != b[m.end() - len(m.group(1)):m.end()]:
        return text
    if os.environ.get("L2C_SPILLCVT", "1") != "1":
        return text
    pat = re.compile(r"(?m)^( +)(v_\w+) = (.*);\n( +\w+ = \(int\)\(\2\);)$")
    def rep(m_):
        v = m_.group(2)
        if len(re.findall(r"\b%s\b" % v, text)) != 3 or not re.search(r"(?m)^ +float %s;$" % v, text):
            return m_.group(0)
        return "%s*(volatile float*)&%s = %s;\n%s" % (m_.group(1), v, m_.group(3), m_.group(4))
    return pat.sub(rep, text, count=1)


def squares_in_place(text):
    """`tN = *(float*)(P);` whose only use is `tN * tN` in the statement after a run of such loads: the load is
    written inside the product (cl evaluates `x*x + y*y + z*z` of fields in field order; through temps it loads them
    last first). Off with L2C_SQINPLACE=0."""
    if os.environ.get("L2C_SQINPLACE", "1") != "1":
        return text
    lines = text.split("\n")
    ld = re.compile(r"^ +(t\d+) = (\*\(float\*\)\([^;]*\));$")
    drop = set()
    for i, l in enumerate(lines):
        m = ld.match(l)
        if not m:
            continue
        t, load = m.group(1), m.group(2)
        code = [x for x in lines if not re.match(r"^ +float %s;$" % t, x)]
        if len(re.findall(r"\b%s\b" % t, "\n".join(code))) != 3:
            continue
        j = i + 1
        while j < len(lines) and ld.match(lines[j]):
            j += 1
        if j >= len(lines) or len(re.findall(r"\b%s \* %s\b" % (t, t), lines[j])) != 1 or \
                len(re.findall(r"\b%s\b" % t, lines[j])) != 2:
            continue
        depth, end = 0, None                                 # (a difference of two loads is a factor in parentheses)
        for q, c in enumerate(load[9:]):
            depth += (c == "(") - (c == ")")
            if not depth:
                end = q
                break
        if end != len(load) - 10:
            load = "(%s)" % load
        lines[j] = re.sub(r"\b%s \* %s\b" % (t, t), lambda _m: "%s * %s" % (load, load), lines[j])
        drop.add(i)
        drop.update(k for k, x in enumerate(lines) if re.match(r"^ +float %s;$" % t, x))
    if not drop:
        return text
    return "\n".join(x for k, x in enumerate(lines) if k not in drop)


def byte_locals(text):
    """`int v_lN` with N = 1 mod 4 whose only uses are `&v_lN`: a one-byte local (cl puts a char at the top byte of
    its slot, `lea r, [esp+k+3]`), declared char. Off with L2C_BYTELOCALS=0."""
    if os.environ.get("L2C_BYTELOCALS", "1") != "1":
        return text
    for m in list(re.finditer(r"(?m)^( +)int (v_l(\d+));$", text)):
        v, N = m.group(2), int(m.group(3))
        if N % 4 != 1:
            continue
        uses = len(re.findall(r"\b%s\b" % v, text)) - 1
        addr = len(re.findall(r"&\(?%s\b" % v, text))
        if uses and uses == addr:
            text = text.replace(m.group(0), "%schar %s;" % (m.group(1), v), 1)
    return text


def asm_frame(ins, flags):
    """MMX or packed SSE2 in an ebp frame that aligns nothing: /Od code, or an __asm block at /O2 (cl keeps the frame
    pointer for a function with __asm; the same work in intrinsics has no frame, or one realigned for its vectors)"""
    return "/Oy-" not in flags.split() and [i.op_str for i in ins[:2]] == ["ebp", "ebp, esp"] and \
        not any(i.mnemonic == "and" and i.op_str.startswith("esp,") for i in ins) and any(i.mnemonic in simd.STRONG for i in ins)


def unit0(img, va, size, mask=None, flags=None, partial=None, od=None):
    """(C++ text, lifter): _unit, then function addresses used as values resolved (`&FUN_<va>`, declared when no call
    declares it; a callee known only as a stand-in member keeps the data form g_<va>)."""
    global _LAST_EM
    import il2c_od                                # what a lift that failed half way left behind would reach this unit
    for left in (il2c_od.SDECLS, il2c_od.WEBS, il2c_od.POSTINC, il2c_od.DELS, il2c_od.SWTEMPS, il2c_od.KCONST,
                 il2c_od.BITFIELDS):
        left.clear()
    _LAST_EM = None
    try:
        if not partial and flags and os.environ.get("L2C_ASMBLOCK", "1") == "1" and (
                "/Od" in flags.split() and any(i.mnemonic in lift2il.PONLY for i in img.insns(va, size)) or
                asm_frame(img.insns(va, size), flags)):
            # packed SSE at /Od: hand-written assembly first (asmlift refuses what cl's own /Od code does: intrinsics
            # through memory), then the intrinsics
            import asmlift
            try:
                return asmlift.asm_unit(img, va, size, mask, flags)
            except Exception as ex2:
                if type(ex2).__name__ != "Unsupported":
                    raise
        _NESTED_V.clear()
        text, lf = _unit(img, va, size, mask, flags, partial, od)
        lf.nested_virt = frozenset(_NESTED_V)
        th = adjustor_thunk(img, va, size) if not partial and os.environ.get("L2C_THUNKS", "1") == "1" else None
        if th:
            return th, lf
        if not partial:
            text = spill_convert(img, va, size, text)
            text = byte_locals(text)
    except Exception as ex:                  # (lift2il's Unsupported and il2c's are two classes)
        if type(ex).__name__ != "Unsupported" or partial or os.environ.get("L2C_ASMBLOCK", "1") != "1" or \
                not re.match(r"^(instruction|x87) ", str(ex)):
            raise
        # an instruction the lift does not model, in an /Od unit: the function may be one inline-asm block
        # (asmlift: register-only code cl never writes at /Od), its body written back as that block
        import asmlift
        try:
            t_, lf_ = asmlift.asm_unit(img, va, size, mask, flags)
            return (t_.replace('extern "C" ', "") if flags and "/TC" in flags.split() else t_), lf_
        except Exception as ex2:
            if type(ex2).__name__ != "Unsupported":
                raise
            raise ex

    if getattr(_LAST_EM, "slotbits_used", False) and not _late() and os.environ.get("L2C_SLOTBITS", "1") == "1":
        # a frame slot read as the other 4-byte type: the cast reading as the alternative (lbench keeps the closer)
        em_keep = _LAST_EM
        os.environ["L2C_SLOTBITS"] = "0"
        try:
            alt, _lf2 = unit(img, va, size, mask, flags, partial, od)
        except Exception:
            alt = None
        finally:
            os.environ["L2C_SLOTBITS"] = "1"
        _LAST_EM = em_keep
        if alt:
            lf._slotalt, lf._slotalt_lf = alt, _lf2
    if not partial and size <= 2500 and getattr(lf, "ret_guess", None) == "void" and not _SECOND[0] and not _late() and os.environ.get("L2C_EHGUARD", "0") == "0":
        # eax at the rets taken for a void function's leftover (lift2il ret_leftover): the reading that returns it
        em_keep = _LAST_EM
        os.environ["L2C_RETREAD"] = "0"
        try:
            valt, vlf = unit(img, va, size, mask, flags, partial, od)
        except Exception:
            valt = None
        finally:
            os.environ["L2C_RETREAD"] = "1"
        _LAST_EM = em_keep
        if valt and valt != text:
            lf._valalt = [("value" if not n_ else n_ + "+value", t_) for n_, t_ in (
                getattr(vlf, "goto_variants", None) or getattr(vlf, "alt_variants", None) or [("", valt)])[:3]]
    if not partial and size <= 2500 and getattr(lf, "ecx_dropped", False) and not _SECOND[0] and not _late() and os.environ.get("L2C_EHGUARD", "0") == "0" and \
            os.environ.get("L2C_RETREAD", "1") == "1":
        # a callee that does not read ecx called with this function's `this` still in it: lifted as no method; the
        # reading where it is one that ignores its `this`
        em_keep = _LAST_EM
        os.environ["L2C_CALLEEECX"] = "0"
        try:
            xalt, xlf = unit(img, va, size, mask, flags, partial, od)
        except Exception:
            xalt = None
        finally:
            os.environ["L2C_CALLEEECX"] = "1"
        _LAST_EM = em_keep
        if xalt and xalt != text:
            lf._valalt = (getattr(lf, "_valalt", None) or []) + [("ecx" if not n_ else n_ + "+ecx", t_) for n_, t_ in (
                getattr(xlf, "goto_variants", None) or getattr(xlf, "alt_variants", None) or [("", xalt)])[:3]]
    if not partial and getattr(lf, "eh", None) and not _SECOND[0] and not _late() and not lf.eh["tries"] and \
            os.environ.get("L2C_EHGUARD", "0") == "0" and os.environ.get("L2C_EHDEGOTO", "0") == "0" and os.environ.get("L2C_EHSCOPES", "1") == "1":
        # the states as empty stand-in objects (eh_scopes guard), and the gotos rewritten before the scopes are
        # found: other readings lbench compiles
        em_keep = _LAST_EM
        lf._ehalt = []
        for env_, val_, nm_ in [("L2C_EHGUARD", "1", "guard")] + ([("L2C_EHDEGOTO", "1", "dg")] if any(
                " OPBRANCH " in l for l in lf.lines) else []):
            os.environ[env_] = val_
            try:
                galt, glf = unit(img, va, size, mask, flags, partial, od)
            except Exception:
                galt = None
            finally:
                os.environ[env_] = "0"
            _LAST_EM = em_keep
            if galt:
                lf._ehalt += [(nm_ if not n_ else nm_ + "+" + n_, t_) for n_, t_ in (
                    getattr(glf, "goto_variants", None) or getattr(glf, "alt_variants", None) or [("", galt)])
                    if t_ != text and t_ not in [x for _n, x in lf._ehalt]]
    if re.search(r"\bv_[la]-\d", text) and not partial and \
            any(i.mnemonic == "and" and i.op_str.startswith("esp,") for i in lf.ins[:12]):
        # a frame slot above a realigned frame's assumed top: no source places a local there
        raise Unsupported("a slot above a realigned frame's top (esp-relative after `and esp, -N`: the padding "
                          "is not modelled)")
    for n_ in sorted(set(int(x) for x in re.findall(r"\bv_a(\d+)\b", text))):
        # an argument slot at an offset no parameter starts at (a byte of a by-value structure, `lea eax,
        # [esp+0x25]`): the bytes of the parameter it lies in (Spore 00a0ea10)
        k_, r_ = n_ - n_ % 4, n_ % 4
        decl_ = re.search(r"(?m)^\s+[\w ]+\*? v_a%d;\n" % n_, text)
        if decl_ and not re.search(r"\bv_a%d\s*=[^=]|&v_a%d\b" % (n_, n_), text) and \
                os.environ.get("L2C_ARGBYTES", "1") == "1":
            # declared but only read (the /Od frame placement declared it): still the parameter's byte, not an
            # uninitialised local (Spore 0053eb10: movzx eax, byte ptr [ebp + 0xe])
            text = text[:decl_.start()] + text[decl_.end():]
            decl_ = None
        if decl_ or not re.search(r"\ba%d\b" % k_, text.split("\n{", 1)[0] + text):
            continue
        ty_ = CTYPE.get(lf.arg_types.get(n_, "2001"), "unsigned char") or "unsigned char"
        text = re.sub(r"&v_a%d\b" % n_, "((char*)&a%d + %d)" % (k_, r_), text)
        text = re.sub(r"\bv_a%d\b" % n_, "(*(%s*)((char*)&a%d + %d))" % (ty_, k_, r_), text)
    for f_ in re.findall(r"(?m)^struct (FUN_[0-9a-f]{8}) \{", text):
        if re.search(r"(?m)^(?:extern \"C\" )?[\w ]+\b__\w+ %s\(" % f_, text) and not partial:
            # what lift2il took for a by-value argument's copy constructor is also called as a plain function
            raise Unsupported("%s both a by-value class's copy constructor and a plain function" % f_)
    if os.environ.get("L2C_RDATA_FLOATS", "1") != "0":
        # without /fp:fast cl gives x87 code a float literal as a double (`fmul qword`): a float an x87
        # instruction reads (`fmul dword [g]`) was a variable (Spore 0066ee50: `GetElapsedSeconds() * gF13ef61c`)
        precise = flags and "/fp:fast" not in flags.split() and "/Od" not in flags.split() and not od and \
            os.environ.get("L2C_X87F4VARS", "0") == "1"
        kept = (getattr(lf, "x87_f4", set()) if precise else set()) | const_ops(lf.ins)
        if os.environ.get("L2C_FPOOL", "1") == "1" and not od and "/Od" not in (flags or "").split():
            import fpool                              # a constant that is not cl's copy of a literal: a variable (fpool.py)
            kept = kept | fpool.named(img)
        text = rdata_floats(text, img, kept)
    if not partial and not od and not (flags and "/Od" in flags.split()) and os.environ.get("L2C_HOMES", "1") == "1":
        text = param_homes(text, va) or text
        if "_InterlockedDecrement" in text and os.environ.get("L2C_CLASSFORMS", "1") == "1":
            import class_forms
            text = drop_unused_decls(drop_dead(class_forms.releases(text)))
        text = bool_callees(text)
    if not od and not (flags and "/Od" in flags.split()) and not getattr(_LAST_EM, "od", False):
        import nearmiss
        # off: as the base text each of these lost rows that a variant matches (261 matches: kept_stores 7, products 3);
        # the search (lbench --search) tries all three
        if os.environ.get("L2C_PRODUCTS", "0") == "1" and ("<< " in text or "* (int)" in text):
            text = nearmiss.products(nearmiss.Unit(text, va))     # cl's leas, shifts and adds for `x * K`
        if os.environ.get("L2C_PARAMLOCAL", "0") == "1" and re.search(r"(?m)^\s+\*\([\w ]+\*\)&\(a\d+\) = ", text):
            u_ = nearmiss.Unit(text, va)          # what is kept in a dead parameter's home: a local
            text = next((t_ for _n, t_ in nearmiss.rw_params(u_)), text) if u_.ok else text
        if os.environ.get("L2C_KEPTSTORES", "0") == "1":
            text = nearmiss.kept_stores(nearmiss.Unit(text, va))
        if "= (bool)" in text:                    # a callee used only as a bool returns one (no test; setne)
            text = nearmiss.bool_callees(nearmiss.Unit(text, va))
    if ret_void_self(text, va):
        text = re.sub(r"(?m)^(\s*)t\d+ = \(int\)(FUN_%08x\()" % va, r"\1\2", text)
    if not partial and getattr(lf, "eh", None) and re.search(r"\b\w*_u_esp\b", text):
        # esp's own value as data (`push ecx; mov eax, esp; mov [esp+N], esp`: an object built in the argument
        # area whose address an EH state keeps)
        raise Unsupported("esp's value stored (an object built in the argument area, kept for EH)")
    if not partial and getattr(lf, "eh", None) and os.environ.get("L2C_NOTHROW", "1") == "1":
        text = nothrow_frees(text)
    if not partial and re.search(r"\b__EH(?:\(|RESUME\b)", text):
        # a state marker the EH writer did not turn into a try / an object's scope (a state changed inside a branch)
        raise Unsupported("EH: a state change the writer does not place (set inside a branch)")
    if not partial:
        occ_ = collections.Counter(re.findall(r"\bt\d+\b", text))
        set_ = set(re.findall(r"(?m)(?:^\s*|; )(t\d+) = ", text)) | set(re.findall(r"&\(?(t\d+)\b", text))
        dec_ = re.findall(r"(?m)^    (?!\s*return\b)[\w ]+\*? (t\d+);$", text)
        ndec_ = collections.Counter(dec_)
        regs_ = getattr(lf, "entry_web_regs", {})
        given = frozenset()
        if any(t in set_ for t in regs_) and hasattr(img, "insns"):
            import callregs                           # (`mov esi, eax; ..; call f; ret`: eax is an argument and set later)
            given = callregs.entry_reads(img, va) - {"ecx", "edx"}
        undef = [t for t in dec_ if occ_[t] > ndec_[t] and t in getattr(lf, "entry_webs", ()) and (
            t not in set_ or set(regs_.get(t, ())) & given)]
        if undef and os.environ.get("L2C_STATICCONV", "1") == "1" and \
                not any("ebp" in regs_.get(t, ()) for t in undef) and len(undef) <= 3:
            # an LTCG-style register convention: the static form, every parameter order tried by the caller
            # (lbench compiles lf.alt_variants and keeps the closest)
            import itertools
            alts = []
            for first in (True, False):
                for perm in itertools.permutations(undef):
                    t2 = static_conv(text, va, list(perm), first)
                    if t2 and t2 not in [a for _n, a in alts]:
                        alts.append(("conv-%s-%s" % ("".join(regs_.get(t, ["?"])[0][1:] for t in perm),
                                                     "first" if first else "last"), t2))
            if alts:
                text = alts[0][1]
                lf.alt_variants = alts
                for t in undef:                          # (the parameter static_conv copies a variable from)
                    regs_["t9" + t[1:]] = regs_[t]
                if getattr(lf, "goto_variants", None):   # goto rewrites: each takes the first order
                    lf.goto_variants = [(n_, static_conv(t_, va, list(undef), True) or t_)
                                        for n_, t_ in lf.goto_variants]
                undef = []
        if undef and any("ebp" in regs_.get(t, ()) for t in undef):
            # ebp live from the entry: an EH unwind funclet (or the handler stub after it) running in its parent's
            # frame; cl emits it with the parent, so it matches when the parent does (not a function of its own)
            raise Unsupported("EH funclet: runs in its parent's frame (ebp from the entry); compiled with its parent")
        if undef:
            # read, never written, and live from the entry in eax, ebx, esi or edi: an argument no standard
            # convention passes (LTCG's custom conventions). (A register a call leaves beside its modelled result,
            # edx of an edx:eax return or eax beside st0, also reads as never written; those stay DIFF rows.)
            raise Unsupported("a register argument outside the standard conventions (%s read at the entry: an "
                              "LTCG custom convention, or ebp: an EH funclet in its parent's frame)" % ", ".join(undef[:3]))
    if re.search(r"\bv_[la]-\d", text) and not partial:
        # the bytes above the topmost dword local of a frame without ebp (`mov word ptr [esp+0x1a]` with the slots
        # named from entry-4): a valid slot, only its name needs no minus sign
        text = re.sub(r"\bv_([la])-(\d+)", r"v_\1m\2", text)
    em = _LAST_EM
    fas = sorted(set(int(x, 16) for x in re.findall(r"@@FA([0-9a-f]{8})@@", text)))
    if fas:
        calls = em.calls if em is not None else {}
        cxx = "struct" in text and bool(getattr(lf, "eh", None))
        lang_c = bool(flags) and "/TC" in flags.split()
        decls = []
        for f in fas:
            c = calls.get(f)
            if c and c["this_sigs"] and not c["sigs"]:
                # a member function's address: the bits of the pointer to member (single inheritance: 4 bytes)
                sig = sorted(c["this_sigs"])[0]
                r = c.get("fret") or ("bool" if c.get("rts") == {"bool"} else "int" if c["ret"] else "void")
                text = text.replace("@@FA%08x@@" % f, "il2c_mfa((%s (C_%08x::*)(%s))&C_%08x::FUN_%08x)" % (
                    r, f, ", ".join(sig), f, f))
                if not any("il2c_mfa(T" in d for d in decls):
                    decls.append("template<class T> __forceinline int il2c_mfa(T p) { return *(int*)&p; }")
                continue
            text = text.replace("@@FA%08x@@" % f, "&FUN_%08x" % f)
            if not c and f != va:
                decls.append('%svoid __cdecl FUN_%08x(%s);' % ("" if cxx or lang_c else 'extern "C" ', f,
                                                             "" if lang_c else "..."))
        if decls:
            text = "\n".join(decls) + "\n" + text
    text = degoto.signed_mod(text)
    lf.goto_shapes, lf.goto_variants = [], []
    vr = None
    if (od or (flags and "/Od" in flags.split()) or getattr(_LAST_EM, "od", False)) and \
            os.environ.get("L2C_VALRET", "1") == "1" and degoto.HAS_GOTO.search(text):
        try:
            vr = value_returns(text)
        except Exception:
            vr = None
    if os.environ.get("L2C_GOTO") != "1" and degoto.HAS_GOTO.search(text):
        # no goto in the output, ever (lift2il.md "No goto"): the structured rewrites, the first one returned, the
        # others for a caller that compiles them (lbench) to keep the one that matches
        lf.goto_shapes = degoto.shapes(text)
        raw = lf.rawgoto = text
        try:
            lf.goto_variants = degoto.variants(text)
        except degoto.Fail as ex:
            alt_ = [x for x in getattr(lf, "_ehalt", None) or [] if not degoto.HAS_GOTO.search(x[1])]
            if os.environ.get("L2C_ALLOWGOTO") != "1" and not alt_:
                raise Unsupported(str(ex)[:300])
            lf.goto_variants = alt_                     # (an EH function's other readings have a goto-free form)
        if os.environ.get("L2C_ALLOWGOTO") == "1":
            # the lift as it came, gotos and all: tried last (lbench), after every goto-free rewrite
            lf.goto_variants = list(lf.goto_variants) + [("goto", raw)]
        text = lf.goto_variants[0][1]
        lf.src_form = lf.goto_variants[0][0].startswith("src-")   # (layout.arrange)
        lf.src_returns = lf.src_form and lf.goto_variants[0][0] in degoto.RESTORED     # (its short returns are the source's)
    if vr:                                             # the join-temporary returns, first (degoto'd if still goto)
        try:
            vv = degoto.variants(vr) if degoto.HAS_GOTO.search(vr) else [("valret", vr)]
        except degoto.Fail:
            vv = []
        if vv:
            if not lf.goto_shapes:
                lf.goto_shapes = degoto.shapes(text) if degoto.HAS_GOTO.search(text) else ["to-return"]
            lf.goto_variants = [("valret+" + n_ if n_ != "valret" else n_, t_) for n_, t_ in vv[:2]] + \
                list(lf.goto_variants)
            text = lf.goto_variants[0][1]
    if not od and os.environ.get("L2C_FRAMEPRAGMA", "1") != "0" and len(lf.ins) > 1 and \
            lf.ins[0].mnemonic == "push" and lf.ins[0].op_str == "ebp" and \
            lf.ins[1].mnemonic == "mov" and lf.ins[1].op_str == "ebp, esp" and \
            not any(i.mnemonic == "and" and i.op_str.startswith("esp, ") for i in lf.ins[2:8]):
        # (a frame realigned for vectors keeps ebp by itself, and under this pragma cl takes ebx for it instead)
        # an ebp frame in an optimized unit: the source switched frame-pointer omission off for it (Scarface's
        # Xbox build: 927 matched sources carry the pragma). Under /Oy cl would drop `push ebp; mov ebp, esp`;
        # a unit already built with a frame (/Oy-, EH, a realigned or alloca frame) compiles the same with it
        text = '#pragma optimize("y", off)\n' + text
    if getattr(lf, "_slotalt", None) and lf.goto_shapes:
        # goto rows: the cast reading's goto-free rewrites join the list lbench compiles
        lf.goto_variants = list(lf.goto_variants) + [(n_ + "+slotcast", t_) for n_, t_ in
                                                     (getattr(lf._slotalt_lf, "goto_variants", None) or [])]
    elif getattr(lf, "_slotalt", None) and lf._slotalt != text:
        lf.alt_variants = (getattr(lf, "alt_variants", None) or [("slotbits", text)]) + [("slotcast", lf._slotalt)]
    if not partial and getattr(lf, "eh", None) and os.environ.get("L2C_VOIDALT", "1") == "1":
        # an EH function ends with its destructors: the eax they leave reads as a return value. Both are compiled
        m_ = re.search(r"(?m)^int (__\w+) FUN_%08x\(" % va, text)
        if m_:
            def vo_(t):
                t = re.sub(r"(?m)^int (__\w+ FUN_%08x\()" % va, r"void \1", t)
                h_, b_ = t.split(re.search(r"(?m)^void __\w+ FUN_%08x\(" % va, t).group(0), 1) if re.search(
                    r"(?m)^void __\w+ FUN_%08x\(" % va, t) else (t, "")
                return re.sub(r"(?m)^(\s+)return [^;]*;$", r"\1return;", b_) and h_ + re.search(
                    r"(?m)^void __\w+ FUN_%08x\(" % va, t).group(0) + re.sub(
                        r"(?m)^(\s+)return [^;]*;$", r"\1return;", b_)
            if lf.goto_shapes:
                lf.goto_variants = list(lf.goto_variants) + [(n_ + "+void", vo_(t_)) for n_, t_ in lf.goto_variants]
            else:
                lf.alt_variants = (getattr(lf, "alt_variants", None) or [("plain", text)]) + [("void", vo_(text))]
    if not lf.goto_shapes and not getattr(lf, "eh", None) and os.environ.get("L2C_VOIDALT", "1") == "1":
        v = void_alt(text, va)
        if v:
            lf.alt_variants = (getattr(lf, "alt_variants", None) or [("plain", text)]) + [("void", v)]
    guess = getattr(lf, "ret_guess", None)
    if guess == "maybe" and not getattr(lf, "eh", None):   # (an EH function's void reading is compiled above)
        if lf.goto_shapes:
            lf.goto_variants = list(lf.goto_variants) + [(n_ + "+void", v_) for n_, v_ in
                                                         ((n_, as_void(t_, va)) for n_, t_ in lf.goto_variants) if v_]
        elif not any(n_ == "void" for n_, _t in getattr(lf, "alt_variants", None) or []):
            v = as_void(text, va)
            if v:
                lf.alt_variants = (getattr(lf, "alt_variants", None) or [("plain", text)]) + [("void", v)]
    if getattr(lf, "_valalt", None):
        if lf.goto_shapes:
            lf.goto_variants = list(lf.goto_variants) + lf._valalt
        else:
            lf.alt_variants = (getattr(lf, "alt_variants", None) or [("plain", text)]) + [
                x for x in lf._valalt if not degoto.HAS_GOTO.search(x[1])]
    if "il2c_ecxfirst" in text and ((not flags) or any(f in ("/Ob1", "/Ob2") for f in flags.split())):
        text = ecx_first_calls(text)                   # (without /Ob the wrapper is a call: 0055de60)
        for at in ("goto_variants", "alt_variants"):   # (and in every rewrite: 004abaf0, 00491900)
            if getattr(lf, at, None):
                setattr(lf, at, [(n_, ecx_first_calls(t_)) for n_, t_ in getattr(lf, at)])
    if getattr(_LAST_EM, "od", False) and not lf.goto_shapes and os.environ.get("L2C_INLMETH", "1") == "1":
        try:
            v = inline_methods(text)
        except Exception:
            v = None
        if v and v != text:
            lf.alt_variants = (getattr(lf, "alt_variants", None) or [("plain", text)]) + [("inlmeth", v)]
    if ">> " in text and not lf.goto_shapes and os.environ.get("L2C_VSIZE", "1") == "1":
        v = vsize(text)
        if v and v != text:
            lf.alt_variants = (getattr(lf, "alt_variants", None) or [("plain", text)]) + [("vsize", v)]
    if "il2c_bi_" in text and not lf.goto_shapes and os.environ.get("L2C_BIREF", "1") == "1":
        v = bi_ref(text)
        if v and v != text:
            lf.alt_variants = (getattr(lf, "alt_variants", None) or [("plain", text)]) + [("biref", v)]
    if getattr(_LAST_EM, "od", False) and not lf.goto_shapes and os.environ.get("L2C_INLGET", "1") == "1":
        g = inline_getters(text)
        if g:
            lf.alt_variants = (getattr(lf, "alt_variants", None) or [("plain", text)]) + g
    if getattr(_LAST_EM, "od", False) and not lf.goto_shapes and os.environ.get("L2C_ODCHAIN", "1") == "1":
        have = {t_ for _n, t_ in (getattr(lf, "alt_variants", None) or [])} | {text}
        more = []
        for bn, bt in [("", text)] + [x for x in (getattr(lf, "alt_variants", None) or []) if x[0] != "plain"][:5]:
            for n_, t_ in od_chains(bt):
                if t_ not in have:
                    have.add(t_)
                    more.append((bn + "+" + n_ if bn else n_, t_))
        if more:
            lf.alt_variants = (getattr(lf, "alt_variants", None) or [("plain", text)]) + more
    if not getattr(_LAST_EM, "od", False) and not lf.goto_shapes and os.environ.get("L2C_O2CHAIN", "1") == "1":
        have = {t_ for _n, t_ in (getattr(lf, "alt_variants", None) or [])} | {text}
        more = []
        for bn, bt in [("", text)] + [x for x in (getattr(lf, "alt_variants", None) or []) if x[0] != "plain"][:3]:
            for n_, t_ in o2_chains(bt):
                if t_ not in have:
                    have.add(t_)
                    more.append((bn + "+" + n_ if bn else n_, t_))
        if more:
            lf.alt_variants = (getattr(lf, "alt_variants", None) or [("plain", text)]) + more
    if lf.goto_shapes and lf.goto_variants and os.environ.get("L2C_GOTOALT", "1") == "1":
        # the same alternative readings on the first goto rewrites (the choice of rewrite and of reading multiply)
        od_ = getattr(_LAST_EM, "od", False)
        more, seen = [], {t_ for _n, t_ in lf.goto_variants}
        for n_, t_ in lf.goto_variants[:3]:
            got = []
            for nm, fn, on in (("void", lambda t: void_alt(t, va), not getattr(lf, "eh", None)),
                               ("inlmeth", inline_methods, od_), ("vsize", vsize, ">> " in t_),
                               ("biref", bi_ref, "il2c_bi_" in t_),
                               ):
                if not on:
                    continue
                try:
                    v = fn(t_)
                except Exception:
                    v = None
                if v:
                    got.append((nm, v))
            if not od_:
                got += o2_chains(t_)
            else:
                try:
                    got += inline_getters(t_) or []
                    got += od_chains(t_)
                except Exception:
                    pass
            for nm, v in got:
                if v not in seen:
                    seen.add(v)
                    more.append((n_ + "+" + nm, v))
        lf.goto_variants = list(lf.goto_variants) + more
    if getattr(lf, "_ehalt", None):
        if lf.goto_shapes:
            lf.goto_variants = list(lf.goto_variants) + [x for x in lf._ehalt if x not in lf.goto_variants]
        else:
            lf.alt_variants = (getattr(lf, "alt_variants", None) or [("plain", text)]) + [
                x for x in lf._ehalt if not degoto.HAS_GOTO.search(x[1])]
    if not partial and not getattr(_LAST_EM, "od", False) and not od and os.environ.get("L2C_ARGLOADS", "1") == "1" and \
            os.environ.get("L2C_EHGUARD", "0") == "0":
        v = arg_loads(text)
        if v and v != text:
            if lf.goto_shapes:
                lf.goto_variants = list(lf.goto_variants) + [("cls-args", v)]
            else:
                lf.alt_variants = (getattr(lf, "alt_variants", None) or [("plain", text)]) + [("cls-args", v)]
    if not partial and not getattr(_LAST_EM, "od", False) and not od and os.environ.get("L2C_CLASSFORMS", "1") == "1" \
            and os.environ.get("L2C_EHGUARD", "0") == "0" and len(text) < 40000:
        # inlined member functions as member functions again (class_forms.py; a huge unit's lift would run out of time)
        import class_forms
        srcs_ = [("", text)] + [("-" + n_, t_) for n_, t_ in (getattr(lf, "goto_variants", None) or [])[1:4]
                                if not degoto.HAS_GOTO.search(t_)]
        srcs_ += [("-void", t_) for n_, t_ in (getattr(lf, "alt_variants", None) or []) if n_ == "void"] + \
            [("-" + n_, t_) for n_, t_ in (getattr(lf, "goto_variants", None) or [])
             if n_.endswith("+void") and not n_.startswith(("guard", "dg"))][:1]
        al_ = arg_loads(text)
        all_ = class_forms.methods(text, va, "sd")
        nall_ = len(set(re.findall(r"\bstruct (il2c_m\d+_)", all_))) if all_ else 0
        for nm_, src_, wh_, only_ in [x + (None,) if len(x) == 3 else x for x in [
                ("cls-meth" + n_, t_, "sd") for n_, t_ in srcs_] + [("cls-dtor", text, "d"), ("cls-void", text, "v")] + (
                [("cls-meth-args", al_, "sd")] if al_ else []) + (
                    [("cls-meth%d" % k_, text, "sd", {k_}) for k_ in range(1, min(nall_, 5) + 1)] if nall_ > 1 else [])]:
            v = class_forms.methods(src_, va, wh_, only_)
            if v and v != text:
                if lf.goto_shapes:
                    lf.goto_variants = list(lf.goto_variants) + [(nm_, v)]
                elif v not in [x for _n, x in getattr(lf, "alt_variants", None) or []]:
                    lf.alt_variants = (getattr(lf, "alt_variants", None) or [("plain", text)]) + [(nm_, v)]
    if not od and not partial and size <= 2000 and not getattr(_LAST_EM, "od", False) and \
            os.environ.get("L2C_NEST", "1") == "1" and \
            all(os.environ.get(k_, "1") == "1" for k_ in ("L2C_RETREAD", "L2C_CALLEEECX", "L2C_SLOTBITS")) and \
            os.environ.get("L2C_EHGUARD", "0") == "0":
        # the temporaries read once written back into their readers (l2c_nest): all of them, or only those of calls'
        # arguments, conditions, or plain loads. Last: lbench stops at the first variant that matches
        import l2c_nest
        seen_ = {text}
        nv_ = []
        for name, v in (("scopy", l2c_nest.struct_copies(text)), ("vtbar", l2c_nest.vtable_barrier(text)),
                        ("vtvol", l2c_nest.vtable_barrier(text, True)), ("stbar", l2c_nest.store_barrier(text))):
            if v:
                seen_.add(v)
                nv_.append((name, v))
        for mode in (None, "args", "cond", "loads", "fcall"):
            v = l2c_nest.nest(text, mode)
            if v and v not in seen_:
                seen_.add(v)
                nv_.append(("nest" + ("-" + mode if mode else ""), v))
        ca_ = l2c_nest.spread(l2c_nest.spread(text, "copy") or text, "addr")
        for name, v in (("addr", l2c_nest.spread(text, "addr")), ("read", l2c_nest.spread(text, "read")),
                        ("reuse", l2c_nest.reuse(text)),
                        ("copy-addr-nest", l2c_nest.nest(ca_) if ca_ else None)) + tuple(
                            (n_ + (q_ and "-" + q_), l2c_nest.nest(b_, q_) if q_ == "args" else
                             l2c_nest.spread(b_, "read") if q_ == "read" else l2c_nest.nest(b_) if q_ else b_)
                            for n_, b_ in (("frame", l2c_nest.frame_struct(text)),
                                           ("frametop", l2c_nest.frame_struct(text, True)))
                            if b_ for q_ in (("", "args", "read") if n_ == "frame" else ("", "nest"))):
            if v and v not in seen_:
                seen_.add(v)
                nv_.append((name, v))
        if nv_ and lf.goto_shapes:
            lf.goto_variants = list(lf.goto_variants) + nv_
        elif nv_:
            lf.alt_variants = (getattr(lf, "alt_variants", None) or [("plain", text)]) + nv_
    if not od and not partial and not getattr(_LAST_EM, "od", False) and os.environ.get("L2C_LIBCALLS", "1") == "1" and \
            not (flags and "/TC" in flags.split()):
        v = lib_calls(text, img)
        if v:
            for at in ("goto_variants", "alt_variants"):
                if getattr(lf, at, None):
                    setattr(lf, at, [(n_, lib_calls(t_, img) or t_) for n_, t_ in getattr(lf, at)])
            if lf.goto_shapes:
                lf.goto_variants = list(lf.goto_variants) + [("nolib", text)]
            else:
                lf.alt_variants = (getattr(lf, "alt_variants", None) or [("lib", v)]) + [("nolib", text)]
            text = v
    def last_(t):
        # an inline-asm operand that became an array element; C has no extern "C"; the headers before 15.00 no _mm_cvtss_f32
        t = re.sub(r"(__asm \{ \w+ \w+ ptr )\[\(\*\([\w ]+\*\)&(\w+)\[(\d+)\]\)\]",
                   lambda m_: "%s%s[%d]" % (m_.group(1), m_.group(2), 4 * int(m_.group(3))), t)
        if flags and "/TC" in flags.split():
            t = t.replace('extern "C" ', "")
        if "_mm_cvtss_f32(" in t and cl_major() < 15:
            t = "#define _mm_cvtss_f32(v) ((v).m128_f32[0])\n" + t
        return t
    if "__asm" in text or (flags and "/TC" in flags.split()) or "_mm_cvtss" in text:
        text = last_(text)
        for at in ("goto_variants", "alt_variants"):
            if getattr(lf, at, None):
                setattr(lf, at, [(n_, last_(t_)) for n_, t_ in getattr(lf, at)])
    text = void_if_no_return(text, va)
    for at in ("goto_variants", "alt_variants"):
        if getattr(lf, at, None):
            setattr(lf, at, [(n_, void_if_no_return(t_, va)) for n_, t_ in getattr(lf, at)])
    if not od and os.environ.get("L2C_POPCHECK", "1") == "1":
        for x_, n_, pop_ in pop_mismatch(text, lf):  # the callee's own `ret N` says how many arguments it takes
            lf.flow_bad.append("%s takes %d bytes of arguments, not %d" % (x_, pop_, n_ * 4))
    lf.unset = unset_temps(text)
    if lf.unset:                                  # said in the unit: the lift misread something there
        text += "\n// reads what nothing sets (the lift is wrong there): %s\n" % ", ".join(lf.unset)
    vas = getattr(lf, "pop0_calls", None)
    if vas and os.environ.get("L2C_POP0", "1") == "1":
        nv_ok = getattr(lf, "nested_virt", ())
        text = nest_getters(text, vas, nv_ok)
        for at in ("goto_variants", "alt_variants"):
            if getattr(lf, at, None):
                setattr(lf, at, [(n_, nest_getters(t_, vas, nv_ok)) for n_, t_ in getattr(lf, at)])
    if not od and "(*(int*)&v_l" in text and os.environ.get("L2C_FRAMECOPY", "1") == "1":
        # a frame structure copied out by dwords, as one structure assignment (framecopy.py): more variants
        import framecopy
        at = "goto_variants" if lf.goto_shapes else "alt_variants"
        vs, n = [], 0
        for n_, t_ in getattr(lf, at, None) or [("plain", text)]:
            f_ = framecopy.rewrite(t_) if n < 5 and n_ != "goto" else None
            if f_:
                n += 1
                vs.append(((n_ + "+" if n_ else "") + "struct", f_))
            vs.append((n_, t_))
        if n:
            first = next(k for k, v in enumerate(vs) if not v[0].endswith("struct"))
            vs.insert(0, vs.pop(first))              # the text unit() returns stays the first variant
            setattr(lf, at, vs)
    if not od and re.search(r"\breturn \(?(?:\(int\)|\()*a4\b", text) and os.environ.get("L2C_SRET", "1") == "1":
        # a function that fills what its first argument points to and returns it: one that returns a class (an
        # iterator, a pair), as readings (nearmiss.rw_sret; the result pointer aliases nothing: Spore 00976550)
        import nearmiss
        at = "goto_variants" if lf.goto_shapes else "alt_variants"
        vs, n = [], 0
        for n_, t_ in getattr(lf, at, None) or [("plain", text)]:
            vs.append((n_, t_))
            if n < 6 and n_ != "goto":
                u_ = nearmiss.Unit(t_, va)
                for _tag, f_ in (nearmiss.rw_sret(u_) if u_.ok else ()):
                    n += 1
                    vs.append(((n_ + "+" if n_ else "") + "sret", f_))
        if n:
            setattr(lf, at, vs)
    if not od and os.environ.get("L2C_RETBYTE", "1") == "1" and ret_byte(text, va) != text:
        # `return (bool)(b)` of a byte the code returns as it is (no setne): the function returns a byte
        text = ret_byte(text, va)
        for at in ("goto_variants", "alt_variants"):
            if getattr(lf, at, None):
                setattr(lf, at, [(n_, ret_byte(t_, va)) for n_, t_ in getattr(lf, at)])
    for tag_, fn_, env_ in (("restrict", restrict_calls, "L2C_RESTRICT"), ("ptrload", ptr_loads, "L2C_PTRLOAD"),
                            ("leabar", lea_barriers, "L2C_LEABAR"), ("newbar", new_barriers, "L2C_NEWBAR"),
                            ("oneret", one_return, "L2C_ONERET"),
                            ("rsall", lambda t_: restrict_params(t_, va), "L2C_RSALL")):
        # readings that change what c2 takes to overlap (sched.md rule 4): restrict_calls, ptr_loads
        if od or os.environ.get(env_, "1") != "1" or fn_(text) == text:
            continue
        at = "goto_variants" if lf.goto_shapes else "alt_variants"
        vs, n = [], 0
        for n_, t_ in getattr(lf, at, None) or [("plain", text)]:
            vs.append((n_, t_))
            f_ = fn_(t_) if n < 4 and n_ != "goto" else t_
            if f_ != t_:
                n += 1
                vs.append(((n_ + "+" if n_ else "") + tag_, f_))
        if n:
            setattr(lf, at, vs)
    if not od and ERASE.search(text) and os.environ.get("L2C_ERASE", "1") == "1":
        # a vector's erase (`if (p + 1 < mpEnd) move(p + 1, mpEnd, p)`): p + 1 is computed before mpEnd is loaded
        # (Spore 009241f0), as readings
        at = "goto_variants" if lf.goto_shapes else "alt_variants"
        vs, n = [], 0
        for n_, t_ in getattr(lf, at, None) or [("plain", text)]:
            vs.append((n_, t_))
            f_ = ERASE.sub(r"\1\4\n\1\2\n\6", t_) if n < 4 and n_ != "goto" else t_
            if f_ != t_:
                n += 1
                vs.append(((n_ + "+" if n_ else "") + "erase", f_))
        if n:
            setattr(lf, at, vs)
    if not od and VT2.search(text) and os.environ.get("L2C_VTPTR", "1") == "1":
        # a second base's vtable pointer (its own constructor / destructor inlined: `((B*)(this + 8))->__vfptr = ..`) is
        # stored through that base's pointer, which keeps its order (nearmiss.rw_ptr; Spore 00ff8780), as readings
        at = "goto_variants" if lf.goto_shapes else "alt_variants"
        vs, n = [], 0
        for n_, t_ in getattr(lf, at, None) or [("plain", text)]:
            vs.append((n_, t_))
            f_ = vt_ptrs(t_) if n < 4 and n_ != "goto" else t_
            if f_ != t_:
                n += 1
                vs.append(((n_ + "+" if n_ else "") + "vtptr", f_))
        if n:
            setattr(lf, at, vs)
    if re.search(r"(?m)^ +t\d+ = \(int\)\(\(il2c_vc\d+\*\)\([^;]*\)\)->s\d+\(\);$", text):
        # an argument-less virtual call whose result the next call takes: nested in it, as a reading
        if lf.goto_shapes:
            have = {t_ for _n, t_ in lf.goto_variants}
            lf.goto_variants = list(lf.goto_variants) + [
                (n_ + "+nest", v) for n_, t_ in lf.goto_variants[:3] for v in [nest_getters(t_, vas or ())] if v not in have]
        else:
            v = nest_getters(text, vas or ())
            if v != text:
                lf.alt_variants = (getattr(lf, "alt_variants", None) or [("plain", text)]) + [("nest", v)]
    return text, lf


def lib_calls(text, img):
    """Calls of an import thunk of memcpy / memset (`FUN_011e0744(d, s, n)`) by the function's own name, so that cl
    sees its intrinsic: what it knows of the call (which memory it writes, that eax holds d) is not what it knows of
    an unknown function's. -> the text, or None when there is none"""
    import crtfp
    names = {}
    for a in set(re.findall(r"\bFUN_([0-9a-f]{8})\(", text)):
        n = crtfp.import_thunk(img, int(a, 16))
        if n in ("memcpy", "memset") and "&FUN_" + a not in text:
            names[a] = n
    for a, n in names.items():
        out, i = "", 0
        new = re.sub(r"(?m)^[^\n=]*\bFUN_%s\([^\n]*\);\n(?=(?:[^\n]*\n)*?\{\n)" % a, "", text, count=1)   # its declaration
        if new == text:
            return None
        while True:
            k = new.find("FUN_%s(" % a, i)
            if k < 0:
                break
            j, d, args, s = k + 13, 1, [], k + 13
            while j < len(new) and d:
                d += new[j] in "(["
                d -= new[j] in ")]"
                if (new[j] == "," and d == 1) or d == 0:
                    args.append(new[s:j].strip())
                    s = j + 1
                j += 1
            if len(args) != 3:
                return None
            out += new[i:k] + "%s((void*)(%s), %s(%s), (unsigned int)(%s))" % (
                n, args[0], "(const void*)" if n == "memcpy" else "(int)", args[1], args[2])
            i = j
        text = out + new[i:]
    if not names:
        return None
    return text if "#include <string.h>" in text else "#include <string.h>\n" + text


def ret_byte(text, va):
    """A bool function that returns a byte some other way than as true / false (a byte local, a call's al): its type is
    unsigned char, for which cl adds no `!= 0` (none of 152 such lifts matched as bool; Spore 0102f5a0)."""
    byte = False
    for x in set(re.findall(r"\breturn \(bool\)\((t\d+)\);", text)):
        d = re.findall(r"(?m)\b%s = (.*);$" % x, text)
        byte = byte or any(not re.match(r"(?:true|false)$|\(\w+(?: \w+)?\)\(\(int\)[01]\)$|.*[<>!=]=|.* [<>] |.*& \(\w+(?: \w+)?\)1\)$", q) for q in d)
    if not byte:
        return text
    t = re.sub(r"\bbool(?= (?:__\w+ )?(?:\w+::)?FUN_%08x\()" % va, "unsigned char", text)
    return text if t == text else re.sub(r"\breturn \(bool\)\(", "return (unsigned char)(", t)


_LOCST = re.compile(r"^( *)(?:\(?\*\((?:unsigned )?\w+\*\)&\(?(?:fr\d+\.|o\d+\.)?[vx]\w*(?:\[\d+\])?\)?\)?|(?:fr\d+\.|o\d+\.)?"
                    r"(?:v_l|x)\d+(?:\.\w+)?(?:\[\d+\])?) = [^;]*;$")
_VCALL = re.compile(r"\(\(il2c_vc(\d+)\*\)(\((?:\(int\)\(|\()*(t\d+)\)+)\)->")
_CPY = re.compile(r"^ *(t\d+) = \(int\)\(+(?:\(int\)\()*(\w+)\)+;$")


def _loads_ahead(lf):
    """The slots of the virtual calls whose vtable the code loads ahead of a store to the frame in the same run."""
    out, run = set(), []
    for i in lf.ins:
        if i.mnemonic != "call":
            run = [] if i.mnemonic.startswith(("j", "ret")) else run + [i]
            continue
        for k, q in enumerate(run):
            m = re.match(r"^(e\w\w), dword ptr \[(e\w\w)(?: \+ (0x[0-9a-f]+|\d+))?\]$", q.op_str)
            if q.mnemonic != "mov" or not m or m.group(2) in ("esp", "ebp"):
                continue
            st = [j for j, x in enumerate(run) if x.mnemonic in ("mov", "movss", "movsd", "fstp") and not (
                      x.mnemonic == "fstp" and re.match(r"^\w+ ptr \[esp(?: \+ [4-8])?\]$", x.op_str)) and
                  re.match(r"^(?:qword|dword|word|byte) ptr \[esp", x.op_str)]
            base = [j for j in range(k) if run[j].mnemonic == "mov" and re.match(
                r"^%s, dword ptr \[e\w\w\]$" % m.group(2), run[j].op_str) and "esp" not in run[j].op_str]
            if base and any(j > base[-1] for j in st):
                out.add(int(m.group(3) or "0", 0) // 4)
        m = re.match(r"^dword ptr \[(e\w\w)(?: \+ (0x[0-9a-f]+|\d+))?\]$", i.op_str)
        if m:                                          # call [eax + 16]
            base = [j for j, x in enumerate(run) if x.mnemonic == "mov" and x.op_str.startswith(m.group(1) + ", ")]
            if base and any(x.mnemonic in ("mov", "movss", "movsd", "fstp") and re.match(r"^(?:qword|dword|word|byte) ptr \[esp", x.op_str)
                            for x in run[base[-1] + 1:]):
                out.add(int(m.group(2) or "0", 0) // 4)
        run = []
    return out


def restrict_calls(text, lf=None):
    """A virtual call soon after a local is stored: its object through a `__restrict` pointer made before the store, so
    that the loads of its vtable do not wait for the store (`x = v; s->Stream()` of a serializer: the original loads
    s's vtable, stores x, calls; Spore 00de4c80, where the project's own sources say __restrict)."""
    L, out, n = text.split("\n"), [], 0
    ahead = _loads_ahead(lf) if lf is not None else None
    for l in L:
        out.append(l)
        m = _VCALL.search(l)
        if not m or not l.startswith(" "):
            continue
        if ahead is not None:
            q = re.match(r"s(\d+)\(", l[m.end():])
            if q and int(q.group(1)) not in ahead:
                continue
        ind, obj, q, first = len(l) - len(l.lstrip()), m.group(3), len(out) - 2, None
        for _ in range(6):
            if q < 0 or len(out[q]) - len(out[q].lstrip()) != ind:
                break
            c = _CPY.match(out[q])
            if c and c.group(1) == obj and c.group(2).startswith("t"):
                obj = c.group(2)                     # the copy made for the call: what it copies
            elif _LOCST.match(out[q]):
                first = q
            elif not re.match(r"^ *t\d+ = [^;(]*\((?![^;]*\w\()[^;]*;$", out[q]) or re.match(
                    r"^ *%s = " % re.escape(obj), out[q]) or re.search(r"->|FUN_|\w\(\w", re.sub(
                        r"\((?:unsigned )?(?:int|char|float|short)\*?\)", "", out[q].split("=", 1)[1])):
                break
            q -= 1
        if first is None:
            continue
        # (right after a store through a pointer: with __restrict the vtable's load would pass that one too)
        if objforms.ON and objforms.stored_before(out, q, ind):
            continue
        n += 1
        T = "il2c_vc%s" % m.group(1)
        out[-1] = l[:m.start()] + "rq%d->" % n + l[m.end():]
        out.insert(first, "%s%s* __restrict rq%d = (%s*)(%s);" % (" " * ind, T, n, T, obj))
    return "\n".join(out)


_MST = re.compile(r"^ *\*\((?:unsigned )?\w+\*\)\(\(char\*\)\((t\d+)\)(?: \+ \d+)?\) [-+|&]?= [^;]*;$")
_MLD = re.compile(r"^( *)(t\d+) = \(int\)\((\*\(int\*\))(\(\(char\*\)\((t\d+)\)(?: \+ \d+)?\))\);$")


_BARRIER = 'extern "C" void _ReadWriteBarrier(void);\n#pragma intrinsic(_ReadWriteBarrier)\n'
_LEA = re.compile(r"^ *t\d+ = \(int\)\(t\d+ \+ \(int\)\(?-?\d+\)?\);$")


def _with_barriers(text):
    return text if "void _ReadWriteBarrier(void)" in text else _BARRIER + text


def lea_barriers(text):
    """A member stored, then the next one's address made (`mpBegin = p; mpCapacity = p + N`, a fixed container's
    constructor): the store comes first, which a compiler barrier (no code) keeps (Spore 00919b20, 0087f580)."""
    out, n = [], 0
    for l in text.split("\n"):
        if out and _LEA.match(l) and _MST.match(out[-1]) and len(l) - len(l.lstrip()) == len(out[-1]) - len(
                out[-1].lstrip()):
            n += 1
            out.append(" " * (len(l) - len(l.lstrip())) + "_ReadWriteBarrier();")
        out.append(l)
    return _with_barriers("\n".join(out)) if n else text


_NEWARM = re.compile(r"(?m)^( +)(t\d+)( = \(int\)\(t\d+\);\n *\} else \{\n)( +)(\2 = \(int\)\(\(int\)0\);)$")


def new_barriers(text):
    """The two arms of a new-expression's value (`p ? (construct, p) : 0`) kept apart (Spore 00b1a540)."""
    t, n = _NEWARM.subn(r"\1_ReadWriteBarrier();\n\1\2\3\4_ReadWriteBarrier();\n\4\5", text)
    return _with_barriers(t) if n else text


def restrict_params(text, va):
    """`this` and the pointer parameters used as bases, all `__restrict`: their members' loads and stores may pass each
    other (spore-decomp's sources write `T* __restrict o = out`; Spore 00811a20)."""
    L = text.split("\n")
    k0 = next((k for k in range(len(L) - 1) if re.search(r"FUN_%08x\(" % va, L[k]) and not L[k].rstrip().endswith(";")
               and L[k + 1] == "{"), None)
    if k0 is None or not re.search(r"__(?:fastcall|cdecl|stdcall) ", L[k0]):
        return text
    end = next((k for k in range(k0 + 1, len(L)) if L[k] == "}"), len(L) - 1)
    body, n = L[k0 + 2:end], 0
    while n < len(body) and re.match(r"^    (?:struct )?[\w ]+\*? \w+(?:\[\d+\])?;$", body[n]):
        n += 1
    out, use, txt = body[n:], [], "\n".join(body)
    for p in re.findall(r"\b(self|a\d+)\b", L[k0]):
        if re.search(r"\b%s = [^=]|&\(?%s\b" % (p, p), txt):
            continue
        names = [p] + [t for t in re.findall(r"(?m)^    (t\d+) = \(int\)\(\(int\)\(%s\)\);$" % p, txt)
                       if len(re.findall(r"(?m)^ *%s = " % t, txt)) == 1]
        P = re.compile(r"\(char\*\)\((?:\(int\)\((?:%s)\)|(?:%s))\)" % (("|".join(names),) * 2))
        new = [P.sub("rp_" + p, l) for l in out]
        if new != out:
            out = new
            use.append("    char* __restrict rp_%s = (char*)(%s);" % (p, p))
    return "\n".join(L[:k0 + 2] + body[:n] + use + out + L[end:]) if use else text


_ONERET = re.compile(r"(?m)^( +)(?:(t\d+) = \(int\)\((.+)\);\n\1)?return \(int\)\(\(*(?:\(int\)\()?(t\d+) \+ \(int\)(\d+)\)*\);\n"
                     r"( *)\}\n( +)(t\d+) = \(int\)\((t\d+) \+ \(int\)(\d+)\);\n\7return \(int\)\(\8\);$")


def one_return(text):
    """`if (c) { ..; return x + K; } return y + K;` as `if (c) { ..; y = x; } return y + K;`: a map's operator[], whose
    two ways out c2 copies itself, the inserting one first (Spore 009e17d0)."""
    def f(m):
        ind, d, e, x, k, i2, i3, r, y, k2 = m.groups()
        if k != k2 or d and d != x or i2 != i3 or x == y:
            return m.group(0)
        return "%s%s = (int)(%s);\n%s}\n%sreturn (int)(%s + (int)%s);" % (ind, y, e if d else x, i2, i3, y, k)
    return _ONERET.sub(f, text)


def ptr_loads(text):
    """A member loaded right after another of the same object is stored: through a pointer of its own, as a member
    object's inlined method does (`mA = 0; mRef.Release()`), so that the load stays after the store (sched.md 4a;
    Spore 00fad4f0, 0065f820)."""
    L, out, n, prev = text.split("\n"), [], 0, None
    for l in L:
        m = _MLD.match(l)
        if m and prev == m.group(5):
            n += 1
            out.append("%sint* lq%d = (int*)%s;" % (m.group(1), n, m.group(4)))
            l = "%s%s = (int)(*lq%d);" % (m.group(1), m.group(2), n)
        out.append(l)
        s = _MST.match(l)
        prev = s.group(1) if s else None
    return "\n".join(out)


ERASE = re.compile(r"(?m)^( +)((t\d+) = \(int\)\(\*\((?:volatile )?int\*\)[^;\n]*\);)\n +((?=t)(?P<n>t\d+) = \(int\)\(t\d+ \+ \(int\)\d+\);)"
                   r"\n( +if \(\(unsigned int\)\((?P=n)\) < \(unsigned int\)\(\3\)\))")
VT2 = re.compile(r"(?m)^( +)\*\(int\*\)(\(\(char\*\)\(t\d+\) \+ \d+\)) = (\(int\)\(\(int\)g_\w+\);)$")


def vt_ptrs(text):
    """Every vtable pointer stored above an object's start, through a pointer of its own."""
    n = [0]

    def f(m):
        n[0] += 1
        return "%sint* vp%d = (int*)%s;\n%s*vp%d = %s" % (m.group(1), n[0], m.group(2), m.group(1), n[0], m.group(3))
    return VT2.sub(f, text)


def pop_mismatch(text, lf):
    """Direct __thiscall calls in a lift whose argument count is not what the callee's `ret N` pops: [(FUN_x, count,
    N)]. Rare (163 of 43,163 calls in Spore's lifts) and a wrong lift (Spore 00a591c0: a by-value class lost)."""
    out, seen = [], set()
    for m in re.finditer(r"\)->(?:\w+::)?FUN_([0-9a-f]{8})\(", text):
        sig = re.search(r"\bFUN_%s\(([^)]*)\);? \}" % m.group(1), text)
        if m.group(1) in seen or sig and re.search(r"il2c_|__int64|double", sig.group(1)):
            continue
        try:
            pop = lf.callee_pop(int(m.group(1), 16))
        except Exception:
            pop = None
        if pop is None:
            continue
        d, n, some = 1, 0, False
        for c in text[m.end():]:
            d += (c in "([{") - (c in ")]}")
            if not d:
                break
            n += c == "," and d == 1
            some = some or not c.isspace()
        n = n + 1 if some else 0
        if n * 4 != pop:
            seen.add(m.group(1))
            out.append(("FUN_" + m.group(1), n, pop))
    return out


def void_if_no_return(text, va):
    """A function given a return type whose body ended up with no `return x` (cl refuses it: C4716): void."""
    m = re.search(r"(?m)^(?:extern \"C\" )?([\w ]+?\**) ((?:__\w+ )?(?:\w+::)?FUN_%08x\([^;\n]*\))(?=\s*\{)" % va, text)
    if not m or re.search(r"\bvoid$|^__", m.group(1)) or re.search(r"\breturn\s*[^;\s]|__asm", text[m.end():]):
        return text
    return text[:m.start(1)] + "void" + text[m.end(1):]


def unset_temps(text):
    """The temporaries a unit reads and never sets: a register the lift took for a fresh value (what a call left in
    edx, a sign `cdq` made)."""
    und = sorted(set(re.findall(r"\bv_(?:u_\w+|a(?:e[abcd]x|e[sd]i|ebp)\b)", text)))      # a register read before anything defines it
    dec = re.findall(r"(?m)^    (?!\s*return\b)[\w ]+?\*? (t\d+);$", text)
    if not dec:
        return und
    uses = collections.Counter(re.findall(r"\bt\d+\b", text))
    wr = set(re.findall(r"\b(t\d+)(?:\.\w+)? = ", text)) | set(re.findall(r"&\(?(t\d+)\b", text)) | \
        set(re.findall(r"\b(t\d+)\)?\[", text))
    for l in text.split("\n"):
        if "asm" in l:
            wr |= set(re.findall(r"\bt\d+\b", l))
    return [v for v in dec if uses[v] > 1 and v not in wr] + und


def nest_getters(text, vas, virt=True):
    """A pop0 getter's result (lift2il pop0_calls: `t = (int)(Get());`, Get taking none of the pushes before it)
    used once, within the next few statements and across no other call, is written at that use: as the object of
    the method that takes those pushes (`((C_x*)(Get()))->m(args)`, Spore 00c8f770) or as one of a call's arguments
    (`f(a->g(), x, b->h(), K)`, Spore 00bf03e0). As separate statements cl would call Get before the pushes it
    follows in the original. Bottom-up, so a chain of getters folds into one call."""
    lines = text.split("\n")
    names = "|".join("%08x" % v for v in sorted(vas))
    DEF = re.compile(r"^(\s+)(t\d+) = \(int\)(\(.*\bFUN_(?:%s)\(\)\)?|\(\(il2c_vc\d+\*\)\([^;]*\)\)->s\d+\(\));$" % (names or "none"))
    CALLFREE = re.compile(r"^\s+(?:t|v_l)\w* = [^;]*;$")
    for k in range(len(lines) - 1, -1, -1):
        m = DEF.match(lines[k])
        if not m:
            continue
        tn, expr = m.group(2), m.group(3)
        tok = re.compile(r"\b%s\b" % tn)
        if virt is not True and tn not in virt and "->s" in expr and not re.search(r"\bFUN_", expr):
            # a virtual call only where the bytes say so (nest_calls), or as the last argument: one with others after
            # it would be called after their pushes
            use = next((l for l in lines[k + 1:k + 6] if l and tok.search(l)), "")
            if not re.search(r"\(unsigned int\)\(%s\)\);$" % tn, use):
                continue
        body = "\n".join(lines)
        decl = len(re.findall(r"^\s+int %s;$" % tn, body, re.M))
        if len(tok.findall(body)) - decl != 2:
            continue
        for j in range(k + 1, min(k + 6, len(lines))):
            if tok.search(lines[j]):
                ln = lines[j]
                ln = re.sub(r"\(\(C_([0-9a-f]{8})\*\)\(%s\)\)->" % tn,
                            lambda _m: "((C_%s*)(%s))->" % (_m.group(1), expr), ln, 1)
                ln = re.sub(r"\(unsigned int\)\(%s\)" % tn, "(unsigned int)(%s)" % expr, ln, 1)
                lhs = re.match(r"^\s+(\w+) = ", lines[j])
                if ln != lines[j] and not (lhs and lhs.group(1) == tn):
                    # memory read between the two (`x = p->x; f(x, g())`): after the call, so an argument left of it
                    gone = []
                    for q in range(j - 1, k, -1) if os.environ.get("L2C_NESTLOADS", "1") == "1" else ():
                        d = re.match(r"^\s+(t\d+) = (.*);$", lines[q] or "")
                        if not d or "*(" not in d.group(2):
                            continue
                        v = r"\b%s\b" % d.group(1)
                        if len(re.findall(v, body)) - len(re.findall(r"(?m)^\s+[\w ]+\*? %s;$" % d.group(1), body)) != 2 or \
                                not re.search(v, ln) or re.search(v, ln).start() > ln.index(expr):
                            gone = None
                            break
                        ln = re.sub(v, lambda _m: "(%s)" % d.group(2), ln)
                        gone.append(q)
                    if gone is None:
                        break
                    for q in gone:
                        lines[q] = None
                    lines[j] = ln
                    lines[k] = None
                break
            if lines[j] is not None and (not CALLFREE.match(lines[j]) or "FUN_" in lines[j] or ")->" in lines[j]):
                break
        lines = [l for l in lines if l is not None]
    return "\n".join(lines)



_VSIZE = re.compile(r"\(int\)\(int\)\(\(int\)\(\(int\)\*\(int\*\)\(\(char\*\)(\w+) \+ 4\) - "
                    r"\(int\)\*\(int\*\)\(char\*\)\1\) >> (\d)\)")


def value_returns(text):
    """/Od returns through cl's join temporary, written as the source wrote them (an alt, before degoto):
    (a) `t = E; goto L; [goto L;]` where L is `return ..t..;` is that return of E (a second, dead goto is the jump
        over an `else`: `if (c) { return X; } else { return Y; }`, Spore 00520110);
    (b) `if (C1) { [x = E;] if (C2) { t = 1; goto L; } } t = 0; L:; return ..t..;` is `return C1 && C2;`
        (cl evaluates the && into its own slot, then returns that: Spore 00509850).
    None when neither applies."""
    lines = text.split("\n")
    out_changed = False
    # (b) first: the && value
    for i in range(len(lines)):
        m1 = re.match(r"^(\s+)if \((.*)\) \{$", lines[i])
        if not m1:
            continue
        ind = m1.group(1)
        k, pre = i + 1, []
        while k < len(lines) and re.match(r"^%s    (?!if\b)\S.*;$" % ind, lines[k]) and "goto" not in lines[k]:
            pre.append(lines[k]); k += 1
        m2 = re.match(r"^%s    if \((.*)\) \{$" % ind, lines[k]) if k < len(lines) else None
        if not m2 or k + 6 >= len(lines):
            continue
        m3 = re.match(r"^%s        (t\d+) = 1;$" % ind, lines[k + 1])
        m4 = re.match(r"^%s        goto (L\w+);$" % ind, lines[k + 2])
        if not (m3 and m4 and lines[k + 3] == ind + "    }" and lines[k + 4] == ind + "}"):
            continue
        t, lab = m3.group(1), m4.group(1)
        if lines[k + 5] != "%s%s = 0;" % (ind, t) or lines[k + 6] != "%s%s:;" % (ind, lab):
            continue
        mr = re.match(r"^%sreturn (.*);$" % ind, lines[k + 7]) if k + 7 < len(lines) else None
        if not mr or not re.search(r"\b%s\b" % t, mr.group(1)):
            continue
        c1, c2 = m1.group(2), m2.group(1)
        for pl in pre:                                 # x = E; (or a narrow store to x) feeding C2: E in its place
            mp = re.match(r"^\s+(?:\*\((unsigned char|unsigned short|char|short)\*\)&)?(t\d+) = (.*);$", pl)
            if not mp:
                c2 = None; break
            x, e = mp.group(2), mp.group(3)
            if mp.group(1):
                c2 = re.sub(r"\(%s\)%s\b" % (re.escape(mp.group(1)), x), "(%s)(%s)" % (mp.group(1), e), c2)
            if re.search(r"\b%s\b" % x, c2):
                c2 = re.sub(r"\b%s\b" % x, "(%s)" % e, c2)
        if c2 is None:
            continue
        # C1's own feeding temporary, assigned just before the if and read nowhere else
        j = i - 1
        mp = re.match(r"^\s+(t\d+) = (.*);$", lines[j]) if j >= 0 else None
        if mp and re.search(r"\b%s\b" % mp.group(1), c1):
            x = mp.group(1)
            rest = "\n".join(lines[:j] + lines[k + 8:])
            if not re.search(r"\b%s\b(?! *;)" % x, "\n".join(l for l in rest.split("\n") if not re.match(r"^\s+(?!return\b)\w[\w ]*\*? %s;$" % x, l))) \
                    and not re.search(r"\b%s\b" % x, c2):
                c1 = re.sub(r"\b%s\b" % x, "(%s)" % mp.group(2), c1)
                lines[j] = None
        ret = re.sub(r"\b%s\b" % t, "((%s) && (%s))" % (c1, c2), mr.group(1))
        lines[i:k + 8] = ["%sreturn %s;" % (ind, ret)] + [None] * (k + 7 - i)
        out_changed = True
        break
    lines = [l for l in lines if l is not None]
    # (a) assignments that only feed a return through a label
    labs = {}
    for i, l in enumerate(lines):
        m = re.match(r"^(\s+)(L\w+):;$", l)
        if m and i + 1 < len(lines):
            mr = re.match(r"^%sreturn (.*);$" % m.group(1), lines[i + 1])
            if mr:
                labs[m.group(2)] = (i, mr.group(1))
    for lab, (li, rexpr) in labs.items():
        ts = re.findall(r"\bt\d+\b", rexpr)
        if len(set(ts)) != 1:
            continue
        t = ts[0]
        body = [l for l in lines if not re.match(r"^\s+(?!return\b)\w[\w ]*\*? %s;$" % t, l)]
        defs = [i for i, l in enumerate(lines) if re.match(r"^\s+%s = .*;$" % t, l)]
        reads = sum(len(re.findall(r"\b%s\b" % t, l)) for l in body) - len(defs)
        if reads != 1:
            continue                                   # read anywhere but the return: a variable
        ok = True
        for d in defs:
            nxt = lines[d + 1] if d + 1 < len(lines) else ""
            if not (re.match(r"^\s+goto %s;$" % lab, nxt) or (d + 2 == li and False) or d + 1 == li):
                ok = False
        if not ok:
            continue
        for d in sorted(defs, reverse=True):
            e = re.match(r"^\s+%s = (.*);$" % t, lines[d]).group(1)
            ind = re.match(r"^(\s+)", lines[d]).group(1)
            new = "%sreturn %s;" % (ind, re.sub(r"\b%s\b" % t, "(%s)" % e, rexpr))
            if d + 1 == li:                            # falls into the label
                lines[d] = new
                lines[li] = None; lines[li + 1] = None
            else:
                lines[d] = new
                lines[d + 1] = None                    # its goto
                if d + 2 < len(lines) and lines[d + 2] is not None and re.match(r"^\s+goto %s;$" % lab, lines[d + 2]):
                    lines[d + 2] = None                # the dead second goto: an else follows
                    cl = d + 3
                    if cl < len(lines) and lines[cl] is not None and lines[cl].strip() == "}":
                        ci = re.match(r"^(\s*)", lines[cl]).group(1)
                        tail = [x for x in range(cl + 1, len(lines)) if lines[x] is not None and x not in (li, li + 1)]
                        endk = next((x for x in tail if re.match(r"^%s\}$" % ci[:-4] if len(ci) >= 4 else r"^\}$", lines[x])), None)
                        if endk is not None:
                            lines[cl] = ci + "} else {"
                            for x in range(cl + 1, endk):
                                if lines[x] is not None and x not in (li, li + 1):
                                    lines[x] = "    " + lines[x]
                            lines.insert(endk, ci + "}")
                            li += 1 if endk <= li else 0
            out_changed = True
        lines = [l for l in lines if l is not None]
        break
    if not out_changed:
        return None
    out = "\n".join(l for l in lines if l is not None)
    for t in set(re.findall(r"(?m)^\s+(?!return\b)\w[\w ]*\*? (t\d+);$", out)):     # declarations left unread
        if len(re.findall(r"\b%s\b" % t, out)) == 1:
            out = re.sub(r"(?m)^\s+(?!return\b)\w[\w ]*\*? %s;\n" % t, "", out)
    return out


def vsize(text):
    """/Od `(end - begin) >> N` read through a pointer: a vector's inline size() (Spore 0048c050: the pointer is the
    inlined method's `this`, a compiler temporary, so the frame's named locals and temporaries fall where retail's
    do). A pointer local assigned once and read only there (`v = EXPR;`) becomes the call's object
    (`((il2c_vsN*)(EXPR))->size()`, its declaration dropped); a parameter or `this` is used as it is. -> text or None"""
    out, sizes = text, set()
    for m in list(_VSIZE.finditer(text)):
        v, n = m.group(1), m.group(2)
        sizes.add(n)
        uses = len(re.findall(r"\b%s\b" % re.escape(v), out))
        ma = re.search(r"(?m)^(\s*)%s = ([^;\n]+);\n" % re.escape(v), out)
        md = re.search(r"(?m)^\s*int %s;\n" % re.escape(v), out)
        if v.startswith("v_") and ma and md and uses == 4:     # declaration, assignment, the two reads
            obj = ma.group(2)
            out = out.replace(ma.group(0), "", 1).replace(md.group(0), "", 1)
        else:
            obj = v
        out = out.replace(m.group(0), "((il2c_vs%s*)(%s))->size()" % (n, obj), 1)
    if not sizes:
        return None
    pre = "".join("struct il2c_vs%s { int b, e; __forceinline int size() const { return (e - b) >> %s; } };\n" % (n, n)
                  for n in sorted(sizes))
    i = out.find("\nstruct ")
    return out[:i + 1] + pre + out[i + 1:] if i >= 0 else pre + out


def bi_ref(text):
    """An in-place constructor's parameters as references (`il2c_bi_fff(const float& p0, ..)`, the arguments the
    variables themselves, no casts): with by-value parameters cl /Od copies one of them into a temporary before
    reserving the argument room; a reference to a named local loads it straight (Spore 004982b0: 118 -> 11).
    -> the variant text, or None"""
    out = re.sub(r"(__forceinline il2c_bi_\w+\()([^)]*)(\))",
                 lambda m: m.group(1) + ", ".join(re.sub(r"^(float|int) (p\d+)$", r"const \1& \2", a.strip())
                                                  for a in m.group(2).split(",")) + m.group(3), text)
    if out == text:
        return None
    # call sites: `il2c_bi_X(((float)(v)), ..)` -> `il2c_bi_X(v, ..)` for a plain variable
    out = re.sub(r"\(\((?:float|int)\)\(([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?)\)\)", r"\1", out)
    return out


def as_void(text, va):
    """The lifted int function as a void one: its returns bare. -> the text, or None when it is not an int function"""
    m = re.search(r'(?m)^(extern "C" )?int (?=(?:__\w+ )?(?:D_%08x::)?FUN_%08x\([^;\n]*$)' % (va, va), text)
    if not m:
        return None
    return text[:m.start()] + (m.group(1) or "") + "void " + \
        re.sub(r"(?m)^(\s+)return [^;\n]*;$", r"\1return;", text[m.end():])


def void_alt(text, va):
    """An int function whose every return returns a temporary the statement before stored somewhere (`x = (int)(t);
    return (int)(t);`): eax holds the stored value by accident (`cw ^= ..; __asm fldcw cw`, Spore 00689560), so
    the void reading is a variant. -> the void text or None"""
    m = re.search(r'(?m)^(extern "C" )?int (__cdecl |__stdcall |__fastcall )?FUN_%08x\(' % va, text) or \
        re.search(r"(?m)^int (D_%08x::)FUN_%08x\(" % (va, va), text)
    if not m:
        return None
    rets = list(re.finditer(r"(?m)^(\s+)return \(int\)\((t\d+)\);$", text))
    if not rets or len(rets) != len(re.findall(r"(?m)^\s+return\b", text)):
        return None
    lines = text.split("\n")
    for r in rets:
        n = text[:r.start()].count("\n") - 1
        while n > 0 and lines[n].strip().startswith("__asm "):
            n -= 1                                     # (inline asm between: the store is still the last write)
        prev = lines[n] if n >= 0 else ""
        if not re.match(r"^\s+\S.* = \(int\)\(%s\);$" % r.group(2), prev) or prev.strip().startswith(r.group(2) + " "):
            return None
    out = re.sub(r"(?m)^(\s+)return \(int\)\((t\d+)\);$", r"\1return;", text)
    s0 = m.group(0)
    return out.replace(s0, s0.replace("int ", "void ", 1) if not s0.startswith("extern") else
                       s0.replace('extern "C" int ', 'extern "C" void ', 1), 1)


def switch_temp(body, t):
    """/Od slot t is a switch's temporary: assigned once, then only compared with constants."""
    n = 0
    for l in re.findall(r"(?m)^.*\b%s\b.*$" % t, body):
        if re.match(r"^    int %s;$" % t, l):
            continue
        if re.match(r"^\s+%s = [^;]*;$" % t, l) and not re.search(r"\b%s\b" % t, l.split("=", 1)[1]):
            n += 1
        elif not re.match(r"^\s+if \(.*\b%s\b\)*\s*(?:[=!<>]=|[<>])\s*\(*(?:int\))?\(*-?\d+\)*\s*(?:\{|goto L\w+;)$" % t, l):
            return False
    return n == 1


_NEWT = re.compile(r"(?m)^( +)if \(([^\n]*) != 0\) \{\n((?:\1    [^\s][^\n{}]*;\n|\1    if \([^\n]*\) \{\n\1        [^\s][^\n{}]*;\n\1    \}\n){0,8})\1    (t\d+) = ([^;\n]*);\n"
                   r"\1\}(?: else \{\n(?:\1    \4 = 0;\n)?\1\})?\n")


def new_temps(text):
    """/Od: `if (p) { ctor; t = p; } else { }` with t read nowhere, the value of a discarded `new (p) T` or pointer
    conversion: the expression `p != 0 ? (ctor, p) : 0;`, whose temporary and else store cl keeps (Spore 0041e6a0)."""
    pos = 0
    while True:
        m = _NEWT.search(text, pos)
        if not m:
            return text
        t = m.group(4)
        sts = []
        bl = m.group(3).splitlines()
        q = 0
        while q < len(bl):
            mi = re.match(r"^\s+if \((.*)\) \{$", bl[q])
            if mi and q + 2 < len(bl) and bl[q + 2].strip() == "}":     # `if (c) f();` as `c && (f(), 1)`
                sts.append("((%s) && (%s, 1))" % (mi.group(1), bl[q + 1].strip()[:-1]))
                q += 3
                continue
            sts.append(bl[q].strip().rstrip(";"))
            q += 1
        reads = len(re.findall(r"\b%s\b" % t, text)) - len(re.findall(r"\b%s = " % t, text))
        decl = re.search(r"(?m)^    (?:unsigned )?(?:int|char|short) %s;\n" % t, text)
        if not decl or reads != 1 or any(re.match(r"(?:goto|return|break|continue|for|if|while|do|case|L\w+:)\b", x) or ";" in x
                                         for x in sts):
            pos = m.start() + 1
            continue
        e = ", ".join(sts + ["(int)(%s)" % m.group(5)])
        text = text[:decl.start()] + text[decl.end():m.start()] + \
            "%s%s != 0 ? (%s) : 0;\n" % (m.group(1), m.group(2), e) + text[m.end():]
        pos = 0


_NEWE = re.compile(r"(?m)^( +)if \(([^\n]*) != 0\) \{\n((?:\1    [^\s}][^\n{}]*;\n|\1    if \([^\n]*\) \{\n(?:\1        [^\s}][^\n{}]*;\n){1,4}"
                   r"\1    \}\n){1,10})\1\} else \{\n\1\}\n")


def new_empty(text):
    """/Od: `if (p) { ctor; } else { }`: a jump over nothing is the dropped `t = 0` of the same discarded `new (p) T`
    (`mov [t], eax; jmp; mov [t], 0`, t read nowhere: both stores are gone from the lifted text). The value is the
    constructor's result where it is the last call on p, else p (eastl's vector::DoInsertValue: 00424cf0, 00478390)."""
    def sub(m):
        ind, p, body = m.groups()
        sts, bl, q = [], body.splitlines(), 0
        while q < len(bl):
            mi = re.match(r"^\s+if \((.*)\) \{$", bl[q])
            if mi:
                e = next(k for k in range(q + 1, len(bl)) if bl[k].strip() == "}")
                sts.append("((%s) && (%s, 1))" % (mi.group(1), ", ".join(x.strip()[:-1] for x in bl[q + 1:e])))
                q = e + 1
                continue
            sts.append(bl[q].strip()[:-1])
            q += 1
        if any(re.match(r"(?:goto|return|break|continue|for|while|do|case|L\w+:)\b", x) or ";" in x for x in sts):
            return m.group(0)
        c = re.match(r"^\(\((C_\w+)\*\)\(?(?:\(int\))?%s\)?\)->(FUN_\w+)\(" % re.escape(p), sts[-1])
        if c:
            ctor.append((c.group(1), c.group(2)))
            sts[-1] = "(int)" + sts[-1]
        else:
            sts.append("(int)(%s)" % p)
        return "%s%s != 0 ? (%s) : 0;\n" % (ind, p, ", ".join(sts))
    ctor = []
    out = _NEWE.sub(sub, text)
    for c, f in ctor:
        out = re.sub(r"(struct %s \{[^}]*?)\bvoid (%s\()" % (c, f), r"\1int \2", out)
    return out if out != text else None


_CPYN = re.compile(r"\(int\)FUN_([0-9a-f]{8})\(\(unsigned int\)([\w.]+), \(unsigned int\)([\w.]+), \(unsigned int\)\(([\w.]+) - \3\)\)"
                   r" \+ \(\4 - \3 >> (\d)\) \* (\d+)")


_CPY1 = re.compile(r"\(int\)FUN_([0-9a-f]{8})\(\(unsigned int\)([\w.]+), \(unsigned int\)([\w.]+), \(unsigned int\)\(([\w.]+) - \3\)\)"
                   r" \+ \(\4 - \3\)")


def copy_calls(text):
    """/Od: `(T*)memcpy(d, f, (char*)l - (char*)f) + (l - f)` of an inlined uninitialized_copy: only inlined does cl
    compute `l - f` ahead of the call, in esi (004281d0, 004b6000, 00501b30)."""
    used = []

    def sub(m):
        if 1 << int(m.group(5)) != int(m.group(6)):
            return m.group(0)
        used.append((m.group(1), m.group(5), m.group(6)))
        return "il2c_cpy%s_%s(%s, %s, %s)" % (m.group(6), m.group(1), m.group(2), m.group(3), m.group(4))
    out = _CPYN.sub(sub, text)
    out = _CPY1.sub(lambda m: used.append((m.group(1), "0", "1")) or "il2c_cpy1_%s(%s, %s, %s)" % m.groups(), out)
    m = re.search(r"(?m)^(?:struct D_[0-9a-f]{8} \{|struct Fr0|(?:extern \"C\" )?[^\n;]*\bFUN_[0-9a-f]{8}\([^\n;]*\)\n\{)", out)
    if not used or not m:
        return None
    fns = "".join("inline int il2c_cpy%s_%s(int d, int f, int l) { return (int)FUN_%s((unsigned int)d, (unsigned int)f, "
                  "(unsigned int)(l - f)) + (l - f >> %s) * %s; }\n" % (n, v, v, k, n) for v, k, n in sorted(set(used)))
    return out[:m.start()] + fns + out[m.start():]


_ARC = re.compile(r"\(\((?:\(int\))*\*\(int\*\)\(char\*\)([\w.]+) != 0\) && \(\(\((il2c_vc\d+)\*\)(?:\(int\))*\*\(int\*\)\(char\*\)\1\)->(s\d+)\(\), 1\)\)")


def addref_calls(text):
    """/Od: in the value of a `new (p) Ref(o)`, `if (*p) (*p)->AddRef();` as the inlined function's statement, not as
    `*p && (.., 1)`, whose value moves the register rotation on (004b6000)."""
    used = []

    def sub(m):
        used.append((m.group(2), m.group(3)))
        return "il2c_ar_%s((int*)%s)" % (m.group(2), m.group(1))
    out = _ARC.sub(sub, text)
    m = re.search(r"(?m)^(?:struct D_[0-9a-f]{8} \{|struct Fr0|(?:extern \"C\" )?[^\n;]*\bFUN_[0-9a-f]{8}\([^\n;]*\)\n\{)", out)
    if not used or not m:
        return None
    fns = "".join("__forceinline void il2c_ar_%s(int* p) { if (*p != 0) ((%s*)*p)->%s(); }\n" % (v, v, f) for v, f in sorted(set(used)))
    return out[:m.start()] + fns + out[m.start():]


_CP8 = re.compile(r"(?m)^( +)(t\d+) = \(int\)\*\(int\*\)\(\(char\*\)([\w.]+) \+ 4\);\n"
                  r" +\*\(int\*\)\(char\*\)([\w.]+) = (?:\(int\))*\*\(int\*\)\(char\*\)\3;\n +\*\(int\*\)\(\(char\*\)\4 \+ 4\) = \2;\n")


def copy_pairs(text):
    """/Od: `t = p[1]; q[0] = p[0]; q[1] = t;` (`mov edx, [eax]; mov eax, [eax+4]; mov [ecx], edx; mov [ecx+4], eax`):
    the copy of an 8-byte structure, with no variable (00476000, 00478390)."""
    ts = []

    def sub(m):
        if len(re.findall(r"\b%s\b" % m.group(2), text)) != 3:
            return m.group(0)
        ts.append(m.group(2))
        return "%s*(il2c_S2*)%s = *(il2c_S2*)%s;\n" % (m.group(1), m.group(4), m.group(3))
    out = _CP8.sub(sub, text)
    if not ts:
        return None
    out = re.sub(r"(?m)^ +int (?:%s);\n" % "|".join(ts), "", out)
    return "struct il2c_S2 { int m0; int m1; };\n" + out


_UPC = re.compile(r"\(int\)this - (\d+) != 0 \? \(int\)this(?: - (\d+))? : 0")


def up_casts(text):
    """`this - K != 0 ? this - J : 0`, the null check of a derived-to-base conversion: written as that conversion
    (the plain ?: compiles to neg / sbb / and; Spore 00457950)."""
    need = set()

    def sub(m):
        off = int(m.group(1)) - int(m.group(2) or 0)
        if off <= 0 or off % 4:
            return m.group(0)
        need.add(off)
        return "(int)(il2c_ub%d*)(il2c_ud%d*)((int)this - %s)" % (off, off, m.group(1))
    out = _UPC.sub(sub, text)
    if not need:
        return None
    return "".join("struct il2c_ua%d { int x[%d]; };\nstruct il2c_ub%d { int y; };\nstruct il2c_ud%d : il2c_ua%d, il2c_ub%d { };\n"
                   % (k, k // 4, k, k, k, k) for k in sorted(need)) + out


def cc_form(text):
    """`(unsigned char)(a == b)` as an inlined bool-returning compare (Spore 0045b210: `xor ecx, ecx` before it)."""
    used = []

    def sub(m):
        used.append(m.group(2))
        return "(unsigned char)il2c_cc_x%s(%s, %s)" % ({"==": "e", "!=": "ne"}[m.group(2)], m.group(1), m.group(3))
    out = re.sub(r"\(unsigned char\)\((v_l\w+|a\d+) (==|!=) (v_l\w+|a\d+)\)", sub, text)
    if not used:
        return None
    return "".join("__forceinline bool il2c_cc_x%s(int a, int b) { return a %s b; }\n" % ({"==": "e", "!=": "ne"}[o], o)
                   for o in sorted(set(used))) + out


_TERN = re.compile(r"(?m)^( +)if \((.*)\) \{\n +(t\d+) = (?:\([\w ]+\))*(\d+);\n\1\} else \{\n +\3 = (?:\([\w ]+\))*(\d+);\n"
                   r"\1\}\n(\1[^\n]*)\n")


def tern_temps(text):
    """/Od: `if (c) t = 1; else t = 0;` with t read once, in the next statement, as cl's own temporary:
    `(c) ? 1 : 0` there. A variable gets a slot among the locals, cl's temporary one after them (Spore 005608d0)."""
    pos = 0
    while True:
        m = _TERN.search(text, pos)
        if not m:
            return text
        t, nxt = m.group(3), m.group(6)
        tok = re.compile(r"\b%s\b" % t)
        decl = re.search(r"(?m)^    (?:unsigned )?(?:int|char|short) %s;\n" % t, text)
        st = nxt.strip()
        if not decl or len(tok.findall(text)) != 4 or len(tok.findall(nxt)) != 1 or \
                re.match(r"(?:for|while|do|\}|L\w+:)", st) or re.match(r"%s\b" % t, st):
            pos = m.start() + 1
            continue
        ln = tok.sub(lambda _m: "((%s) ? %s : %s)" % (m.group(2), m.group(4), m.group(5)), nxt)
        text = text[:decl.start()] + text[decl.end():m.start()] + ln + "\n" + text[m.end():]
        pos = 0


_VPST = re.compile(r"^( +)\*\(int\*\)(\(\(char\*\)(.+?)(?: \+ (\d+))?\)|\(char\*\)([^;=]+?)) = \(int\)(?:\(int\))*\(?\(?(?:int\)\)?)?\(?(g_[0-9a-f]{8})\)*;$")
_MEMST = re.compile(r"^ +\*\(((?:unsigned )?(?:int|char|short)|float)\*\)(?:\(\(char\*\)(.+?)(?: \+ (\d+))?\)|\(char\*\)([^;=]+?)) = (.*);$")
_SIMPLEV = re.compile(r"^(?:\((?:unsigned )?(?:int|char|short|float)\)|\(|\)|-?\d[\d.e+-]*f?|[ta]\d+|v_l\w+|g_[0-9a-f]{8})+$")


def base_ctors(text, absorb=1, final=False):
    """A vtable pointer stored, then another over it: a base class's constructor (or a destructor's end), inlined.
    cl's optimizer drops the first as a dead store when they are plain stores; a constructor's it keeps. The first
    is written as an inlined constructor of a class at that offset, with the next `absorb` member stores behind it
    (the base's own member initializers: they stay next to its vtable store; Spore 0060d7a0)."""
    L = text.split("\n")
    st = []
    for k, l in enumerate(L):
        m = _VPST.match(l)
        if m:
            base, off = (m.group(3), int(m.group(4) or 0)) if m.group(3) else (m.group(5), 0)
            st.append((k, base.strip(), off, m.group(1)))
    last = {}
    for k, b, o, _i in st:
        last[b, o] = k
    out, defs, drop, n = {}, [], set(), 0
    for k, b, o, ind in st:
        if (last[b, o] == k and not (final == 2 or final and any(x[0] < k and x[1] == b for x in st))) or k in drop:
            continue
        mem, pre, j = [], [], k + 1
        while j < len(L) and len(mem) < (0 if last[b, o] == k and final != 2 else absorb):
            mm = _MEMST.match(L[j])
            if mm:
                mb, mo = (mm.group(2), int(mm.group(3) or 0)) if mm.group(2) else (mm.group(4), 0)
                if mb.strip() != b or mo <= o or _VPST.match(L[j]) and (b, mo) in last and last[b, mo] != j or \
                        not _SIMPLEV.match(mm.group(5)) or any(abs(x[0] - (mo - o)) < 4 for x in mem):
                    break
                mem.append((mo - o, mm.group(1), mm.group(5)))
                drop.add(j)
                j += 1
            elif re.match(r"^ +t\d+ = \(int\)\(\(int\)\(?(?:a\d+|-?\d+)\)?\);$", L[j]):
                pre.append(L[j])
                drop.add(j)
                j += 1
            else:
                break
        cls = "il2c_bc%d" % n
        n += 1
        at, fields, params, inits, args = 4, [], [], [], []
        for i, (mo, ty, val) in enumerate(sorted(mem)):
            if mo < at:
                return None
            if mo > at:
                fields.append("char p%d[%d];" % (i, mo - at))
            fields.append("%s m%d;" % (ty, i))
            at = mo + {"int": 4, "unsigned int": 4, "float": 4, "short": 2, "unsigned short": 2}.get(ty, 1)
        order = {mo: i for i, (mo, _t, _v) in enumerate(sorted(mem))}
        for mo, ty, val in mem:
            i = order[mo]
            if re.match(r"^[\d().\-ef]*$", re.sub(r"\((?:unsigned )?(?:int|char|short|float)\)", "", val)):
                inits.append("m%d = (%s)(%s);" % (i, ty, val))
            else:
                params.append("%s q%d" % (ty, i))
                args.append("(%s)(%s)" % (ty, val))
                inits.append("m%d = q%d;" % (i, i))
        defs.append("#pragma pack(push, 1)\nstruct %s { virtual void f(); %s __forceinline %s(%s) { %s } };\n#pragma pack(pop)" % (
            cls, " ".join(fields), cls, ", ".join(params), " ".join(inits)))
        out[k] = pre + ["%s((%s*)((char*)(%s) + %d))->%s::%s(%s);" % (ind, cls, b, o, cls, cls, ", ".join(args))]
    if not out:
        return None
    body = []
    for k, l in enumerate(L):
        if k in out:
            body += out[k]
        elif k not in drop:
            body.append(l)
    t = "\n".join(body)
    m = re.search(r"(?m)^(?:struct D_[0-9a-f]{8} \{|extern \"C\" [^\n;]*\bFUN_[0-9a-f]{8}\([^\n;]*\)\n\{)", t)
    return t[:m.start()] + "\n".join(defs) + "\n" + t[m.start():] if m else None


def member_order(text, how):
    """Runs of plain member stores (one base, values no store changes) in another order: cl's scheduler starts from
    the source's, and a lift has the machine's. how: "addr" by offset (a constructor's initializers are in
    declaration order), "b0" / "b1" a run's byte stores first / last."""
    L = text.split("\n")
    out, k, changed = [], 0, False
    while k < len(L):
        run, base, pre = [], None, []
        j = k
        while j < len(L):
            m = _MEMST.match(L[j])
            if m and not _VPST.match(L[j]) and _SIMPLEV.match(m.group(5)):
                b, o = (m.group(2), int(m.group(3) or 0)) if m.group(2) else (m.group(4), 0)
                if base is not None and b.strip() != base:
                    break
                base = b.strip()
                run.append((o, m.group(1), L[j]))
                j += 1
            else:
                break
        if len(run) < 2 or len({o for o, _t, _l in run}) != len(run):
            out += L[k:max(j, k + 1)]
            k = max(j, k + 1)
            continue
        isb = lambda x: x[1].endswith("char")
        new = sorted(run, key=lambda x: x[0]) if how == "addr" else \
            sorted(run, key=lambda x: not isb(x)) if how == "b0" else sorted(run, key=isb)
        changed |= new != run
        out += [x[2] for x in new]
        k = j
    return "\n".join(out) if changed else None


def o2_chains(text):
    """/O2 alternative readings: inlined base constructors, interlocked increments, both."""
    out, seen = [], {text}
    for n0, t0 in (("", text), ("incr", inc_form(text) if "_InterlockedExchangeAdd(" in text else None)):
        if not t0:
            continue
        if n0 and t0 not in seen:
            seen.add(t0)
            out.append((n0, t0))
        for a, fin in ((1, False), (1, True), (0, False), (0, True), (2, False), (2, True), (3, False), (3, True), (4, False), (6, False), (0, 2), (1, 2), (3, 2)):
            try:
                v = base_ctors(t0, a, fin)
            except Exception:
                v = None
            if v and v not in seen:
                seen.add(v)
                out.append(((n0 + "+" if n0 else "") + "bctor%d%s" % (a, ("", "f", "a")[int(fin)]), v))
    for n0, t0 in [("", text)] + out[:6]:
        for how in ("addr", "b0", "b1"):
            v = member_order(t0, how)
            if v and v not in seen:
                seen.add(v)
                out.append(((n0 + "+" if n0 else "") + "mo" + how, v))
    return out


_XADD = re.compile(r"(?m)^( +)_InterlockedExchangeAdd\(\(long volatile\*\)(\(.*\)), \(long\)\((?:\(int\))?\(?(1|-1|4294967295)\)?\)\);$")


def inc_form(text):
    """`_InterlockedExchangeAdd(p, 1)` with its result unused as _InterlockedIncrement(p) (-1: Decrement): the same
    xadd, with p computed before the 1 (Spore 00423f50, 00413de0)."""
    used = set()

    def sub(m):
        fn = "_InterlockedIncrement" if m.group(3) == "1" else "_InterlockedDecrement"
        used.add(fn)
        return "%s%s((long volatile*)%s);" % (m.group(1), fn, m.group(2))
    for t_, v_ in re.findall(r"(?m)^ +(t\d+) = \(int\)\(\(int\)\(?(-?1)\)?\);$", text):
        if len(re.findall(r"(?m)^ +%s = " % t_, text)) == 1:      # a variable that is only ever 1 (-1)
            text = re.sub(r"(_InterlockedExchangeAdd\(\(long volatile\*\)\([^;\n]*\), \(long\)\()%s\)\);" % t_,
                          lambda m: "%s%s));" % (m.group(1), v_), text)
    out = _XADD.sub(sub, text)
    if not used:
        return None
    return "".join(INTRIN[f] + "\n" for f in sorted(used) if INTRIN[f] not in text) + out


def else_return(text):
    """The function's last `return B;` after an `if (..) { .. return A; }` inside an `else`: cl /Od then keeps the
    jump over the else, which nothing reaches (Spore 0043f3a0)."""
    m = re.search(r"\n(        return [^\n]*;\n)    \}(?: else \{\n    \})?\n    (return [^\n;]+;)\n\}\s*$", text)
    if not m:
        return None
    return text[:m.end(1)] + "    } else {\n        %s\n    }\n}\n" % m.group(2)


def cont_else(text):
    """`if (A) { [x = e;] if (B) { X; continue; } } Y` at the end of a loop's body as `if (A && (x = e, B)) { X }
    else { Y }`: X then jumps to the body's end, not to the loop's head (Spore 00491900)."""
    L = text.split("\n")
    for k in range(len(L)):
        m = re.match(r"^( +)continue;$", L[k])
        if not m:
            continue
        ind = len(m.group(1))
        if k + 1 >= len(L) or L[k + 1] != " " * (ind - 4) + "}":
            continue
        o = k                                        # the `if (B) {` this continue ends
        while o >= 0 and not (len(L[o]) - len(L[o].lstrip()) == ind - 4):
            o -= 1
        mb = re.match(r"^ +if \((.*)\) \{$", L[o]) if o >= 0 else None
        if not mb:
            continue
        cond, start, close, i0 = mb.group(1), o, k + 1, ind - 4
        if L[close + 1] == " " * (i0 - 4) + "}":     # nested in `if (A) { assignments; if (B) ..}`
            j, asg = o - 1, []
            while j >= 0 and re.match(r"^ {%d}\w[\w.]* = [^;]*;$" % i0, L[j]):
                asg.insert(0, L[j].strip().rstrip(";"))
                j -= 1
            ma = re.match(r"^ {%d}if \((.*)\) \{$" % (i0 - 4), L[j]) if j >= 0 else None
            if not ma:
                continue
            cond = "(%s) && (%s)" % (ma.group(1), ", ".join(asg + ["(%s)" % cond]))
            start, close, i0 = j, close + 1, i0 - 4
        e = close + 1                                # Y: up to the close of the block around
        while e < len(L) and not (L[e].strip() and len(L[e]) - len(L[e].lstrip()) < i0):
            e += 1
        if e >= len(L) or L[e] != " " * (i0 - 4) + "}" or e == close + 1:
            continue
        h, c, hi = start, e, i0 - 4                  # out through `if`s that end where this block ends, to a loop
        while True:
            h = next((x for x in range(h - 1, -1, -1) if L[x].strip() and len(L[x]) - len(L[x].lstrip()) == hi), None)
            if h is None or not re.match(r"^ +if \(.*\) \{$", L[h]) or c + 1 >= len(L) or L[c + 1] != " " * (hi - 4) + "}":
                break
            c, hi = c + 1, hi - 4
        if h is None or not re.match(r"^ +(?:for|while|do)\b", L[h]):
            continue
        x = [l[ind - 4 - i0:] if l.strip() else l for l in L[o + 1:k]]
        return "\n".join(L[:start] + [" " * i0 + "if (%s) {" % cond] + x + [" " * i0 + "} else {"] +
                         [("    " + l) if l.strip() else l for l in L[close + 1:e]] + [" " * i0 + "}"] + L[e:])
    return None


def call_last(text):
    """`F(..) + E` with E a call-free scaled difference as `E + F(..)`: a pointer sum evaluates its scaled index
    first (`memmove(d, s, n) + (e - s)`, Spore 00515650)."""
    used = set()

    def sub(m):
        fn, d, f, n, l, f2, k, k2 = m.groups()
        if f != f2 or k != k2:
            return m.group(0)
        used.add((int(k), fn))
        return "il2c_mv%s_%s(%s, %s, %s)" % (k, fn[-8:], d, f, l)
    out = re.sub(r"\(\(int\)(FUN_[0-9a-f]{8})\(\(unsigned int\)(v_l\w+), \(unsigned int\)(v_l\w+), \(unsigned int\)(\((v_l\w+) - (v_l\w+)\))\)"
                 r" \+ \(\5 - \3\) / (\d+) \* (\d+)\)", sub, text)
    if used:
        m = re.search(r"(?m)^(?:struct D_[0-9a-f]{8} \{|extern \"C\" [^\n;]*\bFUN_[0-9a-f]{8}\([^\n;]*\)\n\{)", out)
        if not m:
            return None
        out = out[:m.start()] + "".join(
            "struct il2c_e%d { char x[%d]; };\n__forceinline int il2c_mv%d_%s(int& d, int& f, int& l) { return (int)((il2c_e%d*)"
            "%s((unsigned int)d, (unsigned int)f, (unsigned int)(l - f)) + ((il2c_e%d*)l - (il2c_e%d*)f)); }\n" % (
                k, k, k, fn[-8:], k, fn, k, k) for k, fn in sorted(used)) + out[m.start():]
    return out if out != text else None


def inline_sums(text):
    """A sum of float products as an inlined function's result (a vector's dot or length): cl /Od /fp:fast then
    evaluates the products last to first (Spore 004f9250, 004a18b0)."""
    B = r"[^()\n]"
    for _k in range(6):
        B = r"(?:[^()\n]|\(%s*\))" % B
    P = r"\(float\)\(%s*\)" % B
    pat = re.compile(r"\(float\)\((%s) \+ (%s)\) \+ (%s)" % (P, P, P))
    out = pat.sub(lambda m: "il2c_idf(%s)" % m.group(0), text)
    if out == text:
        return None
    return "__forceinline float il2c_idf(float v) { return v; }\n" + out


def inline_adds(text):
    """Sums / differences of two memory reads as an inlined function's result: the second read is made first
    (Spore 0053eaa0)."""
    B = r"[^()\n]"
    for _k in range(5):
        B = r"(?:[^()\n]|\(%s*\))" % B
    T = r"\(int\)\*\((?:unsigned )?\w+\*\)\(?%s*?\)?" % B
    out = re.sub(r"\((%s) ([-+]) (%s)\)" % (T, T), lambda m: "il2c_idi(%s %s %s)" % m.groups(), text)
    return "__forceinline int il2c_idi(int v) { return v; }\n" + out if out != text else None


_OUTB = re.compile(r"^( +)if \((V) != 0\) \{$".replace("V", r"(?:f[ab]\.)?v_l\w+|\(\*\(\(int\*\)\(\(char\*\)&f[ab] \+ \d+\)\)\)"))


def out_params(text):
    """`t = Get(); if (p != 0) { q = p; p = 0; Release(q); } t->f(.., &p)`: a smart pointer's inlined operator& in
    the arguments of a call on Get()'s result (Spore 00418500, 004ea780): one expression, whose temporary for
    Get() is cl's own."""
    L = text.split("\n")
    k, n, rels = 0, 0, []
    while k < len(L):
        mt = re.match(r"^( +)(t\d+|v_l\w+|\(\*\(\(int\*\)\(\(char\*\)&f[ab] \+ \d+\)\)\)) = (\(int\)[^;]*\)|\(\(il2c_[^;]*\));$", L[k])
        if not mt or "(" not in mt.group(3):
            k += 1
            continue
        ind, t, call = mt.groups()
        q, blocks = k + 1, []
        while q + 4 < len(L):
            mb = _OUTB.match(L[q])
            if not mb or mb.group(1) != ind:
                break
            p = mb.group(2)
            m1 = re.match(r"^ +(\S.*?) = %s;$" % re.escape(p), L[q + 1])
            if not m1 or L[q + 2].strip() != "%s = 0;" % p or L[q + 4] != ind + "}" or not L[q + 3].strip().endswith(");"):
                break
            rel = L[q + 3].strip().replace(m1.group(1), "q")
            if p in rel or re.search(r"\b(?:v_l|t\d|a\d|fa|fb|this)\w*", rel.replace("q", "")):
                break
            blocks.append((p, m1.group(1), rel))
            q += 5
        use = L[q] if q < len(L) else ""
        if not blocks or use.count(t) != 1 or text.count(t) - len(re.findall(r"(?m)^    int %s;$" % re.escape(t), text)) != 2 or \
                "for (" in use or "while (" in use:
            k += 1
            continue
        ok = True
        for p, qv, rel in blocks:
            mo = re.match(r"^\(\*(\(\(int\*\)\(\(char\*\)&f[ab] \+ \d+\)\))\)$", p)
            adr = "(int)" + (mo.group(1) if mo else "&" + p)
            a = re.search(re.escape(adr) + r"(?!\w)", use)
            if not a:
                ok = False
                break
            if rel not in rels:
                rels.append(rel)
            use = use[:a.start()] + "il2c_out%d(%s, %s)" % (rels.index(rel), p, qv) + use[a.end():]
        if not ok:
            k += 1
            continue
        use = use.replace(t, "(%s)" % call, 1) if not use.strip().startswith(t) else use
        if t in use:
            k += 1
            continue
        L[k:q + 1] = [use]
        n += 1
        if re.match(r"^\w+$", t):
            L = [l for l in L if l != "    int %s;" % t]
        text = "\n".join(L)
    if not n:
        return None
    m = re.search(r"(?m)^(?:struct D_[0-9a-f]{8} \{|extern \"C\" [^\n;]*\bFUN_[0-9a-f]{8}\([^\n;]*\)\n\{|struct Fr0)", text)
    fns = "".join("__forceinline int il2c_out%d(int& p, int& q) { if (p != 0) { q = p; p = 0; %s } return (int)&p; }\n" % (i, r)
                  for i, r in enumerate(rels))
    return text[:m.start()] + fns + text[m.start():] if m else None


def bool_return(text):
    """A returned `a && b` as the int temporary of `(a && b) ? 1 : 0` (Spore 00509850)."""
    out = re.sub(r"(?m)^( +return \(bool\))((?:\(unsigned char\))*)(\(.*(?:&&|\|\|).*\));$",
                 lambda m: "%s(unsigned char)((%s) ? 1 : 0);" % (m.group(1), m.group(3)), text)
    return out if out != text else None


def od_chains(text):
    """Alternative readings, every combination of those that apply (a function with an inlined copy constructor and
    an inlined getter needs both): [(name, text)], at most 40."""
    fns = (("upc", up_casts), ("newt", new_temps), ("newe", new_empty), ("cpyn", copy_calls), ("cp8", copy_pairs), ("ar", addref_calls), ("ccf", cc_form), ("tern", tern_temps), ("incr", inc_form), ("elret", else_return), ("contel", cont_else),
           ("bret", bool_return), ("clast", call_last), ("isum", inline_sums), ("iadd", inline_adds), ("outp", out_params), ("biref", bi_ref), ("inlmeth", inline_methods))
    if os.environ.get("L2C_W2STRUCT", "1") != "1":
        fns = [x for x in fns if x[0] not in ("newe", "cpyn", "cp8", "ar")]
    out, seen = [("", text)], {text}
    for nm, fn in fns:
        for n_, t_ in list(out):
            try:
                v = fn(t_)
            except Exception:
                v = None
            if v and v not in seen and len(out) < 48:
                seen.add(v)
                out.append((n_ + "+" + nm if n_ else nm, v))
    for n_, t_ in out[1:4]:
        try:
            out += [(n_ + "+" + n2, t2) for n2, t2 in (inline_getters(t_) or []) if t2 not in seen]
        except Exception:
            pass
    return out[1:]


def ecx_first_calls(text):
    """il2c's ecx-first virtual calls (a class marked `enum { il2c_ecxfirst = 1 }`: retail loads `this` before the
    vtable) on a variable x: through an inline method of an object holding the pointer, `((il2c_wN*)&x)->c()`,
    which cl /Od compiles in that order (Spore 004e5960, 004afbf0: a smart pointer's AddRef / Release)."""
    for d in list(re.finditer(r"(?m)^struct (il2c_vc\d+) \{\n    enum \{ il2c_ecxfirst = 1 \};\n((?:    [^\n]*\n)*)\};\n", text)):
        cls = d.group(1)
        mv = re.search(r"virtual (\w[\w ]*?\*?) s(\d+)\(\);\n$", d.group(2))
        if not mv:
            continue
        rty, slot = mv.group(1), int(mv.group(2))
        pat = re.compile(r"\(\(%s\*\)(?:\(int\))?(\()?((?:f[ab]\.)?v_l\w+|a\d+|"
                         r"\*\(\(int\*\)\(\(char\*\)&f[ab] \+ \d+\)\))(?(1)\))\)->s%d\(\)" % (re.escape(cls), slot))
        if not pat.search(text):
            continue
        w = cls.replace("il2c_vc", "il2c_w")
        text = pat.sub(lambda m: "((%s*)&%s)->c()" % (w, m.group(2)), text)
        text = text.replace("((%s*)&*((int*)" % w, "((%s*)((int*)" % w)
        d2 = re.search(r"(?m)^struct %s \{\n(?:    [^\n]*\n)*\};\n" % re.escape(cls), text)
        text = text[:d2.end()] + "struct %s { %s* p; __forceinline %s c() { %sp->s%d(); } };\n" % (
            w, cls, rty, "" if rty == "void" else "return ", slot) + text[d2.end():]
    return text


_AT = re.compile(r"(?m)^(\s+)(v_l\d+\w*) = \(int\)\(int\)\(\(int\)\*\(int\*\)\(\(char\*\)([^;\n]+?)\) \+ "
                 r"\((\w+) << 2\)\);\n")


def inline_methods(text):
    """/Od: frame slots that are inlined methods' `this` (cl's sN symbols, placed after the named locals), written as
    the calls: a vector's size() (`p = base; n = (end - begin) >> N` through p) and operator[] (`p = begin + i*4`,
    read once as `*p`). The named locals that remain are placed again by the hash-walk solver (odframe.place_locals:
    the lifter's names say their slots, `v_lN` at ebp-(N-4)), above the deepest one left. Spore 0048bdd0 and
    0048c050 match this way by hand. -> the variant text or None"""
    m_fn = re.search(r"(?m)^\w[^\n]*::FUN_[0-9a-f]{8}\([^\n]*\)\n\{\n", text)
    if not m_fn:
        return None
    b0 = m_fn.end() - 2
    head, body = text[:b0], text[b0:]
    used = set()
    def read_once(v, b):
        return len(re.findall(r"\b%s\b" % re.escape(v), b))
    for m in list(_VSIZE.finditer(body)):                           # size()
        v, n = m.group(1), m.group(2)
        ma = re.search(r"(?m)^\s*%s = ([^;\n]+);\n" % re.escape(v), body)
        if not (v.startswith("v_l") and ma and read_once(v, body) == 4):
            continue
        body = body.replace(ma.group(0), "", 1)
        body = re.sub(r"(?m)^    \w[\w ]*?\*? %s;\n" % re.escape(v), "", body, count=1)
        body = body.replace(m.group(0), "((il2c_vs%s*)(%s))->size()" % (n, ma.group(1)), 1)
        used.add("vs" + n)
    for m in list(_AT.finditer(body)):                              # operator[]
        v, base, idx = m.group(2), m.group(3), m.group(4)
        rd = re.search(r"\(int\)\*\(int\*\)\(char\*\)%s\b|\*\(int\*\)\(char\*\)%s\b" % (re.escape(v), re.escape(v)), body)
        if not rd or read_once(v, body) != 3:
            continue
        body = body.replace(m.group(0), "", 1)
        body = re.sub(r"(?m)^    \w[\w ]*?\*? %s;\n" % re.escape(v), "", body, count=1)
        body = body.replace(rd.group(0), "((il2c_va*)(%s))->at(%s)" % (base, idx), 1)
        used.add("va")
    if not used:
        return None
    # the named locals again: suffixes and fillers off, then the solver above the deepest slot left
    decls = re.findall(r"(?m)^    ([\w ]+?\*?) (v_l(\d+)\w*)(\[\d+\])?;\n", body)
    body = re.sub(r"(?m)^    int dead_\w+(?:\[\d+\])?;\n", "", body)
    deep = 0
    for ty, nm, n, arr in decls:
        base_ = "v_l" + n
        if nm != base_:
            body = re.sub(r"(?<![\w.])%s\b" % re.escape(nm), base_, body)
        deep = max(deep, int(n) - 4)
    from invert import odframe as inv_odframe
    placed = inv_odframe.place_locals(body, deep) if deep else body
    if not placed:
        return None
    pre = ""
    if "va" in used:
        pre += "struct il2c_va { int* b; __forceinline int& at(int i) { return b[i]; } };\n"
    for u in sorted(used):
        if u.startswith("vs"):
            pre += "struct il2c_vs%s { int b, e; __forceinline int size() const { return (e - b) >> %s; } };\n" % (u[2:], u[2:])
    i = head.find("\nstruct ")
    head = head[:i + 1] + pre + head[i + 1:] if i >= 0 else pre + head
    return head + placed


def inline_getters(text):
    """/Od: a local assigned once from a member of this and read once (`v = this->m; if (v)`, `v = this->m;
    v->f(..)`) is the return temporary of an inline getter (`if (get()) get()->f(..)`: under /Ob1 cl places an
    inlined call's temporaries below its own spill temporaries, so the slots move: Spore 0043ffa0, 00449420).
    The padding block above shrinks by the slots the frame gives back, which the layout does not say: variants
    with it 1..4 ints smaller. -> [(name, text)] or []"""
    m_cls = re.search(r"(?m)^struct (D_[0-9a-f]{8}) \{ ", text)
    if not m_cls:
        return []
    asg = re.compile(r"(?m)^(\s+)(v_l\d+(?:_\d+)?) = \(int\)\(int\)\*\(int\*\)\(\(char\*\)\(int\)this \+ (\d+)\);\n")
    out, ks = text, set()
    for m in list(asg.finditer(text)):
        v, k = m.group(2), int(m.group(3))
        uses = re.findall(r"\b%s\b" % re.escape(v), out)
        if len(uses) != 3 or not re.search(r"(?m)^    int %s;\n" % re.escape(v), out):
            continue                                   # declaration, assignment, one read
        out = out.replace(m.group(0), "", 1)
        out = re.sub(r"(?m)^    int %s;\n" % re.escape(v), "", out, count=1)
        out = re.sub(r"\b%s\b" % re.escape(v), "il2c_m%d()" % k, out, count=1)
        ks.add(k)
    if not ks:
        return []
    getters = " ".join("__forceinline int il2c_m%d() { return *(int*)((char*)this + %d); }" % (k, k) for k in sorted(ks))
    out = out.replace("struct %s { " % m_cls.group(1), "struct %s { %s " % (m_cls.group(1), getters), 1)
    res = [("inlget", out)]
    pad = re.search(r"(?m)^    int (dead_\d+)\[(\d+)\];$", out)
    if pad:
        n = int(pad.group(2))
        for d in range(1, 5):
            if n - d > 0:
                res.append(("inlget-%d" % d, out.replace(pad.group(0), "    int %s[%d];" % (pad.group(1), n - d), 1)))
    return res


_LAST_EM = None


def ret_void_self(text, va):
    """A void function that calls itself and keeps eax after the call (a leftover register web): the call is a
    statement (`(int)` of a void call does not compile; Spore 00e87100)."""
    return bool(re.search(r"(?m)^(?:extern \"C\" )?void \w+ FUN_%08x\(" % va, text) and
                re.search(r"= \(int\)FUN_%08x\(" % va, text))


def _unit(img, va, size, mask=None, flags=None, partial=None, od=None):
    """(C++ text, lifter) for one function: lift2il, then il2c's emitter with the names and signature above.
    mask: the byte offsets retail relocates inside the function (a corpus row's `mask`), to tell addresses from
    numbers; None reads the image's relocation table."""
    if partial is None:
        partial = os.environ.get("L2C_PARTIAL") == "1"
    if od is None:
        od = (bool(flags) and "/Od" in flags.split()) or os.environ.get("L2C_OD") == "1"
    inl = (not flags) or any(f in ("/Ob1", "/Ob2") for f in flags.split())   # c2 inlines `inline` / forced helpers
    lift2il.PRECISE[0] = bool(flags) and "/fp:fast" not in flags.split() and lift2il.F4 == "5004"
    lf, il = lift2il.run_checked(img, va, size, mask, partial, bool(od))
    if not partial and _GENERAL[0] and not getattr(lf, "xmm_conv", False) and any("_axmm" in l_ for l_ in il) and hasattr(img, "insns"):
        import xmmregs
        if not xmmregs.takes(img, va):
            # (`movlps xmm0, [m]` in a loop keeps the half nobody set: a vector of the function's own, no argument)
            n_ = 1 + max([int(x) for l_ in il for x in re.findall(r"\bt(\d+):", l_)] or [0])
            il, lf.lines = ([re.sub(r"\b_axmm(\d)(?=:e016\b)", lambda m: "t%d" % (n_ + int(m[1])), l_) for l_ in x] for x in (il, lf.lines))
    if not partial and (getattr(lf, "xmm_conv", False) or any("_axmm" in l_ for l_ in il)) and (
            not (_GENERAL[0] and _ALWAYS[0]) or any(re.search(r"\b_axmm\d:(?!e00[48]\b)", l_) for l_ in il)):
        raise Unsupported(OWN_REGS + "a float in an xmm register of a static function")
    if getattr(lf, "eh", None) and not partial:       # (the handlers and funclets: ehwrite.py; here the body alone)
        import ehlift
        lf.eh_il, il = il, ehlift.plain(il)
        lf.lines = ehlift.plain(lf.lines)
    elif _GENERAL[0]:
        lf.eh_il = list(il)
    il = wide_temps(lift2il.temp_names(il, lf))
    if os.environ.get("L2C_RAISE") and not partial and not od:      # ilraise's rules (docs: tools/ilraise.py)
        import ilraise
        st = os.environ["L2C_RAISE"]
        try:
            il2 = ilraise.for_writer(il, lf, [] if st == "none" else None)
        except Exception as ex:
            il2 = None
            lf.raise_error = "%s: %s" % (type(ex).__name__, ex)
        if il2:
            il = il2
    lf.unspilled = 0
    if not od and not partial and not lf.eh and os.environ.get("L2C_HOMES", "1") == "1":
        il, _n = unspill.homes(il, lf)
    if not od and not partial and _UNSPILL[0]:
        il, lf.unspilled = unspill.run(il, lf)
    if not od and not partial and os.environ.get("L2C_SAME", "1") == "1":
        il, _n = unspill.same(il, lf)
    lf.reloads = 0
    if not od and not partial and _RELOADS[0]:
        il, lf.reloads = reloads.mark(il)
    lf.kept = 0
    if not od and not partial and _FOLDING[0] and not lf.eh:
        il2, lf.kept = reloads.keep(il)
        if _KEEP[0]:
            il = il2
    inl_helpers = []
    if not od and not lf.eh and INLINE_DB:
        il, inl_helpers = inline_sites(lf, il, img, flags)
    if not od and os.environ.get("L2C_SUBSWITCH", "1") != "0":
        if os.environ.get("L2C_SWTREE", "1") == "1" and _SWCHAINS[0] is not None:
            il = swtree.run(il, lf)
        il = sub_switch(il, lf)
        if _SWCHAINS[0] is not None and os.environ.get("L2C_SRCFLOW", "1") == "1":
            il = srcflow.trees(il, lf)            # (a table and compares of one value: one switch)
        if _FOLDING[0] and _SWCHAINS[0] is not None and os.environ.get("L2C_SWTREE", "1") == "1":
            il2 = swtree.run(il, lf, True)
            lf.swchains = len(il2) != len(il)
            if _SWCHAINS[0]:
                il = il2
    if not od and os.environ.get("L2C_MEMBASE", "1") != "0":
        il = member_base(il, lf)
    if not od:
        if os.environ.get("L2C_DUPCALLS", "0") == "1":     # (off: a `?:` in the argument is the likelier source)
            il = dup_calls(il, lf)
        il = cdq_args(il, lf)
        il = byte_args(il)
        il = select_add(il)
        if os.environ.get("L2C_ZEROBLOCK", "1") == "1":
            il = zero_blocks(il, lf)
        il = split_calls(il)
    this = any(re.search(r"\b_this:", l) for l in il)
    nargs = max([(o - 4) // 4 + 1 for o in lf.args_read] + [lf.ret_pop // 4] +       # (the high half of the last one)
                [int(x) // 4 + 1 for l in il for x in re.findall(r"\b_a(\d+):1008\b", l)])
    params = ["a%d" % (4 + 4 * k) for k in range(nargs)]
    if os.environ.get("L2C_I64PARAM", "1") == "1":
        # a parameter read as 8 bytes (`_a8:1008`: an __int64 compared / divided, Spore 011ecfa0) is one
        # __int64 parameter over both slots. Reads of the high slot alone that only feed dead temps are dropped;
        # any other keeps the two ints
        w8_ = {int(x) for l in il for x in re.findall(r"\b_a(\d+):1008\b", l)}
        for o_ in sorted(o for o in w8_ if o % 4 == 0 and "a%d" % (o + 4) in params):
            hi_ = "_a%d:" % (o_ + 4)
            rest = [l for l in il if hi_ in l]
            dead = []
            for l in rest:
                m_ = re.match(r"^I \S+ OPASSIGN 0 0 \| (t\d+):\d+ <- _a%d:1004$" % (o_ + 4), l)
                if not m_ or any(re.search(r"\b%s:" % m_.group(1), x) for x in il if x is not l):
                    dead = None
                    break
                dead.append(l)
            if dead is None:
                continue
            il = [l for l in il if l not in dead]
            params.remove("a%d" % (o_ + 4))
            lf.arg_types["i64:%d" % o_] = True
    if not od and os.environ.get("L2C_DPARAM", "1") == "1":
        # a parameter read as a double fills two slots: no parameter for the second (Spore 00bc86e0)
        for o_ in sorted(lf.arg_types, key=str):
            if isinstance(o_, int) and CTYPE.get(lf.arg_types[o_]) == "double" and "a%d" % (o_ + 4) in params and not any(
                    re.search(r"\b_a%d:" % (o_ + 4), l) for l in il):
                params.remove("a%d" % (o_ + 4))
    ret = CTYPE[lf.vec_ret_ty] if getattr(lf, "vec_ret_ty", None) else _x87_ret(lf) if lf.float_ret else "__int64" if getattr(lf, "i64_ret", False) else \
        "bool" if (lf.value_rets and lf.byte_rets == lf.value_rets) else "int" if lf.value_ret or any(
        re.search(r" OPRET .*<- \S+:[12]\d{3}\b", l) for l in il) else "void"        # (a tail call's result, returned)
    lang_c = bool(flags) and "/TC" in flags.split()
    this_alias = set()
    if lf.eh:
        if lang_c:
            raise Unsupported("EH frame in a C unit")
        il, this_alias = alias_this(il)
    if not od:
        lf.unset_slots = set()
        lf.dead_slots = dead_slot_stores(il, unset=lf.unset_slots)
    em = LiftEmitter(il, params, ret, set(), {})
    em.img = img
    global _LAST_EM
    _LAST_EM = em
    em.lang_c = lang_c
    em.od = bool(od)
    em.inl = inl
    em.this_alias = this_alias
    em.partial = partial
    em.self_va = va
    em.ptypes = {p: "__int64" if lf.arg_types.get("i64:%s" % p[1:]) else
                 CTYPE.get(lf.arg_types.get(int(p[1:]), "1004"), "int") for p in params}
    typed0 = ["%s %s" % ("__int64" if lf.arg_types.get("i64:%s" % p[1:]) else
                         CTYPE.get(lf.arg_types.get(int(p[1:]), "1004"), "int") if
                         lf.arg_types.get(int(p[1:]), "1004")[0] in "45e" else "int", p) for p in params]
    if _GENERAL[0] and not partial:
        if not lf.eh and not _ALWAYS[0] and not any(re.search(r"<- _l\d+:\S+ ; .*\bs0=&", l) for l in lf.eh_il):
            raise PlainFrame()
        return eh_general(lf, img, va, params, ret, typed0, lang_c, bool(od), inl), lf
    if lf.eh:
        if os.environ.get("L2C_EHGUARD") == "1":
            t_ = eh_scoped(lf, il, this_alias, img, va, params, ret, typed0)
            if t_ is not None:
                return t_, lf
        try:
            return eh_unit(lf, em, va, params, typed0, lambda e: heads(e, False, cxx=True)), lf
        except Unsupported as ex:
            if not partial:
                t_ = eh_scoped(lf, il, this_alias, img, va, params, ret, typed0)
                if t_ is None:
                    raise
                return t_, lf
            em = LiftEmitter(il, params, ret, set(), {})   # partial: the plain body, EH shape as comments
            em.img, _LAST_EM = img, em
            em.lang_c, em.this_alias, em.partial = lang_c, this_alias, True
            lf.eh_unsupported = str(ex)
    r_ = None
    if not od and not partial and not lf.eh and os.environ.get("L2C_C1W") == "1":
        import c1lift                                    # the front-end writer on the lifted IL (c1lift.py)
        r_ = c1lift.body(il, params, ret, em)
    if r_:
        em, body = r_
        _LAST_EM = em
    else:
        body = em.body()
    if partial:
        body = re.sub(r"(?m)^(\s*)__EH\((-?\d+)\);$", r"\1/* EH state \2 */", body).replace("__EHRESUME;", "/* catch resumes here */")
        if lf.eh_unsupported:
            body = body.replace("{", "{\n    /* lift2il: EH frame not reproduced: %s */" % lf.eh_unsupported.replace("*/", "* /"), 1)
    body = nest_calls(body)
    if os.environ.get("L2C_DROP_DEAD", "1") == "1":
        body = drop_dead(body)
    if not od and os.environ.get("L2C_ESCAPED", "1") == "1":
        body = frame_objects(body, lf)
    if not od and os.environ.get("L2C_PARAMARGS", "1") != "0":
        body = param_args(body)
    body = drop_unused_decls(size_addressed_locals(fold_aggregates(body, lf), lf))
    if not od and os.environ.get("C2_BUILD", "").startswith(("13.10", "3052", "13.00.9466", "9466", "vc70")) and os.environ.get("INVERT_OFF") != "1" \
            and os.environ.get("INVERT_X87") != "0":     # invert: x87names (13.10 rounds a float field, not a local)
        from invert import x87names as inv_x87
        body = inv_x87.members_13(body)
    fr_text = None
    if od:
        import il2c_od
        if os.environ.get("L2C_ODU2F", "1") == "1":
            import copyfix2
            body = copyfix2.unsigned_fild(body)
        def od_pass(body, keepsw):
            deep = []
            mh = re.search(r"(?m)^    (v_l(\d+)) = \(int\)\(\(int\)\(self\)\);$", body)
            kept = set()
            if mh and this and not getattr(em, "self_assigned", False):
                hn = int(mh.group(2))                       # slots below `this`'s home are compiler temporaries
                for mv in re.finditer(r"(?m)^    (?:int|float) (v_l(\d+));$" if os.environ.get("L2C_ODFDEEP", "1") == "1"
                                      else r"(?m)^    int (v_l(\d+));$", body):
                    if int(mv.group(2)) > hn:
                        if keepsw and switch_temp(body, mv.group(1)):
                            kept.add(mv.group(1))           # a switch's temporary: od_switch takes it
                            continue
                        deep.append("t%d" % (5000 + int(mv.group(2))))
                        body = re.sub(r"\b%s\b" % mv.group(1), deep[-1], body)
            il2c_od.SWONE.clear()
            il2c_od.SWONE.update(kept)
            b = drop_unused_decls(il2c_od.od_loops(il2c_od.od_goto_else(il2c_od.od_short_circuit(il2c_od.od_return_merge(il2c_od.od_switch(il2c_od.od_unnest_switch((il2c_od.od_inline_calls if inl else (lambda b: b))(il2c_od.od_clean(il2c_od.od_struct_copies(il2c_od.od_fold(il2c_od.od_shared_copies(body) if os.environ.get("L2C_OD_FORMS", "1") == "1" else body, deep)))), kept)))))))
            il2c_od.SWONE.clear()
            return b, any(re.search(r"\b%s\b" % k, b) for k in kept), bool(kept)
        b1, left, kept = od_pass(body, os.environ.get("L2C_ODSWTEMP", "1") == "1")
        if left:
            il2c_od.SWTEMPS.clear()
            b1 = od_pass(body, False)[0]
        body = b1
        body = il2c_od.od_parens(body)
        home = None
        if this and not getattr(em, "self_assigned", False):
            body, home = il2c_od.this_home(body)
        fr_text = None
        lf.caller_cleans(0)                              # sets lf.frame_alloc: the prologue's reservation
        named = (home - 8) if home else lf.frame_alloc    # `this`'s home is the first temporary below the named block
        res = set()
        for o_ in getattr(lf, "inplace_slots", ()):      # an in-place by-value object's temporaries (its `this` and
            res |= {-o_, -o_ - 4}                         # the slot above): cl allocates them for our constructor too
        res |= il2c_od.SWTEMPS                           # a sparse switch's temporary (od_switch)
        il2c_od.SWTEMPS.clear()
        while named > 0 and named + 4 in res:
            named -= 4
        if os.environ.get("L2C_ODBYVAL", "1") == "1":    # (an argument copy-constructed in place: the slot for its
            import regfix2                                # address is below the named block, ours has it too)
            named = regfix2.od_named(body, named)
            body = regfix2.od_small(body)
        def frame(body):
            fr_text = None
            for mv in re.finditer(r"(?m)^    int (v_l(\d+));$", body):      # an empty object whose address is passed, at
                if int(mv.group(2)) % 4 and len(re.findall(r"(?<![\w.])%s\b" % mv.group(1), body)) == \
                        1 + len(re.findall(r"&\(?%s\b" % mv.group(1), body)):     # an odd offset: one byte (00464580)
                    body = body.replace(mv.group(0), "    char %s;" % mv.group(1), 1)
            if named > 0:
                pre_frame = body
                fr_text, body = il2c_od.od_frame(body, named, va)
                if os.environ.get("INVERT_OFF") != "1" and (fr_text is None or os.environ.get("INVERT_OD") != "struct"):
                    # invert: odframe (tools/invert/odframe.py)
                    from invert import odframe as inv_odframe      # separate locals, named for c1xx's /Od hash walk
                    placed = inv_odframe.place_locals(pre_frame, named)
                    if placed:
                        body, fr_text = placed, None
            return fr_text, body
        if this and os.environ.get("L2C_OD_POSTINC", "1") == "1":
            # an inlined `return x++ + k` whose result is dropped (before the frame: its temporaries leave the
            # declarations); a base that ends up a member of the packed frame structure is a load to the inliner,
            # so then the plain statements stay (Spore 004ca430)
            pi_ = drop_unused_decls(il2c_od.od_postinc(body))
            fr_text, body2 = frame(pi_)
            if fr_text and re.search(r"\(\(il2c_pi_\w+\*\)\([^;]*\bf[ab]\b", body2):
                il2c_od.POSTINC.clear()
                fr_text, body = frame(body)
            else:
                body = body2
        else:
            fr_text, body = frame(body)
    pty = lambda p: CTYPE.get(lf.arg_types.get(int(p[1:]), "1004"), "int")
    if pty("a4") is None:
        pass
    typed = ["%s %s" % ("__int64" if lf.arg_types.get("i64:%s" % p[1:]) else
                        CTYPE.get(lf.arg_types.get(int(p[1:]), "1004"), "int") if
                        lf.arg_types.get(int(p[1:]), "1004")[0] in "45e" else "int", p) for p in params]
    if this:
        conv = "__fastcall"
        dx = "edx_unused"
        if re.search(r"\bv_aedx\b", body):          # (its edx is read: a __fastcall's second argument)
            dx, body = "v_aedx", re.sub(r"(?m)^    int v_aedx;\n", "", body)
        plist = ["%s self" % ("int" if getattr(em, "self_assigned", False) else "char*"), "int " + dx] + typed
    elif lf.ret_pop:
        conv, plist = "__stdcall", typed
    else:
        conv, plist = "__cdecl", typed
    head = heads(em, lang_c)
    if od and fr_text:
        head.append(fr_text)
    if od:
        import il2c_od
        for sig_ in sorted(il2c_od.SDECLS):
            head.append("struct %s { %s };" % (il2c_od._sname(sig_), " ".join(
                "%s m%d;" % ("float" if c_ == "f" else "int", q_) for q_, c_ in enumerate(sig_))))
        il2c_od.SDECLS.clear()
        for cc_, u_ in sorted(em.cc_helpers):
            op_ = {"e": "==", "ne": "!=", "l": "<", "le": "<=", "g": ">", "ge": ">=", "b": "<", "be": "<=", "a": ">",
                   "ae": ">="}[cc_]
            t_ = "unsigned int" if u_ else "int"
            head.append("__forceinline bool il2c_cc_%s%s(%s a, %s b) { return a %s b; }" % (cc_, "u" if u_ else "", t_, t_, op_))
        for f_ in sorted(il2c_od.DELS):
            head.append("__forceinline void il2c_d_%s(int p, int fl) { if (fl & 1) %s((unsigned int)(p)); }" % (f_, f_))
        il2c_od.DELS.clear()
        if getattr(em, "nz_helper", False):
            head.append("template<class T> __forceinline bool il2c_nz(T v) { return v != 0; }")
        for sh_, n_ in sorted(il2c_od.BITFIELDS):         # an inline bitfield setter (il2c_od._bitfield)
            head.append("struct il2c_bfs_%d_%d { %sunsigned int f : %d; };" % (
                sh_, n_, "unsigned int pad : %d; " % sh_ if sh_ else "", n_))
            head.append("__forceinline void il2c_bf_%d_%d(void* p, unsigned int x) { ((il2c_bfs_%d_%d*)p)->f = x; }"
                        % (sh_, n_, sh_, n_))
        il2c_od.BITFIELDS.clear()
        if il2c_od.POSTINC:                              # inlined postfix results (il2c_od.od_postinc)
            head.append("#pragma pack(push, 1)")
            head.extend(v_ for _k, v_ in sorted(il2c_od.POSTINC.items()))
            head.append("#pragma pack(pop)")
        il2c_od.POSTINC.clear()
        if il2c_od.KCONST:                               # a constant that was an inlined callee's parameter
            head.append("template<class T> __forceinline T il2c_k(T v) { return v; }")
        il2c_od.KCONST.clear()
    ext = "" if lang_c else 'extern "C" '
    # 2. a path that returns nothing in a function that returns a value (a void tail call next to value rets)
    if ret != "void":
        body = re.sub(r"\breturn;", "return 0;", body)
    sig = '%s%s %s FUN_%08x(%s)\n' % (ext, ret if not (lang_c and ret == "bool") else "unsigned char", conv, va,
                                     ", ".join(plist) or "void")
    if od and this and not lang_c and not getattr(em, "self_assigned", False):
        # at /Od a __fastcall's unused edx is stored to a slot: a member function (thiscall) takes ecx alone
        sig = 'struct D_%08x { %s FUN_%08x(%s); };\n%s D_%08x::FUN_%08x(%s)\n' % (
            va, ret, va, ", ".join(typed) or "", ret, va, va, ", ".join(typed) or "")
        body = re.sub(r"\bself\b", "this", body)
        head.append("")
    body = inline_x87(body)
    if not od and os.environ.get("L2C_DECTEST", "1") == "1":
        body = drop_unused_decls(dec_test(body))
    if not od and os.environ.get("L2C_MERGERET", "1") == "1":
        body = drop_unused_decls(merge_returns(body))
    if lang_c:
        body = body.replace("(bool)", "(unsigned char)")
    elif ret == "bool":
        body = bool_flags(body)
    head += inl_helpers                                  # inlined callees, defined ahead of the caller
    if od and not lang_c:
        body = od_bool_returns(body, ret)
    text = "\n".join(head) + ("\n\n" if head else "") + sig + body + "\n"
    if ret == "bool" and not lang_c and not od and os.environ.get("L2C_BOOLVARS", "1") != "0":
        text = bool_vars(text)
        if os.environ.get("L2C_MERGERET", "1") == "1":
            text = drop_unused_decls(merge_returns(text))     # (bool_vars writes the returns it merges)
        # `t = (unsigned char)(a == b); return (bool)(t);` with t read nowhere else is `return a == b;`: through the
        # byte cl tests it again (`test; sete`), returned as is it keeps the 0 / 1 it computed (`neg; sbb; inc`,
        # Spore 008e2580)
        def _ret_cmp(m):
            if len(re.findall(r"\b%s\b" % m.group(2), text)) != 3:       # declaration, assignment, return
                return m.group(0)
            return "%sreturn %s;" % (m.group(1), m.group(3))
        text = drop_unused_decls(re.sub(r"(?m)^( +)(t\d+) = \(unsigned char\)\(([^;\n]+ (?:==|!=|<|>|<=|>=) [^;\n]+)\);\n"
                                        r"\1return \(bool\)\(\2\);", _ret_cmp, text))
    if not od and not partial and not lang_c and os.environ.get("L2C_ALIGN", "1") == "1" and \
            frame_align(lf) in (8, 16, 32, 64, 128):
        text = aligned(text, va, frame_align(lf))
    if od and not lang_c:
        text = il2c_od.od_forms(text, lf.ins)
    return text, lf


def frame_align(lf):
    """The alignment of a frame the prologue aligns (`push ebp; mov ebp, esp; and esp, -16`), else 0: some variable of
    the function asks for it, whether or not one is left in memory (a vector, an object of an aligned class)."""
    for i in lf.ins[:24]:
        if i.mnemonic == "and" and i.op_str.startswith("esp, 0xffffff"):
            return (1 << 32) - int(i.op_str[5:], 16)
        if i.mnemonic in ("call", "ret") or i.mnemonic[0] == "j":
            break
    return 0


def aligned(text, va, n):
    """The unit with an aligned variable in FUN_<va>: what c2 does with it goes, its alignment of the frame stays."""
    m = None
    for m in re.finditer(r"(?m)^[^\n;{}]*\bFUN_%08x\([^;{}]*\)[^;{}]*\{[ \t]*\n(?: {4}[\w :*]+ \w+(?:\[\d+\])*;\n)*" % va, text):
        pass
    if m is None or "il2c_al" in text:
        return text
    return text[:m.end()] + "    __declspec(align(%d)) int il2c_al = 0;\n" % n + text[m.end():]


_INTVAL = re.compile(r"^\(*(?:\((?:unsigned )?int\)\(|\*\((?:unsigned |volatile )*int\*\))")


def _int_beside(line, x):
    """Is the other operand of the arithmetic x stands in an integer too?"""
    m = re.search(r"\b%s\b" % x, line)
    i, j = m.start(), m.end()
    while i > 0 and j < len(line) and line[i - 1] == "(" and line[j] == ")":
        i, j = i - 1, j + 1
    r = re.match(r" [-+*/] (.*)$", line[j:])
    if r:
        return bool(_INTVAL.match(r.group(1)))
    r = re.search(r" [-+*/] $", line[:i])
    if not r:
        return False
    k, d = r.start() - 1, 0
    while k >= 0:                                        # back over the left operand
        d += {")": 1, "(": -1}.get(line[k], 0)
        if d < 0 or d == 0 and line[k] == " ":
            break
        k -= 1
    return bool(_INTVAL.match(line[k + 1:r.start()]))


def inline_x87(body):
    """An x87 value the lift held in a float temp (`t2 = (float)(a * b); t1007 = (int)(t2);`) that the code kept
    on the FPU stack: the source had no float variable there, and the temp's store / reload (`fstp; fld`) is
    the rounding cl adds for one (M&B 00432da0; on 13.10 even a `(float)` cast of the value rounds it).
    One use: inlined past plain temp assignments. Two uses (`m = v < m ? m : v`, a max macro: M&B 0048e5d0):
    the expression at both, which cl merges again, when no call, label or loop falls between and its operands
    are not redefined. A float that is a copy of another or of a double (`t5 = (float)(t3);`) is not such a temp: it was a slot of
    the frame, and the code did store and reload it there, which rounds."""
    lines = body.split("\n")
    idx = None
    fl_, any_ = (set(re.findall(r"(?m)^    (?:%s) (t\d{1,3});$" % t, body)) for t in ("float", "float|double"))
    slot = {m[1] for m in re.finditer(r"(?m)^\s*(t\d+) = \(float\)\((t\d+)\);$", body) if m[1] in fl_ and m[2] in any_}
    for x in sorted(set(re.findall(r"(?m)^    (?:float|double) (t\d{1,3});$", body)), key=lambda t: int(t[1:])):
        if idx is None:                              # lines per temporary (rebuilt after an edit)
            idx = collections.defaultdict(list)
            for n_, l_ in enumerate(lines):
                for t_ in set(re.findall(r"\bt\d+\b", l_)):
                    idx[t_].append(n_)
        occ = idx.get(x, [])
        if len(occ) not in (3, 4) or x in slot:
            continue
        a, us = occ[1], occ[2:]
        m = re.match(r"^(\s*)%s = \((?:float|double)\)(\(.*\));$" % x, lines[a])
        if not m or re.search(r"\b(FUN_|__lift|memcpy|memset|strlen)\w*\(|->", m.group(2)):
            continue
        mid = lines[a + 1:us[-1]]
        if len(us) == 1:
            if any(not re.match(r"^\s*t\d+ = \(\w+\)\([^;]*\);$", l) or re.search(r"FUN_|->|__lift|\bg_\w+\)\(", l)
                   for l in mid):
                continue
        elif any(re.search(r"FUN_|->|__lift|\bg_\w+\)\(|memcpy|memset|strlen|^\s*L\w+:|\b(while|do|for|goto)\b", l)
                 for l in mid):
            continue
        if len(us) == 2 and "*(" in m.group(2) and any(re.match(r"^\s*\*\(", l) for l in mid):
            continue                                   # (a store, maybe to what the second copy would read again)
        names = set(re.findall(r"\b(t\d+|a\d+|v_l\d+|self)\b", m.group(2)))      # not redefined in between
        if names and any(re.match(r"^\s*(?:\(?\*\([\w ]+\*\)&\(?)?(%s)(?:\[\d+\])?\)?\)? = " % "|".join(names), l) for l in mid):
            continue                                   # (also as another type, or one of an array's: M&B 004966b0)
        if any(len(re.findall(r"\b%s\b" % x, lines[u])) != 1 or re.match(r"^\s*%s = " % x, lines[u]) for u in us):
            continue                                   # (a second assignment is no use)
        for u in us:
            v_ = m.group(2)
            if _INTVAL.match(v_) and _int_beside(lines[u], x):       # (`fild a; fild b; fdivp`: not an integer division,
                v_ = "(%s)%s" % ("float" if "(float)" in lines[u] else "double", v_)    # 008d9850)
            lines[u] = re.sub(r"\b%s\b" % x, lambda _m: v_, lines[u])
        del lines[a]
        lines = [l for l in lines if l.strip() not in ("float %s;" % x, "double %s;" % x)]
        idx = None
    return "\n".join(lines)


def bool_flags(body):
    """A byte variable that holds only 0 and 1 and is only returned (`mov al, 1 ... xor al, al ... ret` from a bool
    function): the source's `return true/false` through one register. As unsigned char, `return (bool)(x)` costs
    cl a `test; setne` (M&B 0049cee0); as bool it is free."""
    for x in set(re.findall(r"\breturn \(bool\)\((t\d+|v_l\d+)\);", body)):
        uses = re.findall(r"[^\n]*\b%s\b[^\n]*" % x, body)
        dec = "    unsigned char %s;" % x
        sets = re.compile(r"^\s*%s = \(unsigned char\)\(\(int\)([01])\);$" % x)
        if all(u == dec or sets.match(u) or u.strip() == "return (bool)(%s);" % x for u in uses) and dec in uses:
            body = body.replace(dec, "    bool %s;" % x)
            body = re.sub(r"\b%s = \(unsigned char\)\(\(int\)([01])\);" % x,
                          lambda m: "%s = %s;" % (x, "true" if m.group(1) == "1" else "false"), body)
    return body


def od_bool_returns(body, ret):
    """/Od returns of bools [M: probes, 15.00]. A bool function returning a byte it loads (`mov al, [ebp-x]` /
    `mov al, [eax+0x38]`) returns a bool lvalue: `return *(bool*)&v;` (as `(bool)(unsigned char)v` cl tests it:
    `cmp byte [ebp-x], 0; setne al`; Spore 0045cd90, 0054efb0). An int function returning `x == 0` of a value
    with `neg eax; sbb eax, eax; add eax, 1` returns `!x` (the compare spelled out is `test; sete; movzx`:
    Spore 005632d0)."""
    if ret == "bool":
        body = re.sub(r"(?m)^(\s*)return \(bool\)\(unsigned char\)\*\(unsigned char\*\)(.+);$",
                      r"\1return *(bool*)\2;", body)
        body = re.sub(r"(?m)^(\s*)return \(bool\)\(unsigned char\)([A-Za-z_][\w.]*);$", r"\1return *(bool*)&\2;", body)
        # an unsigned char local returned as is (`return (unsigned char)v_l5_c;`: Spore 004bc6d0)
        body = re.sub(r"(?m)^(\s*)return \(unsigned char\)([A-Za-z_]\w*);$", r"\1return *(bool*)&\2;", body)
        # a member of the packed /Od frame structure (`(*((unsigned char*)((char*)&fb + 119)))`: Spore 0049dd20)
        body = re.sub(r"(?m)^(\s*)return \(bool\)\(unsigned char\)\(\*\(\(unsigned char\*\)(.+)\)\);$",
                      r"\1return *((bool*)\2);", body)
    elif ret == "int":
        body = re.sub(r"(?m)^(\s*)return \(int\)\(unsigned char\)\((.+) == 0\);$", r"\1return !(\2);", body)
    return body


_BOOL_CMP = re.compile(r"^\(unsigned char\)(\((?:\([^;]*\)) (?:==|!=|<|>|<=|>=) (?:\([^;]*\))\))$")


def bool_vars(text):
    """A bool function's returned byte variable as the source's `bool` (Spore 006bd430, 00c5b210: `mov al, bl` at
    the ret; as unsigned char, `return (bool)x` costs cl a `test bl, bl; setne al`). The variable and the byte
    copies it is returned through are one group; each assignment to them must already be a bool: 0 or 1, a
    member of the group, a compare (`(unsigned char)(a < b)`), a byte load (read as `*(bool*)`), or a call's
    result used nowhere else (the callee then returns bool: `bool b = f()` keeps al as is). Any other assignment
    (a 2 or 3, an arbitrary byte) leaves the group as it is. Reads (`b != 0`, stores of b) do not change."""
    sig = re.search(r"(?m)^extern \"C\" bool \w+ (FUN_[0-9a-f]{8})\(", text)
    if not sig:
        return text
    head, body = text[:sig.start()], text[sig.start():]
    grp = set(re.findall(r"\breturn \(bool\)\((t\d+)\);", body))
    changed = True
    while changed:
        changed = False
        for x in list(grp):
            for y in re.findall(r"(?m)^\s*%s = \(unsigned char\)\((t\d+)\);$" % x, body):
                if y not in grp:
                    grp.add(y)
                    changed = True
    grp = {x for x in grp if re.search(r"(?m)^    unsigned char %s;$" % x, body)}
    if not grp:
        return text
    edits, calls = [], []                               # (old line, new line); callee declarations to make bool
    lines = body.split("\n")
    for n, l in enumerate(lines):
        m = re.match(r"^(\s*)(t\d+) = (.*);$", l)
        if not m or m.group(2) not in grp:
            continue
        ind, x, e = m.groups()
        mk = re.match(r"^\(unsigned char\)\(\(int\)([01])\)$", e)
        mc = re.match(r"^\(unsigned char\)\((t\d+)\)$", e)
        mb = _BOOL_CMP.match(e)
        ml = re.match(r"^\(unsigned char\)\(\*\(unsigned char\*\)(.*)\)$", e)
        mr = re.match(r"^\(unsigned char\)\(\(unsigned char\)\((t\d+)\)\)$", e)
        ma = re.match(r"^\(unsigned char\)\(\(unsigned char\)\((a\d+)\)\)$", e)
        if ma:
            # the byte of an argument read nowhere else: the source's `bool` parameter (Scarface xb 0001e6a0
            # `bool f(bool a) { g = a; return a; }`: as an int argument cl tests it, `test al, al; setne al`)
            a = ma.group(1)
            if len(re.findall(r"\b%s\b" % a, body)) != 2 or not re.search(r"\bint %s\b" % a, lines[0]):
                return text
            lines[0] = re.sub(r"\bint %s\b" % a, "bool %s" % a, lines[0])
            edits.append((n, "%s%s = %s;" % (ind, x, a)))
        elif mk:
            edits.append((n, "%s%s = %s;" % (ind, x, "true" if mk.group(1) == "1" else "false")))
        elif mc and mc.group(1) in grp:
            edits.append((n, "%s%s = %s;" % (ind, x, mc.group(1))))
        elif mb:
            edits.append((n, "%s%s = %s;" % (ind, x, mb.group(1))))
        elif ml:
            edits.append((n, "%s%s = *(bool*)%s;" % (ind, x, ml.group(1))))
        elif mr and n > 0:
            c = mr.group(1)
            q0 = n - 1                                  # the call: a few plain statements back that touch
            while q0 > n - 4 and q0 > 0 and not re.match(r"^\s*%s = " % c, lines[q0]) and \
                    re.match(r"^\s+[^\s{}]+.*;$", lines[q0]) and not re.search(r"\b(%s|%s)\b" % (c, x), lines[q0]) \
                    and not re.search(r"\b(return|goto)\b|:;$", lines[q0]):   # neither it nor the variable
                q0 -= 1
            mcall = re.match(r"^(\s*)%s = \(int\)(.*\b(FUN_[0-9a-f]{8}|s\d+)\(.*\));$" % c, lines[q0])
            reads = [q for q, l2 in enumerate(lines) if re.search(r"\b%s\b" % c, l2) and
                     not re.match(r"^\s*%s = " % c, l2) and not re.match(r"^\s*int %s;$" % c, l2)]
            if not mcall or reads != [n] or mcall.group(1) != ind:
                return text
            cls = re.match(r"^\(\((il2c_vc\d+|C_[0-9a-f]{8})\*\)", mcall.group(2))
            calls.append((mcall.group(3), cls.group(1) if cls else None))
            edits.append((q0, "%s%s = %s;" % (ind, x, mcall.group(2))))
            edits.append((n, None))
        else:
            return text
    # a callee made bool must return bool at every call (a member stand-in or extern shared with int uses: no)
    for fn, cls in calls:
        uses = len(re.findall(r"(?m)^\s*\w+ = .*\b%s\(" % fn, body)) if cls is None or cls.startswith("C_") else 1
        #     (a call whose result nobody takes is the same under a bool return)
        if uses != sum(1 for f_, _c in calls if f_ == fn):
            return text
    for n, l in sorted(edits, key=lambda e: e[0], reverse=True):
        if l is None:
            del lines[n]
        else:
            lines[n] = l
    body = "\n".join(lines)
    for x in grp:
        body = re.sub(r"(?m)^    unsigned char %s;$" % x, "    bool %s;" % x, body)
        body = body.replace("return (bool)(%s);" % x, "return %s;" % x)
    for fn, cls in set(calls):
        if cls and cls.startswith("il2c_vc"):
            head = re.sub(r"(struct %s \{(?:\n    virtual \w+ s\d+\(\);)*\n    virtual )int (%s\()" % (cls, fn),
                          r"\1bool \2", head)
        elif cls:
            head = re.sub(r"(struct %s \{ )int (%s\()" % (cls, fn), r"\1bool \2", head)
        else:
            head = re.sub(r"(?m)^((?:extern \"C\" )?)int( __\w+ %s\()" % fn, r"\1bool\2", head)
    return head + body


def byte_calls(t):
    """`(bool)f(x)` of a callee declared int (another call of it wants the int) tests all of eax, where the code tests al"""
    for f in set(re.findall(r"\(bool\)(FUN_[0-9a-f]{8})\(", t)):
        if re.search(r"(?m)^(?:extern \"C\" )?int (?:__\w+ )?%s\(" % f, t):
            t = t.replace("(bool)%s(" % f, "(unsigned char)%s(" % f)
    return t


def c_loops(t, flags):
    """A /TC unit: C has no declaration in a for"""
    if not flags or "/TC" not in flags.split():
        return t
    return re.sub(r"for \((unsigned int il2c_n = [^;]*;)", r"\1 for (;", t)


def case_decls(t):
    """`T* op1 = x;` that stands in a switch itself, with a case behind it: no jump may pass an initialiser (C2360), so the
    declaration and the value apart"""
    if "switch (" not in t:
        return t
    out, stack = [], []
    for l in t.split("\n"):
        m = re.match(r"^( +)((?:const |struct )?\w+(?: \w+)*(?: ?\*+)? ?)((?:op|mp|il2c_mp)\d+) = (.*;)$", l)
        if m and stack and stack[-1]:
            l = "%s%s%s;\n%s%s = %s" % (m[1], m[2], m[3], m[1], m[3], m[4])
        s = l.strip()
        if s.startswith("}") and stack:
            stack.pop()
        if s.endswith("{"):
            stack.append(s.startswith("switch (") or " switch (" in s)
        out.append(l)
    return "\n".join(out)


def cl_major():
    """the major version of the compiler the unit is for (14 = Visual C++ 2005)"""
    b = os.environ.get("C2_BUILD", "14")
    m = re.match(r"\d+", c2build.ALIASES.get(b, b))
    return int(m.group(0)) if m else 14


# min(max(x, ..), ..) and the roundings of sse_helpers.h written with intrinsics, for a checkout without that header: the
# same values, not the same code
SSE_FALLBACK = """#include <xmmintrin.h>
#define IL2C_SS(f, a, b) f##_ss(_mm_set_ss(a), _mm_set_ss(b))
__forceinline float il2c_ssf(__m128 v) { float r; _mm_store_ss(&r, v); return r; }
__forceinline float SseMax(float x, float lo) { return il2c_ssf(IL2C_SS(_mm_max, x, lo)); }
__forceinline float SseMin(float x, float hi) { return il2c_ssf(IL2C_SS(_mm_min, x, hi)); }
__forceinline float SseClamp(float x, float lo, float hi) { return SseMin(SseMax(x, lo), hi); }
__forceinline float SseMaxZero(float x) { return SseMax(0.0f, x); }
__forceinline float SseSaturate(float x, float hi) { return SseMin(SseMaxZero(x), hi); }
__forceinline float SseClamp01(float x) { return SseMin(SseMaxZero(x), 1.0f); }
__forceinline int SseRoundToInt(float f) { return _mm_cvtss_si32(_mm_set_ss(f)); }
__forceinline int SseTruncToInt(float f) { return _mm_cvttss_si32(_mm_set_ss(f)); }
__forceinline int SseFloorToInt(float f) { int r = SseRoundToInt(f); return _mm_ucomige_ss(_mm_set_ss(f), _mm_cvtsi32_ss(_mm_setzero_ps(), r)) ? r : r - 1; }
__forceinline int SseCeilToInt(float f) { int r = SseRoundToInt(f); return _mm_ucomige_ss(_mm_cvtsi32_ss(_mm_setzero_ps(), r), _mm_set_ss(f)) ? r : r + 1; }
__forceinline unsigned char SseSaturate255ToByte(float x) { return (unsigned char)SseRoundToInt(SseMin(SseMaxZero(x) * 255.0f, 255.0f)); }
#define SseSaturate255ToByteInPlace SseSaturate255ToByte
__forceinline __int64 X87RoundToInt64(float f) { __int64 r; __asm { fld dword ptr [f] } __asm { fistp qword ptr [r] } return r; }
"""

INTRIN = {
    "_alloca": 'extern "C" void* __cdecl _alloca(unsigned int);',
    "_BitScanForward": 'extern "C" unsigned char __cdecl _BitScanForward(unsigned long*, unsigned long);\n'
                       "#pragma intrinsic(_BitScanForward)",
    "_BitScanReverse": 'extern "C" unsigned char __cdecl _BitScanReverse(unsigned long*, unsigned long);\n'
                       "#pragma intrinsic(_BitScanReverse)",
    "__movsd": 'extern "C" void __cdecl __movsd(unsigned long*, unsigned long const*, unsigned int);\n'
               "#pragma intrinsic(__movsd)",
    "__movsb": 'extern "C" void __cdecl __movsb(unsigned char*, unsigned char const*, unsigned int);\n'
               "#pragma intrinsic(__movsb)",
    "_InterlockedExchangeAdd": 'extern "C" long __cdecl _InterlockedExchangeAdd(long volatile*, long);\n'
                               "#pragma intrinsic(_InterlockedExchangeAdd)",
    "_InterlockedExchange": 'extern "C" long __cdecl _InterlockedExchange(long volatile*, long);\n'
                            "#pragma intrinsic(_InterlockedExchange)",
    "abs": 'extern "C" int __cdecl abs(int);\n#pragma intrinsic(abs)',
    "_byteswap_ulong": 'extern "C" unsigned long __cdecl _byteswap_ulong(unsigned long);\n'
                       "#pragma intrinsic(_byteswap_ulong)",
    "_InterlockedCompareExchange": 'extern "C" long __cdecl _InterlockedCompareExchange(long volatile*, long, long);\n'
                                   '#pragma intrinsic(_InterlockedCompareExchange)',
    "_InterlockedCompareExchange64": 'extern "C" __int64 __cdecl _InterlockedCompareExchange64(__int64 volatile*, '
                                     '__int64, __int64);\n#pragma intrinsic(_InterlockedCompareExchange64)',
    "__rdtsc": 'extern "C" unsigned __int64 __rdtsc(void);\n#pragma intrinsic(__rdtsc)',
    "_rotl": 'extern "C" unsigned int __cdecl _rotl(unsigned int, int);\n#pragma intrinsic(_rotl)',
    "_rotr": 'extern "C" unsigned int __cdecl _rotr(unsigned int, int);\n#pragma intrinsic(_rotr)',
    "_InterlockedIncrement": 'extern "C" long __cdecl _InterlockedIncrement(long volatile*);\n'
                             "#pragma intrinsic(_InterlockedIncrement)",
    "_InterlockedDecrement": 'extern "C" long __cdecl _InterlockedDecrement(long volatile*);\n'
                             "#pragma intrinsic(_InterlockedDecrement)"}


def sse_helpers_text():
    """spore-decomp's reviewed sse_helpers.h (SseRoundToInt, SseClamp, ...), included as text so a lifted unit compiles
    alone; a port into the project replaces it with `#include "sse_helpers.h"`. L2C_SSE_HELPERS names the file."""
    if _GENERAL[0]:
        return SSE_FALLBACK
    p, d = os.environ.get("L2C_SSE_HELPERS") or "", os.path.abspath(__file__)
    while not p or not os.path.isfile(p) and "L2C_SSE_HELPERS" not in os.environ:
        d, last = os.path.dirname(d), d                     # beside this checkout, or beside the one a worktree is in
        if d == last:
            break
        p = os.path.join(d, "spore-decomp", "match", "include", "sse_helpers.h")
    if not os.path.isfile(p):
        return SSE_FALLBACK
    return open(p).read()


def heads(em, lang_c, cxx=False):
    """The declarations a unit needs: headers, il2c's prelude, the globals, the callees. cxx: callees get C++
    linkage (in an EH unit an extern "C" callee is assumed not to throw, and cl would drop the state stores)."""
    head = (["#include <emmintrin.h>"] if getattr(em, "sse2", False) else ["#include <xmmintrin.h>"] if getattr(em, "vectors", False) or any(
        v in VTYPES for v in em.decl.values()) else []) + [simd.COMPAT] * bool(getattr(em, "simd_compat", False)) + \
        [simd.COMPAT_LOW] * bool(getattr(em, "simd_low", False)) + (["#include <string.h>"] if em.needs_string else []) + \
        ["#pragma intrinsic(%s)" % f for f in sorted(getattr(em, "intrin_pragma", ()))] + (["#include <math.h>"] if em.needs_math else []) + \
        ["".join(em.prelude)] * bool(em.prelude) + \
        [INTRIN[f] for f in sorted(em.intrin)] + list(getattr(em, "prelude_late", ())) + \
        ([sse_helpers_text()] if getattr(em, "sse_helpers", False) else []) + \
        ["extern __declspec(thread) int tls_%x;" % o for o in sorted(em.tls)] + \
        ['extern "C" unsigned char g_%08x[];' % g for g in sorted(em.gl)]
    ext = "" if lang_c or cxx else 'extern "C" '
    for cva, c in sorted(em.calls.items()):
        if cva == getattr(em, "self_va", None) and not c["this_sigs"]:
            continue                             # a recursive call: the definition declares it
        r = c.get("fret") or ("bool" if c.get("rts") == {"bool"} and not lang_c else "int" if c["ret"] else "void")
        if c["this_sigs"]:
            nr = "__declspec(noreturn) " if c.get("noreturn") else ""
            mem = " ".join("%s%s FUN_%08x(%s);" % (nr, r, cva, ", ".join(sig)) for sig in sorted(c["this_sigs"]))
            head.append("struct C_%08x { %s };" % (cva, mem))
        for sg in sorted(c.get("fast_sigs", ())):
            both = c["sigs"] or len(c["fast_sigs"]) > 1  # (overloads then: C++ linkage)
            if both and lang_c:
                raise Unsupported("callee FUN_%08x called with two conventions" % cva)
            head.append("%s%s%s __fastcall FUN_%08x(%s);" % ("" if both else ext, "__declspec(noreturn) " if c.get(
                "noreturn") else "", r, cva, ", ".join(sg)))
        if (c["sigs"] or not (c["this_sigs"] or c.get("fast_sigs"))) and cva != getattr(em, "self_va", None):
            sigs = sorted(c["sigs"])
            if len(sigs) > 1 and not lang_c and (c.get("std") or any(t != "unsigned int" for sg in sigs for t in sg)) and \
                    os.environ.get("L2C_OVERLOADS", "1") == "1":
                # one address called with several argument lists (functions with the same code, which the linker
                # merged): overloads, C++ linkage
                for sg in sigs:
                    head.append("%s%s %s FUN_%08x(%s);" % ("__declspec(noreturn) " if c.get("noreturn") else "", r,
                                                         "__stdcall" if c.get("std") else "__cdecl", cva,
                                                         ", ".join(sg) or "void"))
                continue
            if len(sigs) > 1 and any(t != "unsigned int" for sg in sigs for t in sg):
                if not getattr(em, "partial", False):
                    raise Unsupported("callee FUN_%08x called with different float signatures" % cva)
                sigs = [()]                          # partial: declared variadic (`...`)
            cc = "__cdecl"
            if c.get("std"):                         # the callee pops: __stdcall, one fixed signature
                if len(sigs) != 1:
                    raise Unsupported("__stdcall callee FUN_%08x with two signatures" % cva)
                cc, plist_c = "__stdcall", ", ".join(sigs[0])
            elif len(sigs) == 1 and (any(t != "unsigned int" for t in sigs[0]) or os.environ.get("C2_BUILD", "").startswith(("12", "8966", "vc6stock"))):
                plist_c = ", ".join(sigs[0]) or "void"  # fixed: float args (and VC6 12.x deferred add esp)
            else:
                plist_c = "..." if not lang_c else ""
            if c.get("fast"):                        # a C callee with its one argument in ecx
                cc, plist_c = "__fastcall", "unsigned int"
            head.append('%s%s%s %s FUN_%08x(%s);' % (ext, "__declspec(noreturn) " if c.get("noreturn") else "",
                                                      r, cc, cva, plist_c))
    return [h.replace('extern "C" unsigned char', 'extern unsigned char') if lang_c else h for h in head]


def outline(img, va, size, mask=None):
    """A big function's shape without C++: per basic block its address, size, memory reads / writes, calls (by
    callee: FUN_<va>, an import slot, a vtable slot), and how it ends (the compare and the branch targets, or a
    return); loop heads (blocks a later block jumps back to) and the EH frame. For rows too big to read as code."""
    lf = lift2il.Lifter(img, va, size, mask, partial=True)
    lf.blocks()
    ins, md = lf.ins, lf.md
    out = ["outline of FUN_%08x: %d bytes, %d instructions, %d blocks" % (va, size, len(ins), len(lf.bl))]
    if lf.eh:
        out.append("EH frame: %d states (%s)%s" % (len(lf.eh["states"]), ", ".join(sorted({x["kind"] for x in
                   lf.eh["states"]})), "; %d try blocks" % len(lf.eh["tries"]) if lf.eh["tries"] else ""))
    starts = [ins[b[0]].address for b in lf.bl]
    heads = set()
    for n, ss in lf.succ.items():
        for t in ss:
            if starts[t] <= starts[n]:
                heads.add(t)
    for n, b in enumerate(lf.bl):
        a0, last = ins[b[0]].address, ins[b[-1]]
        nbytes = last.address + last.size - a0
        rd = wr = 0
        calls = []
        for k in b:
            i = ins[k]
            for q, o in enumerate(i.operands):
                if o.type == lift2il.X.X86_OP_MEM and i.mnemonic not in ("lea", "nop") and \
                        not (o.mem.base and md.reg_name(o.mem.base) == "esp" and i.mnemonic in ("push", "pop")):
                    if q == 0 and ((i.mnemonic not in ("cmp", "test", "push", "call", "jmp") and len(i.operands) > 1)
                                   or i.mnemonic.startswith(("fst", "fist", "fbstp"))):
                        wr += 1
                    else:
                        rd += 1
            if i.mnemonic == "call":
                o = i.operands[0]
                if o.type == lift2il.X.X86_OP_IMM:
                    calls.append("FUN_%08x" % (o.imm & 0xFFFFFFFF))
                elif o.type == lift2il.X.X86_OP_MEM and not o.mem.base and not o.mem.index:
                    calls.append("[import %08x]" % (o.mem.disp & 0xFFFFFFFF))
                elif o.type == lift2il.X.X86_OP_MEM:
                    calls.append("virtual slot %d" % (o.mem.disp // 4))
                else:
                    calls.append("through %s" % md.reg_name(o.reg))
        m = last.mnemonic
        if m == "ret":
            end = "return"
        elif m == "jmp":
            end = "goto %x" % last.operands[0].imm if last.operands[0].type == lift2il.X.X86_OP_IMM else \
                ("switch" if last.address in lf.switches else "jmp %s" % last.op_str)
        elif m.startswith("j"):
            cmp = next((ins[k] for k in reversed(b[:-1]) if ins[k].mnemonic in ("cmp", "test")), None)
            end = "if %s(%s) goto %x else %x" % (m[1:], "%s %s" % (cmp.mnemonic, cmp.op_str) if cmp else "flags",
                                                 last.operands[0].imm, last.address + last.size)
        else:
            end = "falls into %x" % (last.address + last.size)
        out.append("%s%x  %4d B %3d ins  rd %-2d wr %-2d %s-> %s" % (
            "loop " if n in heads else "     ", a0, nbytes, len(b), rd, wr,
            ("calls " + ", ".join(calls) + " ") if calls else "", end))
    return "\n".join(out)


_CHECK_BUILD = None


def _check_one(args):
    """Lift, emit, compile at the corpus flags and score with lbench's CI scorer (read-only use of lbench)."""
    path, head, r, outdir = args
    build = r.get("c2") or head["c2"]                # the row's compiler (Spore's /vc71 rows are 13.10 in a 15.00
    global _CHECK_BUILD                              # corpus); msvc pins its toolchain when first imported, so one
    if _CHECK_BUILD not in (None, build):            # process compiles for one build (check: a pool per build)
        raise RuntimeError("_check_one: this process compiles for %s, row %s wants %s" % (_CHECK_BUILD, r["va"], build))
    _CHECK_BUILD = build
    os.environ["C2_BUILD"] = build
    import corpus as corpusmod, lbench, w8_score
    from w8_emit import Image
    res = dict(va=r["va"], size=r["size"])
    try:
        text, _ = unit(Image(head["image"]), int(r["va"], 16), r["size"], corpusmod.unpack(r["mask"]),
                       r.get("flags") or head["flags"])
    except (Unsupported, lift2il.Unsupported) as e:
        res["status"] = "UNSUPPORTED"
        res["why"] = str(e)[:100]
        return res
    except Exception as e:
        res["status"] = "ERROR"
        res["why"] = ("%s: %s" % (type(e).__name__, e))[:120]
        return res
    src = os.path.join(outdir, "%s.cpp" % r["va"])
    open(src, "w").write(text)
    flags = (r.get("flags") or head["flags"]) + " /Z7"          # a corpus row may carry its own flags (Spore)
    obj, log = w8_score.compile_one((src, flags, "l2c_%s_%s" % (head["corpus"], r["va"])))
    if not obj:
        res["status"] = "CL-ERROR"
        res["why"] = next((l.strip() for l in log.splitlines() if " error " in l), log.strip()[-100:])[:140]
        return res
    img = corpusmod.Corpus(path).image()
    import w8_diff
    w8_diff.SIZE_HINT[int(r["va"], 16)] = r["size"]
    res.update(lbench.score(obj, r, img))
    return res


def lift_main(argv):
    """`il2c_lift.py lift BINARY VA --size N`: lift one function of any x86 PE to C++ (no corpus needed)."""
    import argparse, importlib
    ap = argparse.ArgumentParser(prog="il2c_lift.py lift", description="lift one function of an x86 PE "
                                 "(32-bit MSVC 7.1 / 8 / 9 output) to C++ that cl should compile back to its bytes")
    ap.add_argument("binary", help="the PE (exe or dll)")
    ap.add_argument("va", help="the function's address, hex")
    ap.add_argument("--size", required=True, type=lambda x: int(x, 0), help="the function's size in bytes")
    ap.add_argument("--c2", help="the c2 build the binary came from: 13.10.3052 / 13.10.3077 (VS2003), "
                    "14.00 (VS2005), 15.00 (VS2008); sets the IL float types (or set C2_BUILD)")
    ap.add_argument("--partial", action="store_true", help="emit what lifts, with a comment at each unsupported "
                    "construct (a structural draft of a big function)")
    ap.add_argument("--outline", action="store_true", help="one line per basic block instead of C++")
    ap.add_argument("--runs", action="store_true", help="C++ that behaves as the function does, for any function that "
                    "lifts: the source's shape, or else the general form (gotos, the frame as one array)")
    ap.add_argument("--form", choices=("source", "general"), help="with --runs: that form alone")
    a = ap.parse_args(argv)
    if a.c2:
        os.environ["C2_BUILD"] = a.c2
        importlib.reload(lift2il)
    from w8_emit import Image
    img, va = Image(a.binary), int(a.va, 16)
    if a.outline:
        print(outline(img, va, a.size))
        return 0
    try:
        if a.runs or a.form:
            sys.stdout.write(with_form(*runnable(img, va, a.size, form=a.form)))
            return 0
        text, _ = unit(img, va, a.size, None, partial=a.partial)
    except (lift2il.Unsupported, Unsupported) as ex:
        sys.exit("not lifted: %s (--partial drafts around it)" % ex)
    sys.stdout.write(text)
    return 0


def main(argv):
    if argv and argv[0] == "lift":
        return lift_main(argv[1:])
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=("unit", "run", "check", "outline"))
    ap.add_argument("corpus")
    ap.add_argument("va", nargs="?")
    ap.add_argument("--sample", type=int, default=100)
    ap.add_argument("--max-size", type=int, default=256)
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--json")
    ap.add_argument("--partial", action="store_true", help="unit: emit what lifts, with a comment at each "
                    "unsupported construct (a structural draft of a big function); never scored as a match")
    ap.add_argument("--form", choices=("source", "general"), help="run: that form alone")
    ap.add_argument("--od", action="store_true", help="unit: the /Od shape (il2c_od.py: temporaries folded into "
                    "expressions, one frame struct); the default when the corpus row's flags contain /Od")
    a = ap.parse_args(argv)
    from w8_emit import Image
    import corpus as corpusmod
    f = open(a.corpus)
    head = json.loads(f.readline())
    rows = [json.loads(l) for l in f]
    if a.cmd == "outline":
        f = open(a.corpus)
        head = json.loads(f.readline())
        r = next(json.loads(l) for l in f if json.loads(l)["va"] == a.va)
        print(outline(Image(head["image"]), int(a.va, 16), r["size"], corpusmod.unpack(r["mask"])))
        return 0
    if a.cmd == "run":
        import importlib
        va = a.va.lower().replace("0x", "").zfill(8)
        r = next(x for x in rows if x["va"] == va)
        os.environ["C2_BUILD"] = r.get("c2") or head["c2"]
        importlib.reload(lift2il)
        try:
            text = with_form(*runnable(Image(head["image"]), int(va, 16), r["size"], corpusmod.unpack(r["mask"]),
                                       r.get("flags") or head.get("flags"), form=a.form))
        except Exception as ex:                            # (Unsupported, or a piece of another function: ehlift.PartOf)
            if not isinstance(ex, (lift2il.Unsupported, Unsupported)) and not hasattr(ex, "parent"):
                raise
            sys.exit("no C++: %s" % ex)
        sys.stdout.write(text)
        return 0
    if a.cmd == "unit":
        va = a.va.lower().replace("0x", "").zfill(8)
        r = next(x for x in rows if x["va"] == va)
        fl = r.get("flags") or head.get("flags") or ""
        text, _ = unit(Image(head["image"]), int(r["va"], 16), r["size"], corpusmod.unpack(r["mask"]),
                       flags=fl if "/Od" in fl.split() else None, partial=a.partial or None,
                       od=True if a.od else None)
        sys.stdout.write(text)
        return 0
    from concurrent.futures import ProcessPoolExecutor
    pool = [r for r in rows if r.get("status") == "matched" and r["size"] <= a.max_size]
    step = max(1, len(pool) // a.sample)
    pick = pool[::step][:a.sample]
    outdir = os.path.join(os.path.dirname(HERE), "work", "scratch", "l2c_%s" % head["corpus"])
    os.makedirs(outdir, exist_ok=True)
    res = [None] * len(pick)
    for build in sorted({r.get("c2") or head["c2"] for r in pick}):   # one pool per compiler build (_check_one)
        idx = [n for n, r in enumerate(pick) if (r.get("c2") or head["c2"]) == build]
        with ProcessPoolExecutor(a.jobs) as ex:
            for n, x in zip(idx, ex.map(_check_one, [(a.corpus, head, pick[n], outdir) for n in idx])):
                res[n] = x
    st = collections.Counter(r["status"] for r in res)
    print("%d functions: %s" % (len(res), dict(st)))
    why = collections.Counter(r.get("why", "")[:60] for r in res if r["status"] in ("UNSUPPORTED", "CL-ERROR", "ERROR"))
    for w, n in why.most_common(14):
        print("  %3d  %s" % (n, w))
    d = [r for r in res if r["status"] == "DIFF"]
    if d:
        print("DIFF: median ins %.0f%%, classes %s" % (sorted(r["ins"] for r in d)[len(d) // 2],
                                                      dict(collections.Counter(r.get("cls") for r in d))))
    if a.json:
        with open(a.json, "w") as fh:
            for r in res:
                fh.write(json.dumps(r) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
