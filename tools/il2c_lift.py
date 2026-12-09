"""il2c_lift: C++ from LIFTED IL (lift2il.py), with no source to read a signature or names from (T31, milestone 2).

usage: il2c_lift.py unit CORPUS.jsonl VA       print the C++ unit for one function (lift2il -> il2c's emitter)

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
import collections, json, os, re, struct, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import il2c
import lift2il
import degoto
from il2c import CTYPE, Unsupported, strip_reg


class LiftEmitter(il2c.Emitter):
    def __init__(self, il, params, ret, glob, calls):
        super().__init__(il, params, ret, False)
        self.gl = glob                       # set of global VAs referenced
        self.fnaddr = set()                  # function addresses used as values (`&FUN_<va>`)
        self.calls = calls                   # callee va -> {"arities": set, "this": bool, "ret": bool}
        self.needs_string = False            # a memcpy: <string.h>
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

    def var(self, n, ty):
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
        nm = self.name_of(n)
        if nm == "self":
            return "(%s)(self)" % CTYPE.get(ty, "int")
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
        return super().var(n, ty)

    def lvalue(self, tok):
        t = strip_reg(tok)
        m = re.match(r"^([^:\[]+):([0-9a-f]+)$", t)
        mt = re.match(r"^\?gt_([0-9a-f]+)@@3HA:([0-9a-f]+)$", t)
        if mt:
            self.tls.add(int(mt.group(1), 16))
            return "*(%s*)&tls_%x" % (CTYPE.get(mt.group(2), "int"), int(mt.group(1), 16))
        if m:
            va = self._gva(m.group(1))
            if va is not None:
                self.gl.add(va)
                return "*(%s*)g_%08x" % (CTYPE.get(m.group(2), "int"), va)
            if m.group(1) == "_this":                   # `ecx = ecx->next`: this is a cursor (a plain int parameter)
                self.self_assigned = True
                return "self"
        return super().lvalue(tok)

    def rvalue(self, tok, line, want=None):
        t = strip_reg(tok)
        if line["notes"].get("s0") == "&" and re.match(r"^_[al]\d+:", t):
            n = t.rsplit(":", 1)[0]
            nm = self.name_of(n)
            if n.startswith("_l"):
                self.decl.setdefault(nm, "int")
            return "(%s)&%s" % (CTYPE.get(want, "int"), nm)          # a frame slot's address (lift2il's lea)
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
        r = self._stmt0(L)
        if L["op"] == "OPCALL" and L["notes"].get("nested") == "1":   # a call nested in the next one's arguments
            if isinstance(r, str) and r.endswith(";"):
                return r + "/*nested*/"
            if isinstance(r, tuple) and r[0] == "stmt" and isinstance(r[1], str) and r[1].endswith(";"):
                return (r[0], r[1] + "/*nested*/") + tuple(r[2:])
        return r

    def stmt1(self, L):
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
            if not re.match(r"^[A-Za-z_]\w*(\.[A-Za-z_]\w*)?$", nm):
                raise Unsupported("inline asm on %s" % nm)
            return ("stmt", "__asm { %s word ptr [%s] }" % (L["notes"]["asm"], nm))
        if L["op"] == "OPEHSTATE":
            return ("stmt", "__EH(%s);" % L["srcs"][0].split(":")[0])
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
            op = {"e": "==", "ne": "!=", "l": "<", "le": "<=", "g": ">", "ge": ">=", "b": "<", "be": "<=", "a": ">",
                  "ae": ">="}[cc]
            return ("stmt", "%s = (int)(((%s)(%s) %s (%s)(%s)) ? (int)(%s) : (int)(%s));" % (
                self.lvalue(L["dsts"][0]), ty, a, op, ty, b, x, y))
        if L["op"] == "OPUNSUP":                 # partial mode: what lift2il could not lift, as a comment
            return ("stmt", "/* lift2il: unsupported %s at %x */" % (L["notes"].get("why", "?").replace("*/", "* /"),
                                                                   int(L["text"].split()[1], 16)))
        if L["op"] == "OPARG" and L["dsts"] and L["srcs"]:
            self.argty[strip_reg(L["dsts"][0]).rsplit(":", 1)[0]] = self.ty(strip_reg(L["srcs"][0])) or "1004"
        if L["op"] == "OPSWITCH":
            idx = self.rvalue(L["srcs"][0], L, "2004")
            cases = [c.split(":") for c in L["notes"]["sw"].split(",")]
            byt = collections.defaultdict(list)
            for v, lab in cases:
                byt[lab].append(int(v))
            lines = ["switch (%s) {" % idx]
            for lab, vs in byt.items():
                lines.append("".join("case %d: " % v for v in sorted(vs)) + "goto %s;" % lab)
            lines.append("default: goto %s;" % L["notes"]["def"])
            lines.append("}")
            return ("switch", " ".join(lines), sorted(set(byt) | {L["notes"]["def"]}))
        return super().stmt(L)

    def body(self):
        """il2c's body(), with a switch: the statement, then one unreachable `goto` per case label, so il2c's
        structuring counts those labels as referenced (it reads references only from branches and gotos)."""
        orig = self.stmt
        pending = []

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

    def arg_ctype(self, tok):
        t = self.ty(strip_reg(tok)) or "1004"
        if t in ("args",):
            return "unsigned int"
        base = strip_reg(tok).rsplit(":", 1)[0]
        if base in self.args:                       # an OPARG temporary: the type of what it carries
            t = self.argty.get(base, t)
        return {"5004": "float", "4004": "float", "e004": "float", "5008": "double", "4008": "double",
                "e008": "double", "1008": "__int64"}.get(t, "unsigned int")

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
        argv, tys = self.bn_collapse(L, list(argv), list(tys))
        for key, n in sorted(L["notes"].items(), key=lambda kv: -int(kv[0][2:]) if re.match(r"^bi\d+$", kv[0]) else 0):
            mb = re.match(r"^bi(\d+)$", key)
            if mb and int(mb.group(1)) + len(n) <= len(argv):
                q, k_ = int(mb.group(1)), len(n)
                if self.lang_c:
                    raise Unsupported("a by-value object built in place in a C unit")
                st = "il2c_bi_%s" % n
                if not any(("struct %s " % st) in x for x in self.prelude):
                    mt = ["float" if c_ == "f" else "int" for c_ in n]
                    self.prelude.append("struct %s { %s __forceinline %s(%s) { %s } %s(const %s&); };\n" % (
                        st, " ".join("%s m%d;" % (t_, j) for j, t_ in enumerate(mt)), st,
                        ", ".join("%s p%d" % (t_, j) for j, t_ in enumerate(mt)),
                        " ".join("m%d = p%d;" % (j, j) for j in range(k_)), st, st))
                vals = ["(%s)(%s)" % ("float" if c_ == "f" else "int", a_) for c_, a_ in zip(n, argv[q:q + k_])]
                argv[q:q + k_] = ["%s(%s)" % (st, ", ".join(vals))]
                tys[q:q + k_] = [st]
        return argv, tys

    def indirect_conv(self, L, d, srcs, tgt):
        """A call through a pointer that is no virtual call, with the callee's convention from the bytes: the callee
        pops its stack arguments (`stdcall=1`: `p->vt->f(p, x)` of a COM-style interface, Spore 011fd6f0) through a
        `__stdcall` pointer; `this` in ecx (`mov edx, [esi]; mov ecx, ebx; call edx`, a delegate / a member
        pointer: Spore 00dddb10, 00545220) through a pointer to member of a one-member class (single inheritance:
        4 bytes, the same call). A register target must have been loaded from memory (the pointer's own slot)."""
        th, sc = L["notes"].get("thiscall") == "1", L["notes"].get("stdcall") == "1"
        if not th and not sc:
            return None
        if tgt.startswith("["):
            loc = self.mem(strip_reg(srcs[0]))
        elif tgt in self.loads:
            loc = self.mem(self.loads[tgt])
        else:
            return None
        rty = self.ctype_of(d[0]) if d else "void"
        if th:
            if len(srcs) < 2:
                return None
            argv = [self.rvalue(a, L) for a in srcs[1:]]
            tys = [self.arg_ctype(a) for a in srcs[2:]]
            n = len(self.prelude)
            self.prelude.append("struct il2c_gm%d { %s m(%s); };\ntypedef %s (il2c_gm%d::*il2c_gp%d)(%s);\n" % (
                n, rty, ", ".join(tys), rty, n, n, ", ".join(tys)))
            e = "(((il2c_gm%d*)(%s))->*(*(il2c_gp%d*)&(%s)))(%s)" % (n, argv[0], n, loc, ", ".join(
                "(%s)(%s)" % (t, a) for t, a in zip(tys, argv[1:])))
        else:
            argv = [self.rvalue(a, L) for a in srcs[1:]]
            tys = [self.arg_ctype(a) for a in srcs[1:]]
            e = "((%s (__stdcall*)(%s))(%s))(%s)" % (rty, ", ".join(tys) or "void", loc, ", ".join(
                "(%s)(%s)" % (t, a) for t, a in zip(tys, argv)))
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

    def call(self, L):
        d = [t for t in L["dsts"] if not re.match(r"^pas\d+", t)]
        srcs = [t for t in L["srcs"] if not re.match(r"^pas\d+", t)]
        tgt = strip_reg(srcs[0]).rsplit(":", 1)[0]
        mmem = re.match(r"^\[(t\d+|_this):1004(?:\+(\d+))?\]$", tgt)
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
                    return self.vc_inline(r, srcs)
        g = self._gva(tgt)
        if g is not None and L["notes"].get("thiscall") == "1":
            # `mov ecx, X; call [g]`: a __thiscall through a global pointer. C++ has no __thiscall function pointer;
            # a pointer to member of a single-inheritance class is 4 bytes and calls the same way.
            if self.lang_c:
                raise Unsupported("thiscall through a global pointer in a C unit")
            self.gl.add(g)
            argv = [self.rvalue(a, L) for a in srcs[1:]]
            tys = [self.arg_ctype(a) for a in srcs[2:]]
            rty = self.ctype_of(d[0]) if d else "void"
            n = len(self.prelude)
            self.prelude.append("struct il2c_gm%d { %s m(%s); };\ntypedef %s (il2c_gm%d::*il2c_gp%d)(%s);\n" % (
                n, rty, ", ".join(tys), rty, n, n, ", ".join(tys)))
            e = "(((il2c_gm%d*)(%s))->*(*(il2c_gp%d*)g_%08x))(%s)" % (n, argv[0], n, g, ", ".join(
                "(%s)(%s)" % (t, a) for t, a in zip(tys, argv[1:])))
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
            argv = [self.rvalue(a, L) for a in srcs[1:]]
            tys = [self.arg_ctype(a) for a in srcs[1:]]
            rty = self.ctype_of(d[0]) if d else "void"
            e = "((%s (__stdcall*)(%s))(*(int*)g_%08x))(%s)" % (rty, ", ".join(tys), g, ", ".join(
                "(%s)(%s)" % (t, a) for t, a in zip(tys, argv)))
            return ("%s = (%s)%s;" % (self.lvalue(d[0]), rty, e)) if d else e + ";"
        if g is not None:                    # `call [g]`: through a global function pointer (an import, a hook)
            self.gl.add(g)
            argv = [self.rvalue(a, L) for a in srcs[1:]]
            rty = self.ctype_of(d[0]) if d else "void"
            e = "((%s (__cdecl*)(...))(*(int*)g_%08x))(%s)" % (rty, g, ", ".join(argv))
            return ("%s = (%s)%s;" % (self.lvalue(d[0]), rty, e)) if d else e + ";"
        ms = re.match(r"^\?__lift_(Sse\w+|X87RoundToInt64)@@YAXXZ$", tgt)
        if ms:                                   # Spore's vetted inline-asm helpers (sse_helpers.h)
            self.sse_helpers = True
            argv = ", ".join("(float)(%s)" % self.rvalue(a, L) for a in srcs[1:])
            e = "%s(%s)" % (ms.group(1), argv)
            return ("%s = (%s)%s;" % (self.lvalue(d[0]), self.ctype_of(d[0]), e)) if d else e + ";"
        if tgt == "?__lift_strlen@@YAXXZ":       # lift2il's inlined strlen loop: the strlen intrinsic
            self.needs_string = True
            return "%s = (int)strlen((const char*)(%s));" % (self.lvalue(d[0]), self.rvalue(srcs[1], L))
        if tgt == "?__lift_wcscmp@@YAXXZ":       # lift2il's inlined wcscmp loop (/Oi): the wcscmp intrinsic
            self.needs_string = True
            self.intrin_pragma = getattr(self, "intrin_pragma", set()) | {"wcscmp"}   # also without /Oi
            return "%s = (int)wcscmp((const wchar_t*)(%s), (const wchar_t*)(%s));" % (
                self.lvalue(d[0]), self.rvalue(srcs[1], L), self.rvalue(srcs[2], L))
        if tgt == "?__lift_memcpy@@YAXXZ":       # lift2il's block copy (rep movsd): the memcpy intrinsic
            argv = [self.rvalue(a, L) for a in srcs[1:]]
            self.needs_string = True
            return "memcpy((void*)(%s), (const void*)(%s), (unsigned int)(%s));" % tuple(argv)
        mr = re.match(r"^\?__lift_rot([lr])@@YAXXZ$", tgt)
        if mr:                                   # lift2il's rol / ror by a constant: the rotate intrinsics
            fn = "_rot" + mr.group(1)
            self.intrin.add(fn)
            x, n = [self.rvalue(a, L) for a in srcs[1:3]]
            e = "%s((unsigned int)(%s), (int)(%s))" % (fn, x, n)
            return ("%s = (%s)%s;" % (self.lvalue(d[0]), self.ctype_of(d[0]), e)) if d else e + ";"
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
        for key, n in L["notes"].items():        # lift2il's by-value struct: its address, passed as `*(S12*)addr`
            mb = re.match(r"^bv(\d+)$", key)
            if mb and int(mb.group(1)) < len(argv):
                q, n = int(mb.group(1)), int(n)
                st = "il2c_bv%d" % n
                if not any(("struct %s " % st) in x for x in self.prelude):
                    self.prelude.append("struct %s { int d[%d]; };\n" % (st, n // 4))
                tys[q] = st
                argv[q] = "*(%s*)(%s)" % (st, argv[q])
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
            if self.lang_c:
                raise Unsupported("thiscall in a C unit")
            this, rest = argv[0], argv[1:]
            c["this_sigs"].add(tuple(tys[1:]))
            e = "((C_%08x*)(%s))->FUN_%08x(%s)" % (va, this, va, ", ".join(
                "(%s)(%s)" % (t, a) for t, a in zip(tys[1:], rest)))
        else:
            if L["notes"].get("stdcall") == "1":
                c["std"] = True
            c["sigs"].add(tuple(tys))
            e = "FUN_%08x(%s)" % (va, ", ".join("(%s)(%s)" % (t, a) for t, a in zip(tys, argv)))
            if va == getattr(self, "self_va", None) and len(argv) != len(self.params):
                # a recursive call with another argument count than the definition reads: through a cast (cl
                # still calls it directly)
                e = "((%s (__cdecl*)(%s))&FUN_%08x)(%s)" % (CTYPE.get(self.ty(d[0]), "int") if d else "void",
                                                          ", ".join(tys), va, ", ".join(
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
    n = 0
    while n < len(out):
        m = re.match(r"^I ([0-9a-f]+) sub \S+ \S+ \| (t\d+):1004 <- (t\d+|_[a-z]\w*|_this):1004 (-?\d+):1004\s*$", out[n])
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
            nx = re.match(r"^I \S+ sub \S+ \S+ \| (t\d+):1004 <- %s:1004 (-?\d+):1004\s*$" % cur, out[j + 3]) \
                if j + 3 < len(out) else None
            if not nx or refs["L" + lab.split()[1]]:
                end = (j + 2, "L" + lab.split()[1])
                break
            chain.append(j + 2)
            uses[cur] += 1                              # read by the next sub
            cur, cum, q = nx.group(1), cum + int(nx.group(2)), j + 3
        if end is None or len(cases) < 2 or x in uses or not _sub_chain_dead(lf, [out[k] for k in chain]):
            n += 1
            continue
        a0 = m.group(1)
        sw = "I %s OPSWITCH 0 0 | <- %s:1004 ; sw=%s def=%s" % (
            a0, x, ",".join("%d:%s" % (v, t) for v, t in cases), end[1])
        new = [out[k] for k in keep] + [sw]
        lo, hi = n, end[0]
        out[lo:hi] = new
        n = lo + len(new)
    return out


def _sub_chain_dead(lf, lines):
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
        if not uses <= ({subs[n + 1]} if n + 1 < len(subs) else set()):
            return False
    return True


def nest_calls(body):
    """lift2il's `nested=1` calls (a cleanup that pops only the call's own arguments while an outer call's pushes wait
    above them): `t = f(..);` right before the call that passes t once, and t read nowhere else, is `g(f(..), x)`, so
    cl pushes x before calling f as retail does (Spore 010527f0). The marker goes in any case."""
    lines = body.split("\n")
    for n, l in enumerate(lines):
        if l is None:
            continue
        m = re.match(r"^(\s*)(t\d+) = \((?:unsigned )?int\)(.*);/\*nested\*/$", l)
        if not m:
            lines[n] = l.replace("/*nested*/", "")
            continue
        t, e = m.group(2), m.group(3)

        def uses_of(v):
            return [q for q, l2 in enumerate(lines) if l2 is not None and re.search(r"\b%s\b" % v, l2) and
                    not re.match(r"^\s*(?:int|unsigned int) %s;$" % v, l2)]
        nx, pure = n + 1, []                        # the outer callee's own load may come between (`mov ecx,
        while nx < len(lines) and lines[nx] is not None:   # [esi+4]` after the inner call): it goes into the
            mp = re.match(r"^\s*(t\d+) = (\(int\)\(\*\(int\*\)\(\(char\*\)\((?:t\d+|\(int\)\(self\))\)"
                          r"(?: \+ \d+)?\)\));$", lines[nx])   # call too
            if not mp:
                break
            pure.append((nx, mp.group(1), mp.group(2)))
            nx += 1
        ok = nx < len(lines) and uses_of(t) == [n, nx] and len(re.findall(r"\b%s\b" % t, lines[nx])) == 1 and \
            re.search(r"\((?:unsigned )?int\)\(%s\)" % t, lines[nx]) and \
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
            lines[nx] = re.sub(r"\b%s\b" % t, lambda _m: "(int)" + e, lines[nx])
            lines[n] = None
        else:
            lines[n] = l.replace("/*nested*/", "")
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
        if any(re.search(r"\b%s:" % tb, x) for x in out[n + 1:] if x.startswith("I ")):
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
    new = []
    for t in regs:
        d = re.search(r"(?m)^    ([\w ]+\*?) %s;\n" % t, body)
        if not d:
            return None
        new.append("%s %s" % (d.group(1).strip(), t))
        body = body[:d.start()] + body[d.end():]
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
            continue                              # a hole: not one object the lift sees whole
        lf.aggregates.add((-N, N - lo + 4))
    return body


def fold_aggregates(body, lf):
    """lift2il's aggregates (a block copy's frame source / destination of a known size): the slots inside become
    elements of one array declared at the lowest one (`int v_l36[9]`; `v_l32` -> `*(float*)&v_l36[1]`)."""
    for off, n in sorted(getattr(lf, "aggregates", ())):
        N = -off
        if n % 4 or n > N:
            continue
        base = "v_l%d" % N
        decl = dict((m.group(2), m.group(1)) for m in re.finditer(r"(?m)^    ([\w ]+?\*?) (v_l\d+);$", body))
        if base not in decl:
            continue
        inner = [M for M in range(N, N - n, -4) if "v_l%d" % M in decl]
        lines = body.split("\n")
        out = []
        for l in lines:
            m = re.match(r"^    [\w ]+?\*? (v_l\d+);$", l)
            if m and m.group(1) in ["v_l%d" % M for M in inner]:
                if m.group(1) == base:
                    out.append("    int %s[%d];" % (base, n // 4))
                continue
            for M in inner:
                v, k, ty = "v_l%d" % M, (N - M) // 4, decl["v_l%d" % M]
                el = "%s[%d]" % (base, k)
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
    for m in re.finditer(r"(?m)^    int (v_l(\d+));$", body):
        name, n = m.group(1), int(m.group(2))
        uses = re.findall(r"(&?)\b%s\b" % name, body)
        if len(uses) < 2 or any(u != "&" for u in uses[1:]):
            continue
        above = [o for o in offs if o > -n] + [top]
        size = min(above) + n
        if size > 4 and size % 4 == 0:
            body = body.replace("    int %s;" % name, "    int %s[%d];" % (name, size // 4), 1)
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
    DCL = re.compile(r"^\s+[\w ]+\*? (t\d+);$")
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
            if mk and mk.group(2) != "int" and once(mk.group(1)):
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


DECL = re.compile(r"^    (?:unsigned |signed )?(?:int|char|short|float|double|bool|__int64)\*? (t\d+|v_l\d+);$")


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
    lines = body.split("\n")
    assert lines[0] == "{" and lines[-1] == "}", body[:40]
    lines = lines[1:-1]
    decls = [l for l in lines if DECL.match(l)]
    stmts = eh_tidy([l for l in lines if not DECL.match(l)])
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
    if marks == list(range(n)):
        mode = "ctor"
    elif obj == "this" and marks == list(range(n - 1, -2, -1)):
        mode = "dtor"
    else:
        raise Unsupported("EH: state sequence %s" % marks)
    if obj == "glob" and mode != "ctor":
        raise Unsupported("EH: a global's destructor")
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
    poly = False
    if mode == "ctor":

        build = {s: segs[s] for s in range(n)}
        bodyseg, tear = segs[n], {}
    else:
        pre = [l for l in segs[0] if l.strip()]
        VP = re.compile(r"^\s+\*\(int\*\)\(\(char\*\)\(%s\)\) = \(int\)\(\(int\)g_[0-9a-f]{8}\);$"
                        % re.escape(base_e))
        if len(pre) == 1 and VP.match(pre[0]) and adds[0] == 0:
            poly = True                      # cl's own vptr store at a polymorphic class's destructor entry
            segs[0] = []
        elif pre:
            raise Unsupported("EH: code before a destructor's first state")
        bodyseg = segs[1]
        last = segs[-1]
        while last and re.match(r"^    return[^;]*;$", last[-1]):
            last.pop()                       # a destructor returns nothing (eax at its ret is left over)
        segs = [[re.sub(r"^(\s+)return [^;]*;$", r"\1return;", l) for l in sg] for sg in segs]
        bodyseg = segs[1]
        tear = {n - 1 - j: segs[2 + j] for j in range(n)}
        build = {}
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
                    name, ", ".join(["char* self"] + typed), "\n".join("    " + d for d in ds),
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
            parts.append("~%s();" % name)
        if poly and s == 0:                  # the vptr is the first 4 bytes
            if nxt - add < 4:
                raise Unsupported("EH: a polymorphic base with no room")
            parts[0] = "char pad[%d];" % (nxt - add - 4) if nxt - add > 4 else ""
            parts.insert(0, "virtual void v0();")
        sub.append("struct %s { %s };" % (name, " ".join(parts)))
    owned = set()
    for sgs in list(build.values()) + list(tear.values()):
        owned |= temps_in(sgs) if any(l.strip() for l in sgs) else set()
    bdecls = [d for d in decls if DECL.match(d).group(1) not in owned or used[DECL.match(d).group(1)] > 1]
    blines = [re.sub(r"^(\s+)return [^;]*;$", r"\1return;", l) for l in bodyseg]
    members = (["char p0[%d];" % adds[0]] if adds[0] else []) + ["S%d_%08x m%d;" % (s, va, s) for s in range(n)]
    bases = ""
    if poly:
        members = ["virtual void w0();"] + members[1:]
        bases = " : public S0_%08x" % va
        inits = [("S0_%08x" % va) + x[2:] if x.startswith("m0(") else x for x in inits]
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
        if params:
            raise Unsupported("EH: a destructor with parameters")
        cdecl = "struct %s%s { %s ~%s(); };" % (cls, bases, " ".join(members), cls)
        fn = "%s::~%s()\n{\n%s\n}" % (cls, cls, inner)
    return "\n".join(head(em) + sub + [cdecl]) + "\n\n" + fn + "\n"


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
    new_lines = ["    return %s;" % e] if kind == "ret" else ["    %s;" % e] if kind == "stmt" else \
        ["    %s = %s;" % (res, e)]
    tail = [l for l in txt[m.end():].split("\n") if l.strip()]
    out = stmts[:k0 - 1] + new_lines + tail + stmts[k1 + 1:]
    sig = _eh_sig(lf, va, typed)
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


def _params_for_copies(stmts, decls):
    """`t = aN;` with aN never read again: t is the parameter (the source's loop advances the parameter; a
    separate variable gets its own home where EH keeps values in memory)."""
    text = "\n".join(stmts)
    for m in list(re.finditer(r"(?m)^\s+(t\d+) = \(int\)\(\(int\)\((a\d+)\)\);$", text)):
        t, a = m.group(1), m.group(2)
        if len(re.findall(r"\b%s\b" % a, text)) != 1 or re.search(r"\b%s\b" % a, "\n".join(decls)):
            continue
        stmts = [x for x in stmts if x.strip() != m.group(0).strip()]
        stmts = [re.sub(r"\b%s\b" % t, a, x) for x in stmts]
        decls = [d for d in decls if not re.search(r" %s;$" % t, d)]
        text = "\n".join(stmts)
    return stmts, decls


def _eh_sig(lf, va, typed):
    """A plain function's signature in an EH unit: C++ linkage (an extern "C" function is nothrow under /EHsc)."""
    ret = "float" if lf.float_ret else "__int64" if getattr(lf, "i64_ret", False) else \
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


def rdata_floats(text, img):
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
        if not ro(va):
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

def unit(img, va, size, mask=None, flags=None, partial=None, od=None):
    """(C++ text, lifter): _unit, then function addresses used as values resolved (`&FUN_<va>`, declared when no call
    declares it; a callee known only as a stand-in member keeps the data form g_<va>)."""
    global _LAST_EM
    _LAST_EM = None
    try:
        text, lf = _unit(img, va, size, mask, flags, partial, od)
    except Exception as ex:                  # (lift2il's Unsupported and il2c's are two classes)
        if type(ex).__name__ != "Unsupported" or partial or os.environ.get("L2C_ASMBLOCK", "1") != "1" or \
                not re.match(r"^(instruction|x87) ", str(ex)):
            raise
        # an instruction the lift does not model, in an /Od unit: the function may be one inline-asm block
        # (asmlift: register-only code cl never writes at /Od), its body written back as that block
        import asmlift
        try:
            return asmlift.asm_unit(img, va, size, mask, flags)
        except Exception as ex2:
            if type(ex2).__name__ != "Unsupported":
                raise
            raise ex

    if getattr(_LAST_EM, "slotbits_used", False) and os.environ.get("L2C_SLOTBITS", "1") == "1":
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
        text = rdata_floats(text, img)
    if ret_void_self(text, va):
        text = re.sub(r"(?m)^(\s*)t\d+ = \(int\)(FUN_%08x\()" % va, r"\1\2", text)
    if not partial and getattr(lf, "eh", None) and re.search(r"\b\w*_u_esp\b", text):
        # esp's own value as data (`push ecx; mov eax, esp; mov [esp+N], esp`: an object built in the argument
        # area whose address an EH state keeps)
        raise Unsupported("esp's value stored (an object built in the argument area, kept for EH)")
    if not partial and re.search(r"\b__EH(?:\(|RESUME\b)", text):
        # a state marker the EH writer did not turn into a try / an object's scope (a state changed inside a branch)
        raise Unsupported("EH: a state change the writer does not place (set inside a branch)")
    if not partial:
        occ_ = collections.Counter(re.findall(r"\bt\d+\b", text))
        set_ = set(re.findall(r"(?m)^\s*(t\d+) = ", text)) | set(re.findall(r"&\(?(t\d+)\b", text))
        dec_ = re.findall(r"(?m)^    [\w ]+\*? (t\d+);$", text)
        ndec_ = collections.Counter(dec_)
        undef = [t for t in dec_ if occ_[t] > ndec_[t] and t not in set_ and t in getattr(lf, "entry_webs", ())]
        regs_ = getattr(lf, "entry_web_regs", {})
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
                r = c.get("fret") or ("int" if c["ret"] else "void")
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
    lf.goto_shapes, lf.goto_variants = [], []
    if os.environ.get("L2C_GOTO") != "1" and degoto.HAS_GOTO.search(text):
        # no goto in the output, ever (lift2il.md "No goto"): the structured rewrites, the first one returned, the
        # others for a caller that compiles them (lbench) to keep the one that matches
        lf.goto_shapes = degoto.shapes(text)
        try:
            lf.goto_variants = degoto.variants(text)
        except degoto.Fail as ex:
            raise Unsupported(str(ex)[:300])
        text = lf.goto_variants[0][1]
    if not od and os.environ.get("L2C_FRAMEPRAGMA", "1") != "0" and len(lf.ins) > 1 and \
            lf.ins[0].mnemonic == "push" and lf.ins[0].op_str == "ebp" and \
            lf.ins[1].mnemonic == "mov" and lf.ins[1].op_str == "ebp, esp":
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
    if not lf.goto_shapes and os.environ.get("L2C_VOIDALT", "1") == "1":
        v = void_alt(text, va)
        if v:
            lf.alt_variants = (getattr(lf, "alt_variants", None) or [("plain", text)]) + [("void", v)]
    if "il2c_ecxfirst" in text and ((not flags) or any(f in ("/Ob1", "/Ob2") for f in flags.split())):
        text = ecx_first_calls(text)                   # (without /Ob the wrapper is a call: 0055de60)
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
    return text, lf


_VSIZE = re.compile(r"\(int\)\(int\)\(\(int\)\(\(int\)\*\(int\*\)\(\(char\*\)(\w+) \+ 4\) - "
                    r"\(int\)\*\(int\*\)\(char\*\)\1\) >> (\d)\)")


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
        pat = re.compile(r"\(\(%s\*\)(?:\(int\))?(\()?(v_l\w+|a\d+)(?(1)\))\)->s%d\(\)" % (re.escape(cls), slot))
        if not pat.search(text):
            continue
        w = cls.replace("il2c_vc", "il2c_w")
        text = pat.sub(lambda m: "((%s*)&%s)->c()" % (w, m.group(2)), text)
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
    lf = lift2il.Lifter(img, va, size, mask, partial=partial)
    if od is None:
        od = (bool(flags) and "/Od" in flags.split()) or os.environ.get("L2C_OD") == "1"
    lf.od_ret = bool(od)
    inl = (not flags) or any(f in ("/Ob1", "/Ob2") for f in flags.split())   # c2 inlines `inline` / forced helpers
    il = lf.run()
    inl_helpers = []
    if not od and not lf.eh and INLINE_DB:
        il, inl_helpers = inline_sites(lf, il, img, flags)
    if not od and os.environ.get("L2C_SUBSWITCH", "1") != "0":
        il = sub_switch(il, lf)
    if not od and os.environ.get("L2C_MEMBASE", "1") != "0":
        il = member_base(il, lf)
    this = any(re.search(r"\b_this:", l) for l in il)
    nargs = max([(o - 4) // 4 + 1 for o in lf.args_read] + [lf.ret_pop // 4])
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
    ret = "float" if lf.float_ret else "__int64" if getattr(lf, "i64_ret", False) else \
        "bool" if (lf.value_rets and lf.byte_rets == lf.value_rets) else "int" if lf.value_ret else "void"
    lang_c = bool(flags) and "/TC" in flags.split()
    this_alias = set()
    if lf.eh:
        if lang_c:
            raise Unsupported("EH frame in a C unit")
        il, this_alias = alias_this(il)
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
    if lf.eh:
        try:
            return eh_unit(lf, em, va, params, typed0, lambda e: heads(e, False, cxx=True)), lf
        except Unsupported as ex:
            if not partial:
                raise
            em = LiftEmitter(il, params, ret, set(), {})   # partial: the plain body, EH shape as comments
            em.img, _LAST_EM = img, em
            em.lang_c, em.this_alias, em.partial = lang_c, this_alias, True
            lf.eh_unsupported = str(ex)
    body = em.body()
    if partial:
        body = re.sub(r"(?m)^(\s*)__EH\((-?\d+)\);$", r"\1/* EH state \2 */", body).replace("__EHRESUME;", "/* catch resumes here */")
        if lf.eh_unsupported:
            body = body.replace("{", "{\n    /* lift2il: EH frame not reproduced: %s */" % lf.eh_unsupported.replace("*/", "* /"), 1)
    body = nest_calls(body)
    if os.environ.get("L2C_DROP_DEAD", "1") == "1":
        body = drop_dead(body)
    if not od and os.environ.get("L2C_ESCAPED", "1") == "1":
        body = escaped_objects(body, lf)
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
        deep = []
        mh = re.search(r"(?m)^    (v_l(\d+)) = \(int\)\(\(int\)\(self\)\);$", body)
        if mh and this and not getattr(em, "self_assigned", False):
            hn = int(mh.group(2))                           # slots below `this`'s home are compiler temporaries
            for mv in re.finditer(r"(?m)^    int (v_l(\d+));$", body):
                if int(mv.group(2)) > hn:
                    deep.append("t%d" % (5000 + int(mv.group(2))))
                    body = re.sub(r"\b%s\b" % mv.group(1), deep[-1], body)
        body = drop_unused_decls(il2c_od.od_loops(il2c_od.od_goto_else(il2c_od.od_short_circuit(il2c_od.od_return_merge(il2c_od.od_switch((il2c_od.od_inline_calls if inl else (lambda b: b))(il2c_od.od_clean(il2c_od.od_struct_copies(il2c_od.od_fold(body, deep))))))))))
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
        def frame(body):
            fr_text = None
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
        plist = ["%s self" % ("int" if getattr(em, "self_assigned", False) else "char*"), "int edx_unused"] + typed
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
    return text, lf


def inline_x87(body):
    """An x87 value the lift held in a float temp (`t2 = (float)(a * b); t1007 = (int)(t2);`) that the code kept
    on the FPU stack: the source had no float variable there, and the temp's store / reload (`fstp; fld`) is
    the rounding cl adds for one (M&B 00432da0; on 13.10 even a `(float)` cast of the value rounds it).
    One use: inlined past plain temp assignments. Two uses (`m = v < m ? m : v`, a max macro: M&B 0048e5d0):
    the expression at both, which cl merges again, when no call, label or loop falls between and its operands
    are not redefined."""
    lines = body.split("\n")
    idx = None
    for x in sorted(set(re.findall(r"(?m)^    (?:float|double) (t\d{1,3});$", body)), key=lambda t: int(t[1:])):
        if idx is None:                              # lines per temporary (rebuilt after an edit)
            idx = collections.defaultdict(list)
            for n_, l_ in enumerate(lines):
                for t_ in set(re.findall(r"\bt\d+\b", l_)):
                    idx[t_].append(n_)
        occ = idx.get(x, [])
        if len(occ) not in (3, 4):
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
        names = set(re.findall(r"\b(t\d+|a\d+|v_l\d+|self)\b", m.group(2)))      # not redefined in between
        if names and any(re.match(r"^\s*(%s) = " % "|".join(names), l) for l in mid):
            continue
        if any(len(re.findall(r"\b%s\b" % x, lines[u])) != 1 or re.match(r"^\s*%s = " % x, lines[u]) for u in us):
            continue                                   # (a second assignment is no use)
        for u in us:
            lines[u] = re.sub(r"\b%s\b" % x, lambda _m: m.group(2), lines[u])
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
            head = re.sub(r"(extern \"C\" )int( __\w+ %s\()" % fn, r"\1bool\2", head)
    return head + body


INTRIN = {
    "_InterlockedExchangeAdd": 'extern "C" long __cdecl _InterlockedExchangeAdd(long volatile*, long);\n'
                               "#pragma intrinsic(_InterlockedExchangeAdd)",
    "_InterlockedExchange": 'extern "C" long __cdecl _InterlockedExchange(long volatile*, long);\n'
                            "#pragma intrinsic(_InterlockedExchange)",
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
    p = os.environ.get("L2C_SSE_HELPERS") or os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "spore-decomp", "match", "include", "sse_helpers.h")
    if not os.path.isfile(p):
        raise Unsupported("an SSE helper (sse_helpers.h not found: L2C_SSE_HELPERS)")
    return open(p).read()


def heads(em, lang_c, cxx=False):
    """The declarations a unit needs: headers, il2c's prelude, the globals, the callees. cxx: callees get C++
    linkage (in an EH unit an extern "C" callee is assumed not to throw, and cl would drop the state stores)."""
    head = (["#include <string.h>"] if em.needs_string else []) + \
        ["#pragma intrinsic(%s)" % f for f in sorted(getattr(em, "intrin_pragma", ()))] + (["#include <math.h>"] if em.needs_math else []) + \
        ["".join(em.prelude)] * bool(em.prelude) + \
        [INTRIN[f] for f in sorted(em.intrin)] + \
        ([sse_helpers_text()] if getattr(em, "sse_helpers", False) else []) + \
        ["extern __declspec(thread) int tls_%x;" % o for o in sorted(em.tls)] + \
        ['extern "C" unsigned char g_%08x[];' % g for g in sorted(em.gl)]
    ext = "" if lang_c or cxx else 'extern "C" '
    for cva, c in sorted(em.calls.items()):
        if cva == getattr(em, "self_va", None) and not c["this_sigs"]:
            continue                             # a recursive call: the definition declares it
        r = c.get("fret") or ("int" if c["ret"] else "void")
        if c["this_sigs"]:
            nr = "__declspec(noreturn) " if c.get("noreturn") else ""
            mem = " ".join("%s%s FUN_%08x(%s);" % (nr, r, cva, ", ".join(sig)) for sig in sorted(c["this_sigs"]))
            head.append("struct C_%08x { %s };" % (cva, mem))
        if (c["sigs"] or not c["this_sigs"]) and cva != getattr(em, "self_va", None):
            sigs = sorted(c["sigs"])
            if len(sigs) > 1 and any(t != "unsigned int" for sg in sigs for t in sg):
                if not getattr(em, "partial", False):
                    raise Unsupported("callee FUN_%08x called with different float signatures" % cva)
                sigs = [()]                          # partial: declared variadic (`...`)
            cc = "__cdecl"
            if c.get("std"):                         # the callee pops: __stdcall, one fixed signature
                if len(sigs) != 1:
                    raise Unsupported("__stdcall callee FUN_%08x with two signatures" % cva)
                cc, plist_c = "__stdcall", ", ".join(sigs[0])
            elif len(sigs) == 1 and any(t != "unsigned int" for t in sigs[0]):
                plist_c = ", ".join(sigs[0])         # fixed: a float argument must not be promoted
            else:
                plist_c = "..." if not lang_c else ""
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
    ap.add_argument("cmd", choices=("unit", "check", "outline"))
    ap.add_argument("corpus")
    ap.add_argument("va", nargs="?")
    ap.add_argument("--sample", type=int, default=100)
    ap.add_argument("--max-size", type=int, default=256)
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--json")
    ap.add_argument("--partial", action="store_true", help="unit: emit what lifts, with a comment at each "
                    "unsupported construct (a structural draft of a big function); never scored as a match")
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
