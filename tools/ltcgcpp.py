#!/usr/bin/env python3
"""C++ sources for tools/ltcg.py --all-internal (link.exe, src/link/*.cpp): roots from MANGLED names.

usage: ltcgcpp.py sigs <bin> <obj>      prototypes of one PDB module's functions (demangled), VA, size, and the
                                        convention the original's entry shows (std / custom: entry regs, ret N)
       ltcgcpp.py globals <bin> <obj>   the data publics the module's code reads or writes (VA, declaration)

ltcg.py's --all-internal plan for C sources (plan_roots/write_wrapper) works from the source text: it binds each
definition by base name and writes `@name@N` exports. In C++ a name is not enough (overloads, methods, templates)
and the exports must be mangled names, so for .cpp sources the plan works from what the compiler emits:

  1. phase A: every C++ source is compiled /GL as it is and linked /OPT:NOREF into a throwaway DLL; its map gives
     the mangled name of every function each source defines (cached per source by the hash of its include closure
     and the flags, work/ltcg/<tag>/names_<module>.json);
  2. each name binds to the original's function of the same mangled name (else marker, else base name, as in C);
     llvm-undname gives its calling convention and parameter types. The original's entry (ltcgstub facts: registers
     loaded at entry, ret N) is compared with that standard convention (__stdcall: nothing in registers, ret = args;
     __thiscall: ecx only; __cdecl: ret 0; __fastcall: ecx/edx);
  3. standard -> exported by its mangled name; custom -> an exported `extern "C"` forwarder
     `c2root_<module>_<k>` built from the demangled signature (`c2r_this->Class::Method(args)` for a method, a
     qualified call so a virtual one is called directly) under #pragma inline_depth(0), so LTCG keeps it out of line
     and picks its registers; constructors, destructors, operators and functions whose types can't be spelled are
     exported instead. A private/protected member gets a forwarder only when its class befriends the wrapper's
     c2root_access<N> (`LTCG_ROOTS;` in the class body); `#define private public` is not used because the access is
     part of the mangled name, so the exports by name would not resolve.

Hand-written stand-in callers (probe_*/stub_*, also as C++ functions) are exported and never scored; a function one
of them calls gets no forwarder (as in C).
"""
import hashlib, json, os, re, subprocess, sys, zlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from image import Image, ROOT

UNDNAME = os.environ.get("LLVM_UNDNAME", "/opt/homebrew/opt/llvm/bin/llvm-undname")
CPP_EXT = (".cpp", ".cxx", ".cc")


def is_cpp(src):
    return src.lower().endswith(CPP_EXT)


_und = {}


def undname(names):
    """{mangled: demangled} (llvm-undname; a name it can't read maps to itself)."""
    todo = [n for n in dict.fromkeys(names) if n not in _und]
    if todo:
        p = subprocess.run([UNDNAME], input="\n".join(todo) + "\n", capture_output=True, text=True)
        blocks = [b for b in p.stdout.split("\n\n") if b.strip()]
        for b in blocks:
            ls = b.split("\n")
            if len(ls) >= 2:
                _und[ls[0].strip()] = ls[1].strip() if not ls[1].startswith("error") else ls[0].strip()
        for n in todo:
            _und.setdefault(n, n)
    return {n: _und[n] for n in names}


def split_top(s):
    out, depth, cur = [], 0, []
    for c in s:
        if c in "(<[":
            depth += 1
        elif c in ")>]":
            depth -= 1
        if c == "," and depth == 0:
            out.append("".join(cur).strip()); cur = []
        else:
            cur.append(c)
    if "".join(cur).strip():
        out.append("".join(cur).strip())
    return out


CONVS = ("__cdecl", "__stdcall", "__thiscall", "__fastcall", "__clrcall")


def parse_sig(dem):
    """A demangled function name -> {conv, ret, scope (class, or None), name, params [type text], variadic,
    access, static, virtual, const, kind: func|ctor|dtor|op|other} or None."""
    m = re.match(r"^(?:(public|private|protected): )?(static |virtual )?(.*?)\b(__cdecl|__stdcall|__thiscall|"
                 r"__fastcall|__clrcall) (.*)$", dem)
    if not m:
        return None
    access, sv, ret, conv, rest = m.groups()
    # rest: Qualified::Name(params)[ const]
    depth, k = 0, len(rest) - 1
    tail = ""
    mm = re.search(r"\)\s*(const)?\s*(volatile)?\s*$", rest)
    if not mm:
        return None
    const = bool(mm.group(1))
    end = mm.start()
    k = end
    depth = 0
    while k >= 0:                                    # the "(" opening the parameter list
        if rest[k] == ")":
            depth += 1
        elif rest[k] == "(":
            depth -= 1
            if depth == 0:
                break
        k -= 1
    qname, plist = rest[:k].strip(), rest[k + 1:end]
    params = split_top(plist)
    variadic = "..." in params
    params = [p for p in params if p != "..."]
    if params == ["void"]:
        params = []
    # split the qualified name at the last top-level "::"
    depth, cut = 0, -1
    for i, c in enumerate(qname):
        if c == "<":
            depth += 1
        elif c == ">":
            depth -= 1
        elif depth == 0 and qname.startswith("::", i):
            cut = i
    scope, name = (qname[:cut], qname[cut + 2:]) if cut >= 0 else (None, qname)
    base_scope = re.sub(r"<.*>$", "", scope.rsplit("::", 1)[-1]) if scope else None
    if name.startswith("operator"):
        kind = "op"
    elif name.startswith("~"):
        kind = "dtor"
    elif scope and re.sub(r"<.*>$", "", name) == base_scope:
        kind = "ctor"
    elif "`" in qname or "'" in qname:
        kind = "other"
    else:
        kind = "func"
    return {"conv": conv, "ret": ret.strip(), "scope": scope, "name": name, "params": params, "variadic": variadic,
            "access": access, "static": sv == "static ", "virtual": sv == "virtual ", "const": const, "kind": kind,
            "member": bool(scope) and access is not None and sv != "static "}


def type_cls(t):
    """p (pointer/reference), i1/i2/i4/i8, f4/f8, v, S (class by value), ? """
    t = t.strip()
    if "*" in t or "&" in t or "(" in t or "[" in t:
        return "p"
    t = re.sub(r"\b(const|volatile)\b", " ", t).strip()
    if re.match(r"^(struct|class|union) ", t):
        return "S"
    if t.startswith("enum "):
        return "i4"
    for k, c in (("__int64", "i8"), ("double", "f8"), ("float", "f4"), ("bool", "i1"), ("char", "i1"),
                 ("short", "i2"), ("wchar_t", "i2"), ("long", "i4"), ("int", "i4"), ("void", "v")):
        if re.search(r"\b%s\b" % k, t):
            return c
    return "?"


def arg_bytes(sig):
    n = 0
    for p in sig["params"]:
        c = type_cls(p)
        if c in ("?", "S"):
            return None
        n += 8 if c in ("i8", "f8") else 4
    return n


def is_standard(sig, conv):
    """Does the original's entry (input registers, ret N) fit sig's declared convention?"""
    if conv is None or sig is None:
        return False
    inputs, pop = conv
    n = arg_bytes(sig)
    if n is None or sig["variadic"] and sig["conv"] != "__cdecl":
        return False
    ret = sig["ret"]
    hidden = 4 if type_cls(ret) == "S" else 0        # a class returned by value: hidden result pointer
    this = 4 if sig["member"] else 0
    c = sig["conv"]
    if c == "__cdecl":
        return not inputs and pop == 0
    if c == "__stdcall":
        return not inputs and pop == n + this + hidden
    if c == "__thiscall":
        return set(inputs) <= {"ecx"} and pop == n + hidden
    if c == "__fastcall":
        regs, stack = [], 0
        for p in sig["params"]:
            k = type_cls(p)
            if len(regs) < 2 and k in ("p", "i1", "i2", "i4"):
                regs.append(("ecx", "edx")[len(regs)])
            else:
                stack += 8 if k in ("i8", "f8") else 4
        return pop == stack and set(inputs) <= set(regs)
    return False


# ---------------------------------------------------------------- phase A: our mangled names
def closure_hash(src, flags):
    import ltcg
    h = hashlib.sha1(flags.encode())
    for p in ltcg.include_closure(src):
        h.update(p.encode()); h.update(open(p, "rb").read())
    return h.hexdigest()


LOCAL = set()      # names of file-local functions (statics, dynamic initializers): never exported


def our_names(srcs, flags, tag, defines=None):
    """{src: [mangled function names it defines]} from a /GL compile + /OPT:NOREF names link (phase A), cached per
    source by include-closure hash."""
    import ltcg
    out = os.path.join(ROOT, "work", "ltcg", tag)
    os.makedirs(out, exist_ok=True)
    res, todo = {}, []
    for s in srcs:
        cache = os.path.join(out, "names_%s.json" % ltcg.module_of(s))
        key = closure_hash(s, flags + repr((defines or {}).get(s)))
        if os.path.exists(cache):
            try:
                j = json.load(open(cache))
                if j.get("key") == key and "local" in j:
                    res[s] = j["names"]
                    LOCAL.update(j["local"])
                    continue
            except ValueError:
                pass
        todo.append((s, cache, key))
    if not todo:
        return res
    objs = []
    for s, _c, _k in todo:
        obj = os.path.join(out, "A_" + ltcg.module_of(s) + ".obj")
        if os.path.exists(obj):
            os.remove(obj)
        dflags = ["/D%s=%s" % kv for kv in (defines or {}).get(s, [])]
        rc, text = ltcg.run("cl", ["/nologo", "/c", "/GL", *flags.split(), *dflags, "/Fo" + obj, os.path.abspath(s)])
        if rc or not os.path.exists(obj):
            sys.exit("COMPILE FAIL %s\n%s" % (s, text[-3000:]))
        objs.append(obj)
    dll, mp = os.path.join(out, "names.dll"), os.path.join(out, "names.map")
    for p in (dll, mp):
        if os.path.exists(p):
            os.remove(p)
    ltcg.run("link", ["/nologo", "/DLL", "/NOENTRY", "/LTCG", "/NODEFAULTLIB", "/OPT:NOREF", "/FORCE:UNRESOLVED",
                      "/FORCE:MULTIPLE", "/SAFESEH:NO", "/MAP:" + mp, "/OUT:" + dll] + objs)
    by_obj = {}
    for n, _va, o in ltcg.read_map(mp):
        if n.startswith(("__", "??_C@", "__imp_")) or n.startswith("_") and not n.startswith(("_c2root",) + tuple("_" + h for h in ltcg.HAND_STUBS)):
            continue
        by_obj.setdefault(o.lower(), []).append(n)
    # file-local (static) functions: the /LTCG map gives them no object ("CIL library: CIL module"); give each to
    # the sources that define a function of its base name
    local = by_obj.get("cil", [])
    for s, cache, key in todo:
        mine = {d["name"] for d in ltcg.parse_defs(s)} | set(ltcg.markers(s))   # (`// @ 0x<va> ??__E...` too)
        names = sorted(set(by_obj.get(("A_" + ltcg.module_of(s) + ".obj").lower(), []) +
                           [n for n in local if ltcg.base_ident(n) in mine or n in mine]))
        loc = [n for n in names if n in local]
        LOCAL.update(loc)
        json.dump({"key": key, "names": names, "local": loc}, open(cache, "w"), indent=0)
        res[s] = names
    return res


# ---------------------------------------------------------------- the plan
def plan_roots(img, binder, srcs, defs_by_src, flags, tag, defines=None):
    """-> ({src: [(entry, kind, reason)]}, {src: pseudo-defs for ltcg.score}). entry: {mangled, sig, base}; kind
    "export" (by mangled name) or "call" (forwarder)."""
    import ltcg
    names = our_names(srcs, flags, tag, defines)
    allnames = [n for s in srcs for n in names[s]]
    dem = undname(allnames)
    calls, _addr = ltcg.orig_refs(img)
    bound = {}
    for s in srcs:
        for n in names[s]:
            b = ltcg.base_ident(n)
            if ltcg.ignored(b):
                continue
            r, _how = binder.row(b, ltcg.module_of(s), n)
            if r:
                bound[(s, n)] = r["va"]
    built = set(bound.values())
    conv = ltcg.orig_conventions(img, sorted(built))
    covered = set()
    for s in srcs:
        for d in defs_by_src.get(s, []):
            if d["name"].startswith(ltcg.HAND_STUBS):
                covered.update(re.findall(r"([A-Za-z_]\w*)\s*\(", d.get("body", "")))
    plan, pseudo = {}, {}
    for s in srcs:
        lst, pd = [], []
        for n in names[s]:
            b = ltcg.base_ident(n)
            sig = parse_sig(dem[n])
            e = {"mangled": n, "sig": sig, "base": b}
            pd.append({"name": b, "decorated": n, "static": False, "inline": False, "head": "",
                       # not in the original: our own (inline) helper, summed in one `absent` line when inlined
                       "forceinline": (s, n) not in bound and not b.startswith(ltcg.HAND_STUBS),
                       "params": sig["params"] if sig else [], "variadic": bool(sig and sig["variadic"])})
            if b.startswith(ltcg.HAND_STUBS):
                lst.append((e, "export", "hand-written stand-in caller"))
                continue
            if ltcg.ignored(b):
                continue
            va = bound.get((s, n))
            if va is None:
                continue                      # not in the original: reached by our own callers
            c = conv.get(va)
            ext = [x for x in calls.get(va, []) if x not in built]
            if n in LOCAL:                    # a static can't be exported: a forwarder, or (initializers) nothing
                if sig and sig["kind"] == "func" and not sig["variadic"] and forwardable(sig) and b[:1] != "?":
                    lst.append((e, "call", "file-local function"))
                continue
            if sig and sig["name"] in covered:
                continue                      # a hand stand-in is its caller (maybe with the original's constants:
                                              # c1's FESigMgr::open looks standard only because its pointers folded)
            if is_standard(sig, c):
                lst.append((e, "export", "standard convention in the original"))
            elif sig is None or sig["kind"] != "func" or sig["variadic"] or not forwardable(sig):
                lst.append((e, "export", "custom convention %s but no forwarder possible (%s)"
                            % (c, sig["kind"] if sig else "?")))
            elif sig["access"] in ("private", "protected") and not befriends(s, sig["scope"]):
                lst.append((e, "export", "custom convention %s but %s in a class without LTCG_ROOTS"
                            % (c, sig["access"])))
            else:
                lst.append((e, "call", "called from %d outside function(s); original entry regs %s, ret %s"
                            % (len(ext), ",".join(c[0]) if c else "?", c[1] if c else "?")))
        plan[s], pseudo[s] = lst, pd
    return plan, pseudo


def befriends(src, scope):
    """Does class `scope` (its body, in the source or a project header it includes) befriend the wrapper's
    c2root_access<N> (`LTCG_ROOTS;`, i.e. `template<int> friend struct c2root_access;`)? Then forwarders may call
    its private/protected members without changing their mangled names (`#define private public` would: the access
    is part of a member's name, ?ReadHeap@LocalPCHHeap@@IAEXPAX@Z)."""
    import ltcg
    name = re.sub(r"<.*$", "", (scope or "").rsplit("::", 1)[-1])
    if not name:
        return False
    for p in ltcg.include_closure(src):
        t = open(p, encoding="latin-1").read()
        for m in re.finditer(r"\b(?:class|struct)\s+%s\b[^;{()]*\{" % re.escape(name), t):
            depth, j = 0, m.end() - 1
            while j < len(t):
                depth += t[j] == "{"
                depth -= t[j] == "}"
                if depth == 0:
                    break
                j += 1
            if re.search(r"\bLTCG_ROOTS\b|friend\s+struct\s+c2root_access", t[m.end():j]):
                return True
    return False


def forwardable(sig):
    return all(type_cls(p) != "?" for p in sig["params"]) and "`" not in (sig["scope"] or "")


def param_decl(t, name):
    """A declaration of `name` with demangled type t (function pointers get the name inside the parentheses)."""
    m = re.search(r"\((__\w+ )?\*\)", t)
    if m:
        return t[:m.end() - 1] + name + t[m.end() - 1:]
    return "%s %s" % (t, name)


def root_names(src, roots):
    import ltcg
    mod = ltcg.module_of(src)
    out = []
    for k, (e, kind, _w) in enumerate(roots):
        if kind == "export":                  # an extern "C" __cdecl name (_probe_x) is exported as link spells it
            m = e["mangled"]
            out.append(m[1:] if m.startswith("_") and "@" not in m else m)
        else:
            n = fwd_bytes(e["sig"])
            out.append("c2root_%s_%d" % (mod, k) if n is None else "@c2root_%s_%d@%d" % (mod, k, n))
    return out


def fwd_bytes(sig):
    n = arg_bytes(sig)
    if n is None:
        return None
    return n + (4 if sig["member"] else 0)


def write_wrapper(out, src, roots):
    import ltcg, msvc
    mod = ltcg.module_of(src)
    inc = msvc.winpath(os.path.abspath(src)).replace("\\", "/") if not msvc.NATIVE else os.path.abspath(src)
    # Forwarder bodies are __forceinline static members of c2root_access<N> (N per module), which classes with
    # private/protected roots befriend (LTCG_ROOTS, see befriends): the extern "C" forwarder calls the root directly.
    n = zlib.crc32(mod.encode()) & 0x7fffffff
    L = ["/* generated by tools/ltcg.py --all-internal (C++, tools/ltcgcpp.py): not original code */",
         '#include "%s"' % inc, "",
         'extern "C" void __cdecl c2root_use(void*);',
         "template<int> struct c2root_access;",
         "#pragma inline_depth(0)"]
    body, fwd = [], []
    for k, (e, kind, why) in enumerate(roots):
        if kind == "export":
            continue
        sig = e["sig"]
        ps = [param_decl(t, "c2r_%d" % i) for i, t in enumerate(sig["params"])]
        args = ", ".join("c2r_%d" % i for i in range(len(ps)))
        if sig["member"]:
            ps.insert(0, "%s%s * c2r_this" % (sig["scope"], " const" if sig["const"] else ""))
            call = "c2r_this->%s::%s(%s)" % (sig["scope"], sig["name"], args)
        else:
            call = "%s%s(%s)" % (sig["scope"] + "::" if sig["scope"] else "", sig["name"], args)
        rc = type_cls(sig["ret"])
        if "&" in sig["ret"]:
            call = "c2root_use((void*)&%s)" % call
        elif rc == "p":
            call = "c2root_use((void*)%s)" % call
        elif rc.startswith(("i", "f")):
            call = "c2root_use((void*)(int)%s)" % call
        conv = "__fastcall" if fwd_bytes(sig) is not None else "__cdecl"
        names = ", ".join(re.findall(r"\b(c2r_\w+)(?=\)|$|\s*\[)", p)[0] for p in ps)
        body.append("    static __forceinline void f%d(%s) { %s; }" % (k, ", ".join(ps) or "void", call))
        fwd.append('extern "C" void %s c2root_%s_%d(%s) { c2root_access<%d>::f%d(%s); }   /* %s: %s */'
                   % (conv, mod, k, ", ".join(ps) or "void", n, k, names, e["mangled"], why))
    L += ["template<> struct c2root_access<%d> {" % n] + body + ["};"] + fwd
    L += ["#pragma inline_depth()", ""]
    path = os.path.join(out, mod + ".cpp")
    open(path, "w").write("\n".join(L))
    return path


# ---------------------------------------------------------------- drafting helpers
def module_rows(img, obj):
    import ltcg
    o = obj.lower()
    o = o if o.endswith(".obj") else o + ".obj"
    return sorted([r for r in ltcg.func_rows(img) if ltcg.obj_base(r) == o], key=lambda r: r["va"])


def data_publics(img):
    """{va: mangled} of the PDB's data publics (not in work/index; read with llvm-pdbutil, cached)."""
    cache = os.path.join(ROOT, "work", "ltcg", "data_%s.json" % img.name)
    if os.path.exists(cache):
        return {int(k): v for k, v in json.load(open(cache)).items()}
    pdb = os.path.join(ROOT, "work", "pdb", img.name.rsplit(".", 1)[0] + ".pdb")
    util = os.path.join(os.path.dirname(UNDNAME), "llvm-pdbutil")
    t = subprocess.run([util, "dump", "-publics", pdb], capture_output=True, text=True).stdout
    secs = [s.VirtualAddress for s in img.pe.sections]
    out = {}
    for m in re.finditer(r"S_PUB32 \[size = \d+\] `(.*?)`\n\s+flags = (\S+), addr = (\d+):(\d+)", t):
        n, f, sec, off = m.groups()
        if f == "function" or n.startswith(("??_C@", "__imp_", "__", "??_")) or not (1 <= int(sec) <= len(secs)):
            continue
        out[img.base + secs[int(sec) - 1] + int(off)] = n
    os.makedirs(os.path.dirname(cache), exist_ok=True)
    json.dump({str(k): v for k, v in out.items()}, open(cache, "w"))
    return out


def cmd_sigs(binname, obj):
    import ltcg
    img = Image(binname)
    rows = module_rows(img, obj)
    conv = ltcg.orig_conventions(img, [r["va"] for r in rows])
    dem = undname([r["symbol"] for r in rows])
    for r in rows:
        sig = parse_sig(dem[r["symbol"]])
        c = conv.get(r["va"])
        std = is_standard(sig, c)
        cs = "std" if std else "custom: in %s, ret %s" % (",".join(c[0]) or "-", c[1]) if c else "?"
        print("// 0x%08x %5d  %-36s %s" % (r["va"], r["size"], cs, r["symbol"]))
        print("%s;" % dem[r["symbol"]])


def cmd_globals(binname, obj):
    import capstone
    img = Image(binname)
    pubs = data_publics(img)
    keys = sorted(pubs)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    used = {}
    import bisect
    for r in module_rows(img, obj):
        for i in md.disasm(img.read(r["va"], r["size"]), r["va"]):
            for op in i.operands:
                v = op.mem.disp if op.type == capstone.x86.X86_OP_MEM and op.mem.base == 0 else (
                    op.imm if op.type == capstone.x86.X86_OP_IMM else None)
                if v is None or not img.in_image(v & 0xffffffff):
                    continue
                v &= 0xffffffff
                k = bisect.bisect_right(keys, v) - 1
                if k >= 0 and v - keys[k] < 0x100 and not img.func(v):
                    used.setdefault(keys[k], set()).add((v - keys[k], r["symbol"]))
    dem = undname([pubs[v] for v in used])
    for v in sorted(used):
        offs = sorted({o for o, _f in used[v]})
        print("// 0x%08x %s%s" % (v, pubs[v], "  (+%s)" % ",".join("0x%x" % o for o in offs if o) if any(offs) else ""))
        print("extern %s;" % dem[pubs[v]])


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] in ("sigs", "globals"):
        (cmd_sigs if sys.argv[1] == "sigs" else cmd_globals)(sys.argv[2], sys.argv[3])
    else:
        sys.exit(__doc__)
