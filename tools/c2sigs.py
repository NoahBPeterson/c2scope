#!/usr/bin/env python3
"""Typed C prototypes for one c2.dll module's functions, from cl 15.00's C++ (mangled) names.

usage: c2sigs.py <obj> [--raw] [--all15]
  <obj>    module name as in the `obj` column of work/index/c2.dll.csv, e.g. globlopt (or globlopt.obj)
  --raw    keep `struct tagX *` as llvm-undname prints it (default: the typedef name our headers give the tag)
  --all15  also list 15.00 functions of the same obj that 14.00 doesn't have

The 14.00 PDB (the c2.dll we decompile) names functions in C style: @Name@8 says only the convention and the
argument bytes. The 15.00.30729.1 c2.dll was built as C++, so its PDB names carry full parameter and return types
(?LoptOptimizeLoop@@YIXPAUtagLOOP@@PAUtagFUNC@@@Z). This tool takes the 14.00 functions of the module in address
order, finds the 15.00 function of the same base name (work/index/15.00.30729.1/c2.dll.csv), demangles it with
llvm-undname, and prints a prototype with the 14.00 VA and sizes. A 15.00 signature whose argument bytes disagree
with the 14.00 decoration is flagged (the function changed between versions: check the code). Types are 15.00's:
`bool` was probably an int-sized or char-sized flag in 14.00's C, and tags can be renamed.
"""
import argparse, csv, glob, os, re, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from image import ROOT

UNDNAME = "/opt/homebrew/opt/llvm/bin/llvm-undname"
IDX14 = os.path.join(ROOT, "work", "index", "c2.dll.csv")
IDX15 = os.path.join(ROOT, "work", "index", "15.00.30729.1", "c2.dll.csv")


def rows(path, obj):
    out = []
    for r in csv.DictReader(open(path)):
        if r["flags"] == "function" and re.split(r"[\\/]", r["obj"])[-1].lower() == obj:
            r["va"] = int(r["va"], 16)
            r["size"] = int(r["size"])
            out.append(r)
    return sorted(out, key=lambda r: r["va"])


def base(sym):
    if sym.startswith("?"):
        return sym[1:].split("@", 1)[0]
    if sym.startswith("@"):
        return sym[1:].rsplit("@", 1)[0]
    if sym.startswith("_"):
        return sym[1:].split("@", 1)[0]
    return sym


def demangle(names):
    if not names:
        return {}
    undname = UNDNAME if os.path.exists(UNDNAME) else "llvm-undname"
    p = subprocess.run([undname], input="\n".join(names) + "\n", capture_output=True, text=True)
    out, lines = {}, [l for l in p.stdout.split("\n")]
    # llvm-undname echoes each input line, then its demangling, then a blank line
    k = 0
    while k < len(lines):
        if lines[k] in names and k + 1 < len(lines):
            out[lines[k]] = lines[k + 1].strip()
            k += 2
        else:
            k += 1
    return out


def tag_typedefs():
    """{tag: typedef name} from src/c2 headers: `typedef struct tagX {...} X;` and `typedef struct tagX X;`."""
    out = {}
    for h in glob.glob(os.path.join(ROOT, "src", "c2", "*.h")):
        t = open(h, encoding="latin-1").read()
        t = re.sub(r"//[^\n]*|/\*.*?\*/", " ", t, flags=re.S)
        for m in re.finditer(r"\btypedef\s+(?:struct|union|enum)\s+(\w+)\s*", t):
            k = m.end()
            if t[k:k + 1] == "{":
                depth = 0
                while k < len(t):
                    depth += t[k] == "{"
                    depth -= t[k] == "}"
                    k += 1
                    if depth == 0:
                        break
            nm = re.match(r"\s*(\w+)", t[k:])
            if nm:
                out.setdefault(m.group(1), nm.group(1))
        for m in re.finditer(r"\b(?:struct|union)\s+(\w+)\s*\{", t):
            out.setdefault(m.group(1), m.group(1))
    # 15.00 spells tags tagX; ours are mostly X
    for tag, name in list(out.items()):
        out.setdefault("tag" + tag, name)
    return out


def arg_bytes(params):
    """Stack/register bytes of a demangled parameter list, or None when a type's size can't be told."""
    if params is None:
        return None
    if params.strip() in ("", "void"):
        return 0
    n = 0
    for p in split_params(params):
        p = p.strip()
        if p == "...":
            return None
        if "*" in p or "&" in p or "(" in p:
            n += 4
        elif re.search(r"\b(__int64|double|long long)\b", p):
            n += 8
        elif re.search(r"\b(struct|union|class)\b", p):
            return None
        else:
            n += 4
    return n


def param_text(proto, name):
    """The top-level parameter list of `ret conv name(params)`, or None."""
    k = proto.find(name + "(")
    if k < 0:
        return None
    k += len(name) + 1
    depth, j = 1, k
    while j < len(proto) and depth:
        depth += proto[j] == "("
        depth -= proto[j] == ")"
        j += 1
    return proto[k:j - 1]


def split_params(s):
    out, depth, cur = [], 0, ""
    for c in s:
        depth += c in "(<"
        depth -= c in ")>"
        if c == "," and depth == 0:
            out.append(cur); cur = ""
        else:
            cur += c
    return out + ([cur] if cur.strip() else [])


def to_c(proto, tags, raw):
    """`struct tagTUPLE * __fastcall F(struct tagTUPLE *, int)` -> `TUPLE* __fastcall F(TUPLE*, int)`."""
    if raw:
        return proto
    def sub(m):
        return tags.get(m.group(2), m.group(0))
    p = re.sub(r"\b(struct|union|enum)\s+(\w+)", sub, proto)
    p = re.sub(r"\s+\*", "*", p)
    p = re.sub(r"\(void\)", "(void)", p)
    return p


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("obj")
    ap.add_argument("--raw", action="store_true")
    ap.add_argument("--all15", action="store_true")
    a = ap.parse_args()
    obj = a.obj.lower()
    obj = obj if obj.endswith(".obj") else obj + ".obj"
    r14, r15 = rows(IDX14, obj), rows(IDX15, obj)
    if not r14:
        sys.exit("no 14.00 functions in %s (work/index/c2.dll.csv `obj` column)" % obj)
    by15 = {}
    for r in r15:
        by15.setdefault(base(r["symbol"]), []).append(r)
    dem = demangle([r["symbol"] for r in r15 if r["symbol"].startswith("?")])
    tags = tag_typedefs()
    print("/* %s: %d functions in 14.00 (%d bytes); %d in 15.00.30729.1. Prototypes from 15.00's C++ names. */"
          % (obj, len(r14), sum(r["size"] for r in r14), len(r15)))
    n_ok = n_miss = n_bad = 0
    for r in r14:
        b = base(r["symbol"])
        m = re.match(r"@\w+@(\d+)$|_\w+@(\d+)$", r["symbol"])
        want = int(m.group(1) or m.group(2)) if m else None
        hits = by15.get(b, [])
        note = "%08x %5d bytes  %s" % (r["va"], r["size"], r["symbol"])
        if len(hits) != 1 or hits[0]["symbol"] not in dem:
            n_miss += 1
            conv = "__fastcall" if r["symbol"].startswith("@") else "__stdcall" if want is not None else "__cdecl"
            print("/* %s; %s */\n/* ? */ int %s %s(/* %s */);"
                  % (note, "not in 15.00" if not hits else "%d 15.00 matches" % len(hits), conv, b,
                     "%d argument bytes" % want if want is not None else "arguments unknown"))
            continue
        h = hits[0]
        proto = dem[h["symbol"]]
        got = arg_bytes(param_text(proto, b))
        flag = ""
        if want is not None and got is not None and got != want:
            flag = "  CHANGED: 14.00 has %d argument bytes, this signature %d" % (want, got)
            n_bad += 1
        else:
            n_ok += 1
        print("/* %s; 15.00 %d bytes%s */\n%s;" % (note, h["size"], flag, to_c(proto, tags, a.raw)))
    if a.all15:
        names14 = {base(r["symbol"]) for r in r14}
        extra = [r for r in r15 if base(r["symbol"]) not in names14]
        if extra:
            print("\n/* 15.00 only (not in 14.00's %s): */" % obj)
            for r in extra:
                print("/* %08x %5d */ %s;" % (r["va"], r["size"], to_c(dem.get(r["symbol"], r["symbol"]), tags, a.raw)))
    print("/* %d typed from 15.00, %d of them with changed argument bytes; %d without a 15.00 name */"
          % (n_ok + n_bad, n_bad, n_miss))
    return 0


if __name__ == "__main__":
    sys.exit(main())
