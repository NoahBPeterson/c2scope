#!/usr/bin/env python3
"""Build widberg/msvc8.0_patcher on macOS (clang-cl + lld-link) and make a toolchain directory from it.
Doc: docs/c2/ltcg.md section 11

usage: wpatch.py <patcher repo> <name> [--patcher EXE] [--orig DIR] [target ...]
  -> work/toolchain/rtm-<name>   (VC/Bin = the original RTM bin with the four patched binaries; INCLUDE, LIB and
                                   SDK link to work/toolchain/rtm), usable as VS8_ROOT for tools/msvc.py / c2ltcg.py

The patcher's own build wants Visual Studio + Ninja on Windows. Here:
- the host part (LIEF + src/main.cpp) is built once with cmake, e.g. a CMakeLists.txt holding only
  `add_subdirectory(<repo>/dependencies ...)` and `add_executable(patcher <repo>/src/main.cpp)`; --patcher names it
  (default work/scratch/widberg/host/build/patcher);
- each add_patched() target of CMakeLists.txt is rebuilt from its SOURCE, SYMBOLS and PATCHES lists, as
  cmake/add_patched.cmake does, with clang-cl and lld-link.
Differences from add_patched.cmake, none of which change the code the patch runs:
- clang has no `#pragma extern_absolute`: every symbol is an absolute COFF symbol (`_name = VA`) in an assembler
  file. lld-link resolves an absolute symbol to its VA for DIR32 and VA - base for REL32, so every symbol is given
  as its VA (add_patched.cmake gives MSVC the RVA of code symbols and the VA of ABS ones).
- the sources are copied and three MSVC-only inline-asm spellings rewritten (COMPAT): `[reg+Type.field]` ->
  `[reg]Type.field`; `mov ebx, YYVAL` (a function symbol, an immediate for MSVC but a load for clang) ->
  `mov ebx, OFFSET YYVAL`; `OFFSET` of an incomplete array declaration gets a size.
- /FILEALIGN:0x1000 and /MERGE:.rdata=.widberg (clang puts string literals in .rdata; LIEF keeps the patch
  section's file offset, which must be aligned). The patched files come out the same size as the published ones.
"""
import argparse, hashlib, os, re, shutil, subprocess, sys
import pefile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2build               # tcpath: the toolchain's VC/Bin etc. matched case-insensitively

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LLVM = "/opt/homebrew/opt/llvm/bin"
COMPAT = [(r"\[(e[a-z]{2})\+([A-Z_]+)\.([a-z_]+)\]", r"[\1]\2.\3"),
          (r"mov ebx, YYVAL$", "mov ebx, OFFSET YYVAL"),
          (r"unsigned FASTCALL_REGS\[\];", "unsigned FASTCALL_REGS[2];")]


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode:
        sys.exit(" ".join(cmd) + "\n" + p.stdout + p.stderr)
    return p.stdout + p.stderr


def build(repo, orig_bin, out_bin, work, patcher, want):
    txt = open(os.path.join(repo, "CMakeLists.txt")).read()
    for a, b in COMPAT:
        txt = re.sub(a, b, txt, flags=re.M)
    src_dir = os.path.join(work, "src")
    shutil.rmtree(src_dir, ignore_errors=True)
    shutil.copytree(os.path.join(repo, "src"), src_dir)
    for f in os.listdir(src_dir):
        if f.endswith((".c", ".h")):
            p = os.path.join(src_dir, f)
            s = open(p).read()
            for a, b in COMPAT:
                s = re.sub(a, b, s, flags=re.M)
            open(p, "w").write(s)
    ver = re.search(r"VERSION (\d+)\.(\d+)\.(\d+)", txt).groups()
    for m in re.finditer(r"add_patched\((\w+)(.*?)\n\)", txt, re.S):
        name, body = m.group(1), m.group(2)
        if want and name not in want:
            continue
        src = os.path.join(work, re.search(r"SOURCE (\S+)", body).group(1))
        orig = re.search(r'ORIGINAL "\$\{MSVC_ORIGINAL_BIN\}/([^"]+)"', body).group(1)
        sha = re.search(r'ORIGINAL_SHA256 "(\w+)"', body).group(1)
        syms = re.findall(r'"([^";]+);([^;]+);(0x[0-9A-Fa-f]+)(;ABS)?"', body.split("PATCHES")[0])
        patches = re.findall(r'^\s*"([A-Z_]+;[^"]+)"', body.split("PATCHES")[1], re.M)
        op = os.path.join(orig_bin, orig)
        if hashlib.sha256(open(op, "rb").read()).hexdigest() != sha:
            sys.exit("%s: sha256 mismatch" % op)
        pe = pefile.PE(op, fast_load=True)
        base = pe.OPTIONAL_HEADER.ImageBase
        start = base + pe.OPTIONAL_HEADER.SizeOfImage
        d = os.path.join(work, name)
        os.makedirs(d, exist_ok=True)
        prologue = open(os.path.join(repo, "src", "prologue.h.in")).read()
        prologue = prologue.replace("@WIDBERG_FILLER@", hex(start - base - 0x1000))
        prologue = prologue.replace("@WIDBERG_SYMBOLS@", "".join("extern %s;\n" % decl for _, decl, _, _ in syms))
        open(os.path.join(d, "prologue.h"), "w").write(prologue)
        # clang's `OFFSET name` of a function refers to the undecorated name
        open(os.path.join(d, "abs.s"), "w").write("".join(".globl %s\n%s = %s\n" % (k, k, a) for n, _, a, _ in syms
                                                          for k in ([n, n[1:]] if n == "_YYVAL" else [n])))
        open(os.path.join(d, "symbols.txt"), "w").write("%x\n%x\n" % (base, start)
                                                        + "".join("%s;%s\n" % (n, a) for n, _, a, _ in syms))
        open(os.path.join(d, "patches.txt"), "w").write("".join(p + "\n" for p in patches))
        open(os.path.join(d, "version.h"), "w").write(
            open(os.path.join(repo, "src", "version.h.in")).read()
            .replace("@WS_VER_MAJOR@", ver[0]).replace("@WS_VER_MINOR@", ver[1]).replace("@WS_VER_PATCH@", ver[2])
            .replace("@WS_VER@", str(int(ver[0]) * 10000 + int(ver[1]) * 100 + int(ver[2]))))
        run([LLVM + "/clang-cl", "--target=i686-pc-windows-msvc", "/nologo", "/c", "/O2", "/GS-", "/wd4414", "/I" + d,
             "/FI" + os.path.join(d, "prologue.h"), "/Fo" + os.path.join(d, "patch.obj"), "--", src])
        run([LLVM + "/clang", "--target=i686-pc-windows-msvc", "-c", os.path.join(d, "abs.s"), "-o",
             os.path.join(d, "abs.obj")])
        dll = os.path.join(d, name + "_patch.dll")
        run(["lld-link", "/nologo", "/DLL", "/NOENTRY", "/NODEFAULTLIB", "/BASE:%#x" % base, "/FIXED", "/RELEASE",
             "/SAFESEH:NO", "/SECTION:.widberg,RWE", "/MERGE:.widberg.data=.widberg", "/MERGE:.widberg.rdata=.widberg",
             "/MERGE:.rdata=.widberg", "/INCREMENTAL:NO", "/ALIGN:0x1000", "/FILEALIGN:0x1000",
             "/INCLUDE:___widberg_filler", "/OUT:" + dll, os.path.join(d, "patch.obj"), os.path.join(d, "abs.obj")])
        got = base + next(s.VirtualAddress for s in pefile.PE(dll, fast_load=True).sections
                          if s.Name.rstrip(b"\0") == b".widberg")
        if got != start:
            sys.exit("%s: .widberg at %#x, expected %#x" % (name, got, start))
        out = run([patcher, op, dll, os.path.join(out_bin, orig), os.path.join(d, "symbols.txt"),
                   os.path.join(d, "patches.txt")]).strip()
        print(name, out or "ok")


def main():
    ap = argparse.ArgumentParser(usage=__doc__)
    ap.add_argument("repo")
    ap.add_argument("name")
    ap.add_argument("targets", nargs="*")
    ap.add_argument("--patcher", default=os.path.join(ROOT, "work/scratch/widberg/host/build/patcher"))
    ap.add_argument("--orig", default=os.path.join(ROOT, "work/toolchain/rtm"))
    a = ap.parse_args()
    tc = os.path.join(ROOT, "work", "toolchain", "rtm-" + a.name)
    work = os.path.join(ROOT, "work", "scratch", "widberg", "build-" + a.name)
    shutil.rmtree(tc, ignore_errors=True)
    os.makedirs(os.path.join(tc, "VC"))
    for x in ("VC/INCLUDE", "VC/LIB", "SDK"):
        os.symlink(os.path.realpath(c2build.tcpath(a.orig, x)), os.path.join(tc, x))
    shutil.copytree(c2build.tcpath(a.orig, "VC", "Bin"), os.path.join(tc, "VC", "Bin"))
    os.makedirs(work, exist_ok=True)
    build(os.path.abspath(a.repo), c2build.tcpath(a.orig, "VC", "Bin"), os.path.join(tc, "VC", "Bin"), work,
          a.patcher, a.targets)
    print("toolchain", tc)


if __name__ == "__main__":
    main()
