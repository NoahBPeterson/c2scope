#!/usr/bin/env python3
"""Import one binary into Ghidra with its public PDB, analyse it, export a function census and decompiled C.

usage: ghidra_analyze.py <bin name, e.g. c2 or cl.exe> [--reanalyze] [--no-decomp]
  run with the project venv (pyghidra pinned there):
  GHIDRA_INSTALL_DIR=$(ls -d /opt/homebrew/Cellar/ghidra/*/libexec | tail -1) uv run tools/ghidra_analyze.py c2

Outputs (all under work/, git-ignored):
  work/ghidra/<file>/           Ghidra project (the binary is staged next to its PDB in work/ghidra/stage/<file>/,
                                so the PDB analyzer finds it beside the program's import location)
  work/decomp/<file>/functions.csv   address,name,bytes,status,lines   (Ghidra's view: includes unnamed statics)
  work/decomp/<file>/c/<64 KiB block>.c   decompiled C, one block of the address space per file
Jump tables up to 4096 entries (M&B: Ghidra's default 1024 truncates big switches; the code generator has some).
"""
import os, shutil, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    reanalyze, decomp = "--reanalyze" in sys.argv, "--no-decomp" not in sys.argv
    from image import find_binary
    binary = find_binary(args[0])
    fname = os.path.basename(binary)
    key = fname.lower()

    import pefile
    pe = pefile.PE(binary, fast_load=True)
    pe.parse_data_directories(directories=[6])
    pdbname = None
    for d in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []):
        if d.entry is not None and hasattr(d.entry, "PdbFileName"):
            pdbname = os.path.basename(d.entry.PdbFileName.rstrip(b"\0").decode().replace("\\", "/"))
    stage = os.path.join(ROOT, "work", "ghidra", "stage", key)
    os.makedirs(stage, exist_ok=True)
    staged = os.path.join(stage, fname)
    if not os.path.exists(staged):
        shutil.copy2(binary, staged)
    pdb = os.path.join(ROOT, "work", "pdb", pdbname or "")
    if pdbname and os.path.isfile(pdb) and key != "vcbuild.dll":     # VCBuild.dll's PDB is missing (GUID differs)
        shutil.copy2(pdb, os.path.join(stage, pdbname))
    else:
        print("no PDB for %s: analysing without symbols" % fname)

    import pyghidra
    pyghidra.start()
    pdir = os.path.join(ROOT, "work", "ghidra", key)
    os.makedirs(pdir, exist_ok=True)
    with pyghidra.open_program(staged, project_location=pdir, project_name=key, analyze=False) as flat:
        prog, mon = flat.getCurrentProgram(), flat.getMonitor()
        from ghidra.program.util import GhidraProgramUtilities
        if reanalyze or not GhidraProgramUtilities.isAnalyzed(prog):
            from ghidra.app.script import GhidraScriptUtil  # noqa: F401  (loads analysis classes)
            opts = prog.getOptions("Analyzers")
            for name in ("PDB Universal", "Decompiler Switch Analysis"):
                if opts.contains(name):
                    opts.setBoolean(name, True)
            print("analysing %s ..." % fname, flush=True)
            flat.analyzeAll(prog)
            GhidraProgramUtilities.markProgramAnalyzed(prog)
        fm = prog.getFunctionManager()
        print("%s: %d functions in Ghidra" % (fname, fm.getFunctionCount()), flush=True)
        if decomp:
            export(prog, mon, os.path.join(ROOT, "work", "decomp", key))


def export(prog, mon, out):
    from ghidra.app.decompiler import DecompInterface, DecompileOptions
    os.makedirs(os.path.join(out, "c"), exist_ok=True)
    opts = DecompileOptions(); opts.grabFromProgram(prog)
    opts.setMaxJumpTableEntries(4096); opts.setMaxInstructions(200000); opts.setMaxPayloadMBytes(512)
    di = DecompInterface(); di.setOptions(opts); di.toggleCCode(True); di.toggleSyntaxTree(False)
    di.setSimplificationStyle("decompile"); di.openProgram(prog)
    idx = open(os.path.join(out, "functions.csv"), "w")
    idx.write("address,name,bytes,status,lines\n")
    cur, fh, n = None, None, 0
    for f in prog.getFunctionManager().getFunctions(True):
        if f.isExternal():
            continue
        ep = f.getEntryPoint().getOffset()
        if ep >> 16 != cur:
            fh and fh.close()
            cur = ep >> 16
            fh = open(os.path.join(out, "c", "%04x0000.c" % cur), "w")
        status = "ok"
        try:
            res = di.decompileFunction(f, 600 if f.getBody().getNumAddresses() > 20000 else 60, mon)
            if res is not None and res.decompileCompleted():
                code = res.getDecompiledFunction().getC()
            else:
                status, code = "fail", "/* decompile failed: %s */\n" % (res.getErrorMessage() if res else "null")
        except Exception as e:
            status, code = "error", "/* exception: %s */\n" % e
        fh.write("/* ==== %s @ %08x ==== */\n%s\n" % (f.getName(True), ep, code))
        idx.write("%08x,%s,%d,%s,%d\n" % (ep, f.getName(True).replace(",", ";"), f.getBody().getNumAddresses(),
                                          status, code.count("\n")))
        n += 1
        if n % 1000 == 0:
            print("  decompiled %d" % n, flush=True)
    fh and fh.close(); idx.close()
    print("decompiled %d functions -> %s" % (n, os.path.relpath(out, ROOT)), flush=True)


if __name__ == "__main__":
    main()
