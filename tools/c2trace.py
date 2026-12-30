#!/usr/bin/env python3
"""Trace c2.dll's own functions during a real compile.  Doc: docs/c2/tracer.md

usage: c2trace.py install                      build c2trace.dll and patch the traced toolchain copy's c2.dll
       c2trace.py ltcgcfg OUT                   a trace config with only the c2force `conv` hook (T41), for /LTCG links
       c2trace.py il <src> --func S [--at P,P] [--grep RE | --count RE] [-- <cl args>]   IL dump at passes (c2il.py)
       c2trace.py il <src> --func S --diff PASS_A,PASS_B [-- <cl args>]   what the passes between A and B changed
       c2trace.py merges <src> --func S [--pairs] [-- <cl args>]   every tail/head merge and why each pair stopped
                                     (also `il --merges`; tools/c2merges.py)
       c2trace.py scratch <src> --func S [--why] [--color] [-- <cl args>]   scratch-register picks -> listing offsets, and
                                     which registers are Color's instead (C rows); --why: why each pick (c2scratch.py)
       c2trace.py regs <src> [--func S] [--why a,b] [-- <cl args>]   register-allocation report (tools/c2regs.py)
       c2trace.py slots <src> --func S [--what EDIT..] [--orig ORIG.s] [--search] [-- <cl args>]   stack-slot packing:
                                     colours, elements, replay model, what-if (tools/c2slots.py)
       c2trace.py loopheads <src> --func S [--orig ORIG.s] [--search] [-- <cl args>]   why each loop head has (or
                                     lacks) its alignment pad: the loop-head flag's history, AlignmentWins, the
                                     original's pads (offset or flag), loop spellings (tools/c2loops.py)
       c2trace.py regmap <src> --func S --asm-vs ORIG.s --asm-func DEC [-- <cl args>]   which register each variable
                                     should have, read off the original's code (tools/regmap.py)
       c2trace.py [options] <src.c> [-- <extra cl args>]
  -H, --hook NAME[+0xOFF][=SPEC,SPEC..][/xSPEC,..]   hook a c2 function by PDB name (@Color@4) or VA (hex);
                                     SPECs are logged at entry, /x... ones at exit (see SPEC below). Repeatable.
                                     With +0xOFF (or a VA inside a function) it is a probe on that instruction:
                                     logged each time it is reached, sN = words at the current esp, no exit.
  --exit                             also log returns of every hook (eax/edx + exit specs)
  --max N                            stop logging after N events
  --raw                              print the raw log, not the decoded one
  --keep DIR                         keep cfg/log/obj/asm in DIR (default: a temp dir)
  --func S                           log only while function S is compiled (default: $C2TRACE_FUNC, else all)
  --unit SPEC | --f3pack DIR         (every tool) SRC is a candidate: compile the unit SPEC composes around it
                                     (tools/unitcompose.py; tracer.md "Composed units")
  default hooks (no -H): @Color@4 and @Spillcosts@12 with a few stack words
SPEC := base {'>' off | '~' table} ['#' n | '$']   base = eax..edi | sN (entry stack word N; s0 = return address, s1 =
        first stack arg) | aN (same word, saved at entry: usable in exit specs) | gHEX (a c2 VA, e.g. a global);
        '>off' loads dword [v+off]; '~T' loads dword [T + 4*v] (T a c2 VA in hex: index a table);
        '#n' logs n dwords at v; '$' logs the C string at v.
        Examples: s1  s1>0x10  ecx#8  a2#4  g10d123ac>0>0>4$ (name of the function being compiled)
                  a1>0x10>0x1c~10cec7b8$ (at ChoosePhysReg exit: name of the register it picked)
Compile flags default to /O2; extra cl args after '--' are appended (e.g. -- /Ox /Oy-).

The traced toolchain is work/toolchain/vs2005-trace (copy of work/toolchain/vs2005); only its VC/Bin/c2.dll is
patched (entry point -> 45-byte cave that LoadLibraryA's c2trace.dll) and VC/Bin/c2trace.dll is added. The helper
DLL reads %C2TRACE_CFG% and writes 5-byte JMP detours into c2's .text in memory; without C2TRACE_CFG it is inert,
so the traced copy compiles exactly like the original.
"""
import argparse, hashlib, os, re, shutil, struct, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import time
import c2build                # takes --c2 BUILD out of sys.argv; C2_BUILD selects a non-default c2 (port-1310.md)
import unitcompose            # --unit SPEC / --f3pack DIR: SRC is a candidate, composed into its unit (tracer.md)
unitcompose.take_argv()


def _argv_func(argv):
    """The tool's own --func value (before any `--`), or None: the default of the tracer's function filter."""
    end = argv.index("--") if "--" in argv else len(argv)
    for k in range(1, end):
        if argv[k] == "--func" and k + 1 < end:
            return argv[k + 1]
        if argv[k].startswith("--func="):
            return argv[k][len("--func="):]
    return None


ARGV_FUNC = _argv_func(sys.argv)   # every tool that imports c2trace logs only its --func's compile by default
from image import Image, ROOT
import ccache, fecache, msvc

TRACE = os.path.join(ROOT, "work", "toolchain", "vs2005-trace")
TBIN = c2build.tcpath(TRACE, "VC", "Bin")
ORIG_C2 = os.path.join(ROOT, "Bin", "c2.dll")
CAVE_RVA = 0x1D7BB0          # .text slack: VirtualSize ends at RVA 0x1d7bab, raw data at 0x1d8000
TEXT_HDR_VSIZE = 0x1D6BAB
ENTRY_RVA = 0x1D706D         # __DllMainCRTStartup@12
IAT_LOADLIBRARYA = 0x1D8028  # KERNEL32!LoadLibraryA IAT slot (RVA)
FILE_DELTA, NSEC = 0, 5     # .text RVA - file offset; number of sections (build tables may override: patch)
LOADLIB_W = False
LOADLIB_EXW = False
NAME_RVA = 0                # the DLL name's RVA when it is not after the cave's code (build table patch.name_rva)
DEFAULT_HOOKS = ["@Color@4=s1,s2", "@Spillcosts@12=s1,s2,s3"]
# c2force (docs/c2/c2force.md, ticket T32): where ChoosePhysReg's pick is final in each build. `at` is the instruction
# after the pick loop, before `gr.color = &RegSym[best]` is written; `gr` is where the web being coloured is there,
# `best` every place that holds the pick (all are written; the first is read); `regavail` is _regAvail[9]. Another
# build: its table's "force" entry. 14.00.50727.762: 10b14e1a, the loop's join (best in ebx and [esp+0x10]).
FORCE14 = {"reg": {"at": "10b14e1a", "gr": "s8", "best": ["ebx", "s4"], "regavail": "10d0f9f0"}}
# c2force slots (T32 M2): ColorStackElements' exit (after FixOffsetsForEbpAdj: the listing's offsets), and the globals
# force_slot reads: elements, num2sym, LiveOnDef, colours, colour count, FUNC; FUNC offsets of the alignment cap,
# the flags word (alloca mask, GS-copies mask), the no-home byte and the cookie SSR; the overlay list. 14.00: 10beb703.
FORCE14["slot"] = {"at": "10beb703", "nelem": "10d0faac", "num2sym": "10d0faa4", "lod": "10d0faa0", "colours": "10d0fa9c",
                   "ncolours": "10d0fa98", "func": "10d0d700", "cap": "48", "flags": "ac", "alloca": "100",
                   "nohome": "52", "cookie": "5c", "gscopy": "1", "overlays": "10d0dd38",
                   # colour order / width: the offset loop's join after the sort (step in [esp+0x2c]), the parameter count
                   "colour": "10beb38d", "nparams": "10d0faa8", "step": "s11",
                   # colour membership (csplit / cjoin): colorElemental after `push ecx; mov eax, [_numOfParameters]`
                   # (the slots probe's bytes): where the element SYM, the return address and the parameter count are
                   "elem": {"at": "10beb766", "sym": "s2", "ret": "s1", "npar": "eax"}}
# c2force schedule (T32 M4): `pick` is SchSelectInstrs where its node (edi) passed the unit / busy / est tests, before the
# ready-list unlink; `region` a point in SchSchedGraph after the region's entry / exit nodes are stored (globals
# `entry`, `exit`); `ready` the ready-list head; DAGNODE offsets of the lexical index, the unit and the flags byte.
FORCE14["sched"] = {"pick": "10c72378", "region": "10c720f6", "ready": "10d0fb78", "entry": "10d0fb5c", "exit": "10d0fb58",
                    "lex": "3a", "unit": "3e", "fl": "40",
                    # x87 picks (T35 M3c): SchmdBadForFPSch 10c60150 (edi = node; only its _preSched branch), _Speed,
                    # the unit in esi, busy 10d0f810 (ebx = max(busy[unit], 0))
                    "bad": "10c60150", "badkind": "0", "speed": "10d0d71c", "last": "0", "unitloc": "esi",
                    "busy": "10d0f810", "busyloc": "ebx", "busyloc2": "-"}
# c2force cross-block placement (docs/c2/c2force.md "Flow"): per point [address, ret N of a skippable function entry or
# -1, three locations]: FgDoCommonTailMerge's entry (J1, J2), the walk's end (the match count), the size rule (size +
# credit, _Speed), FgCodeMotion's copy test (size, limit, the jmp), and the entries of FgCanMoveCode (two tuples),
# FgTryHeadMerge (the jcc), FgDoCommonHeadMerge (two jumps), FgTryTailMerge (the jmp), FgCrossJumpRemove (the jmp).
FORCE14["flow"] = {"tail": ["10b307e0", -1, "ecx", "edx", "-"], "walk": ["10b30a1f", -1, "s9", "-", "-"], "size": ["10b30b6a", -1, "ebp", "ebx", "-"], "copy": ["10b31866", -1, "edi", "eax", "s4"], "move": ["10b319b0", 4, "eax", "edi", "-"], "jcchead": ["10b2eb00", 16, "s1", "-", "-"], "dohead": ["10b31050", 8, "s1", "s2", "-"], "ftail": ["10b2e1b0", 12, "s1", "-", "-"], "cross": ["10b2e700", 4, "s1", "-", "-"], "cv": ["10b526e0", 8, "s1", "s2", "-"], "cantcse": ["10b518f0", 0, "esi", "-", "-"]}
# T40 M1: GoptFindCopyValue (the use instruction, the leaf; 0 = no copy value: the leaf is not propagated) and
# GoptCantCse (the tuple, in esi on 14.00's LTCG convention; 1 = not CSE'd: GoptCommonSubExpression keeps the
# recomputation, c2's own path for a tuple with side effects) as skippable entries
# c2force operand swaps (T35 M3a): OptLeftWeightTree after the sorted operand list is stored (node+0x28; `tup` where
# the node is), before `call OptHashNode`; 14.00 joins the unsorted path there, so `pre` (the sort path's `push
# comparator`) marks a sort: 10bb6637 / 10bb6628 (node in ebp).
FORCE14["swap"] = {"at": "10bb6637", "tup": "ebp", "pre": "10bb6628", "fpcls": "5000"}
# c2force spill: SpillObvious' look at one web (`mov edx, [gr+0x24]; cmp edx, 2`, gr in `web`), after Spillcosts
# computed its benefit and before the nrefs test. 14.00: 10b115b2.
FORCE14["spill"] = {"at": "10b115b2", "web": "eax"}
# c2force fpreg on 14.00 / 15.00 (docs/c2/c2force.md "x87" (d)): x87 values are Color's class 1, so the
# point is the spill point (`at` the same), only for class 1: `cls` where the class Color is colouring is at that point
# (14.00: s3, the ebx SpillObvious pushed first, Color's class counter; 15.00: ebp-4, its saved ebx, which Color holds
# as &_NewGlobregs[class]: `clsbase` the table, so class = (value - clsbase) / 4; 0: the value is the class)
FORCE14["fpreg"] = {"at": "10b115b2", "web": "eax", "cls": "s3", "clsbase": "0"}
# c2force scratch picks: RegAssign's preference test (regalloc.md 6.3), `tmp` / `leaf` where the temp's SYM and the
# operand leaf are there; the globals force_scratch reads. 14.00: 10bda895 (`mov eax, [ebp+0x30]`).
FORCE14["scratch"] = {"at": "10bda895", "tmp": "ebp", "leaf": "s10", "regmap": "10d0fd10", "regavail": "10d0f9f0",
                      "conflicts": "10d0fba0", "regsym": "10d09f70", "next": "10d0f854", "list": "10d0cfd0"}
SCRATCH_KEYS = ("tmp", "leaf", "regmap", "regavail", "conflicts", "regsym", "next", "list")
SCHED_KEYS = ("ready", "entry", "exit", "lex", "unit", "fl")
# x87 picks (T35 M3c): SchmdBadForFPSch, its call kind (1: 13.10's ecx / edx / eax / push; 0: edi = node), _Speed, the
# last-issued global 13.10 passes it (0 elsewhere), where SchSelectInstrs holds the pick's unit, the busy table (12-byte
# rows) and where it holds max(busy[unit], 0) ("-": a second copy not kept)
SCHED2_KEYS = ("bad", "badkind", "speed", "last", "unitloc", "busy", "busyloc", "busyloc2")
SLOT_KEYS = ("nelem", "num2sym", "lod", "colours", "ncolours", "func", "cap", "flags", "alloca", "nohome", "cookie",
             "gscopy", "overlays")
# x64 (17.00, kind "stackpack"): `this` (StackPack) where the point has it, TLS offsets of FUNC / the overlay list / the
# no-home switch / MOD, MOD's /GS byte, FUNC offsets (cap, cookie SSR, flags, GS-copies mask, the param-shadow byte),
# StackPack offsets, the SYM fields (ssr kind tnum toff size acode fl6) and the overlay node's next
SLOT64_KEYS = ("this", "tfunc", "tovl", "tnohome", "tmod", "modgs", "cap", "cookie", "flags", "gscopy", "shadow",
               "nelem", "lod", "colours", "ncolours", "nparams", "num2sym", "sssr", "skind", "stnum", "stoff", "ssize",
               "sacode", "sfl6", "nnext")


def force_point(kind="reg"):
    """The build's c2force decision point for `kind` (dict: at, gr, best, regavail), or None if not ported."""
    t = c2build.get("force") if c2build.table() else FORCE14
    return (t or {}).get(kind)


# the flow points' numbers in c2trace.dll (force_flow)
FLOW_POINTS = (("tail", 1), ("walk", 2), ("size", 3), ("copy", 4), ("move", 5), ("jcchead", 6), ("dohead", 7),
               ("ftail", 8), ("cross", 9), ("cv", 10), ("cantcse", 11), ("copylim", 12), ("cseat", 13), ("pull", 14),
               ("noret", 15))
# c2force inline decisions (docs/c2/c2force.md "Inline"): the points' numbers in c2trace.dll (force_inline). Table key
# force.inline: top (Inline's entry), sict (ShouldInlineCallTuple's entry), icgd (InlCallGraphDecision's entry), cc
# (ConsiderCandidate's entry), cand (where SICT has the CANDIDATES), node / nfl (the callee SYM's call-graph node and
# flags offsets: the node is ready when bit 1 of the flags is set and bit 4 clear). 14.00.50727.762 (inline.obj):
FORCE14["inline"] = {"top": "10b69110", "sict": "10b69e90", "icgd": "10b6a040", "cc": "10b69860", "cand": "edi",
                     "node": "88", "nfl": "50"}
# cl 17.00 (inline.obj, x86_amd64): SICT takes the CANDIDATES in ecx and has another layout (layout: the call tuple's
# callee leaf, its kind, the SYM; the other leaf's chain; the depth's and limit's stack words), and the optional point
# nodeat (5): a probe after SICT's depth tests where nodeloc holds the call-graph node it goes on with (0: the IL-size
# path), which classifies a `yes` refusal (c2force.md "Inline decisions", x64)
INLINE_POINTS = (("top", 1), ("sict", 2), ("icgd", 3), ("cc", 4), ("nodeat", 5))
# c2force callee conventions (T41, docs/c2/c2force.md "Callee conventions"): MscRemoveDeadArguments' entry (14.00,
# misc.obj; f is its stack argument), where the knob writes the callee SSRs' register map and dead-parameter mask
FORCE14["conv"] = {"entry": "10b98da0", "end": "10b23a50"}   # end: EncProcessSymbols' entry (records put back
# before the function's symbols are encoded: it reads the callee records, and +0xb4 is not a register map to it)
# c2force frame alignment `pad` (docs/c2/c2force.md "Frame alignment"; 14.00 and 15.00 have `pad` only): points 3 to 7
# [VA, the FUNC's register (point 7: the SYM's)]: Lower after its node test, StkSetStackAlignment after it stored 4,
# MdmInsertEntryExit at its run-time-aligned test, MdmFixFrameAlignment at its node test (eax: the node), and
# MdmDetermineDoubleAlignAndFpo where it reads the node before the weighing; MdmFixFrameAlignment (s: __stdcall), the
# global "8-byte data" (g: a global VA), and the layout: FUNC's stack alignment, frame size, run-time-aligned byte and
# bit, flags word and has-a-call bit; SYM's node; the node's flags, padded bit, relies bit (c2trace.dll's fframel);
# func7: where point 7 finds the FUNC (a register, or sHEX: the dword at esp+HEX); dda: what the weighing after point 7
# reads, for the report's "c2's own" (score slots A,B,C: sHEX at esp, eHEX at ebp; the speed word G+O; the global H)
FORCE14["frame"] = {"points": [["10c3e6b3", "esi"], ["10bed0ca", "edx"], ["10c54027", "esi"], ["10c540cf", "edi"],
                               ["10c585f9", "esi"]],
                    "fix": "10c54070", "conv": "s", "data": "g10d0f870", "func7": "s3c",
                    "dda": "s20,s1c,s10|10d195cc+454|10d0dd9c",
                    "layout": ["48", "74", "52", "1", "ac", "800", "88", "b3", "200000", "100000"],
                    "onoff": {"entry": "10c57f80", "join": ["10c5404a", "esi"], "undo": ["10c53eb8", "edi", "ecx"],
                              "aflags": "b0", "abit": "80", "lalign": "20000000", "oy": "10d0d70c",
                              "gates": ["10d0d708", "!10d07a24", "10d0d71c"]}}
# frame `on` / `off` (onoff): MdmDetermineDoubleAlignAndFpo's entry (point 8; the FUNC is its stack argument), the
# join after MdmInsertEntryExit's MdmFixFrameAlignment call (point 9) [VA, the FUNC's register], its test of the node's
# hint before it takes the alignment away from a function without locals (point 10) [VA, the SYM's register, the
# node's register], the FUNC's second flags word and its aligned bit (0x180 is set there for `and esp, -8`), the
# first word's over-aligned-locals bit, the /Oy global and the three speed gates the routine tests before it weighs
# (! = must be 0)


def force_file(force=None):
    """The directive file c2trace.dll reads (env C2FORCE), or None. With C2FORCE_MORE (a second directive file:
    c2force's cross-block placement lines, docs/c2/c2force.md "Flow") the two are joined, C2FORCE's lines first, into
    one file named by its content, so every compile of a c2force run (the derive's too) gets those lines. `force` (a
    path, or False for none) is used instead of env C2FORCE: a caller that compiles from several threads (c2force's
    parallel trials) passes its file here rather than through the shared environment."""
    p = os.environ.get("C2FORCE") if force is None else (force or None)
    m = os.environ.get("C2FORCE_MORE")
    if m and os.path.isfile(m):
        import hashlib
        text = (open(p, errors="replace").read() if p else "").rstrip("\n") + "\n" + open(m, errors="replace").read()
        path = os.path.join(tempfile.gettempdir(), "c2force_more_%s.txt" % hashlib.sha256(text.encode()).hexdigest()[:16])
        if not os.path.exists(path):
            with open(path + ".%d" % os.getpid(), "w") as f:
                f.write(text)
            os.replace(path + ".%d" % os.getpid(), path)
        return path
    return os.path.abspath(p) if p else None
if c2build.table():           # another c2 build: its own toolchain copies and cave addresses (tools/c2builds/*.json)
    TRACE = c2build.toolchain(True)
    TBIN = c2build.tcpath(TRACE, "VC", "Bin")
    ORIG_C2 = c2build.orig_c2()
    CAVE_RVA, TEXT_HDR_VSIZE, ENTRY_RVA, IAT_LOADLIBRARYA = (int(c2build.get("patch")[k], 16) for k in (
        "cave_rva", "text_vsize", "entry_rva", "iat_loadlibrarya"))
    # optional: .text RVA minus file offset (0 when the file is section-aligned like 14.00), section count
    FILE_DELTA, NSEC = int(c2build.get("patch").get("file_delta", "0"), 16), int(c2build.get("patch").get("nsec", 5))
    LOADLIB_W = c2build.get("patch").get("loadlib") == "w"   # the IAT slot is LoadLibraryW (cl 17.00)
    NAME_RVA = int(c2build.get("patch").get("name_rva", "0"), 16)
    LOADLIB_EXW = c2build.get("patch").get("loadlib") == "exw"   # LoadLibraryExW (the Xbox 360 cross c2)
    DEFAULT_HOOKS = c2build.hooks("default", DEFAULT_HOOKS)

DLL_SRC = r'''/* c2trace.dll: in-process function-entry/exit tracer for c2.dll (VS2005 SP1).
 * Loaded by a cave at the patched c2.dll's entry point. Reads a hook list from %C2TRACE_CFG%,
 * writes 5-byte JMP detours into c2's .text, logs to %C2TRACE_LOG%. Does nothing if C2TRACE_CFG is unset.
 *
 * Config (text, one directive per line, '#' comments):
 *   hook <id> <rva-hex> <steal> <exit 0|1>   steal = bytes of whole, position-independent prologue instrs (>=5)
 *   e <spec>      value logged at entry of the last hook
 *   x <spec>      value logged at exit of the last hook (only if exit=1)
 *   i <len> <kind> <cc> <target-rva>   (optional, after hook) one displaced instruction; kind 0 copy verbatim,
 *                 1 jcc (cc = condition nibble), 2 jmp, 3 call: re-encoded rel32 to target
 *   max <n>       stop logging after n events
 *   func <text>   (repeatable) log only while the decorated name of the function being compiled contains every
 *                 <text> (read at [[[_CurFunc]+0]+4]; `set curfunc <VA>` for another build); logs "# func <n>"
 *   begin <id>, named <id2> <spec>, bfunc <text> (repeatable)   the same filter where c2 has not named the function
 *                 yet (symkeys: keys are handed out from SymInit on, _CurFunc is set later): an entry of hook <id>
 *                 (SymInit) starts a function on its thread, the first entry of hook <id2> after it (the IL reader, whose
 *                 argument is the function's front-end symbol) gives its name, <spec>. Every event of a function whose
 *                 name lacks a <text> is dropped, from its start; logs "# byfunc <n>" once and "# other <name>" for each
 *                 function dropped
 *   ilmax <n>     cap on tuples per '%' IL dump (default 2000000; env C2TRACE_ILMAX on the Python side)
 *   set <name> <hex>  another c2 build (tools/c2build.py): base = preferred image base, regname / opname = the
 *                 _RegName / _TupOpcodeName tables, opcount = entries in the latter, blk / len / mem = tuple layout
 *                 (extended dump only: ext / extin / labtup / labsym / brcc / qcc / casen / casenx / fcoff / fc64 / fcp / ssrn /
 *                 ehop / ulabop, see dumpilx; its tuple and leaf fields follow the plain dump's lop / lkind / lsrc ..);
 *                 fename 1 = the plain dump prints a CODEADDR leaf by the front end's symbol: a label
 *                 (sym+labtup is a LABEL tuple) as L<tuple>, any other as the name at sym+ssrn (13.10, 19.38;
 *                 logs "# fename 1")
 *   op <hex> <name>   name of an opcode the build's own table lacks (after `set opcount`)
 *   set ilpas <off>  memory leaves also print "@<hex word at leaf+off>" (the PAS index; loadcse.py); logs "# ilpas"
 *   set fpdump 1 writes "# fpdump 1" (this DLL has the '&' dump); set bbin / bbstk: its BB offsets (13.10: 48, 60)
 * spec := base { '>' off } [ '#' n ]
 *   base: eax ecx edx ebx esp ebp esi edi | sN (stack word N at entry: s0 = return address, s1 = first stack arg)
 *         | aN (entry stack word N, saved, usable at exit) | gHEX (c2 VA, e.g. a global; rebased if c2 moved)
 *         | tHEX (offset HEX in the calling thread's static TLS block of c2.dll, [[fs:0x2c] + 4*[_tls_index]]:
 *           cl 17.00 keeps its per-function state there; needs `set tlsidx <VA of __tls_index>`)
 *   '>off' replaces v with dword [v+off] (off hex or decimal, may be negative)
 *   '~HEX' replaces v with dword [HEX + 4*v] (HEX a c2 VA of a pointer/word table, rebased)
 *   '#n'   logs n dwords starting at address v instead of v itself;  '$' logs the C string at v
 *   '%'    v is a tuple: dump the tuple stream from it as "T ..." lines after the event (IL dump)
 *   '!'    the same for the one tuple v.  T I lines: T I <tuple> <opcode> <line offset> <+0x1c byte> | dst <- src
 *   '%+' '!+'  the extended dump (dumpilx below): the same lines plus notes after " ;" and the P/C/A line kinds
 *   '&'    v is a tuple: the x87 view of the stream from it as "T X" lines (dumpfp below; cl 13.10 layout)
 *   '*N'   v is a list (next at +0): logs words +8 and +0xc of up to N nodes, "[b e b e ..]" (NColor ranges);
 *          '*N:W' word +W of each node, '*N:W1:W2' two words, '*N:W1:W2:NX' next pointer at +NX
 * Log lines:  E <seq> <depth> <id> eax ecx edx ebx ebp esi edi esp | specs...
 *             X <seq> <depth> <id> eax edx | specs...
 */
#ifdef C2T_NOSDK      /* no Windows SDK (Visual C++ 2012 from Microsoft's ISO alone): what this file uses of it, x86 */
#include <stdarg.h>
typedef unsigned long DWORD; typedef unsigned short WORD; typedef unsigned char BYTE; typedef int BOOL; typedef long LONG;
typedef void *LPVOID, *PVOID, *HANDLE, *HMODULE, *HINSTANCE; typedef unsigned long ULONG_PTR, SIZE_T;
#define WINAPI __stdcall
#define TRUE 1
#define MAX_PATH 260
#define DLL_PROCESS_DETACH 0
#define DLL_PROCESS_ATTACH 1
#define GENERIC_WRITE 0x40000000
#define FILE_SHARE_READ 1
#define CREATE_ALWAYS 2
#define INVALID_HANDLE_VALUE ((HANDLE)(long)-1)
#define HEAP_ZERO_MEMORY 8
#define MEM_COMMIT 0x1000
#define PAGE_EXECUTE_READWRITE 0x40
#define PAGE_READWRITE 4
#define EXCEPTION_EXECUTE_HANDLER 1
#define EXCEPTION_CONTINUE_SEARCH 0
typedef struct { DWORD ControlWord, StatusWord, TagWord, ErrorOffset, ErrorSelector, DataOffset, DataSelector;
                 BYTE RegisterArea[80]; DWORD Cr0NpxState; } FLOATING_SAVE_AREA;
typedef struct { DWORD ContextFlags, Dr0, Dr1, Dr2, Dr3, Dr6, Dr7; FLOATING_SAVE_AREA FloatSave;
                 DWORD SegGs, SegFs, SegEs, SegDs, Edi, Esi, Ebx, Edx, Ecx, Eax, Ebp, Eip, SegCs, EFlags, Esp, SegSs;
                 BYTE ExtendedRegisters[512]; } CONTEXT;
typedef struct _EXCEPTION_RECORD { DWORD ExceptionCode, ExceptionFlags; struct _EXCEPTION_RECORD *ExceptionRecord;
                 PVOID ExceptionAddress; DWORD NumberParameters; ULONG_PTR ExceptionInformation[15]; } EXCEPTION_RECORD;
typedef struct { EXCEPTION_RECORD *ExceptionRecord; CONTEXT *ContextRecord; } EXCEPTION_POINTERS;
typedef struct { PVOID DebugInfo; LONG LockCount, RecursionCount; HANDLE OwningThread, LockSemaphore;
                 ULONG_PTR SpinCount; } CRITICAL_SECTION;
typedef char c2t_ctx_size[sizeof(CONTEXT) == 716 && sizeof(CRITICAL_SECTION) == 24 ? 1 : -1];
__declspec(dllimport) PVOID WINAPI GetProcAddress(HMODULE, const char *);
__declspec(dllimport) BOOL WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE WINAPI CreateFileA(const char *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL WINAPI DisableThreadLibraryCalls(HMODULE);
__declspec(dllimport) void WINAPI InitializeCriticalSection(CRITICAL_SECTION *);
__declspec(dllimport) void WINAPI EnterCriticalSection(CRITICAL_SECTION *);
__declspec(dllimport) void WINAPI LeaveCriticalSection(CRITICAL_SECTION *);
__declspec(dllimport) BOOL WINAPI FlushInstructionCache(HANDLE, const void *, SIZE_T);
__declspec(dllimport) HANDLE WINAPI GetCurrentProcess(void);
__declspec(dllimport) DWORD WINAPI GetCurrentThreadId(void);
__declspec(dllimport) DWORD WINAPI GetEnvironmentVariableA(const char *, char *, DWORD);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleA(const char *);
__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) LPVOID WINAPI HeapAlloc(HANDLE, DWORD, SIZE_T);
__declspec(dllimport) BOOL WINAPI TerminateProcess(HANDLE, unsigned int);
__declspec(dllimport) LPVOID WINAPI VirtualAlloc(LPVOID, SIZE_T, DWORD, DWORD);
__declspec(dllimport) BOOL WINAPI VirtualProtect(LPVOID, SIZE_T, DWORD, DWORD *);
__declspec(dllimport) BOOL WINAPI WriteFile(HANDLE, const void *, DWORD, DWORD *, void *);
long __cdecl _InterlockedIncrement(long volatile *);
#pragma intrinsic(_InterlockedIncrement)
#define InterlockedIncrement _InterlockedIncrement
#else
#include <windows.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#define MAXHOOK 128
#define MAXSPEC 96            /* specs per hook (was 12; c2ncol --export logs 73 at one probe) */
#define MAXDEPTH 4096
#define NSAVE 8

typedef struct { DWORD edi, esi, ebp, esp, ebx, edx, ecx, eax, eflags, slot; } Regs;  /* pushfd;pushad image */

#define MAXDER 12             /* '>' / '~' steps per spec (was 6: longer PREF-chain specs were cut short) */
typedef struct { int base; DWORD idx; int nder; int der[MAXDER]; char tbl[MAXDER]; int n; int w1, w2, nx; } Spec; /* base: 0..7 reg, 8 s, 9 a, 10 g, 11 t */
/* One cl process, several files (`cl a.cpp b.cpp ..`; docs/c2/c2force.md "Several files in one process"): c2.dll is
 * loaded once and _InvokeCompilerPassW is called once per file, so every variable of this file would carry from one
 * file into the next. None can: every variable defined below, function-local ones too, is in the sections .c2td / .c2tb,
 * which are copied once after install() and copied back as a whole at each _InvokeCompilerPassW entry (batch_enter).
 * What must outlive a file is in the one struct `bt` (and only there), in the compiler's own .bss; check_statics in
 * tools/c2trace.py reads the object file and stops the build when anything else of ours is outside the two sections. */
#if !defined(_MSC_VER) || _MSC_VER >= 1310
#define C2T_BATCH 1
#endif
#define BTMAX 4096
static struct {
    HMODULE hi;                          /* this DLL */
    HANDLE logf;                         /* the log, one per process */
    CRITICAL_SECTION lk; int lkinit;     /* held by the hook that copies the sections back */
    BYTE *base;                          /* c2.dll */
    int on, hook, sec, nsec, n, in;      /* the cfg has a `batch` line; its hook; the running file's `file` line (0: none);
                                          * files so far; 1 inside _InvokeCompilerPassW */
    BYTE *at[2], *copy[2]; DWORD size[2];
    unsigned __int64 seen[BTMAX];        /* the names compiled so far: the k-th run of a name takes its k-th `file` line */
    unsigned short **argp[3], *arg[3], text[3][1100]; int narg;   /* c2's arguments that were replaced (-Fo, -Fa) */
} bt;
#ifdef C2T_BATCH
#pragma data_seg(".c2td")
#pragma bss_seg(".c2tb")
#endif
static DWORD delta;            /* actual c2 base - imgbase */
static DWORD TLSIDX;           /* `set tlsidx <VA>`: c2.dll's __tls_index (cl 17.00); base 't' and `set curfunctls` */
static int readd(DWORD a, DWORD *v);
static DWORD tlsarray(void) {  /* the TEB's ThreadLocalStoragePointer (fs:[0x2c]); inline asm: cl 13.10 has no
                                * __readfsdword */
    DWORD a;
    __asm mov eax, fs:[0x2c]
    __asm mov a, eax
    return a;
}
static DWORD tlsblock(void) {  /* c2.dll's TLS block of the calling thread, 0 if unknown */
    DWORD idx, b;
    if (!TLSIDX || !readd(TLSIDX + delta, &idx) || !readd(tlsarray() + 4 * idx, &b)) return 0;
    return b;
}
static DWORD imgbase = 0x10b00000, REGNAME = 0x10cec7b8, OPNAME = 0x10ceb3d8;   /* 14.00.50727.762; `set` changes them */
static DWORD OPCOUNT = 0xffffffff;   /* entries in the opcode-name table (13.10: machine opcodes only) */
/* tuple layout, `set blk|len|mem`: BLOCK tuple's BB*, an instruction's encoded-length byte, a memory operand's
 * {sym, disp, base leaf, index leaf} (13.10: 0x18, 0x16, 0x2c) */
static int LBLK = 0x20, LLEN = 0x1c, LMEM = 0x24;
static char opx[1024][20];     /* `op <hex> <name>`: names of opcodes >= OPCOUNT (`set opcount 0`: of every opcode,
                                * for a build whose c2.dll has no name table: the Xbox 360 cross c2) */
typedef struct {
    int id; DWORD rva; int steal; int exitp; int ne, nx;
    int ni; int ilen[8], kind[8], cc[8]; DWORD tgt[8];   /* displaced instrs: kind 0 copy, 1 jcc, 2 jmp, 3 call */
    Spec e[MAXSPEC], x[MAXSPEC];
} Hook;
typedef struct { int hook; DWORD esp; DWORD ret; DWORD save[NSAVE]; DWORD tid; int d; } Frame;

static Hook hooks[MAXHOOK];
static int nhooks;
/* Threads: cl 17.00's c2 generates code on worker threads (4 by default). Frames come from one pool (an exit stub's
 * slot number is global), each tagged with its thread and that thread's depth; both handlers run under one lock;
 * a "# thread N" line (N = order of first appearance) precedes an event of another thread than the previous event's
 * (none before the first event, so a single-threaded log is as before). */
static Frame frames[MAXDEPTH];      /* tid 0 = free */
#define MAXTHR 64
static DWORD tids[MAXTHR]; static int tdep[MAXTHR], ntids, lastthr = -1;
/* Name limits, the same in tools/c2force.py (FUNC_MAX, VAR_MAX): FNMAX - 1 characters for a function's decorated name
 * (a directive's FUNC, a `func` filter, c2's name of the function being compiled: fcurname) and for a string an event
 * logs (`$` fields: names the readers take directives' FUNC from); VNMAX - 1 for a VAR (a web's, a frame element's or a
 * temp's name) in a directive and as read from c2. 4096 is the front end's own limit for a decorated name (warning
 * C4503: a longer one is cut), so no function has a longer one; std::map instantiations reach 1,100 and more.
 * A longer FUNC or VAR is one `bad` line, not a name cut short that never matches. FNS is FNW as text, for a
 * scanf width ("%" FNS "s" into a char[FNMAX]). The directive tables hold a pointer to the name (fnkeep), not FNMAX
 * bytes a line: they are cleared for every file of a batch. */
#define FNW 4096
#define FNMAX (FNW + 1)
#define FNSTR2(x) #x
#define FNSTR(x) FNSTR2(x)
#define FNS FNSTR(FNW)
#define VNMAX 256
typedef struct FnName { struct FnName *next; DWORD h; char s[1]; } FnName;
static FnName *fnnames[1024];
static const char *fnkeep(const char *s) {     /* the one kept copy of a function's name (a name c2 cannot have: no memory) */
    DWORD h = 2166136261u; const char *p; FnName *f; size_t n;
    for (p = s; *p; p++) h = (h ^ (BYTE)*p) * 16777619u;
    for (f = fnnames[h & 1023]; f; f = f->next) if (f->h == h && !strcmp(f->s, s)) return f->s;
    n = (size_t)(p - s);
    f = (FnName *)HeapAlloc(GetProcessHeap(), 0, sizeof *f + n);
    if (!f) return " ";
    f->h = h; memcpy(f->s, s, n + 1);
    f->next = fnnames[h & 1023]; fnnames[h & 1023] = f;
    return f->s;
}
/* #k (reg, ncol, scratch, fpreg, spill): VAR#k is the k-th sighting of VAR in the function (a colouring, a region, a
 * pick, an insert, a SpillObvious look), counted by every line of that VAR whatever the line order (audit B3). For a
 * sighting the line whose #k it is decides, else the first plain line (no #k) of the name: `x edi` with `x#2 esi`
 * gives the second sighting esi and every other edi, in either order. FPICKS(d, pass): pass 0 a line's own #k, pass 1
 * a plain line. */
#define FPICKS(d, pass) ((pass) ? !(d)->nth : (d)->nth == (d)->seen)
static void out(const char *fmt, ...);
static int thr(void) {             /* this thread's ordinal; logs the change of thread */
    DWORD t = GetCurrentThreadId(); int i;
    for (i = 0; i < ntids && tids[i] != t; i++) ;
    if (i == ntids && ntids < MAXTHR) tids[ntids++] = t;
    if (i >= MAXTHR) i = MAXTHR - 1;
    return i;
}
/* The first logged event gets a header too when its thread is not ordinal 0: ordinals count threads whose events the
 * `func` filter dropped, and readers take an unlabelled first block as thread 0 (constregs' 17.00 reader paired
 * one function's candidate with another's uses that way). A single-threaded log is unchanged. */
static void thrmark(int i) { if (i != lastthr && (lastthr >= 0 || i != 0)) out("# thread %d\n", i); lastthr = i; }
static unsigned long seq, maxev = 0xffffffff;
static char buf[1 << 17];
static int blen;
static int eachflush;
static BYTE *exits;           /* per-depth exit stubs */

/* The log's size cap (C2TRACE_MAXLOG_MB, default 4096): a forced choice c2 cannot take can leave it looping, a traced
 * event at a time, until the disk is full (M&B Agent::shoot 0x44e2b0: one fpreg trial's log grew to 33 GB). Past the
 * cap the log gets `# log cap reached` and the compile is ended (exit status 0xc2, LOGCAP_RC in c2trace.py). */
static unsigned __int64 logtotal, logcap;
static int bgtail = -1;       /* `begin`: the thread whose function's undecided first lines end buf (-1: none) */
static void flush(void) {
    DWORD w;
    bgtail = -1;
    if (blen && bt.logf != INVALID_HANDLE_VALUE) {
        WriteFile(bt.logf, buf, blen, &w, NULL);
        logtotal += (DWORD)blen;
        if (logcap && logtotal > logcap) {
            char m[160]; int k = _snprintf(m, sizeof m, "\n# log cap reached: %lu MB (C2TRACE_MAXLOG_MB); the compile "
                                           "is stopped\n", (DWORD)(logtotal >> 20));
            if (k > 0) WriteFile(bt.logf, m, (DWORD)k, &w, NULL);
            CloseHandle(bt.logf);
            TerminateProcess(GetCurrentProcess(), 0xc2);
        }
    }
    blen = 0;
}
static void out(const char *fmt, ...) {
    va_list ap; int n;
    if (blen > (int)sizeof buf - 40000) flush();    /* room for a long line (a 256-element corder) */
    va_start(ap, fmt);
    n = _vsnprintf(buf + blen, sizeof buf - blen - 1, fmt, ap);
    va_end(ap);
    if (n > 0) blen += n;
}

/* The first 64 KB are never mapped (Windows reserves them): a NULL-based read fails here without the fault, which
 * under wine is a signal and an exception dispatch (0.18 ms each, measured): a chain through a NULL pointer (symkeys'
 * sortx hook: ~60 per event) made Mount & Blade agent_logic.cpp's trace minutes slower. Same result as the fault. */
static int readd(DWORD a, DWORD *v) {
    if (a < 0x10000) return 0;
    __try { *v = *(DWORD *)a; return 1; } __except (EXCEPTION_EXECUTE_HANDLER) { return 0; }
}

static const char *regn[8] = { "edi", "esi", "ebp", "esp", "ebx", "edx", "ecx", "eax" };

static DWORD pend_il; static int pend_max; static int ilmax = 2000000;
static int pend_x;            /* '%+' / '!+': extended dump (dumpilx) */
static DWORD pend_fp;         /* '&': x87 view (dumpfp, 13.10 FPColor) */
static DWORD pend_g;          /* '^': globreg view (dumpg: split pieces, docs/c2/regalloc.md 3.6.11) */
static int sval(Spec *s, Regs *r, DWORD *stk, Frame *f, DWORD *pv) {   /* a spec's value; 0: a word that is not mapped */
    DWORD v = 0; int j, ok = 1;
    if (s->base < 8) v = ((DWORD *)r)[s->base];
    else if (s->base == 8) ok = stk ? readd((DWORD)(stk + s->idx), &v) : 0;
    else if (s->base == 10) v = s->idx + delta;
    else if (s->base == 11) ok = (v = tlsblock()) != 0 ? (v += s->idx, 1) : 0;
    else ok = f && s->idx < NSAVE ? (v = f->save[s->idx], 1) : 0;
    for (j = 0; ok && j < s->nder; j++)
        ok = s->tbl[j] ? readd((DWORD)s->der[j] + delta + 4 * v, &v) : readd(v + s->der[j], &v);
    *pv = v;
    return ok;
}
static void emit(Spec *s, int ns, Regs *r, DWORD *stk, Frame *f) {
    int i, k;
    for (i = 0; i < ns; i++) {
        DWORD v;
        if (!sval(&s[i], r, stk, f, &v)) { out(" ?"); continue; }
        if (s[i].n <= -2 && s[i].n >= -5) { out(" IL"); pend_il = v; pend_x = s[i].n < -3; pend_max = s[i].n & 1 ? 1 : ilmax; continue; }
        if (s[i].n == -6) { out(" FP"); pend_fp = v; continue; }
        if (s[i].n == -7) { out(" GV"); pend_g = v; continue; }
        if (s[i].n <= -100) {      /* '*N': a list from v (next at +0): words +8 and +0xc of up to N nodes */
            DWORD a = v, b, c; int m = 0;
            out(" [");
            while (a && m < -s[i].n - 100 && readd(a + s[i].w1, &b) && (s[i].w2 < 0 || readd(a + s[i].w2, &c))) {
                if (s[i].w2 < 0) out(m ? " %x" : "%x", b); else out(m ? " %x %x" : "%x %x", b, c);
                m++;
                if (!readd(a + s[i].nx, &a)) break;
            }
            out("]"); continue;
        }
        if (s[i].n < 0) {           /* '$': C string at v */
            char c[FNMAX]; int m = 0; DWORD w = 0;
            while (m < FNMAX - 1 && readd(v + m, &w) && (c[m] = (char)w) != 0) { if (c[m] <= ' ' || c[m] > '~' || strchr("[]|\"", c[m])) c[m] = '.'; m++; }
            c[m] = 0; out(" \"%s\"", c);
        } else if (s[i].n) {
            out(" [");
            for (k = 0; k < s[i].n; k++) { DWORD w; if (readd(v + 4 * k, &w)) out(k ? " %x" : "%x", w); else out(k ? " ?" : "?"); }
            out("]");
        } else out(" %x", v);
    }
}


static int rstr(DWORD a, char *c, int max) {
    int m = 0; DWORD w = 0;
    while (m < max - 1 && readd(a + m, &w) && (c[m] = (char)w) != 0) { if (c[m] <= ' ' || c[m] > '~') c[m] = '.'; m++; }
    c[m] = 0; return m;
}
static BYTE rb(DWORD a) { DWORD w = 0; readd(a, &w); return (BYTE)w; }
static DWORD rd(DWORD a) { DWORD w = 0; readd(a, &w); return w; }
/* `func <text>` (repeatable) + `set curfunc <c2 VA of _CurFunc>`: log only while the function being compiled is
 * named so: an event is written (and counted for `max`) only when the decorated name at [[[_CurFunc]+0]+4] contains
 * every <text>. Without `func` lines everything is logged as before. Hooks keep running either way (exit frames are
 * still tracked), so the filter changes the log only. c2trace.py writes it from C2TRACE_FUNC or run_trace(func=). */
#define MAXFF 4
static char ffilt[MAXFF][FNMAX]; static int nffilt; static DWORD CURFUNC = 0x10d123ac;
static DWORD CURFUNCTLS;       /* `set curfunctls <off>`: _CurFunc is at this offset of the TLS block (cl 17.00) */
static int CFNAME = 4;         /* `set cfname <off>`: the name pointer's offset in [FUNC+0] (13.00.9044: 0x18) */
static int idch(char c) { return isalnum((BYTE)c) || c == '_' || c == '$'; }
/* A filter is a substring of the decorated name (callers rely on prefixes: `--func _` = every C function, `_c_`,
 * `cr_`). One written `=pat` matches only as whole name parts: where pat begins (ends) with an identifier character,
 * the character before (after) the match must not be one, so `=n7` matches ?n7@@.. / _n7 / @n7@8 but not ?n7w@@..
 * or ?my_n7@@..; the leading `_` of a C name counts as decoration. */
static int namehas(const char *nm, const char *pat) {
    const char *p = nm; size_t n;
    if (*pat != '=') return strstr(nm, pat) != NULL;
    pat++; n = strlen(pat);
    if (!n) return 1;
    while ((p = strstr(p, pat)) != NULL) {
        int okb = !idch(pat[0]) || p == nm || !idch(p[-1]) || (p - 1 == nm && p[-1] == '_');
        int oka = !idch(pat[n - 1]) || !idch(p[n]);
        if (okb && oka) return 1;
        p++;
    }
    return 0;
}
static int infunc(void) {
    char nm[FNMAX]; DWORD f, s, n; int i, m = 0;
    if (!nffilt) return 1;
    if (!readd(CURFUNCTLS ? tlsblock() + CURFUNCTLS : CURFUNC + delta, &f) || !f || !readd(f, &s) || !s || !readd(s + CFNAME, &n) || !n) return 0;
    while (m < (int)sizeof nm - 1 && readd(n + m, &f) && (nm[m] = (char)f) != 0) m++;
    nm[m] = 0;
    for (i = 0; i < nffilt; i++) if (!namehas(nm, ffilt[i])) return 0;
    return 1;
}
/* `begin` / `named` / `bfunc` (top of this file): the function filter of a trace whose events start before _CurFunc names
 * the function. Per thread (cl 17.00 compiles functions side by side): BG_ALL before its first function, or one whose
 * name cannot be read: logged; BG_HEAD between `begin` and `named`: logged, and cut from buf again when the name does
 * not match (if the head is still its tail: no flush, no other thread's line since; else it stays, a function without
 * a name, which the readers drop); BG_KEEP; BG_DROP: nothing is read or formatted and no exit is hooked, but seq
 * counts what a full log would, so a kept function's lines are a full log's lines. */
enum { BG_ALL, BG_HEAD, BG_KEEP, BG_DROP };
static int BGID = -1, BGNAMEID = -1, BGHOOK = -1, BGNAME = -1;
static Spec bgspec;
static char bfilt[MAXFF][FNMAX]; static int nbfilt;
static int bgst[MAXTHR], bgmark, bglast;
static void bgbegin(int me) {
    if (blen > (int)sizeof buf - 60000) flush();
    bgst[me] = BG_HEAD; bgtail = me; bgmark = blen; bglast = lastthr;
}
static void bgnamed(int me, Regs *r, DWORD *stk) {
    char nm[FNMAX]; DWORD v; int i;
    bgst[me] = BG_ALL;
    if (!sval(&bgspec, r, stk, NULL, &v) || !v || !rstr(v, nm, sizeof nm)) return;
    bgst[me] = BG_KEEP;
    for (i = 0; i < nbfilt; i++) if (!namehas(nm, bfilt[i])) bgst[me] = BG_DROP;
    if (bgst[me] == BG_KEEP) return;
    if (bgtail == me) { blen = bgmark; lastthr = bglast; }
    out("# other %s\n", nm);
    flush();                         /* (one line a function: the tools read how far c2 is from the growing log) */
}
/* IL layout (`set`; defaults = 14.00). Tuple: next / opcode / kind byte / flags byte / line word / src, dst lists /
 * type word; leaf: payload, second payload; SYM: name record, kind byte, number; kind numbers are mapped to the
 * 14.00 ones by `kind <native> <14.00>` lines (cl 17.00: a vtable at +0 moves every field). `set ilraw N` adds a
 * "T R <addr> <N words>" line after each tuple and leaf: the raw words a new layout is read from. */
static int LNEXT = 0, LOP = 4, LKIND = 8, LFLG = 9, LLINE = 0x14, LSRC = 0x28, LDST = 0x2c, LTYW = 0x0a;
static int LPAY = 0x18, LPAY2 = 0x1c, SNAME = 0, SKIND = 4, SNUM = 0x1c, ILRAW = 0;
static int LICON = -1, SNSTR = 4;   /* `set licon` ICONST value offset (-1: lpay), `set snstr` name pointer in the name
                                    * record (13.00.9044: 0x18 and 0x18) */
static int LMD = -1, LMB = -1, LMI = -1, LMS = 0x14;
static int ILNUM = 0;          /* `set ilnum <off>` (env C2TRACE_ILNUM): "T N <tuple> <word at +off>" after each T I line */  /* memory leaf disp / base / index (-1: LMEM+4/+8/+12), scale byte */
static BYTE kmap[256]; static int kmapset;
static BYTE kindof(DWORD t) { BYTE k = rb(t + LKIND); return kmapset ? kmap[k] : k; }
static void rawwords(DWORD a) {
    int i;
    if (!ILRAW) return;
    out("T R %x", a);
    for (i = 0; i < ILRAW; i++) out(" %x", rd(a + 4 * i));
    out("\n");
}
static void symname(DWORD x) {
    char c[64]; BYTE k;
    if (!x) { out("0"); return; }
    k = rb(x + SKIND);
    if (k == 1) { rstr(rd(REGNAME + delta + 4 * rd(x + SNUM)), c, sizeof c); out("%s", c); return; }
    if (k == 2) { out("^"); x = rd(x + SNAME); if (!x) { out("?"); return; } k = rb(x + SKIND); }
    if (rd(x + SNAME) && rstr(rd(rd(x + SNAME) + SNSTR), c, sizeof c)) out("%s", c);
    else out("%c%d", k == 3 ? 't' : k == 0xd ? 'k' : 's', rd(x + SNUM));
}
static int LEXT = 0x30, LLABT = 0x33, LBRCC = 0x0a, LQCC = -1, LFC = 0x18, FCDBG = 0, CASEDBG = 0;   /* extended dump layout, below */
static int SSRN = 4;           /* `set ssrn <off>`: the name pointer in a front-end symbol (CODEADDR leaf, label; the VC6
                                * back ends 12.00.8966 / 13.00.9044: 0x18) */
static int FCP = 0;            /* `set fcp 1`: an FCONST leaf holds a pointer to its 80-bit value at `fcoff` (VC6) */
static int FENAME = 0;         /* `set fename 1` (13.10, 19.38): CODEADDR leaves print a label as L<tuple>, else the name at ssrn */
static int ILPAS = 0;          /* `set ilpas <off>` (env C2TRACE_ILPAS): memory leaves also print "@<word at leaf+off>",
                                * the INDIR points-at-set index (14.00: +0x1c); 0 = off, the dump is unchanged */
static int cdname(DWORD s) {   /* a CODEADDR leaf: its symbol is the front end's, name pointer at `ssrn` ([sym+0] is not a
                                * name record there); a label's SSR+`labtup` is its LABEL tuple */
    char c[80]; DWORD p, t;
    if (!s) return 0;
    t = rd(s + LLABT);
    if (t && kindof(t) == 27) { out("L%x", t); return 1; }   /* branch target: the L line's tuple */
    p = rd(s + SSRN);
    if (!p || !rstr(p, c, sizeof c) || !(c[0] == '_' || c[0] == '?' || c[0] == '@' || isalpha((BYTE)c[0]))) return 0;
    out("%s", c); return 1;
}
static int PASDUMP = 0;
static void symhome(DWORD v, BYTE lk) {   /* pasdump: "~<kind>.<+5 flags>.<leaf kind>.<frame loc>.<size>.<base>" of a symbol
                                           * view: loc = home of the base (+0x28 for kind 3, else [[base]+0x18]) plus
                                           * the view's offset minus the base's (ItfSymsPartialInterf) */
    DWORD b = rd(v + 8), home;
    if (!v) return;
    home = rb(v + 4) == 3 ? rd(b + 0x28) : rd(rd(b) + 0x18);
    out("~%x.%x.%x.%x.%x.%x", rb(v + 4), rb(v + 5), lk, home + rd(v + 0x24) - rd(b + 0x24), rd(v + 0x20), b);
}
static int ILVIEW = 0;         /* `set ilview 1` (env C2TRACE_ILVIEW): a register leaf whose +0x1c is another symbol (not a
                               * physical register, not c2's candidate mark) prints as "a~b": a read as a view of b */
static int fd_inimg(DWORD p);
static void leaf(DWORD l) {
    BYTE k = kindof(l);
    DWORD a, b;
    switch (k) {
    case 1: a = rd(l + LPAY); b = rd(l + LPAY2);
            if (b && b != a && rb(b + SKIND) == 1) { symname(b); out("="); }
            symname(a);
            if (ILVIEW && b && b != a && rb(b + SKIND) != 1 && !fd_inimg(b)) { out("~"); symname(b); }
            break;
    case 4: if (FENAME && cdname(rd(l + LPAY))) { if (PASDUMP) symhome(rd(l + LPAY), k); break; }  /* fall through */
    case 2: case 3: symname(rd(l + LPAY)); if (PASDUMP) symhome(rd(l + LPAY), k); break;
    case 7: out("%d", rd(l + (LICON < 0 ? LPAY : LICON))); break;
    case 9: out("fconst"); break;
    case 5: case 6:
        out("[");
        if (rd(l + LMEM)) { symname(rd(l + LMEM)); out("+"); }
        if (rd(l + (LMB < 0 ? LMEM + 8 : LMB))) { leaf(rd(l + (LMB < 0 ? LMEM + 8 : LMB))); out("+"); }
        if (rd(l + (LMI < 0 ? LMEM + 12 : LMI))) { leaf(rd(l + (LMI < 0 ? LMEM + 12 : LMI))); out("*%d+", 1 << (rb(l + LMS) & 15)); }
        out("%d]", (int)rd(l + (LMD < 0 ? LMEM + 4 : LMD)));
        if (ILPAS) out("@%x", rd(l + ILPAS));
        break;
    case 11: out("regset"); break;
    case 12: out("pas%d", rd(l + LPAY)); break;
    default: out("k%d", rb(l + LKIND));
    }
    out(":%x", rd(l + LTYW) & 0xffff);
}
static void oplist(DWORD l) {
    int n = 0;
    while (l && n++ < 16) { out(" "); leaf(l); l = rd(l + LNEXT); }
}
static int ILSYMW = 0;         /* `set ilsymw N` (env C2TRACE_ILSYMW): with ilraw, "T S <sym> <N words>" after each leaf's
                               * T R line: the words of the leaf's symbol (leaf + lpay; "T S 0" without one) */
static void rawlist(DWORD l) {
    int n = 0, i; DWORD s;
    while (ILRAW && l && n++ < 16) {
        rawwords(l);
        if (ILSYMW) {
            s = rd(l + LPAY);
            out("T S %x", s);
            for (i = 0; s && i < ILSYMW; i++) out(" %x", rd(s + 4 * i));
            out("\n");
        }
        l = rd(l + LNEXT);
    }
}
/* PASDUMP: `set pasdump 1` (env C2TRACE_PASDUMP): after each IL dump, the alias data ItfPasInterf /
                                * ItfIsMemberOfPas read (tools/dagsim.py): "T P next <NextPasIndex> <PtrValueSensitivity>
                                * <NumDummyIndices> <UnknownGlobMemSym> <KnownGlobMemSym>", "T P map <idx> <parent> <vn>
                                * <size> <off>" (PASMap rows, idx >= NextPasIndex), "T P set <idx> <sym>/<kind>/<+5>:<name>.."
                                * (PointsAtSets[idx] members; a kind-0xc member's +0x34 list follows in {}), "T P bv <idx> <words>"
                                * (PointsAtSetBvs[idx], the sets ItfPasInterf intersects) */
static DWORD PAS_NEXT, PAS_SENS, PAS_NDUMMY, PAS_UGM, PAS_KGM, PAS_MAP, PAS_NMAP, PAS_SETS, PAS_BVS, PAS_PSP, PAS_OVL;
static void pasmember(DWORD s) {
    out(" %x/%x/%x:", s, rb(s + 4), rb(s + 5)); symname(s);
}
static void pasdump(void) {
    DWORD next, map, nmap, sets, i, l, m; int n, k;
    if (!PAS_NEXT || !PAS_SETS) return;
    next = rd(PAS_NEXT + delta); map = rd(PAS_MAP + delta); nmap = rd(PAS_NMAP + delta); sets = rd(PAS_SETS + delta);
    out("T P next %x %x %x %x %x\n", next, rb(PAS_SENS + delta), rd(PAS_NDUMMY + delta), rd(PAS_UGM + delta),
        rd(PAS_KGM + delta));
    for (i = 0; map && i < nmap && i < 8192; i++)
        out("T P map %x %x %x %x %x\n", next + i, rd(map + 16 * i), rd(map + 16 * i + 4), rd(map + 16 * i + 8),
            rd(map + 16 * i + 12));
    if (PAS_PSP) out("T P psp %x\n", rd(PAS_PSP + delta));
    for (l = PAS_OVL ? rd(PAS_OVL + delta) : 0, n = 0; l && n < 4096; l = rd(l + 16), n++) {   /* _OverlayList */
        out("T P ovl %x %x", rd(l), rd(l + 4));
        for (m = rd(l + 8), k = 0; m && k < 256; m = rd(m), k++) { pasmember(rd(m + 4)); symhome(rd(m + 4), 0); }
        out("\n");
        if (blen > (int)sizeof buf - 1024) flush();
    }
    for (i = 0; PAS_BVS && i < next && i < 8192; i++) {    /* PointsAtSetBvs[i] (FbvAnyCommon: +0 words, +4 >> 8 bits) */
        DWORD bv = rd(rd(PAS_BVS + delta) + 4 * i), w, nw;
        if (!bv || !(w = rd(bv))) continue;
        nw = ((rd(bv + 4) >> 8) + 31) >> 5;
        out("T P bv %x", i);
        for (m = 0; m < nw && m < 512; m++) out(" %x", rd(w + 4 * m));
        out("\n");
        if (blen > (int)sizeof buf - 1024) flush();
    }
    for (i = 0; sets && i < next && i < 8192; i++) {
        l = rd(sets + 4 * i);
        if (!l) continue;
        out("T P set %x", i);
        for (n = 0; l && n < 512; n++, l = rd(l)) {
            DWORD s = rd(l + 4);
            pasmember(s);
            if (s && rb(s + 4) == 0xc && s != rd(PAS_UGM + delta) && s != rd(PAS_KGM + delta)) {
                out(" {");
                for (m = rd(s + 0x34), k = 0; m && k < 256; k++, m = rd(m)) pasmember(rd(m + 4));
                out(" }");
            }
            if (blen > (int)sizeof buf - 1024) flush();
        }
        out("\n");
    }
}
static void dumpil(DWORD t, int max) {
    int n = 0; char c[48];
    while (t && n++ < max) {
        BYTE k = kindof(t), f = rb(t + LFLG);
        DWORD op = rd(t + LOP);
        if (k == 26) out("T B %x\n", rd(t + LBLK));
        else if (k == 27) out("T L %x\n", t);
        else if (f & 1) {
            if (op >= OPCOUNT && op - OPCOUNT < 1024 && opx[op - OPCOUNT][0]) strcpy(c, opx[op - OPCOUNT]);
            else if (op >= OPCOUNT || !rstr(rd(OPNAME + delta + 4 * op), c, sizeof c)) sprintf(c, "op%x", op);
            out("T I %x %s %d %d |", t, c, rd(t + LLINE) & 0xffff, rb(t + LLEN));
            oplist(rd(t + LDST)); out(" <-"); oplist(rd(t + LSRC));
            if (k == 18 && kindof(rd(t + LSRC)) == 4) { out(" ->"); }
            out("\n");
            if (ILNUM) out("T N %x %x\n", t, rd(t + ILNUM));
        } else if (ILRAW) out("T K %x kind %d op %x\n", t, rb(t + LKIND), op);
        if (ILRAW) { rawwords(t); if (f & 1) { rawlist(rd(t + LDST)); rawlist(rd(t + LSRC)); } }
        if (blen > (int)sizeof buf - 1024) flush();
        t = rd(t + LNEXT);
    }
}

/* ---- extended IL dump ('%+' / '!+' specs): what the plain dump leaves out (docs/c2/tracer.md, `il`).
 * Adds to T I lines, after " ;": cc=<x86 cc> (BRANCH, QUESTION), sN=/dN= notes on the Nth src/dst operand
 * (& address leaf, <name> code address, L<label tuple>, float constant value), intrin=, default=/cases= (SWITCH),
 * eh{..} (EH record). New lines: T L <tuple> [name], T P <tuple> <opcode> <+0x20 word> [name] (non-instruction
 * tuples), T C <switch> <low> <high> L<label> (case list), T A <line> (unwind action of the preceding OPPUSHSTATE).
 * Layout (`set`): ext = per-kind word after the operand lists (QUESTION cc, SWITCH default, EH record; cases at
 * ext+4), labtup = label SSR -> its LABEL tuple, brcc = BRANCH condition-code nibble, ehop / ulabop = the
 * opcode numbers of OPPUSHSTATE and OPUSERLABEL; the tuple / leaf fields, kind numbers (`kind` lines) and the
 * next links are the plain dump's (lop, lkind, lflg, lline, lsrc, ldst, lnext, lpay): defaults = 14.00, so the
 * x86 builds print what they printed. cl 17.00 x64 also sets extin, labsym, casen / casenx, fcoff / fc64. */
static int LEXTI = -1;         /* `set extin`: INTRINSIC's number when it is not at `ext` (cl 17.00 x64: 0x48); -1 = LEXT */
static int LLABS = 0x24, LCASE = 0x0c, LCASEN = 0, FC64 = 0;  /* `set labsym`: LABEL tuple -> its symbol; `set casen`
                               * / `set casenx`: CASE node low (high +4, label +8) / next; `set fc64 1`: FCONST holds a
                               * double at fcoff (cl 17.00 x64), not an 80-bit x87 value */
static DWORD OPEH = 0x2db, OPULAB = 0x300;   /* opcode numbers: OPPUSHSTATE (.. OPSETSTATE = +9), OPUSERLABEL */
#define XI (LEXTI < 0 ? LEXT : LEXTI)
static int xdepth;
static const char *ccname[17] = { "0", "e", "ne", "l", "g", "le", "ge", "b", "a", "be", "ae", "s", "ns", "p", "np", "o", "no" };
static void xopname(DWORD op, char *c, int max) {
    if (op >= OPCOUNT && op - OPCOUNT < 1024 && opx[op - OPCOUNT][0]) strcpy(c, opx[op - OPCOUNT]);
    else if (op >= OPCOUNT || !rstr(rd(OPNAME + delta + 4 * op), c, max)) sprintf(c, "op%x", op);
}
static int ssrname(DWORD s, const char *pre) {   /* front-end symbol (CODEADDR leaves, labels): name pointer at +4, `ssrn` */
    char c[80]; DWORD p = s ? rd(s + SSRN) : 0;
    if (p && rstr(p, c, sizeof c)) { out("%s%s", pre, c); return 1; }
    return 0;
}
static DWORD labtup(DWORD s) { DWORD l = s ? rd(s + LLABT) : 0; return l && kindof(l) == 27 ? l : 0; }
static void xfconst(DWORD l) {         /* FCONST leaf: 80-bit x87 value at +LFC (`set fcoff`; 14.00: 0x18) */
    DWORD w[3]; double d; int i;
    if (FCP) l = rd(l + LFC) - LFC;
    if (FCDBG) { out("raw["); for (i = 0; i < 12; i++) out(i ? " %x" : "%x", rd(l + 4 * i)); out("]"); }
    if (!readd(l + LFC, &w[0]) || !readd(l + LFC + 4, &w[1]) || (!FC64 && !readd(l + LFC + 8, &w[2]))) {
        out("?"); return;
    }
    if (FC64) { memcpy(&d, w, 8); out("%.17g", d); return; }
    __asm fld tbyte ptr w
    __asm fstp qword ptr d
    out("%.17g", d);                  /* exact double; c2il.py prints the shortest spelling (and the f form) */
}
static int xehinfo(DWORD e) {          /* 1 if e looks like an ehinfo (kind byte 1..15, small state) */
    DWORD k = e ? rd(e + 0x10) & 0xff : 0;
    return k && k < 16 && (rd(e + 0x14) < 0x10000 || rd(e + 0x14) == 0xffffffff);
}
static void xnotes(DWORD t, BYTE k, DWORD op) {
    int side, i, any = 0; DWORD l, s, r, e;
#define NOTE (any++ ? out(" ") : out(" ; "))
    if (k == 18 && (rb(t + LBRCC) & 0xf)) { NOTE; out("cc=%s", ccname[rb(t + LBRCC) & 0xf]); }
    if (k == 17) { BYTE q = LQCC >= 0 ? rb(t + LQCC) & 0xf : rb(t + LEXT);
                   if (LQCC < 0 && !q) q = rb(t + LBRCC) & 0xf;
                   if (q <= 16) { NOTE; out("cc=%s", ccname[q]); } }
    if (k == 19) { NOTE; out("intrin=%d", rd(t + XI) & 0xffff); }
    for (side = 0; side < 2; side++)
        for (i = 0, l = rd(t + (side ? LDST : LSRC)); l && i < 16; i++, l = rd(l + LNEXT)) {
            BYTE lk = kindof(l);
            if (lk != 3 && lk != 4 && lk != 5 && lk != 9) continue;
            NOTE; out("%c%d=", side ? 'd' : 's', i);
            if (lk == 9) xfconst(l);
            else if (lk != 4) out("&");
            else if ((s = labtup(rd(l + LPAY))) != 0) out("L%x", s);
            else if (!ssrname(rd(l + LPAY), "")) out("?");
        }
    if (k == 20) {
        for (i = 0, l = rd(t + LEXT + 4); l && i < 100000; i++) l = rd(l + LCASEN);
        NOTE; out("default=L%x cases=%d", rd(t + LEXT), i);
    }
    if (k == 21 && (op >= OPEH && op <= OPEH + 9) && (r = rd(t + LEXT)) != 0) {
        NOTE; e = rd(r + 4);
        if (op == OPEH + 1 || op == OPEH + 2) out("eh{n=%d fl=%x", rd(r), rd(r + 8));
        else if (op == OPEH) out("eh{fl=%x", rd(r + 8));
        else if (op == OPEH + 8) out("eh{flag=%x", rd(r));
        else if (op == OPEH + 5 && !xehinfo(e)) {       /* reader form: catch object, type descriptor, flags */
            out("eh{obj="); if (!ssrname(rd(r), "")) out("%x", rd(r));
            out(" type="); if (!ssrname(e, "")) out("%x", e);
            out(" fl=%x", rd(r + 8));
        } else out("eh{w=%x,%x,%x", rd(r), e, rd(r + 8));
        if (xehinfo(e)) {
            out(" state=%d to=%d kind=%d", rd(e + 0x14), rd(e + 0x18), rd(e + 0x10) & 0xff);
            if (op == OPEH + 8 && xehinfo(rd(r + 0xc))) out(" next=%d", rd(rd(r + 0xc) + 0x14));
        }
        if (op != OPEH + 8 && op > OPEH + 2 && rd(r + 0xc)) out(" try=%x", rd(r + 0xc));
        out("}");
    }
#undef NOTE
}
static void dumpilx(DWORD t, int max, const char *pf) {
    int n = 0, i; char c[48]; DWORD l, r, e;
    while (t && n++ < max) {
        BYTE k = kindof(t), f = rb(t + LFLG);
        DWORD op = rd(t + LOP);
        if (k == 26) out("%sB %x\n", pf, rd(t + LBLK));
        else if (k == 27) { out("%sL %x", pf, t); ssrname(rd(t + LLABS), " "); out("\n"); }
        else if (f & 1) {
            xopname(op, c, sizeof c);
            out("%sI %x %s %d %d |", pf, t, c, rd(t + LLINE) & 0xffff, rb(t + LLEN));
            oplist(rd(t + LDST)); out(" <-"); oplist(rd(t + LSRC));
            if (k == 18 && kindof(rd(t + LSRC)) == 4) { out(" ->"); }
            xnotes(t, k, op);
            out("\n");
            if (k == 20 && CASEDBG) { /* raw switch record + first case node (porting a build's casen/casenx) */
                DWORD n0 = rd(t + LEXT + 4); int q;
                out("%sD switch %x ext %x head %x words", pf, t, rd(t + LEXT), n0);
                for (q = 0; q < 12; q++) out(" %x", n0 ? rd(n0 + 4 * q) : 0);
                out("\n");
            }
            if (k == 20)
                for (i = 0, l = rd(t + LEXT + 4); l && i < 4096; i++, l = rd(l + LCASEN)) {
                    out("%sC %x %d %d L%x\n", pf, t, rd(l + LCASE), rd(l + LCASE + 4), rd(l + LCASE + 8));
                    if (blen > (int)sizeof buf - 1024) flush();
                }
            if (k == 21 && op == OPEH && !xdepth && (r = rd(t + LEXT)) != 0) {
                e = rd(r + 4);            /* unwind action: reader form record+0, later the ehinfo's funclet body */
                l = rd(r);
                if (!l && xehinfo(e) && rd(e + 0x34)) l = rd(rd(rd(rd(e + 0x34) + 8)) + 0x1c);
                if (l) { xdepth++; dumpilx(l, 64, "T A "); xdepth--; }
            }
        } else if (k >= 13) {
            xopname(op, c, sizeof c);
            out("%sP %x %s %x", pf, t, c, rd(t + LBLK));
            if (op == OPULAB) ssrname(rd(t + LBLK), " ");
            out("\n");
        }
        if (blen > (int)sizeof buf - 1024) flush();
        t = rd(t + LNEXT);
    }
}

/* ---- x87 view ('&' spec, cl 13.10 FPColor; docs/c2/x87.md section 11, tools/c2regs.py _fpil): v is the first tuple.
 * T X B <tuple> <bb> <bb+0x18> <bb+0x1c> <bb+0x20> in=<sbv> out=<sbv> u=<sbv> stk=<8 words at bb+BBSTK> p=<pred bbs> s=<succ bbs>
 *   (sbv = base:bits,... from bb+BBIN, +4, +8; 13.10 nodes {base, next, bits}; pred edge {?, next +4, bb +8},
 *   succ edge {next, .., bb +0xc})
 * T X L <tuple>                                           a label
 * T X N <tuple> <kind> <op>                               any other tuple that is not an instruction
 * T X I <tuple> <op> <kind> <type word> <b16> <b17> <line> |<dst leaves> |<src leaves>   (b16/b17: bytes LLEN, LLEN+1)
 *   leaf: k<kind>[n] (not a register leaf; n: a code address whose SYM has +0x20 & 0x10000) or r[f][x].<sym>[.R]: f = x87 type (0x4000), x = dies (+0x15 & 0x10),
 *   sym = the globreg (kind-2 SYM) and c when coloured (+0x10), s<kind> another SYM, 0 none; .R: +0x18 is a register
 * T X W <globreg> <num> <colour> <+4 dword> <first bb +0x28> <last bb +0x2c> d=<def tuples +0x38> e=<end tuples +0x3c>
 *   once per globreg seen in an x87 leaf */
static int BBIN = 0x48, BBSTK = 0x60;
static void fpsbv(const char *nm, DWORD h) {
    int n = 0; DWORD x = h ? rd(h) : 0;
    out(" %s=", nm);
    while (x && n++ < 4096) { if (rd(x + 8)) out(n > 1 ? ",%x:%x" : "%x:%x", rd(x), rd(x + 8)); x = rd(x + 4); }
}
static DWORD fpseen[4096]; static int nfpseen;
static void fpleaf(DWORD l) {
    BYTE k = rb(l + 8); DWORD s, r;
    if (k != 1) {          /* a code address whose symbol has +0x20 & 0x10000 (a callee that leaves the x87 stack alone) */
        out(" k%d%s", k, k == 4 && (s = rd(l + 0x18)) != 0 && (rd(s + 0x20) & 0x10000) ? "n" : "");
        return;
    }
    s = rd(l + 0x1c); r = rd(l + 0x18);
    out(" r%s%s.", (rd(l + 8) >> 16 & 0xf000) == 0x4000 ? "f" : "", rb(l + 0x15) & 0x10 ? "x" : "");
    if (!s) out("0");
    else if (rb(s + 4) == 2) {
        int i;
        out("%x%s", s, rd(s + 0x10) ? "c" : "");
        if ((rd(l + 8) >> 16 & 0xf000) == 0x4000) {
            for (i = 0; i < nfpseen && fpseen[i] != s; i++) ;
            if (i == nfpseen && nfpseen < 4096) fpseen[nfpseen++] = s;
        }
    } else out("s%d", rb(s + 4));
    if (r && rb(r + 4) == 1) out(".R");
}
static void fplist(const char *nm, DWORD x) {
    int n = 0;
    out(" %s=", nm);
    while (x && n++ < 4096) { out(n > 1 ? ",%x" : "%x", rd(x + 4)); x = rd(x); }
}
static void dumpfp(DWORD t) {
    int n = 0, i; DWORD bb, l;
    nfpseen = 0;
    while (t && n++ < ilmax) {
        BYTE k = rb(t + 8), f = rb(t + 9);
        if (k == 26 && (bb = rd(t + LBLK)) != 0) {
            out("T X B %x %x %x %x %x", t, bb, rd(bb + 0x18), rd(bb + 0x1c), rd(bb + 0x20));
            fpsbv("in", rd(bb + BBIN)); fpsbv("out", rd(bb + BBIN + 4)); fpsbv("u", rd(bb + BBIN + 8));
            out(" stk=");
            l = rd(bb + BBSTK);
            for (i = 0; i < 8; i++) out(i ? ",%x" : "%x", l ? rd(l + 4 * i) : 0);
            out(" p=");
            for (i = 0, l = rd(bb + 8); l && i < 4096; i++, l = rd(l + 4)) out(i ? ",%x" : "%x", rd(l + 8));
            out(" s=");
            for (i = 0, l = rd(bb + 0xc); l && i < 4096; i++, l = rd(l)) out(i ? ",%x" : "%x", rd(l + 0xc));
            out("\n");
        } else if (k == 27) out("T X L %x\n", t);
        else if (!(f & 1)) out("T X N %x %d %x\n", t, k, rd(t + 4));
        else {
            out("T X I %x %x %d %x %d %d %d |", t, rd(t + 4), k, rd(t + 8) >> 16 & 0xffff, rb(t + LLEN), rb(t + LLEN + 1),
                rd(t + 0x14) & 0xffff);
            for (i = 0, l = rd(t + 0x2c); l && i < 16; i++, l = rd(l)) fpleaf(l);
            out(" |");
            for (i = 0, l = rd(t + 0x28); l && i < 16; i++, l = rd(l)) fpleaf(l);
            out("\n");
        }
        if (blen > (int)sizeof buf - 1024) flush();
        t = rd(t);
    }
    for (i = 0; i < nfpseen; i++) {
        DWORD g = fpseen[i];
        out("T X W %x %d %x %x %x %x", g, rd(g + 0x1c), rd(g + 0x10), rd(g + 4), rd(g + 0x28), rd(g + 0x2c));
        fplist("d", rd(g + 0x38)); fplist("e", rd(g + 0x3c));
        out("\n");
        if (blen > (int)sizeof buf - 1024) flush();
    }
}

/* ---- globreg view ('^' spec; split pieces, docs/c2/regalloc.md 3.6.11, tools/c2regs.py `--pieces`): v is the first
 * tuple of the function.  Every line starts "T G":
 * T G B <tuple> <bb> <loop level> <bb+0x18> p=<pred bbs> s=<succ bbs> i=<bb+0x48> o=<bb+0x4c> n=<bb+0x50>
 *   u=<bb+0x40: physical registers busy at entry, BlockSplitsOne> (SBVs of GLOBREG numbers; pred edge {?, next +4, bb +8}, succ edge {next, .., bb +0xc}; loop level = word at
 *   bb+GLOOP: 14.00 / 15.00 0x17e, 13.10 0xa6)
 * T G I <tuple> <opcode hex> <kind> <+9 byte> <+0x1c dword> | <dst leaves> | <src leaves>
 *   leaf: g<num>[=<self num>]/<type word +0xa>/<+0x10>/<+0x14 byte>/<+0x15 byte>/<1 if (sym+0x10 ^ type) & 0xfff == 0>
 *         (a REG leaf of a GLOBREG), r<reg>/<type>/<+0x15>/<+0x14>/<kind of the +0x18 symbol: 3 a bound temp>
 *         (a physical register), m(<base>,<index>)/<type> (memory),
 *         (memory: m<kind>(..)/<type>/<1 if it has a symbol or displacement>),
 *         s<+0x10>/<type> (a SYM leaf, kind 2 or 3: +0x10 = the globreg number of its home), K:<regs> (register
 *         set: a call's kill set, the SBV at +0x18, register numbers in hex),
 *         .<kind> (any other)
 * T G S <tuple> <+0x1c byte> <webs>        a split point (kind 0x1c): its SBV at +0x20 (or, once processed, the list
 *                                          at +0x24)
 * T G L <tuple>                            a label;   T G P <tuple> <opcode> <kind>: another non-instruction tuple
 * T G R <num> <record> <self num> <+4 dword> <colour reg> <nrefs> <first bb> <last bb> <nEnter> <prio> <benefit>
 *       <defOrd> <sym kind> <sym key> a=<avail>       every GLOBREG of _GlobregHash (GRHASH, 0x400 chains at +0x30)
 * T G N <class> <webs>                     _NewGlobregs[class] (GNEW, 7 SBV pointers) */
static int GLOOPP = 0x16c;          /* BB -> its loop (13.10 0x9c): the loop's +0x38 SBV holds the variables it references */
static int GSBV32 = 0, GLOOP = 0x17e, GSPB = 0x1c, GSPS = 0x20, GSPL = 0x24;   /* split point: done byte, SBV, list (13.10: 0x16, 0x18, 0x1c) */
static DWORD GRHASH = 0x10d15090, GNEW = 0x10d12278;     /* 14.00.50727.762 */
static void gsbv(const char *nm, DWORD h) {      /* h: SBV header, first chunk at [h] */
    int n = 0, any = 0, b; DWORD x = h ? rd(h) : 0;
    out(nm);
    while (x && n++ < 65536) {
        DWORD base = rd(x);
        if (GSBV32) {
            DWORD w = rd(x + 8);
            for (b = 0; b < 32; b++) if (w >> b & 1) out(any++ ? ",%x" : "%x", base + b);
            x = rd(x + 4);
        } else {
            DWORD lo = rd(x + 4), hi = rd(x + 8);
            for (b = 0; b < 32; b++) if (lo >> b & 1) out(any++ ? ",%x" : "%x", base + b);
            for (b = 0; b < 32; b++) if (hi >> b & 1) out(any++ ? ",%x" : "%x", base + 32 + b);
            x = rd(x + 0xc);
        }
    }
}
static void gleaf(DWORD l, int depth) {
    BYTE k; DWORD x, y, ty;
    if (!l) { out("-"); return; }
    k = rb(l + 8); ty = rd(l + 8) >> 16 & 0xffff;
    if (k == 1) {
        x = rd(l + 0x1c);
        if (x && rb(x + 4) == 2) {
            y = rd(x + 8);
            out("g%x", rd(x + 0x1c));
            if (y && y != x) out("=%x", rd(y + 0x1c));
            out("/%x/%x/%x/%x/%d/%x", ty, rd(l + 0x10), rb(l + 0x14), rb(l + 0x15),
                ((rd(rd(l + 0x18) + 0x10) ^ ty) & 0xfff) == 0, rd(l + 0x18));   /* last: the operand's symbol */
        } else if (x && rb(x + 4) == 1) out("r%d/%x/%x/%x/%x", rd(x + 0x1c), ty, rb(l + 0x15), rb(l + 0x14),
                                            rd(l + 0x18) ? rb(rd(l + 0x18) + 4) : 0);
        else out("r?/%x", ty);
    } else if ((k == 5 || k == 6) && depth < 3) {
        out("m%d(", k); gleaf(rd(l + LMEM + 8), depth + 1); out(","); gleaf(rd(l + LMEM + 12), depth + 1);
        out(")/%x/%d", ty, rd(l + LMEM) != 0 || rd(l + LMEM + 4) != 0);
    } else if (k == 2 || k == 3) out("s%x/%x", rd(l + 0x10), ty);
    else if (k == 11) { out("K"); gsbv(":", rd(l + 0x18)); }   /* a call's kill set (LoAddCallScratchRegs, ltcg.md 3) */
    else out(".%d", k);
}
static DWORD loops[4096]; static int nloops;
static void dumpg(DWORD t) {
    int n = 0, i; DWORD bb, l, g;
    nloops = 0;
    while (t && n++ < ilmax) {
        BYTE k = rb(t + 8), f = rb(t + 9);
        if (k == 26 && (bb = rd(t + LBLK)) != 0) {
            out("T G B %x %x %d %x p=", t, bb, rd(bb + GLOOP) & 0xffff, rd(bb + 0x18));
            for (i = 0, l = rd(bb + 8); l && i < 4096; i++, l = rd(l + 4)) out(i ? ",%x" : "%x", rd(l + 8));
            out(" s=");
            for (i = 0, l = rd(bb + 0xc); l && i < 4096; i++, l = rd(l)) out(i ? ",%x" : "%x", rd(l + 0xc));
            gsbv(" i=", rd(bb + 0x48)); gsbv(" o=", rd(bb + 0x4c)); gsbv(" n=", rd(bb + 0x50));
            gsbv(" u=", rd(bb + 0x40));          /* registers busy at entry (BlockSplitsOne's U) */
            if ((l = rd(bb + GLOOPP)) != 0) {       /* the loop and its enclosing loops (+8), once each */
                out(" L=%x", l);
                for (g = l; g && nloops < 4096; g = rd(g + 8)) {
                    for (i = 0; i < nloops && loops[i] != g; i++) ;
                    if (i == nloops) loops[nloops++] = g;
                }
            }
            out("\n");
        } else if (k == 27) out("T G L %x\n", t);
        else if (f & 1) {
            out("T G I %x %x %d %x %x |", t, rd(t + 4), k, f, rd(t + 0x1c));
            for (i = 0, l = rd(t + 0x2c); l && i < 16; i++, l = rd(l)) { out(" "); gleaf(l, 0); }
            out(" |");
            for (i = 0, l = rd(t + 0x28); l && i < 16; i++, l = rd(l)) { out(" "); gleaf(l, 0); }
            out("\n");
        } else if (k == 0x1c) {
            out("T G S %x %d", t, rb(t + GSPB));
            if (rb(t + GSPB)) {
                out(" ");
                for (i = 0, l = rd(t + GSPL); l && i < 4096; i++, l = rd(l)) out(i ? ",%x" : "%x", rd(rd(l + 4) + 0x1c));
            } else gsbv(" ", rd(t + GSPS));
            out("\n");
        } else if (k >= 13) out("T G P %x %x %d\n", t, rd(t + 4), k);
        if (blen > (int)sizeof buf - 1024) flush();
        t = rd(t);
    }
    for (i = 0; i < 0x400; i++)
        for (n = 0, g = rd(GRHASH + delta + 4 * i); g && n < 65536; n++, g = rd(g + 0x30)) {
            DWORD sy = rd(g), y = rd(g + 8), c = rd(g + 0x10);
            out("T G R %x %x %x %x %d %d %x %x %d %d %d %d %d %d", rd(g + 0x1c), g, y ? rd(y + 0x1c) : 0, rd(g + 4),
                c ? rd(c + 0x1c) : 0, rd(g + 0x24), rd(g + 0x28), rd(g + 0x2c), rb(g + 0x34), rd(g + 0xc), rd(g + 0x40),
                rd(g + 0x44), sy ? rb(sy + 4) : 0, sy ? rd(sy + 0x1c) : 0);
            gsbv(" a=", rd(g + 0x20));
            if (sy && rd(sy + 0x34)) out(" x=%x", rd(rd(sy + 0x34)));
            if (sy && rb(sy + 4) == 0xd && rd(sy + 0x28)) out(" k=%d,%d", rb(rd(sy + 0x28) + 8), rd(rd(sy + 0x28) + 0x18));
            out("\n");
            if (blen > (int)sizeof buf - 1024) flush();
        }
    for (i = 0; i < 7; i++) { out("T G N %d", i); gsbv(" ", rd(GNEW + delta + 4 * i)); out("\n"); }
    for (i = 0; i < nloops; i++) {        /* T G O <loop> <enclosing> <header bb +0x14> e=<exit bbs +0x24 list> r=<+0x38> */
        out("T G O %x %x %x e=", loops[i], rd(loops[i] + 8), rd(loops[i] + 0x14));
        for (n = 0, l = rd(loops[i] + 0x24); l && n < 4096; n++, l = rd(l + 4)) out(n ? ",%x" : "%x", rd(l));
        gsbv(" r=", rd(loops[i] + 0x38));
        out("\n");
    }
}

/* c2force (docs/c2/c2force.md, ticket T32): override ChoosePhysReg's register for named webs, as an oracle.
 * Directives come from the file named by %C2FORCE% (read when the cfg has an `fpoint` line), one per line:
 *     reg  <FUNC>  <VAR>[#k]  <REG>     # FUNC: decorated name as c2 has it (`_f` for C; `f` also matches `_f`);
 *                                       # VAR: the `regs` row name; #k: only VAR's k-th colouring; REG: eax..edi, xmm0..7
 * The cfg says where the decision sits in this build (c2trace.py writes it from the build's `force` entry):
 *     fpoint <hook id> <gr loc> <best loc> [<best loc>..]   loc: a register (ebx), a stack word (s4) or [reg+-off]
 *                                                           (ebp-4); the first best loc is read, every one is written
 *     set regavail <VA>                                     _regAvail[9] (1 = usable this function)
 *     set ebpok <VA>                                        a build without _regAvail: 0 when ebp is the frame pointer
 * At the hook (after ChoosePhysReg's pick loop, before gr.color is written) REG replaces the pick when it is legal:
 * the same register class as the pick, not reserved (esp, or _regAvail[REG] == 0: ebx / ebp taken by the
 * function's convention or frame), a byte form when the web needs one (GLOBREG.fl5 & 0x80: not esi / edi / ebp),
 * and in the web's avail set (+0x20: what is left after calls, fixed registers and the coloured neighbours).
 * Every sighting is logged as a comment line "# c2force <n> applied|same|refused ...", which the event parsers skip. */
#define MAXFD 512
typedef struct { int n; const char *func; char var[VNMAX]; int nth; int reg; int seen; char rgs[16]; } FDir;   /* rgs: REG as written (x64) */
/* nfdir counts the file's directive lines (every kind: a line's number n in the log); nfreg the reg lines in fdir.
 * Each kind has its own table and count, and every loop runs over its own count: a loop over fdir to nfdir read past
 * the table when the file had more lines than MAXFD (M&B 0x448eb0, 231 lines: c2 crashed, C1001 in another function) */
static FDir fdir[MAXFD]; static int nfdir, nfreg;
static int FHOOKID = -1, FHOOK = -1; static int nfbest;
typedef struct { int kind; int reg; int off; } FLoc;      /* kind 0 register (regn index), 1 stack word, 2 [reg+off] */
static FLoc fgr, fbest[4];
static DWORD REGAVAIL;
static DWORD EBPOK;            /* `set ebpok <VA>`: 1 when this function may allocate ebp (12.00.8966 has no _regAvail[]:
                                * OrderGlobregs takes ebp out of the usable set when this word is 0, an ebp frame) */
static const char *fregname(int r) {
    static const char *n[9] = { "noreg", "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi" };
    static char x[8];
    if (r >= 0 && r <= 8) return n[r];
    if (r >= 0x54 && r <= 0x5b) { sprintf(x, "xmm%d", r - 0x54); return x; }
    sprintf(x, "r%x", r); return x;
}
static int fregnum(const char *s) {
    int i;
    for (i = 1; i <= 8; i++) if (!strcmp(s, fregname(i))) return i;
    if (!strncmp(s, "xmm", 3) && s[3] >= '0' && s[3] <= '7' && !s[4]) return 0x54 + s[3] - '0';
    return -1;
}
static int floc(const char *t, FLoc *l) {
    int i, addr = 0; char *e;
    memset(l, 0, sizeof *l);
    if (t[0] == '&') { addr = 1; t++; }
    if (t[0] == 's' && isdigit((unsigned char)t[1])) { l->kind = 1; l->off = (int)strtol(t + 1, &e, 0); return 1; }
    for (i = 0; i < 8; i++) if (!strncmp(t, regn[i], 3)) break;
    if (i == 8) return 0;
    l->reg = i;
    if (t[3] == '+' || t[3] == '-') { l->kind = addr ? 3 : 2; l->off = (int)strtol(t + 3, &e, 16); }
    return 1;
}
static DWORD *flocp(FLoc *l, Regs *r, DWORD *stk) {
    if (l->kind == 0) return &((DWORD *)r)[l->reg];
    if (l->kind == 1) return stk + l->off;
    return (DWORD *)(((DWORD *)r)[l->reg] + l->off);
}
static void fsload(char *line, int n);        /* c2force slots (T32 M2), below */
static void foload(char *line, int n);        /* c2force schedule (T32 M4), below */
static void fcload(char *line, int n);        /* c2force scratch picks, below */
static void fkload(char *line, int n);        /* c2force colour order / width, below */
static void fwload(char *line, int n);        /* c2force operand swaps (T35 M3a), below */
static void fdload(char *line, int n);        /* c2force the two-address tie's source (T35 M3c), below */
static void ffload(char *line, int n);        /* c2force x87 stack or memory (T35 M3b), below */
static void fbload(char *line, int n);        /* c2force spill, below */
static void prload(char *line, int n);        /* c2force prio, below */
static void rgload(char *line, int n);        /* c2force riscify, below */
static void feload(char *line, int n);        /* c2force colour membership (csplit, cjoin), below */
static void flload(char *line, int n);        /* c2force cross-block placement, below */
static void lyload(char *line, int n);        /* c2force block layout, below */
static void spload(char *line, int n);        /* c2force size or speed, below */
static void dalload(char *line, int n);       /* c2force frame alignment, below */
static void swload(char *line, int n);        /* c2force shrink-wrapping, below */
static void cnload(char *line, int n);        /* c2force profile counts, below */
static void inload(char *line, int n);        /* c2force inline decisions, below */
static void cvload(char *line, int n);        /* c2force callee conventions (T41), below */
static void fload(void) {
    static int done;                                 /* once: several points may ask for the directives */
    static char line[32768];                    /* a corder line of 256 names (M&B 0x49fa10: 111) */
    char path[MAX_PATH], fn[FNMAX], var[VNMAX], rg[16], kw[16];
    FILE *fp; int sect = 0;
    if (done) return;
    done = 1;
    if (!GetEnvironmentVariableA("C2FORCE", path, sizeof path)) { out("# c2force none\n"); return; }
    fp = fopen(path, "r");
    if (!fp) { out("# c2force nofile\n"); return; }
    while (fgets(line, sizeof line, fp)) {
        char *c = strchr(line, '#'), *h;
        FDir *d;
        if (bt.on && sscanf(line, "%15s", kw) == 1) {  /* several files: the lines before the first `file` line, and ours */
            int skip = !strcmp(kw, "file");
            if (skip) sect++;
            if (skip || (sect && sect != bt.sec)) {
                int ch;
                if (!strchr(line, '\n')) while ((ch = fgetc(fp)) != EOF && ch != '\n') ;
                continue;
            }
        }
        if (!strchr(line, '\n') && !feof(fp)) {        /* longer than the buffer: one bad line, not several pieces */
            int ch;
            while ((ch = fgetc(fp)) != EOF && ch != '\n') ;
            out("# c2force %d bad (a line longer than %d characters)\n", nfdir, (int)sizeof line - 1); nfdir++; continue;
        }
        if (sscanf(line, "%15s", kw) != 1 || kw[0] == '#') continue;
        if (!strcmp(kw, "inline") || !strcmp(kw, "inlinelog")) {   /* its own limits: callee names up to FNMAX - 1 */
            inload(line, nfdir); nfdir++; continue;
        }
        if (!strcmp(kw, "conv")) { cvload(line, nfdir); nfdir++; continue; }   /* callee conventions (T41) */
        {   /* FUNC (the second word) longer than FNMAX - 1: one bad line, not a FUNC cut short whose rest is read as
             * VAR (audit B4: a 300-character FUNC was cut at 255 and never applied, silently) */
            const char *w = line + strspn(line, " \t");
            w += strcspn(w, " \t\r\n");
            w += strspn(w, " \t");
            if (strcspn(w, " \t\r\n") > FNMAX - 1) {
                out("# c2force %d bad (FUNC longer than %d characters)\n", nfdir, FNMAX - 1); nfdir++; continue;
            }
            w += strcspn(w, " \t\r\n");               /* and every later word (a VAR, corder's chain) up to VNMAX - 1;
                                                         * not counts' keys: cnload reads them in place (a switch@L key
                                                         * of a 271-case switch is 1,862 characters) */
            if (!strcmp(kw, "counts") || !strcmp(kw, "countslog") || !strcmp(kw, "countsmap")
                || !strcmp(kw, "layout")) w += strlen(w);   /* layout's ORDER: lyload reads it whole (8191) */
            while (*(w += strspn(w, " \t\r\n")) && *w != '#') {
                if (strcspn(w, " \t\r\n") > VNMAX - 1) break;
                w += strcspn(w, " \t\r\n");
            }
            if (*w && *w != '#') {
                out("# c2force %d bad (a VAR longer than %d characters)\n", nfdir, VNMAX - 1); nfdir++; continue;
            }
        }
        if (!strcmp(kw, "slot")) { fsload(line, nfdir); nfdir++; continue; }   /* T32 M2 */
        if (!strcmp(kw, "corder") || !strcmp(kw, "cwidth") || !strcmp(kw, "pad")) { fkload(line, nfdir); nfdir++; continue; }   /* colours; pad: test only */
        if (!strcmp(kw, "csplit") || !strcmp(kw, "cjoin")) { feload(line, nfdir); nfdir++; continue; }   /* colour membership */
        if (!strcmp(kw, "order") || !strcmp(kw, "hold")) { foload(line, nfdir); nfdir++; continue; }  /* T32 M4 */
        if (!strcmp(kw, "scratch")) { fcload(line, nfdir); nfdir++; continue; }  /* scratch picks */
        if (!strcmp(kw, "swap")) { fwload(line, nfdir); nfdir++; continue; }  /* operand swaps (T35 M3a) */
        if (!strcmp(kw, "dest")) { fdload(line, nfdir); nfdir++; continue; }  /* the two-address tie's source (T35 M3c) */
        if (!strcmp(kw, "fpreg")) { ffload(line, nfdir); nfdir++; continue; }  /* x87 stack / memory (T35 M3b) */
        if (!strcmp(kw, "spill") || !strcmp(kw, "unspill") || !strcmp(kw, "recalc") || !strcmp(kw, "recalcload") ||
            !strcmp(kw, "ncollog") || !strcmp(kw, "ncolsteps")) { fbload(line, nfdir); nfdir++; continue; }  /* memory / register / rebuilt (NColor) */
        if (!strcmp(kw, "prio")) { prload(line, nfdir); nfdir++; continue; }  /* Color's pop order */
        if (!strcmp(kw, "riscify")) { rgload(line, nfdir); nfdir++; continue; }  /* 13.10 Riscify's GetReg */
        if (!strcmp(kw, "tailmerge") || !strcmp(kw, "codemotion") || !strcmp(kw, "blockmove") || !strcmp(kw, "headmerge")
            || !strcmp(kw, "ftail") || !strcmp(kw, "crossjump") || !strcmp(kw, "flowlog")
            || !strcmp(kw, "copyprop") || !strcmp(kw, "cse")) {
            flload(line, nfdir); nfdir++; continue;          /* cross-block placement */
        }
        if (!strcmp(kw, "layout") || !strcmp(kw, "blocks")) { lyload(line, nfdir); nfdir++; continue; }  /* block layout */
        if (!strcmp(kw, "speed")) { spload(line, nfdir); nfdir++; continue; }  /* size or speed */
        if (!strcmp(kw, "frame")) { dalload(line, nfdir); nfdir++; continue; }  /* frame alignment */
        if (!strcmp(kw, "shrinkwrap")) { swload(line, nfdir); nfdir++; continue; }  /* shrink-wrapping */
        if (!strcmp(kw, "counts") || !strcmp(kw, "countslog") || !strcmp(kw, "countsmap")) { cnload(line, nfdir); nfdir++; continue; }  /* profile counts */
        if (strcmp(kw, "reg")) { strtok(line, "\r\n"); out("# c2force %d unsupported %s\n", nfdir, line); nfdir++; continue; }
        h = c && c > line ? c : NULL;             /* '#k' after VAR is not a comment: a comment starts after a blank */
        while (h && !(h > line && (h[-1] == ' ' || h[-1] == '\t'))) h = strchr(h + 1, '#');
        if (h) *h = 0;
        if (nfreg >= MAXFD) { out("# c2force %d bad (too many reg lines: at most %d)\n", nfdir, MAXFD); nfdir++; continue; }
        if (sscanf(line, "reg %" FNS "s %255s %15s", fn, var, rg) != 3) { out("# c2force %d bad\n", nfdir); nfdir++; continue; }
        d = &fdir[nfreg++];
        memset(d, 0, sizeof *d);
        d->n = nfdir;
        d->func = fnkeep(fn);
        c = strchr(var, '#');
        if (c) { *c = 0; d->nth = atoi(c + 1); }
        strcpy(d->var, var);
        d->reg = fregnum(rg);
        strncpy(d->rgs, rg, sizeof d->rgs - 1);
        out("# c2force %d directive reg %s %s %d %s\n", nfdir, d->func, d->var, d->nth, d->reg < 0 ? d->rgs : fregname(d->reg));
        nfdir++;
    }
    fclose(fp);
}
static int fcurname(char *nm, int max) {
    DWORD f, s, n; int m = 0;
    nm[0] = 0;
    if (!readd(CURFUNCTLS ? tlsblock() + CURFUNCTLS : CURFUNC + delta, &f) || !f || !readd(f, &s) || !s || !readd(s + CFNAME, &n) || !n) return 0;
    while (m < max - 1 && readd(n + m, &f) && (nm[m] = (char)f) != 0) m++;
    nm[m] = 0;
    if (m == max - 1 && readd(n + m, &f) && (char)f) { nm[0] = 0; return 0; }   /* longer than nm: no directive's */
    return m;
}
static void fgrname(DWORD gr, char *nm, int max) {   /* the `regs` row name (c2regs.parse): symbol name without one
                                                       * leading '_', else t<key> (temp) / local / param / imm<key> */
    DWORD sym = rd(gr), rec = rd(sym), sp = rec ? rd(rec + SNSTR) : 0, key = rd(sym + 0x1c);
    BYTE k = rb(sym + 4);
    char s[VNMAX];
    s[0] = 0;
    if (sp) rstr(sp, s, sizeof s);
    if (s[0]) { strncpy(nm, s[0] == '_' ? s + 1 : s, max - 1); nm[max - 1] = 0; return; }
    if (k == 3) _snprintf(nm, max, "t%lu", key);
    else if (k == 4) _snprintf(nm, max, "local%lu", key);
    else if (k == 5) _snprintf(nm, max, "param%lu", key);
    else if (k == 0xd) _snprintf(nm, max, "imm%lu", key);
    else _snprintf(nm, max, "k%d_%lu", k, key);
    nm[max - 1] = 0;
}
static int fgrkname(DWORD gr, char *nm, int max) {  /* an immediate candidate's value name: `k<value>` (k0, k-1,
                                                      * k1000) for an integer constant; 0 for any other web. The
                                                      * candidate SYM (kind 0xd) keeps a copy of the constant's leaf at
                                                      * +0x28: kind byte +8 (7: ICONST), value +0x18 (c2regs._imm_specs;
                                                      * the same offsets on 13.10, 14.00 and 15.00) */
    DWORD sym = rd(gr), leaf = sym && rb(sym + 4) == 0xd ? rd(sym + 0x28) : 0;
    if (!leaf || rb(leaf + 8) != 7) return 0;
    _snprintf(nm, max, "k%ld", (long)rd(leaf + 0x18));
    nm[max - 1] = 0;
    return 1;
}
static int fgrfield(DWORD gr, char *nm, int max) {   /* an aggregate field's web: a member SYM of an equivalence
                                                       * class (il_sym.md 5.3) has no SSR, so fgrname gives it
                                                       * local<key>; this gives `VAR+OFF` (the base's name, the member's
                                                       * offset in it), as c2regs.field_name does. 0 if not one */
    DWORD sym = rd(gr), base = sym ? rd(sym + 8) : 0, rec = base ? rd(base) : 0, sp = rec ? rd(rec + SNSTR) : 0;
    char s[VNMAX];
    if (!sym || rd(sym) || !base || base == sym || !sp) return 0;
    s[0] = 0;
    rstr(sp, s, sizeof s);
    if (!s[0]) return 0;
    _snprintf(nm, max, "%s+%d", s[0] == '_' ? s + 1 : s, (int)rd(sym + 0x24) - (int)rd(base + 0x24));
    nm[max - 1] = 0;
    return 1;
}
static int favail(DWORD gr, int reg) {      /* 1 if reg is in the web's avail SBV (+0x20), 0 if not, -1 unreadable */
    DWORD h = rd(gr + 0x20), x = h ? rd(h) : 0; int n = 0;
    if (!h) return -1;
    while (x && n++ < 4096) {
        DWORD base = rd(x);
        if (GSBV32) {
            if (base == (DWORD)(reg & ~31)) return (int)(rd(x + 8) >> (reg & 31) & 1);
            x = rd(x + 4);
        } else {
            if (base == (DWORD)(reg & ~63)) return (int)((reg & 63) < 32 ? rd(x + 4) >> (reg & 31) & 1 : rd(x + 8) >> (reg & 31) & 1);
            x = rd(x + 0xc);
        }
    }
    return 0;
}
static void favailtxt(DWORD gr, char *t, int max) {
    int r, m = 0;
    t[0] = 0;
    for (r = 1; r <= 0x5b && m < max - 8; r++)
        if ((r <= 8 || r >= 0x54) && favail(gr, r) == 1) m += sprintf(t + m, m ? ",%s" : "%s", fregname(r));
    if (!m) strcpy(t, "-");
}
static int fclass(int r) { return r >= 1 && r <= 8 ? 0 : r >= 0x54 && r <= 0x5b ? 6 : -1; }
static void force_reg(Regs *r, DWORD *stk) {
    char fn[FNMAX], var[VNMAX], kvar[40], av[160];
    DWORD gr, *bp, id; int best, i, k, isk, done = 0, pass;
    if (!nfreg) return;
    if (!fcurname(fn, sizeof fn)) return;
    if (!readd((DWORD)flocp(&fgr, r, stk), &gr) || !gr) return;
    bp = flocp(&fbest[0], r, stk);
    if (!readd((DWORD)bp, (DWORD *)&best)) return;
    fgrname(gr, var, sizeof var);
    isk = fgrkname(gr, kvar, sizeof kvar);   /* a constant's web answers to imm<key> (every constant) and k<value> */
    id = rd(gr + 0x1c);
    for (pass = 0; pass < 2 && !done; pass++)   /* FPICKS: a line's own #k first, then a plain line */
    for (i = 0; i < nfreg; i++) {
        FDir *d = &fdir[i];
        const char *why = NULL, *lv; BYTE fl5;
        if (!d->var[0] || (strcmp(d->var, var) && !(isk && !strcmp(d->var, kvar)))) continue;
        lv = isk && !strcmp(d->var, kvar) ? kvar : var;   /* logged under the name the directive gave */
        if (strcmp(d->func, fn) && !(fn[0] == '_' && !strcmp(d->func, fn + 1))) continue;
        if (!pass) d->seen++;   /* every line of the name counts each sighting (FPICKS) */
        if (done || !FPICKS(d, pass)) continue;
        done = 1;
        favailtxt(gr, av, sizeof av);
        fl5 = rb(gr + 5);
        if (d->reg < 0) why = "unknown-register";
        else if (favail(gr, best) != 1) why = "layout (the pick is not in the avail set as read: wrong build offsets?)";
        else if (d->reg == best) {
            out("# c2force %d same %s %s web %lx gr %lx #%d %s avail %s\n", d->n, fn, lv, id, gr, d->seen, fregname(best), av);
            continue;
        }
        else if (fclass(d->reg) != fclass(best)) why = "class (another register class than the web's)";
        else if (d->reg == 5) why = "reserved (esp)";
        else if (fclass(d->reg) == 0 && REGAVAIL && !rd(REGAVAIL + delta + 4 * d->reg))
            why = "reserved (not available in this function: ebx kept for the aligned frame / EH, or ebp the frame pointer)";
        else if (d->reg == 6 && EBPOK && !rd(EBPOK + delta)) why = "reserved (ebp is this function's frame pointer)";
        else if ((fl5 & 0x80) && (d->reg == 6 || d->reg == 7 || d->reg == 8)) why = "byte (the web needs a byte register: eax ebx ecx edx only)";
        else if (favail(gr, d->reg) != 1) why = "interferes (not in the web's avail set: a coloured neighbour, a call or a fixed register holds it)";
        if (why) {
            out("# c2force %d refused %s %s web %lx gr %lx #%d %s want %s avail %s fl5 %x: %s\n", d->n, fn, lv, id, gr, d->seen,
                fregname(best), d->reg < 0 ? "?" : fregname(d->reg), av, fl5, why);
            continue;
        }
        for (k = 0; k < nfbest; k++) *flocp(&fbest[k], r, stk) = (DWORD)d->reg;
        out("# c2force %d applied %s %s web %lx gr %lx #%d %s -> %s avail %s\n", d->n, fn, lv, id, gr, d->seen, fregname(best),
            fregname(d->reg), av);
    }
}

/* c2force on x64 (cl 17.00 NColor; docs/c2/c2force.md "x64", ticket T32 M3). The decision point is in
 * NColProcessCandidateRegion just after NColDeterminePhysregAvail returned (17.00: 1006875b): ecx = the physreg SYM it
 * chose for the region (0: none), eax = fullCover, edi = L, esi = R, ebx = the region's useable BV, [esp+0x38] /
 * [esp+0x3c] = the region's first / last tuple, [esp+0x4c] = fullCover in memory. Everything after it (the recalc and
 * fold checks, the loads, R+0x1c, NColUpdateRegisterUsage's cuts from every alias, Postspill, the rewrite) sees the
 * forced register as if NColDeterminePhysregAvail had returned it with full cover.
 *     fpoint64 <id> <P> <full> <L> <R> <use> <first> <last> <fullmem> <ffo> <covered> <regattrib> <phys> <init>
 *              [<NColBestCoverage> <nRanges loc>]   (a partial cover: docs/c2/c2force.md "Limits (x64)")
 * ffo / covered: NColFindFirstOverlappingAvailRegion / NColDetermineCovered, c2's own full-cover test (the one the
 * preference pass of NColDeterminePhysregAvail makes); regattrib: RegAttrib; phys / init: the TLS offsets of the
 * physreg SYM table and of the qword int initial register set. A directive's REG (rax..r15, xmm0..15) becomes the
 * register of the same family (width / view) as c2's pick: rbx for a dword candidate is ebx. Refused, in this order:
 * class, reserved (rsp / RegAttrib bit 1, or not in the function's int set: rbp as the frame pointer), trimmed (not
 * in the region's useable set: a def / use cannot take it), interferes (not available over every range of the
 * region). Logged "# c2force <n> applied|same|refused <func> <var> web <lifetime> gr <L> #<k> <had> (-> <reg> |want
 * <reg> )avail <useable> tup <first> <last>[: why]". */
static int FX64;
static int FX86;             /* `set fx86 1`: the x86 compiler of the same source (VC/bin/c2.dll): registers in families
                              * of 8 (_RegName there: eax.. 1, ax.. 9, al cl dl bl ah ch dh bh 17, mm0.. 76, then the
                              * SSE / AVX views from ymm0 = 85 to fxmm7s = 204) */
static int FX1938;           /* `set fx1938 1`: 19.38 x64 register family table (zmm/ymm/xmm stride 32) */
static int FXSYMSZ = 0x64;   /* `set fxsymsz 60`: sizeof(SYM) in RegSym[] (17.00: 0x64, 19.38: 0x60) */
static int FXSBV0 = 0;       /* `set fxsbv0 1`: 19.38 SparseBitVectorBase nodes {next, base, lo, hi} */
static DWORD FXWEBS = 0xf640; static int FXWEBSZ = 0x5c;   /* `set fxwebs` / `fxwebsz`: the lifetime array (TLS), its stride */
static FLoc fxl[8];          /* P, full, L, R, use, first, last, fullmem */
static DWORD FXFFO, FXCOV, FXATTR, FXPHYS, FXINIT, FXBEST; static FLoc fxnr;   /* FXBEST: NColBestCoverage; fxnr:
                                         * where PCR keeps DPA's benefit, which BestCoverage fills with nRanges */
typedef DWORD (__fastcall *FxBest)(DWORD l, DWORD r, DWORD use, DWORD first, DWORD last, DWORD pn);
typedef DWORD (__fastcall *FxFfo)(DWORD p, DWORD first, DWORD last);
typedef int (__fastcall *FxCov)(DWORD ranges, DWORD avail, DWORD l, DWORD p);
static const char *fxnames[16] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                                   "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" };
static const char *fx86n[24] = { "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "ax", "cx", "dx", "bx", "sp",
                                 "bp", "si", "di", "al", "cl", "dl", "bl", "ah", "ch", "dh", "bh" };
static int fxidx(const char *s) {   /* rax..r15 -> 0..15, xmm0..xmm15 -> 0x100 + n, else -1 */
    int i; char *e;                  /* x86: eax..edi (or any view's name) -> 0..7, ah..bh -> 0x204..0x207, mmN 0x300 + N */
    if (FX86) {
        for (i = 0; i < 24; i++) if (!strcmp(s, fx86n[i])) return i < 20 ? i & 7 : 0x200 + (i & 7);
        if (s[0] == 'm' && s[1] == 'm' && s[2] >= '0' && s[2] <= '7' && !s[3]) return 0x300 + s[2] - '0';
        if (!strncmp(s, "xmm", 3) && s[3] >= '0' && s[3] <= '7' && !s[4]) return 0x100 + s[3] - '0';
        return -1;
    }
    for (i = 0; i < 16; i++) if (!strcmp(s, fxnames[i])) return i;
    for (i = 0; i < 8; i++) if (s[0] == 'e' && !strcmp(s + 1, fxnames[i] + 1)) return i;   /* eax..edi, r8d..r15d: the */
    if (s[0] == 'r' && isdigit((unsigned char)s[1])) {                                     /* names c2's own log prints */
        i = (int)strtol(s + 1, &e, 10);
        if (i >= 8 && i < 16 && (!strcmp(e, "d") || !strcmp(e, "w") || !strcmp(e, "b"))) return i;
    }
    if (!strncmp(s, "xmm", 3) && isdigit((unsigned char)s[3])) {
        i = (int)strtol(s + 3, &e, 10);
        if (!*e && i < 16) return 0x100 + i;
    }
    return -1;
}
static void fxrn(int n, char *t, int max) {   /* c2's name of register number n (_RegName) */
    DWORD p = 0;
    t[0] = 0;
    if (n > 0 && REGNAME) readd(REGNAME + delta + 4 * n, &p);
    if (!p || !rstr(p, t, max)) _snprintf(t, max, "r#%d", n);
    t[max - 1] = 0;
}
static int fxsbv(DWORD bv, int n) {   /* bit n of a sparse BV {head, pool}; nodes {base, low, high, next} or 19.38 {next, base, low, high} */
    DWORD x = bv ? rd(bv) : 0; int k = 0;
    while (x && k++ < 4096) {
        if (FXSBV0) {
            if (rd(x + 4) == (DWORD)(n & ~63)) return (int)(((n & 63) < 32 ? rd(x + 8) : rd(x + 0xc)) >> (n & 31) & 1);
            x = rd(x);
        } else {
            if (rd(x) == (DWORD)(n & ~63)) return (int)(((n & 63) < 32 ? rd(x + 4) : rd(x + 8)) >> (n & 31) & 1);
            x = rd(x + 0xc);
        }
    }
    return 0;
}
static int fxfam(int n) {           /* the first register of n's family, 0: none c2force knows */
    if (FX86) {
        if (n >= 1 && n <= 24) return ((n - 1) & ~7) + 1;
        if (n >= 76 && n <= 83) return 76;
        return n >= 85 && n <= 204 ? 85 + ((n - 85) & ~7) : 0;
    }
    if (FX1938) {
        if (n >= 1 && n <= 64) return ((n - 1) & ~15) + 1;
        if (n >= 120 && n <= 183) return 120 + ((n - 120) & ~31);
        if (n >= 184 && n <= 199) return 184;
        return n >= 200 && n <= 423 ? 200 + ((n - 200) & ~31) : 0;
    }
    return n >= 1 && n <= 64 ? ((n - 1) & ~15) + 1 : n >= 112 && n <= 351 ? 112 + ((n - 112) & ~15) : 0;
}
static int fxcls(int fam) {         /* 0 integer, 0x100 xmm, 0x300 mm */
    if (FX86) return fam < 25 ? 0 : fam == 76 ? 0x300 : 0x100;
    return fam >= (FX1938 ? 120 : 112) ? 0x100 : 0;
}
static void fxavail(DWORD use, int fam, char *t, int max) {   /* the useable registers of the pick's family */
    int k, m = 0; char nm[16];
    t[0] = 0;
    for (k = 0; fam && k < (FX86 ? 8 : 16) && m < max - 16; k++)
        if (fxsbv(use, fam + k)) { fxrn(fam + k, nm, sizeof nm); m += sprintf(t + m, m ? ",%s" : "%s", nm); }
    if (!m) strcpy(t, "-");
}
/* spill / unspill / prio on NColor (17.00; the 14.00 routines below read Color's webs). NColor has no benefit that sends
 * a value to memory: a region with no register (P = 0) takes c2's own path for that: rematerialise, fold the uses, use
 * the home as a memory operand, or take a register for one window only (ncolor.md 3.2 step 9).
 *     spill FUNC VAR[#k]     the register NColDeterminePhysregAvail found for the region (#k: the k-th) is taken away, as if
 *                            every register had been busy
 *     unspill FUNC VAR[#k]   the benefit of a region whose value c2 could recompute is raised above the cost of its
 *                            definition, so c2 keeps the register instead of recomputing the value at each use
 *     prio FUNC VAR first|last|same|N   the order the candidates are processed in (NColPrioritizeCandidates' array, at
 *                            ncol_state): VAR to the front or back of its register class, or to place N in it (the class's
 *                            own numbering; c2 counts the non-integer candidates and stops there, so a candidate never
 *                            crosses). Any order is valid: each region tests what is free when its turn comes. */
static int FXBEN = -1; static FLoc fxben;   /* `fpben <loc>`: where the region's benefit is at the point */
static int FXOHOOKID = -1, FXOHOOK = -1; static FLoc fxoarr; static DWORD FXNFP;   /* `fporder <id> <array> <count tls>` */
static void fxvar(DWORD L, char *var, char *base) {   /* a lifetime's c2ncol row name, and the stem before $N */
    DWORD sym = rd(L + 4), x = sym ? rd(sym + SNAME) : 0, np = x ? rd(x + SNSTR) : 0; int n;
    var[0] = 0;
    if (np) rstr(np, var, VNMAX);
    if (!var[0] || !strcmp(var, "?")) _snprintf(var, VNMAX, rb(sym + SKIND) == 3 ? "t%lu" : "s%lu", rd(sym + SNUM));
    var[VNMAX - 1] = 0;
    strcpy(base, var);
    n = (int)strlen(base);
    while (n > 0 && isdigit((unsigned char)base[n - 1])) n--;
    if (n > 0 && n < (int)strlen(base) && base[n - 1] == '$') base[n - 1] = 0;
}
static int fxnamed1(const char *want, const char *var, const char *base) {
    return !strcmp(want, "*") || !strcmp(want, var) || (!strchr(want, '$') && !strcmp(want, base));   /* *: every one */
}
static int fxnamed(const char *want, const char *var, const char *base) {   /* x86: `s` is `_s` too, as elsewhere */
    return fxnamed1(want, var, base) || (FX86 && var[0] == '_' && want[0] != '_' && fxnamed1(want, var + 1, base + 1));
}
/* A constant's candidate (NColor, both compilers' tables): one definition `t <- K` (OPENTERLOAD, immcand.md 7.1) also
 * answers to k<value> (k0, k-1, k1357; a line may write k0x54d), as Color's constant webs do (fgrkname). The lifetime's
 * definitions are the list L+0x14 {next, tuple number}; the tuples by number are the TLS array `set fxtups` (x86 f61c). */
static DWORD FXTUPS = 0;
static int fxkname(DWORD L, char *k, int max) {
    DWORD tls = tlsblock(), defs, num, arr, t, s;
    k[0] = 0;
    if (!FXTUPS || !tls || !L) return 0;
    defs = rd(L + 0x14);
    if (!defs || rd(defs)) return 0;                  /* one definition only */
    num = rd(defs + 4); arr = rd(tls + FXTUPS);
    if (!arr || num > 0x1000000) return 0;
    t = rd(arr + 4 * num);
    s = t ? rd(t + LSRC) : 0;
    if (!s || kindof(s) != 7 || rd(s + LNEXT)) return 0;
    _snprintf(k, max, "k%d", (int)rd(s + (LICON < 0 ? LPAY : LICON)));
    k[max - 1] = 0;
    return 1;
}
static int fxkwant(const char *want, const char *k) {   /* `k0`, `k-1`, `k1357`, `k0x54d` against a k<value> name */
    char *e; long w;
    if (!k[0] || want[0] != 'k' || !want[1]) return 0;
    w = strtol(want + 1, &e, 0);
    return !*e && (int)w == atoi(k + 1);
}
static int fxmatch(const char *want, DWORD L, const char *var, const char *base) {
    char k[24];
    if (fxnamed(want, var, base)) return 1;
    return want[0] == 'k' && fxkname(L, k, sizeof k) && fxkwant(want, k);
}
static void force_nspill(Regs *r, DWORD *stk, DWORD L, const char *fn);
static int nstepon(const char *fn);
static void nstepranges(DWORD tls, DWORD nr);
static void force_norder(Regs *r, DWORD *stk);
static void force_ncol(Regs *r, DWORD *stk) {
    char fn[FNMAX], var[VNMAX], base[VNMAX], av[300], had[16], want[16], why[240];
    DWORD L, R, P, use, sym, x, np, tls, first, last, pf = 0, rr, web;
    int i, pick, fam, idx, fnum, n, done = 0, pass;
    if (!fcurname(fn, sizeof fn)) return;
    force_nspill(r, stk, *flocp(&fxl[2], r, stk), fn);
    if (!nfreg) return;
    P = *flocp(&fxl[0], r, stk); L = *flocp(&fxl[2], r, stk); R = *flocp(&fxl[3], r, stk);
    use = fxl[4].kind == 3 ? ((DWORD *)r)[fxl[4].reg] + fxl[4].off : *flocp(&fxl[4], r, stk);
    first = *flocp(&fxl[5], r, stk); last = *flocp(&fxl[6], r, stk);
    sym = rd(L + 4); x = sym ? rd(sym + SNAME) : 0; np = x ? rd(x + SNSTR) : 0;
    var[0] = 0;
    if (np) rstr(np, var, sizeof var);
    if (!var[0] || !strcmp(var, "?")) _snprintf(var, sizeof var, rb(sym + SKIND) == 3 ? "t%lu" : "s%lu", rd(sym + SNUM));
    var[sizeof var - 1] = 0;
    strcpy(base, var);                 /* c2ncol's basename: p$1 -> p */
    n = (int)strlen(base);
    while (n > 0 && isdigit((unsigned char)base[n - 1])) n--;
    if (n > 0 && n < (int)strlen(base) && base[n - 1] == '$') base[n - 1] = 0;
    tls = tlsblock();
    web = tls && rd(tls + FXWEBS) ? (L - rd(tls + FXWEBS)) / FXWEBSZ : 0;
    pick = P ? (int)rd(P + SNUM) : 0;
    fam = fxfam(pick);
    for (pass = 0; pass < 2 && !done; pass++)   /* FPICKS: a line's own #k first, then a plain line */
    for (i = 0; i < nfreg; i++) {
        FDir *d = &fdir[i];
        const char *w = NULL;
        if (!d->var[0] || !fxmatch(d->var, L, var, base)) continue;
        if (strcmp(d->func, fn) && !(fn[0] == '_' && !strcmp(d->func, fn + 1))) continue;
        if (!pass) d->seen++;   /* every line of the name counts each sighting (FPICKS) */
        if (done || !FPICKS(d, pass)) continue;
        done = 1;
        idx = fxidx(d->rgs);
        fxrn(pick, had, sizeof had);
        fxavail(use, fam, av, sizeof av);
        strncpy(want, d->rgs, sizeof want - 1); want[sizeof want - 1] = 0;
        fnum = -1;
        if (idx < 0) w = FX86 ? "unknown-register (want eax..edi, ah..bh, xmm0..xmm7 or mm0..mm7)" :
                              "unknown-register (want rax..r15 or xmm0..xmm15)";
        else if (!P) w = "noreg (NColDeterminePhysregAvail found no register for this region: nothing to replace)";
        else if (!tls || !FXPHYS || P != rd(tls + FXPHYS) + (DWORD)pick * FXSYMSZ || !fxsbv(use, pick))
            w = "layout (c2's pick does not read as a physreg of the region's useable set: wrong build offsets?)";
        else if (!fam) w = "class (c2's pick is in no register family c2force knows)";
        else if ((idx & 0x100) + (idx >= 0x300 ? 0x200 : 0) != fxcls(fam)) w = "class (another register class than the candidate's)";
        else if (FX86 && fam == 17 && idx < 0x100 && idx > 3) w = "class (a byte candidate: esp, ebp, esi and edi have no byte registers)";
        else if (FX86 && fam != 17 && (idx & 0x200) && idx < 0x300) w = "class (ah..bh: only a byte candidate takes them)";
        if (!w) {
            int ig = !fxcls(fam);             /* an integer register */
            fnum = fam + (idx & 15);
            fxrn(fnum, want, sizeof want);
            if (fnum == pick) {
                out("# c2force %d same %s %s web %lx gr %lx #%d %s avail %s tup %lx %lx\n", d->n, fn, var, web, L, d->seen, had,
                    av, first, last);
                continue;
            }
            if (ig && (idx == 4 || (FXATTR && (rd(FXATTR + delta + 4 * fnum) & 2))))
                w = FX86 ? "reserved (esp: not allocatable)" : "reserved (rsp: not allocatable)";
            else if (ig && FXINIT && tls && !fxsbv(rd(tls + FXINIT), 1 + (FX86 && fam == 17 ? idx & 3 : idx)))
                w = FX86 ? "reserved (not in this function's int registers: ebp as the frame pointer, ebx as the base pointer)" :
                    "reserved (not in this function's int registers: rbp as the frame pointer)";
            else if (!fxsbv(use, fnum))
                w = "trimmed (not in the region's useable set: one of its instructions cannot take it, e.g. r13 in a funclet)";
            else if (!tls || !FXFFO || !FXCOV || !FXPHYS) w = "layout (no TLS block or no coverage functions)";
            else {
                pf = rd(tls + FXPHYS) + (DWORD)fnum * FXSYMSZ;
                if (rd(pf + SNUM) != (DWORD)fnum) w = "layout (the physreg table does not read as such: wrong build offsets?)";
                else {
                    rr = ((FxFfo)(FXFFO + delta))(pf, first, last);
                    if (!rr || !((FxCov)(FXCOV + delta))(rd(R + 0x10), rr, L, pf)) {
                        _snprintf(why, sizeof why, "interferes (%s is not available over the whole region %lx..%lx: a "
                                  "call, a fixed register or a candidate allocated before holds it there%s)", want, first,
                                  last, *flocp(&fxl[1], r, stk) ? "; c2 found a full cover, so it never takes a partial one"
                                  : "");
                        why[sizeof why - 1] = 0;
                        w = why;
                        if (!*flocp(&fxl[1], r, stk) && FXBEST) {
                            /* c2's own pick is a partial cover (NColBestCoverage: no register covers the whole region),
                             * so the choice is among partial covers: BestCoverage again, its useable set REG alone,
                             * fills the covered ranges (TLS f668) and their count for REG, as if REG had scored best */
                            static DWORD node[4], bv[4]; DWORD nr = 0, got;
                            if (FXSBV0) {
                                node[0] = 0; node[1] = (DWORD)fnum & ~63u; node[2] = node[3] = 0;
                                node[(fnum & 63) < 32 ? 2 : 3] = 1u << (fnum & 31);
                                bv[0] = (DWORD)node; bv[1] = (DWORD)node; bv[2] = 0; bv[3] = rd(use + 0xc);
                            } else {
                                node[0] = (DWORD)fnum & ~63u; node[1] = node[2] = node[3] = 0;
                                node[(fnum & 63) < 32 ? 1 : 2] = 1u << (fnum & 31);
                                bv[0] = (DWORD)node; bv[1] = rd(use + 4);
                            }
                            got = ((FxBest)(FXBEST + delta))(L, R, (DWORD)bv, first, last, (DWORD)&nr);
                            if (got == pf && nr > 0) {
                                *flocp(&fxl[0], r, stk) = pf;            /* fullCover stays 0: PCR's partial path */
                                *flocp(&fxnr, r, stk) = nr;
                                out("# c2force %d applied %s %s web %lx gr %lx #%d %s -> %s avail %s tup %lx %lx: partial "
                                    "(%lu ranges; c2's pick was a partial cover too)\n", d->n, fn, var, web, L, d->seen,
                                    had, want, av, first, last, nr);
                                if (nstepon(fn)) {
                                    out("# ncolstep forced %s %.39s %s at %lx:", fn, var, want, first);
                                    nstepranges(tls, nr);
                                }
                                continue;
                            }
                            _snprintf(why, sizeof why, "interferes (%s covers no part of the region %lx..%lx that "
                                      "NColBestCoverage would take: c2's pick is a partial cover, and %s scores none)",
                                      want, first, last, want);
                            why[sizeof why - 1] = 0;
                        }
                    }
                }
            }
        }
        if (w) {
            out("# c2force %d refused %s %s web %lx gr %lx #%d %s want %s avail %s tup %lx %lx: %s\n", d->n, fn, var, web, L,
                d->seen, had, want, av, first, last, w);
            continue;
        }
        *flocp(&fxl[0], r, stk) = pf;
        *flocp(&fxl[1], r, stk) = 1;
        *flocp(&fxl[7], r, stk) = 1;
        out("# c2force %d applied %s %s web %lx gr %lx #%d %s -> %s avail %s tup %lx %lx\n", d->n, fn, var, web, L, d->seen, had,
            want, av, first, last);
    }
}

/* c2force slots (ticket T32 M2, docs/c2/c2force.md "Slots"): move a frame element to another offset after the packer
 * placed every element (ColorStackElements' exit: after the offset loop and FixOffsetsForEbpAdj, so offsets are the
 * listing's `name$ = N`). Directive `slot FUNC VAR OFF`: VAR the listing name (_i$, _ch$815, $T815, tv12) or @IDX
 * (the element number, SYM+0x3c). The cfg names the build's globals:
 *     fslot <hook id> <nelem> <num2sym> <liveondef> <colours> <ncolours> <func> <cap off> <flags off> <alloca mask>
 *           <nohome byte off> <cookie off> <gscopy mask> <overlays>
 * A move is legal when the new range [OFF, OFF+size) lies inside one colour's slot (the OVERLAY list: frame size and
 * every other slot unchanged), OFF is aligned as the packer aligns it (min(1 << (SYM+0x2c - 1), FUNC cap or 4)), and
 * no element whose bytes it overlaps conflicts with VAR (c2's own test: X in LiveOnDef[VAR] or VAR in LiveOnDef[X],
 * or either never shares, SYM.fl6 & 4). Refused: param (VAR is a parameter), gs (the function has /GS buffers),
 * param-home (a parameter's home where c2 offers none: cookie, GS copies, alloca, FUNC's no-home bit), shared (another
 * element has VAR's SSR). Applied moves keep the overlay lists right (the scheduler's and alias analysis' "which
 * symbols share a slot", StkGetOverlayedSyms): VAR leaves its old overlay's list and is appended to the new one's. */
#define MAXFS 2048          /* M&B 0x49fa10: 733 slot lines */
typedef struct { int n; const char *func; char var[VNMAX]; int idx; long off; int seen; int home; } FSDir;
static FSDir fsdir[MAXFS]; static int nfsdir;
/* SYM fields force_slot / force_slot64 read (x86 defaults; `fslot64` sets the x64 ones): the storage record, the kind
 * byte, a temporary's number and frame offset, the size, the alignment code, fl6 */
static int FS_SSR = 0, FS_KIND = 4, FS_TNUM = 0x1c, FS_TOFF = 0x28, FS_SIZE = 0x20, FS_ACODE = 0x2c, FS_FL6 = 6;
static int FS_SSROFF = 0x18, FS_NOHOME_MASK = 1, FS_STEP_INV = 0, GR_BEN = 0x40;
static int FSHOOKID = -1, FSHOOK = -1, FSHOOK2ID = -1, FSHOOK2 = -1, FS64 = 0;
static int FS_INDEX = 0x3c;                      /* SYM: the element's number */
static int FS_ONEXT = 0x10;                      /* the overlay node's next (17.00: +0xc) */
/* cl 17.00 x86 (VC/bin/c2.dll, `set fs86 1`): 14.00's frame rules (force_slot's: parameter homes and locals in one
 * coordinate space, esp and ebp frames) over 17.00's objects: the packer's state is a StackPack in a register, FUNC and
 * the overlay list are in the TLS block. fsctx = that StackPack, read at each hook (the hooks run under one lock). */
static int FS86 = 0; static DWORD fsctx;
static DWORD FS_TFUNC, FS_TOVL, FS_TNOHOME, FS_TMOD;      /* fslot64's: TLS offsets, MOD / FUNC / StackPack fields */
static int FS_MODGS, FS_SHADOW, FS_ONEL, FS_OLOD, FS_OCOL, FS_ONCOL, FS_ONPAR, FS_ON2S, FS_NNEXT;
static DWORD FS_NEL, FS_N2S, FS_LOD, FS_COL, FS_NCOL, FS_FUNC, FS_OVL;
#define FSSP (FS86 || FS64)      /* 17.00: the state is a StackPack */
#define FSG(name, glob, off) static DWORD fs##name(void) { return FSSP ? (fsctx ? rd(fsctx + off) : 0) : rd(glob + delta); }
FSG(NEL, FS_NEL, FS_ONEL) FSG(N2S, FS_N2S, FS_ON2S) FSG(LOD, FS_LOD, FS_OLOD) FSG(COL, FS_COL, FS_OCOL) FSG(NCOL, FS_NCOL, FS_ONCOL)
static DWORD fsFUNC(void) { return FSSP ? rd(tlsblock() + FS_TFUNC) : rd(FS_FUNC + delta); }
static DWORD fsOVL(void) { return FSSP ? rd(tlsblock() + FS_TOVL) : rd(FS_OVL + delta); }
static int FS_CAP, FS_FLAGS, FS_ALLOCA, FS_NOHOME, FS_COOKIE, FS_GSCOPY;
/* the colour record (`fcol`): its size and the offset of its /GS byte (13.10: 0x1c, +0x18; 13.00.9466: 0x18, none = -1);
 * FS_COOKIE 0: the build's FUNC has no cookie field force_slot reads (13.00.9466: its packer has no /GS rule) */
static int FS_CSZ = 0x1c, FS_CGS = 0x18;
/* 12.00.8966: neither SYM nor colour has an alignment; its offset loop aligns by size (10703f7b: 1 byte not at all, 2
 * bytes to 2, else to _DefaultAlign, `set fs_dalign <VA>`), and in a function whose stack c2 aligns (FUNC+flags &
 * `set fs_dbl8 <mask>`) a colour with a double (type 4008) to 8. */
static DWORD FS_DALIGN = 0, FS_DBL8 = 0;
static long fsalign(long size) { long d = (long)rd(FS_DALIGN + delta); return size == 1 ? 1 : size == 2 ? 2 : d > 0 ? d : 4; }
#define FSCOLGS(col, j) (FS_CGS >= 0 && rb((col) + FS_CSZ * (j) + FS_CGS))
static int fsbit(DWORD sbv, int n) {            /* bit n of an SBV (14.00/15.00 64-bit nodes, 13.10 32-bit) */
    DWORD x = sbv ? rd(sbv) : 0; int k = 0;
    while (x && k++ < 100000) {
        DWORD base = rd(x);
        if (GSBV32) {
            if (base == (DWORD)(n & ~31)) return (int)(rd(x + 8) >> (n & 31) & 1);
            x = rd(x + 4);
        } else {
            if (base == (DWORD)(n & ~63)) return (int)(((n & 63) < 32 ? rd(x + 4) : rd(x + 8)) >> (n & 31) & 1);
            x = rd(x + 0xc);
        }
    }
    return 0;
}
static void fsname(DWORD sym, char *nm, int max) {   /* the listing's name of a frame element */
    BYTE k = rb(sym + FS_KIND); DWORD rec = rd(sym + FS_SSR), sp, scope; char s[VNMAX];
    s[0] = 0;
    if (k == 3) { _snprintf(nm, max, "tv%lu", rd(sym + FS_TNUM)); nm[max - 1] = 0; return; }
    sp = rec ? rd(rec + SNSTR) : 0; scope = rec ? rd(rec + 0x28) : 0;
    if (sp) rstr(sp, s, sizeof s);
    if (!s[0]) _snprintf(nm, max, "$T%lu", scope);
    else if (scope && k != 5 && !FS64) _snprintf(nm, max, "%s$%lu", s, scope);   /* a parameter: name$ */
    /* x64: the listing numbers a block local's scope itself (ch$1); the name is the stem `ch$` (fsmatch's stem rule) */
    else _snprintf(nm, max, "%s$", s);
    nm[max - 1] = 0;
}
static int fsmatch(const char *want, const char *nm) {   /* exact listing name, or (no '$' in want) its stem: x = _x$815 */
    const char *a = want, *b = nm; size_t n;
    if (!strcmp(want, nm)) return 1;
    n = strlen(want);                        /* x, _x and _x$ (a listing name without the scope number) are stems */
    if (strchr(want, '$') && !(want[n - 1] == '$' && strchr(want, '$') == want + n - 1 && want[0] != '$')) return 0;
    if (*a == '_') a++;
    if (*b == '_') b++;
    n = strcspn(a, "$");
    return n == strcspn(b, "$") && !strncmp(a, b, n) && b[n] == '$';
}
/* A directive's frame element name `x$N` whose N no element has any more: an edit to the translation unit before the
 * function (a header, M&B 2d18859b) renumbers the scope suffixes of every later function (WinMain 0x4d9450's
 * `_pi2$135317` became `_pi2$135287`). When no element is VAR exactly and exactly one has its stem (`_pi2$`), VAR
 * becomes that element's name for this compile, logged as `renumbered`. Several with the stem: left as it is (the
 * line is then refused missing, as before). */
static void fsrenum(char *var, int nel, DWORD n2s, int n, const char *fn) {
    int j, hits = 0; char nm[VNMAX], stem[VNMAX], got[VNMAX]; const char *dl = strrchr(var, '$');
    if (var[0] == '@' || var[0] == '$' || !dl || !dl[1] || strspn(dl + 1, "0123456789") != strlen(dl + 1)) return;
    for (j = 0; j < nel; j++) { fsname(rd(n2s + 4 * j), nm, sizeof nm); if (!strcmp(var, nm)) return; }
    _snprintf(stem, sizeof stem, "%.*s", (int)(dl - var + 1), var); stem[sizeof stem - 1] = 0;
    got[0] = 0;
    for (j = 0; j < nel; j++) {
        fsname(rd(n2s + 4 * j), nm, sizeof nm);
        if (fsmatch(stem, nm)) { hits++; strcpy(got, nm); }
    }
    if (hits != 1) return;
    out("# c2force %d renumbered %s %s -> %s (no element has the old scope number; one has its stem %s)\n", n, fn,
        var, got, stem);
    strcpy(var, got);
}
static long fsoff(DWORD sym) { return (long)(rb(sym + FS_KIND) == 3 ? rd(sym + FS_TOFF) : rd(rd(sym + FS_SSR) + FS_SSROFF)); }
static void fsload(char *line, int n) {           /* slot FUNC VAR OFF */
    char fn[FNMAX], var[VNMAX], o[32], *e, *h; FSDir *d;
    for (h = strchr(line, '#'); h; h = strchr(h + 1, '#'))       /* a comment starts with '#' after a blank */
        if (h > line && (h[-1] == ' ' || h[-1] == '\t')) { *h = 0; break; }
    if (nfsdir >= MAXFS || sscanf(line, "slot %" FNS "s %255s %31s", fn, var, o) != 3) { out("# c2force %d bad\n", n); return; }
    d = &fsdir[nfsdir++];
    memset(d, 0, sizeof *d);
    d->n = n; d->func = fnkeep(fn); strcpy(d->var, var);
    d->idx = var[0] == '@' ? atoi(var + 1) : -1;          /* @IDX: the element number */
    d->home = -1;
    if (o[0] == 'p' && isdigit((unsigned char)o[1])) {    /* x64: pI, parameter home slot I (packer offset 8 + 8I) */
        d->home = (int)strtol(o + 1, &e, 10);
        d->off = 8 + 8L * d->home;
    } else d->off = strtol(o, &e, 0);
    if (*e || (d->home >= 0 && !FS64)) { out("# c2force %d bad\n", n); nfsdir--; return; }
    if (d->home >= 0) out("# c2force %d directive slot %s %s p%d\n", n, d->func, d->var, d->home);
    else out("# c2force %d directive slot %s %s %ld\n", n, d->func, d->var, d->off);
}
static DWORD fsovl(long off, long sz, DWORD *prev) {   /* the overlay whose range holds [off, off+sz) */
    DWORD o = fsOVL(); int k = 0;
    for (; o && k++ < 100000; o = rd(o + FS_ONEXT)) {
        long b = (long)rd(o), s = (long)rd(o + 4);
        if (b <= off && off + sz <= b + s) return o;
    }
    (void)prev;
    return 0;
}
static int fsinlist(DWORD o, DWORD sym) { DWORD n = rd(o + 8); int k = 0;
    for (; n && k++ < 100000; n = rd(n)) if (rd(n + 4) == sym) return 1;
    return 0;
}
static int fsinany(DWORD sym) {                     /* 1 if sym is listed in any overlay */
    DWORD o = fsOVL(); int k = 0;
    for (; o && k++ < 100000; o = rd(o + FS_ONEXT)) if (fsinlist(o, sym)) return 1;
    return 0;
}
static void fsunlink_other(DWORD sym, DWORD keep) { /* take sym out of every overlay list except keep */
    DWORD o = fsOVL(), *pp, n; int k = 0;
    for (; o && k++ < 100000; o = rd(o + FS_ONEXT)) {
        if (o == keep || !fsinlist(o, sym)) continue;
        if (rd(rd(o + 8)) == 0) continue;            /* its only member stays listed: fsempty drops the range */
        for (pp = (DWORD *)(o + 8); (n = *pp) != 0; pp = (DWORD *)n)
            if (rd(n + 4) == sym) { *pp = rd(n); break; }
    }
}
static void fsappend(DWORD o, DWORD sym) {          /* at the tail: StkUpdateOverlayOffsets reads the head's offset */
    DWORD *pp = (DWORD *)(o + 8), *node = (DWORD *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 8);
    if (!node) return;
    while (*pp) pp = (DWORD *)*pp;
    node[1] = sym;
    *pp = (DWORD)node;
}
static void fsempty(void) {    /* an overlay none of whose listed members sits in it any more keeps no range */
    DWORD o = fsOVL(), n; int k = 0, any, q;
    for (; o && k++ < 100000; o = rd(o + FS_ONEXT)) {
        long b = (long)rd(o), sz = (long)rd(o + 4);
        if (!rd(o + 8) || !sz) continue;
        for (any = 0, q = 0, n = rd(o + 8); n && q++ < 100000; n = rd(n)) {
            long x = fsoff(rd(n + 4)), xz = (long)rd(rd(n + 4) + FS_SIZE);
            if (x < b + sz && b < x + xz) any = 1;
        }
        if (!any) *(DWORD *)(o + 4) = 0;
    }
}
/* The directives for one function are a target layout, checked as a whole: every move that passes the element's own
 * tests (param, gs, align, noslot) is a candidate; then each candidate is checked against every other element at its
 * final offset (the other candidates moved: a swap of two slots is legal when the two never conflict with what they
 * land on), the failures dropped and the rest checked again until none fails. Then every survivor is applied. */
#define MAXFE 2048
static FLoc fs64this;     /* where the slot point has StackPack (17.00) */
static void force_slot(Regs *r, DWORD *stk) {
    char fn[FNMAX], nm[VNMAX], xn[VNMAX];
    static char why[MAXFE][300];
    int i, j, e, nel, ncol, gs = 0, hits, nc = 0, c, q, drop;
    static int ce[MAXFE], cd[MAXFE], cok[MAXFE]; static BYTE cwas[MAXFE]; static long coff[MAXFE]; static DWORD cov[MAXFE];   /* static: 12 KB */
    DWORD n2s, lod, col, func, sym, xs;
    if (!nfsdir || !fcurname(fn, sizeof fn)) return;
    if (FS86) fsctx = *flocp(&fs64this, r, stk);
    nel = (int)fsNEL(); n2s = fsN2S(); lod = fsLOD();
    col = fsCOL(); ncol = (int)fsNCOL(); func = fsFUNC();
    if (nel <= 0 || nel > 100000 || !n2s || !lod) return;
    for (j = 0; j < ncol && j < 100000; j++) if (FSCOLGS(col, j)) gs = 1;
    for (i = 0; i < nfsdir; i++) {                              /* 1: each directive on its own */
        FSDir *d = &fsdir[i];
        long eoff, esz, a, cap; BYTE code, ek;
        const char *w = NULL; char wb[300];
        if (strcmp(d->func, fn) && !(fn[0] == '_' && !strcmp(d->func, fn + 1))) continue;
        d->seen++;
        if (d->idx < 0) fsrenum(d->var, nel, n2s, d->n, fn);
        e = -1; hits = 0;
        for (j = 0; j < nel; j++) {
            fsname(rd(n2s + 4 * j), nm, sizeof nm);
            if (d->idx >= 0 ? j == d->idx : fsmatch(d->var, nm)) { if (e < 0) e = j; hits++; }
        }
        if (e < 0) {
            static char ls[16384]; int m = 0;
            ls[0] = 0;
            for (j = 0; j < nel && m < (int)sizeof ls - 300; j++) {
                xs = rd(n2s + 4 * j); fsname(xs, xn, sizeof xn);
                m += _snprintf(ls + m, sizeof ls - m, m ? " %s@%ld" : "%s@%ld", xn, fsoff(xs));
            }
            out("# c2force %d refused %s %s elem -1: missing (no frame element of that name; the %d elements: %s)\n",
                d->n, fn, d->var, nel, ls);
            continue;
        }
        sym = rd(n2s + 4 * e);
        fsname(sym, nm, sizeof nm);
        eoff = fsoff(sym); esz = (long)rd(sym + FS_SIZE); ek = rb(sym + FS_KIND);
        for (c = 0; c < nc; c++) if (ce[c] == e) break;
        if (hits > 1) w = "ambiguous (several elements have that name: give @IDX)";
        else if (c < nc) w = "duplicate (an earlier directive moves this element)";
        else if (d->off == eoff) {
            out("# c2force %d same %s %s elem %d size %ld %ld\n", d->n, fn, nm, e, esz, eoff);
            continue;
        }
        else if (ek == 5) w = "param (a parameter's home is fixed by the calling convention)";
        else if (gs) w = "gs (the function has /GS buffers: their order against the cookie is not checked)";
        else if (!fsovl(eoff, esz, NULL)) w = "layout (the element's own slot is in no overlay as read: wrong build offsets?)";
        else if (nc >= MAXFE) w = "too many (more than 2048 slot moves in one function)";
        if (!w) {
            code = FS_ACODE ? rb(sym + FS_ACODE) : 0;
            a = code ? 1L << (code - 1) : 1;
            cap = (func && FS_CAP) ? (long)rd(func + FS_CAP) : 0;
            if (!cap) cap = 4;
            if (a > cap) a = cap;
            if (FS_DALIGN)
                a = func && (rd(func + FS_FLAGS) & FS_DBL8) && (rd(sym + 0x10) & 0xffff) == 0x4008 ? 8 : fsalign(esz);
            if (d->off % a) {
                _snprintf(wb, sizeof wb, "align (offset %ld is not a multiple of %ld, the packer's alignment for it)", d->off, a);
                wb[sizeof wb - 1] = 0; w = wb;
            } else if (!fsovl(d->off, esz, NULL))
                w = "noslot (no colour slot holds the whole range: the frame would grow, or it straddles two slots)";
        }
        if (w) {
            out("# c2force %d refused %s %s elem %d size %ld %ld want %ld: %s\n", d->n, fn, nm, e, esz, eoff, d->off, w);
            continue;
        }
        ce[nc] = e; cd[nc] = i; coff[nc] = d->off; cov[nc] = fsovl(d->off, esz, NULL); cok[nc] = 1; nc++;
    }
    do {                                                         /* 2: the layout as a whole */
        drop = 0;
        for (c = 0; c < nc; c++) {
            long eo, ez, xo, xz; int xm, nov;
            if (!cok[c]) continue;
            sym = rd(n2s + 4 * ce[c]); eo = coff[c]; ez = (long)rd(sym + FS_SIZE);
            why[c][0] = 0;
            for (j = 0, nov = 0; j < nel; j++) {
                int wl = (int)strlen(why[c]);
                if (j == ce[c]) continue;
                if (why[c][0] && strncmp(why[c], "overlap", 7)) break;   /* one param-home / shared reason is enough */
                xs = rd(n2s + 4 * j);
                for (xm = 0, q = 0; q < nc; q++) if (cok[q] && ce[q] == j) { xm = 1; break; }
                xo = xm ? coff[q] : fsoff(xs); xz = (long)rd(xs + FS_SIZE);
                if (xo >= eo + ez || eo >= xo + xz) continue;
                fsname(xs, xn, sizeof xn);
                if (why[c][0]) {                                     /* every other element it overlaps, named */
                    if (fsbit(rd(lod + 4 * ce[c]), j) || fsbit(rd(lod + 4 * j), ce[c]) || (rb(sym + FS_FL6) & 4) || (rb(xs + FS_FL6) & 4)) {
                        if (wl < 240) _snprintf(why[c] + wl - 1, 300 - wl, "; %s%s at %ld size %ld)", xn, xm ? " (moved)" : "", xo, xz);
                        else if (!nov++) _snprintf(why[c] + wl - 1, 300 - wl, "; ..)");
                    }
                }
                else if (rb(xs + FS_KIND) == 5 && func && ((FS_COOKIE && rd(func + FS_COOKIE)) || (FS_GSCOPY && (rd(func + FS_FLAGS) & (DWORD)FS_GSCOPY)) ||
                                                (FS_ALLOCA && (rd(func + FS_FLAGS) & (DWORD)FS_ALLOCA)) || (FS_NOHOME && (rb(func + FS_NOHOME) & (BYTE)FS_NOHOME_MASK))))
                    _snprintf(why[c], 300, "param-home (%s's home: c2 offers no parameter homes in this function: a /GS "
                              "cookie or GS copies, alloca, or FUNC's no-home bit)", xn);
                else if (rb(sym + FS_KIND) == 4 && rb(xs + FS_KIND) == 4 && rd(xs + FS_SSR) == rd(sym + FS_SSR))
                    _snprintf(why[c], 300, "shared (%s has the same storage record)", xn);
                else if (fsbit(rd(lod + 4 * ce[c]), j) || fsbit(rd(lod + 4 * j), ce[c]) || (rb(sym + FS_FL6) & 4) || (rb(xs + FS_FL6) & 4))
                    _snprintf(why[c], 300, "overlap (%s%s at %ld size %ld is live at the same time%s)", xn,
                              xm ? " (moved)" : "", xo, xz, (rb(sym + FS_FL6) & 4) || (rb(xs + FS_FL6) & 4) ?
                              ": one of the two never shares (fl6 & 4)" : "");
                why[c][299] = 0;
            }
            if (why[c][0]) { cok[c] = 0; drop = 1; }
        }
    } while (drop);
    for (c = 0; c < nc; c++) {
        FSDir *d = &fsdir[cd[c]];
        sym = rd(n2s + 4 * ce[c]);
        fsname(sym, nm, sizeof nm);
        if (!cok[c])
            out("# c2force %d refused %s %s elem %d size %ld %ld want %ld: %s\n", d->n, fn, nm, ce[c], (long)rd(sym + FS_SIZE),
                fsoff(sym), coff[c], why[c]);
    }
    for (c = 0; c < nc; c++) {                                   /* 3a: append to destinations, then update offsets */
        FSDir *d = &fsdir[cd[c]]; long was;
        if (!cok[c]) continue;
        sym = rd(n2s + 4 * ce[c]);
        fsname(sym, nm, sizeof nm);
        was = fsoff(sym);
        cwas[c] = (BYTE)fsinany(sym);                            /* (13.10 lists address-taken ones only) */
        if (cwas[c] && !fsinlist(cov[c], sym)) fsappend(cov[c], sym);
        if (rb(sym + FS_KIND) == 3) *(DWORD *)(sym + FS_TOFF) = (DWORD)coff[c];
        else *(DWORD *)(rd(sym + FS_SSR) + FS_SSROFF) = (DWORD)coff[c];
        out("# c2force %d applied %s %s elem %d size %ld %ld -> %ld slot %ld %ld\n", d->n, fn, nm, ce[c],
            (long)rd(sym + FS_SIZE), was, coff[c], (long)rd(cov[c]), (long)rd(cov[c] + 4));
    }
    for (c = 0; c < nc; c++)                                     /* 3b: unlink old overlays after destinations join */
        if (cok[c] && cwas[c]) fsunlink_other(rd(n2s + 4 * ce[c]), cov[c]);   /* (keeps cyclic singleton swaps clean) */
    fsempty();
}

/* c2force colour order and width (docs/c2/c2force.md "Colours": `corder FUNC A < B [< C ..]`, `cwidth FUNC VAR N`).
 * The point is ColorStackElements just after the colours are in their final order (QSortColors ran when T > 128 or
 * /GS) and before the offset loop reads them (13.10: the join after the sort; 3052 1079d48d `mov [overlays], 0`, 3077
 * 10790df9): ebx = the colour count, eax the first colour the loop visits, ecx its step (-1: an ESP frame, the last
 * colour allocated first, colour 0 nearest esp; +1: an EBP frame, colour 0 nearest ebp; 14.00 and 15.00: the join
 * after the step is stored, 14.00 10beb38d with the step at [esp+0x2c], 15.00 51139d81 at [ebp-0x20], each after
 * TryEbpAdjust and before FixOffsetsForEbpAdj). The loop allocates each
 * colour with allotemp(colour.size +8, colour.align +0x14) and gives its members (+0, an SBV of element numbers) the
 * base, then builds the overlay list from the colours in that order: nothing has read a colour's place yet.
 *   corder: the colours holding A, B, .. (elements named as for `slot`) get the positions those colours already
 *           occupy, in the chain's ADDRESS order (A's slot below B's): every other colour keeps its place. Refused:
 *           missing / ambiguous (a name), nocolour (no local colour lists it), param (a parameter's colour: its home is
 *           fixed), same (two names in one colour), gs (/GS buffers: their order against the cookie is not checked).
 *   cwidth: VAR's colour gets allotemp alignment N: its slot is aligned to N and its size rounded up to a multiple of
 *           N, as allotemp does for a colour whose member has alignment N (13.10 aligns nothing for a 1-byte colour:
 *           M&B 0x4b9110's char at frame+3 where the original's compiler temporary has +0). Refused: N not a power of
 *           two, narrower (N below the colour's own alignment: its members need it), align (N above the function's
 *           cap, FUNC+cap or 4, which allotemp would cut it to), param, gs.
 * Both only choose among layouts c2 itself makes (the colour order is the sort's or the creation order; allotemp
 * places any order of colours without overlap; a wider alignment is always valid): the frame size can change by the
 * padding allotemp adds, which the report shows.
 *   pad (TEST ONLY, never an equivalent): VAR's colour is N bytes larger (+8), so allotemp gives it N more bytes: a
 *           hole of N bytes no element uses, at the colour's top in an ESP frame (its members sit at the base) and
 *           at its bottom in an EBP frame (members at the top), and every colour allocated after it N bytes further
 *           from the frame base. A hole is not one of c2's choices; it tests a reading of the original's frame
 *           ("two bytes nothing names") in one compile. Refused: param, gs, bad (N outside 1..256), x64. */
#define MAXFK 32
#define MAXFKV 256
typedef struct { int n, kind, nv, seen; const char *func; char var[MAXFKV][VNMAX]; long w; } FKDir;     /* kind 0 corder, 1 cwidth, 2 pad */
static FKDir fkdir[MAXFK]; static int nfkdir;
static int FKHOOKID = -1, FKHOOK = -1; static DWORD FK_NPAR; static FLoc fkstep;   /* the offset loop's step */
/* x64 (cl 17.00 StackPack, `fcolour64 <id> <this loc>`): ColorStackElements 100e1da4, the offset loop's first
 * colour (`mov eax, esi; mov [ebp-0x18], esi` with esi = 0, after the sort / PartitionSortedColors and the overlay
 * list's reset; edi = this). The loop runs c = 0 .. ncolours-1 ascending: a parameter colour gets its home (8 + 8i),
 * a local colour allotemp(size, align) upward from 0, so colour nparams is the lowest local slot and address order is
 * index order. The StackPack offsets are fslot64's (the slot point is set up with it). */
static int FK64 = 0; static FLoc fk64this;
static int FK86 = 0;       /* 17.00 x86 (`fcolour86 <id> <this loc> <step loc>`): StackPack's state, 14.00's loop (the step) */
static void fkload(char *line, int n) {
    static char rest[32768];
    char kw[16], fn[FNMAX], *p, *h; FKDir *d;
    for (h = strchr(line, '#'); h; h = strchr(h + 1, '#'))
        if (h > line && (h[-1] == ' ' || h[-1] == '\t')) { *h = 0; break; }
    strtok(line, "\r\n");
    if (nfkdir >= MAXFK || sscanf(line, "%15s %" FNS "s %32767[^\n]", kw, fn, rest) != 3) { out("# c2force %d bad\n", n); return; }
    d = &fkdir[nfkdir];
    memset(d, 0, sizeof *d);
    d->n = n; d->func = fnkeep(fn); d->kind = !strcmp(kw, "cwidth") ? 1 : !strcmp(kw, "pad") ? 2 : 0;
    for (p = strtok(rest, " \t<"); p; p = strtok(NULL, " \t<")) {
        if (d->nv >= MAXFKV) { out("# c2force %d bad (a corder chain of more than %d elements)\n", n, MAXFKV); return; }
        if (d->kind && d->nv == 1) { char *e; d->w = strtol(p, &e, 0); if (*e) { out("# c2force %d bad\n", n); return; } d->nv++; continue; }
        strncpy(d->var[d->nv++], p, VNMAX - 1);
    }
    if (d->kind ? d->nv != 2 : d->nv < 2) { out("# c2force %d bad\n", n); return; }
    nfkdir++;
    if (d->kind) out("# c2force %d directive %s %s %s %ld\n", n, d->kind == 2 ? "pad" : "cwidth", d->func, d->var[0], d->w);
    else out("# c2force %d directive corder %s %s ..%s\n", n, d->func, d->var[0], d->var[d->nv - 1]);
}
static int fkcolour(const char *var, int nel, DWORD n2s, DWORD col, int ncol, char *why, int max) {
    int j, e = -1, hits = 0, c; char nm[VNMAX];
    for (j = 0; j < nel; j++) {
        fsname(rd(n2s + 4 * j), nm, sizeof nm);
        if (var[0] == '@' ? j == atoi(var + 1) : fsmatch(var, nm)) { if (e < 0) e = j; hits++; }
    }
    if (e < 0) { _snprintf(why, max, "missing (no frame element %s)", var); return -1; }
    if (hits > 1) { _snprintf(why, max, "ambiguous (%d elements are %s: give @IDX)", hits, var); return -1; }
    for (c = 0; c < ncol; c++) if (fsbit(rd(col + FS_CSZ * c), e)) return c;
    _snprintf(why, max, "nocolour (no colour lists %s, element %d)", var, e);
    return -1;
}
static void force_colours(Regs *r, DWORD *stk) {
    static char buf[32768]; static int cs[MAXFKV], ps[MAXFKV]; static BYTE tmp[MAXFKV][0x20];
    char fn[FNMAX], why[300];
    int i, k, j, nel, ncol, npar, gs = 0, ebpf, m;
    DWORD n2s, col, func;
    long defcap = 4;
    if (!nfkdir || !fcurname(fn, sizeof fn)) return;
    if (FK64 || FK86) {                          /* 17.00: StackPack's own fields, FUNC from the TLS block; rsp-upward */
        DWORD th = *flocp(&fk64this, r, stk), tls = tlsblock();
        if (!th || !tls) return;
        nel = (int)rd(th + FS_ONEL); n2s = rd(th + FS_ON2S); col = rd(th + FS_OCOL); ncol = (int)rd(th + FS_ONCOL);
        npar = (int)rd(th + FS_ONPAR); func = rd(tls + FS_TFUNC);
        ebpf = FK86 && (long)*flocp(&fkstep, r, stk) == 1;
        defcap = FK86 ? 4 : 16;                  /* colour nparams lowest; the cap FUNC+0x4c, else 16 */
    } else {
    nel = (int)fsNEL(); n2s = fsN2S(); col = fsCOL(); ncol = (int)fsNCOL();
    npar = (int)rd(FK_NPAR + delta); func = fsFUNC();
    ebpf = FS_STEP_INV ? (long)*flocp(&fkstep, r, stk) == 0 : (long)*flocp(&fkstep, r, stk) == 1;   /* the offset loop's step: +1 EBP frame (colour 0 nearest ebp), -1 ESP; VC6 (fs_step_inv): bEsp, 0 = EBP frame */
    }
    if (nel <= 0 || nel > 100000 || !n2s || !col || ncol <= 0 || ncol > 100000 || npar < 0 || npar > ncol) return;
    for (j = 0; j < ncol; j++) if (FSCOLGS(col, j)) gs = 1;
    for (i = 0; i < nfkdir; i++) {
        FKDir *d = &fkdir[i];
        if (strcmp(d->func, fn) && !(fn[0] == '_' && !strcmp(d->func, fn + 1))) continue;
        d->seen++;
        why[0] = 0;
        for (k = 0; k < (d->kind ? 1 : d->nv); k++) fsrenum(d->var[k], nel, n2s, d->n, fn);
        if (d->kind == 2) {                                     /* pad VAR N (test only) */
            long sz;
            int c = fkcolour(d->var[0], nel, n2s, col, ncol, why, sizeof why);
            if (c < 0) { out("# c2force %d refused %s pad %s: %s\n", d->n, fn, d->var[0], why); continue; }
            sz = (long)rd(col + FS_CSZ * c + 8);
            if (FK64) _snprintf(why, sizeof why, "x64 (pad is built for the x86 packer only)");
            else if (c < npar) _snprintf(why, sizeof why, "param (colour %d is a parameter's home)", c);
            else if (gs) _snprintf(why, sizeof why, "gs (the function has /GS buffers)");
            else if (d->w <= 0 || d->w > 256) _snprintf(why, sizeof why, "bad (%ld bytes: want 1..256)", d->w);
            if (why[0]) { out("# c2force %d refused %s pad %s colour %d size %ld: %s\n", d->n, fn, d->var[0], c, sz, why); continue; }
            *(DWORD *)(col + FS_CSZ * c + 8) = (DWORD)(sz + d->w);
            out("# c2force %d applied %s pad %s colour %d size %ld -> %ld (%s frame; test only)\n", d->n, fn, d->var[0], c,
                sz, sz + d->w, ebpf ? "ebp" : "esp");
            continue;
        }
        if (d->kind == 1) {                                     /* cwidth VAR N */
            long a, cap, sz;
            int c = fkcolour(d->var[0], nel, n2s, col, ncol, why, sizeof why);
            if (c < 0) { out("# c2force %d refused %s cwidth %s: %s\n", d->n, fn, d->var[0], why); continue; }
            if (FS_CSZ < 0x18 && !FS_DALIGN) { out("# c2force %d refused %s cwidth %s colour %d: unsupported (no colour alignment field in this build)\n", d->n, fn, d->var[0], c); continue; }
            sz = (long)rd(col + FS_CSZ * c + 8);
            a = FS_CSZ < 0x18 ? fsalign(sz) : (long)rd(col + FS_CSZ * c + 0x14);
            cap = (func && FS_CAP) ? (long)rd(func + FS_CAP) : 0;
            if (!cap) cap = defcap;
            if (c < npar && FK64) _snprintf(why, sizeof why, "param (colour %d is parameter home p%d: homes are never reordered or widened)", c, c);
            else if (c < npar) _snprintf(why, sizeof why, "param (colour %d is a parameter's home)", c);
            else if (gs) _snprintf(why, sizeof why, "gs (the function has /GS buffers)");
            else if (d->w <= 0 || (d->w & (d->w - 1))) _snprintf(why, sizeof why, "bad (%ld is not a power of two)", d->w);
            else if (d->w < a) _snprintf(why, sizeof why, "narrower (%ld is below the colour's own alignment %ld)", d->w, a);
            else if (d->w > cap) _snprintf(why, sizeof why, "align (%ld is above the function's alignment cap %ld)", d->w, cap);
            if (why[0]) { out("# c2force %d refused %s cwidth %s colour %d size %ld align %ld: %s\n", d->n, fn, d->var[0], c, sz, a, why); continue; }
            if (d->w == a) { out("# c2force %d same %s cwidth %s colour %d size %ld align %ld\n", d->n, fn, d->var[0], c, sz, a); continue; }
            if (FS_CSZ < 0x18) *(DWORD *)(col + FS_CSZ * c + 8) = (DWORD)((sz + d->w - 1) & ~(d->w - 1));   /* the size is the alignment */
            else *(DWORD *)(col + FS_CSZ * c + 0x14) = (DWORD)d->w;
            out("# c2force %d applied %s cwidth %s colour %d size %ld align %ld -> %ld\n", d->n, fn, d->var[0], c, sz, a, d->w);
            continue;
        }
        for (k = 0; k < d->nv && !why[0]; k++) {                 /* corder A < B < .. */
            cs[k] = fkcolour(d->var[k], nel, n2s, col, ncol, why, sizeof why);
            if (cs[k] < 0) break;
            if (cs[k] < npar && FK64)
                _snprintf(why, sizeof why, "param (%s is in colour %d, parameter home p%d: homes are a space of their own, never reordered)", d->var[k], cs[k], cs[k]);
            else if (cs[k] < npar) _snprintf(why, sizeof why, "param (%s is in colour %d, a parameter's home)", d->var[k], cs[k]);
            for (j = 0; j < k && !why[0]; j++)
                if (cs[j] == cs[k]) _snprintf(why, sizeof why, "same (%s and %s are one colour, %d)", d->var[j], d->var[k], cs[k]);
        }
        if (!why[0] && gs) _snprintf(why, sizeof why, "gs (the function has /GS buffers: their order against the cookie is not checked)");
        if (why[0]) { out("# c2force %d refused %s corder: %s\n", d->n, fn, why); continue; }
        for (k = 0; k < d->nv; k++) ps[k] = cs[k];              /* the positions, ascending */
        for (k = 1; k < d->nv; k++) for (j = k; j > 0 && ps[j - 1] > ps[j]; j--) { int x = ps[j]; ps[j] = ps[j - 1]; ps[j - 1] = x; }
        /* address order: an ESP frame puts colour 0 lowest, an EBP frame highest */
        for (k = 0, j = 0; k < d->nv; k++) if (cs[k] != (ebpf ? ps[d->nv - 1 - k] : ps[k])) j = 1;
        m = 0; buf[0] = 0;
        for (k = 0; k < d->nv; k++)
            m += _snprintf(buf + m, sizeof buf - m, " %s c%d->c%d", d->var[k], cs[k], ebpf ? ps[d->nv - 1 - k] : ps[k]);
        if (!j) { out("# c2force %d same %s corder%s (%s frame)\n", d->n, fn, buf, FK64 ? "rsp" : ebpf ? "ebp" : "esp"); continue; }
        for (k = 0; k < d->nv; k++) memcpy(tmp[k], (void *)(col + FS_CSZ * cs[k]), FS_CSZ);
        for (k = 0; k < d->nv; k++) memcpy((void *)(col + FS_CSZ * (ebpf ? ps[d->nv - 1 - k] : ps[k])), tmp[k], FS_CSZ);
        out("# c2force %d applied %s corder%s (%s frame)\n", d->n, fn, buf, FK64 ? "rsp" : ebpf ? "ebp" : "esp");
    }
}

/* c2force colour membership (docs/c2/c2force.md "Frame elements: csplit, cjoin"): which colour an element joins is
 * colorElemental's choice (frame.md 4.6: the newest colour whose size test and conflict test pass, else a new one).
 *     csplit FUNC VAR      VAR opens a colour of its own (as if every colour had refused it)
 *     cjoin  FUNC A B      the later of A and B to be coloured joins the other's colour (when that colour's own test
 *                          passes: no conflict, size <= 2 x the colour's; refused otherwise)
 * The point is colorElemental's entry, after its first instructions (`fcelem <id> <sym> <ret> <npar>`: where the
 * element's SYM, the return address and the parameter-colour count are; the fslot globals): the DLL makes every local
 * colour but the target look too small for the element (size 0 at +8), so c2's own loop refuses them by its size test
 * and the target (cjoin) takes it, or none does and colorElemental makes a new colour (csplit), with c2's own
 * bookkeeping (members, interference, uses, T, alignment, GS level). The sizes are put back when colorElemental
 * returns (its return address is redirected through the exit stubs). T and everything after (the T > 128 sort, the
 * parameter-home undo, TryEbpAdjust, the offsets) is then c2's own on the new colouring. Refused: missing, ambiguous,
 * param (the partner is a parameter's home: those are offered before colorElemental), gs (/GS cookie), conflict / size
 * (c2's own test of the target colour). */
#define MAXFEL 512          /* csplit / cjoin lines (MAXFE is the slot moves of one function) */
typedef struct { int n; int kind; const char *func; char a[VNMAX]; char b[VNMAX]; int seen; } FEDir;   /* kind 0 csplit, 1 cjoin */
static FEDir fedir[MAXFEL]; static int nfedir;
static int FEHOOKID = -1, FEHOOK = -1; static FLoc fesym, feret, fenpar, fethis; static DWORD fenparg;
/* one pending call per thread (17.00 generates code on worker threads) */
typedef struct { int pend, e, c, c0, ncol, npar; DWORD col, ctx, sz[512]; } FeSt;
static FeSt fest[MAXTHR];
static int thr(void);
#define FES fest[thr()]
#define fepend FES.pend          /* the directive + 1; 0: none */
#define fe_e FES.e
#define fe_c FES.c
#define fe_c0 FES.c0
#define fe_ncol FES.ncol
#define fe_npar FES.npar
#define fe_col FES.col
#define fe_sz FES.sz
static void feload(char *line, int n) {           /* csplit FUNC VAR / cjoin FUNC A B */
    char kw[16], fn[FNMAX], a[VNMAX], b[VNMAX], *h; int k; FEDir *d;
    for (h = strchr(line, '#'); h; h = strchr(h + 1, '#'))
        if (h > line && (h[-1] == ' ' || h[-1] == '\t')) { *h = 0; break; }
    b[0] = 0;
    k = sscanf(line, "%15s %" FNS "s %255s %255s", kw, fn, a, b);
    if (nfedir >= MAXFEL || k < 3 || k != (strcmp(kw, "cjoin") ? 3 : 4)) { out("# c2force %d bad\n", n); return; }
    d = &fedir[nfedir++];
    memset(d, 0, sizeof *d);
    d->n = n; d->kind = !strcmp(kw, "cjoin"); d->func = fnkeep(fn); strcpy(d->a, a); strcpy(d->b, b);
    out("# c2force %d directive %s %s %s%s%s\n", n, kw, fn, a, d->kind ? " " : "", b);
}
static int feelem(const char *var, int nel, DWORD n2s) {   /* the element of that name; -1 missing, -2 ambiguous */
    int j, e = -1, hits = 0; char nm[VNMAX];
    for (j = 0; j < nel; j++) {
        fsname(rd(n2s + 4 * j), nm, sizeof nm);
        if (var[0] == '@' ? j == atoi(var + 1) : fsmatch(var, nm)) { if (e < 0) e = j; hits++; }
    }
    return hits > 1 ? -2 : e;
}
static int fejoins(int e, DWORD sym, int c, int nel) {     /* colorElemental's own test of colour c: 0 ok, 1 size, 2 conflict */
    DWORD lod = fsLOD(), le = rd(lod + 4 * e), mem = rd(fe_col + FS_CSZ * c);
    int j;
    if ((long)rd(sym + FS_SIZE) > 2 * (long)rd(fe_col + FS_CSZ * c + 8)) return 1;
    if (fsbit(rd(fe_col + FS_CSZ * c + 4), e)) return 2;
    for (j = 0; j < nel; j++) if (fsbit(mem, j) && fsbit(le, j)) return 2;
    return 0;
}
static int force_elem(Regs *r, DWORD *stk) {      /* 1: a forced call (the exit must put the sizes back) */
    char fn[FNMAX], nm[VNMAX], pn[VNMAX], why[200];
    DWORD sym, n2s, func; int i, e, nel, ncol, npar, c, x, xc, k, cpick;
    fepend = 0;
    if (!nfedir || !fcurname(fn, sizeof fn)) return 0;
    sym = *flocp(&fesym, r, stk);
    if (FSSP) fsctx = *flocp(&fethis, r, stk);
    nel = (int)fsNEL(); n2s = fsN2S(); fe_col = fsCOL(); ncol = (int)fsNCOL();
    npar = fenparg ? (int)rd(fenparg + delta) : (int)*flocp(&fenpar, r, stk);
    func = fsFUNC();
    if (!sym || nel <= 0 || nel > 100000 || !n2s || !fe_col || ncol < 0 || ncol > 500 || npar < 0 || npar > ncol) return 0;
    e = (int)rd(sym + FS_INDEX);
    if (e < 0 || e >= nel) return 0;
    fsname(sym, nm, sizeof nm);
    for (cpick = -1, c = ncol - 1; c >= npar; c--) if (!fejoins(e, sym, c, nel)) { cpick = c; break; }   /* c2's pick */
    for (i = 0; i < nfedir; i++) {
        FEDir *d = &fedir[i];
        int ia, ib;
        if (!strcmp(d->func, fn) || (fn[0] == '_' && !strcmp(d->func, fn + 1))) {
            fsrenum(d->a, nel, n2s, d->n, fn);
            if (d->kind) fsrenum(d->b, nel, n2s, d->n, fn);
        }
        ia = d->a[0] == '@' ? atoi(d->a + 1) == e : fsmatch(d->a, nm);
        ib = d->kind && (d->b[0] == '@' ? atoi(d->b + 1) == e : fsmatch(d->b, nm));
        if (!ia && !ib) continue;
        if (strcmp(d->func, fn) && !(fn[0] == '_' && !strcmp(d->func, fn + 1))) continue;
        x = feelem(ia ? d->a : d->b, nel, n2s);
        if (x == -2) { out("# c2force %d refused %s %s %s: ambiguous (several elements are %s: give @IDX)\n", d->n, fn,
                           d->kind ? "cjoin" : "csplit", nm, ia ? d->a : d->b); continue; }
        if (x != e) continue;                     /* the name is another element's */
        d->seen++;
        why[0] = 0;
        if (func && FS_COOKIE && rd(func + FS_COOKIE)) _snprintf(why, sizeof why, "gs (the function has a /GS cookie)");
        if (!d->kind) {                           /* csplit */
            if (why[0]) { out("# c2force %d refused %s csplit %s elem %d: %s\n", d->n, fn, nm, e, why); continue; }
            if (cpick < 0) { out("# c2force %d same %s csplit %s elem %d: a colour of its own (no colour takes it)\n", d->n, fn, nm, e); continue; }
            fe_c = -1;
        } else {                                  /* cjoin: the partner must be coloured already */
            int p = feelem(ia ? d->b : d->a, nel, n2s);
            if (p == -1) { out("# c2force %d refused %s cjoin %s: missing (no frame element %s)\n", d->n, fn, nm, ia ? d->b : d->a); continue; }
            if (p == -2) { out("# c2force %d refused %s cjoin %s: ambiguous (several elements are %s: give @IDX)\n", d->n, fn, nm, ia ? d->b : d->a); continue; }
            for (xc = -1, k = 0; k < ncol; k++) if (fsbit(rd(fe_col + FS_CSZ * k), p)) { xc = k; break; }
            if (xc < 0) continue;                 /* not coloured yet: it is the later one and joins this element's colour */
            fsname(rd(n2s + 4 * p), pn, sizeof pn);
            if (!why[0] && xc < npar) _snprintf(why, sizeof why, "param (%s is in colour %d, a parameter's home: homes are offered before colorElemental)", pn, xc);
            if (!why[0] && (k = fejoins(e, sym, xc, nel)) == 1)
                _snprintf(why, sizeof why, "size (%s is %ld bytes, more than twice colour %d's %ld: c2's size test)", nm,
                          (long)rd(sym + FS_SIZE), xc, (long)rd(fe_col + FS_CSZ * xc + 8));
            else if (!why[0] && k == 2)
                _snprintf(why, sizeof why, "conflict (%s is live where a member of colour %d is defined, or the other way "
                          "round: LiveOnDef)", nm, xc);
            if (why[0]) { out("# c2force %d refused %s cjoin %s elem %d colour %d (%s): %s\n", d->n, fn, nm, e, xc, pn, why); continue; }
            if (cpick == xc) { out("# c2force %d same %s cjoin %s elem %d colour %d (%s)\n", d->n, fn, nm, e, xc, pn); continue; }
            fe_c = xc;
        }
        if (ncol - npar > 512) return 0;
        for (c = npar; c < ncol; c++) {           /* every local colour but the target refuses by c2's size test */
            fe_sz[c - npar] = rd(fe_col + FS_CSZ * c + 8);
            if (c != fe_c) *(DWORD *)(fe_col + FS_CSZ * c + 8) = 0;
        }
        fepend = i + 1; FES.ctx = fsctx; fe_e = e; fe_c0 = cpick; fe_ncol = ncol; fe_npar = npar;
        return 1;
    }
    return 0;
}
static void force_elem_exit(void) {               /* colorElemental returned: the sizes back, and what it did */
    char fn[FNMAX], nm[VNMAX]; FEDir *d; int c, now = -1, ncol;
    DWORD col;
    if (fepend <= 0) return;
    if (FSSP) fsctx = FES.ctx;
    col = fsCOL();
    d = &fedir[fepend - 1];
    fepend = 0;
    if (col != fe_col) { out("# c2force %d refused ? %s: layout (the colour table moved)\n", d->n, d->a); return; }
    for (c = fe_npar; c < fe_ncol; c++)
        if (c != fe_c || rd(col + FS_CSZ * c + 8) == 0) *(DWORD *)(col + FS_CSZ * c + 8) = fe_sz[c - fe_npar];
        else if ((long)rd(col + FS_CSZ * c + 8) < (long)fe_sz[c - fe_npar]) *(DWORD *)(col + FS_CSZ * c + 8) = fe_sz[c - fe_npar];
    ncol = (int)fsNCOL();
    for (c = 0; c < ncol; c++) if (fsbit(rd(col + FS_CSZ * c), fe_e)) { now = c; break; }
    fcurname(fn, sizeof fn);
    fsname(rd(fsN2S() + 4 * fe_e), nm, sizeof nm);
    if (d->kind ? now == fe_c : now >= fe_ncol)
        out("# c2force %d applied %s %s %s elem %d colour %d -> %d%s\n", d->n, fn, d->kind ? "cjoin" : "csplit", nm, fe_e,
            fe_c0, now, d->kind ? "" : " (new)");
    else out("# c2force %d refused %s %s %s elem %d: layout (colorElemental put it in colour %d)\n", d->n, fn,
             d->kind ? "cjoin" : "csplit", nm, fe_e, now);
}

/* c2force slots on x64 (cl 17.00 StackPack; docs/c2/c2force.md "x64 slots"). The point is StackPacking right after
 * `call ColorStackElements` returned (17.00: 10091af9; esi = this): every element has its packed offset, the overlay
 * list (TLS+0x11500) is built, the colours and LiveOnDef sets are not freed yet, and nothing has read an offset
 * (the cookie, EH objects and over-aligned locals are allotemp'd above Alloc_local afterwards; MdmCalculateFrameInfo
 * then sizes the frame and decides which parameter homes are free for register saves, MdmInsertEntryExit adds the
 * deltas). Two coordinate spaces, as the packer has them: a parameter colour's members sit at its home, 8 + 8i
 * (directive OFF `pI`), a local colour's at a packed offset from 0 (OFF an integer, the `offset` column of
 * `c2trace.py slots`; the listing's `name$ = N` is that + A). Which space an element is in is which overlay node
 * lists it: MdmInsertEntryExit gives every SYM listed with a parameter (StkGetOverlayedSyms) the parameter's delta
 * (F + pushes) and every other local + A, and MdmUsesOneParamHomeLocation calls a home used when it lists another
 * SYM. So an applied move takes VAR out of its node's list and appends it to the target's.
 *     fslot64 <id> <this loc> <func tls> <overlay tls> <nohome tls> <mod tls> <mod gs> <cap> <cookie> <flags> <gscopy>
 *             <shadow> <nelem> <lod> <colours> <ncolours> <nparams> <num2sym> <sym: ssr kind tnum toff size acode fl6>
 *             <node next>
 * Refused (the rules of colorElemental / ColorStackElements (c) [C 0x100e1e89..0x100e1f13, 0x10052ec0]): param,
 * gs, layout, align (a local colour: OFF % min(1 << (code-1), FUNC+0x4c or 16); a home: (8i) % (1 << (code-1))),
 * noslot (no colour of that space holds the range: no new bytes), param-home (c2 offers no homes: FUNC+0x9c clear or
 * TLS no-home set, a /GS cookie, GS copies), shared, overlap (LiveOnDef either way, or fl6 & 4). */
#define MAXFC64 512
static void fs64pos(char *t, int max, int home, long off) {
    if (home) _snprintf(t, max, "p%ld", (off - 8) / 8); else _snprintf(t, max, "%ld", off);
    t[max - 1] = 0;
}
static void force_slot64(Regs *r, DWORD *stk) {
    char fn[FNMAX], nm[VNMAX], xn[VNMAX], ob[24], nb[24], bb[24];
    static char why[MAXFE][300];
    static DWORD node[MAXFC64];
    int i, j, e, nel, ncol, npar, nP, gs = 0, hits, nc = 0, c, q, drop, k, tc, nn;
    static int ce[MAXFE], cd[MAXFE], cok[MAXFE], ccol[MAXFE], cec[MAXFE]; static long coff[MAXFE];   /* static: 12 KB */
    DWORD th, tls, n2s, lod, col, func, mod, sym, xs, o;
    long cap;
    if (!nfsdir || !fcurname(fn, sizeof fn)) return;
    th = *flocp(&fs64this, r, stk); tls = tlsblock();
    if (!th || !tls) return;
    nel = (int)rd(th + FS_ONEL); n2s = rd(th + FS_ON2S); lod = rd(th + FS_OLOD);
    col = rd(th + FS_OCOL); ncol = (int)rd(th + FS_ONCOL); npar = (int)rd(th + FS_ONPAR);
    func = rd(tls + FS_TFUNC); mod = rd(tls + FS_TMOD);
    if (nel <= 0 || nel > 100000 || !n2s || !lod || !col || ncol <= 0 || ncol > MAXFC64) return;
    /* the overlay list: one node per colour, newest first (ColorStackElements' offset loop pushes colour c's node) */
    for (nn = 0, o = rd(tls + FS_TOVL); o && nn <= MAXFC64; o = rd(o + FS_NNEXT)) {
        if (nn < MAXFC64) node[nn] = o;
        nn++;
    }
    if (nn == ncol) for (c = 0; c < ncol / 2; c++) { o = node[c]; node[c] = node[ncol - 1 - c]; node[ncol - 1 - c] = o; }
    cap = func ? (long)rd(func + FS_CAP) : 0;
    if (!cap) cap = 16;
    nP = func && rb(func + FS_SHADOW) && !rd(tls + FS_TNOHOME);
    for (j = 0; j < ncol; j++) if (FSCOLGS(col, j)) gs = 1;
    for (i = 0; i < nfsdir; i++) {                              /* 1: each directive on its own */
        FSDir *d = &fsdir[i];
        long eoff, esz, a; BYTE ek; int ec;
        const char *w = NULL; char wb[300];
        if (strcmp(d->func, fn) && !(fn[0] == '_' && !strcmp(d->func, fn + 1))) continue;
        d->seen++;
        if (d->idx < 0) fsrenum(d->var, nel, n2s, d->n, fn);
        e = -1; hits = 0;
        for (j = 0; j < nel; j++) {
            fsname(rd(n2s + 4 * j), nm, sizeof nm);
            if (d->idx >= 0 ? j == d->idx : fsmatch(d->var, nm)) { if (e < 0) e = j; hits++; }
        }
        fs64pos(nb, sizeof nb, d->home >= 0, d->off);
        if (e < 0) {
            static char ls[16384]; int m = 0;
            ls[0] = 0;
            for (j = 0; j < nel && m < (int)sizeof ls - 300; j++) {
                xs = rd(n2s + 4 * j); fsname(xs, xn, sizeof xn);
                for (ec = 0; ec < ncol && !fsbit(rd(col + FS_CSZ * ec), j); ec++) ;
                fs64pos(ob, sizeof ob, ec < npar, fsoff(xs));
                m += _snprintf(ls + m, sizeof ls - m, m ? " %s@%s" : "%s@%s", xn, ob);
            }
            out("# c2force %d refused %s %s elem -1: missing (no frame element of that name; the %d elements: %s)\n",
                d->n, fn, d->var, nel, ls);
            continue;
        }
        sym = rd(n2s + 4 * e);
        fsname(sym, nm, sizeof nm);
        eoff = fsoff(sym); esz = (long)rd(sym + FS_SIZE); ek = rb(sym + FS_KIND);
        for (ec = 0; ec < ncol && !fsbit(rd(col + FS_CSZ * ec), e); ec++) ;
        fs64pos(ob, sizeof ob, ec < npar, eoff);
        tc = -1;                                     /* the target colour: a home by its offset, a local by range */
        if (d->home >= 0) { for (k = 0; k < npar; k++) if ((long)rd(col + FS_CSZ * k + 0x10) == d->off) { tc = k; break; } }
        else if (nn == ncol)
            for (k = npar; k < ncol; k++) {
                long b = (long)rd(node[k]), z = (long)rd(node[k] + 4);
                if (b <= d->off && d->off + esz <= b + z) { tc = k; break; }
            }
        for (c = 0; c < nc; c++) if (ce[c] == e) break;
        if (hits > 1) w = "ambiguous (several elements have that name: give @IDX)";
        else if (c < nc) w = "duplicate (an earlier directive moves this element)";
        else if (ec < ncol && tc == ec && d->off == eoff) {
            out("# c2force %d same %s %s elem %d size %ld %s\n", d->n, fn, nm, e, esz, ob);
            continue;
        }
        else if (ek == 5) w = "param (a parameter's home is fixed by the calling convention)";
        else if (gs) w = "gs (the function has /GS buffers: their order against the cookie is not checked)";
        else if (nn != ncol || ec >= ncol || !fsinlist(node[ec], sym) || eoff < (long)rd(node[ec]) ||
                 eoff + esz > (long)rd(node[ec]) + (long)rd(node[ec] + 4))
            w = "layout (the element's own colour, overlay node or offset does not read as such: wrong build offsets?)";
        else if (nc >= MAXFE) w = "too many (more than 2048 slot moves in one function)";
        if (!w) {
            BYTE code = rb(sym + FS_ACODE);
            a = code ? 1L << (code - 1) : 1;
            if (d->home >= 0) {
                if (!nP || (mod && (rb(mod + FS_MODGS) & 1) && rd(func + FS_COOKIE)) || (rd(func + FS_FLAGS) & (DWORD)FS_GSCOPY))
                    w = "param-home (c2 offers no parameter homes to locals in this function: FUNC+0x9c clear (dynamic "
                        "alignment, ...), a /GS cookie or GS parameter copies)";
                else if (tc < 0) {
                    _snprintf(wb, sizeof wb, "noslot (no parameter home p%d: the function has %d parameter colours)", d->home, npar);
                    wb[sizeof wb - 1] = 0; w = wb;
                } else if ((d->off - 8) % a) {
                    _snprintf(wb, sizeof wb, "align (home p%d: (%ld - 8) is not a multiple of %ld, the packer's home test)",
                              d->home, d->off, a);
                    wb[sizeof wb - 1] = 0; w = wb;
                } else if (esz > (long)rd(col + FS_CSZ * tc + 8)) {
                    _snprintf(wb, sizeof wb, "noslot (%ld bytes do not fit home p%d's %ld)", esz, d->home, (long)rd(col + FS_CSZ * tc + 8));
                    wb[sizeof wb - 1] = 0; w = wb;
                }
            } else {
                if (a > cap) a = cap;
                if (d->off % a) {
                    _snprintf(wb, sizeof wb, "align (offset %ld is not a multiple of %ld, the packer's alignment for it)", d->off, a);
                    wb[sizeof wb - 1] = 0; w = wb;
                } else if (tc < 0)
                    w = "noslot (no local colour holds the whole range: the frame would grow, or it straddles two slots)";
            }
        }
        if (w) {
            out("# c2force %d refused %s %s elem %d size %ld %s want %s: %s\n", d->n, fn, nm, e, esz, ob, nb, w);
            continue;
        }
        ce[nc] = e; cd[nc] = i; coff[nc] = d->off; ccol[nc] = tc; cok[nc] = 1; nc++;
    }
    do {                                                         /* 2: the layout as a whole */
        drop = 0;
        for (c = 0; c < nc; c++) {
            long eo, ez, xo, xz; int xm, xc, ehome;
            if (!cok[c]) continue;
            sym = rd(n2s + 4 * ce[c]); eo = coff[c]; ez = (long)rd(sym + FS_SIZE); ehome = ccol[c] < npar;
            why[c][0] = 0;
            for (j = 0; j < nel && !why[c][0]; j++) {
                if (j == ce[c]) continue;
                xs = rd(n2s + 4 * j);
                for (xm = 0, q = 0; q < nc; q++) if (cok[q] && ce[q] == j) { xm = 1; break; }
                if (xm) { xo = coff[q]; xc = ccol[q]; }
                else { xo = fsoff(xs); for (xc = 0; xc < ncol && !fsbit(rd(col + FS_CSZ * xc), j); xc++) ; }
                if (xc >= ncol || (xc < npar) != ehome) continue;          /* another space: never the same bytes */
                xz = (long)rd(xs + FS_SIZE);
                if (xo >= eo + ez || eo >= xo + xz) continue;
                fsname(xs, xn, sizeof xn);
                fs64pos(ob, sizeof ob, ehome, xo);
                if (rb(sym + FS_KIND) == 4 && rb(xs + FS_KIND) == 4 && rd(xs + FS_SSR) == rd(sym + FS_SSR))
                    _snprintf(why[c], 300, "shared (%s has the same storage record)", xn);
                else if (fsbit(rd(lod + 4 * ce[c]), j) || fsbit(rd(lod + 4 * j), ce[c]) || (rb(sym + FS_FL6) & 4) ||
                         (rb(xs + FS_FL6) & 4))
                    _snprintf(why[c], 300, "overlap (%s%s at %s size %ld is live at the same time%s)", xn,
                              xm ? " (moved)" : "", ob, xz, (rb(sym + FS_FL6) & 4) || (rb(xs + FS_FL6) & 4) ?
                              ": one of the two never shares (fl6 & 4)" : "");
                why[c][299] = 0;
            }
            if (why[c][0]) { cok[c] = 0; drop = 1; }
        }
    } while (drop);
    for (c = 0; c < nc; c++) {
        FSDir *d = &fsdir[cd[c]]; int ec;
        if (cok[c]) continue;
        sym = rd(n2s + 4 * ce[c]);
        fsname(sym, nm, sizeof nm);
        for (ec = 0; ec < ncol && !fsbit(rd(col + FS_CSZ * ec), ce[c]); ec++) ;
        fs64pos(ob, sizeof ob, ec < npar, fsoff(sym));
        fs64pos(nb, sizeof nb, ccol[c] < npar, coff[c]);
        out("# c2force %d refused %s %s elem %d size %ld %s want %s: %s\n", d->n, fn, nm, ce[c], (long)rd(sym + FS_SIZE),
            ob, nb, why[c]);
    }
    for (c = 0; c < nc; c++) {                                   /* 3a: append to destinations, then update offsets */
        FSDir *d = &fsdir[cd[c]]; int ec;
        if (!cok[c]) continue;
        sym = rd(n2s + 4 * ce[c]);
        fsname(sym, nm, sizeof nm);
        for (ec = 0; ec < ncol && !fsbit(rd(col + FS_CSZ * ec), ce[c]); ec++) ;
        cec[c] = ec;
        fs64pos(ob, sizeof ob, ec < npar, fsoff(sym));
        fs64pos(nb, sizeof nb, ccol[c] < npar, coff[c]);
        fs64pos(bb, sizeof bb, ccol[c] < npar, (long)rd(node[ccol[c]]));
        if (ccol[c] != ec && !fsinlist(node[ccol[c]], sym)) fsappend(node[ccol[c]], sym);
        if (rb(sym + FS_KIND) == 3) *(DWORD *)(sym + FS_TOFF) = (DWORD)coff[c];
        else *(DWORD *)(rd(sym + FS_SSR) + FS_SSROFF) = (DWORD)coff[c];
        out("# c2force %d applied %s %s elem %d size %ld %s -> %s slot %s %ld\n", d->n, fn, nm, ce[c],
            (long)rd(sym + FS_SIZE), ob, nb, bb, (long)rd(node[ccol[c]] + 4));
    }
    for (c = 0; c < nc; c++) {                                   /* 3b: unlink old nodes after destinations join */
        DWORD *pp, x;
        if (!cok[c] || ccol[c] == cec[c]) continue;
        sym = rd(n2s + 4 * ce[c]);
        if (rd(rd(node[cec[c]] + 8)) != 0)                       /* (its only member stays: the loop below zeroes size) */
            for (pp = (DWORD *)(node[cec[c]] + 8); (x = *pp) != 0; pp = (DWORD *)x)
                if (rd(x + 4) == sym) { *pp = rd(x); break; }
    }
    for (k = npar; nc && k < ncol; k++) {   /* a local colour none of whose listed members stays in it keeps no range */
        DWORD x; int stays = 0, qq = 0;
        if (!rd(node[k] + 4)) continue;
        for (x = rd(node[k] + 8); x && qq++ < 100000 && !stays; x = rd(x)) {
            for (stays = 1, q = 0; q < nc; q++) if (cok[q] && rd(n2s + 4 * ce[q]) == rd(x + 4) && ccol[q] != k) stays = 0;
        }
        if (!stays) *(DWORD *)(node[k] + 4) = 0;
    }
}

/* c2force schedule (ticket T32 M4, docs/c2/c2force.md "Schedule"): the list scheduler's pick overridden. Directive
 * `order FUNC R L1 < L2 [< L3 ..]`: in FUNC's scheduling region R (the R-th SchSchedGraph call of the function, 0-based,
 * as c2sched.py numbers them), the DAG nodes of lexical index L1, L2, .. (DAGNODE lex, c2sched's `lex` column) issue
 * in that order. When SchSelectInstrs has chosen node B (after its unit / busy / earliest-cycle tests; edi), and an
 * earlier node X of a chain through B is not issued yet: if X is in the ready list (every DAG predecessor issued, or
 * only breakable ones left: c2's own notion of ready) X issues instead (the earliest such X of the chain); if not, B
 * issues and the pair is reported refused (X not ready: the DAG orders something X needs after B, or B before X).
 * x87 nodes (unit class 2; ticket T35 M3c) are forced with c2's own two x87 rules re-checked: the FP stack order (c2
 * issues x87 instructions in IL order, x87.md rule 15; an x87 X with an unissued x87 node of lower lex is refused
 * x87-order) and SchmdBadForFPSch (under _Speed, right after an fxch an integer node waits while an x87 node is ready:
 * SchSelectInstrs' own call, made for X; refused fpsch). An applied pick whose unit differs from B's gets X's unit
 * (2 x87, 0 integer) and that unit's busy figure in the registers SchSelectInstrs computed them in for B. The cfg:
 *     fsched <pick hook> <region hook> <ready head> <entry node> <exit node> <lex off> <unit off> <flags off>
 *     fsched2 <SchmdBadForFPSch> <call kind: 1 13.10 (ecx esi, edx [last], eax ready head, push node), 0 edi = node>
 *             <_Speed> <last> <unit loc> <busy table> <busy loc> <busy loc 2 or ->
 * Every issue in a region with directives is logged ("# c2force pick FUNC R lex"), so the front end checks each
 * pair against the order that came out.
 * `hold FUNC R L1 < L2 [< ..]` is an order chain that also holds back: when c2 picks B and an earlier node X of the
 * chain is neither issued nor ready (X waits on a predecessor c2 has not issued), B is held and another ready node C
 * issues instead: the first one after B in the ready list (c2's priority order; then from the head) that is not the
 * exit, not itself held by a hold chain, and passes the two x87 rules above ("# c2force N held FUNC r R lex B for X:
 * issued lex C"). Every edge still holds (C is ready). With no such C (X waits, through the DAG, on B or on a held
 * node: a real edge; X waiting on B through unissued predecessors is checked first, so such a hold issues
 * nothing else) B issues and the pair is refused not-ready as for `order`. */
#define MAXFO 512
typedef struct { int n; const char *func; int region; int nlex; int lex[96]; int hold; } FODir;
static FODir fodir[MAXFO]; static int nfodir;
static int FQPICKID = -1, FQREGID = -1, FQPICK = -1, FQREG = -1, FQREGION = -1;
static DWORD FQ_READY, FQ_ENTRY, FQ_EXIT; static int FQ_LEX, FQ_UNIT, FQ_FL;
static int FQ_TLS = 0, FQ_TUP = 0x1c;  /* `fqtls 1` (17.00): READY / ENTRY / EXIT are TLS offsets, the unit is chosen
                                        * at the issue (so an x87 node is told by its tuple's opcode name, f..) */
static DWORD fqg(DWORD x) { return FQ_TLS ? rd(tlsblock() + x) : rd(x + delta); }
static int FQ_UNIT_MASK = 0xff;
static int fqisx87(DWORD node) {
    DWORD t, p = 0, op; char nm[24];
    if (!FQ_TLS) return (rd(node + FQ_UNIT) & FQ_UNIT_MASK & 0xff) == 2;   /* 12.00.8966 packs flags in the same byte */
    t = rd(node + FQ_TUP); op = t ? rd(t + LOP) & 0xffff : 0;
    if (op <= 0 || op >= OPCOUNT || !OPNAME) return 0;
    readd(OPNAME + delta + 4 * op, &p);
    if (!p || !rstr(p, nm, sizeof nm)) return 0;
    return (nm[0] == '_' ? nm[1] : nm[0]) == 'f' && strcmp(nm, "flat");
}
static DWORD FQ_BAD, FQ_SPEED, FQ_LAST, FQ_BUSY; static int FQ_BADKIND = -1, fqnbusy, fqhasunit;
static int FQ_ISSUED_BIT = 0x10, FQ_PICK_REG = 0;
static FLoc fqunit, fqbusy[2];
static char fqfunc[FNMAX];
static void foload(char *line, int n) {           /* order|hold FUNC R L1 < L2 [< ..] */
    char fn[FNMAX], kw[16], *p, *h, *e; FODir *d; int r;
    for (h = strchr(line, '#'); h; h = strchr(h + 1, '#'))
        if (h > line && (h[-1] == ' ' || h[-1] == '\t')) { *h = 0; break; }
    for (p = line; *p; p++) if (*p == '<') *p = ' ';
    if (nfodir >= MAXFO) { out("# c2force %d bad (too many order / hold lines: at most %d)\n", n, MAXFO); return; }
    if (sscanf(line, "%15s %" FNS "s %d", kw, fn, &r) != 3) { out("# c2force %d bad\n", n); return; }
    d = &fodir[nfodir];
    memset(d, 0, sizeof *d);
    d->n = n; d->func = fnkeep(fn); d->region = r; d->hold = !strcmp(kw, "hold");
    p = strstr(line, fn) + strlen(fn);
    strtol(p, &p, 10);                            /* R */
    while (d->nlex < 96) {
        long v = strtol(p, &e, 10);
        if (e == p) break;
        d->lex[d->nlex++] = (int)v; p = e;
    }
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (d->nlex == 96 && isdigit((unsigned char)*p)) {
        out("# c2force %d bad (a chain of more than 96 nodes)\n", n); return;
    }
    if (d->nlex < 2 || *p) { out("# c2force %d bad\n", n); return; }
    nfodir++;
    {
        char ch[600]; int m = 0, q;
        for (q = 0; q < d->nlex && m < (int)sizeof ch - 16; q++) m += _snprintf(ch + m, sizeof ch - m, q ? "<%d" : "%d", d->lex[q]);
        ch[sizeof ch - 1] = 0;
        out("# c2force %d directive %s %s %d %s\n", n, d->hold ? "hold" : "order", d->func, d->region, ch);
    }
}
static void force_region(void) {                  /* SchSchedGraph: a new region of the function being compiled */
    char fn[FNMAX];
    if (!nfodir || !fcurname(fn, sizeof fn)) return;
    if (strcmp(fn, fqfunc)) { strcpy(fqfunc, fn); FQREGION = -1; }
    FQREGION++;
}
static DWORD fqnode(int lex) {                    /* the region's node of that lexical index, or 0 */
    DWORD x = fqg(FQ_ENTRY), ex = fqg(FQ_EXIT); int k = 0;
    for (; x && k++ < 100000; x = rd(x)) {
        if ((int)(rd(x + FQ_LEX) & 0xffff) == lex) return x;
        if (x == ex) break;
    }
    return 0;
}
static int fqready(DWORD node) {
    DWORD x = fqg(FQ_READY); int k = 0;
    for (; x && k++ < 100000; x = rd(x + 0x10)) if (x == node) return 1;
    return 0;
}
static int fqbad(DWORD node, Regs *r) {           /* c2's SchmdBadForFPSch for node, called as SchSelectInstrs calls it */
    DWORD fn = FQ_BAD + delta, a1, a2, a3, res = 0;
    if (FQ_BADKIND < 0 || !FQ_BAD) return 0;
    if (FQ_SPEED && !rd(FQ_SPEED + delta)) return 0;   /* SchSelectInstrs calls it only under _Speed */
    if (FQ_BADKIND == 2) {
        a1 = r->edi; a2 = fqg(FQ_READY); a3 = rd(FQ_LAST + delta);
        __asm push a3
        __asm push a2
        __asm mov edx, a1
        __asm mov ecx, node
        __asm call fn
        __asm mov res, eax
    } else if (FQ_BADKIND == 1) {
        a1 = r->esi; a2 = rd(FQ_LAST + delta); a3 = fqg(FQ_READY);
        __asm push node
        __asm mov ecx, a1
        __asm mov edx, a2
        __asm mov eax, a3
        __asm call fn
        __asm mov res, eax
    } else {
        __asm push edi
        __asm mov edi, node
        __asm call fn
        __asm pop edi
        __asm mov res, eax
    }
    return res != 0;
}
static int fqx87before(DWORD node) {              /* lex of an unissued x87 node of lower lex in the region, or -1 */
    DWORD x = fqg(FQ_ENTRY), ex = fqg(FQ_EXIT); int k = 0, l = (int)(rd(node + FQ_LEX) & 0xffff), lx, best = -1;
    for (; x && k++ < 100000; x = rd(x)) {
        if (x == ex) break;
        if (x == node || (rb(x + FQ_FL) & FQ_ISSUED_BIT) || !fqisx87(x)) continue;
        lx = (int)(rd(x + FQ_LEX) & 0xffff);
        if (lx < l && (best < 0 || lx < best)) best = lx;
    }
    return best;
}
static int fqmatch(FODir *d) {
    return d->region == FQREGION && (!strcmp(d->func, fqfunc) || (fqfunc[0] == '_' && !strcmp(d->func, fqfunc + 1)));
}
static int fqheld(DWORD node, DWORD *by) {      /* 1 + the hold directive that holds node: an earlier node unissued */
    int i, q, pb, l = (int)(rd(node + FQ_LEX) & 0xffff);
    for (i = 0; i < nfodir; i++) {
        FODir *d = &fodir[i];
        if (!d->hold || !fqmatch(d)) continue;
        for (pb = 0; pb < d->nlex && d->lex[pb] != l; pb++) ;
        for (q = 0; q < pb && pb < d->nlex; q++) {
            DWORD x = fqnode(d->lex[q]);
            if (x && !(rb(x + FQ_FL) & FQ_ISSUED_BIT)) { if (by) *by = x; return i + 1; }
        }
    }
    return 0;
}
static void fqsetunit(DWORD a, Regs *r, DWORD *stk) {   /* the issued node's unit (and busy figure) where B's are */
    int ua = (int)(rd(a + FQ_UNIT) & 0xffff), nu, cu, j;
    DWORD *pu;
    if (!fqhasunit) return;
    pu = flocp(&fqunit, r, stk); nu = (ua & FQ_UNIT_MASK) == 2 ? 2 : 0; cu = (int)(short)*pu;
    if (cu != nu && (nu == 2 || cu == 2)) {
        *pu = (DWORD)nu;
        if (FQ_BUSY) {
            int bz = (int)rd(FQ_BUSY + delta + 12 * nu);
            if (bz < 0) bz = 0;
            for (j = 0; j < fqnbusy; j++) *flocp(&fqbusy[j], r, stk) = (DWORD)bz;
        }
    }
}
static int fqwaits(DWORD x, DWORD b, int depth) {  /* x waits on b through unissued DAG predecessors */
    DWORD e; int k = 0;
    if (depth > 64) return 1;                      /* (a guard: treated as waiting, so B is not held) */
    for (e = rd(x + 8); e && k++ < 1000; e = rd(e + 4)) {
        DWORD f = rd(e + 8);
        if (!f || (rb(f + FQ_FL) & FQ_ISSUED_BIT)) continue;
        if (f == b || fqwaits(f, b, depth + 1)) return 1;
    }
    return 0;
}
static DWORD fqhold(DWORD b, DWORD ex, Regs *r) {   /* the node to issue instead of a held B, or 0 */
    DWORD x; int pass, k;
    for (pass = 0; pass < 2; pass++) {             /* after B in the ready list (c2's walk order), then from the head */
        x = pass ? fqg(FQ_READY) : rd(b + 0x10);
        for (k = 0; x && k++ < 100000; x = rd(x + 0x10)) {
            if (pass && x == b) break;
            if (x == b || x == ex || fqheld(x, NULL)) continue;
            if (fqisx87(x) ? fqx87before(x) >= 0 : fqbad(x, r)) continue;
            return x;
        }
    }
    return 0;
}
static void force_pick(Regs *r, DWORD *stk) {
    DWORD b, a = 0, x, ex;
    int i, q, pb, lb, any = 0, da = -1, ua, ub, xb;
    if (!nfodir || FQREGION < 0) return;
    for (i = 0; i < nfodir; i++) if (fqmatch(&fodir[i])) any = 1;
    if (!any) return;
    b = ((DWORD *)r)[FQ_PICK_REG]; ex = fqg(FQ_EXIT);
    lb = (int)(rd(b + FQ_LEX) & 0xffff);
    for (i = 0; i < nfodir && !a; i++) {          /* the first chain through B with an earlier node ready */
        FODir *d = &fodir[i];
        if (!fqmatch(d)) continue;
        for (pb = 0; pb < d->nlex && d->lex[pb] != lb; pb++) ;
        for (q = 0; q < pb && pb < d->nlex; q++) {
            x = fqnode(d->lex[q]);
            if (!x || (rb(x + FQ_FL) & FQ_ISSUED_BIT)) continue;
            if (x != ex && fqready(x)) { a = x; da = i; break; }
        }
    }
    if (a) {
        ua = (int)(rd(a + FQ_UNIT) & 0xffff); ub = (int)(rd(b + FQ_UNIT) & 0xffff);
        (void)ub;
        if (fqisx87(a) && (xb = fqx87before(a)) >= 0) {
            out("# c2force %d refused %s r %d lex %d < %d: x87-order (lex %d, an x87 instruction before it, is not issued: "
                "c2 issues x87 instructions in IL order, the FP stack order)\n",
                fodir[da].n, fqfunc, FQREGION, (int)(rd(a + FQ_LEX) & 0xffff), lb, xb);
            a = 0;
        } else if (!fqisx87(a) && fqbad(a, r)) {
            out("# c2force %d refused %s r %d lex %d < %d: fpsch (SchmdBadForFPSch: right after an fxch an integer "
                "instruction waits while an x87 one is ready)\n",
                fodir[da].n, fqfunc, FQREGION, (int)(rd(a + FQ_LEX) & 0xffff), lb);
            a = 0;
        } else {
            out("# c2force %d applied %s r %d lex %d < %d\n", fodir[da].n, fqfunc, FQREGION, (int)(rd(a + FQ_LEX) & 0xffff), lb);
            ((DWORD *)r)[FQ_PICK_REG] = a;
            fqsetunit(a, r, stk);                  /* X's unit (and its busy figure) where B's are, when they differ */
        }
    }
    if (!a) {                                      /* hold: B waits for an earlier chain node that is not ready */
        DWORD w = 0, c; int hd = fqheld(b, &w);
        if (hd && w != ex && !fqready(w)) {
            int wb = fqwaits(w, b, 0);
            c = wb ? 0 : fqhold(b, ex, r);
            if (c) {
                out("# c2force %d held %s r %d lex %d for %d: issued lex %d\n", fodir[hd - 1].n, fqfunc, FQREGION, lb,
                    (int)(rd(w + FQ_LEX) & 0xffff), (int)(rd(c + FQ_LEX) & 0xffff));
                ((DWORD *)r)[FQ_PICK_REG] = c;
                fqsetunit(c, r, stk);
                a = c;
            } else
                out("# c2force %d hold %s r %d lex %d for %d: %s\n", fodir[hd - 1].n, fqfunc, FQREGION, lb,
                    (int)(rd(w + FQ_LEX) & 0xffff), wb ? "it waits on this node through the DAG" : "no other ready node");
        }
    }
    if (a) lb = (int)(rd(a + FQ_LEX) & 0xffff);
    {                                              /* the issued node: every earlier unissued node of its chains waits */
        for (i = 0; i < nfodir; i++) {
            FODir *d = &fodir[i];
            if (!fqmatch(d)) continue;
            for (pb = 0; pb < d->nlex && d->lex[pb] != lb; pb++) ;
            for (q = 0; q < pb && pb < d->nlex; q++) {
                DWORD e; char wt[200]; int m = 0, k = 0;
                x = fqnode(d->lex[q]);
                if (!x) {
                    out("# c2force %d refused %s r %d lex %d < %d: missing (no node of lex %d in the region)\n", d->n, fqfunc,
                        FQREGION, d->lex[q], lb, d->lex[q]);
                    continue;
                }
                if (rb(x + FQ_FL) & FQ_ISSUED_BIT) continue;
                if (x != ex && fqready(x)) {
                    out("# c2force %d refused %s r %d lex %d < %d: passed (lex %d was ready: another chain's forced pick, or "
                        "an x87 refusal, issued lex %d first)\n", d->n, fqfunc, FQREGION, d->lex[q], lb, d->lex[q], lb);
                    continue;
                }
                wt[0] = 0;
                for (e = rd(x + 8); e && k++ < 1000 && m < (int)sizeof wt - 12; e = rd(e + 4)) {
                    DWORD f = rd(e + 8);
                    if (f && !(rb(f + FQ_FL) & FQ_ISSUED_BIT))
                        m += _snprintf(wt + m, sizeof wt - m, m ? ",%d" : "%d", (int)(rd(f + FQ_LEX) & 0xffff));
                }
                out("# c2force %d refused %s r %d lex %d < %d: not-ready (lex %d waits on unissued lex %s)\n", d->n, fqfunc,
                    FQREGION, d->lex[q], lb, d->lex[q], m ? wt : "-");
            }
        }
    }
    out("# c2force pick %s %d %d\n", fqfunc, FQREGION, (int)(rd(((DWORD *)r)[FQ_PICK_REG] + FQ_LEX) & 0xffff));
}

/* c2force operand swaps (ticket T35 M3a, docs/c2/c2force.md "Operand swaps"): OptLeftWeightTree's sort of a commutative
 * node's operand list (OPADD, OPMUL, OPAND, OPOR, OPXOR, OPEQ, OPNE: the only opcodes it sorts) by weight, descending
 * (x87.md rule 2: for x87 the first operand is the one loaded, the second the memory operand). Directive
 * `swap FUNC K`: the K-th sort of FUNC (0-based, every OptFuncExpr pass, in the order symkeys.py numbers its `sort`
 * events) puts its first two operands the other way round. The point is right after the sorted list is stored back
 * (node+0x28, linked by +0) and before the node's own hash is computed from it, so everything after (that hash and
 * weight, the later passes, lowering) sees the swapped list as if the sort had made it. Where the point is shared
 * with nodes that were not sorted (14.00, 15.00: the path that skips the sort joins there), a second hook on the sort
 * path (`pre`) marks the sort. Refused: assoc (an x87 node with more than two operands: another order of a
 * floating-point chain is another rounding), single (one operand). The cfg:
 *     fswap <hook id> <tuple loc> <pre hook id or -1> <x87 type class> */
#define MAXFW 512
typedef struct { int n; const char *func; int k; int seen; } FWDir;
static FWDir fwdir[MAXFW]; static int nfwdir;
static int FWHOOKID = -1, FWHOOK = -1, FWPREID = -1, FWPRE = -1, fwmark; static DWORD FWFPCLS = 0x4000;
static FLoc fwtup;
static int FWLIST = 0x28, FWNEXT = 0, FWW = 0x10;   /* the node's operand list, a leaf's next and its weight word; 17.00
                                                     * (`fwl17 1`): +0x30, +4, +0x18, the list in eax, not stored yet */
static int FW17 = 0;
/* a per-function count over the whole compile, as symkeys.py's sort_ordinals numbers the log's events. (A counter that
 * starts again when the function's name changes gave the same numbers in every compile looked at: c2 finishes one
 * function's sorts before the next one's, 8,900 sorts on 13.10, 14.00, 15.00 and 17.00. This one does not rely on it.)
 * Full, the table drops the function it has had longest. */
typedef struct { const char *func; int count; } FWCnt;
static FWCnt fwcnt[2048]; static int nfwcnt;
static int fw_countin(FWCnt *c, int *nc, int max, const char *fn) {   /* *nc: the functions entered so far */
    int i;
    for (i = 0; i < *nc && i < max; i++)
        if (!strcmp(c[i].func, fn)) return c[i].count++;
    i = (*nc)++ % max;
    c[i].func = fnkeep(fn);
    c[i].count = 1;
    return 0;
}
static int fw_count(const char *fn) { return fw_countin(fwcnt, &nfwcnt, sizeof fwcnt / sizeof fwcnt[0], fn); }
static void fwload(char *line, int n) {           /* swap FUNC K */
    char fn[FNMAX], *h; int k; FWDir *d;
    for (h = strchr(line, '#'); h; h = strchr(h + 1, '#'))
        if (h > line && (h[-1] == ' ' || h[-1] == '\t')) { *h = 0; break; }
    if (nfwdir >= MAXFW || sscanf(line, "swap %" FNS "s %d", fn, &k) != 2 || k < 0) { out("# c2force %d bad\n", n); return; }
    d = &fwdir[nfwdir++];
    memset(d, 0, sizeof *d);
    d->n = n; d->func = fnkeep(fn); d->k = k;
    out("# c2force %d directive swap %s %d\n", n, d->func, d->k);
}
static void force_swap(Regs *r, DWORD *stk) {
    char fn[FNMAX]; int i, nops = 0, fp, fwcount; DWORD tup, a, b, c, x, op;
    if (FWPRE >= 0) {                              /* the point is shared: only a node the sort path marked */
        if (!fwmark) return;
        fwmark = 0;
    }
    if (!nfwdir || !fcurname(fn, sizeof fn)) return;
    fwcount = fw_count(fn);
    out("# c2force sort %s %d op %x\n", fn, fwcount, rd(*flocp(&fwtup, r, stk) + LOP) & 0xffff);
    for (i = 0; i < nfwdir; i++) {
        FWDir *d = &fwdir[i];
        if (d->k != fwcount || !(!strcmp(d->func, fn) || (fn[0] == '_' && !strcmp(d->func, fn + 1)))) continue;
        tup = *flocp(&fwtup, r, stk);
        op = rd(tup + LOP) & 0xffff;
        a = FW17 == 1 ? r->eax : rd(tup + FWLIST);             /* the sorted list */
        if (!FW17) r->eax = a;                                 /* (the x86 builds: as it has always been) */
        fp = FW17 ? (rd(tup + LTYW) & 0x1f000) == FWFPCLS || (rd(tup + LTYW) & 0x1f000) >= 0xc000 : (rd(tup + 8) >> 16 & 0xf000) == FWFPCLS;     /* the node's type (+0xa): x87 class (13.10 0x4000, else 0x5000) */
        for (x = a; x && nops < 1000; x = rd(x + FWNEXT)) nops++;
        b = a ? rd(a + FWNEXT) : 0; c = b ? rd(b + FWNEXT) : 0;
        if (nops < 2) {
            out("# c2force %d refused %s swap %d op %x n %d: single (one operand)\n", d->n, fn, d->k, op, nops);
        } else if (fp && nops > 2) {
            out("# c2force %d refused %s swap %d op %x n %d: assoc (a floating-point chain of %d operands: another order is "
                "another rounding)\n", d->n, fn, d->k, op, nops, nops);
        } else {
            out("# c2force %d applied %s swap %d op %x n %d w %x %x%s\n", d->n, fn, d->k, op, nops, rd(a + FWW),
                rd(b + FWW), fp ? " x87" : "");
            *(DWORD *)(b + FWNEXT) = a; *(DWORD *)(a + FWNEXT) = c;
            if (FW17 == 1) r->eax = b; else *(DWORD *)(tup + FWLIST) = b;   /* (a b c..) -> (b a c..) */
            if (nops > 2) {   /* a chain (an address `base + index + d`): the list stays sorted by weight, as c2's
                               * later passes take it (without this M&B 0x5094a0's `[esi+eax+0xa4]` lost its +0xa4) */
                DWORD w = rd(a + FWW); *(DWORD *)(a + FWW) = rd(b + FWW); *(DWORD *)(b + FWW) = w;
            }
        }
    }
}

/* c2force dest (T35 M3c, docs/c2/c2force.md "The two-address destination"): which operand of a commutative two-address
 * instruction becomes its destination. LoOkInstr (src/c2/lower.c) decides it as LoLegalizeTuple's action word, when the
 * result is a single-definition temp: the first source if that is such a temp too (0x20: LoLinkRegs ties the two),
 * else the second source if that is one (0xa0: swap the sources, then tie), else the first through a new copy
 * (4: `mov tN, src0`, tied because the opcode is two-address). So an expression temp always beats a variable, whatever
 * the IL's order: an OptLeftWeightTree `swap` upstream changes nothing here. Directive `dest FUNC K N`: at the K-th
 * candidate of FUNC (such an instruction with two register sources, integer, at most 4 bytes; counted over the whole
 * compile, as the sorts are) source N of the tuple is the one overwritten.
 * The action word gets the value LoOkInstr itself gives those operands in that role: 0x20 for a single-definition temp,
 * 4 (a copy) for anything else, with 0x80 when N is the second. LoLegalizeTuple then does the swap, the copy and the tie
 * itself, so the code computes the same value whatever is live afterwards; a copy that Color cannot put in the
 * variable's own register costs a mov. The hook is LoLegalizeTuple's read of the action word (`mov ebx, [esp+0x18]`
 * after LoLegalTuple). The cfg:
 *     fdest <hook id> <tuple loc> <action word loc> <opcode flags table> */
#define MAXFDD 64
typedef struct { int n; const char *func; int k; int nsrc; } FDDir;
static FDDir fddir[MAXFDD]; static int nfddest;
static int FDHOOKID = -1, FDHOOK = -1; static FLoc fdtup, fdact; static DWORD FDDOPE;
static FWCnt fdcnt[2048]; static int nfdcnt;
static int fd_deftmp(DWORD l) {                   /* a register leaf whose temp and view are single-definition temps */
    DWORD s = rd(l + LPAY), v = rd(l + LPAY2);
    return kindof(l) == 1 && s && v && rb(s + SKIND) == 3 && rd(s + 0x14) && rb(v + SKIND) == 3 && rd(v + 0x14);
}
static void fdload(char *line, int n) {           /* dest FUNC K N */
    char fn[FNMAX], *h; int k, ns; FDDir *d;
    for (h = strchr(line, '#'); h; h = strchr(h + 1, '#'))
        if (h > line && (h[-1] == ' ' || h[-1] == '\t')) { *h = 0; break; }
    if (nfddest >= MAXFDD || sscanf(line, "dest %" FNS "s %d %d", fn, &k, &ns) != 3 || k < 0 || (ns != 1 && ns != 2)) {
        out("# c2force %d bad\n", n); return;
    }
    d = &fddir[nfddest++];
    memset(d, 0, sizeof *d);
    d->n = n; d->func = fnkeep(fn); d->k = k; d->nsrc = ns;
    out("# c2force %d directive dest %s %d %d\n", n, d->func, d->k, d->nsrc);
}
static void force_dest(Regs *r, DWORD *stk) {
    char fn[FNMAX]; const char *why = 0; int i, k, cur; DWORD t, *act, a, op, s1, s2, w, na = 0;
    if (!nfddest || !fcurname(fn, sizeof fn)) return;
    t = *flocp(&fdtup, r, stk); act = flocp(&fdact, r, stk); a = *act;
    op = rd(t + LOP);
    if (!op || op >= 0x249 || (rd(FDDOPE + delta + 4 * op) & 0x1040) != 0x1040) return;   /* commutative, two-address */
    s1 = rd(t + LSRC); s2 = s1 ? rd(s1 + LNEXT) : 0;
    if (!s2 || rd(s2 + LNEXT) || kindof(s1) != 1 || kindof(s2) != 1 || !fd_deftmp(rd(t + LDST))) return;   /* two
                                                   * registers into a single-definition temp */
    if (!(rd(t + LTYW) & 0xf000) || (rd(t + LTYW) & 0xf000) >= 0x4000 || (rd(t + LTYW) & 0xfff) > 4) return;  /* integer */
    k = fw_countin(fdcnt, &nfdcnt, sizeof fdcnt / sizeof fdcnt[0], fn);
    cur = a & 0x80 ? 2 : 1;
    if (a != 0x20 && a != 0xa0 && a != 4 && a != 0x84) why = "c2 wants something else forced here too";
    out("# c2force destcand %s %d op %x line %d act %x src", fn, k, op, (int)(rd(t + LLINE) & 0xffff), a);
    oplist(s1); out(" temp %d%d dest %d\n", fd_deftmp(s1), fd_deftmp(s2), cur);
    for (i = 0; i < nfddest; i++) {
        FDDir *d = &fddir[i];
        if (d->k != k || !(!strcmp(d->func, fn) || (fn[0] == '_' && !strcmp(d->func, fn + 1)))) continue;
        if (why) { out("# c2force %d refused %s dest %d %d: %s\n", d->n, fn, k, d->nsrc, why); continue; }
        if (d->nsrc == cur) { out("# c2force %d same %s dest %d %d\n", d->n, fn, k, d->nsrc); continue; }
        w = d->nsrc == 2 ? s2 : s1;
        na = (fd_deftmp(w) ? 0x20 : 4) | (d->nsrc == 2 ? 0x80 : 0);
        out("# c2force %d applied %s dest %d %d act %x -> %x%s\n", d->n, fn, k, d->nsrc, a, na, na & 4 ? " copy" : "");
        *act = na;
    }
}

/* c2force x87 stack or memory on 13.10 (ticket T35 M3b, docs/c2/c2force.md "x87"): FPColor (x87.md section 11) keeps
 * an x87 web on the stack only when it pops from its priority list (prio +0xc descending, then defOrd +0x44) and
 * FPCheckColorability says its lifetime nests with the webs already there; FPSpillWorthless first drops every web with
 * benefit +0x40 <= 0 to memory. There is no slot choice: a coloured web gets the marker &RegSym[0x1f] and its stack
 * position follows from the instruction order. So the choices are the list order and the worthless drop, both
 * heuristics, and the directive `fpreg FUNC VAR st|mem` sets them for every web named VAR (its split pieces too) as
 * FPAddToPriorityList inserts it: `st` puts it at the head of the list (prio 0x7fffff00 less its place among the
 * fpreg lines, so several pop in file order) with benefit >= 1, so it is
 * the next one c2's own FPCheckColorability and FPUpdateRegisterPressure test (a web that fails stays split or in
 * memory as c2 decides); `mem` sets benefit 0, so FPSpillWorthless itself drops it to memory (always correct: memory
 * is where every x87 value has a home). The point is FPAddToPriorityList's insertion of one web (edi), before its
 * prio is compared. The cfg:
 *     ffp <hook id> <web loc>
 * 14.00 / 15.00 (docs/c2/c2force.md "x87" (d)): x87 values are Color's class 1 (GF0..GF7, mapped to the
 * stack after Color by X87MapGFxToSTx), so the same two choices are Color's: the pop order (prio +0xc, then defOrd) and
 * the benefit (+0x40) that sends a web to SpillObvious / SpillOrDefer. The point is SpillObvious' look at one web (the
 * spill point: after Spillcosts gave prio and benefit, before OrderGlobregs or InsertNewGlobregs inserts the web, for
 * the first pass and every split round's pieces). Only class-1 webs answer: the class Color is colouring is read from
 * Color's frame (14.00: the ebx SpillObvious saved, the class itself; 15.00: the ebx it saved, &_NewGlobregs[class],
 * less the table's base, / 4). `st` as on 13.10 (prio 0x7fffff00 less the line's place, benefit >= 1): the web is the
 * next one popped, and Color's own InsertSplitPoints (K = 8: coloured values + temporaries), avail sets (a killing
 * call) and UpdateAffectedGlobregs decide whether it is coloured whole; `mem`: benefit FBBEN, as `spill` (benefit 0 is
 * still coloured at /O2 in one block with 3 references). The cfg:
 *     ffp <hook id> <web loc> <class loc> <class base hex, 0: the loc holds the class> */
#define MAXFF2 512
#define FBBEN (-0x1000000)                /* spill's benefit: below any load cost (force_spill) */
typedef struct { int n; const char *func; char var[VNMAX]; int st; int nth; int seen; } FFDir;   /* nth: VAR#k (k-th insert) */
static FFDir ffdir[MAXFF2]; static int nffdir;
static int FFHOOKID = -1, FFHOOK = -1, FFCOLOR = 0;   /* FFCOLOR: 14.00 / 15.00, Color's class 1 at the spill point */
static FLoc ffweb, ffcls;
static DWORD FFCLSBASE;
static int FFNCOL = 0;        /* `ffncol 1` (17.00 x86): x87 values are NColor candidates, so fpreg is spill / prio there */
static void fbload(char *line, int n); static void prload(char *line, int n);
static void ffload(char *line, int n) {           /* fpreg FUNC VAR st|mem */
    char fn[FNMAX], var[VNMAX], w[16], *h; FFDir *d;
    for (h = strchr(line, '#'); h; h = strchr(h + 1, '#'))
        if (h > line && (h[-1] == ' ' || h[-1] == '\t')) { *h = 0; break; }
    if (nffdir >= MAXFF2 || sscanf(line, "fpreg %" FNS "s %255s %15s", fn, var, w) != 3 || (strcmp(w, "st") && strcmp(w, "mem"))) {
        out("# c2force %d bad\n", n); return;
    }
    if (FFNCOL) {
        char l[FNMAX + VNMAX + 32];
        _snprintf(l, sizeof l, strcmp(w, "st") ? "spill %s %s" : "prio %s %s first", fn, var);
        if (strcmp(w, "st")) fbload(l, n); else prload(l, n);
        return;
    }
    d = &ffdir[nffdir++];
    memset(d, 0, sizeof *d);
    d->n = n; d->func = fnkeep(fn); d->st = !strcmp(w, "st");
    h = strchr(var, '#');                       /* VAR#k: only the k-th web named VAR that FPColor's list inserts */
    if (h) { *h = 0; d->nth = atoi(h + 1); }
    strcpy(d->var, var);
    out("# c2force %d directive fpreg %s %s %d %s\n", n, d->func, d->var, d->nth, w);
}
static void force_fpreg(Regs *r, DWORD *stk) {
    char fn[FNMAX], nm[VNMAX], fd[VNMAX]; int i, hf, done = 0, pass; DWORD gr; int pr, be;
    if (!nffdir || !fcurname(fn, sizeof fn)) return;
    gr = *flocp(&ffweb, r, stk);
    if (!gr) return;
    if (FFCOLOR) {                              /* 14.00 / 15.00: only the x87 class (1) of Color's class loop */
        DWORD c = *flocp(&ffcls, r, stk);
        if (FFCLSBASE) c = (c - (FFCLSBASE + delta)) / 4;   /* &_NewGlobregs[class] (c2 may be rebased) */
        if (c != 1) return;
    }
    fgrname(gr, nm, sizeof nm);
    hf = fgrfield(gr, fd, sizeof fd);          /* `fpreg FUNC t+4 st`: t's field at 4 (its web is local<key>) */
    for (pass = 0; pass < 2 && !done; pass++)   /* FPICKS: a line's own #k first, then a plain line */
    for (i = 0; i < nffdir; i++) {
        FFDir *d = &ffdir[i];
        if ((strcmp(d->var, nm) && !(hf && !strcmp(d->var, fd))) ||
            !(!strcmp(d->func, fn) || (fn[0] == '_' && !strcmp(d->func, fn + 1)))) continue;
        if (!pass) d->seen++;   /* every line of the name counts each sighting (FPICKS) */
        if (done || !FPICKS(d, pass)) continue;
        done = 1;
        pr = (int)rd(gr + 0xc); be = (int)rd(gr + GR_BEN);
        if (d->st) {
            *(DWORD *)(gr + 0xc) = 0x7fffff00 - (DWORD)i;   /* the st directives pop in file order */
            if (be < 1) *(DWORD *)(gr + GR_BEN) = 1;
        } else {
            *(DWORD *)(gr + GR_BEN) = FFCOLOR ? (DWORD)FBBEN : 0;   /* Color: below any load cost, as `spill` */
        }
        out("# c2force %d applied %s fpreg %s gr %x web %x prio %d benefit %d -> %s #%d%s\n", d->n, fn, d->var, gr,
            rd(gr + 0x1c), pr, be, d->st ? "st" : "mem", d->seen, FFCOLOR ? " color" : "");
    }
}

/* c2force spill (docs/c2/c2force.md "Spill"): keep a named value in memory. Color (regalloc.md 3.5, 3.6) gives a web
 * no register when its benefit (+0x40, Spillcosts' weighted savings) is not positive: SpillObvious spills a web of
 * fewer than 2 references at once, and the pop sends any other one to SpillOrDefer, which defers it, then spills it
 * (Spill: every reference reads the home) or, for a web over several blocks with enterloads, cuts it into one-block
 * pieces, which Spillcosts / SpillObvious see as new webs and the same rule spills. The directive `spill FUNC VAR`
 * sets the benefit of every web named VAR (its pieces too) as SpillObvious looks at it, right after Spillcosts
 * computed it, to FBBEN: below any load cost, so RestrictToReg's pin test (load cost + benefit > 0) fails too, and
 * every later step is c2's own for a web not worth a register. Memory is always a correct place for a value (every
 * spilled web has its home), so nothing is refused here; c2force reports from the forced compile's regs rows whether
 * every piece ended in memory. The point is SpillObvious' `mov edx, [gr+0x24]` (nrefs), gr in a register. The cfg:
 *     fsp <hook id> <web loc>
 * `unspill FUNC VAR` (docs/c2/c2force.md "Constants": unspill) is the other way round: a web whose benefit is not
 * positive gets FBKEEP (1), the least positive benefit, so neither SpillObvious nor the pop's SpillOrDefer takes it
 * and Color colours it like any web worth a register (ChoosePhysReg, or splits when no register is free). A
 * constant's web (an immediate candidate) kept so is loaded once per range (`xor ebx, ebx`) and read by its uses
 * instead of their immediates. A web whose benefit is already positive is left alone (logged `kept`). VAR also
 * matches a constant's k<value> name (fgrkname), as `reg` does. */
#define MAXFB 512
#define FBKEEP 1
typedef struct { int n; const char *func; char var[VNMAX]; int nth; int seen; int keep; DWORD at; } FBDir;   /* nth: VAR#k,
                                         * the k-th sighting; keep: FBK_* (the line's kind); at: recalcload's VAR@POS */
enum { FBK_SPILL, FBK_UNSPILL, FBK_RCON, FBK_RCOFF, FBK_NCOLLOG, FBK_NCOLSTEPS, FBK_RLON, FBK_RLOFF };
static const char *fbkw[] = { "spill", "unspill", "recalc", "recalc", "ncollog", "ncolsteps", "recalcload", "recalcload" };
static FBDir fbdir[MAXFB]; static int nfbdir;
static int FBHOOKID = -1, FBHOOK = -1;
static FLoc fbweb;
static DWORD FXGRAPH, FXBLKS, FXRNGS; static int FXBBNO, FXBBCNT;   /* ncolsteps, below */
static void fbload(char *line, int n) {           /* spill / unspill FUNC VAR, recalc / recalcload FUNC VAR on|off,
                                                   * ncollog / ncolsteps FUNC */
    char kw[16], fn[FNMAX], var[VNMAX], oo[8] = "", *h; FBDir *d; int nw, two;
    for (h = strchr(line, '#'); h; h = strchr(h + 1, '#'))
        if (h > line && (h[-1] == ' ' || h[-1] == '\t')) { *h = 0; break; }
    nw = sscanf(line, "%15s %" FNS "s %255s %7s", kw, fn, var, oo);
    if (nw == 2 && (!strcmp(kw, "ncollog") || !strcmp(kw, "ncolsteps"))) { strcpy(var, "*"); nw = 3; }
    two = !strcmp(kw, "recalc") || !strcmp(kw, "recalcload");
    if (nfbdir >= MAXFB || nw < 3 || (two && (nw != 4 || (strcmp(oo, "on") && strcmp(oo, "off")))) || (!two && nw > 3)) {
        out("# c2force %d bad\n", n); return;
    }
    if (!strcmp(kw, "ncolsteps") && !(FXGRAPH && FXBLKS && FXRNGS && FXBBNO && FXTUPS)) {
        out("# c2force %d bad (ncolsteps is not ported to this build: 17.00 x86 only)\n", n); return;
    }
    d = &fbdir[nfbdir++];
    memset(d, 0, sizeof *d);
    d->n = n; d->func = fnkeep(fn);
    d->keep = !strcmp(kw, "ncolsteps") ? FBK_NCOLSTEPS : !strcmp(kw, "unspill") ? FBK_UNSPILL : !strcmp(kw, "ncollog") ? FBK_NCOLLOG :
              !strcmp(kw, "recalc") ? (!strcmp(oo, "on") ? FBK_RCON : FBK_RCOFF) :
              !strcmp(kw, "recalcload") ? (!strcmp(oo, "on") ? FBK_RLON : FBK_RLOFF) : FBK_SPILL;
    h = strchr(var, '@');                       /* recalcload VAR@POS: the load at tuple POS (hex) only */
    if (h && d->keep >= FBK_RLON) { *h = 0; d->at = strtoul(h + 1, NULL, 16); }
    h = strchr(var, '#');                       /* VAR#k: only the k-th web named VAR that SpillObvious looks at */
    if (h) { *h = 0; d->nth = atoi(h + 1); }
    strcpy(d->var, var);
    out("# c2force %d directive %s %s %s %d%s%s\n", n, fbkw[d->keep], d->func, d->var, d->nth, two ? " " : "", two ? oo : "");
}
static void force_spill(Regs *r, DWORD *stk) {
    char fn[FNMAX], nm[VNMAX], knm[40]; int i, done = 0, isk, pass; DWORD gr; int be;
    if (!nfbdir || !fcurname(fn, sizeof fn)) return;
    gr = *flocp(&fbweb, r, stk);
    if (!gr) return;
    fgrname(gr, nm, sizeof nm);
    isk = fgrkname(gr, knm, sizeof knm);        /* a constant's web answers to imm<key> and k<value>, as for reg */
    for (pass = 0; pass < 2 && !done; pass++)   /* FPICKS: a line's own #k first, then a plain line */
    for (i = 0; i < nfbdir; i++) {
        FBDir *d = &fbdir[i];
        const char *lv;
        if (d->keep > FBK_UNSPILL) continue;    /* NColor's kinds (17.00) */
        if ((strcmp(d->var, nm) && !(isk && !strcmp(d->var, knm))) ||
            !(!strcmp(d->func, fn) || (fn[0] == '_' && !strcmp(d->func, fn + 1)))) continue;
        lv = isk && !strcmp(d->var, knm) ? knm : nm;   /* logged under the name the directive gave */
        if (!pass) d->seen++;   /* every line of the name counts each sighting (FPICKS) */
        if (done || !FPICKS(d, pass)) continue;
        done = 1;
        be = (int)rd(gr + GR_BEN);
        if (d->keep && be > 0) {
            out("# c2force %d unspill %s %s gr %x web %x nrefs %d benefit %d kept\n", d->n, fn, lv, gr,
                rd(gr + 0x1c), (int)rd(gr + 0x24), be);
            continue;
        }
        *(DWORD *)(gr + GR_BEN) = (DWORD)(d->keep ? FBKEEP : FBBEN);
        out("# c2force %d %s %s %s gr %x web %x nrefs %d benefit %d -> %d\n", d->n, d->keep ? "unspill" : "spill", fn,
            lv, gr, rd(gr + 0x1c), (int)rd(gr + 0x24), be, d->keep ? FBKEEP : FBBEN);
    }
}

/* c2force prio (docs/c2/c2force.md "Pop order"): the order Color pops webs. OrderGlobregs and every split round's
 * InsertNewGlobregs insert each web with InsertInList, sorted by prio (+0xc, Spillcosts' weighted reference count,
 * signed, descending) then defOrd (+0x44, unsigned, descending) (regalloc.md 3.4): a heuristic order, and Color is
 * correct for any order (each pop tests the web's own benefit, defer and avail set against the state the earlier pops
 * left; UpdateAffectedGlobregs then takes the register from the neighbours). The directive sets the prio of every
 * web named VAR (VAR#k: the k-th sighting) as SpillObvious looks at it, right after Spillcosts gave it and before the
 * insert, at the spill point (so the list, BetterToDefer's min(component prio) - 1, InsertByBenefit's copied prio,
 * every later pop see it as Spillcosts' number):
 *     prio FUNC VAR[#k] first     0x7fffff00 less the line's place among the prio lines (several pop in file order)
 *     prio FUNC VAR[#k] last      -0x7fffff00 less the line's place (behind every web Spillcosts costed)
 *     prio FUNC VAR[#k] N         N (c2force writes `before:OTHER` / `after:OTHER` so, from the unforced priorities)
 *     prio FUNC VAR[#k] same      nothing changed, the web logged (before / after that the unforced order has)
 * Benefit and avail are not touched: a web with benefit <= 0 still goes to SpillOrDefer when popped, a foldable def
 * is still re-queued by BetterToDefer (class 0), a RestrictToReg pin still goes to the head. The point and the web's
 * location are spill's (fsp). Log: `# c2force N prio FUNC VAR gr G web W nrefs R benefit B prio P -> Q #k`. */
#define MAXPR 512
typedef struct { int n; const char *func; char var[VNMAX]; int nth; int seen; int mode; int val; } PRDir;   /* mode: 1
                                                                                  * first, 2 last, 3 val, 4 same */
static PRDir prdir[MAXPR]; static int nprdir;
static void prload(char *line, int n) {           /* prio FUNC VAR[#k] first|last|N */
    char fn[FNMAX], var[VNMAX], w[32], *h, *e; PRDir *d; long v = 0;
    for (h = strchr(line, '#'); h; h = strchr(h + 1, '#'))
        if (h > line && (h[-1] == ' ' || h[-1] == '\t')) { *h = 0; break; }
    if (nprdir >= MAXPR || sscanf(line, "prio %" FNS "s %255s %31s", fn, var, w) != 3) { out("# c2force %d bad\n", n); return; }
    if (strcmp(w, "first") && strcmp(w, "last") && strcmp(w, "same")) {
        v = strtol(w, &e, 0);
        if (*e || e == w || v > 0x7ffffff0L || v < -0x7ffffff0L) { out("# c2force %d bad\n", n); return; }
    }
    d = &prdir[nprdir++];
    memset(d, 0, sizeof *d);
    d->n = n; d->func = fnkeep(fn);
    d->mode = !strcmp(w, "first") ? 1 : !strcmp(w, "last") ? 2 : !strcmp(w, "same") ? 4 : 3;
    d->val = (int)v;
    h = strchr(var, '#');                       /* VAR#k: only the k-th web named VAR that SpillObvious looks at */
    if (h) { *h = 0; d->nth = atoi(h + 1); }
    strcpy(d->var, var);
    out("# c2force %d directive prio %s %s %d %s\n", n, d->func, d->var, d->nth, w);
}
static void force_prio(Regs *r, DWORD *stk) {
    char fn[FNMAX], nm[VNMAX], knm[40]; int i, done = 0, isk, pass, pr, nw; DWORD gr;
    if (!nprdir || !fcurname(fn, sizeof fn)) return;
    gr = *flocp(&fbweb, r, stk);
    if (!gr) return;
    fgrname(gr, nm, sizeof nm);
    isk = fgrkname(gr, knm, sizeof knm);        /* a constant's web answers to imm<key> and k<value>, as for reg */
    for (pass = 0; pass < 2 && !done; pass++)   /* FPICKS: a line's own #k first, then a plain line */
    for (i = 0; i < nprdir; i++) {
        PRDir *d = &prdir[i];
        const char *lv;
        if ((strcmp(d->var, nm) && !(isk && !strcmp(d->var, knm))) ||
            !(!strcmp(d->func, fn) || (fn[0] == '_' && !strcmp(d->func, fn + 1)))) continue;
        lv = isk && !strcmp(d->var, knm) ? knm : nm;
        if (!pass) d->seen++;   /* every line of the name counts each sighting (FPICKS) */
        if (done || !FPICKS(d, pass)) continue;
        done = 1;
        pr = (int)rd(gr + 0xc);
        nw = d->mode == 1 ? 0x7fffff00 - i : d->mode == 2 ? -0x7fffff00 - i : d->mode == 4 ? pr : d->val;
        *(DWORD *)(gr + 0xc) = (DWORD)nw;
        out("# c2force %d prio %s %s gr %x web %x nrefs %d benefit %d prio %d -> %d #%d\n", d->n, fn, lv, gr,
            rd(gr + 0x1c), (int)rd(gr + 0x24), (int)rd(gr + GR_BEN), pr, nw, d->seen);
    }
}

static DWORD nsgone[4096], nsfirst[4096]; static int nnsgone; static char nsfunc[FNMAX];   /* regions that lost their
                                                                                             * register: lifetime, first tuple */
/* recalc (17.00, NColProcessCandidateRegion's step 6, ncolor.md 3.2; immcand.md 7.2): a region whose one definition c2
 * can repeat at its uses (the recalc flag: NColCanRecalc gave the use benefits) is folded away (NColFoldAwayRegion: no
 * register, each use rebuilt from the definition: an immediate for a constant, `lea r, [d*4+2]` for d*4) when
 * MdmDefCost << 2 * depth, times the number of definitions, is not below the sum of the uses' NColMdNoFoldBenefit; else
 * the region keeps the register NColDeterminePhysregAvail found. `recalc FUNC VAR on` sets the benefit below any cost
 * (fold); a sum of INF (a use that cannot take the definition: a 16-bit compare or store of a constant) is never folded
 * by that test, so `on` takes the register away instead and c2's own no-register path (step 9: a recalculable region
 * is folded away) rebuilds it. `off` sets the benefit above any cost (keep the register; `unspill` does the same). The
 * cfg: fpben <benefit word> [<def tuple loc> <depth word> <ndefs word> <MdmDefCost>]: the cost is computed for `same`. */
static FLoc fxdef; static int FXDEPTH = -1, FXNDEF = -1; static DWORD FXDEFCOST;
typedef DWORD (__fastcall *FxCost)(DWORD tup);
static int fxcost(Regs *r, DWORD *stk) {   /* step 6's cost of this region, -1 unknown */
    DWORD t; int c, sh;
    if (FXDEPTH < 0 || FXNDEF < 0 || !FXDEFCOST) return -1;
    t = *flocp(&fxdef, r, stk);
    if (!t) return -1;
    c = (int)((FxCost)(FXDEFCOST + delta))(t);
    sh = 2 * (int)stk[FXDEPTH];
    return (sh >= 0 && sh < 31 ? c << sh : 0x7fffffff) * (int)stk[FXNDEF];
}
/* Step 7 (x86 0x50e57ab9; ncolor.md 3.2 step 7): a region that kept its register at step 6 and gets loads is weighed
 * again, under size optimisation: MdmDefCost times the definitions' and loads' weights against the uses' benefits
 * summed over its ranges (NColBenefitOfUsesInRange); not below -> NColFoldAwayRegion. A recalc line's region (R, from
 * the step-6 point) is given the same answer there. The cfg: fprc7 <hook id> <L> <R> <sum> <unit cost> <n1> <n2>. */
static int FRC7HOOKID = -1, FRC7HOOK = -1; static FLoc frc7[6];
static DWORD rcR[1024]; static int rcMode[1024], rcDir[1024], nrc; static char rcfn[FNMAX];
static void rc_note(DWORD R, int mode, int di, const char *fn) {   /* mode: FBK_RCON / FBK_RCOFF / FBK_NCOLLOG */
    if (strcmp(rcfn, fn)) { strcpy(rcfn, fn); nrc = 0; }
    if (nrc < 1024) { rcR[nrc] = R; rcMode[nrc] = mode; rcDir[nrc++] = di; }
}
static void force_nrecalc7(Regs *r, DWORD *stk) {
    char fn[FNMAX], var[VNMAX], base[VNMAX], kn[24]; DWORD L, R; int i, sum, unit, n, cost, isk, logged = 0;
    if (!nfbdir || !fcurname(fn, sizeof fn) || strcmp(rcfn, fn)) return;
    L = *flocp(&frc7[0], r, stk); R = *flocp(&frc7[1], r, stk);
    sum = (int)*flocp(&frc7[2], r, stk); unit = (int)*flocp(&frc7[3], r, stk);
    n = (int)*flocp(&frc7[4], r, stk) + (int)*flocp(&frc7[5], r, stk);
    cost = unit * n;
    for (i = nrc - 1; i >= 0; i--) {
        FBDir *d;
        if (rcR[i] != R) continue;
        d = &fbdir[rcDir[i]];
        fxvar(L, var, base);
        isk = fxkname(L, kn, sizeof kn);
        if (rcMode[i] == FBK_NCOLLOG) {
            if (!logged++)
                out("# c2force ncol %s %s%s%s%s gr %lx step 7: benefit %d cost %d (%s)\n", fn, var, isk ? " (" : "",
                    isk ? kn : "", isk ? ")" : "", L, sum, cost, cost >= sum ? "folded: rebuilt at its uses" : "kept");
            continue;
        }
        if (rcMode[i] == FBK_RCON ? cost >= sum : cost < sum) {
            out("# c2force %d same %s recalc %s gr %lx step 7 benefit %d cost %d: %s\n", d->n, fn, var, L, sum, cost,
                rcMode[i] == FBK_RCON ? "folded" : "kept");
            continue;
        }
        *flocp(&frc7[2], r, stk) = rcMode[i] == FBK_RCON ? (DWORD)(-0x7fffffff) : 0x3fffffff;
        out("# c2force %d applied %s recalc %s gr %lx step 7 benefit %d -> %d cost %d: %s\n", d->n, fn, var, L, sum,
            (int)*flocp(&frc7[2], r, stk), cost, rcMode[i] == FBK_RCON ? "folded (NColFoldAwayRegion)" : "kept in its register");
        break;
    }
}
static int nsguard(DWORD L, DWORD first, const char *fn) {   /* 1: this region was denied its register before.
    * A constant's lifetime (k-name) is keyed per region (first tuple): its regions are independent asks, and each can be
    * spilled (0x10215e90's zero: 7..161 and 30..161). Any other lifetime per lifetime: the pieces of a float split
    * re-ask with another first tuple, and denying those crashed c2 (f.cpp fp, fpreg s mem). */
    int g; char kn[24];
    if (!fxkname(L, kn, sizeof kn)) first = 0;
    if (strcmp(nsfunc, fn)) { strcpy(nsfunc, fn); nnsgone = 0; }
    for (g = 0; g < nnsgone && !(nsgone[g] == L && nsfirst[g] == first); g++) ;
    if (g < nnsgone) return 1;
    if (nnsgone < 4096) { nsgone[nnsgone] = L; nsfirst[nnsgone++] = first; }
    return 0;
}
/* ncolsteps FUNC (17.00 x86; tools/ncolsteps.py reads it): NColor step by step. A step is one region at NColor's register
 * point (force_ncol's). Rows, all "# ncolstep <what> <func> ..":
 *     block N at <first tuple> line L count C in P.. out S..     trace N: M..    once, before the first step
 *     now NAME.I: [REG LO-HI.. loads POS/K[e|b]..]..   a lifetime seen before whose regions, registers, ranges or loads
 *                                                      are not what they were at the last step: what that step did
 *     step NAME.I at T                                 the region about to get its register (I: the lifetime's number here)
 *     pieces NAME.I at T: LO-HI..                      c2's own partial cover for it (NColBestCoverage's ranges)
 *     forced NAME REG at T: LO-HI..                    a reg line's partial cover instead
 * What the last step did is not logged: no step follows it. `set fxgraph|fxblks|fxrngs` (TLS: the block records, the
 * BLOCKs by number, the ranges), `fxbbno|fxbbcnt` (BLOCK: number, count); without them the line is bad. */
#define MAXNS 3000
static DWORD nsL[MAXNS], nsH[MAXNS]; static char nsN[MAXNS][40], nsF[FNMAX], nsGraph[FNMAX]; static int nns, nsFull;
static int nstepon(const char *fn) {
    int i;
    for (i = 0; i < nfbdir; i++)
        if (fbdir[i].keep == FBK_NCOLSTEPS && (!strcmp(fbdir[i].func, fn) || (fn[0] == '_' && !strcmp(fbdir[i].func, fn + 1)))) return 1;
    return 0;
}
static DWORD nstepsum(DWORD L, char *o, int cap) {   /* a lifetime's regions as text (o may be 0); returns a sum of them */
    DWORD R, q, h = 0, a, b; int n = 0, i, j, cut = 0; char nm[16];
#define NSROOM (o && (n < cap - 80 || !(cut = 1)))
    for (R = rd(L + 8), i = 0; R && i < 1000; R = rd(R), i++) {
        DWORD P = rd(R + 0x1c), pa = 0, pb = 0; int first = 1;
        h = h * 31 + P;
        fxrn(P ? (int)rd(P + 0x20) : 0, nm, sizeof nm);
        if (NSROOM) n += _snprintf(o + n, cap - n, " [%s", P ? nm : "-");
        for (q = rd(R + 0x10), j = 0; q && j < 20000; q = rd(q), j++) {
            a = rd(q + 8); b = rd(q + 12); h = (h * 31 + a) * 31 + b;
            if (!first && a == pb + 1) { pb = b; continue; }
            if (!first && NSROOM) n += _snprintf(o + n, cap - n, " %lx-%lx", pa, pb);
            pa = a; pb = b; first = 0;
        }
        if (!first && NSROOM) n += _snprintf(o + n, cap - n, " %lx-%lx", pa, pb);
        if (NSROOM) n += _snprintf(o + n, cap - n, " loads");
        for (q = rd(R + 0x20), j = 0; q && j < 20000; q = rd(q), j++) {
            a = rd(q + 0x14); b = rd(q + 0x1c); h = (h * 31 + a) * 31 + b;
            if (NSROOM) n += _snprintf(o + n, cap - n, " %lx/%lu%s", a, rd(q + 0x10), b & 1 ? "e" : b & 8 ? "b" : "");
        }
        if (NSROOM) n += _snprintf(o + n, cap - n, "]");
    }
    if (cut) n += _snprintf(o + n, cap - n, " (cut)");
#undef NSROOM
    return h;
}
static void nstepgraph(const char *fn, DWORD tls) {   /* the flow graph, once per function */
    DWORD d = rd(tls + FXGRAPH), b = rd(tls + FXBLKS), tups = rd(tls + FXTUPS), n, blk, q, a, st, nx, tp, nd; int k, j, ln;
    for (n = 1; n < 20000; n++) {
        if (!readd(b + 4 * n, &blk) || !blk || !readd(blk + FXBBNO, &q) || q != n) break;
        st = rd(d + 0x34 * n + 0x24);
        nx = readd(b + 4 * (n + 1), &a) && a ? rd(d + 0x34 * (n + 1) + 0x24) : st + 64;
        for (ln = 0, a = st; !ln && a < nx; a++) {          /* the first tuple with a line (a label has none) */
            tp = rd(tups + 4 * a);
            ln = tp ? (int)(rd(tp + LLINE) & 0xffff) : 0;
        }
        out("# ncolstep block %s %lu at %lx line %d count %I64d in", fn, n, st, ln,
            *(__int64 *)(blk + FXBBCNT));
        for (a = rd(blk + 8), j = 0; a && j < 5000; a = rd(a + 4), j++) out(" %lu", rd(rd(a + 8) + FXBBNO));
        out(" out");
        for (a = rd(blk + 0xc), j = 0; a && j < 5000; a = rd(a), j++) out(" %lu", rd(rd(a + 0xc) + FXBBNO));
        out("\n");
        a = rd(d + 0x34 * n + 0x30);                        /* its hot trace: a sparse BV of block numbers */
        if (!a) continue;
        out("# ncolstep trace %s %lu:", fn, n);
        for (nd = rd(rd(a)), j = 0; nd && j < 5000; nd = rd(nd + 12), j++)
            for (k = 0; k < 64; k++) if (rd(nd + 4 + 4 * (k >> 5)) >> (k & 31) & 1) out(" %lu", rd(nd) + k);
        out("\n");
    }
}
static void nstepranges(DWORD tls, DWORD nr) {
    DWORD p = rd(tls + FXRNGS), i;
    for (i = 0; i < nr && i < 20000 && p; i++) out(" %lx-%lx", rd(p + 0x18 * i), rd(p + 0x18 * i + 4));
    out("\n");
}
static void nstep(Regs *r, DWORD *stk, const char *fn, DWORD L, const char *var, DWORD first) {
    static char o[6000]; int i; DWORD h, tls = tlsblock();
    if (!tls) return;
    if (strcmp(nsF, fn)) { nns = nsFull = 0; strcpy(nsF, fn); nstepgraph(fn, tls); }
    for (i = 0; i < nns; i++) {
        h = nstepsum(nsL[i], 0, 0);
        if (h == nsH[i]) continue;
        nsH[i] = h; o[0] = 0; nstepsum(nsL[i], o, sizeof o);
        out("# ncolstep now %s %s.%d:%s\n", fn, nsN[i], i, o);
    }
    for (i = 0; i < nns && nsL[i] != L; i++) ;
    if (i == MAXNS) {
        if (!nsFull++) out("# ncolstep full %s: only the first %d lifetimes are followed\n", fn, MAXNS);
    } else if (i == nns) {
        nsL[i] = L; nsH[i] = nstepsum(L, 0, 0); strncpy(nsN[i], var, 39); nsN[i][39] = 0; nns++;
    }
    out("# ncolstep step %s %.39s.%d at %lx\n", fn, var, i, first);
    if (!FXBEST || !*flocp(&fxl[0], r, stk) || *flocp(&fxl[1], r, stk)) return;
    out("# ncolstep pieces %s %.39s.%d at %lx:", fn, var, i, first);
    nstepranges(tls, *flocp(&fxnr, r, stk));
}
static void force_nspill(Regs *r, DWORD *stk, DWORD L, const char *fn) {   /* NColor's region point: spill / unspill /
                                                                            * recalc / ncollog */
    char var[VNMAX], base[VNMAX], had[16], kn[24], kshow[32]; int i, done = 0, pass, pick, isk; DWORD P, first, last;
    int be, rc, cost;
    if (!nfbdir || !L) return;
    fxvar(L, var, base);
    isk = fxkname(L, kn, sizeof kn);
    _snprintf(kshow, sizeof kshow, isk ? " (%s)" : "", kn); kshow[sizeof kshow - 1] = 0;
    P = *flocp(&fxl[0], r, stk); pick = P ? (int)rd(P + SNUM) : 0;
    first = *flocp(&fxl[5], r, stk); last = *flocp(&fxl[6], r, stk);
    be = FXBEN >= 0 ? (int)stk[FXBEN] : 0; rc = FXBEN >= 0 ? (int)stk[FXBEN + 4] : 0;
    fxrn(pick, had, sizeof had);
    if (nstepon(fn)) nstep(r, stk, fn, L, var, first);
    for (i = 0; i < nfbdir; i++) {                      /* ncollog: every region, nothing forced */
        FBDir *d = &fbdir[i];
        if (d->keep != FBK_NCOLLOG || !(!strcmp(d->func, fn) || (fn[0] == '_' && !strcmp(d->func, fn + 1)))) continue;
        cost = rc ? fxcost(r, stk) : -1;
        rc_note(*flocp(&fxl[3], r, stk), FBK_NCOLLOG, i, fn);
        out("# c2force ncol %s %s%s gr %lx tup %lx %lx %s step 6: benefit %d recalc %d cost %d%s\n", fn, var, kshow, L, first, last,
            P ? had : "no-register", be, rc != 0, cost, !rc ? "" : be == 0x7fffffff ? " (a use takes no rebuilt value: INF)"
            : cost >= 0 && cost >= be ? " (folded: rebuilt at its uses)" : cost >= 0 ? " (kept: benefit > cost)" : "");
    }
    for (pass = 0; pass < 2 && !done; pass++)
    for (i = 0; i < nfbdir; i++) {
        FBDir *d = &fbdir[i];
        if (d->keep >= FBK_NCOLLOG) continue;
        if (!fxmatch(d->var, L, var, base) || !(!strcmp(d->func, fn) || (fn[0] == '_' && !strcmp(d->func, fn + 1)))) continue;
        if (!pass) d->seen++;
        if (done || !FPICKS(d, pass)) continue;
        done = 1;
        if (d->keep == FBK_RCON || d->keep == FBK_RCOFF) {
            const char *on = d->keep == FBK_RCON ? "on" : "off";
            cost = rc ? fxcost(r, stk) : -1;
            if (rc) rc_note(*flocp(&fxl[3], r, stk), d->keep, i, fn);
            if (FXBEN < 0)
                out("# c2force %d refused %s recalc %s%s gr %lx #%d %s: layout (no benefit word at this build's point)\n",
                    d->n, fn, var, kshow, L, d->seen, on);
            else if (!rc && d->keep == FBK_RCON)
                out("# c2force %d refused %s recalc %s%s gr %lx #%d on tup %lx %lx %s: not recalculable (c2 repeats only "
                    "a lifetime with one definition it can recompute at each use: NColMdIsFoldableDef and NColCanRecalc)\n",
                    d->n, fn, var, kshow, L, d->seen, first, last, P ? had : "no-register");
            else if (!rc)
                out("# c2force %d same %s recalc %s%s gr %lx #%d off tup %lx %lx %s: not recalculable, never rebuilt\n",
                    d->n, fn, var, kshow, L, d->seen, first, last, P ? had : "no-register");
            else if (d->keep == FBK_RCOFF && !P)
                out("# c2force %d refused %s recalc %s%s gr %lx #%d off tup %lx %lx no-register: NColDeterminePhysregAvail "
                    "found no register for this region, and c2 rebuilds a recalculable region that has none (reg or prio "
                    "may give it one)\n", d->n, fn, var, kshow, L, d->seen, first, last);
            else if (d->keep == FBK_RCOFF && cost >= 0 && cost < be)
                out("# c2force %d same %s recalc %s%s gr %lx #%d off tup %lx %lx %s benefit %d cost %d: kept\n", d->n, fn,
                    var, kshow, L, d->seen, first, last, had, be, cost);
            else if (d->keep == FBK_RCOFF) {
                stk[FXBEN] = 0x3fffffff;
                out("# c2force %d applied %s recalc %s%s gr %lx #%d off tup %lx %lx %s benefit %d -> %d cost %d: kept in "
                    "its register\n", d->n, fn, var, kshow, L, d->seen, first, last, had, be, 0x3fffffff, cost);
            } else if (be != 0x7fffffff && cost >= 0 && cost >= be)
                out("# c2force %d same %s recalc %s%s gr %lx #%d on tup %lx %lx %s benefit %d cost %d: folded\n", d->n, fn,
                    var, kshow, L, d->seen, first, last, P ? had : "no-register", be, cost);
            else if (be != 0x7fffffff) {
                stk[FXBEN] = (DWORD)(-0x7fffffff);
                out("# c2force %d applied %s recalc %s%s gr %lx #%d on tup %lx %lx %s benefit %d -> %d cost %d: folded "
                    "(NColFoldAwayRegion: rebuilt at each use)\n", d->n, fn, var, kshow, L, d->seen, first, last,
                    P ? had : "no-register", be, -0x7fffffff, cost);
            } else if (!P)
                out("# c2force %d same %s recalc %s%s gr %lx #%d on tup %lx %lx no-register: c2 rebuilds a recalculable "
                    "region that has no register\n", d->n, fn, var, kshow, L, d->seen, first, last);
            else if (nsguard(L, first, fn))
                out("# c2force %d refused %s recalc %s%s gr %lx #%d on tup %lx %lx %s: c2 asks again for this region's "
                    "register after it was taken away: it needs one here\n", d->n, fn, var, kshow, L, d->seen, first, last, had);
            else {
                *flocp(&fxl[0], r, stk) = 0; *flocp(&fxl[1], r, stk) = 0; *flocp(&fxl[7], r, stk) = 0;
                out("# c2force %d applied %s recalc %s%s gr %lx #%d on tup %lx %lx %s taken away: a use takes no rebuilt "
                    "value (benefit INF), so c2's no-register path rebuilds the region\n", d->n, fn, var, kshow, L,
                    d->seen, first, last, had);
            }
            continue;
        }
        if (d->keep == FBK_UNSPILL) {
            if (FXBEN < 0 || !rc || !P) {
                out("# c2force %d unspill %s %s gr %lx web 0 nrefs 0 benefit %d kept #%d %s\n", d->n, fn, var, L, be, d->seen,
                    P ? had : "no-register");
                continue;
            }
            stk[FXBEN] = 0x3fffffff;
            out("# c2force %d unspill %s %s gr %lx web 0 nrefs 0 benefit %d -> %d #%d %s\n", d->n, fn, var, L, be, 0x3fffffff,
                d->seen, had);
            continue;
        }
        /* a region asked for again after it lost its register needs one (an x87 operand, a reload): denied twice, c2
         * ran on with no register and crashed. Keyed by the region's first tuple: a later region of the same lifetime
         * (a split's remainder) is another decision */
        if (nsguard(L, first, fn)) { out("# c2force %d spill %s %s gr %lx web 0 nrefs 0 benefit 0 -> 0 #%d %s kept: c2 needs a register here\n", d->n, fn, var, L, d->seen, had); continue; }
        if (!P) { out("# c2force %d spill %s %s gr %lx web 0 nrefs 0 benefit 0 -> 0 #%d no-register already\n", d->n, fn, var, L, d->seen); continue; }
        *flocp(&fxl[0], r, stk) = 0; *flocp(&fxl[1], r, stk) = 0; *flocp(&fxl[7], r, stk) = 0;
        out("# c2force %d spill %s %s gr %lx web 0 nrefs 0 benefit 0 -> 0 #%d %s taken away\n", d->n, fn, var, L, d->seen, had);
    }
}
static void force_norder(Regs *r, DWORD *stk) {   /* NColor after NColPrioritizeCandidates: the processing order */
    char fn[FNMAX], var[VNMAX], base[VNMAX]; DWORD *a, x; int i, j, k, n, nf, lo, hi, to, hits;
    if (!nprdir || !fcurname(fn, sizeof fn)) return;
    a = (DWORD *)*flocp(&fxoarr, r, stk);
    if (!a) return;
    for (n = 0; n < 1000000 && a[n]; n++) ;
    nf = FXNFP ? (int)rd(tlsblock() + FXNFP) : 0;
    if (nf < 0 || nf > n) nf = 0;
    for (i = 0; i < nprdir; i++) {
        PRDir *d = &prdir[i];
        if (!(!strcmp(d->func, fn) || (fn[0] == '_' && !strcmp(d->func, fn + 1)))) continue;
        for (hits = 0, k = -1, j = 0; j < n; j++) {
            fxvar(a[j], var, base);
            if (fxmatch(d->var, a[j], var, base) && ++hits && (d->nth ? hits == d->nth : k < 0)) k = j;
        }
        d->seen++;
        if (k < 0) { out("# c2force %d refused %s prio %s: missing (no candidate of that name)\n", d->n, fn, d->var); continue; }
        fxvar(a[k], var, base);
        lo = k < nf ? 0 : nf; hi = k < nf ? nf - 1 : n - 1;
        to = d->mode == 1 ? lo : d->mode == 2 ? hi : d->mode == 4 ? k : lo + d->val;
        if (to < lo || to > hi) { out("# c2force %d refused %s prio %s: place %d (its class has places 0..%d)\n", d->n, fn, d->var, d->val, hi - lo); continue; }
        x = a[k];
        if (to < k) memmove(a + to + 1, a + to, 4 * (k - to)); else if (to > k) memmove(a + k, a + k + 1, 4 * (to - k));
        a[to] = x;
        out("# c2force %d prio %s %s gr %lx web 0 nrefs 0 benefit 0 prio %d -> %d #%d\n", d->n, fn, var, x, k - lo, to - lo, d->seen);
    }
}

/* recalcload (17.00 x86): NColLoadCanBeRecalcd (0x50eb3860; ecx = the lifetime L, edx = the NCOLLOAD, [esp+4] = the
 * definition's tuple number; returns 1 when the load of a split or spilled region can be replaced by repeating the
 * definition there, `lea r, [d*4]` instead of `mov r, [home]`, which NColFoldRecalcs may then fold into the use). Its
 * callers (NColCalcFixupCodeForLifetime, NColExtraLoad, NColTryFoldUses, NColFoldRecalcs, NColSearchForRegionWithGap,
 * NColBenefitOfUsesInRange, NColSpillAllocatedReg) take its answer as it is: there is no cost test after it, so the
 * answer is a legality test (the registers the definition reads must hold the same values at the load):
 *     recalcload FUNC VAR[#k|@POS] off   the load is a load (the answer 0): always legal, the home holds the value
 *     recalcload FUNC VAR[#k|@POS] on    c2's own answer; when it is 0 the line is refused with the test that failed
 *                                        (read again here: the register a source has at the load, its spill ranges)
 * #k: the k-th question about VAR in the function; @POS: the load at tuple POS (hex, as the events print it). The cfg:
 *     frl <hook id> <NColMdLoadCanBeRecalcd> <NColGetPhysregAssignedAtAppear> <NColInSpillRange> <NColHasLoadAtPoint>
 *         <TLS tuples> <TLS lifetimes> <TLS FUNC> <TLS ranges> */
static int FRLHOOKID = -1, FRLHOOK = -1; static DWORD FRLMD, FRLGET, FRLSPILL, FRLHAS, FRLTUPS, FRLWEBS, FRLFUNC, FRLRNG;
static DWORD frlL[MAXDEPTH], frlLoad[MAXDEPTH], frlPos[MAXDEPTH]; static int frlDir[MAXDEPTH], frlK[MAXDEPTH];
static char frlfn[FNMAX];
typedef int (__fastcall *FrlMd)(DWORD l, DWORD load, DWORD pos);
typedef DWORD (__fastcall *FrlGet)(DWORD pos, DWORD cand);
typedef int (__fastcall *FrlSpill)(DWORD reg, DWORD pos);
typedef int (__fastcall *FrlHas)(DWORD cand, DWORD pos);
static int frl_entry(Regs *r, DWORD *stk) {   /* -> the directive's index, -1: none */
    char fn[FNMAX], var[VNMAX], base[VNMAX]; DWORD L = r->ecx, load = r->edx, pos; int i, pass, hit = -1;
    if (!nfbdir || !fcurname(fn, sizeof fn) || !L || !load) return -1;
    if (strcmp(frlfn, fn)) { strcpy(frlfn, fn); for (i = 0; i < nfbdir; i++) if (fbdir[i].keep >= FBK_RLON) fbdir[i].seen = 0; }
    pos = rd(load + 0x14);
    fxvar(L, var, base);
    for (pass = 0; pass < 2 && hit < 0; pass++)
    for (i = 0; i < nfbdir; i++) {
        FBDir *d = &fbdir[i];
        if (d->keep < FBK_RLON || !fxmatch(d->var, L, var, base)) continue;
        if (!(!strcmp(d->func, fn) || (fn[0] == '_' && !strcmp(d->func, fn + 1)))) continue;
        if (!pass) d->seen++;
        if (hit >= 0 || (d->at ? d->at != pos : !FPICKS(d, pass))) continue;
        hit = i;
    }
    (void)stk;
    return hit;
}
static void frl_why(DWORD L, DWORD load, DWORD dpos, char *w, int max) {   /* why c2 said 0: its tests, read again */
    DWORD tls = tlsblock(), tups, def, src, lt, dst, cand, pos = rd(load + 0x14), reg, fl = rb(load + 0x1c);
    char nm[VNMAX], b2[VNMAX], rn[16]; int ptflag = 0;
    _snprintf(w, max, "c2's test refused (no failing test found in the reading)");
    if (!tls || !FRLTUPS || !FRLWEBS) return;
    tups = rd(tls + FRLTUPS);
    if (FRLMD && !((FrlMd)(FRLMD + delta))(L, load, dpos)) {
        _snprintf(w, max, "md (NColMdLoadCanBeRecalcd: this definition is not one the machine layer repeats at a load)");
        return;
    }
    if (!(fl & 9) && (lt = rd(tups + 4 * pos)) && (rb(lt + 0xd) & 1) && (dst = rd(lt + 0x34)) && kindof(dst) == 1 &&
        !rd(dst + 0x28)) {
        cand = rd(tls + FRLWEBS) + 0x5c * rd(rd(rd(dst + 0x24) + 0xc) + 0x38);
        if (rd(cand + 0x4c) & 2) ptflag = 1;
    }
    def = rd(tups + 4 * dpos);
    for (src = def ? rd(def + LSRC) : 0; src; src = rd(src + LNEXT)) {
        if (kindof(src) != 1) continue;
        cand = rd(tls + FRLWEBS) + 0x5c * rd(rd(rd(src + 0x24) + 0xc) + 0x38);
        fxvar(cand, nm, b2);
        if (ptflag) {
            _snprintf(w, max, "loadpoint (the instruction at the load, tuple %lx, defines a candidate not yet allocated "
                      "whose own definition is rebuilt at its uses; c2 then repeats no definition that reads a register, "
                      "here %s)", pos, nm);
            return;
        }
        if (!rd(cand + 8)) {
            if (fl & 0x1b) { _snprintf(w, max, "source %s has no register regions yet at this load (not allocated)", nm); return; }
            continue;
        }
        if (fl & 8) { _snprintf(w, max, "load flag 8 (a load c2 never rebuilds while the definition reads %s)", nm); return; }
        if ((fl & 2) && FRLHAS && ((FrlHas)(FRLHAS + delta))(cand, pos)) {
            _snprintf(w, max, "source %s is itself reloaded at this point (NColHasLoadAtPoint)", nm); return;
        }
        reg = FRLGET ? ((FrlGet)(FRLGET + delta))(pos, cand) : 0;
        if (!reg) {
            _snprintf(w, max, "source %s has no register at tuple %lx (NColGetPhysregAssignedAtAppear), and "
                      "NColCanExtendAlreadyProcessed does not extend one to it: give %s a register there (reg, unspill, "
                      "prio) and the load can be rebuilt", nm, pos, nm);
            return;
        }
        fxrn((int)rd(reg + 0x20), rn, sizeof rn);
        if (((WORD)rd(src + 0x10) ^ (WORD)rd(reg)) & 0xfff) { _snprintf(w, max, "source %s is in %s at the load, of another size", nm, rn); return; }
        if (FRLSPILL && ((FrlSpill)(FRLSPILL + delta))(reg, pos)) {
            _snprintf(w, max, "source %s is in %s at the load, but %s is saved and restored around it there "
                      "(NColInSpillRange)", nm, rn, rn); return;
        }
        if (fl & 1) {
            _snprintf(w, max, "the load is at a block start: source %s must be in %s (as at the load) from the block's "
                      "first tuple on, not spilled at either point", nm, rn); return;
        }
    }
    if (FRLFUNC && (rd(rd(tls + FRLFUNC) + 0xbc) & 0x4800000))
        _snprintf(w, max, "eh (the function has exception handling: the definition and the load must be in the same try "
                  "region, MscGetNearestEnclosingTryRegion)");
}
static void frl_exit(int k, Regs *r) {
    FBDir *d = &fbdir[frlDir[k]]; char var[VNMAX], base[VNMAX], why[400], kn[24]; int got = (int)r->eax, isk;
    DWORD pos = rd(frlLoad[k] + 0x14);
    fxvar(frlL[k], var, base);
    isk = fxkname(frlL[k], kn, sizeof kn);
    if (d->keep == FBK_RLOFF && got) {
        r->eax = 0;
        out("# c2force %d applied %s recalcload %s%s%s gr %lx #%d load %lx def %lx: rebuilt -> loaded from its home\n",
            d->n, frlfn, var, isk ? "/" : "", isk ? kn : "", frlL[k], frlK[k], pos, frlPos[k]);
    } else if (d->keep == FBK_RLOFF || got)
        out("# c2force %d same %s recalcload %s%s%s gr %lx #%d load %lx def %lx: %s\n", d->n, frlfn, var, isk ? "/" : "",
            isk ? kn : "", frlL[k], frlK[k], pos, frlPos[k], got ? "rebuilt" : "loaded");
    else {
        frl_why(frlL[k], frlLoad[k], frlPos[k], why, sizeof why);
        why[sizeof why - 1] = 0;
        out("# c2force %d refused %s recalcload %s%s%s gr %lx #%d load %lx def %lx: loaded, not rebuilt: %s\n", d->n, frlfn,
            var, isk ? "/" : "", isk ? kn : "", frlL[k], frlK[k], pos, frlPos[k], why);
    }
}

/* c2force riscify (docs/c2/c2force.md "Riscify"; cl 13.10 only, regalloc.md 6.6): Riscify splits a memory operand off
 * into a load to a new temp (`add eax, [m]` -> `mov R, [m]; add eax, R`) and asks GetReg for R: a rotation over
 * _IntPhysRegs from a cursor (set to the entry taken by every call that finds one; reset at every block, which Riscify
 * walks from its last instruction up), the busy set (live registers there) and a byte flag; 0 (nothing free) leaves
 * the instruction as it is. The register is a heuristic's (the cursor's place depends on the calls before it in the
 * walk), so the directive picks it among the ones GetReg could return there:
 *     riscify FUNC K REG     the K-th GetReg call of FUNC returns REG (and the cursor goes to REG's entry, as GetReg
 *                            would have set it): refused when REG is not in the list (reserved: ebx / ebp off), busy,
 *                            not byte-addressable for a byte value, or when the cursor is at its block reset (the
 *                            first call of a block: no earlier call moved it, so GetReg's answer is fixed)
 *     riscify FUNC K none    the call finds nothing: the instruction is not split (the cursor stays)
 * The point is GetReg's entry (busy set [*arg1] node +8, byte flag arg2, the cursor) and its return (eax). The cfg:
 *     fgr <hook id> <cursor va> <list va> <count va> */
#define MAXRG 256
typedef struct { int n; const char *func; int k; int reg; } RGDir;   /* reg: 0 none, else c2's number (eax 1 .. edi 8) */
static RGDir rgdir[MAXRG]; static int nrgdir;
static int FGHOOKID = -1, FGHOOK = -1; static DWORD FGCUR, FGLIST, FGCNT;
static DWORD fgbusy, fgbyte, fgcur0; static int fgcalls; static char fgfn[FNMAX];
static void rgload(char *line, int n) {           /* riscify FUNC K REG|none */
    char fn[FNMAX], w[16], *h; int k; RGDir *d;
    for (h = strchr(line, '#'); h; h = strchr(h + 1, '#'))
        if (h > line && (h[-1] == ' ' || h[-1] == '\t')) { *h = 0; break; }
    if (nrgdir >= MAXRG || sscanf(line, "riscify %" FNS "s %d %15s", fn, &k, w) != 3 || k < 1 ||
        (strcmp(w, "none") && (fregnum(w) < 1 || fregnum(w) > 8))) { out("# c2force %d bad\n", n); return; }
    d = &rgdir[nrgdir++];
    memset(d, 0, sizeof *d);
    d->n = n; d->func = fnkeep(fn); d->k = k; d->reg = strcmp(w, "none") ? fregnum(w) : 0;
    out("# c2force %d directive riscify %s %d %s\n", n, d->func, d->k, w);
}
static void fgentry(Regs *r, DWORD *stk) {        /* GetReg's entry: what its answer depends on */
    char fn[FNMAX]; DWORD p = 0;
    (void)r;
    if (!fcurname(fn, sizeof fn)) fn[0] = 0;
    if (strcmp(fn, fgfn)) { strcpy(fgfn, fn); fgcalls = 0; }
    fgcalls++;
    fgbusy = 0;
    if (readd(stk[1], &p) && p && rd(p) == 0) fgbusy = rd(p + 8);   /* the set's first node, chunk 0: bit per register */
    fgbyte = stk[2];
    fgcur0 = rd(FGCUR + delta);
}
static void force_getreg_exit(Regs *r) {          /* GetReg's return: eax the register (0 none) */
    int i, j, got = (int)r->eax, idx = -1, cnt = (int)rd(FGCNT + delta);
    const char *why = NULL;
    if (cnt < 1 || cnt > 8) cnt = 8;
    for (i = 0; i < nrgdir; i++) {
        RGDir *d = &rgdir[i];
        if (d->k != fgcalls || !(!strcmp(d->func, fgfn) || (fgfn[0] == '_' && !strcmp(d->func, fgfn + 1)))) continue;
        for (j = 0; j < 8; j++) {
            DWORD e = rd(FGLIST + delta + 4 * j);
            if (!e) break;
            if ((int)e == d->reg) idx = j;
        }
        if (d->reg == got) why = "";
        else if (!d->reg) why = NULL;
        else if (idx < 0) why = "reserved (not in _IntPhysRegs: ebx / ebp not available to this function)";
        else if (fgbusy >> d->reg & 1) why = "busy (live there: in GetReg's busy set)";
        else if (fgbyte && d->reg > 4) why = "byte (a byte value: eax, ecx, edx or ebx only)";
        else if ((int)fgcur0 == cnt - 1 && got) why = "reset (the first call of its block: the cursor is at its reset, so "
                                                     "GetReg's answer is fixed; no history gives another register)";
        if (why && !*why) {
            out("# c2force %d same %s riscify call %d busy %x byte %d cursor %d got %s\n", d->n, fgfn, fgcalls, fgbusy,
                fgbyte != 0, (int)fgcur0, got ? fregname(got) : "none");
        } else if (why) {
            out("# c2force %d refused %s riscify call %d busy %x byte %d cursor %d got %s want %s: %s\n", d->n, fgfn,
                fgcalls, fgbusy, fgbyte != 0, (int)fgcur0, got ? fregname(got) : "none", fregname(d->reg), why);
        } else {
            r->eax = (DWORD)d->reg;
            *(DWORD *)(FGCUR + delta) = d->reg ? (DWORD)idx : fgcur0;   /* as GetReg leaves it */
            out("# c2force %d applied %s riscify call %d busy %x byte %d cursor %d got %s -> %s\n", d->n, fgfn, fgcalls,
                fgbusy, fgbyte != 0, (int)fgcur0, got ? fregname(got) : "none", d->reg ? fregname(d->reg) : "none");
        }
        return;
    }
}

/* c2force cross-block placement (docs/c2/c2force.md "Flow"): the late flow optimiser's choices after register allocation
 * (FgDoLateFlowOpts mode 2 and FgCodeMotion, il_fg.md sections 7-8), per site. A SITE is L<a>[,L<b>][#k]: the source
 * line(s) of the jump(s) (tuple +0x14, relative to the function, as `c2trace.py merges` prints l<n>), #k the k-th site of
 * that name in the order c2 meets them (default: every one). Each choice is one c2 makes either way:
 *   tailmerge FUNC L<a>,L<b>[#k] on|off   FgDoCommonTailMerge's pair of jumps (a <= b): off = the backward walk's match
 *                                         count becomes 0 (no merge); on = the size rule passes (size + credit set above
 *                                         the limit: a matched tail of 20 bytes or less merged at /O2)
 *   codemotion FUNC L<a>[#k] on|off       FgCodeMotion pass 2, the `jmp` on line a: off = the join's code is not copied
 *                                         over the jump (its size set above the limit), on = copied at any size
 *   blockmove FUNC L<a>[#k] off           FgCodeMotion pass 1 at the branch on line a: FgCanMoveCode returns 0 (the block
 *                                         at the target stays where it is); cl 17.00 x86 also pass 2's move of the block
 *                                         at the jmp's target up behind it (force_pull)
 *   headmerge FUNC L<a>[,L<b>][#k] off    FgTryHeadMerge at the jcc on line a, or FgDoCommonHeadMerge of the jumps a, b
 *   ftail FUNC L<a>[#k] off               FgTryTailMerge (a jump against fall-through, no size rule) at the jmp on line a
 *   crossjump FUNC L<a>[#k] off           FgCrossJumpRemove at the jmp on line a
 *   copyprop FUNC L<a>[#k] off            GoptFindCopyValue for the instruction on line a: no copy value (T40)
 *   cse FUNC L<a>[#k] off                 GoptCantCse for the tuple on line a: not CSE'd, recomputed (T40)
 *   flowlog FUNC                          nothing forced: every site of FUNC is logged
 * The cfg: fflow <hook id> <point> <ret N or -1> <loc1> <loc2> <loc3> (point 1 FgDoCommonTailMerge's entry: J1 J2; 2 the
 * walk's end: the match count; 3 the size rule: size + credit, _Speed; 4 the copy test: size, limit, the jmp; 5
 * FgCanMoveCode's entry: two tuples, the branch is the one of kind 0x12; 6 FgTryHeadMerge's entry: the jcc; 7
 * FgDoCommonHeadMerge's entry: two jumps; 8 FgTryTailMerge's entry: the jmp; 9 FgCrossJumpRemove's entry: the jmp;
 * 10 GoptFindCopyValue's entry: the use instruction, the leaf (copyprop, T40); 11 GoptCantCse's entry: the tuple (cse,
 * T40: skipped with eax 1, "cannot CSE", where the others return 0); 14 FgCodeMotion pass 2's move, 15 the end of its
 * walks (force_pull). A
 * point with ret N >= 0 is a function entry that is skipped for a site turned off: its trampoline ends in `jmp [jt]`,
 * pointed at a `ret N` stub with eax 0 (the function's "nothing done") instead of the displaced instructions. */
#define MAXFL 8192          /* one cse or copyprop line per site of a large function: LgoEvaluateZero has 1,362 cse sites */
#define MAXSITE 4096        /* per kind: copyprop alone can name thousands before the late flow passes run */
typedef struct { int n; const char *func; int kind; int a, b, nth, on, hits; } FLDir;   /* kind -1 flowlog */
static FLDir fldir[MAXFL]; static int nfldir;
static const char *flkn[] = { "tailmerge", "codemotion", "blockmove", "headmerge", "ftail", "crossjump", "copyprop", "cse" };
#define NFLK 8
static int flpoint[MAXHOOK], flret[MAXHOOK];
static FLoc flloc[MAXHOOK][3];
static DWORD fljt[MAXHOOK], flcopy[MAXHOOK], flstub[MAXHOOK];
static DWORD fltm1, fltm2;
static int FLIM = 0;        /* `flim 1` (17.00): the size rule's limit is read at the point, not _Speed */
static int flcplim = -1;    /* 17.00's copy limit before copylim (point 12) opened it, so the copy test sees the size */
#define MAXSITES (MAXSITE * NFLK)
static struct { int kind; DWORD t1, t2; int a, b, k; } flsite[MAXSITES];
static int nflsite, flfull, nflkind[NFLK];   /* flfull: a bit per kind, said once */
static char flfunc[FNMAX];
static char lylaid[FNMAX];   /* the function force_layout laid out: FgCodeMotion's block moves would undo its order */
static void flload(char *line, int n) {           /* KIND FUNC SITE on|off | flowlog FUNC */
    char kw[16], fn[FNMAX], site[64], oo[8], *h, *p; FLDir *d; int k, na;
    for (h = strchr(line, '#'); h; h = strchr(h + 1, '#'))
        if (h > line && (h[-1] == ' ' || h[-1] == '\t')) { *h = 0; break; }
    oo[0] = 0;
    na = sscanf(line, "%15s %" FNS "s %63s %7s", kw, fn, site, oo);
    if (nfldir >= MAXFL) { out("# c2force %d bad (too many flow lines: at most %d)\n", n, MAXFL); return; }
    if (na < 2) { out("# c2force %d bad\n", n); return; }
    d = &fldir[nfldir];
    memset(d, 0, sizeof *d);
    d->n = n; d->func = fnkeep(fn); d->kind = -1; d->b = -1;
    if (strcmp(kw, "flowlog")) {
        for (k = 0; k < NFLK && strcmp(kw, flkn[k]); k++) ;
        if (k == NFLK || na != 4 || (strcmp(oo, "on") && strcmp(oo, "off"))) { out("# c2force %d bad\n", n); return; }
        d->kind = k; d->on = !strcmp(oo, "on");
        p = site; if (*p == 'L' || *p == 'l') p++;
        d->a = (int)strtol(p, &p, 10);
        if (*p == ',') { p++; if (*p == 'L' || *p == 'l') p++; d->b = (int)strtol(p, &p, 10); }
        if (*p == '#') d->nth = (int)strtol(p + 1, &p, 10);
        if (*p || (d->on && k >= 2) || (k == 0 && d->b < 0)) { out("# c2force %d bad\n", n); return; }
        if (d->b >= 0 && d->b < d->a) { int t = d->a; d->a = d->b; d->b = t; }
        out("# c2force %d directive %s %s %s %s\n", n, kw, fn, site, oo);
    } else
        out("# c2force %d directive flowlog %s\n", n, fn);
    nfldir++;
}
static int flmine(FLDir *d, const char *fn) { return !strcmp(d->func, fn) || (fn[0] == '_' && !strcmp(d->func, fn + 1)); }
static int flsiteof(int kind, DWORD t1, DWORD t2) {   /* the site (index) of these tuples, numbered on first sight */
    int a = t1 ? (int)(rd(t1 + LLINE) & 0xffff) : -1, b = t2 ? (int)(rd(t2 + LLINE) & 0xffff) : -1, i, k = 1;
    if (t2 && b < a) { int t = a; DWORD u = t1; a = b; b = t; t1 = t2; t2 = u; }
    for (i = 0; i < nflsite; i++) {
        if (flsite[i].kind != kind) continue;
        if (flsite[i].t1 == t1 && flsite[i].t2 == t2) return i;
        if (flsite[i].a == a && flsite[i].b == b) k++;
    }
    if (nflkind[kind] >= MAXSITE || nflsite >= MAXSITES) {   /* said once per function and kind; a directive past it is not reached */
        if (!(flfull & 1 << kind)) out("# c2force flow %s: more than %d %s sites, the rest not named\n", flfunc, MAXSITE, flkn[kind]);
        flfull |= 1 << kind;
        return -1;
    }
    nflkind[kind]++;
    flsite[nflsite].kind = kind; flsite[nflsite].t1 = t1; flsite[nflsite].t2 = t2;
    flsite[nflsite].a = a; flsite[nflsite].b = b; flsite[nflsite].k = k;
    return nflsite++;
}
static char *flname(int i, char *buf) {
    if (flsite[i].b >= 0) sprintf(buf, "L%d,L%d#%d", flsite[i].a, flsite[i].b, flsite[i].k);
    else sprintf(buf, "L%d#%d", flsite[i].a, flsite[i].k);
    return buf;
}
static FLDir *flfind(int kind, int i) {
    int q;
    for (q = 0; q < nfldir; q++) {
        FLDir *d = &fldir[q];
        if (d->kind != kind || !flmine(d, flfunc) || d->a != flsite[i].a || d->b != flsite[i].b) continue;
        if (d->nth && d->nth != flsite[i].k) continue;
        return d;
    }
    return NULL;
}
static int flfsite[MAXDEPTH];                     /* the site of a frame set up by flframe */
static void flframe(int h, int site, DWORD *stk) {  /* the return address of this call goes through an exit stub */
    DWORD esp0 = (DWORD)stk, tid = GetCurrentThreadId(); int k, me = thr(); static int hint;
    for (k = 0; k < MAXDEPTH; k++)                /* this thread's frames abandoned by longjmp */
        if (frames[k].tid == tid && frames[k].esp <= esp0) { frames[k].tid = 0; tdep[me]--; }
    for (k = 0; k < MAXDEPTH && frames[(hint + k) % MAXDEPTH].tid; k++) ;
    if (k < MAXDEPTH) {
        int slot = (hint + k) % MAXDEPTH;
        Frame *f = &frames[slot];
        hint = slot + 1;
        f->hook = h; f->esp = esp0; f->ret = stk[0]; f->tid = tid; f->d = tdep[me];
        for (k = 0; k < NSAVE; k++) f->save[k] = 0;
        flfsite[slot] = site;
        stk[0] = (DWORD)(exits + 10 * slot);
        tdep[me]++;
    }
}
static void flexit(Frame *f, int slot, Regs *r) {   /* a skippable call returned: what it did at its site */
    char nm[48]; int i = flfsite[slot];
    if (i < 0 || i >= nflsite) return;
    out("# c2force flow %s %s %s call %x\n", flfunc, flkn[flsite[i].kind], flname(i, nm), r->eax);
}
static int flbegin(const char *fn) {              /* a flow line names fn: its sites are numbered afresh per function */
    int q, any = 0;
    if (strcmp(fn, flfunc)) { strcpy(flfunc, fn); nflsite = 0; flfull = 0; memset(nflkind, 0, sizeof nflkind); fltm1 = fltm2 = 0; }
    for (q = 0; q < nfldir; q++) if (flmine(&fldir[q], fn)) any = 1;
    return any;
}
static void force_pull(int h, Regs *r, DWORD *stk);   /* points 14, 15: FgCodeMotion after a layout, below */
static void force_flow(int h, Regs *r, DWORD *stk) {
    char fn[FNMAX], nm[48]; int pt = flpoint[h], i = -1, kind = -1; FLDir *d = NULL;
    DWORD *l1 = flocp(&flloc[h][0], r, stk), *l2 = flocp(&flloc[h][1], r, stk), *l3 = flocp(&flloc[h][2], r, stk);
    if (flret[h] >= 0) fljt[h] = flcopy[h];       /* by default the call runs */
    if (pt == 5 && lylaid[0] && fcurname(fn, sizeof fn) && !strcmp(fn, lylaid)) { fljt[h] = flstub[h]; r->eax = 0; return; }
    if (pt == 14 || pt == 15) { force_pull(h, r, stk); return; }
    if (!nfldir || !fcurname(fn, sizeof fn)) return;
    if (!flbegin(fn)) return;
    switch (pt) {
    case 1: fltm1 = *l1; fltm2 = *l2; return;
    case 2: case 3: kind = 0; i = flsiteof(0, fltm1, fltm2); break;
    case 4: kind = 1; if (flcplim >= 0) { *l2 = (DWORD)flcplim; flcplim = -1; } i = flsiteof(1, *l3, 0); break;
    case 12:                                       /* 17.00 stops adding up past the limit: let it finish */
        if ((int)*l1 > (int)*l2) { if (flcplim < 0) flcplim = (int)*l2; *l2 = 0x7ffffff0; }
        return;
    case 5: kind = 2; i = flsiteof(2, rb(*l1 + LKIND) == 0x12 || !*l2 ? *l1 : *l2, 0); break;
    case 6: kind = 3; i = flsiteof(3, *l1, 0); break;
    case 7: kind = 3; i = flsiteof(3, *l1, *l2); break;
    case 8: kind = 4; i = flsiteof(4, *l1, 0); break;
    case 9: kind = 5; i = flsiteof(5, *l1, 0); break;
    case 10: kind = 6; i = flsiteof(6, *l1, 0); break;     /* GoptFindCopyValue: the use instruction's line (T40) */
    case 11: kind = 7; i = flsiteof(7, *l1, 0); break;     /* GoptCantCse: the CSE candidate's line (T40) */
    case 13:      /* 17.00 has GoptCantCse's test inline for integer expressions: after the side-effect query (al) */
        i = flsiteof(7, *l1, 0);
        if (i < 0) return;
        flname(i, nm);
        out("# c2force flow %s cse %s call %x\n", fn, nm, (*l2 & 0xff) || rd(rd(*l1 + LDST) + LNEXT) ? 1 : 0);
        d = flfind(7, i);
        if (d && !d->on) {
            *l2 |= 1;
            out("# c2force %d applied %s cse %s off: the call returns 1\n", d->n, fn, nm);
        }
        return;
    default: return;
    }
    if (i < 0) return;
    d = flfind(kind, i);
    flname(i, nm);
    if (pt == 2) {
        int m = (int)*l1;
        out("# c2force flow %s %s %s walk %d\n", fn, flkn[kind], nm, m);
        if (d && !d->on && m > 0) {
            *l1 = 0;
            out("# c2force %d applied %s %s %s off: %d matched instruction(s) not merged\n", d->n, fn, flkn[kind], nm, m);
        } else if (d && !d->on) out("# c2force %d same %s %s %s off: nothing matched\n", d->n, fn, flkn[kind], nm);
    } else if (pt == 3 || pt == 4) {
        int sz = (int)*l1, lim = pt == 3 && !FLIM ? (*l2 ? 20 : 2) : (int)*l2;
        out("# c2force flow %s %s %s size %d limit %d\n", fn, flkn[kind], nm, sz, lim);
        /* the tail merge goes ahead when size + credit > limit; the copy when size <= limit */
        if (d && d->on && pt == 3 && sz <= lim) {
            *l1 = (DWORD)(lim + 1);
            out("# c2force %d applied %s %s %s on: size %d <= %d, merged\n", d->n, fn, flkn[kind], nm, sz, lim);
        } else if (d && d->on && pt == 4 && sz > lim) {
            *l1 = 0;
            out("# c2force %d applied %s %s %s on: size %d > %d, copied\n", d->n, fn, flkn[kind], nm, sz, lim);
        } else if (d && !d->on && pt == 4 && sz <= lim) {
            *l1 = (DWORD)(lim + 1);
            out("# c2force %d applied %s %s %s off: size %d <= %d, not copied\n", d->n, fn, flkn[kind], nm, sz, lim);
        } else if (d) out("# c2force %d same %s %s %s %s: size %d %s %d\n", d->n, fn, flkn[kind], nm, d->on ? "on" : "off",
                          sz, sz <= lim ? "<=" : ">", lim);
    } else {
        if (d && !d->on && flret[h] >= 0) {
            fljt[h] = flstub[h]; r->eax = kind == 7;     /* cse: GoptCantCse says 1 (keep the recomputation) */
            out("# c2force %d applied %s %s %s off: the call returns %d\n", d->n, fn, flkn[kind], nm, kind == 7);
        }
        flframe(h, i, stk);                       /* its return value is logged at the exit (flexit) */
    }
}

/* c2force block layout (cl 17.00; docs/c2/c2force.md "Layout"): the block order and the cold section a profile gives,
 * set directly in an ordinary compile. The point is dop2_FinalFlowOpts after FgDoLateFlowOpts and before FgCodeMotion,
 * where c2's own PogoOptCodeMotion runs in a profiled build.
 *   blocks FUNC           every block at the point is listed: number, line, instructions, how it ends (`jmp -> -1 end`:
 *                         to the function's end label, after a call that does not return; `-> -1 out`: a tail call)
 *   layout FUNC ORDER     ORDER: the block numbers in their new order, ',' between them; `*` = all blocks not named, in
 *                         their own order; what follows a '/' goes to the cold section (`.text$zy`...). Block 0 is first.
 *                         `B~`: block B ends with a conditional jump and neither of its successors follows it, so it
 *                         ends `jcc T; jmp B+1`; `~` swaps the two (`jncc B+1; jmp T`), as FgInvertAndSwapBranches does
 *                         in a profiled build's PogoOptBranchPairPeep. Refused where either successor follows B.
 *                         `B^`: block B ends with a conditional jump and the block after it is only a conditional jump
 *                         on the same flags; the two trade places, as the same function does when the second one is
 *                         taken more often. Refused where both could be taken (c2's TupCCExclude), or the second block
 *                         has other code or a label, or does not follow B.
 * A block is a run of tuples that ends at a jump or before a label. Moving one never changes what the code does: a block
 * that fell through gets a jump to the block it fell into (a conditional jump to the new next block is inverted
 * instead), and a jump to the new next block is deleted. FgCodeMotion's own block moves are off in a laid-out function.
 * The cfg: flayout <hook id> <FUNC loc> <segment pragma op> <segment count tls> <HasFallThrough> <newlabel> <MakeLabel>
 * <InsertBefore> <FgMakeGoto> <FgInvertAndSwapBranches> <Remove> <MakePragma> <extract_base_text_segm>
 * <add_sect_completer> <newkey> <newseg> <symadd> <new_assocseg> <build_PData_seg, 0 on x86>;
 * flaypair <TupCCExclude>. */
#define MAXBL 1024
typedef struct { int n, log, no; const char *func; short ord[MAXBL]; char inv[MAXBL]; int cold; } LYDir;   /* ord -1: '*';
                                                   * cold: position; inv: 1 `~` after it, 2 `^` */
static LYDir lydir[64]; static int nlydir, lypoint[MAXHOOK];
static FLoc lyloc; static DWORD lyop, lycnt, lyfn[15], lyccx;
#define LCC 0xf                                    /* a conditional jump's condition: the low five bits */
typedef DWORD (__fastcall *Fc2)(DWORD a, DWORD b);
#define LYF(i) ((Fc2)(lyfn[i] + delta))
static struct { DWORD first, last, ins; int cnt, fall; } bl[MAXBL];
static int lynb, lyn; static char lyblk[FNMAX];    /* the laid-out function whose blocks bl[] holds, how many, its line */
static void lyload(char *line, int n) {
    char kw[16], fn[FNMAX], *p; static char o[8192]; LYDir *d = &lydir[nlydir]; int na, pos = 0;
    o[0] = 0;
    na = sscanf(line, "%15s %" FNS "s %8191s", kw, fn, o);
    if (nlydir >= 64) { out("# c2force %d bad (too many layout lines: at most 64)\n", n); return; }
    memset(d, 0, sizeof *d);
    d->n = n; d->log = !strcmp(kw, "blocks"); d->cold = -1;
    if (na < (d->log ? 2 : 3)) { out("# c2force %d bad\n", n); return; }
    d->func = fnkeep(fn);
    for (p = d->log ? "" : o; *p;) {
        if (*p == ',') { p++; continue; }
        if (*p == '/') { if (d->cold >= 0) break; d->cold = pos; p++; continue; }
        if (pos >= MAXBL) break;
        if (*p == '*') { d->ord[pos++] = -1; p++; continue; }
        if (*p < '0' || *p > '9') break;
        d->ord[pos++] = (short)strtol(p, &p, 10);
        if (*p == '~') { d->inv[pos - 1] = 1; p++; }
        else if (*p == '^') { d->inv[pos - 1] = 2; p++; }
    }
    if (*p) { out("# c2force %d bad (ORDER: numbers, each with an optional '~' or '^', ',', one '*', one '/')\n", n); return; }
    d->no = pos; nlydir++;
    out("# c2force %d directive %s %s %s\n", n, kw, fn, d->log ? "" : o);
}
static DWORD lytarget(DWORD t) {                  /* a jump's label tuple, 0 if it is not to a label */
    DWORD l = rd(t + LSRC), s;
    if (rb(t + LKIND) != 0x11 || !l || rb(l + LKIND) != 4) return 0;
    s = rd(l + 0x24);
    return s && rb(s + 0x34) == 3 ? rd(s + LLABT) : 0;
}
static int lyat(DWORD lab, int nb) {              /* the block that label is at the head of */
    int i; DWORD t;
    if (!lab) return -1;
    for (i = 0; i < nb; i++)
        for (t = bl[i].first; t; t = rd(t + LNEXT)) {
            if (t == lab) return i;
            if ((rb(t + LFLG) & 1) || t == bl[i].last) break;
        }
    return -1;
}
static DWORD lylabel(int i) {
    DWORD t, l;
    for (t = bl[i].first; t && !(rb(t + LFLG) & 1); t = rd(t + LNEXT)) {
        if (rb(t + LKIND) == 0x1a) return t;
        if (t == bl[i].last) break;
    }
    l = LYF(2)(LYF(1)(0, 0), 0);
    LYF(3)(bl[i].first, l);                        /* InsertBefore(where, new) */
    bl[i].first = l;
    return l;
}
typedef DWORD (__fastcall *Fc3)(DWORD a, DWORD b, DWORD c);
typedef DWORD (__fastcall *Fc5)(DWORD a, DWORD b, DWORD c, DWORD d, DWORD e);
static DWORD lysect(DWORD sym) {                  /* the function's cold section (build_septext_segm_comdat's, made of
                                                   * c2's general section functions: that one is for a profiled build) */
    static struct { DWORD text, sep; } ca[64]; static int nca; static const char zy[] = "$zy", code[] = "CODE";
    DWORD text = LYF(8)(rd(sym + 0xc), 0), sep = 0; int i;
    for (i = 0; i < nca; i++) if (ca[i].text == text) sep = ca[i].sep;
    if (!sep) {
        DWORD name = LYF(9)(text, (DWORD)zy), key = LYF(10)(0, 0);
        sep = ((Fc5)(lyfn[11] + delta))(name, (DWORD)code, key, 0x20, 0);
        *(BYTE *)(sep + 0x4b) = 0;
        if (lyfn[14]) {                            /* x64: its .pdata section, the text section's unwind section */
            *(DWORD *)(sep + 0x5a) = ((Fc3)(lyfn[14] + delta))(sep, LYF(10)(0, 0), 1);
            *(DWORD *)(sep + 0x56) = rd(text + 0x56);
            *(DWORD *)(sep + 0x43) = 2; *(DWORD *)(sep + 0x5e) = text;
        } else { *(DWORD *)(sep + 0x43) = 1; *(DWORD *)(sep + 0x56) = text; }
        sep = LYF(12)(sep, 0);
        if (nca < 64) { ca[nca].text = text; ca[nca++].sep = sep; }
    }
    return rb(sym + 0x20) & 0x20 ? ((Fc3)(lyfn[13] + delta))(rd(sym + 0xc), sep, 5) : sep;
}
#define LPREV 0x18
static void lylink(DWORD a, DWORD b) { *(DWORD *)(a + LNEXT) = b; *(DWORD *)(b + LPREV) = a; }
static void lytrade(DWORD a, DWORD b) {            /* tuples a and b (a first) trade places; what is between them stays */
    DWORD p = rd(a + LPREV), n = rd(b + LNEXT), an = rd(a + LNEXT), bp = rd(b + LPREV);
    lylink(p, b);
    if (an == b) lylink(b, a); else { lylink(b, an); lylink(bp, a); }
    lylink(a, n);
}
static int lyjcc(int i) {                         /* block i ends with a conditional jump to a label */
    return bl[i].ins && rb(bl[i].ins + LKIND) == 0x11 && bl[i].fall && lytarget(bl[i].ins);
}
static void lyback(DWORD *sw, DWORD *at, int n) {  /* the switches of sections force_layout took out go back, last first */
    while (n-- > 0) { DWORD nx = rd(at[n] + LNEXT); lylink(at[n], sw[n]); lylink(sw[n], nx); }
}
static void force_layout(int h, Regs *r, DWORD *stk) {
    static short ord[MAXBL], used[MAXBL]; static int fnext[MAXBL]; static char swp[MAXBL]; static char whyb[128];
    char fn[FNMAX]; DWORD f, fg, t, e, head, last, prev, tail, lab, g; LYDir *d = NULL; int q, i, j, k, nb = 0, log = 0, cold = -1;
    DWORD sw[8], swat[8]; int nsw = 0; const char *why = NULL;
    (void)h;
    if (!nlydir || !fcurname(fn, sizeof fn)) return;
    for (q = 0; q < nlydir; q++)
        if (!strcmp(lydir[q].func, fn) || (fn[0] == '_' && !strcmp(lydir[q].func, fn + 1))) {
            log = 1;
            if (!lydir[q].log) d = &lydir[q];
        }
    if (!log) return;
    f = *flocp(&lyloc, r, stk); fg = rd(f + 8);
    head = rd(rd(fg) + 0x1c); last = rd(rd(fg + 4) + 0x20);
    if (d && d->cold >= 0)                         /* a `/` in ORDER says which blocks are cold: c2's own switch to the
                                                    * cold section (PogoOptSeparateDeadCode puts it before the first
                                                    * block with no count) would move with that block and cut the
                                                    * function in three. Without a `/` it stays. Out of the list while
                                                    * the blocks are read; deleted once the line is accepted (lyback) */
        for (t = rd(head + LNEXT); t && t != last && nsw < 8; t = g) {
            g = rd(t + LNEXT);
            if (rb(t + LKIND) != 0x16 || (rd(t + LOP) & 0xffff) != lyop) continue;
            sw[nsw] = t; swat[nsw++] = rd(t + LPREV);
            lylink(rd(t + LPREV), g);
        }
    for (t = rd(head + LNEXT); t && t != last; t = rd(t + LNEXT)) {
        if (!nb || bl[nb - 1].cnt < 0 || (rb(t + LKIND) == 0x1a && bl[nb - 1].cnt)) {
            if (nb && bl[nb - 1].cnt < 0) bl[nb - 1].cnt = -bl[nb - 1].cnt;
            if (nb >= MAXBL) { out("# c2force layout %s: more than %d blocks\n", fn, MAXBL); lyback(sw, swat, nsw); return; }
            memset(&bl[nb], 0, sizeof bl[0]);
            bl[nb].first = t; bl[nb].fall = 1; nb++;
        }
        bl[nb - 1].last = t;
        if (rb(t + LFLG) & 1) {
            bl[nb - 1].ins = t; bl[nb - 1].cnt++;
            bl[nb - 1].fall = LYF(0)(t, 0) != 0;
            if (rb(t + LKIND) == 0x11 || !bl[nb - 1].fall) bl[nb - 1].cnt = -bl[nb - 1].cnt;   /* closed */
        }
    }
    if (!t || !nb) { out("# c2force layout %s: the tuple list does not read as such\n", fn); lyback(sw, swat, nsw); return; }
    if (bl[nb - 1].cnt < 0) bl[nb - 1].cnt = -bl[nb - 1].cnt;
    tail = last;
    if (!bl[nb - 1].cnt) { nb--; tail = bl[nb].first; }        /* what follows the last instruction stays there */
    for (i = 0; i < nb; i++) {
        int line = 0, k2 = bl[i].ins ? rb(bl[i].ins + LKIND) : 0;
        for (e = bl[i].first; e && !line; e = rd(e + LNEXT)) { if (rb(e + LFLG) & 1) line = rd(e + LLINE) & 0xffff; if (e == bl[i].last) break; }
        out("# c2force block %s %d line %d instrs %d ", fn, i, line, bl[i].cnt);
        if (k2 == 0x11) {                          /* -1: to no block, the function's end label (the jump after a call
                                                    * that does not return: `int 3` at a section's end) or no label */
            DWORD tj = lytarget(bl[i].ins); int tb = lyat(tj, nb);
            out("%s -> %d%s", bl[i].fall ? "jcc" : "jmp", tb, tb >= 0 ? "" : tj ? " end" : " out");
        }
        else out("%s kind %x", bl[i].fall ? "falls" : "ends", k2);
        out("\n");
    }
    if (!d) return;
    memset(used, 0, sizeof used); memset(swp, 0, sizeof swp);
    for (i = 0; i < d->no; i++)
        if (d->ord[i] >= 0) {
            if (d->inv[i] && d->ord[i] < nb) swp[d->ord[i]] = d->inv[i];
            if (d->ord[i] >= nb) why = "no such block";
            else if (used[d->ord[i]]++) why = "a block named twice";
        }
    for (i = k = 0; i < d->no && !why; i++) {
        if (i == d->cold) cold = k;
        if (d->ord[i] >= 0) { ord[k++] = d->ord[i]; continue; }
        for (j = 0; j < nb; j++) if (!used[j]) { used[j] = 1; ord[k++] = (short)j; }
    }
    if (!why && k != nb) why = "not every block is named (use *)";
    if (!why && ord[0] != 0) why = "block 0 (the entry) is not first";
    if (!why && cold == 0) why = "every block is cold";
    if (!why && bl[nb - 1].fall && ord[nb - 1] != nb - 1) why = "the last block falls through to the function's end";
    if (why) { out("# c2force %d refused %s layout: %s\n", d->n, fn, why); lyback(sw, swat, nsw); return; }
    if (cold >= nb) cold = -1;
    for (i = 0; i < nb; i++) fnext[i] = -1;
    for (i = 0; i + 1 < nb; i++) if (i + 1 != cold) fnext[ord[i]] = ord[i + 1];     /* the next block in its section */
    for (i = 0; i < nb && !why; i++) {             /* `B~`: only where B gets a jcc and a jmp (neither successor next) */
        DWORD tj = bl[i].ins ? lytarget(bl[i].ins) : 0;
        if (!swp[i]) continue;
        why = whyb;
        if (swp[i] == 2) {                         /* `B^`: B's jcc and the jcc that is all of block B + 1 */
            int cc, c2, lb = 0;
            if (!lyccx) { sprintf(whyb, "%d^: not ported to this build", i); continue; }
            if (!lyjcc(i)) { sprintf(whyb, "%d^: the block does not end with a conditional jump to a label", i); continue; }
            if (i + 1 >= nb || !lyjcc(i + 1) || bl[i + 1].cnt != 1) {
                sprintf(whyb, "%d^: block %d is not a conditional jump alone", i, i + 1); continue;
            }
            for (t = bl[i + 1].first; t != bl[i + 1].ins; t = rd(t + LNEXT)) if (rb(t + LKIND) == 0x1a) lb = 1;
            cc = rb(bl[i].ins + LCC) & 0x1f; c2 = rb(bl[i + 1].ins + LCC) & 0x1f;
            if (lb) sprintf(whyb, "%d^: block %d has a label (another way in)", i, i + 1);
            else if (fnext[i] != i + 1) sprintf(whyb, "%d^: block %d does not follow it", i, i + 1);
            else if (swp[i + 1]) sprintf(whyb, "%d^: block %d has a mark of its own", i, i + 1);
            else if (fnext[i + 1] >= 0 && fnext[i + 1] != i + 2 && fnext[i + 1] == lyat(lytarget(bl[i + 1].ins), nb))
                sprintf(whyb, "%d^: block %d's jump target follows it, so its jcc is inverted", i, i + 1);
            else if (!(rd(lyccx + delta + 4 * cc) >> c2 & 1))
                sprintf(whyb, "%d^: both conditions can hold at once, so their order matters", i);
            else why = NULL;
            continue;
        }
        if (!bl[i].ins || rb(bl[i].ins + LKIND) != 0x11 || !bl[i].fall)
            sprintf(whyb, "%d~: the block does not end with a conditional jump", i);
        else if (!tj || lyat(tj, nb) < 0) sprintf(whyb, "%d~: its conditional jump is not to a block's label", i);
        else if (i + 1 >= nb) sprintf(whyb, "%d~: it falls through to the function's end", i);
        else if (fnext[i] == i + 1) sprintf(whyb, "%d~: block %d, its fall-through successor, follows it", i, i + 1);
        else if (fnext[i] >= 0 && fnext[i] == lyat(tj, nb))
            sprintf(whyb, "%d~: block %d, its jump target, follows it (the jcc is inverted anyway)", i, fnext[i]);
        else why = NULL;
    }
    if (why) { out("# c2force %d refused %s layout: %s\n", d->n, fn, why); lyback(sw, swat, nsw); return; }
    lyback(sw, swat, nsw);
    for (i = 0; i < nsw; i++) {
        DWORD tls = tlsblock();
        LYF(6)(sw[i], 0);
        if (tls && rd(tls + lycnt)) --*(DWORD *)(tls + lycnt);
        out("# c2force %d layout %s: c2's own switch to the cold section dropped\n", d->n, fn);
    }
    for (i = 0; i + 1 < nb; i++) if (bl[i].fall && fnext[i] != i + 1) lylabel(i + 1);
    for (prev = head, i = 0; i < nb; i++) { lylink(prev, bl[ord[i]].first); prev = bl[ord[i]].last; }
    lylink(prev, tail);
    for (i = 0; i < nb; i++) {
        int b = ord[i], nx = fnext[b]; DWORD after = rd(bl[b].last + LNEXT), tn;
        tn = bl[b].ins ? lytarget(bl[b].ins) : 0;
        if (bl[b].fall && b + 1 < nb && nx != b + 1) {
            lab = lylabel(b + 1);
            g = LYF(4)(lab, after);                /* FgMakeGoto(label, before) */
            *(DWORD *)(g + LLINE) = (rd(g + LLINE) & 0xffff0000) | (rd(bl[b].ins + LLINE) & 0xffff);
            if (nx >= 0 && tn && lyat(tn, nb) == nx) {
                LYF(5)(bl[b].ins, g);              /* the jcc inverted, the two targets swapped: the jump is to next */
                LYF(6)(g, 0);
                out("# c2force %d layout %s: block %d's jcc inverted\n", d->n, fn, b);
            } else if (swp[b]) {
                LYF(5)(bl[b].ins, g);              /* `~`: jcc inverted to b + 1, the jmp to its old target */
                bl[b].last = g;
                out("# c2force %d layout %s: block %d's jcc inverted to %d, its jmp to %d (~)\n", d->n, fn, b, b + 1,
                    lyat(tn, nb));
            } else { bl[b].last = g; out("# c2force %d layout %s: block %d jumps to %d\n", d->n, fn, b, b + 1); }
        } else if (!bl[b].fall && nx >= 0 && tn && lyat(tn, nb) == nx) {
            if (bl[b].first != bl[b].ins) {
                if (bl[b].last == bl[b].ins) bl[b].last = rd(bl[b].ins + LPREV);
                LYF(6)(bl[b].ins, 0);
                out("# c2force %d layout %s: block %d's jump to %d dropped\n", d->n, fn, b, nx);
            }
        }
    }
    for (i = 0; i < nb; i++)                       /* `B^`: last, when no jcc is inverted any more */
        if (swp[i] == 2) {
            DWORD a = bl[i].ins, b = bl[i + 1].ins;
            lytrade(a, b);
            bl[i].ins = b; bl[i + 1].ins = a;
            if (bl[i].first == a) bl[i].first = b;
            if (bl[i].last == a) bl[i].last = b;
            if (bl[i + 1].first == b) bl[i + 1].first = a;
            if (bl[i + 1].last == b) bl[i + 1].last = a;
            out("# c2force %d layout %s: block %d's jcc to %d and block %d's to %d traded places (^)\n", d->n, fn, i,
                lyat(lytarget(a), nb), i + 1, lyat(lytarget(b), nb));
        }
    if (cold > 0) {
        DWORD pr = LYF(7)(lyop, 0), tls = tlsblock();
        *(DWORD *)(pr + 0x28) = lysect(rd(f));
        LYF(3)(bl[ord[cold]].first, pr);
        if (tls) ++*(DWORD *)(tls + lycnt);
    }
    strcpy(lylaid, fn); strcpy(lyblk, fn); lynb = nb; lyn = d->n;   /* force_pull names the blocks moved next */
    out("# c2force %d applied %s layout: %d blocks, %d cold\n", d->n, fn, nb, cold > 0 ? nb - cold : 0);
}

/* What FgCodeMotion does to the order after the layout point (cl 17.00 x86; docs/c2/c2force.md "Layout"). Two flow
 * points (force_flow's table, `pull` and `noret`):
 *  14 FgCodeMotion pass 2, before its move test (0x50de26c9 in 17.00.61030 x86). A `jmp` whose target block is not
 *     entered by falling into it gets that block pulled up behind it and is deleted, whatever the block's size. c2's
 *     test, read here: no label inside the range from the target's label to its jump or return ([ebp-0x24]; one there
 *     sends c2 to the copy test, `codemotion`), the instruction before the target's label a plain unconditional jmp to
 *     another label, and once a cold section exists (TLS+0x107c4) the jmp and the label in the same section (their
 *     +0x24, PogoFgSetSegmentLoc). A profiled build does this too (FgCodeMotion runs after PogoOptCodeMotion), so a
 *     layout keeps it and says what moved; `blockmove FUNC L<a> off` sets the label flag, so the block stays put and
 *     c2 goes on to its copy test. Locations: the flag, the instruction before the label (FindPrevLabelOrInstrBB's
 *     result), the jmp.
 *  15 the end of FgCodeMotion's tuple walks (0x50de2337): with bl set, its last part moves every block that ends in a
 *     call that does not return to the end of the function. A profile-use build never runs it (TLS+0x10700 != 0
 *     clears bl), and neither does a laid-out function: the layout's order stands. Location: ebx. */
static int flplain(DWORD t) {                     /* an unconditional jump of a kind FgCodeMotion moves code to */
    DWORD op;
    if (!t || rb(t + LKIND) != 0x11 || rd(t + 0x38)) return 0;
    op = rd(t + LOP);
    return op != 0x57e && (op <= 0x5ed || op >= 0x74f || op == 0x659 || op == 0x671 || op == 0x6e0 || op == 0x6e1);
}
static void force_pull(int h, Regs *r, DWORD *stk) {
    char fn[FNMAX], nm[48]; int i, b, j; FLDir *d; DWORD jmp, lab, prev, tls;
    DWORD *l1 = flocp(&flloc[h][0], r, stk), *l2 = flocp(&flloc[h][1], r, stk), *l3 = flocp(&flloc[h][2], r, stk);
    if (!fcurname(fn, sizeof fn)) return;
    if (flpoint[h] == 15) {
        if ((*l1 & 0xff) && lylaid[0] && !strcmp(fn, lylaid)) {
            *l1 &= ~0xffu;
            out("# c2force %d layout %s: FgCodeMotion's move of blocks that end in a call that does not return to the "
                "end is off, as in a profiled build\n", lyn, fn);
        }
        return;
    }
    jmp = *l3; prev = *l2; lab = jmp ? lytarget(jmp) : 0;
    if (*l1 || !lab || !flplain(prev) || lytarget(prev) == lab) return;           /* not moved: c2's own test */
    if (lycnt && (tls = tlsblock()) != 0 && rd(tls + lycnt) && rb(lab + 0x24) != rb(jmp + 0x24)) return;
    if (nfldir && flbegin(fn) && (i = flsiteof(2, jmp, 0)) >= 0) {
        flname(i, nm);
        out("# c2force flow %s blockmove %s pull\n", fn, nm);
        if ((d = flfind(2, i)) != NULL && !d->on) {
            *l1 = 1;
            out("# c2force %d applied %s blockmove %s off: the block at the jump's target is not pulled up behind it\n",
                d->n, fn, nm);
            return;
        }
    }
    if (lyblk[0] && !strcmp(fn, lyblk)) {
        b = lyat(lab, lynb);
        for (j = 0; j < lynb && bl[j].ins != jmp && bl[j].last != jmp; j++) ;
        if (j < lynb) out("# c2force %d layout %s: block %d pulled up behind block %d's jmp (FgCodeMotion)\n", lyn, fn,
                          b, j);
        else out("# c2force %d layout %s: block %d pulled up behind a jmp on line %d (FgCodeMotion)\n", lyn, fn, b,
                 (int)(rd(jmp + LLINE) & 0xffff));
    }
}

/* c2force size or speed (cl 17.00; docs/c2/c2force.md "Speed"): `speed FUNC on|off`, the flag /Ot and /Os set and a
 * profile overrides per function (PogoFunctionInit), written where c2 does that: the end of MscProcessPragstat.
 * `ncolor=on|off` (x86; with or without the on|off): that flag for NColor alone, set in its prologue and put back where
 * its two callers go on (dop2_GlobalRegAlloc; EhgColor, an EH funclet's), so every way out of NColor restores it.
 * The cfg: fspeed <hook id> <flag tls> <loc of MscProcessPragstat's argument: [arg] is the function's symbol>;
 * fspeednc <hook id> <flag tls> <1 NColor's prologue, 2 after a call of it>. */
static struct { int n, on, nc; const char *func; } spdir[256]; static int nspdir, sppoint[MAXHOOK]; static DWORD spflag; static FLoc sploc;
static struct { int q; DWORD tls, was; } spnc[16];     /* one per compiling thread: the line, the TLS block, c2's value */
static void spload(char *line, int n) {                 /* on, nc: -1 = not given */
    char fn[FNMAX], w[3][16]; int k, i, on = -1, nc = -1;
    k = nspdir >= 256 ? 0 : sscanf(line, "speed %" FNS "s %15s %15s %15s", fn, w[0], w[1], w[2]) - 1;
    for (i = 0; i < k && i < 3 && w[i][0] != '#'; i++) {
        if (on < 0 && nc < 0 && (!strcmp(w[i], "on") || !strcmp(w[i], "off"))) on = !strcmp(w[i], "on");
        else if (nc < 0 && (!strcmp(w[i], "ncolor=on") || !strcmp(w[i], "ncolor=off"))) nc = !strcmp(w[i], "ncolor=on");
        else k = 0;
    }
    if (k < 1 || (on < 0 && nc < 0)) { out("# c2force %d bad\n", n); return; }
    spdir[nspdir].n = n; spdir[nspdir].on = on; spdir[nspdir].nc = nc; spdir[nspdir++].func = fnkeep(fn);
    out("# c2force %d directive speed %s%s%s\n", n, fn, on < 0 ? "" : on ? " on" : " off",
        nc < 0 ? "" : nc ? " ncolor=on" : " ncolor=off");
}
static int spis(int q, const char *fn) { return !strcmp(spdir[q].func, fn) || (fn[0] == '_' && !strcmp(spdir[q].func, fn + 1)); }
static void force_speed(Regs *r, DWORD *stk) {
    char fn[FNMAX]; int q; DWORD tls = tlsblock(), *p = (DWORD *)(tls + spflag), sym = rd(*flocp(&sploc, r, stk));
    if (!nspdir || !tls || !sym || !rstr(rd(sym + CFNAME), fn, sizeof fn)) return;
    for (q = 0; q < nspdir; q++)
        if (spdir[q].on >= 0 && spis(q, fn)) {
            out("# c2force %d %s %s speed %s%s\n", spdir[q].n, (*p != 0) == spdir[q].on ? "same" : "applied", fn,
                spdir[q].on ? "on" : "off", spdir[q].nc < 0 ? "" : " (ncolor= waits for NColor)");
            *p = spdir[q].on;
        }
}
static void force_speednc(int pt) {
    char fn[FNMAX]; int q, k; DWORD tls = tlsblock(), *p = (DWORD *)(tls + spflag);
    if (!nspdir || !tls) return;
    if (pt == 2) {
        for (k = 0; k < 16; k++) if (spnc[k].tls == tls) {
            out("# c2force %d %s %s ncolor=%s: speed is %lu again after NColor\n", spdir[spnc[k].q].n,
                (spnc[k].was != 0) == spdir[spnc[k].q].nc ? "same" : "applied", spdir[spnc[k].q].func,
                spdir[spnc[k].q].nc ? "on" : "off", (unsigned long)spnc[k].was);
            *p = spnc[k].was; spnc[k].tls = 0;
        }
        return;
    }
    if (!fcurname(fn, sizeof fn)) return;
    for (q = 0; q < nspdir; q++)
        if (spdir[q].nc >= 0 && spis(q, fn)) {
            for (k = 0; k < 16 && spnc[k].tls && spnc[k].tls != tls; k++) ;
            if (k == 16) { out("# c2force %d refused %s ncolor= (too many compiling threads)\n", spdir[q].n, fn); return; }
            if (spnc[k].tls != tls) spnc[k].was = *p;    /* (two lines for one function: the last one counts) */
            spnc[k].tls = tls; spnc[k].q = q;
            out("# c2force %d %s %s ncolor=%s: speed %lu -> %d in NColor\n", spdir[q].n,
                (*p != 0) == spdir[q].nc ? "same" : "applied", fn, spdir[q].nc ? "on" : "off", (unsigned long)*p, spdir[q].nc);
            *p = spdir[q].nc;
        }
}

/* c2force profile counts (cl 17.00.61030, both compilers; docs/c2/c2force.md "Profile counts"): `counts FUNC KEY ...`
 * compiles FUNC as /LTCG:PGO would with a profile that says so, in a compile with no profile; `countslog FUNC|*` lists
 * the function's counters, branch records and value tables (in a real /LTCG:PGO link, the profile's values).
 * c2 reads a profile in PogoDecorateFG at the start of dop2_InitialOptsAndSetup: PogoAnnotateTuples gives every
 * conditional branch, switch, call and entry a PROBEINFO (tuple +0x28) with counter numbers, the database's counts fill
 * an int64 array (the context's +0x1c, -1 = unknown) and its branch records a hash table (context +0x18), value probes
 * get histogram tables, and every flow-graph build after that (PogoFgAnnotateFlowGraph) turns the counters into block
 * counts (BLOCK +0x190) and arc counts (ARC +0x18) by propagation.
 * Points: 5, ReadFunction before the reader: the profile flag (TLS) and PogoMasterFlag 2 from read time, so the
 * reader's shapes are a profiled read's (switch value probes); 6, dop2_InitialOptsAndSetup's entry: master 0 so c2's
 * own PogoDecorateFG (no database) is skipped; 1, after that test: PogoDecorateFG by hand with our values (the counters,
 * record words, a branch record per branch, the value tables, ExpandValueProbes, RemoveIllegalTuples, annotation left
 * to PogoLoopRecogDone when the function has loops to find, a database header when there is none); 8,
 * PogoFgAnnotateFlowGraph's entry: `fill` (cnfill); 7, PogoExpandValueProbes' entry and 3, the end of a real
 * PogoDecorateFG (a real profiled link): `countslog` lists the real profile, `counts` changes it; 4, dop2_FinalFlowOpts:
 * whether the profile is still on (c2 drops it when the counts do not add up: TLS inconsistency word); 2, EmitFunction
 * after the encoding: master, database pointer and profile flag put back.
 * KEY: entry=N (counter 0), total=N (the database's total, the scale of "hot"; default entry * 1000), @ID=N (a counter),
 * status@ID=S, L<line>[#k]=T/F (the k-th conditional branch on that line, '-' for unknown), bi@ID.SUB=TYPE:STATUS[:EXTRA]
 * (a branch record), v@VID=VAL:CNT,... and vflags@VID=F (a value histogram), fill. On an inlined helper's line cK in
 * front of entry=, @ID=, status@, L or bi@ (c2@5=0) gives the key to the helper's K-th inlined copy only.
 * The cfg: fcounts <hook id> <point> <FUNC loc>; fcountscfg <8 c2 functions> <4 globals> <11 TLS words> <machine>
 * <the TLS words PogoFunctionInit zeroes ...> (tools/c2builds/17.00.61030-*.json force.counts). */
#define MAXCNDIR 256
#define MAXCV2 16384
static __int64 cnv[MAXCV2]; static int ncnv;      /* the v@ keys' value:count pairs */
typedef struct { int kind, id, line, nth, ha, hb, used, copy; __int64 a, b; } CKey;   /* kind 0 entry, 1 @ID, 2 status@ID, 3 L, 4 total,
                                                                          * 5 v@VID (pairs cnv[line..], nth of them), 6 vflags@VID,
                                                                          * 7 bi@, 8 switch@L (pairs cnv[id..], a of
                                                                          * them; b the default's count); copy: a helper's K-th
                                                                          * inlined copy only (cK), 0 all */
typedef struct { int n, log, fill, inl, sw, map; const char *func; int nk, cap; CKey *k;
                 int copies; const char *most; } CNDir;   /* the most inlined copies a function has, and which function */
static CNDir cndir[MAXCNDIR]; static int ncndir, cnpoint[MAXHOOK];
static FLoc cnloc[MAXHOOK];
typedef DWORD (__fastcall *Fc4b)(DWORD a, DWORD b, DWORD c, DWORD d);
static DWORD cnmach = 0x14c;
static DWORD cnfn[8], cnglob[4], cntls[11], cnzero[40]; static int ncnzero;
static int cnnoent;                                /* point 4: point 1 refused the line */
static DWORD cnrecw, CNNODEFL = 0x104, CNSWDEF = 0x38, CNSWCASE = 0x3c, CNPROBEOP = 0x10;   /* `fcountsx`: the TLS word of
                                  * the current PGD function record (PogoLocateFunction's), a call-graph node's flags,
                                  * the switch tuple's default label and case list, the probe opcode (x64 code: 0xfc,
                                  * 0x3c, 0x40, 0x103) */
static BYTE cnrec[0x80];          /* a record for a replay with no database: no flags (PogoQueryMDSProbes reads +0x14) */
static DWORD cnrecold; static int cnrecset;
#define MAXCNNODE 64
static DWORD cnnode[MAXCNNODE]; static int ncnnode;   /* inlinees' call-graph nodes given 0x2000 for one PogoCreateCallSite */
static int cninl;                 /* inlined copies given a profile context of their own in this function */
static int cnfilled;              /* the function's own `fill` done */
static int cnicset, cnicsw, cnicn; /* what the inlined copies' fills gave: counters, switches, copies */
enum { CT_FLAG, CT_CTX, CT_ICTX, CT_ANNOT, CT_DECOR, CT_INCONS, CT_DEAD, CT_VALUES, CT_SPEED, CT_TOL, CT_LOOPS };
static char cnlive[FNMAX], cnread[FNMAX], cnfillfn[FNMAX];        /* the function whose replayed profile is on (PogoMasterFlag set for it) */
static DWORD cnmaster, cndb;      /* PogoMasterFlag and the database pointer before point 1 set them */
static BYTE cnhdr[0x100];         /* a database header for a compile with none: +0xc machine, +0x48 total */
static __int64 *cnarr, cntotal; static DWORD *cnfl; static int cnarrn;
static int cnnum(char **p, __int64 *v, int *have) {   /* a count, or '-' (unknown) */
    __int64 x = 0; int any = 0;
    if (**p == '-') { (*p)++; *have = 0; return 1; }
    while (**p >= '0' && **p <= '9') { x = x * 10 + (**p - '0'); (*p)++; any = 1; }
    *v = x; *have = any; return any;
}
static void cnload(char *line, int n) {           /* counts FUNC KEY=VALUE ... | countslog FUNC | countsmap FUNC */
    char kw[16], fn[FNMAX], *p, *w; CNDir *d = &cndir[ncndir]; int na, off = 0;
    na = sscanf(line, "%15s %" FNS "s %n", kw, fn, &off);
    if (ncndir >= MAXCNDIR) { out("# c2force %d bad (too many counts lines: at most %d)\n", n, MAXCNDIR); return; }
    if (na < 2) { out("# c2force %d bad\n", n); return; }
    memset(d, 0, sizeof *d);
    d->n = n; d->map = !strcmp(kw, "countsmap"); d->log = d->map || !strcmp(kw, "countslog"); d->func = fnkeep(fn);
    for (p = line + off; *p && *p != '#' && !d->log;) {
        CKey *k;
        while (*p == ' ' || *p == '\t') p++;
        if (!*p || *p == '\r' || *p == '\n' || *p == '#') break;
        if (d->nk == d->cap) {
            int c = d->cap ? 2 * d->cap : 64;
            k = (CKey *)HeapAlloc(GetProcessHeap(), 0, c * sizeof *k);
            if (!k) { out("# c2force %d bad (no memory for %d keys)\n", n, c); return; }
            if (d->k) memcpy(k, d->k, d->nk * sizeof *k);   /* (the old one is left: a few KB, once per long line) */
            d->k = k; d->cap = c;
        }
        k = &d->k[d->nk];
        memset(k, 0, sizeof *k);
        w = p;
        if (*p == 'c' && p[1] >= '1' && p[1] <= '9') {   /* one inlined copy only: c<K>, then the key */
            k->copy = (int)strtol(p + 1, &p, 10);
            if (strncmp(p, "entry=", 6) && *p != '@' && strncmp(p, "status@", 7) && *p != 'L' && *p != 'l' && strncmp(p, "bi@", 3)) goto bad;
        }
        if (!strncmp(p, "fill", 4) && (!p[4] || p[4] == ' ' || p[4] == '\t' || p[4] == '\r' || p[4] == '\n')) {
            d->fill = 1; p += 4; continue;
        }
        if (!strncmp(p, "entry=", 6)) { k->kind = 0; p += 6; }
        else if (!strncmp(p, "total=", 6)) { k->kind = 4; p += 6; }
        else if (*p == '@') { k->kind = 1; p++; k->id = (int)strtol(p, &p, 10); if (*p++ != '=') goto bad; }
        else if (!strncmp(p, "status@", 7)) { p += 7; k->kind = 2; k->id = (int)strtol(p, &p, 10); if (*p++ != '=') goto bad; }
        else if (!strncmp(p, "bi@", 3)) {          /* a branch record: bi@ID.SUB=TYPE:STATUS:EXTRA */
            p += 3; k->kind = 7; k->id = (int)strtol(p, &p, 10); if (*p++ != '.') goto bad;
            k->nth = (int)strtol(p, &p, 10); if (*p++ != '=') goto bad;
            k->line = (int)strtol(p, &p, 10); if (*p++ != ':') goto bad;
            k->a = _strtoi64(p, &p, 10); k->ha = 1;
            if (*p == ':') { p++; k->b = _strtoi64(p, &p, 10); k->hb = 1; }
            if (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') goto bad;
            d->nk++;
            continue;
        }
        else if (!strncmp(p, "vflags@", 7)) { p += 7; k->kind = 6; k->id = (int)strtol(p, &p, 10); if (*p++ != '=') goto bad; }
        else if (!strncmp(p, "switch@L", 8) || !strncmp(p, "switch@l", 8)) {   /* a switch's executions per case value:
                                              * switch@L<line>[#k]=VALUE:COUNT,...[,default:COUNT] (cnfill) */
            p += 8; k->kind = 8; k->line = (int)strtol(p, &p, 10); k->nth = 1;
            if (*p == '#') { p++; k->nth = (int)strtol(p, &p, 10); }
            if (*p++ != '=') goto bad;
            k->id = ncnv; k->a = 0;
            while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
                if (!strncmp(p, "default:", 8)) { p += 8; k->b = _strtoi64(p, &p, 10); k->hb = 1; }
                else {
                    if (ncnv + 2 > MAXCV2) goto bad;
                    cnv[ncnv++] = _strtoi64(p, &p, 10); if (*p++ != ':') goto bad;
                    cnv[ncnv++] = _strtoi64(p, &p, 10); k->a++;
                }
                if (*p == ',') p++;
                else if (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') goto bad;
            }
            d->nk++; d->sw = 1;
            continue;
        }
        else if (!strncmp(p, "v@", 2)) {           /* a value probe's histogram: v@VID=VALUE:COUNT,VALUE:COUNT,... */
            p += 2; k->kind = 5; k->id = (int)strtol(p, &p, 10); if (*p++ != '=') goto bad;
            k->line = ncnv; k->nth = 0;
            while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
                if (ncnv + 2 > MAXCV2) goto bad;
                cnv[ncnv++] = _strtoi64(p, &p, 10); if (*p++ != ':') goto bad;
                cnv[ncnv++] = _strtoi64(p, &p, 10); k->nth++;
                if (*p == ',') p++;
            }
            d->nk++;
            continue;
        }
        else if (*p == 'L' || *p == 'l') {
            k->kind = 3; p++; k->line = (int)strtol(p, &p, 10); k->nth = 1;
            if (*p == '#') { p++; k->nth = (int)strtol(p, &p, 10); }
            if (*p++ != '=') goto bad;
        } else goto bad;
        if (!cnnum(&p, &k->a, &k->ha)) goto bad;
        if (k->kind == 3) { if (*p++ != '/' || !cnnum(&p, &k->b, &k->hb)) goto bad; }
        else if (!k->ha) goto bad;
        if (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') goto bad;
        d->nk++;
        continue;
    bad:
        strtok(w, " \t\r\n");
        out("# c2force %d bad (key %s: entry=N, total=N, @ID=N, status@ID=S, L<line>[#k]=TAKEN/NOTTAKEN, '-' unknown, "
            "v@VID=VALUE:COUNT,..., vflags@VID=F, switch@L<line>[#k]=VALUE:COUNT,...,default:COUNT; cK before entry, @, "
            "status@, L or bi@: a helper's K-th inlined copy only)\n", n, w);
        return;
    }
    ncndir++;
    out("# c2force %d directive %s %s %d key(s)\n", n, kw, fn, d->nk);
}
static int cnmine(CNDir *d, const char *fn) {   /* `countslog *`: every function */
    return (d->log && !strcmp(d->func, "*")) || !strcmp(d->func, fn) || (fn[0] == '_' && !strcmp(d->func, fn + 1));
}
#define CPI 0x28                  /* a tuple's PROBEINFO (17.00 x86) */
typedef DWORD (__fastcall *Fc6)(DWORD a, DWORD b, DWORD c, DWORD d, DWORD e, DWORD f);
static DWORD cnbranch(DWORD t) {  /* a conditional branch's PROBEINFO (type 0x13), 0 if t is not one */
    DWORD pi;
    if (rb(t + LKIND) != 0x11 || !(pi = rd(t + CPI))) return 0;
    return rd(pi + 4) == 0x13 ? pi : 0;
}
static int cnline(DWORD t) {      /* the line of the first instruction at or after t */
    int k;
    for (k = 0; t && k < 64; t = rd(t + LNEXT), k++) if (rb(t + LFLG) & 1) return rd(t + LLINE) & 0xffff;
    return -1;
}
static void cnlist(const char *fn, DWORD f, DWORD tls, int vals) {   /* countslog: every probed tuple and its counters */
    DWORD fg = rd(f + 8), t = rd(rd(fg) + 0x1c), last = rd(rd(fg + 4) + 0x20), ctx = rd(tls + cntls[CT_CTX]), pi, arr, fl;
    int nid = (int)(rd(ctx + 0x24) & 0xffff), line, k, i;
    arr = rd(ctx + 0x1c); fl = rd(ctx + 0x20);
    out("# c2force counts %s: %d counters, speed %d\n", fn, nid, (int)rd(tls + cntls[CT_SPEED]));
    for (; t && t != last; t = rd(t + LNEXT)) {
        if (!(rb(t + LFLG) & 1) || !(pi = rd(t + CPI))) continue;
        line = rd(t + LLINE) & 0xffff;
        if (rd(pi + 4) == 0x13 && rb(t + LKIND) == 0x11) {
            DWORD lab = lytarget(t), bi; int nth = 0, st = -1; DWORD u;
            for (u = rd(rd(fg) + 0x1c); u && u != t; u = rd(u + LNEXT)) if (cnbranch(u) && (int)(rd(u + LLINE) & 0xffff) == line) nth++;
            k = (int)rd(pi + 8) + 2 * rb(pi + 0x14);
            bi = ((Fc2)(cnfn[4] + delta))(pi, 0);
            if (bi) st = (int)rd(bi + 0xc);
            out("# c2force counter %s branch L%d#%d @%d,@%d status %d taken->L%d falls->L%d", fn, line, nth + 1, k, k + 1, st,
                lab ? cnline(lab) : -1, cnline(rd(t + LNEXT)));
            if (vals && arr) for (i = 0; i < 2 && k + i < nid; i++) {
                __int64 v = *(__int64 *)(arr + 8 * (k + i));
                if (v == -1) out("%s-", i ? "/" : " "); else out("%s%I64d", i ? "/" : " ", v);
            }
            if (vals && fl) out(" flags %x,%x", rd(fl + 4 * k), rd(fl + 4 * k + 4));
            out(" cc %x lab %x\n", rb(t + LBRCC), lab);   /* the condition and target label (countsjump's) */
        } else if (rd(pi + 4) == 0x15) {
            continue;                                /* a value table: listed by cnvlist, before the expansion */
        } else {
            k = (int)rd(pi + 8);
            out("# c2force counter %s probe type %x op %x kind %x L%d @%d", fn, rd(pi + 4), rd(t + LOP), rb(t + LKIND), line, k);
            if (vals && arr && k >= 0 && k < nid) {
                for (i = 0; i < 4 && k + i < nid; i++) {
                    __int64 v = *(__int64 *)(arr + 8 * (k + i));
                    if (v == -1) out(" -"); else out(" %I64d", v);
                    if (fl) out(":%x", rd(fl + 4 * (k + i)));
                }
            }
            out("\n");
        }
    }
    if (vals && ctx && rd(ctx + 0x18)) {              /* the branch records (PogoReadPBI's): bi@ID.SUB=TYPE:STATUS:EXTRA */
        DWORD nb = rd(ctx + 0x34) & 0xffff, b; int any = 0;
        for (i = 0; i < (int)nb && i < 4096; i++)
            for (b = rd(rd(ctx + 0x18) + 4 * i); b; b = rd(b)) {
                if (!any++) out("# c2force branchinfo %s", fn);
                out(" bi@%d.%d=%d:%d:%d", rd(b + 4) & 0xffff, rb(b + 0x10), (int)rd(b + 8), (int)rd(b + 0xc), (int)rd(b + 0x14));
            }
        if (any) out("\n");
    }
    if (vals && arr && nid > 0) {                     /* every known counter, those of no tuple too (a probe the
                                                       * instrumented build made later: a rotated loop's guard) */
        out("# c2force countsall %s", fn);
        for (i = 0; i < nid; i++) if (*(__int64 *)(arr + 8 * i) != -1) out(" @%d=%I64d", i, *(__int64 *)(arr + 8 * i));
        out("\n");
        if (fl) {                                     /* each counter's record word (PogoIsCallProbe: bit 29) */
            out("# c2force countflags %s", fn);
            for (i = 0; i < nid; i++) if (rd(fl + 4 * i)) out(" @%d:%x", i, rd(fl + 4 * i));
            out("\n");
        }
    }
    if (vals && arr && nid > 0) out("# c2force counts %s entry %I64d\n", fn, *(__int64 *)arr);
    if (vals && rd(cnglob[2] + delta)) {             /* the database's header: +0x48, the hot-count scale */
        DWORD db = rd(cnglob[2] + delta);
        out("# c2force counts %s database total %I64d flags %x\n", fn, *(__int64 *)(db + 0x48), rd(db + 0x10));
    }
}
static int cnapply(CNDir *d, const char *fn, DWORD f, DWORD tls, __int64 *arr, int nid, int defer, int copy) {   /* the keys into arr;
                                * defer: an L key no branch of the function has is left for `fill` (an inlined helper's line);
                                * copy 0: the keys with no cK, K: those of the K-th inlined copy */
    DWORD fg = rd(f + 8), t, last = rd(rd(fg + 4) + 0x20), ctx = rd(tls + cntls[CT_CTX]), pi;
    int q, set = 0;
    for (q = 0; q < d->nk; q++) {
        CKey *k = &d->k[q]; int nth = 0, done = 0;
        if (k->copy != copy) continue;
        if (copy) k->used = 1;                      /* (the copy exists; an L key's own test sets it again) */
        switch (k->kind) {
        case 0: arr[0] = k->a; set++; done = 1; break;
        case 4: cntotal = k->a; done = 1; break;
        case 5: case 6: continue;                   /* cnvalues */
        case 8: continue;                           /* cnfill */
        case 7: {                                   /* a branch record: c2's own if there is one, else a new one */
            DWORD b = ctx ? ((Fc4b)(cnfn[7] + delta))(ctx, (DWORD)k->id, (DWORD)k->nth, (DWORD)k->line) : 0;
            if (b) { *(DWORD *)(b + 0xc) = (DWORD)k->a; *(DWORD *)(b + 0x14) = (DWORD)k->b; }
            else if (ctx) ((Fc6)(cnfn[1] + delta))(ctx, (DWORD)k->id, (DWORD)k->nth, (DWORD)k->line, (DWORD)k->a, (DWORD)k->b);
            set++; continue;
        }
        case 1:
            if (k->id < 0 || k->id >= nid) { out("# c2force %d refused %s counts @%d: no such counter (%d)\n", d->n, fn, k->id, nid); continue; }
            arr[k->id] = k->a; set++; done = 1; break;
        case 2:
            for (t = rd(rd(fg) + 0x1c); t && t != last && !done; t = rd(t + LNEXT))
                if ((pi = cnbranch(t)) && (int)rd(pi + 8) == k->id) {
                    DWORD bi = ((Fc2)(cnfn[4] + delta))(pi, 0);
                    if (bi) { *(DWORD *)(bi + 0xc) = (DWORD)k->a; done = 1; }
                }
            if (!done) { out("# c2force %d refused %s counts status@%d: no branch with that counter\n", d->n, fn, k->id); continue; }
            break;
        case 3:
            for (t = rd(rd(fg) + 0x1c); t && t != last && !done; t = rd(t + LNEXT))
                if ((pi = cnbranch(t)) && (int)(rd(t + LLINE) & 0xffff) == k->line && ++nth == k->nth) {
                    int id = (int)rd(pi + 8) + 2 * rb(pi + 0x14);
                    if (id + 1 < nid) {
                        if (k->ha) arr[id] = k->a;
                        if (k->hb) arr[id + 1] = k->b;
                        set += k->ha + k->hb; done = 1; k->used = 1;
                    }
                }
            if (!done && defer) { k->used = 0; continue; }   /* cnfill: an inlined helper's branch on that line */
            if (!done) { out("# c2force %d refused %s counts L%d#%d: no conditional branch there\n", d->n, fn, k->line, k->nth); continue; }
            break;
        }
    }
    (void)ctx;
    return set;
}
/* The value probes' tables, as PogoValReadValueCounts makes them before it reads the database: each probe on the
 * values list (TLS) gets PogoAnnotateValueOpFromPool's table (one slot, two for a binary operator), left empty (no
 * value seen), so the switches and indirect calls keep their shape (nothing is promoted or peeled). */
typedef DWORD (__fastcall *Fc5v)(DWORD a, DWORD b, DWORD c, DWORD d, DWORD e);
static DWORD cnvtuple(DWORD v, DWORD *n) {         /* a value-list entry's tuple and its number of slots */
    DWORD t;
    if (rd(v + 0x28)) { *n = 1; return rd(rd(v + 4) + 4); }  /* a switch: its tuple behind the case list */
    t = rd(v + 4); *n = t && ((Fc2)(cnfn[6] + delta))(rd(t + 8), 0) & 0xff ? 2 : 1;
    return t;
}
static void cnvlist(const char *fn, DWORD tls) {   /* countslog: the value probes' histograms, before the expansion */
    DWORD v, t, a, n, k, pi; int i, line;
    for (v = rd(tls + cntls[CT_VALUES]); v; v = rd(v)) {
        if (!(t = cnvtuple(v, &n)) || !(pi = rd(t + CPI))) continue;
        a = rb(t + LKIND) == 0xe ? rd(pi + 0x18) : pi;
        if (!a || !rd(a + 0x10)) continue;          /* no table (the value counts were not read) */
        line = rd(t + LLINE) & 0xffff;
        for (k = 0; k < n; k++) {
            DWORD nv = rd(a + 0x10) ? rd(rd(a + 0x10) + 4 * k) : 0;
            out("# c2force value %s %s L%d v@%d flags %x:", fn, rd(v + 0x28) ? "switch" : rb(t + LKIND) == 0xe ? "call" : "op",
                line, rd(a + 8) + k, rd(a + 0x20));
            for (i = 0; i < (int)nv && i < 256; i++)
                out(" %I64d:%I64d", ((__int64 *)rd(rd(a + 0x14) + 4 * k))[i], ((__int64 *)rd(rd(a + 0x18) + 4 * k))[i]);
            out("\n");
        }
    }
}
static void cnvalues(DWORD tls, CNDir *d) {
    DWORD v, t, a, n, k; int q, j;
    for (v = rd(tls + cntls[CT_VALUES]); v; v = rd(v)) {
        if (!(t = cnvtuple(v, &n))) continue;
        if (rb(t + LKIND) == 0xe) { a = ((Fc5v)(cnfn[5] + delta))(0, n, 0, 0, 0); if (rd(t + CPI)) *(DWORD *)(rd(t + CPI) + 0x18) = a; }
        else a = ((Fc5v)(cnfn[5] + delta))(t, n, 0, 0, 0);
        if (!a) continue;
        *(DWORD *)(a + 8) = rd(v + 0xc);
        for (k = 0; k < n; k++) {
            if (rd(a + 0x10)) *(DWORD *)(rd(a + 0x10) + 4 * k) = 0;
            if (rd(a + 0x14)) *(DWORD *)(rd(a + 0x14) + 4 * k) = 0;
            if (rd(a + 0x18)) *(DWORD *)(rd(a + 0x18) + 4 * k) = 0;
            if (rd(a + 0x1c)) *(__int64 *)(rd(a + 0x1c) + 8 * k) = 0;
            for (q = 0; d && q < d->nk; q++) {        /* v@VID: the histogram PogoValReadValueCountsEx would read */
                CKey *y = &d->k[q]; __int64 *vv, *cc, sum = 0;
                if (y->id != (int)(rd(a + 8) + k)) continue;
                if (y->kind == 6) { *(DWORD *)(a + 0x20) = (DWORD)y->a; continue; }
                if (y->kind != 5 || !y->nth || !rd(a + 0x10) || !rd(a + 0x14) || !rd(a + 0x18) || !rd(a + 0x1c)) continue;
                vv = (__int64 *)HeapAlloc(GetProcessHeap(), 0, 16 * y->nth); cc = vv + y->nth;
                if (!vv) continue;
                for (j = 0; j < y->nth; j++) { vv[j] = cnv[y->line + 2 * j]; cc[j] = cnv[y->line + 2 * j + 1]; sum += cc[j]; }
                *(DWORD *)(rd(a + 0x10) + 4 * k) = y->nth;
                *(DWORD *)(rd(a + 0x14) + 4 * k) = (DWORD)vv;
                *(DWORD *)(rd(a + 0x18) + 4 * k) = (DWORD)cc;
                *(__int64 *)(rd(a + 0x1c) + 8 * k) = sum;
            }
        }
    }
}
/* `fill`: the counters no key gave, from the flow graph at its first annotation (PogoFgAnnotateFlowGraph). The entry
 * count is sent through the graph as whole executions: a conditional branch splits what reaches its block by its two
 * keyed values taken as weights (1:1 without a key), with the remainder carried to the block's next visit so the split
 * stays exact and a loop ends; a switch splits by the case counts c2 made from its value histogram (`v@`), evenly over
 * its cases and its default without one; any other block splits evenly. Every probed branch then gets both counters
 * from its arcs and every switch its record, so each block's count is the sum of what enters it and of what leaves it,
 * as c2 checks (PogoFgCheckCountsAux).
 * BLOCK +0 next, +0xc successor arcs, +0x1c / +0x20 the first / end tuple; ARC +0 next successor, +0xc destination; a
 * block's branch: the tuple at [[BLOCK+0x20]+0x18] (as PogoAnnotateBranches finds it); the fall-through arc goes to the
 * next block (FgTakenNotTaken).
 * Where the counts live (PogoFgGatherCounts; the switch and range-check offsets were found by the MSVC-2012-Decomp
 * project, docs/c2/c2force.md "Switches"): a probe's PROBEINFO +0 is its context (the function's, or an inlined
 * copy's: PogoCreateCallSite), whose +0x1c is the int64 counter array. A switch's PROBEINFO (type 0x14): +0x1c points
 * at its total, +0x30 the default's count; the switch tuple's +0x38 the default label, +0x3c the case list (next +4,
 * label +0x18, its count's pointer +0x20). A branch c2 made itself (a switch's range check: PROBEINFO +0x16 bit 0x10,
 * counter 0) keeps its counts in its PROBEINFO, taken +0x20 and not taken +0x28.
 * An inlined helper (an inlined copy with a context of its own, points 9 to 11) gets every counter from the same flow:
 * its entry probe (types 0, 1, 4) the count of the block it is in, so the scale region c2 puts around the copy
 * (PogoFgScaleRegion) has nothing to scale. Without `fill` only the inlined copies are filled. */
#define CNMAXB 4096
#define CNMAXW 65536
#define CNMAXI 8192               /* inlined copies of one function (RdrGetTuples of c2.dll: about 1,150) */
static DWORD cnblk[CNMAXB]; static __int64 cnpend[CNMAXB], cntk[CNMAXB], cnnt[CNMAXB], cnsum[CNMAXB];
static double cncarry[CNMAXB], cnwt[CNMAXB], cnwn[CNMAXB];
static int cnswo[CNMAXB], cnswn[CNMAXB], cnwr[CNMAXB], ncnsw, cnswt[CNMAXW];   /* cnwr: a keyed switch or its range
                                                                      * check (written without `fill` too) */ static double cnsww[CNMAXW], cnswr[CNMAXW]; static __int64 cnswc[CNMAXW];
static DWORD cnctx0, cnfunc, cnictx[CNMAXI]; static int ncnictx, cnictxf[CNMAXI];   /* the function's own context and
                                                       * FUNC; the inlined copies' contexts, and whether filled */
static const char *cnictxn[CNMAXI]; static int cnictxk[CNMAXI];   /* a copy's helper, and which of that helper's copies
                                                       * it is (from 1, in PogoCreateCallSite's order) */
/* Loop tests (`fill`): an instrumented build probes a loop's head test twice, as if the loop were rotated (LgZtripTest1
 * step 9: PogoProbeZeroTripTest), so a real profile holds, for the head jcc's counter ID, @ID/@ID+1 = taken / not taken
 * on every later visit (the bottom test once rotated), @ID+2/@ID+3 = taken / not taken on the first visit of each entry
 * into the loop (the zero-trip guard), and its branch record (sub 0) has +0x14 (EXTRA) = 1. In a /LTCG:PGO compile
 * LgZtripTest1 rotates a loop only when that record (or a sub-1 one) says so; when it does not rotate one,
 * PogoFgCheckZeroTripTestsAndCalls (PogoLoopRecogDone) folds @ID+2/+3 back into @ID/+1. `fill` writes the same: a
 * block that a retreating arc enters (a loop header, by a depth-first walk of the first flow graph) has its arrivals
 * from outside the loop (cnpf) split apart from the later ones. */
static __int64 cnpf[CNMAXB], cnftk[CNMAXB], cnfnt[CNMAXB];
static double cnfcar[CNMAXB], cnfwt[CNMAXB], cnfwn[CNMAXB];
static int cnpre[CNMAXB], cnpost[CNMAXB], cnlh[CNMAXB], cnstk[CNMAXB], cnzt[CNMAXB], cnztn;
static DWORD cnarcp[CNMAXB];
static int cnbidx(DWORD b, int nb) { int i; for (i = 0; i < nb; i++) if (cnblk[i] == b) return i; return -1; }
static int cnback(int i, int j) {                  /* arc i -> j retreats (j is i's ancestor in the walk, or i itself) */
    return j >= 0 && cnpre[i] >= 0 && cnpre[j] >= 0 && cnpre[j] <= cnpre[i] && cnpost[i] <= cnpost[j];
}
static void cnpush(int i, int j, __int64 q) { if (j < 0 || !q) return; cnpend[j] += q; if (!cnback(i, j)) cnpf[j] += q; }
static void cnwalk(int nb) {                       /* pre/post numbers of a depth-first walk from the entry block */
    int sp = 0, c = 0, d = 0, i, j; DWORD a;
    for (i = 0; i < nb; i++) { cnpre[i] = cnpost[i] = -1; cnlh[i] = 0; }
    if (!nb) return;
    cnstk[0] = 0; cnarcp[0] = rd(cnblk[0] + 0xc); cnpre[0] = c++;
    while (sp >= 0) {
        i = cnstk[sp]; a = cnarcp[sp];
        if (!a) { cnpost[i] = d++; sp--; continue; }
        cnarcp[sp] = rd(a);
        j = cnbidx(rd(a + 0xc), nb);
        if (j >= 0 && cnpre[j] < 0 && sp + 1 < CNMAXB) { cnpre[j] = c++; sp++; cnstk[sp] = j; cnarcp[sp] = rd(cnblk[j] + 0xc); }
    }
    for (i = 0; i < nb; i++)
        for (a = rd(cnblk[i] + 0xc); a; a = rd(a)) if (cnback(i, (j = cnbidx(rd(a + 0xc), nb)))) cnlh[j] = 1;
}
static int cnkeybi(DWORD f, DWORD own, CNDir *d, int id) {   /* a bi@ID.0 key for this context: its EXTRA, else -1 */
    CNDir *dd = own == cnctx0 ? d : NULL; char hn[FNMAX]; int q, copy = 0, any = -1;
    if (own != cnctx0 && rstr(rd(rd(f) + CFNAME), hn, sizeof hn))   /* an inlined copy: its helper's own line */
        for (q = 0; q < ncndir; q++) if (!cndir[q].log && cnmine(&cndir[q], hn)) dd = &cndir[q];
    for (q = 0; own != cnctx0 && q < ncnictx; q++) if (cnictx[q] == own) copy = cnictxk[q];
    for (q = 0; dd && q < dd->nk; q++)
        if (dd->k[q].kind == 7 && dd->k[q].id == id && dd->k[q].nth == 0) {
            if (dd->k[q].copy && dd->k[q].copy == copy) return (int)dd->k[q].b;
            if (!dd->k[q].copy && any < 0) any = (int)dd->k[q].b;
        }
    return any;
}
static DWORD cnbr(DWORD b, DWORD *tk, DWORD *nt, DWORD *tp) {  /* a block's probed two-way branch: PROBEINFO, arcs, tuple */
    DWORD a0 = rd(b + 0xc), a1 = a0 ? rd(a0) : 0, l = rd(b + 0x20), t = l ? rd(l + 0x18) : 0;
    if (!a1 || rd(a1) || !t) return 0;
    if (rd(a0 + 0xc) == rd(b)) { *tk = a1; *nt = a0; } else { *tk = a0; *nt = a1; }
    if (tp) *tp = t;
    return cnbranch(t);
}
static DWORD cnswitch(DWORD b, DWORD *tup) {    /* a block's profiled switch: its PROBEINFO (type 0x14) and switch tuple */
    DWORD l = rd(b + 0x20), t = l ? rd(l + 0x18) : 0, pi = t ? rd(t + CPI) : 0;
    if (!pi || rd(pi + 4) != 0x14 || rd(pi + 0x20) == 4 || !rd(pi + 0x1c)) return 0;
    if (rd(t + LOP) == CNPROBEOP) t = rd(pi + 0x28);       /* a probe tuple: the switch it stands for */
    if (!t) return 0;
    *tup = t; return pi;
}
static __int64 *cnarrof(DWORD pi, int *nid) {   /* a probe's counters: its context's array */
    DWORD c = rd(pi), a = c ? rd(c + 0x1c) : 0;
    if (!a) return NULL;
    *nid = (int)(rd(c + 0x24) & 0xffff);
    return (__int64 *)a;
}
static int cnkeyw(CNDir *d, DWORD t, double *wt, double *wn) {   /* an L key on an inlined helper's line: its weights */
    int q, line = (int)(rd(t + LLINE) & 0xffff);
    for (q = 0; d && q < d->nk; q++) {
        CKey *k = &d->k[q];
        if (k->kind == 3 && !k->copy && k->used != 1 && k->line == line && k->ha && k->hb && k->a + k->b > 0) {
            k->used = 2; *wt = (double)k->a; *wn = (double)k->b; return 1;
        }
    }
    return 0;
}
static int cnfill(DWORD f, DWORD own, CNDir *d, int *nsw) {   /* f's flow graph; own: the context whose counters are
                                                             * written (the function's, or an inlined copy's) */
    DWORD fg = rd(f + 8), b, a, pi, tk, nt, t, c, dl, cx; int nb = 0, i, j, k, set = 0, any, nid; long steps = 0;
    __int64 *arr = own ? (__int64 *)rd(own + 0x1c) : NULL, *ar;
    for (b = rd(fg); b && nb < CNMAXB; b = rd(b)) cnblk[nb++] = b;
    *nsw = 0;
    if (!nb || !arr || arr[0] < 0) return 0;
    ncnsw = 0;
    cnwalk(nb);                                        /* the loop headers (cnlh) and retreating arcs */
    for (i = 0; i < nb; i++) {                         /* the weights, before anything is written */
        cnpend[i] = cntk[i] = cnnt[i] = cnsum[i] = 0; cncarry[i] = 0; cnwt[i] = cnwn[i] = 1; cnswo[i] = -1; cnswn[i] = 0; cnwr[i] = 0;
        cnpf[i] = cnftk[i] = cnfnt[i] = 0; cnfcar[i] = 0; cnzt[i] = 0;
        if ((pi = cnbr(cnblk[i], &tk, &nt, &t))) {
            __int64 x = -1, y = -1; int id = (int)rd(pi + 8) + 2 * rb(pi + 0x14);
            ar = cnarrof(pi, &nid);
            if (rb(pi + 0x16) & 0x10) { x = *(__int64 *)(pi + 0x20); y = *(__int64 *)(pi + 0x28); }   /* a range check */
            else if (ar && id + 1 < nid) { x = ar[id]; y = ar[id + 1]; }
            if (x >= 0 && y >= 0 && x + y > 0) { cnwt[i] = (double)x; cnwn[i] = (double)y; }
            else if (own != cnctx0) cnkeyw(d, t, &cnwt[i], &cnwn[i]);   /* the function's L key on a helper's line */
            cnfwt[i] = cnwt[i]; cnfwn[i] = cnwn[i];
            if (cnlh[i] && !(rb(pi + 0x16) & 0x10) && !rb(pi + 0x14) && ar && id + 3 < nid && rd(pi) == own
                && (own != cnctx0 || (d && d->fill)) && cnkeybi(f, own, d, id) != 0) {
                cnzt[i] = 1;                            /* a loop test: its first visits apart (@ID+2/+3 keys: their
                                                         * weights; else the test's own) */
                if (ar[id + 2] >= 0 && ar[id + 3] >= 0 && ar[id + 2] + ar[id + 3] > 0) { cnfwt[i] = (double)ar[id + 2]; cnfwn[i] = (double)ar[id + 3]; }
            }
        } else if ((pi = cnswitch(cnblk[i], &t))) {
            int nc = 1, bad = 0; double sum = 0;
            for (c = rd(t + CNSWCASE); c && nc < 100000; c = rd(c + 4)) nc++;
            if (ncnsw + nc > CNMAXW) continue;          /* no room: split evenly over the arcs, the record untouched */
            dl = rd(t + CNSWDEF);
            cnsww[ncnsw] = dl ? (double)*(__int64 *)(pi + 0x30) : 0;
            cnswt[ncnsw] = dl ? cnbidx(rd(rd(dl + 0x18) + 0x28), nb) : -1;
            for (k = 1, c = rd(t + CNSWCASE); k < nc; k++, c = rd(c + 4)) {
                cnsww[ncnsw + k] = rd(c + 0x20) ? (double)*(__int64 *)rd(c + 0x20) : -1;
                cnswt[ncnsw + k] = cnbidx(rd(rd(rd(c + 0x18) + 0x18) + 0x28), nb);
            }
            for (k = 0; k < nc; k++) {
                if (cnsww[ncnsw + k] < 0) bad = 1; else sum += cnsww[ncnsw + k];
                if (cnswt[ncnsw + k] < 0 && (k || dl)) bad = 2;
                cnswc[ncnsw + k] = 0; cnswr[ncnsw + k] = 0;
            }
            if (bad == 2) continue;                     /* a case outside the graph: split over the arcs */
            if (bad || sum <= 0)                        /* no histogram: every case and the default alike */
                for (k = 0; k < nc; k++) cnsww[ncnsw + k] = k || dl ? 1 : 0;
            if (own == cnctx0 && d && d->sw) {          /* switch@L<line>[#k]: the executions per case value */
                int line = (int)(rd(t + LLINE) & 0xffff), nth = 1, q, m, rc = -1; DWORD t2; double tot = 0;
                for (m = 0; m < i; m++) if (cnswitch(cnblk[m], &t2) && (int)(rd(t2 + LLINE) & 0xffff) == line) nth++;
                for (q = 0; q < d->nk; q++) {
                    CKey *y = &d->k[q];
                    if (y->kind != 8 || y->line != line || y->nth != nth) continue;
                    y->used = 1;
                    for (k = 1, c = rd(t + CNSWCASE); k < nc; k++, c = rd(c + 4)) {
                        int lo = (int)rd(c + 0x10), hi = (int)rd(c + 0x14), v;
                        cnsww[ncnsw + k] = 0;
                        for (v = 0; v < (int)y->a; v++)
                            if (cnv[y->id + 2 * v] >= lo && cnv[y->id + 2 * v] <= hi) cnsww[ncnsw + k] += (double)cnv[y->id + 2 * v + 1];
                        tot += cnsww[ncnsw + k];
                    }
                    for (m = 0; m < nb; m++) {           /* c2's range check before the table: the default's share */
                        DWORD pr, a2, b2;
                        if ((pr = cnbr(cnblk[m], &a2, &b2, NULL)) && (rb(pr + 0x16) & 0x10) && rd(b2 + 0xc) == cnblk[i]) rc = m;
                    }
                    if (rc >= 0) { cnwt[rc] = y->hb ? (double)y->b : 0; cnwn[rc] = tot; cnwr[rc] = 1; cnsww[ncnsw] = 0; }
                    else cnsww[ncnsw] = dl && y->hb ? (double)y->b : 0;
                    if (tot + cnsww[ncnsw] <= 0) for (k = 0; k < nc; k++) cnsww[ncnsw + k] = k || dl ? 1 : 0;
                    if (rc >= 0 && cnwt[rc] + cnwn[rc] <= 0) cnwt[rc] = cnwn[rc] = 1;
                    cnwr[i] = 1;
                    break;
                }
            }
            cnswo[i] = ncnsw; cnswn[i] = nc;
            ncnsw += nc;
        }
    }
    cnpend[0] = cnpf[0] = arr[0];
    do {
        any = 0;
        for (i = 0; i < nb && steps < 4000000; i++) {
            __int64 n = cnpend[i], nf = cnpf[i];
            if (!n) continue;
            any = 1; steps++; cnpend[i] = 0; cnpf[i] = 0; cnsum[i] += n;
            if (nf > n) nf = n;
            if ((pi = cnbr(cnblk[i], &tk, &nt, NULL))) {
                double x; __int64 q, qf = 0;
                if (cnzt[i]) {                          /* a loop test: the first visits (the guard) by their own
                                                         * weights and carry, the later ones (the bottom test) by the
                                                         * test's */
                    x = (double)nf * cnfwt[i] / (cnfwt[i] + cnfwn[i]) + cnfcar[i]; qf = (__int64)x;
                    if (qf > nf) qf = nf;
                    cnfcar[i] = x - (double)qf;
                    cnftk[i] += qf; cnfnt[i] += nf - qf;
                    n -= nf;
                }
                x = (double)n * cnwt[i] / (cnwt[i] + cnwn[i]) + cncarry[i]; q = (__int64)x;
                if (q > n) q = n;
                cncarry[i] = x - (double)q;
                if (cnzt[i]) { q += qf; n += nf; }
                cntk[i] += q; cnnt[i] += n - q;
                cnpush(i, cnbidx(rd(tk + 0xc), nb), q);
                cnpush(i, cnbidx(rd(nt + 0xc), nb), n - q);
            } else if (cnswo[i] >= 0) {                 /* a switch: whole executions by the weights, each case's
                                                         * fraction carried to the next visit (so a loop ends) */
                double *w = cnsww + cnswo[i], *cr = cnswr + cnswo[i], sum = 0, x; __int64 *cc = cnswc + cnswo[i], left = n, q;
                int nc = cnswn[i], *to = cnswt + cnswo[i], best;
                for (k = 0; k < nc; k++) sum += w[k];
                for (k = 0; k < nc; k++) {
                    x = (double)n * w[k] / sum + cr[k]; q = (__int64)x;
                    if (q > left) q = left;
                    cr[k] = x - (double)q; cc[k] += q; left -= q;
                    if (q && to[k] >= 0) cnpush(i, to[k], q);
                }
                while (left > 0) {                      /* what the floors left: the largest carries */
                    for (best = -1, k = 0; k < nc; k++) if (w[k] > 0 && (best < 0 || cr[k] > cr[best])) best = k;
                    if (best < 0) break;
                    cc[best]++; cr[best] -= 1; left--;
                    if (to[best] >= 0) cnpush(i, to[best], 1);
                }
            } else {
                int ns = 0, m = 0;
                for (a = rd(cnblk[i] + 0xc); a; a = rd(a)) ns++;
                for (a = rd(cnblk[i] + 0xc); a; a = rd(a), m++)
                    cnpush(i, cnbidx(rd(a + 0xc), nb), n / ns + (m < n % ns));
            }
        }
    } while (any && steps < 4000000);
    for (i = 0; i < nb; i++) {                         /* the counts: where c2 reads them */
        if ((pi = cnbr(cnblk[i], &tk, &nt, NULL))) {
            int id = (int)rd(pi + 8) + 2 * rb(pi + 0x14);
            if (rd(pi) != own && !(rb(pi + 0x16) & 0x10)) continue;   /* another (nested) copy's: filled with its own */
            if (own == cnctx0 && !(d && d->fill) && !cnwr[i]) continue;   /* no `fill`: a keyed switch's range check only */
            if (rb(pi + 0x16) & 0x10) {                 /* c2's own branch (a switch's range check): in its record */
                *(__int64 *)(pi + 0x20) = cntk[i]; *(__int64 *)(pi + 0x28) = cnnt[i]; set += 2; continue;
            }
            if (!(ar = cnarrof(pi, &nid)) || id + 1 >= nid) continue;
            if (cnzt[i]) {                              /* a loop test: as an instrumented build counts it, and its
                                                         * record's zero-trip mark (LgZtripTest1 then rotates the loop) */
                DWORD bi = ((Fc2)(cnfn[4] + delta))(pi, 0);
                ar[id] = cntk[i] - cnftk[i]; ar[id + 1] = cnnt[i] - cnfnt[i]; ar[id + 2] = cnftk[i]; ar[id + 3] = cnfnt[i];
                set += 4; cnztn++;
                if (bi) *(DWORD *)(bi + 0x14) = 1;
                continue;
            }
            ar[id] = cntk[i]; ar[id + 1] = cnnt[i]; set += 2;
        } else if (cnswo[i] >= 0 && (pi = cnswitch(cnblk[i], &t))) {
            __int64 *cc = cnswc + cnswo[i];
            if (rd(pi) != own || (own == cnctx0 && !(d && d->fill) && !cnwr[i])) continue;
            *(__int64 *)rd(pi + 0x1c) = cnsum[i];
            *(__int64 *)(pi + 0x30) = cc[0];
            for (k = 1, c = rd(t + CNSWCASE); c && k < cnswn[i]; k++, c = rd(c + 4)) if (rd(c + 0x20)) *(__int64 *)rd(c + 0x20) = cc[k];
            (*nsw)++;
        }
        for (t = rd(rd(cnblk[i] + 0x1c) + LNEXT), k = 0; t && t != rd(cnblk[i] + 0x20) && k < 100000; t = rd(t + LNEXT), k++) {
            DWORD ty;                                   /* an inlined copy's entry (and block) probes: the block's count */
            if (own == cnctx0 || !(rb(t + LFLG) & 1) || !(pi = rd(t + CPI)) || (cx = rd(pi)) != own) continue;
            ty = rd(pi + 4);
            if ((ty == 0 || ty == 1 || ty == 4) && (ar = cnarrof(pi, &nid)) && (int)rd(pi + 8) < nid) {
                ar[rd(pi + 8)] = cnsum[i]; set++;
            }
        }
    }
    if (own != cnctx0) {                               /* an inlined copy: its entry count (PogoCreateCallSite's +8,
                                                        * what PogoFgScaleRegion scales from) and record words */
        DWORD fl = rd(own + 0x20); int n = (int)(rd(own + 0x24) & 0xffff), m;
        if (arr[0] >= 0) *(__int64 *)(own + 8) = arr[0];
        if (fl) for (m = 0; m < n; m++) if (arr[m] != -1 && !rd(fl + 4 * m)) *(DWORD *)(fl + 4 * m) = m + 1;
    }
    return set;
}
static void cnfilllist(const char *fn, DWORD f) {   /* countslog: what `fill` gave the switches and range checks */
    DWORD fg = rd(f + 8), b, t, pi, c, tk, nt; int k, line, i, nid; __int64 *ar;
    if (cnctx0 && rd(cnctx0 + 0x1c)) out("# c2force counts %s filled: entry %I64d\n", fn, *(__int64 *)rd(cnctx0 + 0x1c));
    for (b = rd(fg), i = 0; b; b = rd(b), i++) {
        if (i < CNMAXB && cnblk[i] == b && cnzt[i] && (pi = cnbr(b, &tk, &nt, &t)) && (ar = cnarrof(pi, &nid))) {
            int id = (int)rd(pi + 8);                   /* a loop test: the guard's and the bottom test's counts */
            out("# c2force counts %s filled: loop test L%d @%d first %I64d/%I64d later %I64d/%I64d\n", fn,
                (int)(rd(t + LLINE) & 0xffff), id, ar[id + 2], ar[id + 3], ar[id], ar[id + 1]);
        } else if ((pi = cnbr(b, &tk, &nt, &t)) && (rb(pi + 0x16) & 0x10))
            out("# c2force counts %s filled: range check L%d %I64d/%I64d\n", fn, (int)(rd(t + LLINE) & 0xffff),
                *(__int64 *)(pi + 0x20), *(__int64 *)(pi + 0x28));
        else if ((pi = cnswitch(b, &t))) {
            line = (int)(rd(t + LLINE) & 0xffff);
            out("# c2force counts %s filled: switch L%d total %I64d default %I64d cases", fn, line, *(__int64 *)rd(pi + 0x1c),
                *(__int64 *)(pi + 0x30));
            for (c = rd(t + CNSWCASE), k = 0; c && k < 4096; c = rd(c + 4), k++) {
                out(" %d", (int)rd(c + 0x10));
                if (rd(c + 0x14) != rd(c + 0x10)) out("..%d", (int)rd(c + 0x14));
                out(":%I64d", rd(c + 0x20) ? *(__int64 *)rd(c + 0x20) : (__int64)-1);
            }
            out("\n");
        }
    }
}
static void cnowner(const char *fn, DWORD cx) {  /* whose counter a jump has: ` own FUNC ctx X`, an inlined copy's with cK */
    char hn[FNMAX]; DWORD g = cx ? rd(cx + 4) : 0; int i;
    for (i = 0; i < ncnictx; i++) if (cnictx[i] == cx) { out(" own %s ctx %x c%d", cnictxn[i], cx, cnictxk[i]); return; }
    if (cx && cx == cnctx0) strcpy(hn, fn);
    else if (!g || !rstr(rd(rd(g) + CFNAME), hn, sizeof hn)) return;
    out(" own %s ctx %x", hn, cx);
}
static void cnfinal(const char *fn) {   /* countslog at EmitFunction, encoded: the final code, so a counter can be
                                         * placed in it (tools/c2count.py counts). `countscode`: every instruction
                                         * tuple's length in emission order, `l<id>` a label, `p<op>` a pragma (a
                                         * section switch); `countsjump`: each jump, its instruction number (from 0), its
                                         * branch probe's counters (PROBEINFO type 0x13: @ID + 2 x sub) and condition
                                         * code (+LBRCC), its target label, whose counter it is */
    DWORD f = rd(CURFUNCTLS ? tlsblock() + CURFUNCTLS : CURFUNC + delta), fg, t, last, pi, lab; int n = 0, w = 0;
    if (!f || !(fg = rd(f + 8)) || !rd(fg) || !rd(fg + 4)) { out("# c2force countscode %s: no tuple list\n", fn); return; }
    last = rd(rd(fg + 4) + 0x20);
    out("# c2force countscode %s", fn);
    for (t = rd(rd(fg) + 0x1c); t && t != last && n < 100000; t = rd(t + LNEXT)) {
        if (++w % 64 == 0) out("\n# c2force countscode+ %s", fn);
        if (rb(t + LFLG) & 1) { out(" %d", rb(t + LLEN)); n++; }
        else if (rb(t + LKIND) == 0x1a) out(" l%x", t);
        else if (rb(t + LKIND) == 0x16) out(" p%x", rd(t + LOP));
    }
    out("\n");
    for (n = 0, t = rd(rd(fg) + 0x1c); t && t != last && n < 100000; t = rd(t + LNEXT)) {
        if (!(rb(t + LFLG) & 1)) continue;
        if (rb(t + LKIND) == 0x11) {
            pi = rd(t + CPI); lab = lytarget(t);
            out("# c2force countsjump %s i%d cc %x to %x", fn, n, rb(t + LBRCC), lab);
            if (pi && rd(pi + 4) == 0x13) {
                out(" @%d sub %d", (int)rd(pi + 8) + 2 * rb(pi + 0x14), rb(pi + 0x14));
                cnowner(fn, rd(pi));
            }
            out("\n");
        }
        n++;
    }
}
static void cnending(void) {   /* the end of a file: a cK key no function had that copy for (most functions have fewer copies
                                * of a helper than the one the key is for, so it is not refused function by function) */
    int q, i;
    for (q = 0; q < ncndir; q++)
        for (i = 0; i < cndir[q].nk; i++)
            if (cndir[q].k[i].copy && !cndir[q].k[i].used) {
                if (cndir[q].copies) out("# c2force %d refused %s counts c%d: at most %d inlined cop(ies) in a function (%s)\n",
                                         cndir[q].n, cndir[q].func, cndir[q].k[i].copy, cndir[q].copies, cndir[q].most);
                else out("# c2force %d refused %s counts c%d: no inlined copy of it in a function with a counts line\n",
                         cndir[q].n, cndir[q].func, cndir[q].k[i].copy);
                cndir[q].k[i].used = 3;
            }
}
static void force_counts(int h, Regs *r, DWORD *stk) {
    char fn[FNMAX]; int q, pt = cnpoint[h], log = 0, nid, i, set = 0; CNDir *d = NULL;
    DWORD tls = tlsblock(), f, ctx, fg, t, last, pi, *m = (DWORD *)(cnglob[0] + delta);
    if (flret[h] >= 0) fljt[h] = flcopy[h];          /* a skippable point (9, 11): the function runs unless said */
    if (!tls) return;
    if (pt == 5) {                                   /* no FUNC yet: the SYMBOL's name */
        DWORD sym = *flocp(&cnloc[h], r, stk);
        if (!sym || !rstr(rd(sym + CFNAME), fn, sizeof fn)) return;
    } else if (!fcurname(fn, sizeof fn)) return;
    if (pt == 2) {                                   /* EmitFunction, encoded: the master flag back */
        for (q = 0; q < ncndir; q++) if (cndir[q].log && cnmine(&cndir[q], fn)) { cnfinal(fn); break; }
        if (cnlive[0] && !strcmp(fn, cnlive)) {
            *m = cnmaster; *(DWORD *)(cnglob[2] + delta) = cndb; cnlive[0] = 0;
            *(DWORD *)(tls + cntls[CT_FLAG]) = 0;
            if (cnrecset && cnrecw) *(DWORD *)(tls + cnrecw) = cnrecold;
            cnrecset = 0;
            for (i = 0; i < ncnnode; i++) *(DWORD *)(cnnode[i] + CNNODEFL) &= ~0x2000u;
            ncnnode = 0; cnctx0 = 0; ncnictx = 0;
        }
        return;
    }
    if (pt == 9) {                                   /* PogoLocateFunction's entry: a replay with no database has no
                                                      * record for any function (the real one would load pgodb110.dll:
                                                      * C1350 and C1001) */
        if (cnlive[0] && !cndb && !strcmp(fn, cnlive)) { fljt[h] = flstub[h]; r->eax = 0; }
        else fljt[h] = flcopy[h];
        return;
    }
    if (pt == 10) {                                  /* PogoCreateCallSite, at its test of the inlinee's call-graph
                                                      * node (eax: bit 0x2000, the database has the function): an
                                                      * inlinee of a replayed function has a profile of its own */
        DWORD nd = r->eax;
        if (cnlive[0] && !cndb && !strcmp(fn, cnlive) && nd && !(rd(nd + CNNODEFL) & 0x2000) && ncnnode < MAXCNNODE) {
            *(DWORD *)(nd + CNNODEFL) |= 0x2000; cnnode[ncnnode++] = nd;
            if (cnrecw && !rd(tls + cnrecw) && !cnrecset) {   /* and, until point 11, a function record: the scaled-
                                                      * inlinee test (PogoIsScaledInlinee) reads its flags. Only there:
                                                      * PogoReadDoubleAlignWeight reads a record's +0x40 when there is one */
                memset(cnrec, 0, sizeof cnrec);
                cnrecold = 0; cnrecset = 1; *(DWORD *)(tls + cnrecw) = (DWORD)cnrec;
            }
        }
        return;
    }
    if (pt == 11) {                                  /* PogoReadSimpleProbes' entry, for an inlined copy's context
                                                      * (PogoCreateCallSite): its counters, unknown until `fill`, its
                                                      * branch records; -1, so PogoReadCounts reads nothing more */
        DWORD cx = rd(tls + cntls[CT_CTX]), g, u, lt, pb; __int64 *ca; DWORD *cw; int n, nc = 1; char hn[FNMAX]; const char *kn = " "; CNDir *d2 = NULL;
        fljt[h] = flcopy[h];
        if (!cnlive[0] || cndb || strcmp(fn, cnlive) || !cx || cx == tls + cntls[CT_ICTX]) return;
        for (i = 0; i < ncnnode; i++) *(DWORD *)(cnnode[i] + CNNODEFL) &= ~0x2000u;   /* the tests are passed */
        ncnnode = 0;
        if (cnrecset && cnrecw) *(DWORD *)(tls + cnrecw) = cnrecold;
        cnrecset = 0;
        n = (int)(rd(cx + 0x24) & 0xffff);
        ca = (__int64 *)HeapAlloc(GetProcessHeap(), 0, 12 * (n + 1));
        if (!ca) return;
        cw = (DWORD *)(ca + n + 1);
        for (i = 0; i <= n; i++) { ca[i] = -1; cw[i] = 0; }
        ca[0] = rd(cnctx0 + 0x1c) ? *(__int64 *)rd(cnctx0 + 0x1c) : 1;   /* the entry: the function's, unless the
                                                      * helper has a counts line of its own */
        cw[0] = 1;
        *(DWORD *)(cx + 0x1c) = (DWORD)ca; *(DWORD *)(cx + 0x20) = (DWORD)cw;
        *(WORD *)(cx + 0x30) = (WORD)n;
        if ((g = rd(cx + 4)) && (g = rd(g + 8))) {   /* each branch of the copy: status 0, as PogoReadPBI would */
            lt = rd(rd(g + 4) + 0x20);
            for (u = rd(rd(g) + 0x1c); u && u != lt; u = rd(u + LNEXT))
                if ((pb = cnbranch(u))) ((Fc6)(cnfn[1] + delta))(cx, rd(pb + 8) & 0xffff, rb(pb + 0x14), rd(pb + 0x10), 0, 0);
        }
        if ((g = rd(cx + 4)) && rstr(rd(rd(g) + CFNAME), hn, sizeof hn)) {   /* `counts HELPER ...`: its profile, as
                                                      * a real one would have it: the keys over its own counters */
            int sv, lg = 0;
            kn = fnkeep(hn);
            for (q = 0; q < ncnictx; q++) if (cnictxn[q] == kn) nc++;   /* the helper's nc-th copy in this function */
            for (q = 0; q < ncndir; q++) if (cnmine(&cndir[q], hn)) { if (cndir[q].log) lg = 1; else d2 = &cndir[q]; }
            if (d2 || lg) out("# c2force countscopy %s c%d ctx %x in %s\n", hn, nc, cx, fn);
            if (d2) {                               /* an L key no copy has is refused at the caller's point 4 */
                sv = cnapply(d2, hn, g, tls, ca, n, 1, 0);      /* every copy's keys, then this one's over them */
                sv += cnapply(d2, hn, g, tls, ca, n, 0, nc);
                if (nc > d2->copies) { d2->copies = nc; d2->most = fnkeep(fn); }
                if (!d2->inl++) out("# c2force %d applied %s counts: inlined into %s, %d value(s) set (each inlined copy)\n",
                                    d2->n, hn, fn, sv);
            }
            for (q = 0; q < ncndir; q++)            /* `countslog HELPER`: each inlined copy's counters */
                if (cndir[q].log && cnmine(&cndir[q], hn)) {
                    out("# c2force counts %s: an inlined copy in %s\n", hn, fn);
                    cnlist(hn, g, tls, 0);
                    out("# c2force countsset %s c%d", hn, nc);   /* what its helper's line gave this copy */
                    for (i = 0; i < n; i++) if (ca[i] != -1) out(" @%d=%I64d", i, ca[i]);
                    out("\n");
                    break;
                }
        }
        cnvalues(tls, d2);                           /* the copy's value probes (a division, an indirect call):
                                                      * their tables, as PogoReadCounts' PogoValReadValueCounts would
                                                      * make them; without them PogoExpandValueProbes, next in
                                                      * PogoCreateCallSite, reads a table that is not there (C1001) */
        if (ncnictx < CNMAXI) { cnictxf[ncnictx] = 0; cnictxn[ncnictx] = kn; cnictxk[ncnictx] = nc; cnictx[ncnictx++] = cx; }
        else out("# c2force counts %s: more than %d inlined copies in %s: this one is not filled\n", kn, CNMAXI, fn);
        cninl++;
        fljt[h] = flstub[h]; r->eax = (DWORD)-1;
        return;
    }
    for (q = 0; q < ncndir; q++)
        if (cnmine(&cndir[q], fn)) { if (cndir[q].log) log = 1; else d = &cndir[q]; }
    if (!d && !log) return;
    if (pt == 4) {                                   /* dop2_FinalFlowOpts: is the profile still on? */
        for (i = 0; d && i < d->nk; i++)             /* an L key no branch had, the function's or an inlined copy's */
            if (((d->k[i].kind == 3 && d->fill) || d->k[i].kind == 8) && !d->k[i].used) {
                out("# c2force %d refused %s counts %sL%d#%d: no %s there\n", d->n, fn, d->k[i].kind == 8 ? "switch@" : "",
                    d->k[i].line, d->k[i].nth, d->k[i].kind == 8 ? "switch" : "conditional branch");
                d->k[i].used = 3;
            }
        for (q = 0; d && q < ncndir; q++)            /* a helper's line: an L key none of its copies had */
            for (i = 0; !cndir[q].log && cndir[q].inl && i < cndir[q].nk; i++)
                if (cndir[q].k[i].kind == 3 && !cndir[q].k[i].copy && !cndir[q].k[i].used) {
                    out("# c2force %d refused %s counts L%d#%d: no conditional branch there (in its copies inlined into %s)\n",
                        cndir[q].n, cndir[q].func, cndir[q].k[i].line, cndir[q].k[i].nth, fn);
                    cndir[q].k[i].used = 3;
                }
        if (cnnoent) { cnnoent = 0; return; }        /* refused at point 1: no entry count */
        if (d && cnicn) out("# c2force %d applied %s counts: %d inlined helper cop(ies) filled: %d counter(s), %d switch(es)\n",
                            d->n, fn, cnicn, cnicset, cnicsw);
        if (d && cnztn) out("# c2force %d applied %s counts: %d loop test(s) given an instrumented build's zero-trip counts "
                            "and record (fill)\n", d->n, fn, cnztn);
        out("# c2force counts %s at the layout: flag %d, inconsistent %d, entry count zero %d\n", fn,
            (int)rd(tls + cntls[CT_FLAG]), (int)rd(tls + cntls[CT_INCONS]), (int)rd(tls + cntls[CT_DEAD]));
        if (d) {
            int on = rd(tls + cntls[CT_FLAG]) == 2;
            out("# c2force %d %s %s counts: %s\n", d->n, on ? "applied" : "refused", fn, on ? "the profile is on at the layout"
                : rd(tls + cntls[CT_INCONS]) ? "inconsistent (the counts do not add up: c2 dropped the profile)" : "c2 dropped the profile");
        }
        return;
    }
    if (pt == 5) {                                   /* ReadFunction before the reader, a compile with no profile */
        for (q = 0; !d && q < ncndir; q++) if (cndir[q].map && cnmine(&cndir[q], fn)) break;
        if (*m || (!d && q == ncndir)) return;       /* (countsmap too: the counters of a profiled read) */
        for (i = 0; i < ncnzero; i++) *(DWORD *)(tls + cnzero[i]) = 0;
        *(DWORD *)(tls + cntls[CT_FLAG]) = 2;        /* the reader builds the profiled IL: switches with a value */
        cnmaster = *m; *m = 2;                       /* probe (PogoSwMakeSwitch), ?: kept as branches (RdrQuestionOp) */
        cndb = rd(cnglob[2] + delta);
        strcpy(cnread, fn); strcpy(cnlive, fn);
        return;
    }
    if (pt == 8) {                                   /* PogoFgAnnotateFlowGraph's entry: `fill` */
        DWORD f8 = *flocp(&cnloc[h], r, stk), cx = rd(tls + cntls[CT_CTX]); int n8, k8, s8, sw8;
        if (!cnfillfn[0] || strcmp(cnfillfn, fn) || !f8 || !d || !cnctx0 || !rd(cnctx0 + 0x1c)) return;
        if (f8 == cnfunc) {                          /* the function's own graph, once (c2 builds the first before
                                                      * Inline: the inlined copies are filled on their own graphs) */
            if (!(d->fill || d->sw) || cnfilled) return;   /* without `fill`: the keyed switches */
            cnfilled = 1;
            n8 = (int)(rd(cnctx0 + 0x24) & 0xffff);
            s8 = cnfill(f8, cnctx0, d, &sw8);
            if (rd(cnctx0 + 0x20)) for (k8 = 0; k8 < n8; k8++)
                if (((__int64 *)rd(cnctx0 + 0x1c))[k8] != -1 && !rd(rd(cnctx0 + 0x20) + 4 * k8)) *(DWORD *)(rd(cnctx0 + 0x20) + 4 * k8) = k8 + 1;
            out("# c2force %d applied %s counts: %s gave %d counter(s)%s\n", d->n, fn, d->fill ? "fill" : "the switch keys", s8,
                sw8 ? ", switches" : "");
            if (log) cnfilllist(fn, f8);
            return;
        }
        for (k8 = 0; k8 < ncnictx; k8++)             /* an inlined copy's graph (PogoCreateCallSite annotates it) */
            if (rd(cnictx[k8] + 4) == f8 && !cnictxf[k8]) break;   /* (the current context is the function's again) */
        if (k8 == ncnictx) return;
        cnictxf[k8] = 1; cx = cnictx[k8];
        s8 = cnfill(f8, cx, d, &sw8);
        cnicset += s8; cnicsw += sw8; cnicn++;
        return;
    }
    if (pt == 7) {                                   /* PogoExpandValueProbes' entry in a real profiled link */
        if (*m == 2 && rd(tls + cntls[CT_FLAG]) == 2 && !cnlive[0] && log) cnvlist(fn, tls);
        return;
    }
    if (pt == 6) {                                   /* dop2_InitialOptsAndSetup's entry: its own PogoDecorateFG is */
        if (cnread[0] && !strcmp(cnread, fn) && *m == 2) *m = 0;   /* skipped (no database); point 1 replays */
        return;
    }
    f = *flocp(&cnloc[h], r, stk);
    if (!f) return;
    ctx = rd(tls + cntls[CT_CTX]);
    if (pt == 3) {                                   /* the end of c2's own PogoDecorateFG (a real profiled link) */
        if (rd(tls + cntls[CT_FLAG]) != 2 || !ctx || !rd(ctx + 0x1c)) return;
        nid = (int)(rd(ctx + 0x24) & 0xffff);
        if (d) out("# c2force %d %s %s counts: %d value(s) over the profile's\n", d->n, "applied", fn,
                   cnapply(d, fn, f, tls, (__int64 *)rd(ctx + 0x1c), nid, 0, 0));
        cnlist(fn, f, tls, 1);
        return;
    }
    /* point 1: a compile with no profile */
    if (*m) {
        if (d) out("# c2force %d refused %s counts: a profiled compile (PogoMasterFlag %d): the profile's counts are read; "
                   "its own values are changed at the end of PogoDecorateFG\n", d->n, fn, (int)*m);
        return;
    }
    if (!d) {
        for (q = 0; q < ncndir; q++) if (cndir[q].map && cnmine(&cndir[q], fn)) break;
        if (q < ncndir) {                            /* countsmap: the counters only, the compile stays unprofiled */
            DWORD oldctx = rd(tls + cntls[CT_CTX]), ctx1 = tls + cntls[CT_ICTX];
            if (strcmp(cnread, fn)) for (i = 0; i < ncnzero; i++) *(DWORD *)(tls + cnzero[i]) = 0;
            *(DWORD *)(tls + cntls[CT_CTX]) = ctx1;
            *(DWORD *)ctx1 = 0; *(DWORD *)(ctx1 + 4) = f; *(DWORD *)(ctx1 + 0x10) = 0;
            *(DWORD *)(ctx1 + 0x1c) = 0; *(DWORD *)(ctx1 + 0x20) = 0; *(DWORD *)(ctx1 + 0x38) &= ~2u;
            *(DWORD *)(tls + cntls[CT_TOL]) = rd(cnglob[1] + delta);
            *(DWORD *)(tls + cntls[CT_FLAG]) = 2;
            ((Fc2)(cnfn[0] + delta))(f, 0);          /* PogoAnnotateTuples: each probed tuple gets its PROBEINFO */
            if (rd(tls + cntls[CT_FLAG]) == 2) {
                fg = rd(f + 8); last = rd(rd(fg + 4) + 0x20);
                for (t = rd(rd(fg) + 0x1c); t && t != last; t = rd(t + LNEXT))
                    if ((pi = cnbranch(t)))
                        ((Fc6)(cnfn[1] + delta))(ctx1, rd(pi + 8) & 0xffff, rb(pi + 0x14), rd(pi + 0x10), 0, 0);
                out("# c2force %d applied %s countsmap: %d counters placed, the compile unprofiled\n", cndir[q].n, fn,
                    (int)(rd(ctx1 + 0x24) & 0xffff));
                cnlist(fn, f, tls, 0);
                cnvalues(tls, NULL);                 /* as a profiled compile's: the value probes' tables, their */
                ((Fc2)(cnfn[2] + delta))(f, 0);      /* expansion (PogoExpandValueProbes), PogoRemoveIllegalTuples */
                ((Fc2)(cnfn[3] + delta))(f, 0);
            } else out("# c2force %d refused %s countsmap: PogoAnnotateTuples gave up (too many counters)\n", cndir[q].n, fn);
            for (i = 0; i < ncnzero; i++) *(DWORD *)(tls + cnzero[i]) = 0;   /* the profile off again: flag, */
            *(DWORD *)(tls + cntls[CT_FLAG]) = 0;    /* context and the TLS words PogoFunctionInit zeroes; the */
            *(DWORD *)(tls + cntls[CT_CTX]) = oldctx; /* PROBEINFOs stay on their tuples (countsjump at point 2) */
            if (!strcmp(cnread, fn)) *m = cnmaster;  /* point 5's profiled read: master back, no inlinee contexts */
            cnread[0] = 0; cnlive[0] = 0;
            cnnoent = 1;                             /* (point 4: nothing to report) */
            return;
        }
        out("# c2force counts %s: no profile in this compile (a `counts` line gives one)\n", fn); return;
    }
    if (strcmp(cnread, fn)) {                        /* point 5 did not see the function: PogoFunctionInit's zeroing */
        for (i = 0; i < ncnzero; i++) *(DWORD *)(tls + cnzero[i]) = 0;
        cnmaster = *m; cndb = rd(cnglob[2] + delta);
    }
    cnread[0] = 0;
    ctx = tls + cntls[CT_ICTX];
    cnctx0 = ctx; cnfunc = f; ncnictx = 0; cninl = 0; ncnnode = 0; cnfilled = 0; cnicset = cnicsw = cnicn = 0; cnztn = 0;
    *(DWORD *)(tls + cntls[CT_CTX]) = ctx;
    *(DWORD *)ctx = 0; *(DWORD *)(ctx + 4) = f; *(DWORD *)(ctx + 0x10) = 0;
    *(DWORD *)(ctx + 0x1c) = 0; *(DWORD *)(ctx + 0x20) = 0; *(DWORD *)(ctx + 0x38) &= ~2u;
    *(DWORD *)(tls + cntls[CT_TOL]) = rd(cnglob[1] + delta);
    *(DWORD *)(tls + cntls[CT_FLAG]) = 2;
    ((Fc2)(cnfn[0] + delta))(f, 0);                  /* PogoAnnotateTuples: c2's own counters */
    if (rd(tls + cntls[CT_FLAG]) != 2) {
        out("# c2force %d refused %s counts: PogoAnnotateTuples gave up (too many counters)\n", d->n, fn);
        *(DWORD *)(tls + cntls[CT_FLAG]) = 0;
        return;
    }
    nid = (int)(rd(ctx + 0x24) & 0xffff);
    if (nid > cnarrn) {                              /* the counts (+0x1c) and each counter's record flags (+0x20) */
        cnarr = (__int64 *)HeapAlloc(GetProcessHeap(), 0, 12 * (nid + 64));
        cnarrn = cnarr ? nid + 64 : 0;
    }
    if (!cnarr) { *(DWORD *)(tls + cntls[CT_FLAG]) = 0; return; }
    for (i = 0; i < nid; i++) cnarr[i] = -1;
    cnfl = (DWORD *)(cnarr + cnarrn);
    memset(cnfl, 0, 4 * nid);
    *(DWORD *)(ctx + 0x1c) = (DWORD)cnarr; *(DWORD *)(ctx + 0x20) = (DWORD)cnfl;
    *(WORD *)(ctx + 0x30) = (WORD)nid;
    fg = rd(f + 8); last = rd(rd(fg + 4) + 0x20);
    for (t = rd(rd(fg) + 0x1c); t && t != last; t = rd(t + LNEXT))   /* each branch: status 0, as PogoReadPBI would */
        if ((pi = cnbranch(t)))
            ((Fc6)(cnfn[1] + delta))(ctx, rd(pi + 8) & 0xffff, rb(pi + 0x14), rd(pi + 0x10), 0, 0);
    cntotal = 0;
    for (i = 0; i < d->nk && (d->k[i].kind || d->k[i].copy); i++) ;
    set = i < d->nk ? cnapply(d, fn, f, tls, cnarr, nid, d->fill, 0) : 0;   /* no entry: a helper's line (its own body is
                                                      * refused below; its keys are for its inlined copies' numbering) */
    strcpy(cnfillfn, fn);                           /* point 8: the flow graph is built then (`fill`, inlined helpers) */
    for (i = 0; i < nid; i++) if (cnarr[i] != -1) cnfl[i] = (DWORD)i + 1;   /* a record's word: its number (never 0), and */
    for (t = rd(rd(fg) + 0x1c); t && t != last; t = rd(t + LNEXT))       /* bit 29 for a call's two counters */
        if (rb(t + LKIND) == 0xe && (pi = rd(t + CPI)) && rd(pi + 4) == 0x12)
            for (i = (int)rd(pi + 8); i < (int)rd(pi + 8) + 2 && i < nid; i++) if (cnarr[i] != -1) cnfl[i] |= 0x20000000;
    if (cnarr[0] == -1) {
        out("# c2force %d refused %s counts: no entry count (entry=N)%s\n", d->n, fn,
            d->inl ? "; its own body is compiled without a profile (the line still gives its inlined copies theirs)" : "");
        cnnoent = 1;
        *(DWORD *)(tls + cntls[CT_FLAG]) = 0; *(DWORD *)(ctx + 0x1c) = 0;
        return;
    }
    cnvalues(tls, d);
    if (log) cnvlist(fn, tls);
    ((Fc2)(cnfn[2] + delta))(f, 0);                  /* PogoExpandValueProbes (and the switches) */
    if (!rd(tls + cntls[CT_LOOPS]) || rd(cnglob[3] + delta))   /* as PogoDecorateFG: with loops to find, the */
        *(DWORD *)(tls + cntls[CT_ANNOT]) = 1;       /* annotation waits for PogoLoopRecogDone (zero-trip tests) */
    ((Fc2)(cnfn[3] + delta))(f, 0);                  /* PogoRemoveIllegalTuples */
    *(DWORD *)(tls + cntls[CT_DECOR]) = 1;
    *m = 2; strcpy(cnlive, fn);
    if (!cndb) {                                     /* no database: a header with the total (`total=N`, else the
                                                      * entry count times 1000: every count a fraction of it) */
        memset(cnhdr, 0, sizeof cnhdr);
        *(DWORD *)(cnhdr + 0xc) = cnmach;           /* the target machine: PogoOpenDatabase checks it */
        *(__int64 *)(cnhdr + 0x48) = cntotal > 0 ? cntotal : cnarr[0] * 1000;
        *(DWORD *)(cnglob[2] + delta) = (DWORD)cnhdr;
    }
    out("# c2force %d applied %s counts: %d counters, %d value(s) set\n", d->n, fn, nid, set);
    if (log) cnlist(fn, f, tls, 1);
}

/* c2force frame alignment (cl 17.00 x86; docs/c2/c2force.md "Frame alignment"): `frame FUNC align on|off|pad`,
 * whether the function gets the double-aligned frame (push ebp / mov ebp, esp / and esp, -8, locals from esp), forced
 * where c2 decides it: MdmDetermineDoubleAlignAndFpo. Two points. 1, its entry (ecx: the FUNC): the hint bit of FUNC+0xc0
 * (the one the whole-program call graph sets for a function whose callers or callees are aligned) is set for `on` and
 * cleared for `off`, which takes an `on` function past the tests for /Oy, speed and the rest. 2, after
 * MdmCanDoubleAlign said yes (ebx: the flags word, ebp-4 / -8 / -c: the three weights): c2's own answer is worked out
 * for the report, and the hint bit in ebx and the weights are set so its code takes the forced path. A function that
 * never reaches point 2 cannot have the frame (no FPO: _alloca, setjmp, __try; or MdmCanDoubleAlign's no).
 * `pad` is c2's other aligned outcome, the one a whole-program link gives a function whose callers all keep the stack
 * 8-aligned (CgFinalDoubleAlignDecision sets 0x400000 in its call-graph node's +0x104): no `and esp, -8`, the stack is
 * taken as 8-aligned at entry (FUNC+0x4c = 8) and MdmFixFrameAlignment rounds the frame up to a multiple of 8 (one
 * unused 4-byte slot: a larger `sub esp`, or push ecx / pop ecx). Points 1 and 2 act as for `off`, and four more do
 * what the node bit does, without the bit (it would also reorder the stack parameters of the function and of every
 * call to it, RdrEntry / RdrFunction, which a plain compile's other modules would not see): 3, in Lower where it reads
 * the bit (edi: the FUNC): FUNC+0x4c = 8; 4, in StkSetStackAlignment after it stored 4 (esi: the FUNC): 8 again, and
 * in edi, as the bit's path has it; 5, in MdmInsertEntryExit where it reads the bit (esi: the FUNC):
 * MdmFixFrameAlignment is called (unless the frame is aligned at run time, FUNC+0x56 bit 0); 6, in
 * MdmFixFrameAlignment where a function without 8-byte data (TLS word) goes on only when it has a call (FUNC+0xbc
 * 0x4000) and its node has 0x200000 (a callee relies on the alignment; set on every caller of a 0x400000 function):
 * eax, the node, becomes a node with that bit. So a forced `pad` rounds the frame of a function with 8-byte data or a
 * call; one with neither is refused, as c2 never pads it.
 * `pad+callee` and `pad-callee` (17.00 only) also choose the node's 0x200000 itself, at point 3, before anything
 * in the function's own compile reads it. Its readers there (Lower twice, the pass that merges the `add esp, N` after
 * calls, MdmFixFrameAlignment, 0x1bfa00) all look at the node of the function being compiled. `+` sets it: c2 keeps
 * the stack 8-aligned at each call, so the clean-ups of successive cdecl calls stay apart. `-` clears it, and point 6
 * leaves the test alone: the locals are laid out from an 8-aligned stack, and c2's own test rounds the frame only for
 * 8-byte data.
 * `pad+untrained` (also after +callee / -callee; 17.00 only): the pad of a function a profile never saw run.
 * MdmComputeReferenceWeights, run at MdmInsertEntryExit's start, sets the word "8-byte data" when the references to
 * 8-byte data weigh anything, and in a profile-use compile (profile mode 2) a block's weight is 0 when its count is. With the
 * word clear MdmFixFrameAlignment only makes `sub esp` larger (the slot is below the locals); with it set it moves
 * the locals down first (the slot is above them). Point 5 runs that routine once more in profile mode 2 (a compile
 * without a profile has counts of 0 in every block), so c2's own code gives the word. One more cfg line: fframew
 * <MdmComputeReferenceWeights VA> <tls: profile mode>.
 * The cfg: fframe <hook id> <point> <hint bit> <tls: /Oy> <tls: optimising> <tls: speed> <tls: formals used> <global VA>
 * [<MdmFixFrameAlignment VA> <tls: 8-byte data>].
 * cl 14.00 and 15.00 (`pad` only; their MdmDetermineDoubleAlignAndFpo is another function): the same four points with
 * the bits one lower (node flags at SYM+0x88's dword +0xb3: 0x200000 padded, 0x100000 a callee relies on it, 0x80000
 * align yourself), and a point 7 in MdmDetermineDoubleAlignAndFpo where it reads the node before the weighing (a
 * register holds the SYM): the SYM there becomes one whose node is padded, so c2 takes its own padded path (no
 * `and esp, -8`; points 1 and 2 of 17.00). Their layout comes in one more line, which replaces 17.00's in `dal`:
 * fframel <8-byte data: tHEX (TLS) | gHEX (global VA)> <f|s: MdmFixFrameAlignment __fastcall | __stdcall> <FUNC: stack
 * alignment> <frame size> <run-time aligned byte> <its bit> <flags word> <has-a-call bit> <SYM: node> <node: flags>
 * <padded bit> <relies bit> <the FUNC's register at points 3, 4, 5, 6, the SYM's at 7 (- none)>.
 * `on` and `off` on 14.00 and 15.00 (their MdmDetermineDoubleAlignAndFpo weighs, reads the hint, the node's 0x80000,
 * and decides the frame pointer in one routine): point 8, its entry (the FUNC: its stack argument), hands the routine
 * a stand-in call-graph node for the function (SYM+0x88) until it returns (an exit frame): for `on` one with the
 * hint, which takes c2's own code past the /Oy and speed gates to `and esp, -8` wherever its legality tests pass (as
 * a whole-program link's hint does); for `off` a copy of the real node, which point 7 makes a padded node without the
 * hint, so the routine returns before it aligns or keeps a score for register allocation (CmdSetDoubleAlignFlags in
 * InitialSplitPoints aligns only on that score). Point 7 works out c2's own answer from the real node for the report;
 * the exit reads the outcome (the aligned bit of the FUNC's second flags word) and gives the event. `off` also takes
 * away the pad a whole-program link gives the function (its node's padded bit, which stays set: callers and the
 * function itself still order the stack parameters for it, MscMustReorderParamsForDblAlign): point 3 puts back
 * the 0 Lower leaves in an unmarked function's stack alignment, point 4 stores the 4 an unpadded function gets,
 * point 5 makes MdmInsertEntryExit skip MdmFixFrameAlignment (the run-time-aligned bit, set there and cleared at point
 * 9: the join after the call). Point 10, for `on`: MdmInsertEntryExit takes the alignment back from a function with
 * no locals on the stack unless its node has the hint; there the node's register is given a hinted copy, so `on`
 * keeps `and esp, -8` there as a whole-program hint does. One more cfg line, for 14.00 / 15.00:
 * fframeo <FUNC: second flags word> <its aligned bit> <first flags word: over-aligned locals bit> <global: /Oy>
 * <three globals: the speed gates, ! = must be 0> <the FUNC's register at point 9> <the SYM's and the node's register
 * at point 10>. */
static struct { int n, mode, al, rel, was, cold; const char *func; char own[64]; } daldir[256];   /* mode: 0 off, 1 on, 2 pad;
                                                      * al: on was given at point 8's exit (checked at point 5); rel:
                                                      * 1 pad+callee, 2 pad-callee, was: the node's own bit (point 3); cold: +untrained */
static DWORD dalw[2];   /* fframew */
static DWORD cvalfunc;   /* the function in which force_conv17 found a call to an `align` callee */
static int ndaldir, dalpoint[MAXHOOK], dalcur = -1, dalhint;
static DWORD dalold, dalfunc;   /* point 3: the FUNC whose stack alignment it set, and the value it had */
static DWORD dalv[8], dalnode[0x110 / 4];   /* dalnode: a call-graph node with only the relies bit set (point 6) */
static DWORD dalpnode[0x110 / 4], dalsym[0x100 / 4];   /* point 7: a SYM whose node has only the padded bit */
static DWORD dalonode[0x110 / 4], daljoin;   /* point 8: the stand-in node (on / off); point 5: the FUNC to put back */
static DWORD dalhnode[0x110 / 4];             /* point 10: a hinted copy of the node's flags (on) */
static struct {                 /* one run of MdmDetermineDoubleAlignAndFpo with an on / off line (point 8 to its exit) */
    int q, p7, own; DWORD func, sym, real, sc; char why[96];
} dalr = { -1 };
static struct {
    DWORD data, align, size, rt, rtbit, call, callbit, node, nflags, padded, relies; int datatls, stdcall, reg[11];
    int f7reg; DWORD f7sp;
    char sc[3]; long so[3]; DWORD speed, speedoff, scoreg;   /* point 7: c2's own weighing, read (see dalown) */
    DWORD aflags, abit, lalign, oy, gate[3]; int gneg[3], nreg;   /* `on` / `off` (14.00, 15.00): the fframeo line */
} dal = { 0, 0x4c, 0x80, 0x56, 1, 0xbc, 0x4000, 0x5c, 0x104, 0x400000, 0x200000, 1, 0,
          { -1, -1, -1, 0, 1, 1, 5, -1, -1, -1, -1 }, -1, 0 };   /* 17.00.61030 x86 (data: dalv[7]); reg: Regs index (0 edi) */
static int dalregn(const char *s) { int q; for (q = 0; q < 8 && strcmp(s, regn[q]); q++) ; return q < 8 ? q : -1; }
static void dallayouto(char *line) {
    char g[3][16], rg[3][8]; int k;
    if (sscanf(line, "fframeo %lx %lx %lx %lx %15s %15s %15s %7s %7s %7s", &dal.aflags, &dal.abit, &dal.lalign, &dal.oy,
               g[0], g[1], g[2], rg[0], rg[1], rg[2]) != 10) { out("# c2force fframeo bad\n"); dal.aflags = 0; return; }
    for (k = 0; k < 3; k++) { dal.gneg[k] = g[k][0] == '!'; dal.gate[k] = strtoul(g[k] + dal.gneg[k], NULL, 16); }
    dal.reg[9] = dalregn(rg[0]); dal.reg[10] = dalregn(rg[1]); dal.nreg = dalregn(rg[2]);
}
static void dallayout(char *line) {
    char d[32], cv[4], rg[6][8], dd[96]; int k, q;
    rg[5][0] = dd[0] = 0;
    if (sscanf(line, "fframel %31s %3s %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %7s %7s %7s %7s %7s %7s %95s", d, cv,
               &dal.align, &dal.size, &dal.rt, &dal.rtbit, &dal.call, &dal.callbit, &dal.node, &dal.nflags, &dal.padded,
               &dal.relies, rg[0], rg[1], rg[2], rg[3], rg[4], rg[5], dd) < 17) { out("# c2force fframel bad\n"); return; }
    /* dd: the weighing's score slots A,B,C (score 3A + B + C; eN: [ebp+N], sN: [esp+N] at the hook, N signed hex), the
     * speed word (G+O: bit 1 of [[G]+O] set = not weighed) and the "frame pointer wanted" global H: A,B,C|G+O|H */
    if (dd[0]) {
        char *t = dd;
        for (k = 0; k < 3 && *t; k++) {
            dal.sc[k] = *t++; dal.so[k] = strtol(t, &t, 16);
            if (*t == ',') t++;
        }
        if (*t == '|') { dal.speed = strtoul(t + 1, &t, 16); if (*t == '+') dal.speedoff = strtoul(t + 1, &t, 16); }
        if (*t == '|') dal.scoreg = strtoul(t + 1, &t, 16);
    }
    dal.datatls = d[0] == 't'; dal.data = strtoul(d + 1, NULL, 16); dal.stdcall = cv[0] == 's';
    for (k = 0; k < 5; k++) {
        for (q = 0; q < 8 && strcmp(rg[k], regn[q]); q++) ;
        dal.reg[3 + k] = q < 8 ? q : -1;
    }
    if (rg[5][0] == 's') dal.f7sp = strtoul(rg[5] + 1, NULL, 16);   /* point 7's FUNC: a dword on the stack */
    else {
        for (q = 0; q < 8 && strcmp(rg[5], regn[q]); q++) ;
        dal.f7reg = q < 8 ? q : -1;
    }
}
static const char *DALMODE[] = { "off", "on", "pad" };
/* 14.00 / 15.00, point 7: what MdmDetermineDoubleAlignAndFpo goes on to do with the function's own node (NODE, its
 * flags) and the registers at the hook (eax: FUNC's flags word, ebx: its +0xb0 / +0xb4 word): its tests after the node
 * test, in order. 0 not aligned, 1 aligned (`and esp, -8`), 2 a score from 0xf left to register allocation. */
static int dalown(Regs *r, DWORD node, DWORD *score) {
    DWORD v[3]; int k;
    *score = 0;
    if (!dal.sc[0]) return -1;
    if ((r->eax & 0x40000) && (r->ebx & 0x40000)) return 0;
    if (dal.speed && (rd(rd(dal.speed + delta) + dal.speedoff) & 2)) return 0;
    if (node && (rd(node + dal.nflags) & (dal.relies >> 1))) return 1;    /* the node's "align yourself" bit */
    for (k = 0; k < 3; k++) v[k] = rd((dal.sc[k] == 'e' ? r->ebp : (DWORD)&r->slot) + dal.so[k]);
    *score = 3 * v[0] + v[1] + v[2];
    if (*score >= 0xfa || (!rd(dal.scoreg + delta) && *score > 0xf)) return 1;
    return *score >= 0xf ? 2 : 0;
}
static void dalload(char *line, int n) {
    char fn[FNMAX], what[16], oo[24], md[24], *c; int m = 3, rel = 0, cold = 0; oo[0] = 0;
    if (ndaldir < 256 && sscanf(line, "frame %" FNS "s %15s %23s", fn, what, oo) == 3 && !strcmp(what, "align")) {
        strcpy(md, oo);
        if (dalw[0] && (c = strstr(oo, "+untrained")) != NULL && !c[10] && !strncmp(oo, "pad", 3)) { cold = 1; *c = 0; }
        rel = dal.reg[7] >= 0 ? 0 : !strcmp(oo, "pad+callee") ? 1 : !strcmp(oo, "pad-callee") ? 2 : 0;
        for (m = rel ? 2 : 0; m < 3 && !rel && strcmp(oo, DALMODE[m]); m++) ;
    }
    if (m == 3) { out("# c2force %d bad (frame FUNC align on|off|pad; 17.00: pad+callee, pad-callee, and each pad with +untrained)\n", n); return; }
    daldir[ndaldir].rel = rel; daldir[ndaldir].was = 0; daldir[ndaldir].cold = cold;
    daldir[ndaldir].n = n; daldir[ndaldir].mode = m; daldir[ndaldir].al = 0; daldir[ndaldir].own[0] = 0;
    daldir[ndaldir++].func = fnkeep(fn);
    out("# c2force %d directive frame %s align %s\n", n, fn, md);
}
static int dalfindsym(DWORD sym, char *fn, int size) {   /* the line for SYM (its name in fn), or -1 */
    int q;
    if (!sym || !rstr(rd(sym + CFNAME), fn, size)) return -1;
    for (q = 0; q < ndaldir; q++)
        if (!strcmp(daldir[q].func, fn) || (fn[0] == '_' && !strcmp(daldir[q].func, fn + 1))) return q;
    return -1;
}
static int dalfind(DWORD func, char *fn, int size) {   /* the line for FUNC (its name in fn), or -1 */
    return func ? dalfindsym(rd(func), fn, size) : -1;
}
/* 14.00 / 15.00 `on` / `off`, point 8: MdmDetermineDoubleAlignAndFpo's entry (FUNC: its stack argument). 1 when the
 * routine runs with the stand-in node (its exit, dalexit, puts the real one back and gives the event). */
static int dalentry(DWORD *stk) {
    char fn[FNMAX]; int q; DWORD func = stk[1], sym, real, fl, hint = dal.relies >> 1;
    dalr.q = -1;
    if (!ndaldir || !func || !dal.aflags || !(sym = rd(func)) || (q = dalfindsym(sym, fn, sizeof fn)) < 0 ||
        daldir[q].mode == 2) return 0;
    if (rd(func + dal.call) & dal.lalign) {   /* over-aligned locals: the frame is aligned at run time, another path */
        out("# c2force %d %s %s frame align %s (the frame is aligned for a local's own alignment: not this decision)\n",
            daldir[q].n, daldir[q].mode ? "same" : "refused", fn, DALMODE[daldir[q].mode]);
        return 0;
    }
    real = rd(sym + dal.node); fl = real ? rd(real + dal.nflags) : 0;
    memset(dalonode, 0, sizeof dalonode);       /* the routine reads only the node's flags */
    *(DWORD *)((BYTE *)dalonode + dal.nflags) = daldir[q].mode == 1 ? fl | hint : fl;   /* off: changed at point 7 */
    dalr.q = q; dalr.p7 = 0; dalr.own = 0; dalr.func = func; dalr.sym = sym; dalr.real = real; dalr.sc = 0;
    strcpy(dalr.why, "off"); daldir[q].own[0] = 0;
    *(DWORD *)(sym + dal.node) = (DWORD)dalonode;
    out("# c2force %d entered %s frame align %s\n", daldir[q].n, fn, DALMODE[daldir[q].mode]);
    return 1;
}
static void dalexit(void) {
    char fn[FNMAX]; int q = dalr.q, on, al; DWORD func = dalr.func;
    if (q < 0) return;
    dalr.q = -1;
    if (rd(dalr.sym + dal.node) == (DWORD)dalonode) *(DWORD *)(dalr.sym + dal.node) = dalr.real;
    if (!rstr(rd(dalr.sym + CFNAME), fn, sizeof fn)) strcpy(fn, daldir[q].func);
    on = daldir[q].mode == 1; al = daldir[q].al = (rd(func + dal.aflags) & dal.abit) != 0;
    if (al != on)
        out("# c2force %d refused %s frame align %s (%s)\n", daldir[q].n, fn, DALMODE[on], on ? (dalr.p7 ? dalr.why :
            "c2 cannot drop this function's frame pointer: _alloca, setjmp, __try, inline asm or exception handling, "
            "and the aligned frame needs that") : "c2 aligned it after all");
    else
        out("# c2force %d %s %s frame align %s (c2's own: %s)\n", daldir[q].n, (dalr.own > 0) == on ? "same" : "applied",
            fn, DALMODE[on], daldir[q].own[0] ? daldir[q].own : "off");
}
/* 14.00 / 15.00 `on` / `off` at points 3 to 7 and 9 (q: the line, func: point 7's SYM) */
static void dalonoff(int pt, int q, char *fn, DWORD func, DWORD sym, Regs *r) {
    DWORD hint = dal.relies >> 1, real = dalr.q == q && dalr.sym == sym ? dalr.real : rd(sym + dal.node),
        rf = real ? rd(real + dal.nflags) : 0, sc = 0;
    int off = daldir[q].mode == 0, k, gates = 1, oy, own;
    if (pt == 10 && !off && dal.nreg >= 0) {          /* the alignment kept for a function without locals */
        *(DWORD *)((BYTE *)dalhnode + dal.nflags) = rf | hint;
        ((DWORD *)r)[dal.nreg] = (DWORD)dalhnode;
    } else if (pt == 5 && !off && daldir[q].al && !(rb(func + dal.rt) & dal.rtbit))
        out("# c2force %d refused %s frame align on (MdmInsertEntryExit took the alignment away)\n", daldir[q].n, fn);
    else if (pt == 3 && off && (rf & (dal.padded | hint))) *(DWORD *)(func + dal.align) = 0;   /* Lower's 8 taken back */
    else if (pt == 4 && off && (rf & dal.padded)) { *(DWORD *)(func + dal.align) = 4; r->edi = 4; }
    else if (pt == 5 && off && (rf & dal.padded) && !(rb(func + dal.rt) & dal.rtbit)) {
        *(BYTE *)(func + dal.rt) |= (BYTE)dal.rtbit; daljoin = func;   /* MdmFixFrameAlignment is skipped */
    } else if (pt == 9 && daljoin == func) {
        *(BYTE *)(func + dal.rt) &= (BYTE)~dal.rtbit; daljoin = 0;
        out("# c2force %d applied %s frame align off (c2's own: padded by the whole-program link; the pad taken away, "
            "the stack parameters keep the padded order)\n", daldir[q].n, fn);
    } else if (pt == 7 && dalr.q == q && dalr.sym == sym) {
        dalr.p7 = 1;
        for (k = 0; k < 3; k++) if ((rd(dal.gate[k] + delta) != 0) == dal.gneg[k]) gates = 0;
        oy = rd(dal.oy + delta) != 0;
        if ((rf & dal.padded) && !(rf & hint)) { own = 0; strcpy(daldir[q].own, "padded by the whole-program link"); }
        else if (!(rf & hint) && !(oy && gates)) {
            own = 0;
            strcpy(daldir[q].own, !oy ? "off: no /Oy" : "off: not weighed, not optimised for speed");
        } else {
            own = dalown(r, real, &sc);
            if (own == 1 && (rf & hint)) strcpy(daldir[q].own, "aligned, the call graph's hint");
            else sprintf(daldir[q].own, own == 1 ? "aligned at run time, and esp, -8 (score %lu)" : own == 2 ?
                         "a score of %lu left to register allocation" : "off (score %lu)", (unsigned long)sc);
        }
        dalr.own = own;
        if ((r->eax & 0x40000) && (r->ebx & 0x40000))
            strcpy(dalr.why, "c2's frame test refuses it: bit 0x40000 in both of the FUNC's flags words");
        else if (dal.speed && (rd(rd(dal.speed + delta) + dal.speedoff) & 2))
            strcpy(dalr.why, "the compile's options turn the weighing off (bit 1 of the option word c2 tests)");
        else strcpy(dalr.why, "c2 did not align it");
        if (off) *(DWORD *)((BYTE *)dalonode + dal.nflags) = (rf & ~hint) | dal.padded;   /* the routine returns here */
    }
}
static void force_frame(int pt, Regs *r) {
    char fn[FNMAX], md[32]; int q, rel, v17 = dal.reg[7] < 0; DWORD tls = tlsblock(), sym, *f2, node, data,
        func = pt == 1 ? r->ecx : pt == 2 ? r->esi : pt <= 10 && dal.reg[pt] >= 0 ? ((DWORD *)r)[dal.reg[pt]] : 0;
    if (!ndaldir || !func || (!tls && (pt < 3 || dal.datatls))) return;
    f2 = (DWORD *)(func + 0xc0);
    if (pt >= 3) {                                    /* `pad`: what the call-graph node's bit does */
        sym = pt == 7 || pt == 10 ? func : rd(func);  /* points 7 and 10 have the SYM */
        if ((q = dalfindsym(sym, fn, sizeof fn)) < 0) return;
        if (daldir[q].mode != 2) {                    /* 14.00 / 15.00 on, off */
            if (!v17) dalonoff(pt, q, fn, func, sym, r);
            else if (pt == 3 && daldir[q].mode == 1 && func == cvalfunc)   /* a `conv CALLEE align` line found a call: */
                *(DWORD *)(func + dal.align) = 8;     /* the call graph's hint gives Lower the 8 this early, point 1 is late */
            return;
        }
        if (pt > 7) return;                           /* points 9, 10: on / off only */
        node = sym ? rd(sym + dal.node) : 0;
        rel = daldir[q].rel;
        sprintf(md, "pad%s%s", rel == 1 ? "+callee" : rel ? "-callee" : "", daldir[q].cold ? "+untrained" : "");
        if (rel && !node) {
            if (pt == 5) out("# c2force %d refused %s frame align %s (the function has no call-graph node)\n", daldir[q].n,
                             fn, md);
            return;
        }
        if (rel && pt == 3) {     /* the node's relies bit: read from here on, only in this function's own compile */
            DWORD *nf = (DWORD *)(node + dal.nflags);
            daldir[q].was = (*nf & dal.relies) != 0;
            *nf = rel == 1 ? *nf | dal.relies : *nf & ~dal.relies;
        }
        data = dal.datatls ? (dal.data ? dal.data : dalv[7]) + tls : dal.data + delta;   /* the word "8-byte data" */
        if (pt == 5 && daldir[q].cold) {              /* `+untrained`: the word as a profile without counts gives it */
            DWORD a, b, *mode = (DWORD *)(tls + dalw[1]), old = *mode;
            *mode = 2;
            ((DWORD (__fastcall *)(DWORD, DWORD *, DWORD *))(dalw[0] + delta))(func, &a, &b);
            *mode = old;
        }
        if (node && (rd(node + dal.nflags) & dal.padded)) {   /* c2's own: its code does all of it */
            if (pt == 5) out("# c2force %d %s %s frame align %s (c2's own: pad, all callers aligned%s)\n", daldir[q].n,
                             rel && daldir[q].was != (rel == 1) ? "applied" : "same", fn, md,
                             !rel ? "" : daldir[q].was ? ", a callee relies on it" : ", no callee relies on it");
            return;
        }
        if (pt == 3) { dalold = rd(func + dal.align); dalfunc = func; *(DWORD *)(func + dal.align) = 8; }
        else if (pt == 4) {
            /* 14.00 / 15.00: with neither 8-byte data nor a call (known from here on, not at point 3), the line is
             * refused at point 5: point 3's 8 is taken back, so a refused line leaves the code as stock c2 makes it */
            if (!v17 && !rd(data) && !(rd(func + dal.call) & dal.callbit)) {
                if (dalfunc == func) *(DWORD *)(func + dal.align) = dalold;
            } else { *(DWORD *)(func + dal.align) = 8; r->edi = 8; }
            dalfunc = 0;
        }
        else if (pt == 6) {     /* only in the call made at point 5: the node's relies bit (a callee relies on it) */
            if (rel != 2 && !(node && (rd(node + dal.nflags) & dal.relies))) {
                *(DWORD *)((BYTE *)dalnode + dal.nflags) = dal.relies; r->eax = (DWORD)dalnode;
            }
        } else if (pt == 7) {   /* 14.00 / 15.00: the weighing reads a padded node and leaves the frame unaligned */
            /* the FUNC (&r->slot: esp at the hook); with neither 8-byte data nor a call, MdmFixFrameAlignment refuses
             * the line later (point 5): nothing is changed here either, so a refused line leaves the code as it was */
            DWORD f7 = dal.f7reg >= 0 ? ((DWORD *)r)[dal.f7reg] : dal.f7sp ? rd((DWORD)&r->slot + dal.f7sp) : 0, sc;
            int own;
            if (f7 && !rd(data) && !(rd(f7 + dal.call) & dal.callbit)) return;
            own = dalown(r, node, &sc);
            if (own > 0)
                sprintf(daldir[q].own, own == 1 ? "aligned at run time, and esp, -8 (score %lu)" :
                        "a score of %lu left to register allocation", (unsigned long)sc);
            *(DWORD *)((BYTE *)dalpnode + dal.nflags) = dal.padded;
            *(DWORD *)((BYTE *)dalsym + dal.node) = (DWORD)dalpnode;
            ((DWORD *)r)[dal.reg[7]] = (DWORD)dalsym;
        } else if (rd(func + dal.rt) & dal.rtbit)
            out("# c2force %d refused %s frame align %s (the frame is aligned at run time: %s)\n", daldir[q].n, fn, md,
                !v17 ? "a local aligned beyond 8, or `and esp, -8`" : (*f2 & 8) ? "a local's own alignment" : "and esp, -8");
        else if (rel != 2 && !rd(data) && !(rd(func + dal.call) & dal.callbit))
            out("# c2force %d refused %s frame align %s (no 8-byte data and no call: nothing for c2 to keep aligned)\n",
                daldir[q].n, fn, md);
        else {
            DWORD before = rd(func + dal.size);
            if (dal.stdcall) ((void (__stdcall *)(DWORD))(dalv[6] + delta))(func);
            else ((void (__fastcall *)(DWORD))(dalv[6] + delta))(func);
            out("# c2force %d applied %s frame align %s (c2's own: %s; %lu bytes added%s)\n", daldir[q].n, fn, md,
                daldir[q].own[0] ? daldir[q].own : v17 ? "off" : "not padded", (unsigned long)(rd(func + dal.size) - before),
                rd(func + dal.size) != before ? "" : rel == 2 && !rd(data) ? ": no 8-byte data and no callee relies on it" :
                ": the frame was a multiple of 8 already");
        }
        return;
    }
    if (pt == 1) {
        dalcur = -1;
        if ((q = dalfind(func, fn, sizeof fn)) < 0) return;
        if (*f2 & 8) {            /* the stack is aligned for a local already: c2 skips the decision */
            if (daldir[q].mode != 2)
                out("# c2force %d %s %s frame align %s (the frame is aligned for a local's own alignment: not this decision)\n",
                    daldir[q].n, daldir[q].mode ? "same" : "refused", fn, DALMODE[daldir[q].mode]);
            return;
        }
        if (daldir[q].mode == 2 && !dalv[6]) {
            out("# c2force %d refused %s frame align pad (not ported to this build)\n", daldir[q].n, fn);
            return;
        }
        dalcur = q; dalhint = (*f2 & dalv[0]) != 0;
        if (daldir[q].mode == 1) *f2 |= dalv[0]; else *f2 &= ~dalv[0];
        out("# c2force %d entered %s frame align %s\n", daldir[q].n, fn, DALMODE[daldir[q].mode]);
        return;
    }
    if (dalcur < 0) return;
    q = dalcur; dalcur = -1;
    {
        DWORD *w = (DWORD *)r->ebp, score = 3 * w[-1] + w[-2] + w[-3], x;
        int gates, nat, later, on = daldir[q].mode == 1;
        sym = rd(func); x = sym ? rd(sym + 0x5c) : 0;
        gates = rd(tls + dalv[1]) && rd(tls + dalv[2]) && rd(tls + dalv[3]) && !rd(dalv[5] + delta)
                && !(x && (rd(x + 0x104) & 0x400000));
        nat = dalhint || (gates && !(r->ebx & 0x600) && (score >= 0xfa || (score > 0xf && !rd(tls + dalv[4]))));
        /* a score from 0xf up in a function that reads stack arguments is kept for register allocation to decide
         * (it sets the hint and this function runs again when ebp is not wanted as a register): counted as c2's `on` */
        later = !nat && gates && !(r->ebx & 0x600) && score >= 0xf;
        nat |= later;
        if (on) r->ebx |= dalv[0];
        else { r->ebx &= ~dalv[0]; w[-1] = w[-2] = w[-3] = 0; }
        if (daldir[q].mode == 2) {    /* reported at point 5, with the slot; here only c2's own `on` is taken away */
            if (nat) strcpy(daldir[q].own, later ? "on, left to register allocation" : "on");
            return;
        }
        out("# c2force %d %s %s frame align %s (c2's own: %s; score %lu%s)\n", daldir[q].n,
            nat == on ? "same" : "applied", daldir[q].func, DALMODE[on],
            later ? "left to register allocation" : nat ? "on" : x && (rd(x + 0x104) & 0x400000) && !dalhint ? "pad" : "off",
            (unsigned long)score, dalhint ? ", hint set" : gates ? "" : ", not weighed: no /Oy, no speed or not optimised");
    }
}

/* c2force shrink-wrapping (cl 17.00 x86; docs/c2/c2force.md "Shrink-wrapping"): where the prolog saves the callee-saved
 * registers. MdmGenProlog asks MdmCanShrinkWrap whether the function may save them later than at its entry; if it may,
 * MscShrinkWrap places each register's saves and restores by where the register is live (MscSWSaveRestoreLoc: a list of
 * save locations and a list of restore locations per register number), and SaveCallees saves the others at the entry.
 *   shrinkwrap FUNC off         MdmCanShrinkWrap's answer becomes 0: every register is saved at the entry (always legal)
 *   shrinkwrap FUNC on          nothing is forced: `same` where c2 shrink-wraps, `refused` with c2's reason where it does
 *                               not (each test MdmCanShrinkWrap makes is one c2 relies on: an aligned frame, EH, /GS ...)
 *   shrinkwrap FUNC REG entry   REG (ebx esi edi ebp) saved at the entry, the others where MscShrinkWrap puts them: its
 *                               locations for REG are dropped each time MscSWSaveRestoreLoc returns, so SaveCallees
 *                               saves REG and the epilog restores it, as for a register c2 places nowhere
 * Points: 1 MdmGenProlog's entry (ecx: FUNC), `entered`; 2 after its call of MdmCanShrinkWrap (ebx: FUNC, eax: the
 * answer); 3 MscShrinkWrap after MscSWSaveRestoreLoc (esi: FUNC; the lists at ebp+<save> and ebp+<restore>, indexed by
 * register number: 4 ebx, 6 ebp, 7 esi, 8 edi; a list node: +0 next, +4 the block (0: an arc at +0xc); BLOCK +0x17c
 * its number, 1 the entry block).
 * The cfg: fshrink <hook id> <point> <TLS: the optimising word> <TLS: the module> <TLS: the /GS word> <TLS: the
 * registers MscShrinkWrap places> <FWvmSafe> <the /GS global> <the /GS byte global> <save lists' ebp offset, decimal>
 * <restore lists' ebp offset, decimal>. */
static struct { int n, mode, reg, seen; const char *func; } swdir[256];   /* mode: 0 off, 1 on, 2 REG entry */
static int nswdir, swpoint[MAXHOOK];
static struct { DWORD opt, mod, gs, used, wvm, gsg, gsb; long save, restore; } sw =
    { 0xdce8, 0x830, 0x11c38, 0xf5c4, 0x5117f178, 0x51170894, 0x5117077a, -0x68, -0x8c };   /* 17.00.61030 x86 */
static const char *SWMODE[] = { "off", "on", "entry" };
static const char *SWREG[9] = { 0, 0, 0, 0, "ebx", 0, "ebp", "esi", "edi" };
static void swload(char *line, int n) {
    char fn[FNMAX], a[16], b[16]; int m = -1, k = 0, nf;
    a[0] = b[0] = 0;
    nf = nswdir < 256 ? sscanf(line, "shrinkwrap %" FNS "s %15s %15s", fn, a, b) : 0;
    if (nf == 2) {
        for (m = 0; m < 2 && strcmp(a, SWMODE[m]); m++) ;
        if (m == 2) m = -1;
    } else if (nf == 3 && !strcmp(b, "entry")) {
        for (k = 4; k < 9 && !(SWREG[k] && !strcmp(a, SWREG[k])); k++) ;
        m = k < 9 ? 2 : -1;
    }
    if (m < 0) { out("# c2force %d bad (shrinkwrap FUNC off|on, or shrinkwrap FUNC ebx|esi|edi|ebp entry)\n", n); return; }
    swdir[nswdir].n = n; swdir[nswdir].mode = m; swdir[nswdir].reg = m == 2 ? k : 0; swdir[nswdir].seen = 0;
    swdir[nswdir++].func = fnkeep(fn);
    out("# c2force %d directive shrinkwrap %s %s%s\n", n, fn, a, m == 2 ? " entry" : "");
}
static int swmatch(int q, const char *fn) {
    return !strcmp(swdir[q].func, fn) || (fn[0] == '_' && !strcmp(swdir[q].func, fn + 1));
}
/* why MdmCanShrinkWrap (17.00.61030 x86, 0x50e7dd70) says no: its tests in its order; "" when they all pass */
static const char *swwhy(DWORD func, DWORD tls, char *buf) {
    DWORD f1 = rd(func + 0xbc), f2 = rd(func + 0xc0), sym = rd(func), mod;
    int gs;
    if (!rd(tls + sw.opt)) return "the function is not optimised: TLS+0xdce8, the word that also gates loop recognition, is 0";
    if (rd(sw.wvm + delta)) return "FWvmSafe is set";
    if ((long)rd(func + 0x4c) > 0) {
        sprintf(buf, "the frame is aligned to %ld bytes (FUNC+0x4c: `frame align pad`, the whole-program link's pad, or "
                "an 8-byte local c2 aligns): a push after the entry would misalign it", (long)rd(func + 0x4c));
        return buf;
    }
    if (f1 & 0x4000000) return "an exception-handling frame (FUNC+0xbc bit 0x4000000)";
    if (f2 & 0xc00000) { sprintf(buf, "FUNC+0xc0 has bit(s) %lx of 0xc00000", (unsigned long)(f2 & 0xc00000)); return buf; }
    if (f1 & 0x801800) { sprintf(buf, "FUNC+0xbc has bit(s) %lx of 0x801800", (unsigned long)(f1 & 0x801800)); return buf; }
    if (sym && (rd(sym + 0x20) & 0x400)) return "the function's symbol has bit 0x400 at +0x20";
    if (f2 & 0x80000000) return "FUNC+0xc0 has bit 31";
    if (!rd(sw.gsg + delta)) {
        mod = rd(tls + sw.mod);
        gs = mod ? (rb(mod + 0x392) & 1) && !rd(tls + sw.gs) : rb(sw.gsb + delta) & 1;
        if (gs && (f1 & 0x200000)) return "the /GS security cookie guards a buffer of this function (FUNC+0xbc bit 0x200000)";
    }
    if ((f2 & 8) && !(rb(func + 0x56) & 1) && (f2 & 0x100))
        return "a local is aligned beyond 4 bytes and the frame is not aligned at run time (FUNC+0xc0 bits 8 and 0x100)";
    return "";
}
static void force_shrink(int pt, Regs *r) {
    char fn[FNMAX], buf[320]; int q, own, off = 0; DWORD tls = tlsblock(), func = pt == 1 ? r->ecx : pt == 2 ? r->ebx : r->esi;
    const char *why;
    if (!nswdir || !func || !rstr(rd(rd(func) + CFNAME), fn, sizeof fn)) return;
    for (q = 0; q < nswdir && !swmatch(q, fn); q++) ;
    if (q == nswdir) return;
    if (pt == 1) {                                   /* MdmGenProlog's entry: c2 may skip the question (an EH funclet) */
        for (q = 0; q < nswdir; q++)
            if (swmatch(q, fn)) { swdir[q].seen = 0; out("# c2force %d entered %s shrinkwrap\n", swdir[q].n, fn); }
        return;
    }
    if (pt == 2) {                                   /* MdmCanShrinkWrap's answer in eax */
        own = r->eax != 0;
        why = own ? "" : tls ? swwhy(func, tls, buf) : "";
        if (!own && !*why) why = "MdmCanShrinkWrap said no for a reason this check does not read";
        for (q = 0; q < nswdir; q++) {
            if (!swmatch(q, fn) || swdir[q].mode == 2) continue;
            if (swdir[q].mode == 0) {
                off = 1;
                if (own) out("# c2force %d applied %s shrinkwrap off (c2's own: shrink-wrapped)\n", swdir[q].n, fn);
                else out("# c2force %d same %s shrinkwrap off (c2's own: every register saved at the entry: %s)\n",
                         swdir[q].n, fn, why);
            } else if (own) out("# c2force %d same %s shrinkwrap on (c2's own: shrink-wrapped)\n", swdir[q].n, fn);
            else out("# c2force %d refused %s shrinkwrap on (%s)\n", swdir[q].n, fn, why);
        }
        if (off) r->eax = 0;
        for (q = 0; q < nswdir; q++)
            if (swmatch(q, fn) && swdir[q].mode == 2 && !r->eax) {
                swdir[q].seen = 1;
                out("# c2force %d same %s shrinkwrap %s entry (no shrink-wrapping in this function, every register is "
                    "saved at the entry: %s)\n", swdir[q].n, fn, SWREG[swdir[q].reg], off ? "a shrinkwrap off line" : why);
            }
        return;
    }
    for (q = 0; q < nswdir; q++) {                   /* point 3: each round of MscShrinkWrap's expansion loop */
        DWORD *sv, *rs, x, b, n1 = 0, n2 = 0, inentry = 0; int k = swdir[q].reg;
        if (!swmatch(q, fn) || swdir[q].mode != 2) continue;
        sv = (DWORD *)(r->ebp + sw.save) + k; rs = (DWORD *)(r->ebp + sw.restore) + k;
        if (!swdir[q].seen) {
            swdir[q].seen = 1;
            for (x = *sv; x && n1 < 4096; x = rd(x)) { n1++; b = rd(x + 4); if (b && rd(b + 0x17c) == 1) inentry = 1; }
            for (x = *rs; x && n2 < 4096; x = rd(x)) n2++;
            if (!n1 && !n2)
                out("# c2force %d same %s shrinkwrap %s entry (c2's own: saved at the entry%s)\n", swdir[q].n, fn,
                    SWREG[k], tls && !((rd(tls + sw.used) >> k) & 1) ? ": MscShrinkWrap does not place it" : "");
            else if (!n2)
                out("# c2force %d applied %s shrinkwrap %s entry (c2's own: no save at all: its %lu save location(s) "
                    "reach no return)\n", swdir[q].n, fn, SWREG[k], (unsigned long)n1);
            else
                out("# c2force %d applied %s shrinkwrap %s entry (c2's own: saved at %lu place(s)%s, restored at %lu)\n",
                    swdir[q].n, fn, SWREG[k], (unsigned long)n1, inentry ? ", one in the entry block after its first "
                    "instructions" : "", (unsigned long)n2);
        }
        *sv = 0; *rs = 0;
    }
}

/* c2force inline decisions (docs/c2/c2force.md "Inline", docs/c2/inline.md): per call site, before Globopt.
 *   inline FUNC PATH yes|no     FUNC: the function being compiled (as for every kind); PATH: CALLEE[#k] or
 *                               A[#i]/B[#j]/.../CALLEE[#k] (a site inside inlined copies: the chain of enclosing sites)
 *   inlinelog FUNC              nothing forced: every site the inliner weighs in FUNC is logged
 * A site is one ShouldInlineCallTuple (SICT) call: the inliner weighing one call, at depth D (1: the call is in FUNC's own
 * IL; D: in a copy inlined at depth D-1). Numbering: CALLEE#k is the k-th site of CALLEE among the sites with the same
 * enclosing chain, in the order c2 weighs them (IL order; a nested site right after the site whose copy holds it); so a
 * forced site changes no other site's number, nested sites of a site forced `no` are simply never weighed. A one-segment
 * PATH without #k matches every site of CALLEE at any depth (a plain line); any other PATH matches one chain of exactly
 * its length. For a site the first specific line decides, else the first plain line.
 *   no   SICT's answer becomes 0 at its exit (the call stays a call: always correct code; a __forceinline callee too)
 *   yes  only InlCallGraphDecision's answer (the cost model) becomes 1 at its exit; every test c2 makes outside it
 *        still applies: the candidate filter (never a site), the inline depth / recursion limits and the IL-size path of
 *        a callee not compiled yet (SICT returns 0 before the cost model: refused depth / il-path), and the tests after
 *        SICT (GetCandidateInsertionPoint, GetInlinee: _alloca, frame size, ...: refused later)
 * The cfg: finl <hook id> <point> <cand loc> <node off> <flags off> [<leaf> <kind> <sym> <c1> <c2> <c3> <sdep> <slim>]:
 * point 1 Inline's entry (the function's name: c2's _CurFunc names the inlinee while a copy is made), 2 SICT's entry
 * (cand loc: the CANDIDATES; the call tuple at CANDIDATES+4, its callee leaf at tuple+<leaf>, the SYM at leaf+<sym> for
 * a leaf of kind 4 (the byte at leaf+<kind>), else at [[leaf+<c1>]+<c2>]+<c3>; the depth and its limit: stack words
 * <sdep> and <slim>; defaults 28 8 18 18 8 0 2 3, the x86 builds; cl 17.00: 30 c 24 24 c 4 1 2; the callee's
 * call-graph node at SYM+<node off>, ready when bit 1 of SYM+<flags off> is set and bit 4 clear), 3
 * InlCallGraphDecision's entry, 4 ConsiderCandidate's entry (its return: the call was inlined). 2-4 get an exit frame.
 * Optional point 5 (cl 17.00): a probe in SICT after its depth tests, <cand loc> the call-graph node SICT goes on with
 * (0: the IL-size path). With it a `yes` refusal is classified by what SICT itself did (probe not reached: depth; node
 * 0: il-path; a node and no cost model: budget) instead of by the SYM's flags: 17.00's worker threads use a callee's
 * node only when reading its bottom-up information is deterministic (MTDependencyGraph), which the flags do not say.
 * Threads (cl 17.00 compiles functions on worker threads): a compile's state (the function, its numbering, the open
 * sites) is per thread (InThr, one per thread ordinal, allocated at its first Inline), so each function's sites are
 * numbered as in a single-threaded compile; the directives are shared, read-only after the cfg. */
#define MAXIN 512
#define MAXISEG 32
#define INPATH 16384        /* a PATH's characters + 1 (INPATH_MAX in tools/c2force.py), and a logged path's */
#define MAXIDEP 64
#define INHASH 16384
typedef struct { int n; const char *func; int yes, nseg, plain, log; char *path; char *seg[MAXISEG]; int k[MAXISEG]; } INDir;
static INDir indir[MAXIN]; static int nindir;
static int inpt[MAXHOOK]; static FLoc incand, innloc; static int INNODE = 0x99, INFL = 0x69, inprobe;
static int INLEAF = 0x28, INKIND = 8, INSYM = 0x18, INC1 = 0x18, INC2 = 8, INC3 = 0, INSDEP = 2, INSLIM = 3;
typedef struct { int depth, lim, dir, node, icgd, sict, fyes, fno, seq, past; } InSite;
typedef struct {                                   /* one thread's inline state */
    char top[FNMAX]; int on;
    char lname[MAXIDEP + 1][FNMAX]; int lk[MAXIDEP + 1]; unsigned __int64 lh[MAXIDEP + 1]; int line1[MAXIDEP + 1];
    unsigned __int64 key[INHASH]; int cnt[INHASH], used[INHASH], nused, full;
    InSite stk[MAXDEPTH]; int nstk, seq;
} InThr;
static InThr *inthr[MAXTHR];
static InThr *inme(int alloc) {                    /* the calling thread's state (under the hooks' lock) */
    int me = thr();
    if (!inthr[me] && alloc) inthr[me] = (InThr *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(InThr));
    return inthr[me];
}
/* c2force callee conventions (T41): `conv CALLEE [pK=REG ...] [flex] [dead=K[,K...]]` (flex: the
 * register map valid with every parameter left on the stack). Under /LTCG c2 gives a callee
 * defined in the same link its own convention and records it in the callee's SSR: +0xb4 (MdmAllocateFlexParam: bit 0
 * valid, parameter k's register as an index into MdmFlexParamMap, 3 bits at 3k+1) and +0xbc (MscSetDeadParamMap: bit 0
 * valid, bit k+1 set = parameter k is used). Callers read them behind attr (+0x37) & 0x4000: MscRemoveDeadArguments
 * deletes the dead arguments, MdmAlloRegParams loads register arguments into their registers. A callee that is not in
 * the link (another module's function in a one-module ltcg.py build) has neither, so calls to it are standard. This
 * knob writes the original's convention (tools/ltcgconv.py reads it off the original) into the callee's SSR at
 * MscRemoveDeadArguments' entry, for every call in the function being compiled: pK counts the parameters left after the
 * dead ones are removed (c2's numbering), dead=K counts the declared ones. K goes up to 30 on every build: the map is
 * a dword whose bit 0 is `valid`, and MscRemoveDeadArguments stops at position 0x20. Registers: eax ecx edx esi edi ebp ebx.
 * The cfg: fconv <hook id>. 14.00 layout: FUNC+8 the flow graph, its first block's +0x1c the first instruction,
 * instructions chained at +0, kind byte +8 (0xf call), source leaf +0x28, leaf kind 4 (code address) with its SSR at
 * +0x18; SSR name at +4, class byte +0x30.
 * cl 17.00 (cfg: fconv <hook id> 3 <MscRemoveDeadArgument> <arg op> <arg op 2> <record offset>) has no register map: what
 * is left is `dead=K` (c2's own MscRemoveDeadArgument is called for each such argument) and, on x86, `sse`: floating
 * parameters 0..3 in xmm0..3 and the result in xmm0 (symbol +0x91 bit 4 behind attribute +0x3b bit 15, which /LTCG sets
 * for a callee it compiles itself; MdmUseSseCallingConvention).
 * `align` (17.00 x86): the callee is padded (`frame FUNC align pad` in its own compile), so each call to it needs an
 * aligned stack. For such a callee the whole-program link sets 0x400000 in its call-graph node and 0x200000 in each
 * caller's; Lower runs MdmAlignCallTree on a function with 0x200000, and at a call nested in another call's arguments
 * MdmAlignCall (fastcall: the call, the bytes pushed so far) puts `sub esp, N` / `add esp, N` (`push ecx` / `pop ecx`)
 * around the call when those bytes are not a multiple of FUNC+0x4c. An external has no node, so the node test cannot be
 * answered yes: MscRemoveDeadArguments' entry sets the caller's own bit, and at MdmAlignCall's entry (point 5) c2's
 * routine for the two instructions is called as MdmAlignCall does, and the byte count goes up by N. MdmAlignCall then
 * finds nothing left to align. It has no effect when FUNC+0x4c is 4, as in a function that is neither padded nor
 * aligned itself. The cfg: fconv <hook id> 5 <that routine> <the call's symbol: routine> <tls: FUNC> <node: flags>
 * <the bit>.
 * `params` (17.00 x86): the padded order of the stack parameters. When a function's call-graph node has 0x400000 (padded:
 * `frame FUNC align pad`) and MscCanReorderParams allows it (flags +0x20 & 0x2440 clear: no variable arguments, no
 * caller outside the link), RdrEntry
 * moves its parameters of 8 bytes (or of a structure whose size is a multiple of 8) behind the others, where the
 * stack is 8-aligned, each group in its own order, and RdrFunction does the same with the arguments of every call to
 * it. Both read the bit of the named function's own symbol, so one line does both: point 6 (in RdrEntry, ecx the
 * symbol) and point 7 (in RdrFunction, edx the callee's symbol, a function whose +0x3b has bit 15, compiled in this
 * link, and not bit 10) go on with a private copy of the symbol whose node has only that bit. An external's record is
 * short: 0x5c bytes of it are copied. The cfg: fconv <hook id> 6 <node: flags> <the bit> <the Ltcg
 * flag: in a plain compile 0x2000 is set for every function and means nothing> and fconv <hook id> 7. */
#define MAXCV 256
typedef struct { const char *func; DWORD b4, bc; int hasb4, hasbc, sse, al, par, n, hits, pent, pcall; } CVDir;
static DWORD cv17[4], cval[6], cvpar[3];   /* cval: `align` (point 5), cvpar: `params` (point 6) */
static DWORD cvpnode[0x110 / 4], cvpsym[0x100 / 4];   /* points 6, 7: the symbol's copy and its padded node */
static CVDir cvdir[MAXCV]; static int ncvdir, cvpoint[MAXHOOK];   /* 1 MscRemoveDeadArguments, 2 EncProcessSymbols */
static const char *cvreg[8] = { "-", "eax", "ecx", "edx", "esi", "edi", "ebp", "ebx" };   /* MdmFlexParamMap order */
static void cvload(char *line, int n) {
    char kw[16], fn[FNMAX], w[64]; const char *c; int used; CVDir *d;
    c = line + strspn(line, " \t"); c += strcspn(c, " \t\r\n"); c += strspn(c, " \t");
    if (strcspn(c, " \t\r\n") > FNMAX - 1) { out("# c2force %d bad (a callee name longer than %d characters)\n", n, FNMAX - 1); return; }
    if (sscanf(line, "%15s %" FNS "s%n", kw, fn, &used) != 2 || ncvdir >= MAXCV) { out("# c2force %d bad (conv)\n", n); return; }
    d = &cvdir[ncvdir]; memset(d, 0, sizeof *d); d->func = fnkeep(fn); d->n = n; d->bc = 0xffffffff;
    for (c = line + used; sscanf(c, "%63s%n", w, &used) == 1 && w[0] != '#'; c += used) {
        int k, r; char rn[16], *q;
        if (sscanf(w, "p%d=%15s", &k, rn) == 2 && k >= 0 && k < 10) {
            for (r = 1; r < 8 && strcmp(cvreg[r], rn); r++) ;
            if (r == 8) { out("# c2force %d bad (conv: register %s)\n", n, rn); return; }
            d->b4 |= 1 | ((DWORD)r << (3 * k + 1)); d->hasb4 = 1;
        } else if (!strcmp(w, "flex")) {           /* the map valid with no register: every parameter on the stack */
            d->b4 |= 1; d->hasb4 = 1;
        } else if (!strcmp(w, "sse")) { d->sse = 1;
        } else if (!strcmp(w, "align")) { d->al = 1;
        } else if (!strcmp(w, "params")) { d->par = 1;
        } else if (!strncmp(w, "dead=", 5)) {
            for (q = w + 5; *q; ) {
                k = strtol(q, &q, 10);
                if (k < 0 || k > 30) {
                    out("# c2force %d bad (conv: dead %d: c2 can drop arguments 0 to 30, a call's first 31)\n", n, k); return;
                }
                d->bc &= ~(1u << (k + 1)); d->hasbc = 1;
                if (*q == ',') q++; else if (*q) { out("# c2force %d bad (conv: %s)\n", n, w); return; }
            }
        } else { out("# c2force %d bad (conv: %s)\n", n, w); return; }
    }
    if (cv17[0] ? d->hasb4 : d->sse) { out("# c2force %d bad (conv: %s)\n", n, cv17[0] ? "cl 17.00 has no register "
                                           "conventions: dead=K, sse, align and params only" : "sse is cl 17.00's"); return; }
    if (d->al && !cval[0]) { out("# c2force %d bad (conv: align is not ported to this build: 17.00 x86 only)\n", n); return; }
    if (d->par && !cvpar[1]) { out("# c2force %d bad (conv: params is not ported to this build: 17.00 x86 only)\n", n); return; }
    if (!d->hasb4 && !d->hasbc && !d->sse && !d->al && !d->par) { out("# c2force %d bad (conv: nothing to force)\n", n); return; }
    ncvdir++;
}
/* A callee defined in another module has a short record (the class byte says 4, but +0xb4 / +0xbc are past its end:
 * writing them broke c2's heap, C1001 in EncProcessSymbols and libentry). So the record is not written: each forced
 * call's target leaf is pointed at a private full-size copy (SSR_FUNC is 0xc4 bytes) with the forced fields, and at
 * EncProcessSymbols' entry (the function lowered, its symbols not yet encoded) every leaf of the function that points
 * at a copy gets the real record back; the copies are freed. */
#define MAXCVS 4096
typedef struct { DWORD real; BYTE *copy; } CVCopy;
static CVCopy cvcopy[MAXCVS]; static int ncvcopy; static DWORD cvfunc;
static DWORD cvreal(DWORD p) {                    /* the real record of a copy, else 0 */
    int z;
    for (z = 0; z < ncvcopy; z++) if ((DWORD)cvcopy[z].copy == p) return cvcopy[z].real;
    return 0;
}
static void force_convend(void) {                 /* EncProcessSymbols' entry: the real records back, the copies freed */
    DWORD t, leaf, real; int z, steps = 0, back = 0;
    if (!ncvcopy) return;
    for (t = cvfunc ? rd(rd(rd(cvfunc + 8)) + 0x1c) : 0; t && steps < 1000000; t = rd(t), steps++) {
        DWORD lf[2]; int j;
        lf[0] = rd(t + 0x28); lf[1] = rd(t + 0x24);   /* the source leaf (and, to be safe, the one before it) */
        for (j = 0; j < 2; j++)
            for (leaf = lf[j]; leaf && steps < 1000000; leaf = rd(leaf), steps++)
                if (rb(leaf + 8) == 4 && (real = cvreal(rd(leaf + 0x18))) != 0) { *(DWORD*)(leaf + 0x18) = real; back++; }
    }
    for (z = 0; z < ncvcopy; z++) free(cvcopy[z].copy);
    ncvcopy = 0;
    (void)back;
}
static void force_convend17(void) {               /* cl 17.00: EncProcessSymbols' entry, the real symbols back */
    DWORD t, a, real; int z, j, steps = 0;
    if (!ncvcopy) return;
    for (t = rd(rd(rd(cvfunc + 8)) + 0x1c); t && steps < 1000000; t = rd(t + 4), steps++)
        for (j = 0x30; (rb(t + 0xd) & 1) && j <= 0x34; j += 4)
            for (a = rd(t + j); a && steps < 1000000; a = rd(a + 4), steps++)
                if (rb(a + 0xc) == 4 && (real = cvreal(rd(a + 0x24))) != 0) *(DWORD *)(a + 0x24) = real;
    for (z = 0; z < ncvcopy; z++) free(cvcopy[z].copy);
    ncvcopy = 0;
}
static int cvcallee(DWORD sym, CVDir *d) {        /* is the line's callee this symbol? */
    char nm[FNMAX];
    return sym && rb(sym + 0x34) == 4 && rstr(rd(sym + 4), nm, sizeof nm) &&
           (!strcmp(d->func, nm) || (nm[0] == '_' && !strcmp(d->func, nm + 1)));
}
static void force_convalign(Regs *r) {            /* cl 17.00 x86, MdmAlignCall's entry: the call, the bytes pushed */
    typedef DWORD (__fastcall *Fc1)(DWORD); typedef void (__fastcall *Fc2)(DWORD, DWORD);
    DWORD tls = tlsblock(), func = tls ? rd(tls + cval[2]) : 0, sym, n, u, t, v; int q, k;
    if (!func || !r->ecx || !(n = (rd(func + 0x4c) - 1) & r->edx) || !rd(r->ecx + 0x30)) return;
    for (sym = 0, q = 0; q < ncvdir; q++) {
        if (!cvdir[q].al) continue;
        if (!sym && !(sym = ((Fc1)(cval[1] + delta))(rd(r->ecx + 0x30)))) return;
        if (!cvcallee(sym, &cvdir[q])) continue;
        ((Fc2)(cval[0] + delta))(r->ecx, n);
        r->edx += n;
        for (u = rd(r->ecx + 0x30), k = 0; u && k < 64; u = rd(u + 4), k++) {   /* the temporary's use: see above */
            if (!((1u << rb(u + 0xc)) & 6) || !(t = rd(rd(u + 0x24) + 0x18)) || rd(t + 8) != 0x32) continue;
            for (v = rd(t + 0x34); v && rd(v + 4); v = rd(v + 4))
                if (rd(rd(v + 4) + 0x24) == rd(u + 0x24)) {
                    ((Fc2)(cval[5] + delta))(r->ecx, u);
                    *(DWORD *)(v + 4) = rd(rd(v + 4) + 4);
                    *(DWORD *)(rd(u + 0x24) + 0x18) = 0;
                    return;
                }
        }
        return;
    }
}
static void force_convparams(int pt, Regs *r) {   /* cl 17.00 x86: 6 RdrEntry, 7 RdrFunction at a call */
    DWORD sym = pt == 6 ? r->ecx : r->edx, own, keep; int q; CVDir *d;
    fload();
    for (q = 0; q < ncvdir && !(cvdir[q].par && cvcallee(sym, &cvdir[q])); q++) ;
    if (q == ncvdir) return;
    d = &cvdir[q]; own = rd(sym + 0x3b);
    keep = rd(cvpar[2] + delta) ? 0x2440 : 0x440;     /* 0x2000: code outside this link may call it; a plain compile
                                                       * sets it for every function */
    if ((rd(sym + 0x20) & keep) || (pt == 7 && (own & 0x400))) {
        if (!d->hits++) out("# c2force %d refused conv %s params: c2 never reorders this function's parameters (variable "
                            "arguments, or a function code outside this link calls: flags %x)\n", d->n, d->func, rd(sym + 0x20));
        return;
    }
    if (pt == 6 && !rd(sym + 0x5c)) {                 /* (WpaShuffleParamNum reads the real node) */
        if (!d->hits++) out("# c2force %d refused conv %s params: the function has no call-graph node\n", d->n, d->func);
        return;
    }
    memcpy(cvpsym, (void *)sym, 0x5c);
    if (pt == 6) memcpy((BYTE *)cvpsym + 0x5c, (void *)(sym + 0x5c), sizeof cvpsym - 0x5c);
    else { memset((BYTE *)cvpsym + 0x5c, 0, sizeof cvpsym - 0x5c); *(DWORD *)((BYTE *)cvpsym + 0x3b) |= 0x8000; }
    cvpsym[0x20 / 4] &= ~0x2000;
    *(DWORD *)((BYTE *)cvpnode + cvpar[0]) = cvpar[1];
    *(DWORD *)((BYTE *)cvpsym + 0x5c) = (DWORD)cvpnode;
    if (pt == 6) r->ecx = (DWORD)cvpsym; else r->edx = (DWORD)cvpsym;
    if (!(pt == 6 ? d->pent++ : d->pcall++))
        out("# c2force %d applied conv %s params: %s\n", d->n, d->func,
            pt == 6 ? "its own stack parameters" : "the arguments of calls to it");
}
static void force_conv17(Regs *r) {               /* cl 17.00: MscRemoveDeadArguments' entry, FUNC in ecx */
    DWORD t, a, sym, df; char nm[FNMAX]; int q, k, steps = 0, cut;
    fload();
    if (!r->ecx || !ncvdir) return;
    if (ncvcopy) force_convend17();
    cvfunc = r->ecx; cvalfunc = 0;
    for (t = rd(rd(rd(r->ecx + 8)) + 0x1c); t && steps < 1000000; t = rd(t + 4), steps++) {
        if (rb(t + 0xc) != 0xe || !(a = rd(t + 0x30)) || rb(a + 0xc) != 4 || !(sym = rd(a + 0x24))) continue;
        if (rb(sym + 0x34) != 4 || !rstr(rd(sym + 4), nm, sizeof nm)) continue;
        for (q = 0; q < ncvdir; q++) {
            CVDir *d = &cvdir[q]; DWORD nx;
            if (strcmp(d->func, nm) && (nm[0] != '_' || strcmp(d->func, nm + 1))) continue;
            for (a = rd(a + 4), k = 1, cut = 0; a && k < 0x20; a = nx) {
                nx = rd(a + 4);
                if (!((1u << rb(a + 0xc)) & 6) || !(df = rd(rd(a + 0x24) + 0x18))) continue;
                if (rd(df + 8) != cv17[1] && rd(df + 8) != cv17[2]) continue;
                if (d->hasbc && !(d->bc & (1u << k))) { ((Fc3)(cv17[0] + delta))(cvfunc, 0, a); cut++; }
                k++;
            }
            if (d->sse) {                         /* an external's record is short: a private full-size copy (as 14.00) */
                BYTE *c; int z;
                for (z = 0; z < ncvcopy && cvcopy[z].real != sym; z++) ;
                if (z == ncvcopy) {
                    if (ncvcopy >= MAXCVS || !(c = (BYTE *)calloc(1, 0x400))) break;
                    memcpy(c, (void *)sym, cv17[3]);
                    if (!*(DWORD *)(c + 8)) *(DWORD *)(c + 8) = rd(rd(r->ecx) + 8);       /* its module: the caller's */
                    *(DWORD *)(c + cv17[3]) = (DWORD)(c + 0x100);
                    *(DWORD *)(c + 0x104) = (DWORD)(c + 0x300);   /* a call-graph node no table has: nothing known */
                    *(DWORD *)(c + 0x3b) |= 0x8000;
                    c[0x91] |= 0x10;
                    cvcopy[ncvcopy].real = sym; cvcopy[ncvcopy].copy = c; ncvcopy++;
                }
                *(DWORD *)(rd(t + 0x30) + 0x24) = (DWORD)cvcopy[z].copy;
            }
            if (d->al) {
                DWORD node = rd(rd(r->ecx) + 0x5c);
                if (!node) {
                    if (!d->hits++) out("# c2force %d refused conv %s align: the caller has no call-graph node\n", d->n, nm);
                    continue;
                }
                *(DWORD *)(node + cval[3]) |= cval[4];
                cvalfunc = r->ecx;
            }
            if (!d->hasbc && !d->sse && !d->al) continue;   /* `params` alone: done in the reader */
            if (d->hasbc && !cut && !d->sse) out("# c2force %d refused conv %s: the call has no such argument\n", d->n, nm);
            else if (!d->hits++) out("# c2force %d applied conv %s%s%s dead %d\n", d->n, nm, d->sse ? " sse" : "",
                                     d->al ? " align" : "", cut);
        }
    }
}
static void force_conv(Regs *r, DWORD *stk) {     /* MscRemoveDeadArguments' entry: f is the stack argument */
    DWORD f = stk[1], t, leaf, ssr; char nm[FNMAX]; int q, steps = 0;
    (void)r;
    if (!f || !ncvdir) return;
    if (ncvcopy) force_convend();                  /* a function that never reached encoding (an inline candidate) */
    cvfunc = f;
    t = rd(rd(rd(f + 8)) + 0x1c);
    for (; t && steps < 1000000; t = rd(t), steps++) {
        if (rb(t + 8) != 0xf || !(leaf = rd(t + 0x28)) || rb(leaf + 8) != 4 || !(ssr = rd(leaf + 0x18))) continue;
        if (!rstr(rd(ssr + 4), nm, sizeof nm)) continue;
        for (q = 0; q < ncvdir; q++) {
            CVDir *d = &cvdir[q]; BYTE *c; int z;
            if (strcmp(d->func, nm)) continue;
            for (z = 0; z < ncvcopy && cvcopy[z].real != ssr; z++) ;
            if (z == ncvcopy) {
                if (ncvcopy >= MAXCVS || !(c = (BYTE*)calloc(1, 0x100))) break;
                memcpy(c, (void*)ssr, 0x63);       /* the short record's bytes; the rest zero (no call-graph node) */
                c[0x30] = 4;
                *(DWORD*)(c + 0x37) |= 0x4000;
                *(DWORD*)(c + 0xb4) = d->hasb4 ? d->b4 : 0;
                *(DWORD*)(c + 0xbc) = d->hasbc ? d->bc : 0;
                cvcopy[ncvcopy].real = ssr; cvcopy[ncvcopy].copy = c; ncvcopy++;
            }
            *(DWORD*)(leaf + 0x18) = (DWORD)cvcopy[z].copy;
            if (!d->hits++) out("# c2force %d applied conv %s b4=%lx bc=%lx\n", d->n, nm,
                                d->hasb4 ? d->b4 : 0, d->hasbc ? d->bc : 0);
        }
    }
}
static void inload(char *line, int n) {           /* inline FUNC PATH yes|no | inlinelog FUNC */
    char kw[16], *w[4], *p, *h; int nw = 0; INDir *d;
    for (h = strchr(line, '#'); h; h = strchr(h + 1, '#'))      /* '#k' in PATH is not a comment: one after a blank is */
        if (h > line && (h[-1] == ' ' || h[-1] == '\t')) { *h = 0; break; }
    for (p = strtok(line, " \t\r\n"); p && nw < 4; p = strtok(NULL, " \t\r\n")) w[nw++] = p;
    if (nindir >= MAXIN) { out("# c2force %d bad (too many inline lines: at most %d)\n", n, MAXIN); return; }
    if (nw < 2) { out("# c2force %d bad\n", n); return; }
    strncpy(kw, w[0], sizeof kw - 1); kw[sizeof kw - 1] = 0;
    if (strlen(w[1]) > FNMAX - 1) { out("# c2force %d bad (FUNC longer than %d characters)\n", n, FNMAX - 1); return; }
    d = &indir[nindir];
    memset(d, 0, sizeof *d);
    d->n = n; d->func = fnkeep(w[1]);
    if (!strcmp(kw, "inlinelog")) {
        if (nw != 2) { out("# c2force %d bad\n", n); return; }
        d->log = 1; nindir++;
        out("# c2force %d directive inlinelog %s\n", n, d->func);
        return;
    }
    if (nw != 4 || (strcmp(w[3], "yes") && strcmp(w[3], "no"))) { out("# c2force %d bad\n", n); return; }
    if (strlen(w[2]) > INPATH - 1) { out("# c2force %d bad (a PATH longer than %d characters)\n", n, INPATH - 1); return; }
    d->path = (char *)HeapAlloc(GetProcessHeap(), 0, strlen(w[2]) + 1);
    if (!d->path) { out("# c2force %d bad (no memory)\n", n); return; }
    d->yes = !strcmp(w[3], "yes");
    strcpy(d->path, w[2]);
    for (p = d->path; p && *p; ) {                 /* NAME[#k] segments, '/' between */
        char *e = strchr(p, '/'), *k;
        if (e) *e = 0;
        if (d->nseg >= MAXISEG) { out("# c2force %d bad (a PATH of more than %d sites)\n", n, MAXISEG); return; }
        k = strchr(p, '#');
        d->k[d->nseg] = 0;
        if (k) { *k = 0; d->k[d->nseg] = atoi(k + 1); if (d->k[d->nseg] < 1) { out("# c2force %d bad (#k from 1)\n", n); return; } }
        if (!*p || strlen(p) > FNMAX - 1) { out("# c2force %d bad (a callee name empty or longer than %d characters)\n", n, FNMAX - 1); return; }
        d->seg[d->nseg++] = p;
        p = e ? e + 1 : NULL;
    }
    if (!d->nseg) { out("# c2force %d bad\n", n); return; }
    d->plain = d->nseg == 1 && !d->k[0];
    out("# c2force %d directive inline %s %s %s\n", n, d->func, w[2], w[3]);
    nindir++;
}
static int inname(const char *want, const char *nm) {   /* a directive's name against c2's: `f` matches `_f` too */
    return !strcmp(want, nm) || (nm[0] == '_' && !strcmp(want, nm + 1));
}
static unsigned __int64 infnv(unsigned __int64 h, const char *s, int k) {
    while (*s) { h ^= (BYTE)*s++; h *= 0x100000001b3ULL; }
    h ^= 0xff; h *= 0x100000001b3ULL;
    h ^= (unsigned __int64)k; h *= 0x100000001b3ULL;
    return h;
}
static int inbump(InThr *t, unsigned __int64 key) {   /* sites so far with this enclosing chain and callee (+1) */
    unsigned q = (unsigned)(key ^ (key >> 29)) & (INHASH - 1); int m;
    for (m = 0; m < INHASH; m++, q = (q + 1) & (INHASH - 1)) {
        if (t->cnt[q] && t->key[q] == key) return ++t->cnt[q];
        if (!t->cnt[q]) {
            if (t->nused >= INHASH / 2) { t->full = 1; return 0; }
            t->key[q] = key; t->cnt[q] = 1; t->used[t->nused++] = q;
            return 1;
        }
    }
    return 0;
}
static int infind(InThr *t, int dep) {             /* the line that decides this site (lname/lk 1..dep), or -1 */
    int q, i, pass;
    for (pass = 0; pass < 2; pass++)
        for (q = 0; q < nindir; q++) {
            INDir *d = &indir[q];
            if (d->log || !inname(d->func, t->top) || d->plain != pass) continue;
            if (d->plain) { if (inname(d->seg[0], t->lname[dep])) return q; continue; }
            if (d->nseg != dep) continue;
            for (i = 0; i < dep && inname(d->seg[i], t->lname[i + 1]) && (!d->k[i] || d->k[i] == t->lk[i + 1]); i++) ;
            if (i == dep) return q;
        }
    return -1;
}
static char *inpath(InThr *t, int dep, char *buf, int max) {
    int i, m = 0;
    buf[0] = 0;
    for (i = 1; i <= dep; i++) {
        if (m + (int)strlen(t->lname[i]) + 20 > max) { strcpy(buf + m, "/..."); break; }   /* no name cut short (20: the
                                                    * separator, `#k` and this mark) */
        m += sprintf(buf + m, "%s%s#%d", i > 1 ? "/" : "", t->lname[i], t->lk[i]);
    }
    return buf;
}
static void inframe(int h, DWORD *stk) {           /* the return of this call goes through an exit stub (inexit) */
    DWORD esp0 = (DWORD)stk, tid = GetCurrentThreadId(); int k, me = thr(); static int hint;
    for (k = 0; k < MAXDEPTH; k++)
        if (frames[k].tid == tid && frames[k].esp <= esp0) { frames[k].tid = 0; tdep[me]--; }
    for (k = 0; k < MAXDEPTH && frames[(hint + k) % MAXDEPTH].tid; k++) ;
    if (k < MAXDEPTH) {
        int slot = (hint + k) % MAXDEPTH;
        Frame *f = &frames[slot];
        hint = slot + 1;
        f->hook = h; f->esp = esp0; f->ret = stk[0]; f->tid = tid; f->d = tdep[me];
        for (k = 0; k < NSAVE; k++) f->save[k] = 0;
        stk[0] = (DWORD)(exits + 10 * slot);
        tdep[me]++;
    }
}
static void force_inline(int h, Regs *r, DWORD *stk) {
    int pt = inpt[h], q; InThr *t = inme(pt == 1 && nindir);
    if (!t) return;
    if (pt == 1) {                                 /* Inline's entry: a new function; its sites are numbered afresh */
        for (q = 0; q < t->nused; q++) t->cnt[t->used[q]] = 0;
        t->nused = 0; t->full = 0; t->nstk = 0; t->on = 0; t->seq = 0;
        if (!fcurname(t->top, sizeof t->top)) { t->top[0] = 0; return; }
        for (q = 0; q < nindir; q++)
            if (inname(indir[q].func, t->top) || (indir[q].log && !strcmp(indir[q].func, "*"))) t->on = 1;
        return;
    }
    if (!t->on) return;
    if (pt == 4) {                                 /* ConsiderCandidate: a site begins (SICT names it) */
        InSite *s;
        if (t->nstk >= MAXDEPTH) return;
        s = &t->stk[t->nstk++];
        memset(s, 0, sizeof *s);
        s->depth = -1; s->dir = -1; s->icgd = -1; s->sict = -1;
        inframe(h, stk);
        return;
    }
    if (pt == 2) {                                 /* SICT: the site's callee and depth */
        DWORD cand = *flocp(&incand, r, stk), tup = rd(cand + 4), leaf = rd(tup + INLEAF), sym, nm;
        int dep = (int)stk[INSDEP]; unsigned __int64 key; InSite *s = t->nstk ? &t->stk[t->nstk - 1] : NULL;
        if (!s || s->depth != -1 || dep < 1 || dep > MAXIDEP || t->full) return;
        sym = rb(leaf + INKIND) == 4 ? rd(leaf + INSYM) : rd(rd(rd(leaf + INC1) + INC2) + INC3);
        nm = sym ? rd(sym + 4) : 0;
        if (!nm || !rstr(nm, t->lname[dep], FNMAX)) strcpy(t->lname[dep], "?");
        key = infnv(dep > 1 ? t->lh[dep - 1] : 0xcbf29ce484222325ULL, t->lname[dep], 0);
        t->lk[dep] = inbump(t, key);
        if (!t->lk[dep]) { if (t->full) out("# c2force inline %s: more than %d sites, the rest not named\n", t->top, INHASH / 2); return; }
        t->lh[dep] = infnv(key, "", t->lk[dep]);
        t->line1[dep] = (int)(rd(tup + LLINE) & 0xffff);  /* the call's line (relative to the function) */
        s->depth = dep; s->lim = (int)stk[INSLIM]; s->seq = ++t->seq;
        s->node = sym && rd(sym + INNODE) && (rd(sym + INFL) & 2) && !(rd(sym + INFL) & 0x10);
        s->dir = infind(t, dep);
        inframe(h, stk);
        return;
    }
    if (pt == 5 && t->nstk && t->stk[t->nstk - 1].depth > 0) {   /* SICT past its depth tests: the node it goes on with */
        InSite *s = &t->stk[t->nstk - 1];
        s->past = 1; s->node = *flocp(&innloc, r, stk) != 0;
        return;
    }
    if (pt == 3 && t->nstk && t->stk[t->nstk - 1].depth > 0) inframe(h, stk);   /* the cost model */
}
static void inexit(int h, Regs *r) {
    int pt = inpt[h]; InThr *t = inme(0); InSite *s = t && t->nstk ? &t->stk[t->nstk - 1] : NULL;
    static char pb[INPATH];                        /* (under the hooks' lock) */
    if (!s) return;
    if (pt == 3) {                                 /* InlCallGraphDecision returned: `yes` overrides a cost-model no */
        s->icgd = r->eax != 0;
        if (s->dir >= 0 && indir[s->dir].yes && !r->eax) { r->eax = 1; s->fyes = 1; }
        return;
    }
    if (pt == 2) {                                 /* SICT returned: `no` keeps the call */
        s->sict = r->eax != 0;
        if (s->dir >= 0 && !indir[s->dir].yes && r->eax) { r->eax = 0; s->fno = 1; }
        return;
    }
    if (pt == 4) {                                 /* ConsiderCandidate returned: the site's outcome */
        int fin = r->eax != 0, own = s->fyes ? 0 : s->sict;
        t->nstk--;
        if (s->depth < 1) return;
        inpath(t, s->depth, pb, sizeof pb);
        out("# c2force inline-site %s %d %s depth %d limit %d line %d cost %s sict %d -> %s\n", t->top, s->seq, pb,
            s->depth, s->lim, t->line1[1], s->icgd < 0 ? "-" : s->icgd ? "yes" : "no", own, fin ? "inline" : "call");
        if (s->dir >= 0) {
            INDir *d = &indir[s->dir];
            if (!d->yes && s->fno)
                out("# c2force %d applied %s inline %s no: c2 inlines it (%s), kept a call\n", d->n, t->top, pb,
                    s->icgd > 0 ? "the cost model said yes" : "before the cost model: __forceinline");
            else if (!d->yes)
                out("# c2force %d same %s inline %s no: already a call (c2's own choice)\n", d->n, t->top, pb);
            else if (fin && s->fyes)
                out("# c2force %d applied %s inline %s yes: inlined (the cost model said no)\n", d->n, t->top, pb);
            else if (fin)
                out("# c2force %d same %s inline %s yes: c2 inlines it already\n", d->n, t->top, pb);
            else if (own || s->fyes)
                out("# c2force %d refused %s inline %s yes: later: a test after the cost model kept the call "
                    "(GetCandidateInsertionPoint / GetInlinee / ShouldInlineInlinee / InlineInlinee: _alloca, the "
                    "callee's frame size, ...)\n", d->n, t->top, pb);
            else if (inprobe ? !s->past : s->node)
                out("# c2force %d refused %s inline %s yes: depth: rejected before the cost model (depth %d, limit "
                    "%d: #pragma inline_depth, or the recursion limit%s)\n", d->n, t->top, pb, s->depth, s->lim,
                    inprobe ? "; or a dllimport callee" : "");
            else if (inprobe && s->node)
                out("# c2force %d refused %s inline %s yes: budget: rejected before the cost model (the caller's IL "
                    "is past c2's inlining budget)\n", d->n, t->top, pb);
            else
                out("# c2force %d refused %s inline %s yes: il-path: the callee is not compiled yet (a call-graph "
                    "back edge%s): c2 decides on its IL size and a dllimport test, which are not forced\n", d->n, t->top,
                    pb, inprobe ? ", or its bottom-up information not deterministic to read on this thread" : "");
        }
    }
}

/* c2force scratch picks (ticket T32, docs/c2/c2force.md "Scratch"): RegAssign's register for a named tmpreg (regalloc.md
 * section 6), as an oracle. Directive `scratch FUNC tN[#k] REG [keep]`: temp tN (SYM+0x1c; #k: its k-th pick) gets REG.
 * The point is RegAssign's preference test (after the preference is derived, before the cursor is read): REG becomes
 * the temp's preferred register when RegAssign's own preference test would take it: REG is eax..edi but not esp,
 * free in _RegMap, in regAvail, not esi / edi / ebp for a byte temp (SYM+5 & 0x80), and the temp is not in
 * _BvConflicts[REG]; then RegAssign itself takes it. Unless `keep`, a pick of eax / ecx / edx also moves the cursor
 * (_NextIntPos) to the entry after REG, as a rotation pick that took REG does, so the later rotation picks run in
 * the phase that pick gives. Refused: class (not an integer temp), reserved, busy (another symbol holds REG here),
 * byte, conflict. The cfg:
 *     fscratch <hook id> <tmp loc> <leaf loc> <_RegMap> <regAvail> <_BvConflicts> <_RegSym> <_NextIntPos> <_IntPhysRegs> */
#define MAXFC 512
typedef struct { int n; const char *func; unsigned long tmp; int nth; int reg; int keep; int seen; } FCDir;
static FCDir fcdir[MAXFC]; static int nfcdir;
static int FCHOOKID = -1, FCHOOK = -1;
static FLoc fctmp, fcleaf;
static DWORD FC_REGMAP, FC_AVAIL, FC_CONF, FC_REGSYM, FC_NEXT, FC_LIST, fcstride;
static char fcfunc[FNMAX];
static void fcload(char *line, int n) {           /* scratch FUNC tN[#k] REG [keep] */
    char fn[FNMAX], t[64], rg[16], kw[16], *h; FCDir *d; int na;
    for (h = strchr(line, '#'); h; h = strchr(h + 1, '#'))
        if (h > line && (h[-1] == ' ' || h[-1] == '\t')) { *h = 0; break; }
    kw[0] = 0;
    na = sscanf(line, "scratch %" FNS "s %63s %15s %15s", fn, t, rg, kw);
    if (nfcdir >= MAXFC || na < 3 || t[0] != 't' || !isdigit((unsigned char)t[1]) || (na == 4 && strcmp(kw, "keep"))) {
        out("# c2force %d bad\n", n); return;
    }
    d = &fcdir[nfcdir];
    memset(d, 0, sizeof *d);
    d->n = n; d->func = fnkeep(fn);
    d->tmp = strtoul(t + 1, &h, 10);
    d->nth = *h == '#' ? atoi(h + 1) : 0;
    d->reg = fregnum(rg);
    d->keep = na == 4;
    if (d->reg < 1 || d->reg > 8) { out("# c2force %d bad\n", n); return; }
    nfcdir++;
    out("# c2force %d directive scratch %s t%lu %d %s%s\n", n, d->func, d->tmp, d->nth, fregname(d->reg), d->keep ? " keep" : "");
}
static DWORD fcsym(int reg) {                     /* &_RegSym[reg]: the entry whose +0x1c is reg (stride found once) */
    DWORD s, b = FC_REGSYM + delta;
    if (!fcstride)
        for (s = 0x20; s <= 0x100; s += 4)
            if (rd(b + s + 0x1c) == 1 && rd(b + 2 * s + 0x1c) == 2 && rd(b + 3 * s + 0x1c) == 3) { fcstride = s; break; }
    return fcstride ? b + fcstride * (DWORD)reg : 0;
}
static int FC_PREF = 0x30;
static void force_scratch(Regs *r, DWORD *stk) {
    char fn[FNMAX], who[96]; DWORD tmp, leaf, id, rs, cur, hold; int i, ty, k, cr = 0, done = 0, pass;
    if (!nfcdir || !fcurname(fn, sizeof fn)) return;
    if (strcmp(fn, fcfunc)) { strcpy(fcfunc, fn); for (i = 0; i < nfcdir; i++) fcdir[i].seen = 0; }
    tmp = *flocp(&fctmp, r, stk); leaf = *flocp(&fcleaf, r, stk);
    if (!tmp) return;
    id = rd(tmp + 0x1c);
    for (pass = 0; pass < 2 && !done; pass++)   /* FPICKS: a line's own #k first, then a plain line */
    for (i = 0; i < nfcdir; i++) {
        FCDir *d = &fcdir[i];
        const char *w = NULL; char wb[200];
        if (d->tmp != id || (strcmp(d->func, fn) && !(fn[0] == '_' && !strcmp(d->func, fn + 1)))) continue;
        if (!pass) d->seen++;   /* every line of the name counts each sighting (FPICKS) */
        if (done || !FPICKS(d, pass)) continue;
        done = 1;
        ty = leaf ? (int)(rd(leaf + 0xa) & 0xffff) : 0;
        cur = rd(FC_NEXT + delta);
        cr = cur ? (int)rd(cur) : 0;
        hold = rd(FC_REGMAP + delta + 4 * d->reg);
        rs = fcsym(d->reg);
        if (!rs) w = "layout (_RegSym not found as read: wrong build offsets?)";
        else if (!((ty >> 12) == 1 || (ty >> 12) == 2 || (ty >> 12) == 6)) w = "class (not an integer temp)";
        else if (d->reg == 5 || (FC_AVAIL && !rd(FC_AVAIL + delta + 4 * d->reg)) || (d->reg == 6 && EBPOK && !rd(EBPOK + delta))) w = "reserved (esp, or not in regAvail: ebx / ebp taken by the function)";
        else if ((rb(tmp + 5) & 0x80) && d->reg >= 6) w = "byte (a byte temp: eax ecx edx ebx only)";
        else if (hold) {
            who[0] = 0;
            if (hold == rs) strcpy(who, "a value Color put there, live into the block,");
            else if (rb(hold + 4) == 3 || !rd(hold)) _snprintf(who, sizeof who, "t%lu", rd(hold + 0x1c));
            else fgrname((DWORD)&hold, who, sizeof who);
            who[sizeof who - 1] = 0;
            _snprintf(wb, sizeof wb, "busy (%s holds %s here)", who, fregname(d->reg)); wb[sizeof wb - 1] = 0; w = wb;
        }
        else if (fsbit(rd(FC_CONF + delta + 4 * d->reg), (int)id))
            w = "conflict (REG is defined bare, clobbered by a call, or holds a value whose last use comes while the temp lives)";
        if (w) {
            out("# c2force %d refused %s t%lu #%d cur %s pref %s want %s: %s\n", d->n, fn, id, d->seen, fregname(cr),
                rd(tmp + FC_PREF) ? fregname((int)rd(rd(tmp + FC_PREF) + 0x1c)) : "-", fregname(d->reg), w);
            continue;
        }
        out("# c2force %d applied %s t%lu #%d cur %s pref %s -> %s%s\n", d->n, fn, id, d->seen, fregname(cr),
            rd(tmp + FC_PREF) ? fregname((int)rd(rd(tmp + FC_PREF) + 0x1c)) : "-", fregname(d->reg), d->keep ? " keep" : "");
        *(DWORD *)(tmp + FC_PREF) = rs;
        if (!d->keep && d->reg <= 3 && FC_LIST) {      /* as a rotation pick of REG: the cursor after it */
            DWORD l = FC_LIST + delta;
            for (k = 0; k < 3 && (int)rd(l + 4 * k) != d->reg; k++) ;
            if (k < 3) *(DWORD *)(FC_NEXT + delta) = l + 4 * ((k + 1) % 3);
        }
    }
}

/* ---- c2feed: replace a function's IL at Lower's entry with IL read from a file (tools/c2feed.py,
 * docs/c2/c2feed.md). The cfg line `ipoint <hook id>` names the hook on @Lower@4; the file is %C2FEED%:
 *     func <decorated name>        the function (exact name; others compile as usual)
 *     mode dump | fg | feed        dump: log the stream as FIL ("# F " lines); fg: only rebuild the flow graph;
 *                                  feed: replace the stream between ENTRY and EXIT with the FIL lines that follow
 *     copy <what>                  feed: also take these fields from the old tuple of the same ordinal (round trip
 *                                  checks): ext (pointer words of an instruction's tail), region
 * FIL (one stream tuple a line; ordinals count the old stream's tuples of that class in stream order):
 *     L <n>                        a new label n (labels are numbered in order of their L lines)
 *     P <ord> <op>                 the old pragma <ord> (reused, not copied)
 *     I <ord> <kind> <op> <ty> <ifl> <line> <w0c> <w18> <w1c> <w20> [ext words] | dst leaves | src leaves
 *     R <n> <i>..                  label n's refs list: the branches (instruction index i in this FIL) in order
 *     C <i> <j>..                  instruction i's cond-setter list (instruction indexes, list order)
 * A leaf: K.OP.TY.W0C.W10.F14[.payload]; F14 = the word at +0x14 (lflags, lflags2, ..); payload words per kind,
 * a symbol as hN (the Nth distinct symbol of the old stream), xRVA (inside c2.dll), LN (label N's symbol), 0; a memory
 * leaf's base and index are nested in ( ); ^dNb / ^sNi: the same object as dst/src N's base / index. */
static int IHOOKID = -1, IHOOK = -1;
static DWORD FD_ALLOC = 0x10bf0a00, FD_FGB = 0x10b26b40, FD_NEWLAB = 0x10bbe280, FD_BRL = 0x10bf2c80, FD_TMP = 0x10bef6c0, FD_EQV = 0x10befa00, FD_PROM = 0;
static DWORD FD_IMGSZ = 0x400000, FD_LABOP = 0x2f2;   /* OPLABEL (15.00: 0x33d) */
static DWORD fd_res;
static DWORD fd_alloc(int kind) {
    DWORD fn = FD_ALLOC + delta; BYTE k = (BYTE)kind;
    __asm pushad
    __asm mov bl, k
    __asm mov eax, fn
    __asm call eax
    __asm mov fd_res, eax
    __asm popad
    return fd_res;
}
static DWORD fd_newlabel(void) {
    DWORD fn = FD_NEWLAB + delta;
    __asm pushad
    __asm mov eax, fn
    __asm call eax
    __asm mov fd_res, eax
    __asm popad
    return fd_res;
}
static void fd_fgbuild(DWORD func) {
    DWORD fn = FD_FGB + delta;
    __asm pushad
    __asm mov esi, func
    __asm mov eax, fn
    __asm call eax
    __asm popad
}
static void fd_brlist(DWORD lab, DWORD br) {   /* TupAddToBranchList(eax = label, [esp+4] = branch), ret 4 */
    DWORD fn = FD_BRL + delta;
    __asm pushad
    __asm push br
    __asm mov eax, lab
    __asm mov ecx, fn
    __asm call ecx
    __asm popad
}
#define FDMAX 65536
static DWORD fd_sym[FDMAX]; static int fd_nsym;          /* the old stream's distinct symbols, first-seen order */
static DWORD fd_old[FDMAX]; static int fd_nold;          /* old instructions, stream order */
static DWORD fd_oprag[4096]; static int fd_noprag;       /* old pragmas */
static DWORD fd_olab[FDMAX]; static int fd_nolab;        /* old labels */
static DWORD fd_new[FDMAX]; static int fd_nnew;          /* new instructions, FIL order */
static DWORD fd_nlab[FDMAX]; static int fd_nnlab;        /* new label tuples */
static DWORD fd_nsy[FDMAX]; static int fd_nnsy;          /* new temps (N lines), made by SymMakeTmpReg */
static DWORD fd_eqv(DWORD ebase, DWORD ety, DWORD esz, DWORD eoff) {   /* SymMakeEquiv(ecx = base, edx = type, size, offset) */
    DWORD fn = FD_EQV + delta;
    __asm pushad
    __asm push eoff
    __asm push esz
    __asm mov ecx, ebase
    __asm mov edx, ety
    __asm mov eax, fn
    __asm call eax
    __asm mov fd_res, eax
    __asm popad
    return fd_res;
}
static DWORD fd_tmp(WORD ty) {                        /* SymMakeTmpReg(di = type) */
    DWORD fn = FD_TMP + delta, t = ty;
    __asm pushad
    __asm mov edi, t
    __asm mov eax, fn
    __asm call eax
    __asm mov fd_res, eax
    __asm popad
    return fd_res;
}
static DWORD fd_fleaf[16];
static void fd_prom(DWORD sym, WORD ty, DWORD flag) {           /* SymPromoteTmpvar(eax = leaf, [esp+4] = 1): the temp becomes a
                                                       local variable (kind 4, a name), as the optimizer's own do */
    DWORD fn = FD_PROM + delta, lf = (DWORD)fd_fleaf;
    if (!FD_PROM) return;
    memset(fd_fleaf, 0, sizeof fd_fleaf);
    fd_fleaf[2] = sym; *(WORD *)((char *)fd_fleaf + 0x10) = ty;
    __asm pushad
    __asm push flag
    __asm mov eax, lf
    __asm mov ecx, fn
    __asm call ecx
    __asm popad
}
static int fd_bad; static char fd_why[256];
static int fd_inimg(DWORD p) { return p >= imgbase + delta && p < imgbase + delta + FD_IMGSZ; }
static int fd_isheap(DWORD p) { return p >= 0x10000 && !fd_inimg(p) && p < 0x80000000; }
static int fd_symid(DWORD s, int add) {
    int i;
    for (i = 0; i < fd_nsym; i++) if (fd_sym[i] == s) return i;
    if (!add || fd_nsym >= FDMAX) return -1;
    fd_sym[fd_nsym] = s; return fd_nsym++;
}
static int fd_labidx(DWORD t) { int i; for (i = 0; i < fd_nolab; i++) if (fd_olab[i] == t) return i; return -1; }
static int fd_oldidx(DWORD t) { int i; for (i = 0; i < fd_nold; i++) if (fd_old[i] == t) return i; return -1; }
static void fd_noteleafsyms(DWORD l, int depth) {     /* first-seen order of every symbol a leaf names */
    BYTE k = kindof(l);
    if (!l || depth > 4) return;
    if (k == 1) { fd_symid(rd(l + 0x18), 1); if (!fd_inimg(rd(l + 0x1c))) fd_symid(rd(l + 0x1c), 1); }
    else if (k == 2 || k == 3 || k == 4) fd_symid(rd(l + 0x18), 1);
    else if (k == 5 || k == 6) {
        if (rd(l + 0x24)) fd_symid(rd(l + 0x24), 1);
        fd_noteleafsyms(rd(l + 0x2c), depth + 1); fd_noteleafsyms(rd(l + 0x30), depth + 1);
    }
}
static void fd_scan(DWORD first) {                    /* the old stream's tuples and symbols, in order */
    DWORD t, l; int n = 0, side;
    fd_nsym = fd_nold = fd_noprag = fd_nolab = 0;
    for (t = first; t && n++ < 1000000; t = rd(t)) {
        BYTE k = kindof(t);
        if (k == 24) {                                 /* ENTRY: the formal parameters (unused ones are in no leaf) */
            int q = 0;
            for (l = rd(t + 0x24); l && q < 256; l = rd(l), q++) {
                BYTE lk = kindof(l);
                if (lk >= 1 && lk <= 4) fd_noteleafsyms(l, 0);
            }
        }
        if (k == 27 && fd_nolab < FDMAX) fd_olab[fd_nolab++] = t;
        else if (k == 23 && fd_noprag < 4096) fd_oprag[fd_noprag++] = t;
        else if (k >= 13 && k <= 22 && (rb(t + 9) & 1) && fd_nold < FDMAX) {
            fd_old[fd_nold++] = t;
            for (side = 0; side < 2; side++)
                for (l = rd(t + (side ? 0x28 : 0x2c)); l; l = rd(l)) fd_noteleafsyms(l, 0);
        }
        if (k == 25) break;                            /* EXIT */
    }
}
static void fd_osym(DWORD s) {
    int i;
    if (!s) { out("0"); return; }
    if (fd_inimg(s)) { out("x%x", s - delta - imgbase); return; }
    if (labtup(s) && (i = fd_labidx(labtup(s))) >= 0) { out("L%d", i); return; }
    i = fd_symid(s, 0);
    if (i >= 0) out("h%d", i); else out("p%x", s);
}
static DWORD fd_mems[2][16][2];   /* per side and position: a memory leaf's base and index (for ^ references) */
static int fd_mirror(DWORD l) {   /* is l the base / index of a memory leaf of this instruction? print it */
    int s, i, j;
    for (s = 0; s < 2; s++) for (i = 0; i < 16; i++) for (j = 0; j < 2; j++)
        if (fd_mems[s][i][j] == l) { out("^%c%d%c", s ? 's' : 'd', i, j ? 'i' : 'b'); return 1; }
    return 0;
}
static void fd_oleaf(DWORD l, int depth) {
    BYTE k = kindof(l);
    out("%d.%x.%x.%x.%x.%x", k, rd(l + 4), rd(l + 8) >> 16, rd(l + 0xc), rd(l + 0x10), rd(l + 0x14));
    switch (k) {
    case 1: out("."); fd_osym(rd(l + 0x18)); out("."); fd_osym(rd(l + 0x1c)); break;
    case 2: case 3: case 4: out("."); fd_osym(rd(l + 0x18)); out(".%x", rd(l + 0x1c)); break;
    case 7: out(".%x.%x", rd(l + 0x18), rd(l + 0x1c)); break;
    case 9: out(".%x.%x.%x", rd(l + 0x18), rd(l + 0x1c), rd(l + 0x20)); break;
    case 10: case 11: case 12: out(".%x", rd(l + 0x18)); break;
    case 5: case 6:
        out(".%x.%x.%x.", rd(l + 0x18), rd(l + 0x1c), rd(l + 0x20)); fd_osym(rd(l + 0x24)); out(".%x.", rd(l + 0x28));
        if (rd(l + 0x2c) && depth < 4) { out("("); fd_oleaf(rd(l + 0x2c), depth + 1); out(")"); } else out("-");
        out(".");
        if (rd(l + 0x30) && depth < 4) { out("("); fd_oleaf(rd(l + 0x30), depth + 1); out(")"); } else out("-");
        break;
    default: fd_bad = 1; _snprintf(fd_why, sizeof fd_why, "leaf kind %d", k);
    }
}
static int fd_size(int k) {
    static const int sz[32] = { 12, 32, 32, 32, 32, 52, 52, 32, 28, 36, 28, 28, 28, 48, 48, 64, 52, 52, 60, 64, 64,
                                52, 56, 40, 44, 36, 44, 56, 44, 24, 32, 16 };
    return k >= 0 && k < 32 ? sz[k] : 0;
}
static void fd_dump(DWORD first) {
    DWORD t, l, x; int n = 0, i, j, side, w;
    fd_scan(first);
    fd_bad = 0;
    out("# F begin\n");
    for (i = 0; i < fd_nsym; i++) {                    /* the symbol table: kind byte, key, name */
        char c[80]; DWORD s = fd_sym[i];
        out("# F Y h%d %x %x ", i, rb(s + SKIND), rd(s + SNUM));
        /* a function's symbol: +0 is the next symbol, +4 its own name (read first: +0's name would be the neighbour's) */
        if (!(rb(s + 4) & 3) && rd(s + 4) > 0x10000 && rstr(rd(s + 4), c, sizeof c) &&
            (c[0] == '_' || c[0] == '?' || c[0] == '@' || isalpha((BYTE)c[0]))) out("%s", c);
        else if (rd(s + SNAME) && rstr(rd(rd(s + SNAME) + SNSTR), c, sizeof c)) out("%s", c);
        else out("-");
        {   DWORD r0 = rd(s + 8);                         /* an alias's root symbol (equivalence), when another */
            if (r0 && r0 != s && !fd_inimg(r0) && rd(r0 + SNAME) && rstr(rd(rd(r0 + SNAME) + SNSTR), c, sizeof c))
                out(" root=%s off=%x", c, rd(s + 0x24) - rd(r0 + 0x24));
            else if (getenv("C2FEED_SYMDBG") && (rb(s + SKIND) == 3 || rb(s + SKIND) == 4 && rd(s + SNUM)) && (out(" W"), 1) && fd_symwords(s))
                ;
            else if (getenv("C2FEED_SYMDBG") && rb(s + SKIND) == 3)
                out(" r8=%d o24=%x s20=%x w14=%x w18=%x w1c=%x w28=%x", r0 == s ? -2 : fd_symid(r0, 0), rd(s + 0x24), rd(s + 0x20),
                    rd(s + 0x14) ? 1 : 0, rd(s + 0x18), rd(s + 0x1c), rd(s + 0x28));
        }
        if ((rb(s + SKIND) == 4 || rb(s + SKIND) == 5) && rd(s + SNUM)) out(" ty=%x", rd(s + 0x10) & 0xffff);   /* a variable's type: its size with it */
        out("\n");
        if (rb(s + SKIND) == 3) out("# F D h%d %d\n", i, rd(s + 0x14) ? fd_oldidx(rd(s + 0x14)) : -1);   /* a temp's def */
    }
    for (t = first; t && n++ < 1000000; t = rd(t)) {
        BYTE k = kindof(t);
        if (k == 26) continue;
        if (k == 24) { out("# F E\n"); continue; }
        if (k == 25) { out("# F X\n"); break; }
        if (k == 27) {                                   /* label: its symbol's bytes +0x2c..+0x4b but the label pointer and ref count */
            DWORD ls = rd(t + 0x24);
            out("# F L %d", fd_labidx(t));
            for (i = 0x2c; i <= 0x4b; i++) if ((i < 0x33 || i > 0x36) && (i < 0x3b || i > 0x3e)) out(" %x", rb(ls + i));
            out("\n"); continue;
        }
        if (k == 23) {
            for (i = 0; i < fd_noprag && fd_oprag[i] != t; i++) ;
            out("# F P %d %x\n", i, rd(t + 4)); continue;
        }
        if (!(k >= 13 && k <= 22) || !(rb(t + 9) & 1)) { fd_bad = 1; _snprintf(fd_why, sizeof fd_why, "tuple kind %d", k); continue; }
        if (k == 21 || k == 22) { fd_bad = 1; _snprintf(fd_why, sizeof fd_why, "instruction kind %d op %x", k, rd(t + 4)); }
        out("# F I %d %d %x %x %x %x %x %x %x %x", fd_oldidx(t), k, rd(t + 4), rd(t + 8) >> 16, rb(t + 9), rd(t + 0x14) & 0xffff,
            rd(t + 0xc), rd(t + 0x18), rd(t + 0x1c), rd(t + 0x20));
        for (w = 0x30; w < fd_size(k); w += 4) {
            x = rd(t + w);
            if (k == 18 && w == 0x30) out(" c");                     /* cond-setter list: the C line */
            else if (k == 20 && w == 0x30) out(" L%d", fd_labidx(x));  /* the default label */
            else if (k == 20 && w == 0x34) out(" s");                  /* the case list: W lines */
            else if (fd_isheap(x)) out(" p%x", x); else out(" %x", x);
        }
        memset(fd_mems, 0, sizeof fd_mems);
        for (side = 0; side < 2; side++)
            for (i = 0, l = rd(t + (side ? 0x28 : 0x2c)); l && i < 16; i++, l = rd(l)) {
                BYTE lk = kindof(l);
                if (lk == 5 || lk == 6) { fd_mems[side][i][0] = rd(l + 0x2c); fd_mems[side][i][1] = rd(l + 0x30); }
            }
        for (side = 0; side < 2; side++) {
            out(" |");
            for (i = 0, l = rd(t + (side ? 0x28 : 0x2c)); l && i < 64; i++, l = rd(l)) {
                out(" ");
                if (!fd_mirror(l)) fd_oleaf(l, 0);
            }
        }
        out("\n");
        if (k == 20) {                                   /* W <switch> <case#> <+0xc> <+0x10> <label>: its cases */
            for (j = 0, l = rd(t + 0x34); l && j < 4096; j++, l = rd(l))
                out("# F W %d %d %x %x %d\n", fd_oldidx(t), j, rd(l + 0xc), rd(l + 0x10), fd_labidx(rd(l + 0x14)));
        }
        if (k == 18 && rd(t + 0x30)) {
            out("# F C %d", fd_oldidx(t));
            for (j = 0, l = rd(t + 0x30); l && j < 64; j++, l = rd(l)) out(" %d", fd_oldidx(rd(l + 0xc)));
            out("\n");
        }
    }
    for (i = 0; i < fd_nolab; i++) {                   /* each label's refs, in list order */
        out("# F R %d", i);
        for (j = 0, l = rd(fd_olab[i] + 0x28); l && j < 4096; j++, l = rd(l)) {
            DWORD r1 = rd(l + 0xc);
            if (r1 && kindof(r1) == 30) {                /* a switch case: w<switch>.<case#> */
                DWORD sw = rd(r1 + 0x18), c1; int ci = 0;
                for (c1 = rd(sw + 0x34); c1 && c1 != r1 && ci < 4096; c1 = rd(c1)) ci++;
                out(" w%d.%d", fd_oldidx(sw), ci);
            } else out(" %d", fd_oldidx(r1));
        }
        out("\n");
    }
    if (fd_bad) out("# F unsupported %s\n", fd_why);
    out("# F end\n");
}

/* ---- feed */
static char *fd_text; static int fd_tlen;
static char fd_fname[FNMAX], fd_mode[16];
static int fd_cpext, fd_cpreg, fd_nofg;
static const char *fd_sec;                             /* the current function's section of the feed file */
static void fd_load(void) {
    char path[MAX_PATH]; FILE *fp; long sz; char *p, *e;
    fd_text = NULL;
    if (!GetEnvironmentVariableA("C2FEED", path, sizeof path)) return;
    fp = fopen(path, "rb");
    if (!fp) return;
    fseek(fp, 0, SEEK_END); sz = ftell(fp); fseek(fp, 0, SEEK_SET);
    fd_text = (char *)malloc(sz + 1);
    fd_tlen = (int)fread(fd_text, 1, sz, fp); fd_text[fd_tlen] = 0;
    fclose(fp);
    for (p = fd_text; p && *p; p = e ? e + 1 : NULL) {           /* header lines */
        e = strchr(p, '\n');
        if (!strncmp(p, "func ", 5)) { if (!fd_fname[0]) sscanf(p, "func %" FNS "s", fd_fname); }
        else if (!strncmp(p, "mode ", 5)) sscanf(p, "mode %15s", fd_mode);
        else if (!strncmp(p, "copy ext", 8)) fd_cpext = 1;
        else if (!strncmp(p, "copy region", 11)) fd_cpreg = 1;
        else if (!strncmp(p, "nofg", 4)) fd_nofg = 1;     /* leave the old flow graph (only its first block's tuple stays) */
    }
}
static DWORD fd_xsym(const char **pp) {                /* a symbol reference */
    const char *p = *pp; unsigned long v = 0; char *q;
    if (*p == '0') { *pp = p + 1; return 0; }
    if (*p == 'x') { v = strtoul(p + 1, &q, 16); *pp = q; return v + imgbase + delta; }
    if (*p == 'h') { v = strtoul(p + 1, &q, 10); *pp = q; if ((int)v >= fd_nsym) { fd_bad = 1; strcpy(fd_why, "symbol id"); return 0; } return fd_sym[v]; }
    if (*p == 'L') { v = strtoul(p + 1, &q, 10); *pp = q; if ((int)v >= fd_nnlab || !fd_nlab[v]) { fd_bad = 1; strcpy(fd_why, "label id"); return 0; } return rd(fd_nlab[v] + 0x24); }
    if (*p == 'n') { v = strtoul(p + 1, &q, 10); *pp = q; if ((int)v >= fd_nnsy || !fd_nsy[v]) { fd_bad = 1; strcpy(fd_why, "new symbol id"); return 0; } return fd_nsy[v]; }
    if (*p == 'p') { strtoul(p + 1, &q, 16); *pp = q; fd_bad = 1; strcpy(fd_why, "heap pointer in a leaf"); return 0; }
    fd_bad = 1; _snprintf(fd_why, sizeof fd_why, "symbol ref at '%.20s'", p); return 0;
}
static unsigned long fd_hex(const char **pp) { char *q; unsigned long v = strtoul(*pp, &q, 16); *pp = q; return v; }
static int fd_dot(const char **pp) { if (**pp == '.') { (*pp)++; return 1; } fd_bad = 1; _snprintf(fd_why, sizeof fd_why, "expected . at '%.20s'", *pp); return 0; }
static DWORD fd_leaf(const char **pp, int depth) {
    const char *p = *pp; DWORD l; int k; char *q;
    k = (int)strtol(p, &q, 10); p = q;
    if (k < 1 || k > 12 || depth > 4) { fd_bad = 1; _snprintf(fd_why, sizeof fd_why, "leaf at '%.20s'", *pp); return 0; }
    l = fd_alloc(k);
    fd_dot(&p); *(DWORD *)(l + 4) = fd_hex(&p);
    fd_dot(&p); *(WORD *)(l + 0xa) = (WORD)fd_hex(&p);
    fd_dot(&p); *(DWORD *)(l + 0xc) = fd_hex(&p);
    fd_dot(&p); *(DWORD *)(l + 0x10) = fd_hex(&p);
    fd_dot(&p); *(DWORD *)(l + 0x14) = fd_hex(&p);
    switch (k) {
    case 1: {
        DWORD vs, bs;
        fd_dot(&p); vs = *(DWORD *)(l + 0x18) = fd_xsym(&p); fd_dot(&p); bs = *(DWORD *)(l + 0x1c) = fd_xsym(&p);
        (void)vs; (void)bs;
        break;
    }
    case 2: case 3: case 4: fd_dot(&p); *(DWORD *)(l + 0x18) = fd_xsym(&p); fd_dot(&p); *(DWORD *)(l + 0x1c) = fd_hex(&p); break;
    case 7: fd_dot(&p); *(DWORD *)(l + 0x18) = fd_hex(&p); fd_dot(&p); *(DWORD *)(l + 0x1c) = fd_hex(&p); break;
    case 9: fd_dot(&p); *(DWORD *)(l + 0x18) = fd_hex(&p); fd_dot(&p); *(DWORD *)(l + 0x1c) = fd_hex(&p);
            fd_dot(&p); *(DWORD *)(l + 0x20) = fd_hex(&p); break;
    case 10: case 11: case 12: fd_dot(&p); *(DWORD *)(l + 0x18) = fd_hex(&p); break;
    case 5: case 6:
        fd_dot(&p); *(DWORD *)(l + 0x18) = fd_hex(&p);
        fd_dot(&p); *(DWORD *)(l + 0x1c) = fd_hex(&p);
        fd_dot(&p); *(DWORD *)(l + 0x20) = fd_hex(&p);
        fd_dot(&p); *(DWORD *)(l + 0x24) = fd_xsym(&p);
        fd_dot(&p); *(DWORD *)(l + 0x28) = fd_hex(&p);
        fd_dot(&p);
        if (*p == '(') { p++; *(DWORD *)(l + 0x2c) = fd_leaf(&p, depth + 1); if (*p == ')') p++; } else if (*p == '-') p++;
        fd_dot(&p);
        if (*p == '(') { p++; *(DWORD *)(l + 0x30) = fd_leaf(&p, depth + 1); if (*p == ')') p++; } else if (*p == '-') p++;
        break;
    default: fd_bad = 1; strcpy(fd_why, "leaf kind");
    }
    *pp = p;
    return l;
}
static int fd_symwords(DWORD s) { int j; for (j = 0; j < 0x40; j += 4) { DWORD v = rd(s + j); if (v == s) out(" self"); else out(" %x", v); } return 0; }
static int fd_setbb = 1;
static void fd_feed(DWORD func, DWORD first) {
    const char *p, *e; DWORD entry = 0, exitt = 0, t, last, l, prevl, reg0 = 0; int n, i, j, side, nfil = 0, ncopied = 0;
    static int newat[FDMAX];
    fd_scan(first);
    fd_bad = 0; fd_nnew = fd_nnlab = 0;
    for (t = first, n = 0; t && n++ < 1000000; t = rd(t)) {
        if (kindof(t) == 24 && !entry) entry = t;
        if (kindof(t) == 25) { exitt = t; break; }
    }
    if (!entry || !exitt) { out("# c2feed error no ENTRY / EXIT\n"); return; }
    for (i = 0; i < fd_nold && !reg0; i++) reg0 = rd(fd_old[i] + 0x18);
    /* pass 0: refuse before anything is made (a half-made function breaks the ones compiled after it) */
    for (p = fd_sec; p && *p && strncmp(p, "func ", 5); p = e ? e + 1 : NULL) {
        const char *b, *q2;
        e = strchr(p, '\n');
        if (p[0] != 'I' || p[1] != ' ') continue;
        q2 = strchr(p, '|'); if (e && q2 > e) q2 = e;
        for (b = p; q2 && b < q2; b++)
            if (b[0] == ' ' && b[1] == 'p' && isxdigit((BYTE)b[2]) && !fd_cpext) {
                out("# c2feed error a pointer word needs `copy ext` (refused before any change)\n"); return;
            }
        {   int ord = atoi(p + 2), k2 = atoi(strchr(p + 2, ' ') + 1);
            if (k2 == 15 && fd_cpext && (ord < 0 || ord >= fd_nold || kindof(fd_old[ord]) != 15)) {
                out("# c2feed error call %d has no skeleton call to take its signature from\n", ord); return;
            }
        }
    }
    /* pass 1: labels, by their numbers; new temps */
    fd_nnsy = 0;
    for (p = fd_sec; p && *p && strncmp(p, "func ", 5); p = e ? e + 1 : NULL) {
        e = strchr(p, '\n');
        if (p[0] == 'N' && p[1] == ' ') {               /* N <id> <type>: a new temp */
            char *q; WORD nty; i = (int)strtol(p + 2, &q, 10);
            if (i >= 0 && i < FDMAX) {
                while (fd_nnsy <= i) fd_nsy[fd_nnsy++] = 0;
                nty = (WORD)strtoul(q, &q, 16);
                fd_nsy[i] = fd_tmp(nty);
                *(DWORD *)(fd_nsy[i] + 0x14) = 0;
                while (*q == ' ') q++;
                if (*q == 'v') fd_prom(fd_nsy[i], nty, q[1] == '1');  /* N <id> <type> v: a local variable */
            }
            continue;
        }
        if (p[0] == 'L' && p[1] == ' ') {
            DWORD s, lt; i = atoi(p + 2);
            if (i < 0 || i >= FDMAX) continue;
            while (fd_nnlab <= i) fd_nlab[fd_nnlab++] = 0;
            if (fd_nlab[i]) continue;
            s = fd_newlabel(); lt = fd_alloc(27);
            *(DWORD *)(lt + 4) = FD_LABOP; *(DWORD *)(lt + 0x24) = s; *(DWORD *)(s + 0x33) = lt; *(WORD *)(lt + 0x14) = 0;
            fd_nlab[i] = lt;
            {   /* the old label's symbol bytes, as dumped (the loop-head mark among them) */
                const char *b = p + 2; char *q; int o;
                strtol(b, &q, 10); b = q;
                for (o = 0x2c; o <= 0x4b; o++) {
                    if ((o >= 0x33 && o <= 0x36) || (o >= 0x3b && o <= 0x3e)) continue;
                    while (*b == ' ') b++;
                    if (!isxdigit((BYTE)*b)) break;
                    *(BYTE *)(s + o) = (BYTE)strtoul(b, &q, 16); b = q;
                }
                *(DWORD *)(s + 0x3b) = 0;                  /* refs are counted again by TupAddToBranchList */
            }
        }
    }
    /* pass 1b: V <id> <base> [offset]: new temp <id> is a view of <base> (c2's SymMakeEquiv, as the front end makes them) */
    for (p = fd_sec; p && *p && strncmp(p, "func ", 5); p = e ? e + 1 : NULL) {
        e = strchr(p, '\n');
        if (p[0] == 'V' && p[1] == ' ') {
            char *q; const char *r; DWORD bsym, old, voff = 0; i = (int)strtol(p + 2, &q, 10);
            r = q; while (*r == ' ') r++;
            bsym = fd_xsym(&r);
            while (*r == ' ') r++;
            if (isdigit((BYTE)*r)) voff = (DWORD)strtol(r, &q, 10);     /* V <id> <base> <byte offset in base> */
            if (i < 0 || i >= fd_nnsy || !fd_nsy[i] || !bsym) { fd_bad = 1; strcpy(fd_why, "V line"); break; }
            old = fd_nsy[i];
            fd_nsy[i] = fd_eqv(bsym, *(WORD *)(old + 0x10), rd(old + 0x20), voff);
            *(DWORD *)(fd_nsy[i] + 0x14) = 0;
        }
    }
    /* pass 2: the stream */
    last = entry;
    for (p = fd_sec; p && *p && !fd_bad && strncmp(p, "func ", 5); p = e ? e + 1 : NULL) {
        e = strchr(p, '\n');
        if (p[0] == 'L' && p[1] == ' ') {
            i = atoi(p + 2);
            if (i < 0 || i >= fd_nnlab || !fd_nlab[i]) { fd_bad = 1; strcpy(fd_why, "L line"); break; }
            t = fd_nlab[i];
        } else if (p[0] == 'P' && p[1] == ' ') {
            i = atoi(p + 2);
            if (i < 0 || i >= fd_noprag) { fd_bad = 1; strcpy(fd_why, "P line"); break; }
            t = fd_oprag[i];
        } else if (p[0] == 'I' && p[1] == ' ') {
            int ord, k; unsigned long op, ty, ifl, line, w0c, w18, w1c, w20; char *q;
            const char *s = p + 2;
            ord = (int)strtol(s, &q, 10); s = q;
            k = (int)strtol(s, &q, 10); s = q;
            op = strtoul(s, &q, 16); s = q; ty = strtoul(s, &q, 16); s = q; ifl = strtoul(s, &q, 16); s = q;
            line = strtoul(s, &q, 16); s = q; w0c = strtoul(s, &q, 16); s = q; w18 = strtoul(s, &q, 16); s = q;
            w1c = strtoul(s, &q, 16); s = q; w20 = strtoul(s, &q, 16); s = q;
            if (k < 13 || k > 22) { fd_bad = 1; strcpy(fd_why, "instruction kind"); break; }
            t = fd_alloc(k);
            *(DWORD *)(t + 4) = op; *(BYTE *)(t + 9) = (BYTE)ifl; *(WORD *)(t + 0xa) = (WORD)ty;
            *(DWORD *)(t + 0xc) = w0c; *(WORD *)(t + 0x14) = (WORD)line; *(DWORD *)(t + 0x1c) = w1c; *(DWORD *)(t + 0x20) = w20;
            *(DWORD *)(t + 0x18) = (fd_cpreg && ord >= 0 && ord < fd_nold) ? rd(fd_old[ord] + 0x18) : reg0;
            for (j = 0x30; j < fd_size(k); j += 4) {
                while (*s == ' ') s++;
                if (*s == 'c' || (*s == 's' && (s[1] == ' ' || s[1] == '|'))) { s++; continue; }
                if (*s == 'L') {                         /* a label tuple (a switch's default) */
                    int li = (int)strtol(s + 1, &q, 10); s = q;
                    if (li < 0 || li >= fd_nnlab || !fd_nlab[li]) { fd_bad = 1; strcpy(fd_why, "switch default label"); break; }
                    *(DWORD *)(t + j) = fd_nlab[li]; continue;
                }
                if (*s == 'p') {
                    s++; strtoul(s, &q, 16); s = q;
                    if (fd_cpext && ord >= 0 && ord < fd_nold) { *(DWORD *)(t + j) = rd(fd_old[ord] + j); ncopied++; }
                    else { fd_bad = 1; _snprintf(fd_why, sizeof fd_why, "pointer word +%x of kind %d", j, k); }
                } else { *(DWORD *)(t + j) = strtoul(s, &q, 16); s = q; }
            }
            if (fd_bad) break;
            for (side = 0; side < 2 && !fd_bad; side++) {
                while (*s == ' ') s++;
                if (*s != '|') { fd_bad = 1; _snprintf(fd_why, sizeof fd_why, "expected | at '%.20s'", s); break; }
                s++;
                prevl = 0;
                for (i = 0; !fd_bad; i++) {
                    while (*s == ' ') s++;
                    if (!*s || *s == '\n' || *s == '\r' || *s == '|') break;
                    if (*s == '^') {             /* a mirrored address register: the same object */
                        int sd = s[1] == 's', pos = atoi(s + 2), ix; DWORD m, ml;
                        s += 2; while (isdigit((BYTE)*s)) s++;
                        ix = *s == 'i'; s++;
                        for (m = rd(t + (sd ? 0x28 : 0x2c)), j = 0; m && j < pos; j++) m = rd(m);
                        if (!m) { fd_bad = 1; strcpy(fd_why, "^ ref"); break; }
                        ml = rd(m + (ix ? 0x30 : 0x2c));
                        l = ml;
                    } else l = fd_leaf(&s, 0);
                    if (fd_bad || !l) break;
                    *(DWORD *)l = 0;
                    if (prevl) *(DWORD *)prevl = l; else *(DWORD *)(t + (side ? 0x28 : 0x2c)) = l;
                    prevl = l;
                }
            }
            if (fd_bad) break;
            if (fd_nnew < FDMAX) { newat[fd_nnew] = ord; fd_new[fd_nnew++] = t; }
        } else continue;
        *(DWORD *)last = t; *(DWORD *)(t + 0x10) = last;      /* append */
        last = t; nfil++;
    }
    if (fd_bad) { out("# c2feed error %s (line %d)\n", fd_why, nfil); return; }
    /* pass 3: cond setters and label refs */
    for (p = fd_sec; p && *p && !fd_bad && strncmp(p, "func ", 5); p = e ? e + 1 : NULL) {
        char *q; const char *s;
        e = strchr(p, '\n');
        if (p[0] == 'C' && p[1] == ' ') {
            s = p + 2; i = (int)strtol(s, &q, 10); s = q;
            if (i < 0 || i >= fd_nnew) { fd_bad = 1; strcpy(fd_why, "C line"); break; }
            prevl = 0;
            while (1) {
                while (*s == ' ') s++;
                if (!isdigit((BYTE)*s) && *s != '-') break;
                j = (int)strtol(s, &q, 10); s = q;
                l = fd_alloc(31);
                *(DWORD *)(l + 0xc) = (j >= 0 && j < fd_nnew) ? fd_new[j] : 0;
                if (prevl) *(DWORD *)prevl = l; else *(DWORD *)(fd_new[i] + 0x30) = l;
                prevl = l;
            }
        } else if (p[0] == 'D' && p[1] == ' ') {        /* D <sym ref> <instruction index | -1>: a temp's def */
            DWORD sy; s = p + 2; sy = fd_xsym(&s); j = (int)strtol(s, &q, 10);
            if (!sy || fd_bad) { fd_bad = 1; strcpy(fd_why, "D line"); break; }
            *(DWORD *)(sy + 0x14) = (j >= 0 && j < fd_nnew) ? fd_new[j] : 0;
        } else if (p[0] == 'W' && p[1] == ' ') {        /* W <switch> <case#> <v0c> <v10> <label> */
            int ci, li; unsigned long v0, v1; DWORD sw, nd2, last2;
            s = p + 2; i = (int)strtol(s, &q, 10); s = q; ci = (int)strtol(s, &q, 10); s = q;
            v0 = strtoul(s, &q, 16); s = q; v1 = strtoul(s, &q, 16); s = q; li = (int)strtol(s, &q, 10);
            if (i < 0 || i >= fd_nnew || li < 0 || li >= fd_nnlab || !fd_nlab[li]) { fd_bad = 1; strcpy(fd_why, "W line"); break; }
            sw = fd_new[i]; nd2 = fd_alloc(30);
            *(DWORD *)(nd2 + 0xc) = v0; *(DWORD *)(nd2 + 0x10) = v1; *(DWORD *)(nd2 + 0x14) = fd_nlab[li]; *(DWORD *)(nd2 + 0x18) = sw;
            if (!rd(sw + 0x34)) *(DWORD *)(sw + 0x34) = nd2;
            else { for (last2 = rd(sw + 0x34); rd(last2); last2 = rd(last2)) ; *(DWORD *)last2 = nd2; }
            (void)ci;
        } else if (p[0] == 'R' && p[1] == ' ') {
            s = p + 2; i = (int)strtol(s, &q, 10); s = q;
            if (i < 0 || i >= fd_nnlab || !fd_nlab[i]) { fd_bad = 1; strcpy(fd_why, "R line"); break; }
            while (1) {
                while (*s == ' ') s++;
                if (*s == 'w') {                         /* w<switch>.<case#>: that case node */
                    int si = (int)strtol(s + 1, &q, 10), ci = 0; DWORD c1;
                    s = q; if (*s == '.') { ci = (int)strtol(s + 1, &q, 10); s = q; }
                    if (si < 0 || si >= fd_nnew) { fd_bad = 1; strcpy(fd_why, "R case ref"); break; }
                    for (c1 = rd(fd_new[si] + 0x34); c1 && ci > 0; c1 = rd(c1)) ci--;
                    if (!c1) { fd_bad = 1; strcpy(fd_why, "R case ref"); break; }
                    fd_brlist(fd_nlab[i], c1); continue;
                }
                if (!isdigit((BYTE)*s)) break;
                j = (int)strtol(s, &q, 10); s = q;
                if (j < 0 || j >= fd_nnew) { fd_bad = 1; strcpy(fd_why, "R ref"); break; }
                fd_brlist(fd_nlab[i], fd_new[j]);
            }
        }
    }
    if (fd_bad) { out("# c2feed error %s\n", fd_why); return; }
    *(DWORD *)last = exitt; *(DWORD *)(exitt + 0x10) = last;  /* splice: ENTRY .. new .. EXIT */
    {   /* +0x24 is the instruction's block at Lower; in the global optimizer it is a symbol (CSE's condition) */
        const char *at = getenv("C2FEED_AT");
        fd_setbb = !at || !*at || strstr(at, "Lower") != NULL;
    }
    if (!fd_nofg) fd_fgbuild(func);
    for (t = first, n = 0, l = 0; t && n++ < 1000000; t = rd(t)) {   /* each new instruction's block */
        BYTE k = kindof(t);
        if (k == 26) l = rd(t + 0x20);
        else if (k >= 13 && k <= 22 && !rd(t + 0x24) && fd_setbb) *(DWORD *)(t + 0x24) = l;
        if (k == 25) break;
    }
    out("# c2feed fed %d tuples (%d labels, %d copied words)\n", nfil, fd_nnlab, ncopied);
    if (getenv("C2FEED_SYMDBG")) { for (i = 0; i < FDMAX && fd_nsy[i]; i++) { out("# NW n%d", i); fd_symwords(fd_nsy[i]); out("\n"); } }
}
static void feed_point(Regs *r, DWORD *stk) {
    char nm[FNMAX]; DWORD f, g, b, first;
    const char *p, *e; int n;
    if (!fd_text || !fcurname(nm, sizeof nm)) return;
    fd_sec = NULL;
    for (p = fd_text; p && *p && !fd_sec; p = e ? e + 1 : NULL) {      /* this function's section, or `func *` */
        e = strchr(p, '\n');
        if (strncmp(p, "func ", 5)) continue;
        n = e ? (int)(e - p - 5) : (int)strlen(p + 5);
        while (n > 0 && (p[5 + n - 1] == '\r' || p[5 + n - 1] == ' ')) n--;
        if ((n == 1 && p[5] == '*') || (n == (int)strlen(nm) && !strncmp(p + 5, nm, n))) fd_sec = e ? e + 1 : p + strlen(p);
    }
    if (!fd_sec) return;
    if (!strcmp(fd_mode, "dump")) out("# F func %s\n", nm);
    f = rd(CURFUNC + delta); g = f ? rd(f + 8) : 0; b = g ? rd(g) : 0; first = b ? rd(b + 0x1c) : 0;
    if (!first) { out("# c2feed error no stream\n"); return; }
    if (!strcmp(fd_mode, "dump")) fd_dump(first);
    else if (!strcmp(fd_mode, "fg")) { fd_fgbuild(f); out("# c2feed fg rebuilt\n"); }
    else if (!strcmp(fd_mode, "feed")) { out("# c2feed func %s\n", nm); fd_feed(f, first); }
}

/* called from the entry trampoline: pushfd; pushad; push esp; push i; call */
static void __cdecl on_entry_(int i, Regs *r);
static void batch_enter(int i, DWORD *stk);
static void batch_leave(DWORD rc);
static void __cdecl on_entry(int i, Regs *r) {
    if (bt.lkinit) EnterCriticalSection(&bt.lk);
    on_entry_(i, r);
    if (bt.lkinit) LeaveCriticalSection(&bt.lk);
}
static void __cdecl on_entry_(int i, Regs *r) {
    Hook *h = &hooks[i];
    DWORD *stk = &r->slot;             /* esp at function entry: [0] = return address */
    DWORD esp0 = (DWORD)stk, tid = GetCurrentThreadId();
    Frame *f = NULL;
    int k, me, depth;
    if (bt.on && i == bt.hook) { batch_enter(i, stk); return; }   /* the next file: everything below starts afresh */
    me = thr();
    if (i == FHOOK) { if (FX64) force_ncol(r, stk); else force_reg(r, stk); return; }   /* c2force: no event line */
    if (i == IHOOK) { feed_point(r, stk); return; }   /* c2feed: no event line */
    if (i == FSHOOK || i == FSHOOK2) { if (FS64 && !FS86) force_slot64(r, stk); else force_slot(r, stk); return; }  /* c2force slots: no event line */
    if (i == FXOHOOK) { force_norder(r, stk); if (!h->ne && !h->exitp) return; }  /* c2force prio on NColor */
    if (i == FKHOOK) { force_colours(r, stk); return; }  /* c2force colour order / width */
    if (i == FEHOOK) {                                 /* c2force colour membership: colorElemental, then its return */
        DWORD *rp = flocp(&feret, r, stk);
        if (force_elem(r, stk)) {
            for (k = 0; k < MAXDEPTH && frames[k].tid; k++) ;
            if (k == MAXDEPTH) { force_elem_exit(); return; }    /* no exit slot: put the sizes back at once */
            f = &frames[k];
            f->hook = i; f->esp = (DWORD)rp; f->ret = *rp; f->tid = tid; f->d = tdep[me];
            *rp = (DWORD)(exits + 10 * k);
            tdep[me]++;
        }
        return;
    }
    if (i == FRC7HOOK) { force_nrecalc7(r, stk); return; }   /* c2force recalc, step 7 */
    if (i == FRLHOOK) {                                /* c2force recalcload: NColLoadCanBeRecalcd, then its return */
        int di = frl_entry(r, stk);
        if (di < 0) return;
        for (k = 0; k < MAXDEPTH && frames[k].tid; k++) ;
        if (k == MAXDEPTH) return;
        f = &frames[k];
        f->hook = i; f->esp = esp0; f->ret = stk[0]; f->tid = tid; f->d = tdep[me];
        frlL[k] = r->ecx; frlLoad[k] = r->edx; frlPos[k] = stk[1]; frlDir[k] = di; frlK[k] = fbdir[di].seen;
        stk[0] = (DWORD)(exits + 10 * k);
        tdep[me]++;
        return;
    }
    if (i == FGHOOK) {                                 /* c2force riscify: GetReg's entry, then its return */
        fgentry(r, stk);
        if (!h->ne && !h->nx) {                        /* our own hook: the exit frame, no event line */
            for (k = 0; k < MAXDEPTH && frames[k].tid; k++) ;
            if (k == MAXDEPTH) return;
            f = &frames[k];
            f->hook = i; f->esp = esp0; f->ret = stk[0]; f->tid = tid; f->d = tdep[me];
            stk[0] = (DWORD)(exits + 10 * k);
            tdep[me]++;
            return;
        }                                              /* a traced GetReg (scratch's event): its exit forces, then logs */
    }
    if (i == FQREG) { force_region(); return; }        /* c2force schedule (T32 M4) */
    if (i == FCHOOK) { force_scratch(r, stk); return; }  /* c2force scratch picks */
    if (i == FQPICK) {                                 /* 17.00 keeps the node in [ebp-0x14], 19.38 in [ebp-0xc] */
        force_pick(r, stk);
        if (FQ_TLS == 1) *(DWORD *)(r->ebp - 0x14) = r->edi;
        else if (FQ_TLS == 2) *(DWORD *)(r->ebp - 0xc) = r->esi;
        return;
    }
    if (i == FWHOOK) { force_swap(r, stk); return; }   /* c2force operand swaps (T35 M3a) */
    if (i == FDHOOK) { force_dest(r, stk); return; }   /* c2force the two-address destination (T35 M3c) */
    if (i == FWPRE) { fwmark = 1; return; }
    if (cvpoint[i]) { if (cvpoint[i] >= 6) force_convparams(cvpoint[i], r); else if (cvpoint[i] == 5) force_convalign(r); else if (cvpoint[i] == 4) force_convend17(); else if (cvpoint[i] == 3) force_conv17(r); else if (cvpoint[i] == 2) force_convend(); else force_conv(r, stk); return; }   /* T41 */
    if (sppoint[i]) { if (sppoint[i] == 1) force_speed(r, stk); else force_speednc(sppoint[i] - 1); return; }   /* size or speed */
    if (cnpoint[i]) { force_counts(i, r, stk); return; }        /* c2force profile counts */
    if (dalpoint[i] == 8) {                            /* c2force frame alignment on / off (14.00, 15.00): the
                                                      * routine's entry, then its return */
        if (dalentry(stk)) {
            for (k = 0; k < MAXDEPTH && frames[k].tid; k++) ;
            if (k == MAXDEPTH) { dalexit(); return; }  /* no exit slot: the real node back at once (c2's own code) */
            f = &frames[k];
            f->hook = i; f->esp = esp0; f->ret = stk[0]; f->tid = tid; f->d = tdep[me];
            stk[0] = (DWORD)(exits + 10 * k);
            tdep[me]++;
        }
        return;
    }
    if (dalpoint[i]) { force_frame(dalpoint[i], r); return; }      /* c2force frame alignment */
    if (swpoint[i]) { force_shrink(swpoint[i], r); return; }       /* c2force shrink-wrapping */
    if (lypoint[i]) { force_layout(i, r, stk); return; }   /* c2force block layout */
    if (flpoint[i]) { force_flow(i, r, stk); return; }   /* c2force cross-block placement */
    if (inpt[i]) { force_inline(i, r, stk); return; }   /* c2force inline decisions */
    if (i == FFHOOK) { force_fpreg(r, stk); if (i != FBHOOK) return; }  /* c2force x87 stack or memory (T35 M3b; on
                                                     * 14.00 / 15.00 it shares the spill point: spill's turn next) */
    if (i == FBHOOK) { force_prio(r, stk); force_spill(r, stk); if (!h->ne && !h->exitp) return; }  /* prio: pop order */  /* c2force spill (a traced probe there logs too) */
    if (BGHOOK >= 0) {                /* `begin`: the function filter that works before c2 has named the function */
        if (i == BGHOOK) bgbegin(me);
        else if (i == BGNAME && bgst[me] == BG_HEAD) bgnamed(me, r, stk);
        if (bgst[me] == BG_DROP) { seq += h->exitp ? 2 : 1; return; }
        if (bgtail != me) bgtail = -1;
    }
    for (k = 0; k < MAXDEPTH; k++)    /* this thread's frames abandoned by longjmp */
        if (frames[k].tid == tid && frames[k].esp <= esp0) { frames[k].tid = 0; tdep[me]--; }
    depth = tdep[me];
    if (h->exitp) {
        static int hint;
        for (k = 0; k < MAXDEPTH && frames[(hint + k) % MAXDEPTH].tid; k++) ;
        if (k < MAXDEPTH) {
            int slot = (hint + k) % MAXDEPTH;
            hint = slot + 1;
            f = &frames[slot];
            f->hook = i; f->esp = esp0; f->ret = stk[0]; f->tid = tid; f->d = depth;
            for (k = 0; k < NSAVE; k++) if (!readd((DWORD)(stk + k), &f->save[k])) f->save[k] = 0;
            stk[0] = (DWORD)(exits + 10 * slot);
            tdep[me]++;
        }
    }
    if (!infunc()) return;            /* `func` filter: another function is being compiled */
    if (seq < maxev) {
        thrmark(me);
        out("E %lu %d %d %x %x %x %x %x %x %x %x |", seq, depth, h->id,
            r->eax, r->ecx, r->edx, r->ebx, r->ebp, r->esi, r->edi, esp0);
        emit(h->e, h->ne, r, stk, f);
        out("\n");
        if (pend_il) { if (pend_x) dumpilx(pend_il, pend_max, "T "); else dumpil(pend_il, pend_max); pend_il = 0;
                       if (PASDUMP) pasdump(); }
        if (pend_fp) { dumpfp(pend_fp); pend_fp = 0; }
        if (pend_g) { dumpg(pend_g); pend_g = 0; }
        if (eachflush) flush();
    }
    seq++;
}

/* called from the common exit stub: (push k) ; pushfd; pushad; push esp; call.  r->slot = k, becomes ret */
static void __cdecl on_exit2(Regs *r) {
    int k = (int)r->slot, me, d;
    Frame *f = &frames[k];
    Hook *h = &hooks[f->hook];
    r->slot = f->ret;
    if (bt.on && f->hook == bt.hook) { batch_leave(r->eax); return; }
    me = thr();
    d = f->d;
    if (f->tid) { f->tid = 0; tdep[me] = d; }
    if (f->hook == FEHOOK) { force_elem_exit(); return; }   /* c2force colour membership: no event line */
    if (dalpoint[f->hook] == 8) { dalexit(); return; }   /* c2force frame alignment on / off: the real node back */
    if (f->hook == FGHOOK) { force_getreg_exit(r); if (!h->ne && !h->nx) return; }   /* c2force riscify */
    if (f->hook == FRLHOOK) { frl_exit(k, r); return; }   /* c2force recalcload */
    if (flpoint[f->hook]) { flexit(f, k, r); return; }   /* c2force cross-block placement: a skippable call's result */
    if (inpt[f->hook]) { inexit(f->hook, r); return; }   /* c2force inline decisions: a site's answers */
    if (BGHOOK >= 0) {
        if (bgst[me] == BG_DROP) { seq++; return; }
        if (bgtail != me) bgtail = -1;
    }
    if (!infunc()) return;
    if (seq < maxev) {
        thrmark(me);
        out("X %lu %d %d %x %x |", seq, d, h->id, r->eax, r->edx);
        emit(h->x, h->nx, r, NULL, f);
        out("\n");
        if (eachflush) flush();
    }
    seq++;
}
static void __cdecl on_exit_(Regs *r) {
    if (bt.lkinit) EnterCriticalSection(&bt.lk);
    on_exit2(r);
    if (bt.lkinit) LeaveCriticalSection(&bt.lk);
}

static BYTE *put32(BYTE *p, DWORD v) { *(DWORD *)p = v; return p + 4; }
static BYTE *rel(BYTE *p, BYTE op, void *to) { *p++ = op; return put32(p, (DWORD)to - (DWORD)(p + 4)); }

static int parsespec(const char *t, Spec *s) {
    char *e; int i;
    memset(s, 0, sizeof *s);
    for (i = 0; i < 8; i++) if (!strncmp(t, regn[i], 3)) { s->base = i; t += 3; break; }
    if (i == 8) {
        if (*t == 's') s->base = 8; else if (*t == 'a') s->base = 9; else if (*t == 'g') s->base = 10;
        else if (*t == 't') s->base = 11; else return 0;
        s->idx = strtoul(t + 1, &e, s->base >= 10 ? 16 : 0); t = e;
    }
    while ((*t == '>' || *t == '~') && s->nder < MAXDER) {
        s->tbl[s->nder] = *t == '~';
        s->der[s->nder] = *t == '~' ? (int)strtoul(t + 1, &e, 16) : strtol(t + 1, &e, 0);
        s->nder++; t = e;
    }
    if (*t == '#') s->n = strtol(t + 1, &e, 0);
    else if (*t == '$') s->n = -1;
    else if (*t == '%') s->n = t[1] == '+' ? -4 : -2;
    else if (*t == '!') s->n = t[1] == '+' ? -5 : -3;
    else if (*t == '&') s->n = -6;
    else if (*t == '^') s->n = -7;
    else if (*t == '*') {          /* *N[:W1[:W2]]: default words +8 and +0xc; one offset: that word only */
        s->n = -100 - (int)strtol(t + 1, &e, 0); s->w1 = 8; s->w2 = 12; s->nx = 0;
        if (*e == ':') { s->w1 = (int)strtol(e + 1, &e, 0); s->w2 = -1; if (*e == ':') s->w2 = (int)strtol(e + 1, &e, 0); }
        if (*e == ':') s->nx = (int)strtol(e + 1, &e, 0);   /* *N:W1:W2:NEXT: the next pointer at +NEXT */
    }
    return 1;
}

static void setvar(const char *nm, DWORD v) {
    if (!strcmp(nm, "base")) imgbase = v;
    else if (!strcmp(nm, "regname")) REGNAME = v;
    else if (!strcmp(nm, "opname")) OPNAME = v;
    else if (!strcmp(nm, "opcount")) OPCOUNT = v;
    else if (!strcmp(nm, "blk")) LBLK = (int)v;
    else if (!strcmp(nm, "len")) LLEN = (int)v;
    else if (!strcmp(nm, "mem")) LMEM = (int)v;
    else if (!strcmp(nm, "ext")) LEXT = (int)v;
    else if (!strcmp(nm, "labtup")) LLABT = (int)v;
    else if (!strcmp(nm, "fcoff")) LFC = (int)v;
    else if (!strcmp(nm, "ssrn")) { SSRN = (int)v; out("# ssrn %d\n", SSRN); }     /* marker: this DLL knows it */
    else if (!strcmp(nm, "fcp")) FCP = (int)v;
    else if (!strcmp(nm, "fcdbg")) FCDBG = (int)v;
    else if (!strcmp(nm, "casedbg")) CASEDBG = (int)v;
    else if (!strcmp(nm, "brcc")) LBRCC = (int)v;
    else if (!strcmp(nm, "qcc")) LQCC = (int)v;
    else if (!strcmp(nm, "extin")) LEXTI = (int)v;
    else if (!strcmp(nm, "labsym")) LLABS = (int)v;
    else if (!strcmp(nm, "casen")) LCASE = (int)v;
    else if (!strcmp(nm, "casenx")) LCASEN = (int)v;
    else if (!strcmp(nm, "fc64")) FC64 = (int)v;
    else if (!strcmp(nm, "ehop")) OPEH = v;
    else if (!strcmp(nm, "ulabop")) OPULAB = v;
    else if (!strcmp(nm, "fename")) { FENAME = (int)v; out("# fename %d\n", FENAME); }  /* marker: this DLL knows it */
    else if (!strcmp(nm, "fpdump")) out("# fpdump %d\n", (int)v);             /* marker: this DLL has the '&' dump */
    else if (!strcmp(nm, "bbin")) BBIN = (int)v;
    else if (!strcmp(nm, "bbstk")) BBSTK = (int)v;
    else if (!strcmp(nm, "gdump")) out("# gdump %d\n", (int)v);               /* marker: this DLL has the '^' dump */
    else if (!strcmp(nm, "gsbv32")) GSBV32 = (int)v;
    else if (!strcmp(nm, "gloop")) GLOOP = (int)v;
    else if (!strcmp(nm, "grhash")) GRHASH = v;
    else if (!strcmp(nm, "gnew")) GNEW = v;
    else if (!strcmp(nm, "gspb")) GSPB = (int)v;
    else if (!strcmp(nm, "gloopp")) GLOOPP = (int)v;
    else if (!strcmp(nm, "gsps")) GSPS = (int)v;
    else if (!strcmp(nm, "gspl")) GSPL = (int)v;
    else if (!strcmp(nm, "fdalloc")) FD_ALLOC = v;           /* c2feed: TupAlloc, FgBuildFlowGraph, newlabel, .. */
    else if (!strcmp(nm, "fdfgb")) FD_FGB = v;
    else if (!strcmp(nm, "fdnewlab")) FD_NEWLAB = v;
    else if (!strcmp(nm, "fdbrl")) FD_BRL = v;
    else if (!strcmp(nm, "fdtmp")) FD_TMP = v;
    else if (!strcmp(nm, "fdeqv")) FD_EQV = v;
    else if (!strcmp(nm, "fdprom")) FD_PROM = v;
    else if (!strcmp(nm, "fdlabop")) FD_LABOP = v;
    else if (!strcmp(nm, "ilview")) ILVIEW = (int)v;
    else if (!strcmp(nm, "curfunc")) CURFUNC = v;
    else if (!strcmp(nm, "curfunctls")) CURFUNCTLS = v;
    else if (!strcmp(nm, "cfname")) CFNAME = (int)v;
    else if (!strcmp(nm, "licon")) LICON = (int)v;
    else if (!strcmp(nm, "snstr")) SNSTR = (int)v;
    else if (!strcmp(nm, "lnext")) LNEXT = (int)v;
    else if (!strcmp(nm, "lop")) LOP = (int)v;
    else if (!strcmp(nm, "lkind")) LKIND = (int)v;
    else if (!strcmp(nm, "lflg")) LFLG = (int)v;
    else if (!strcmp(nm, "lline")) LLINE = (int)v;
    else if (!strcmp(nm, "lsrc")) LSRC = (int)v;
    else if (!strcmp(nm, "ldst")) LDST = (int)v;
    else if (!strcmp(nm, "ltyw")) LTYW = (int)v;
    else if (!strcmp(nm, "lpay")) LPAY = (int)v;
    else if (!strcmp(nm, "lpay2")) LPAY2 = (int)v;
    else if (!strcmp(nm, "sname")) SNAME = (int)v;
    else if (!strcmp(nm, "skind")) SKIND = (int)v;
    else if (!strcmp(nm, "snum")) SNUM = (int)v;
    else if (!strcmp(nm, "ilraw")) ILRAW = (int)v;
    else if (!strcmp(nm, "ilsymw")) { ILSYMW = (int)v; out("# ilsymw %x\n", ILSYMW); }
    else if (!strcmp(nm, "lmd")) LMD = (int)v;
    else if (!strcmp(nm, "ilnum")) ILNUM = (int)v;
    else if (!strcmp(nm, "lmb")) LMB = (int)v;
    else if (!strcmp(nm, "lmi")) LMI = (int)v;
    else if (!strcmp(nm, "lms")) LMS = (int)v;
    else if (!strcmp(nm, "tlsidx")) TLSIDX = v;
    else if (!strcmp(nm, "fwl17")) { FW17 = (int)v; if (FW17 == 2) { FWLIST = 0x2c; FWNEXT = 0; FWW = 0x14; } else { FWLIST = 0x30; FWNEXT = 4; FWW = 0x18; } }   /* operand swaps on 17.00 / 19.38 */
    else if (!strcmp(nm, "fw_list")) FWLIST = (int)v;
    else if (!strcmp(nm, "fw_weight")) FWW = (int)v;
    else if (!strcmp(nm, "grben")) GR_BEN = (int)v;
    else if (!strcmp(nm, "fs_ssroff")) FS_SSROFF = (int)v;
    else if (!strcmp(nm, "fs_index")) FS_INDEX = (int)v;
    else if (!strcmp(nm, "fs_onext")) FS_ONEXT = (int)v;
    else if (!strcmp(nm, "fs_acode")) FS_ACODE = (int)v;
    else if (!strcmp(nm, "fs_dalign")) FS_DALIGN = v;
    else if (!strcmp(nm, "fs_dbl8")) FS_DBL8 = v;
    else if (!strcmp(nm, "fs_nohome_mask")) FS_NOHOME_MASK = (int)v;
    else if (!strcmp(nm, "fs_step_inv")) FS_STEP_INV = (int)v;
    else if (!strcmp(nm, "fc_pref")) FC_PREF = (int)v;
    else if (!strcmp(nm, "fq_issued")) FQ_ISSUED_BIT = (int)v;
    else if (!strcmp(nm, "fq_unit_mask")) FQ_UNIT_MASK = (int)v;
    else if (!strcmp(nm, "fq_pickreg")) FQ_PICK_REG = (int)v;
    else if (!strcmp(nm, "ffncol")) FFNCOL = (int)v;
    else if (!strcmp(nm, "flim")) FLIM = (int)v;
    else if (!strcmp(nm, "fqtls")) FQ_TLS = (int)v;       /* c2force schedule on 17.00 */
    else if (!strcmp(nm, "fx86")) FX86 = (int)v;
    else if (!strcmp(nm, "fx1938")) FX1938 = (int)v;
    else if (!strcmp(nm, "fxsymsz")) FXSYMSZ = (int)v;
    else if (!strcmp(nm, "fxsbv0")) FXSBV0 = (int)v;
    else if (!strcmp(nm, "fxtups")) FXTUPS = v;             /* NColor: the tuples by number (TLS): constants' k<value> */          /* c2force on 17.00 x86: force_ncol's register families */
    else if (!strcmp(nm, "fxgraph")) FXGRAPH = v;           /* c2force ncolsteps */
    else if (!strcmp(nm, "fxblks")) FXBLKS = v;
    else if (!strcmp(nm, "fxrngs")) FXRNGS = v;
    else if (!strcmp(nm, "fxbbno")) FXBBNO = (int)v;
    else if (!strcmp(nm, "fxbbcnt")) FXBBCNT = (int)v;
    else if (!strcmp(nm, "fxwebs")) FXWEBS = v;
    else if (!strcmp(nm, "fxwebsz")) FXWEBSZ = (int)v;
    else if (!strcmp(nm, "ebpok")) EBPOK = v;            /* c2force: ebp allocatable (12.00.8966) */
    else if (!strcmp(nm, "regavail")) REGAVAIL = v;      /* c2force: _regAvail[9] */
    else if (!strcmp(nm, "ilpas")) { ILPAS = (int)v; out("# ilpas %x\n", ILPAS); }   /* marker: this DLL knows it */
    else if (!strcmp(nm, "pasdump")) { PASDUMP = (int)v; out("# pasdump %x\n", PASDUMP); }
    else if (!strcmp(nm, "pas_next")) PAS_NEXT = v;
    else if (!strcmp(nm, "pas_sens")) PAS_SENS = v;
    else if (!strcmp(nm, "pas_ndummy")) PAS_NDUMMY = v;
    else if (!strcmp(nm, "pas_ugm")) PAS_UGM = v;
    else if (!strcmp(nm, "pas_kgm")) PAS_KGM = v;
    else if (!strcmp(nm, "pas_map")) PAS_MAP = v;
    else if (!strcmp(nm, "pas_nmap")) PAS_NMAP = v;
    else if (!strcmp(nm, "pas_sets")) PAS_SETS = v;
    else if (!strcmp(nm, "pas_bvs")) PAS_BVS = v;
    else if (!strcmp(nm, "pas_psp")) PAS_PSP = v;
    else if (!strcmp(nm, "pas_ovl")) PAS_OVL = v;
}

/* The head of a file's log: which points are hooked, the directives. Once per process, or per file (`batch`). */
static void points(void) {
    int i;
    out("# c2trace base %x hooks %d\n", (DWORD)bt.base, nhooks);
    if (nffilt) out("# func %d\n", nffilt);             /* marker: this DLL filters by function (`func`) */
    if (nbfilt && BGID >= 0 && BGNAMEID >= 0) {         /* the same from the function's start (`begin`) */
        for (i = 0; i < nhooks; i++) { if (hooks[i].id == BGID) BGHOOK = i; if (hooks[i].id == BGNAMEID) BGNAME = i; }
        if (BGNAME < 0) BGHOOK = -1;
        if (BGHOOK >= 0) out("# byfunc %d\n", nbfilt);  /* marker */
    }
    if (IHOOKID >= 0) {                                 /* c2feed */
        for (i = 0; i < nhooks; i++) if (hooks[i].id == IHOOKID) IHOOK = i;
        fd_load();
        out("# c2feed point %d %s %s\n", IHOOK, fd_text ? fd_mode : "-", fd_fname);
    }
    for (i = 0; i < nhooks; i++)                        /* c2force callee conventions (T41): a cfg with only */
        if (cvpoint[i] == 1) { out("# c2force convpoint %d\n", i); fload(); break; }   /* that point reads them too */
    if (FHOOKID >= 0) {                                 /* c2force: the decision hook, then the directives */
        for (i = 0; i < nhooks; i++) if (hooks[i].id == FHOOKID) FHOOK = i;
        out("# c2force point %d\n", FHOOK);
        if (FHOOK >= 0) fload();
    }
    if (FXOHOOKID >= 0) {                               /* c2force prio on NColor */
        for (i = 0; i < nhooks; i++) if (hooks[i].id == FXOHOOKID) FXOHOOK = i;
        out("# c2force orderpoint %d\n", FXOHOOK);
    }
    if (FCHOOKID >= 0) {                                /* c2force scratch picks */
        for (i = 0; i < nhooks; i++) if (hooks[i].id == FCHOOKID) FCHOOK = i;
        out("# c2force scratchpoint %d\n", FCHOOK);
    }
    if (FQPICKID >= 0) {                                /* c2force schedule (T32 M4) */
        for (i = 0; i < nhooks; i++) { if (hooks[i].id == FQPICKID) FQPICK = i; if (hooks[i].id == FQREGID) FQREG = i; }
        out("# c2force schedpoint %d %d\n", FQPICK, FQREG);
        if (FQPICK >= 0 && FQREG >= 0 && FHOOK < 0 && FSHOOK < 0) fload();
    }
    if (FSHOOKID >= 0) {                                /* c2force slots (T32 M2) */
        for (i = 0; i < nhooks; i++) if (hooks[i].id == FSHOOKID) FSHOOK = i;
        if (FSHOOK2ID >= 0) for (i = 0; i < nhooks; i++) if (hooks[i].id == FSHOOK2ID) FSHOOK2 = i;
        out("# c2force slotpoint %d\n", FSHOOK);
        if (FSHOOK >= 0 && FHOOK < 0 && !(FQPICK >= 0 && FQREG >= 0)) fload();
    }
    if (FFHOOKID >= 0) {                                /* c2force x87 stack or memory (T35 M3b) */
        for (i = 0; i < nhooks; i++) if (hooks[i].id == FFHOOKID) FFHOOK = i;
        out("# c2force fppoint %d\n", FFHOOK);
    }
    if (FRC7HOOKID >= 0) {                              /* c2force recalc, step 7 */
        for (i = 0; i < nhooks; i++) if (hooks[i].id == FRC7HOOKID) FRC7HOOK = i;
        out("# c2force recalc7point %d\n", FRC7HOOK);
    }
    if (FRLHOOKID >= 0) {                               /* c2force recalcload */
        for (i = 0; i < nhooks; i++) if (hooks[i].id == FRLHOOKID) FRLHOOK = i;
        out("# c2force recalcloadpoint %d\n", FRLHOOK);
    }
    if (FGHOOKID >= 0) {                                /* c2force riscify */
        for (i = 0; i < nhooks; i++) if (hooks[i].id == FGHOOKID) FGHOOK = i;
        out("# c2force riscifypoint %d\n", FGHOOK);
    }
    if (FBHOOKID >= 0) {                                /* c2force spill */
        for (i = 0; i < nhooks; i++) if (hooks[i].id == FBHOOKID) FBHOOK = i;
        out("# c2force spillpoint %d\n", FBHOOK);
    }
    if (FDHOOKID >= 0) {                                /* c2force dest: LoLegalizeTuple's action word */
        for (i = 0; i < nhooks; i++) if (hooks[i].id == FDHOOKID) FDHOOK = i;
        if (FDHOOK < 0) FDHOOKID = -1;
        out("# c2force destpoint %d\n", FDHOOK);
    }
    {                                                   /* c2force inline decisions: all four points or none */
        int pts = 0;
        for (i = 0; i < nhooks; i++) if (inpt[i]) pts |= 1 << inpt[i];
        if (pts && (pts & 0x1e) != 0x1e) for (i = 0; i < nhooks; i++) inpt[i] = 0;
        inprobe = (pts & 0x3e) == 0x3e;                 /* point 5: SICT's own node (cl 17.00) */
        if (pts) out("# c2force inlinepoint %d\n", (pts & 0x1e) == 0x1e ? 4 : -1);
    }
    if (FWHOOKID >= 0) {                                /* c2force operand swaps (T35 M3a) */
        for (i = 0; i < nhooks; i++) { if (hooks[i].id == FWHOOKID) FWHOOK = i; if (hooks[i].id == FWPREID) FWPRE = i; }
        if (FWPREID >= 0 && FWPRE < 0) FWHOOK = -1;
        out("# c2force swappoint %d\n", FWHOOK);
    }
    if (FKHOOKID >= 0) {                                /* c2force colour order / width (needs the fslot globals) */
        for (i = 0; i < nhooks; i++) if (hooks[i].id == FKHOOKID) FKHOOK = i;
        if (FSHOOK < 0) FKHOOK = -1;
        out("# c2force colourpoint %d\n", FKHOOK);
    }
    if (FEHOOKID >= 0) {                                /* c2force colour membership (needs the fslot globals) */
        for (i = 0; i < nhooks; i++) if (hooks[i].id == FEHOOKID) FEHOOK = i;
        if (FSHOOK < 0) FEHOOK = -1;
        out("# c2force elempoint %d\n", FEHOOK);
    }
}

/* Several files in one process (cfg `batch <hook id>`): c2.dll is loaded once, and cl calls _InvokeCompilerPassW(argc,
 * argv, ..) once per file, on the main thread, after c1xx has read all of them, in an order of its own (17.00: not the
 * command line's). At its entry our sections are copied back, so the hooks run as in a fresh process; the file is known
 * by c2's own `-f NAME` argument, never by counting. The C2FORCE file has one section per file:
 *     file NAME [OBJECT]      NAME: the source as c2 gets it (a full path), or its last component; a name with blanks in
 *                             "..". OBJECT: where the object goes in place of cl's /Fo (the listing beside it, .asm)
 * The lines before the first `file` line belong to every file, first. The k-th run of a name takes its k-th section (copies
 * of one source give the same IL, so which run is which does not matter). A section's lines are numbered from 0, after the
 * common ones. The log: `# file S NAME` (S: the section, from 1; 0: no section, no lines but the common ones), then what a
 * single compile logs to its `# end seq N`, then `# file S end rc RC` (RC: what c2 returned, hex). */
#ifdef C2T_BATCH
static void batch_start(void) {          /* the end of install(): our sections as every file finds them */
    BYTE *m = (BYTE *)bt.hi; DWORD pe = *(DWORD *)(m + 0x3c); int k, q, n = *(WORD *)(m + pe + 6);
    BYTE *sh = m + pe + 24 + *(WORD *)(m + pe + 20);
    out("# batch hook %d", bt.hook);
    flush();
    for (k = 0; k < n; k++, sh += 40)
        for (q = 0; q < 2; q++)
            if (!strncmp((char *)sh, q ? ".c2tb" : ".c2td", 8)) { bt.at[q] = m + *(DWORD *)(sh + 12); bt.size[q] = *(DWORD *)(sh + 8); }
    for (q = 0; q < 2; q++) {
        if (!bt.size[q] || !(bt.copy[q] = (BYTE *)VirtualAlloc(NULL, bt.size[q], MEM_COMMIT, PAGE_READWRITE))) {
            out(" failed\n"); flush(); TerminateProcess(GetCurrentProcess(), 0xc3);
        }
        memcpy(bt.copy[q], bt.at[q], bt.size[q]);
    }
    out(" reset %lu\n", bt.size[0] + bt.size[1]);
}
static void bnarrow(const unsigned short *w, char *c, int max) {     /* UTF-16 to UTF-8 (surrogates one by one) */
    int m = 0;
    for (; *w && m < max - 4; w++) {
        if (*w < 0x80) c[m++] = (char)*w;
        else if (*w < 0x800) { c[m++] = (char)(0xc0 | *w >> 6); c[m++] = (char)(0x80 | (*w & 63)); }
        else { c[m++] = (char)(0xe0 | *w >> 12); c[m++] = (char)(0x80 | (*w >> 6 & 63)); c[m++] = (char)(0x80 | (*w & 63)); }
    }
    c[m] = 0;
}
static int bwide(const char *s, unsigned short *w, int max) {
    const BYTE *p = (const BYTE *)s; int m = 0;
    while (*p && m < max - 1) {
        if (*p < 0x80) w[m++] = *p++;
        else if ((*p & 0xe0) == 0xc0 && p[1]) { w[m++] = (WORD)((*p & 31) << 6 | (p[1] & 63)); p += 2; }
        else if ((*p & 0xf0) == 0xe0 && p[1] && p[2]) { w[m++] = (WORD)((*p & 15) << 12 | (p[1] & 63) << 6 | (p[2] & 63)); p += 3; }
        else return 0;
    }
    w[m] = 0;
    return !*p;
}
static int bch(char c) { return c == '/' ? '\\' : c >= 'A' && c <= 'Z' ? c + 32 : (BYTE)c; }
static int bsame(const char *want, const char *path) {               /* a `file` line's NAME against c2's -f */
    const char *p; int full = strchr(want, '/') || strchr(want, '\\');
    if (!full) for (p = path; *p; p++) if (*p == '\\' || *p == '/') path = p + 1;
    while (*want && bch(*want) == bch(*path)) want++, path++;
    return !*want && !*path;
}
static const char *bword(const char *c, char *w, int max) {          /* the next word, or "a quoted one" */
    int m = 0, q;
    while (*c == ' ' || *c == '\t') c++;
    q = *c == '"';
    if (q) c++;
    while (*c && *c != '\r' && *c != '\n' && (q ? *c != '"' : *c != ' ' && *c != '\t') && m < max - 1) w[m++] = *c++;
    w[m] = 0;
    return q && *c == '"' ? c + 1 : c;
}
static int bsection(const char *path, int k, char *obj, int max) {   /* the k-th `file` line for path: its number, OBJECT */
    char p[MAX_PATH], kw[16], w[3300]; static char line[32768]; FILE *fp; int sect = 0, part = 0, hit = 0;
    obj[0] = 0;
    if (!GetEnvironmentVariableA("C2FORCE", p, sizeof p) || !(fp = fopen(p, "r"))) return 0;
    while (!hit && fgets(line, sizeof line, fp)) {
        int head = !part;
        part = !strchr(line, '\n');                                  /* (a piece of a longer line is no line) */
        if (!head || sscanf(line, "%15s", kw) != 1 || strcmp(kw, "file")) continue;
        sect++;
        { const char *c = bword(strstr(line, "file") + 4, w, sizeof w); if (bsame(w, path) && --k < 0) { bword(c, obj, max); hit = sect; } }
    }
    fclose(fp);
    return hit;
}
static void barg(unsigned short **p, const char *opt, const char *path) {   /* argument p of c2: opt and path instead */
    unsigned short *w = bt.text[bt.narg]; int n, k;
    if (!(*p)[strlen(opt)]) p++, opt = "";                           /* (`-Fa PATH` comes as two arguments, `-FoPATH` as one) */
    n = (int)strlen(opt);
    for (k = 0; k < n; k++) w[k] = (BYTE)opt[k];
    if (!bwide(path, w + n, 1100 - n)) return;
    bt.argp[bt.narg] = p; bt.arg[bt.narg++] = *p; *p = w;
}
static void batch_enter(int i, DWORD *stk) {     /* _InvokeCompilerPassW(argc, argv, ..): a new file */
    int argc = (int)stk[1], q, k = 0; unsigned short **argv = (unsigned short **)stk[2]; Frame *f;
    char path[3300], obj[3300]; unsigned __int64 h = 14695981039346656037ui64; const char *c;
    flush();
    for (q = 0; q < 2; q++) memcpy(bt.at[q], bt.copy[q], bt.size[q]);
    /* from here on this DLL is as install() left it */
    path[0] = 0;
    for (q = 0; q + 1 < argc; q++) if (argv[q][0] == '-' && argv[q][1] == 'f' && !argv[q][2]) bnarrow(argv[q + 1], path, sizeof path);
    for (c = path; *c; c++) h = (h ^ (BYTE)bch(*c)) * 1099511628211ui64;
    for (q = 0; q < bt.n && q < BTMAX; q++) k += bt.seen[q] == h;
    if (bt.n < BTMAX) bt.seen[bt.n] = h;
    bt.sec = path[0] && bt.n < BTMAX ? bsection(path, k, obj, sizeof obj) : (obj[0] = 0);
    bt.n++; bt.in = 1; bt.narg = 0;
    out("# file %d %s\n", bt.sec, path[0] ? path : "?");
    if (obj[0]) for (q = 0; q < argc; q++) {
        if (argv[q][0] != '-' || argv[q][1] != 'F' || !argv[q][2] || (!argv[q][3] && q + 1 == argc)) continue;
        if (argv[q][2] == 'o' && bt.narg < 3) barg(&argv[q], "-Fo", obj);
        else if (argv[q][2] == 'a' && bt.narg < 3) {
            char *e;
            strcpy(path, obj); e = strrchr(path, '.');
            if (!e || strchr(e, '\\') || strchr(e, '/')) e = path + strlen(path);
            strcpy(e, ".asm");
            barg(&argv[q], "-Fa", path);
        }
    }
    points();
    f = &frames[MAXDEPTH - 1];                   /* the last slot, and no depth: events and frames are a single compile's */
    f->hook = i; f->esp = (DWORD)stk; f->ret = stk[0]; f->tid = GetCurrentThreadId(); f->d = 0;
    stk[0] = (DWORD)(exits + 10 * (MAXDEPTH - 1));
    flush();
}
static void ending(void);
static void batch_leave(DWORD rc) {
    int q;
    for (q = 0; q < bt.narg; q++) *bt.argp[q] = bt.arg[q];           /* cl's own strings back */
    bt.narg = 0; bt.in = 0;
    ending();
    out("# file %d end rc %lx\n", bt.sec, rc);
    flush();
}
#else
static void batch_enter(int i, DWORD *stk) { }
static void batch_leave(DWORD rc) { }
#endif

static void install(BYTE *base) {
    char path[MAX_PATH], line[4096];
    FILE *fp;
    BYTE *code, *p, *common;
    int i, k;
    DWORD old;
    if (!GetEnvironmentVariableA("C2TRACE_CFG", path, sizeof path)) return;
    fp = fopen(path, "r");
    if (!fp) return;
    while (fgets(line, sizeof line, fp)) {
        char a[64]; Hook *h = nhooks ? &hooks[nhooks - 1] : NULL;
        if (sscanf(line, "%63s", a) != 1 || a[0] == '#') continue;
        if (!strcmp(a, "hook") && nhooks < MAXHOOK) {
            h = &hooks[nhooks];
            memset(h, 0, sizeof *h);
            if (sscanf(line, "hook %d %lx %d %d", &h->id, &h->rva, &h->steal, &h->exitp) == 4) nhooks++;
        } else if (!strcmp(a, "e") && h && h->ne < MAXSPEC) {
            sscanf(line, "e %63s", a); if (parsespec(a, &h->e[h->ne])) h->ne++;
        } else if (!strcmp(a, "x") && h && h->nx < MAXSPEC) {
            sscanf(line, "x %63s", a); if (parsespec(a, &h->x[h->nx])) h->nx++;
        } else if (!strcmp(a, "i") && h && h->ni < 8) {
            int k = h->ni;
            if (sscanf(line, "i %d %d %d %lx", &h->ilen[k], &h->kind[k], &h->cc[k], &h->tgt[k]) == 4) h->ni++;
        } else if (!strcmp(a, "max")) {
            sscanf(line, "max %lu", &maxev);
        } else if (!strcmp(a, "ilmax")) {
            sscanf(line, "ilmax %d", &ilmax);
        } else if (!strcmp(a, "set")) {
            char nm[32]; unsigned long v;
            if (sscanf(line, "set %31s %lx", nm, &v) == 2) setvar(nm, v);
        } else if (!strcmp(a, "kind")) {             /* kind <native> <14.00>: map a build's kind numbers */
            unsigned long a1, a2; int q;
            if (!kmapset) { for (q = 0; q < 256; q++) kmap[q] = (BYTE)(200 + (q & 0x3f)); kmapset = 1; }
            if (sscanf(line, "kind %lx %lx", &a1, &a2) == 2 && a1 < 256) kmap[a1] = (BYTE)a2;
        } else if (!strcmp(a, "op")) {
            char nm[20]; unsigned long v;
            if (sscanf(line, "op %lx %19s", &v, nm) == 2 && v >= OPCOUNT && v - OPCOUNT < 1024) strcpy(opx[v - OPCOUNT], nm);
        } else if (!strcmp(a, "poke32")) {         /* poke32 <va> <value>: a word of c2 set before it runs (17.00, forced
                                                    * compiles: FinalizeWorkerThreadCount reads 1, so one function is
                                                    * compiled at a time and the per-function counters hold) */
            unsigned long va, v; DWORD o2;
            if (sscanf(line, "poke32 %lx %lx", &va, &v) == 2 &&
                VirtualProtect(base + (va - imgbase), 4, PAGE_EXECUTE_READWRITE, &o2)) {
                *(DWORD *)(base + (va - imgbase)) = v;
                VirtualProtect(base + (va - imgbase), 4, o2, &o2);
            }
        } else if (!strcmp(a, "ipoint")) {         /* ipoint <hook id>: c2feed at Lower's entry */
            sscanf(line, "ipoint %d", &IHOOKID);
        } else if (!strcmp(a, "fpoint")) {         /* fpoint <hook id> <gr loc> <best loc>..: c2force */
            char g[32], b[4][32]; int q, nb = sscanf(line, "fpoint %d %31s %31s %31s %31s %31s", &FHOOKID, g, b[0], b[1], b[2], b[3]) - 2;
            if (nb >= 1 && floc(g, &fgr)) for (q = 0; q < nb; q++) if (floc(b[q], &fbest[nfbest])) nfbest++;
            if (!nfbest) FHOOKID = -1;
        } else if (!strcmp(a, "fpoint64")) {       /* c2force on x64 (NColor): force_ncol's locations and functions */
            char l8[8][32], ln[32]; unsigned long f1, f2, f3, f4, f5, f6; int q, nf;
            nf = sscanf(line, "fpoint64 %d %31s %31s %31s %31s %31s %31s %31s %31s %lx %lx %lx %lx %lx %lx %31s", &FHOOKID,
                        l8[0], l8[1], l8[2], l8[3], l8[4], l8[5], l8[6], l8[7], &f1, &f2, &f3, &f4, &f5, &f6, ln);
            if (nf == 14 || nf == 16) {
                for (q = 0; q < 8; q++) if (!floc(l8[q], &fxl[q])) FHOOKID = -1;
                FXFFO = f1; FXCOV = f2; FXATTR = f3; FXPHYS = f4; FXINIT = f5; FX64 = 1;
                if (nf == 16 && floc(ln, &fxnr)) FXBEST = f6;   /* partial covers (NColBestCoverage, nRanges' loc) */
            } else FHOOKID = -1;
        } else if (!strcmp(a, "fpben")) {          /* NColor: the stack word of the region's benefit (unspill); the number
                                                    * of recomputable uses is 4 words above it */
            char l1[32]; unsigned long v = 0; int q, dp, nd;
            q = sscanf(line, "fpben %d %31s %d %d %lx", &FXBEN, l1, &dp, &nd, &v);
            if (q == 5 && floc(l1, &fxdef)) { FXDEPTH = dp; FXNDEF = nd; FXDEFCOST = v; }
        } else if (!strcmp(a, "fporder")) {        /* NColor's candidate order (prio): the hook, the array, TLS count */
            char l1[32]; unsigned long v;
            if (sscanf(line, "fporder %d %31s %lx", &FXOHOOKID, l1, &v) == 3 && floc(l1, &fxoarr)) FXNFP = v; else FXOHOOKID = -1;
        } else if (!strcmp(a, "fscratch")) {       /* c2force scratch picks: force_scratch's locations and globals */
            char l1[32], l2[32]; unsigned long v[6];
            if (sscanf(line, "fscratch %d %31s %31s %lx %lx %lx %lx %lx %lx", &FCHOOKID, l1, l2, &v[0], &v[1], &v[2], &v[3],
                       &v[4], &v[5]) == 9 && floc(l1, &fctmp) && floc(l2, &fcleaf)) {
                FC_REGMAP = v[0]; FC_AVAIL = v[1]; FC_CONF = v[2]; FC_REGSYM = v[3]; FC_NEXT = v[4]; FC_LIST = v[5];
            } else FCHOOKID = -1;
        } else if (!strcmp(a, "fsched")) {         /* c2force schedule (T32 M4): force_pick's hooks and layout */
            unsigned long v[6];
            if (sscanf(line, "fsched %d %d %lx %lx %lx %lx %lx %lx", &FQPICKID, &FQREGID, &v[0], &v[1], &v[2], &v[3], &v[4],
                       &v[5]) == 8) {
                FQ_READY = v[0]; FQ_ENTRY = v[1]; FQ_EXIT = v[2]; FQ_LEX = (int)v[3]; FQ_UNIT = (int)v[4]; FQ_FL = (int)v[5];
            } else FQPICKID = FQREGID = -1;
        } else if (!strcmp(a, "fswap")) {          /* c2force operand swaps (T35 M3a): the sort's return point */
            char l1[32];
            if (!(sscanf(line, "fswap %d %31s %d %lx", &FWHOOKID, l1, &FWPREID, &FWFPCLS) == 4 && floc(l1, &fwtup))) FWHOOKID = -1;
        } else if (!strcmp(a, "fdest")) {          /* c2force dest (T35 M3c): LoLegalizeTuple's action word */
            char l1[32], l2[32];
            if (!(sscanf(line, "fdest %d %31s %31s %lx", &FDHOOKID, l1, l2, &FDDOPE) == 4 && floc(l1, &fdtup) &&
                  floc(l2, &fdact))) FDHOOKID = -1;
        } else if (!strcmp(a, "ffp")) {            /* c2force x87 stack or memory (T35 M3b) */
            char l1[32];
            char l2[32]; unsigned long cb; int nf = sscanf(line, "ffp %d %31s %31s %lx", &FFHOOKID, l1, l2, &cb);
            if (!(nf >= 2 && floc(l1, &ffweb))) FFHOOKID = -1;
            else if (nf == 4) {                     /* 14.00 / 15.00: Color's class 1, the class read at the point */
                if (floc(l2, &ffcls)) { FFCOLOR = 1; FFCLSBASE = cb; } else FFHOOKID = -1;
            }
        } else if (!strcmp(a, "fconv")) {          /* c2force callee conventions (T41) */
            int id, q, pt = 1; DWORD x[6] = {0};
            if (sscanf(line, "fconv %d %d %lx %lx %lx %lx %lx %lx", &id, &pt, x, x + 1, x + 2, x + 3, x + 4, x + 5) >= 1) {
                if (pt == 3) memcpy(cv17, x, sizeof cv17);
                if (pt == 5) memcpy(cval, x, sizeof cval);
                if (pt == 6) memcpy(cvpar, x, sizeof cvpar);
                for (q = 0; q < nhooks; q++)
                    if (hooks[q].id == id) cvpoint[q] = pt;
            }
        } else if (!strcmp(a, "fframel")) {        /* c2force frame alignment: another build's layout (14.00, 15.00) */
            dallayout(line);
        } else if (!strcmp(a, "fframeo")) {        /* c2force frame alignment on / off (14.00, 15.00) */
            dallayouto(line);
        } else if (!strcmp(a, "fframew")) {        /* c2force frame alignment, `pad+untrained` (17.00 x86) */
            sscanf(line, "fframew %lx %lx", dalw, dalw + 1);
        } else if (!strcmp(a, "fframe")) {         /* c2force frame alignment (cl 17.00 x86; `pad` 14.00, 15.00) */
            int id, q, pt = 0;
            if (sscanf(line, "fframe %d %d %lx %lx %lx %lx %lx %lx %lx %lx", &id, &pt, dalv, dalv + 1, dalv + 2, dalv + 3, dalv + 4, dalv + 5, dalv + 6, dalv + 7) >= 8)
                for (q = 0; q < nhooks; q++) if (hooks[q].id == id) dalpoint[q] = pt;
        } else if (!strcmp(a, "fshrink")) {        /* c2force shrink-wrapping (cl 17.00 x86) */
            int id, q, pt;
            if (sscanf(line, "fshrink %d %d %lx %lx %lx %lx %lx %lx %lx %ld %ld", &id, &pt, &sw.opt, &sw.mod, &sw.gs, &sw.used,
                       &sw.wvm, &sw.gsg, &sw.gsb, &sw.save, &sw.restore) == 11)
                for (q = 0; q < nhooks; q++) if (hooks[q].id == id) swpoint[q] = pt;
        } else if (!strcmp(a, "fspeed")) {         /* c2force size or speed (cl 17.00) */
            char l1[32]; int id, q;
            if (sscanf(line, "fspeed %d %lx %31s", &id, &spflag, l1) == 3 && floc(l1, &sploc))
                for (q = 0; q < nhooks; q++) if (hooks[q].id == id) sppoint[q] = 1;
        } else if (!strcmp(a, "fspeednc")) {       /* c2force size or speed for NColor alone (cl 17.00 x86) */
            int id, q, pt;
            if (sscanf(line, "fspeednc %d %lx %d", &id, &spflag, &pt) == 3)
                for (q = 0; q < nhooks; q++) if (hooks[q].id == id) sppoint[q] = pt + 1;
        } else if (!strcmp(a, "fcounts")) {        /* c2force profile counts (cl 17.00): the point, FUNC's location,
                                                     * ret N of a skippable function entry (-1: not one) */
            char l1[32]; int id, q, pt, rn = -1;
            if (sscanf(line, "fcounts %d %d %31s %d", &id, &pt, l1, &rn) >= 3)
                for (q = 0; q < nhooks; q++) if (hooks[q].id == id) { cnpoint[q] = pt; floc(l1, &cnloc[q]); flret[q] = rn; }
        } else if (!strcmp(a, "fcountsx")) {       /* the TLS word of the current PGD function record */
            sscanf(line, "fcountsx %lx %lx %lx %lx %lx", &cnrecw, &CNNODEFL, &CNSWDEF, &CNSWCASE, &CNPROBEOP);
        } else if (!strcmp(a, "fcountscfg")) {
            char *p = line + 10; int k;
            for (k = 0; k < 8; k++) cnfn[k] = strtoul(p, &p, 16);
            for (k = 0; k < 4; k++) cnglob[k] = strtoul(p, &p, 16);
            for (k = 0; k < 11; k++) cntls[k] = strtoul(p, &p, 16);
            cnmach = strtoul(p, &p, 16);
            for (ncnzero = 0; ncnzero < 40; ncnzero++) { while (*p == ' ') p++; if (!*p || *p == '\r' || *p == '\n') break; cnzero[ncnzero] = strtoul(p, &p, 16); }
        } else if (!strcmp(a, "flayout")) {        /* c2force block layout (cl 17.00) */
            char l1[32]; int id, q; DWORD *y = lyfn;
            if (sscanf(line, "flayout %d %31s %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx", &id, l1, &lyop,
                       &lycnt, y, y + 1, y + 2, y + 3, y + 4, y + 5, y + 6, y + 7, y + 8, y + 9, y + 10, y + 11, y + 12,
                       y + 13, y + 14) == 19 && floc(l1, &lyloc))
                for (q = 0; q < nhooks; q++) if (hooks[q].id == id) lypoint[q] = 1;
        } else if (!strcmp(a, "flaypair")) {
            sscanf(line, "flaypair %lx", &lyccx);
        } else if (!strcmp(a, "fflow")) {          /* c2force cross-block placement: one point */
            char l1[32], l2[32], l3[32]; int id, pt, rn, q;
            if (sscanf(line, "fflow %d %d %d %31s %31s %31s", &id, &pt, &rn, l1, l2, l3) == 6)
                for (q = 0; q < nhooks; q++)
                    if (hooks[q].id == id) {
                        flpoint[q] = pt; flret[q] = rn;
                        if (!floc(l1, &flloc[q][0])) floc("eax", &flloc[q][0]);
                        if (!floc(l2, &flloc[q][1])) floc("eax", &flloc[q][1]);
                        if (!floc(l3, &flloc[q][2])) floc("eax", &flloc[q][2]);
                    }
        } else if (!strcmp(a, "finl")) {           /* c2force inline decisions: one point */
            char l1[32]; int id, pt, q, nf; unsigned long no, fo, v[8];
            nf = sscanf(line, "finl %d %d %31s %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx", &id, &pt, l1, &no, &fo,
                        &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7]);
            if (nf == 5 || nf == 13)
                for (q = 0; q < nhooks; q++)
                    if (hooks[q].id == id) {
                        inpt[q] = pt;
                        if (pt == 2) {
                            if (!floc(l1, &incand)) inpt[q] = 0;
                            INNODE = (int)no; INFL = (int)fo;
                            if (nf == 13) {         /* the SICT layout (cl 17.00) */
                                INLEAF = (int)v[0]; INKIND = (int)v[1]; INSYM = (int)v[2]; INC1 = (int)v[3];
                                INC2 = (int)v[4]; INC3 = (int)v[5]; INSDEP = (int)v[6]; INSLIM = (int)v[7];
                            }
                        }
                        if (pt == 5 && !floc(l1, &innloc)) inpt[q] = 0;
                    }
        } else if (!strcmp(a, "fprc7")) {          /* c2force recalc: NColProcessCandidateRegion's step-7 test */
            char l6[6][32]; int q;
            if (sscanf(line, "fprc7 %d %31s %31s %31s %31s %31s %31s", &FRC7HOOKID, l6[0], l6[1], l6[2], l6[3], l6[4],
                       l6[5]) == 7) { for (q = 0; q < 6; q++) if (!floc(l6[q], &frc7[q])) FRC7HOOKID = -1; }
            else FRC7HOOKID = -1;
        } else if (!strcmp(a, "frl")) {            /* c2force recalcload: NColLoadCanBeRecalcd (17.00 x86) */
            if (sscanf(line, "frl %d %lx %lx %lx %lx %lx %lx %lx %lx", &FRLHOOKID, &FRLMD, &FRLGET, &FRLSPILL, &FRLHAS,
                       &FRLTUPS, &FRLWEBS, &FRLFUNC, &FRLRNG) != 9) FRLHOOKID = -1;
        } else if (!strcmp(a, "fgr")) {            /* c2force riscify: GetReg (13.10) */
            if (sscanf(line, "fgr %d %lx %lx %lx", &FGHOOKID, &FGCUR, &FGLIST, &FGCNT) != 4) FGHOOKID = -1;
        } else if (!strcmp(a, "fsp")) {            /* c2force spill: SpillObvious' look at one web */
            char l1[32];
            if (!(sscanf(line, "fsp %d %31s", &FBHOOKID, l1) == 2 && floc(l1, &fbweb))) FBHOOKID = -1;
        } else if (!strcmp(a, "fsched2")) {        /* c2force schedule, x87 picks (T35 M3c): SchmdBadForFPSch, units */
            unsigned long v[4], bz; char lu[32], l1[32], l2[32]; int kind;
            if (sscanf(line, "fsched2 %lx %d %lx %lx %31s %lx %31s %31s", &v[0], &kind, &v[1], &v[2], lu, &bz, l1, l2) == 8) {
                FQ_BAD = v[0]; FQ_BADKIND = kind; FQ_SPEED = v[1]; FQ_LAST = v[2]; FQ_BUSY = bz;
                fqhasunit = floc(lu, &fqunit);
                fqnbusy = 0;
                if (floc(l1, &fqbusy[0])) fqnbusy = 1;
                if (fqnbusy && strcmp(l2, "-") && floc(l2, &fqbusy[1])) fqnbusy = 2;
            }
        } else if (!strcmp(a, "fslot")) {          /* c2force slots (T32 M2): force_slot's globals */
            unsigned long v[14];
            if (sscanf(line, "fslot %d %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx", &FSHOOKID, &v[0], &v[1], &v[2],
                       &v[3], &v[4], &v[5], &v[6], &v[7], &v[8], &v[9], &v[10], &v[11], &v[12]) == 14) {
                FS_NEL = v[0]; FS_N2S = v[1]; FS_LOD = v[2]; FS_COL = v[3]; FS_NCOL = v[4]; FS_FUNC = v[5];
                FS_CAP = (int)v[6]; FS_FLAGS = (int)v[7]; FS_ALLOCA = (int)v[8]; FS_NOHOME = (int)v[9];
                FS_COOKIE = (int)v[10]; FS_GSCOPY = (int)v[11]; FS_OVL = v[12];
            } else FSHOOKID = -1;
        } else if (!strcmp(a, "fslot2")) {         /* optional second exit hook (VC6 ESP/EBP split exits) */
            sscanf(line, "fslot2 %d", &FSHOOK2ID);
        } else if (!strcmp(a, "fcol")) {           /* c2force slots: the colour record's size and /GS byte (-1: none) */
            int v0, v1;
            if (sscanf(line, "fcol %x %d", &v0, &v1) == 2 && v0 >= 0x14 && v0 <= 0x20) { FS_CSZ = v0; FS_CGS = v1; }
        } else if (!strcmp(a, "fcolour")) {        /* c2force colour order / width: the hook, the parameter count */
            unsigned long v[1]; char l1[32];
            if (sscanf(line, "fcolour %d %lx %31s", &FKHOOKID, &v[0], l1) == 3 && floc(l1, &fkstep)) FK_NPAR = v[0];
            else FKHOOKID = -1;
        } else if (!strcmp(a, "fcelem")) {         /* c2force colour membership: colorElemental's element, return, npar */
            char l1[32], l2[32], l3[32], l4[32]; int nf, ix;
            nf = sscanf(line, "fcelem %d %31s %31s %31s %31s %x", &FEHOOKID, l1, l2, l3, l4, &ix);
            if (nf == 6 && floc(l4, &fethis)) FS_INDEX = ix;      /* 17.00 x64: the StackPack, SYM's element number */
            if (nf >= 4 && floc(l1, &fesym) && floc(l2, &feret) &&
                (l3[0] == 'g' ? (fenparg = strtoul(l3 + 1, NULL, 16)) != 0 : floc(l3, &fenpar))) ;
            else FEHOOKID = -1;
        } else if (!strcmp(a, "fcolour64")) {      /* c2force colour order / width on x64: the hook, StackPack's loc */
            char l1[32];
            if (sscanf(line, "fcolour64 %d %31s", &FKHOOKID, l1) == 2 && floc(l1, &fk64this)) FK64 = 1;
            else FKHOOKID = -1;
        } else if (!strcmp(a, "fcolour86")) {      /* the same on 17.00 x86: StackPack's loc and the loop's step */
            char l1[32], l2[32];
            if (sscanf(line, "fcolour86 %d %31s %31s", &FKHOOKID, l1, l2) == 3 && floc(l1, &fk64this) && floc(l2, &fkstep)) FK86 = 1;
            else FKHOOKID = -1;
        } else if (!strcmp(a, "fslot86")) {        /* 17.00 x86 (after fslot64): FUNC's alloca mask and no-home byte, SYM's
                                                    * element number, colorElemental's StackPack */
            unsigned long v[3]; char l1[32];
            if (sscanf(line, "fslot86 %lx %lx %lx %31s", &v[0], &v[1], &v[2], l1) == 4 && floc(l1, &fethis)) {
                FS_ALLOCA = (int)v[0]; FS_NOHOME = (int)v[1]; FS_INDEX = (int)v[2]; FS_ONEXT = FS_NNEXT; FS86 = 1; FS64 = 0;
            } else FSHOOKID = -1;
        } else if (!strcmp(a, "fslot64")) {        /* c2force slots on x64 (17.00 StackPack): force_slot64's layout */
            char l1[32]; unsigned long v[25];
            if (sscanf(line, "fslot64 %d %31s %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx "
                       "%lx %lx %lx %lx %lx", &FSHOOKID, l1, &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7], &v[8],
                       &v[9], &v[10], &v[11], &v[12], &v[13], &v[14], &v[15], &v[16], &v[17], &v[18], &v[19], &v[20],
                       &v[21], &v[22], &v[23]) == 26 && floc(l1, &fs64this)) {
                FS_TFUNC = v[0]; FS_TOVL = v[1]; FS_TNOHOME = v[2]; FS_TMOD = v[3]; FS_MODGS = (int)v[4];
                FS_CAP = (int)v[5]; FS_COOKIE = (int)v[6]; FS_FLAGS = (int)v[7]; FS_GSCOPY = (int)v[8];
                FS_SHADOW = (int)v[9]; FS_ONEL = (int)v[10]; FS_OLOD = (int)v[11]; FS_OCOL = (int)v[12];
                FS_ONCOL = (int)v[13]; FS_ONPAR = (int)v[14]; FS_ON2S = (int)v[15]; FS_SSR = (int)v[16];
                FS_KIND = (int)v[17]; FS_TNUM = (int)v[18]; FS_TOFF = (int)v[19]; FS_SIZE = (int)v[20];
                FS_ACODE = (int)v[21]; FS_FL6 = (int)v[22]; FS_NNEXT = (int)v[23]; FS64 = 1;
            } else FSHOOKID = -1;
        } else if (!strcmp(a, "func") && nffilt < MAXFF) {
            if (sscanf(line, "func %" FNS "s", ffilt[nffilt]) == 1) nffilt++;
        } else if (!strcmp(a, "begin")) {
            sscanf(line, "begin %d", &BGID);
        } else if (!strcmp(a, "named")) {
            char sp[64];
            if (sscanf(line, "named %d %63s", &BGNAMEID, sp) != 2 || !parsespec(sp, &bgspec)) BGNAMEID = -1;
        } else if (!strcmp(a, "bfunc") && nbfilt < MAXFF) {
            if (sscanf(line, "bfunc %" FNS "s", bfilt[nbfilt]) == 1) nbfilt++;
        } else if (!strcmp(a, "flush")) eachflush = 1;
#ifdef C2T_BATCH
        else if (!strcmp(a, "batch")) {              /* batch <hook id>: _InvokeCompilerPassW, once per file */
            int id, q;
            if (sscanf(line, "batch %d", &id) == 1)
                for (q = 0; q < nhooks; q++) if (hooks[q].id == id) { bt.hook = q; bt.on = 1; }
        }
#endif
    }
    fclose(fp);
    if (GetEnvironmentVariableA("C2TRACE_LOG", path, sizeof path))
        bt.logf = CreateFileA(path, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, 0, NULL);
    logcap = (unsigned __int64)4096 << 20;
    if (GetEnvironmentVariableA("C2TRACE_MAXLOG_MB", path, sizeof path)) logcap = (unsigned __int64)atoi(path) << 20;
    InitializeCriticalSection(&bt.lk); bt.lkinit = 1;
    delta = (DWORD)base - imgbase;
    bt.base = base;
    if (!bt.on) points();                               /* (several files: at the start of each one, batch_enter) */

    code = (BYTE *)VirtualAlloc(NULL, 64 * MAXHOOK + 10 * MAXDEPTH + 64, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    if (!code) return;
    /* common exit stub */
    common = p = code;
    *p++ = 0x9c; *p++ = 0x60; *p++ = 0x54;          /* pushfd; pushad; push esp */
    p = rel(p, 0xe8, (void *)on_exit_);
    *p++ = 0x83; *p++ = 0xc4; *p++ = 0x04;          /* add esp,4 */
    *p++ = 0x61; *p++ = 0x9d; *p++ = 0xc3;          /* popad; popfd; ret */
    exits = code + 32;
    for (k = 0; k < MAXDEPTH; k++) {                /* push k ; jmp common  (10 bytes each) */
        p = exits + 10 * k;
        *p = 0x68; put32(p + 1, k);
        rel(p + 5, 0xe9, common);
    }
    p = exits + 10 * MAXDEPTH;
    for (i = 0; i < nhooks; i++) {
        Hook *h = &hooks[i];
        BYTE *tgt = base + h->rva, *tr = p;
        if (h->steal < 5 || h->steal > 24) continue;
        *p++ = 0x9c; *p++ = 0x60; *p++ = 0x54;      /* pushfd; pushad; push esp */
        *p++ = 0x68; p = put32(p, i);               /* push i */
        p = rel(p, 0xe8, (void *)on_entry);
        *p++ = 0x83; *p++ = 0xc4; *p++ = 0x08;      /* add esp,8 */
        *p++ = 0x61; *p++ = 0x9d;                   /* popad; popfd */
        if ((flpoint[i] || cnpoint[i]) && flret[i] >= 0) {   /* c2force flow / counts: a skippable entry: jmp [jt]
                                                              * (the copy, or ret N) */
            BYTE *st = p + 6;
            *p++ = 0xff; *p++ = 0x25; p = put32(p, (DWORD)&fljt[i]);
            if (flret[i]) { st[0] = 0xc2; st[1] = (BYTE)flret[i]; st[2] = (BYTE)(flret[i] >> 8); p += 3; }
            else { st[0] = 0xc3; p += 1; }
            flstub[i] = (DWORD)st;
            flcopy[i] = fljt[i] = (DWORD)p;
        }
        if (!h->ni) { memcpy(p, tgt, h->steal); p += h->steal; }     /* displaced prologue */
        else {
            BYTE *src = tgt; int j;
            for (j = 0; j < h->ni; j++) {       /* rel branches re-encoded as rel32 to the same target */
                BYTE *to = base + h->tgt[j];
                if (h->kind[j] == 0) { memcpy(p, src, h->ilen[j]); p += h->ilen[j]; }
                else if (h->kind[j] == 1) { *p++ = 0x0f; p = rel(p, (BYTE)(0x80 + h->cc[j]), to); }
                else p = rel(p, h->kind[j] == 2 ? 0xe9 : 0xe8, to);
                src += h->ilen[j];
            }
        }
        p = rel(p, 0xe9, tgt + h->steal);
        VirtualProtect(tgt, h->steal, PAGE_EXECUTE_READWRITE, &old);
        rel(tgt, 0xe9, tr);
        for (k = 5; k < h->steal; k++) tgt[k] = 0xcc;
        VirtualProtect(tgt, h->steal, old, &old);
    }
    FlushInstructionCache(GetCurrentProcess(), NULL, 0);
#ifdef C2T_BATCH
    if (bt.on) batch_start();
#endif
    flush();
}

/* An exception in c2 ends the compile in C1001 (c2's own handler, P2\main.c line 148), which says nothing of where. A
 * vectored handler records the first few access violations and other faults raised inside c2.dll's own code (code,
 * c2 VA, registers, the trace's seq) and lets c2's handlers run as before; DllMain's detach writes them, before
 * `# end seq`, as `# exception CODE at c2 VA ...` lines. Faults in this DLL are not recorded: its rd() reads are
 * guarded and fault by design. */
static char fault_txt[4][400]; static LONG nfault;
static LONG WINAPI fault_log(EXCEPTION_POINTERS *ep) {
    CONTEXT *c = ep->ContextRecord; DWORD a = (DWORD)ep->ExceptionRecord->ExceptionAddress, k;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    HMODULE me = GetModuleHandleA("c2trace.dll");
    if (code == 0x406D1388 || code == 0x40010006 || (me && a >= (DWORD)me && a < (DWORD)me + 0x100000))
        return EXCEPTION_CONTINUE_SEARCH;
    k = (DWORD)InterlockedIncrement(&nfault) - 1;
    if (k < 4)
        _snprintf(fault_txt[k], 255, "# exception %08lx at %08lx (c2 va: less delta) %s %08lx eax %lx ebx %lx ecx %lx edx %lx esi %lx "
                  "edi %lx ebp %lx esp %lx seq %lu\n", code, a,
                  code == 0xC0000005 && ep->ExceptionRecord->NumberParameters >= 2 ?
                  (ep->ExceptionRecord->ExceptionInformation[0] ? "writing" : "reading") : "info",
                  ep->ExceptionRecord->NumberParameters >= 2 ? (DWORD)ep->ExceptionRecord->ExceptionInformation[1] : 0,
                  c->Eax, c->Ebx, c->Ecx, c->Edx, c->Esi, c->Edi, c->Ebp, c->Esp, seq);
    if (k < 4) {                        /* the return addresses into c2 found on the stack (a few may be stale) */
        DWORD *sp = (DWORD *)c->Esp; int n = 0, i; char *e = strchr(fault_txt[k], '\n');
        if (e) {
            e += _snprintf(e, 399 - (e - fault_txt[k]), " callers");
            for (i = 0; i < 400 && n < 8 && e - fault_txt[k] < 380; i++) {
                DWORD v = rd((DWORD)(sp + i));    /* (guarded: 0 past the stack's end) */
                if (v > imgbase + delta + 0x1000 && v < imgbase + delta + 0x200000 && (BYTE)rb(v - 5) == 0xe8) { e += sprintf(e, " %lx", v - delta); n++; }
            }
            strcpy(e, "\n");
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void ending(void) {              /* the end of a log: once per process, or per file (`batch`) */
    LONG k;
    for (k = 0; k < nfault && k < 4; k++) out("\n%s", fault_txt[k]);
    if (nfault > 4) out("# exceptions in c2: %ld (the first 4 above)\n", nfault);
    cnending();
    out("# end seq %lu\n", seq);
}

BOOL WINAPI DllMain(HINSTANCE hi, DWORD reason, LPVOID res) {
    if (reason == DLL_PROCESS_ATTACH) {
        HMODULE c2 = GetModuleHandleA("c2.dll");
        bt.logf = INVALID_HANDLE_VALUE; bt.hi = hi;
        DisableThreadLibraryCalls(hi);
        if (c2) install((BYTE *)c2);
        if (c2 && bt.logf != INVALID_HANDLE_VALUE) {
            typedef PVOID (WINAPI *aveh_fn)(DWORD, LONG (WINAPI *)(EXCEPTION_POINTERS *));
            aveh_fn aveh = (aveh_fn)GetProcAddress(GetModuleHandleA("kernel32.dll"), "AddVectoredExceptionHandler");
            if (aveh) aveh(1, fault_log);
        }
    } else if (reason == DLL_PROCESS_DETACH) {
        if (bt.logf != INVALID_HANDLE_VALUE) {
            if (!bt.on) ending();
            else out(bt.in ? "\n# batch ended inside file %d\n" : "# batch end %d\n", bt.in ? bt.sec : bt.n);
            flush(); CloseHandle(bt.logf); bt.logf = INVALID_HANDLE_VALUE;
        }
    }
    return TRUE;
}
'''

def cave(dll="c2trace.dll"):
    """The entry-point cave: LoadLibrary(dll) once at process attach, then c2's own entry. `dll` (c2trace.dll, or
    tools/c2count.py's c2count.dll) must be 11 characters, so the 0x40 bytes the patch checks hold it."""
    assert len(dll) == 11
    c = CAVE_RVA
    ex = LOADLIB_EXW                       # LoadLibraryExW(name, 0, 0): two more pushes (the Xbox 360 c2 imports no
    n = 0x21 + (4 if ex else 0)            # other loader); n = the cave's code length, the string follows it
    code = bytes.fromhex("837c240801") + b"\x75" + bytes([n - 0xc]) + bytes.fromhex("60" "e800000000" "5b")
    if ex:
        code += bytes.fromhex("6a00" "6a00")                                # push 0 (dwFlags); push 0 (hFile)
    code += b"\x8d\x83" + struct.pack("<i", (NAME_RVA or c + n) - (c + 0xd))  # lea eax,[ebx+str]
    code += b"\x50"                                                         # push eax
    code += b"\xff\x93" + struct.pack("<i", IAT_LOADLIBRARYA - (c + 0xd))   # call [ebx+IAT]
    code += b"\x61"                                                         # popad
    code += b"\xe9" + struct.pack("<i", ENTRY_RVA - (c + n))                # jmp original entry
    assert len(code) == n
    if NAME_RVA:                                           # the name lives elsewhere (patch.name_rva): code only
        return code
    if LOADLIB_W or ex:
        out = code + (dll + "\0").encode("utf-16-le")   # 0x21 + 24 / 0x25 + 24: inside the 0x40 the patch checks
        assert len(out) <= 0x40
        return out
    return code + (dll + "\0").encode()


def patch_c2(data, dll="c2trace.dll"):
    data = bytearray(data)
    lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    opt = lfanew + 24
    nsec = struct.unpack_from("<H", data, lfanew + 6)[0]
    shdr = opt + struct.unpack_from("<H", data, lfanew + 20)[0]
    assert data[shdr:shdr + 5] == b".text" and nsec == NSEC
    assert struct.unpack_from("<I", data, opt + 16)[0] == ENTRY_RVA, "c2.dll is not the pristine %s build" % (
        c2build.get("version", "50727.762"))
    assert struct.unpack_from("<I", data, shdr + 8)[0] == TEXT_HDR_VSIZE
    co = CAVE_RVA - FILE_DELTA                                             # 14.00 .text: file offset == RVA
    cv = cave(dll)
    room = 0x40 if not NAME_RVA else len(cv)
    assert data[co:co + room] == bytes(room)
    data[co:co + len(cv)] = cv
    struct.pack_into("<I", data, opt + 16, CAVE_RVA)                       # AddressOfEntryPoint
    struct.pack_into("<I", data, shdr + 8, CAVE_RVA + room - 0x1000)       # .text VirtualSize covers the cave
    if NAME_RVA:
        # the DLL name in another section's file-backed slack (17.00.50727 RTM: .text has 0x24 bytes past its
        # VirtualSize, the code alone fits; a .text grown on disk made c2 fail with an internal error)
        name = (dll + "\0").encode("utf-16-le") if LOADLIB_W or LOADLIB_EXW else (dll + "\0").encode()
        for k in range(nsec):
            h = shdr + 40 * k
            vs, va, rs, rp = struct.unpack_from("<IIII", data, h + 8)
            if va <= NAME_RVA and NAME_RVA + len(name) <= va + rs:
                fo = rp + NAME_RVA - va
                assert data[fo:fo + len(name)] == bytes(len(name)), "patch.name_rva is not free"
                data[fo:fo + len(name)] = name
                if NAME_RVA + len(name) > va + vs:
                    struct.pack_into("<I", data, h + 8, NAME_RVA + len(name) - va)   # VirtualSize covers it
                break
        else:
            raise AssertionError("patch.name_rva %x is in no section's raw data" % NAME_RVA)
    import pefile
    pe = pefile.PE(data=bytes(data), fast_load=True)
    struct.pack_into("<I", data, opt + 64, pe.generate_checksum())
    return bytes(data)


LOGCAP_RC = 0xc2          # c2trace.dll ended the compile at its log size cap (C2TRACE_MAXLOG_MB): `# log cap reached`


def _log_ended(log):
    """True when the trace log ends with the DLL's `# end seq N` line (written at c2's process detach)."""
    try:
        with open(log, "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - 4096))
            return b"# end seq " in f.read()
    except OSError:
        return False


def _replace(path, data):
    """Write a file by rename, so a compile that has the old one mapped (another agent's, under wine) keeps it."""
    tmp = path + ".new%d" % os.getpid()
    open(tmp, "wb").write(data)
    os.replace(tmp, path)


def dll_builder():
    """(build, toolchain root) whose cl compiles c2trace.dll. The table's dll_build is a build or a list of them in
    order of preference: the first one set up here is used (17.00: its own x86 cl, else 14.00's); none: this build."""
    db = c2build.get("dll_build")
    def root(b):
        r = c2build.ALIASES.get(b, b)
        return os.path.join(ROOT, "work", "toolchain", "vs2005") if r == c2build.DEFAULT else c2build.toolchain(False, r)
    if not db:
        return None, root(c2build.name())
    for b in ([db] if isinstance(db, str) else db):
        if os.path.isfile(c2build.tcpath(root(b), "VC", "Bin", "cl.exe")):
            return b, root(b)
    if _vcvars32_bat():                   # fallback: no listed build is set up, but the host has a Visual Studio x86 cl
        return "vcvars32", None
    sys.exit("c2trace.dll is compiled by cl %s, and none is set up here (tools/c2build.py setup --c2 BUILD)" %
             " or ".join([db] if isinstance(db, str) else db))


def kernel32_lib(root, cl, env, d):
    """None when the toolchain has kernel32.lib. Else (Visual C++ 2012 from the ISO, no Windows SDK) an import
    library made here, kept as <root>/c2trace-kernel32.lib: link once without it, take every stdcall symbol the
    linker misses (DLL_SRC's and the static CRT's kernel32 functions), `lib /DEF` them, then mark each import
    record "undecorate" (lib names a DEF's `Sleep@4` import "Sleep@4"; Windows exports "Sleep")."""
    lib = c2build.tcpath(root, "SDK", "Lib")
    if os.path.isdir(lib) and any(f.lower() == "kernel32.lib" for f in os.listdir(lib)):
        return None
    out_lib = os.path.join(root, "c2trace-kernel32.lib")
    if os.path.isfile(out_lib):
        return out_lib
    rc, out = run_tool(cl + ["/link", "/NODEFAULTLIB:kernel32.lib"], trace=False, extra_env=env)
    syms = sorted(set(re.findall(r"unresolved external symbol (?:__imp_)?_(\w+@\d+)", out)))
    if not syms:
        sys.exit("no kernel32.lib in %s, and the linker names no missing function:\n%s" % (lib, out))
    dfile = os.path.join(d, "kernel32.def")
    open(dfile, "w").write("LIBRARY kernel32.dll\nEXPORTS\n" + "".join("  %s\n" % x for x in syms))
    tmp = os.path.join(d, "kernel32.lib")
    # link /LIB: the x86 bin/ that MSVC-2012-Decomp's setup unpacks has no lib.exe
    rc, out = run_tool(["--tool", "link", "/LIB", "/nologo", "/MACHINE:X86", "/DEF:" + dfile, "/OUT:" + tmp], trace=False,
                       extra_env=env)
    if rc or not os.path.isfile(tmp):
        sys.exit("lib /DEF for kernel32.lib failed:\n" + out)
    b = bytearray(open(tmp, "rb").read())
    i = 8                                      # "!<arch>\n", then 60-byte member headers
    while i + 60 <= len(b):
        size, m = int(b[i + 48:i + 58].decode().strip()), i + 60
        if b[m:m + 4] == b"\0\0\xff\xff":          # a short import record: name type in bits 2-4 of the word at +18
            w = int.from_bytes(b[m + 18:m + 20], "little")
            b[m + 18:m + 20] = ((w & ~(7 << 2)) | (3 << 2)).to_bytes(2, "little")
        i = m + size + (size & 1)
    _replace(out_lib, bytes(b))
    print("made %s: %d kernel32 functions (no Windows SDK here)" % (os.path.relpath(out_lib, ROOT), len(syms)))
    return out_lib


DLL_KEPT = {"bt"}      # c2trace.dll's variables that live as long as the process; every other one is reset per file


def check_statics(obj):
    """[(section, name)] of c2trace.obj's variables outside .c2td / .c2tb (what batch_enter copies back for each file of a
    process) that are not in DLL_KEPT: such a variable would carry one file's state into the next. None when the
    compiler that built it is too old for the sections (13.00, VC6: the DLL has no `batch` there)."""
    b = open(obj, "rb").read()
    nsec, _, st, ns, oh = struct.unpack_from("<HIIIH", b, 2)
    strs = st + 18 * ns

    def text(o):
        if b[o:o + 4] != b"\0\0\0\0":
            return b[o:o + 8].rstrip(b"\0").decode("latin-1")
        p = strs + struct.unpack_from("<I", b, o + 4)[0]
        return b[p:b.index(b"\0", p)].decode("latin-1")
    secs = [text(20 + oh + 40 * k) for k in range(nsec)]
    flags = [struct.unpack_from("<I", b, 20 + oh + 40 * k + 36)[0] for k in range(nsec)]
    if ".c2tb" not in secs:
        return None
    out, i = [], 0
    while i < ns:
        o = st + 18 * i
        val, sec, _ty, cl, aux = struct.unpack_from("<IhHBB", b, o + 8)
        name = text(o)
        i += 1 + aux
        if sec == 0 and cl == 2 and val:                               # a common variable: the linker puts it in .bss
            out.append(("common", name))
        if sec <= 0 or not flags[sec - 1] & 0x80000000 or secs[sec - 1] in (".c2td", ".c2tb") or name == secs[sec - 1]:
            continue                                                   # (0x80000000: a writable section)
        if name.lstrip("_") not in DLL_KEPT:
            out.append((secs[sec - 1], name))
    return out


def install():
    if not os.path.isdir(TRACE):
        sys.exit("missing %s: cp -RL work/toolchain/vs2005 work/toolchain/vs2005-trace" % TRACE)
    orig = open(ORIG_C2, "rb").read()
    if c2build.table() and c2build.sha256(ORIG_C2) != c2build.get("c2_sha256"):
        sys.exit("%s is not c2.dll %s" % (ORIG_C2, c2build.get("version")))
    _replace(os.path.join(TBIN, "c2.dll"), patch_c2(orig))
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        src = os.path.join(d, "c2trace.c")
        open(src, "w").write(DLL_SRC)
        db, root = dll_builder()              # a cross compiler (17.00 x64) builds c2trace.dll with an x86 cl
        if db == "vcvars32":                  # none set up (no 14.00 / 15.00 x86 cl): the host's Visual Studio x86 cl
            _host_dll(src, d)
            return _installed()
        env = {"C2_BUILD": db} if db else None
        cl = ["/nologo", "/O2", "/MT", "/LD", "/W2", src, "/Fo" + os.path.join(d, "c2trace.obj"),
              "/Fe" + os.path.join(d, "c2trace.dll")]
        inc = c2build.tcpath(root, "SDK", "Include")
        if not any(os.path.isfile(c2build.tcpath(inc, *w)) for w in (("windows.h",), ("um", "windows.h"))):
            cl.insert(1, "/DC2T_NOSDK")       # VC++ 2012 from the ISO alone: DLL_SRC declares what it uses
        k32 = kernel32_lib(root, cl, env, d)
        if k32:
            cl += ["/link", "/NODEFAULTLIB:kernel32.lib", k32]
        rc, out = run_tool(cl, trace=False, extra_env=env)
        if rc:
            sys.exit(out)
        bad = check_statics(os.path.join(d, "c2trace.obj"))
        if bad:
            sys.exit("c2trace.dll: variables outside the sections that are reset for each file (docs/c2/c2force.md "
                     "\"Several files in one process\"): %s" % ", ".join("%s in %s" % (n, x) for x, n in bad))
        _replace(os.path.join(TBIN, "c2trace.dll"), open(os.path.join(d, "c2trace.dll"), "rb").read())
    _installed()


def _build_x86(cl):
    """(rc, output) of the cl that builds c2trace.dll (install): for fecache's nofe.dll."""
    db, _root = dll_builder()
    return (1, "") if db == "vcvars32" else run_tool(cl, trace=False, extra_env={"C2_BUILD": db} if db else None)


def _vcvars32_bat():
    """The host Visual Studio's vcvars32.bat (Windows only): C2TRACE_VCVARS32, else vswhere's latest install with the VC
    tools. None when there is none."""
    bat = os.environ.get("C2TRACE_VCVARS32")
    if not bat and os.name == "nt":
        vsw = os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), "Microsoft Visual Studio",
                           "Installer", "vswhere.exe")
        p = subprocess.run([vsw, "-latest", "-products", "*", "-requires",
                            "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"],
                           capture_output=True, text=True) if os.path.isfile(vsw) else None
        inst = p.stdout.strip().splitlines()[0] if p and p.stdout.strip() else ""
        bat = os.path.join(inst, "VC", "Auxiliary", "Build", "vcvars32.bat") if inst else None
    return bat if bat and os.path.isfile(bat) else None


def _host_dll(src, d):
    """c2trace.dll built by the host's x86 cl through vcvars32.bat (the dll_builder fallback)."""
    script = os.path.join(d, "build.cmd")
    open(script, "w").write('@call "%s" >nul\r\ncl /nologo /O2 /MT /LD /W2 "%s" /Fo"%s" /Fe"%s"\r\n' % (
        _vcvars32_bat(), src, os.path.join(d, "c2trace.obj"), os.path.join(d, "c2trace.dll")))
    p = subprocess.run(["cmd", "/c", script], capture_output=True, text=True, errors="replace", cwd=d)
    if p.returncode or not os.path.isfile(os.path.join(d, "c2trace.dll")):
        sys.exit(p.stdout + p.stderr)
    _replace(os.path.join(TBIN, "c2trace.dll"), open(os.path.join(d, "c2trace.dll"), "rb").read())


def _installed():
    print("patched %s (entry -> cave at rva %x), built %s" % (os.path.join(TBIN, "c2.dll"), CAVE_RVA,
                                                             os.path.join(TBIN, "c2trace.dll")))
    # local to this checkout (work/ is never shared): e.g. copy the new DLLs to a compile server. Per checkout, not
    # per user: another checkout (c2scope next to this repo) must not run this one's deploy.
    hook = os.path.join(ROOT, "work", "c2trace-post-install")
    if os.path.isfile(hook):
        cmd = open(hook).read().strip()
        if cmd:
            print("running %s: %s" % (hook, cmd))
            subprocess.run(cmd, shell=True, cwd=ROOT)


_FAST = {}
_FAST_LOCK = __import__("threading").Lock()


def _fast_cl(root):
    """(cl.exe, environment) of toolchain `root` as tools/msvc.py would run it, built once per process: a separate
    msvc module instance with TC set to `root`. None off Windows (Wine needs msvc.py's prefix handling) or when the
    toolchain has no cl.exe. A peer session, 2026-12-05: msvc.py's Python start per traced compile was most of a short
    compile's time (the f4c.py -> msvc11.py chain: 1.03 s against 0.42 s cl.exe straight)."""
    with _FAST_LOCK:
        if root not in _FAST:
            res = None
            try:
                if msvc.NATIVE and not os.environ.get("C2TRACE_NO_FAST"):     # 1: the msvc.py route
                    import importlib.util
                    spec = importlib.util.spec_from_file_location("msvc_fast_%d" % len(_FAST),
                                                                  os.path.join(ROOT, "tools", "msvc.py"))
                    m = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(m)
                    m.TC, m.BUILD = m.Path(root), None
                    cl = m.tc("VC/Bin/cl.exe")
                    if cl.is_file():
                        res = (str(cl), m.env())
            except Exception:                          # noqa: BLE001
                res = None
            _FAST[root] = res
        return _FAST[root]


def run_tool(args, trace=True, extra_env=None, timeout=None):
    """(exit status, output) of a tool of the (traced) toolchain. timeout: seconds, then it is killed with what it
    started and subprocess.TimeoutExpired raised."""
    fast = _fast_cl(TRACE) if trace and not (args[:1] and (args[0] == "--tool" or args[0].lower() in msvc.TOOLS)) \
        else None
    if fast:                                           # cl.exe straight (what msvc.py would start), no Python start
        e = dict(fast[1])
        e["VS8_ROOT"] = TRACE
        e.update(extra_env or {})
        p = subprocess.run([fast[0]] + list(args), env=e, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).decode("latin-1")
    e = os.environ.copy()
    if trace:
        e["VS8_ROOT"] = TRACE
    e.update(extra_env or {})
    cmd = [sys.executable, os.path.join(ROOT, "tools", "msvc.py")] + args
    if timeout is None or os.name == "nt":
        p = subprocess.run(cmd, env=e, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace",
                           timeout=timeout)
        return p.returncode, p.stdout + p.stderr
    with subprocess.Popen(cmd, env=e, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                          errors="replace", start_new_session=True) as p:
        try:
            out, err = p.communicate(timeout=timeout)
        except BaseException:
            os.killpg(p.pid, 9)                        # msvc.py and the cl it waits for (the wine keeper has its own)
            p.wait()
            raise
    return p.returncode, out + err


def run_pch(args, remote=True):
    """A /Yc compile (rwsweep's and c2force's precompiled header): on the compile server when `remote` and it takes it
    (the client ships the headers and brings the .pch back, stamped as the server's, so the /Yu compiles that follow
    go there too: docs/c2/remote.md "Precompiled headers"), else here under wine. A /Yu compile that is forced
    (c2force) always runs here, so its header is made with remote=False. -> (rc, text)."""
    # opt-in (C2TRACE_PCH_REMOTE=1): a header made on the server records the stage's header paths, so a /Yu compile
    # that then falls back to wine (server busy, a header missed) cannot use it; with the server taking every job it works
    if remote and os.environ.get("C2TRACE_PCH_REMOTE") == "1" and os.environ.get("MSVC_REMOTE") != "0" and \
            os.environ.get("C2TRACE_REMOTE") != "0":
        r = msvc.run_remote(args) if hasattr(msvc, "run_remote") else None     # (not in a release copy)
        if r is not None and r[0] == 0:
            return r
    return run_tool(args)       # (msvc.py sends it to a compile server that is up, else it is made here)


# Compile servers on a Windows machine, used for every traced compile when one is reachable. The clients come from
# C2TRACE_REMOTE (one path; "0" turns remote compiles off) or from the local file ~/.config/c2trace-remote: one client
# per line, tried in order, each optionally followed by the build prefixes it serves (`/path/client.py 13.10`).
# A client takes cl's arguments, MB_RC_TC (the traced compiler directory's name), MB_RC_TRACE_CFG and MB_RC_TRACE_LOG,
# and exits with cl's status, 75 (busy) or 76 (cannot compile this here). No client configured: compile locally.
def _remote_clients():
    path = os.path.expanduser("~/.config/c2trace-remote")
    out = []
    try:
        for line in open(path):
            parts = line.split()
            if parts and not parts[0].startswith("#"):
                out.append((os.path.expanduser(parts[0]), parts[1:]))
    except OSError:
        pass
    return out


REMOTE_CLIENTS = _remote_clients()
REMOTE_DEFAULT = REMOTE_CLIENTS[0][0] if REMOTE_CLIENTS else ""


def remote_configured():
    """Is a compile server configured (and not turned off with C2TRACE_REMOTE=0)? Tools that refuse to fall back to
    wine (effectmine, icount) refuse only then: with no server configured, every traced compile is local anyway."""
    v = os.environ.get("C2TRACE_REMOTE")
    if v == "0":
        return False
    return bool(v) or bool(REMOTE_CLIENTS)


def local_refused():
    """Would a traced compile that the compile server did not take be refused here rather than run under wine?
    icount and effectmine (and tools that import it) refuse while a server is configured, unless local compiles were
    asked for: --allow-local (any tool: c2build takes it from the command line) = EFFECTMINE_ALLOW_LOCAL=1, C2S_OFF=1,
    or C2TRACE_REMOTE=0 (no server tried at all). The release never refuses: local wine is its normal path."""
    if os.environ.get("EFFECTMINE_ALLOW_LOCAL") != "1" and os.environ.get("C2S_OFF") != "1":
        return remote_configured()
    return False


def run_remote(args, cfg, log):
    """The traced compile on a Windows machine instead of under wine, or None to compile here (see REMOTE_CLIENTS).
    The client ships the source, the headers it reaches and the hook list, and writes the listing, object and trace
    log back to the paths asked for."""
    if os.environ.get("C2TRACE_REMOTE") == "0":
        return None
    if any(a in ("/Zi", "/ZI", "/Z7") for a in args) or any(a[:3].upper() == "/GL" for a in args):
        return None                                    # /GL objects belong to the local link (c2ltcg)
    pch = next((a for a in args if a[:3] in ("/Fp", "-Fp")), None) if any(a[:3] in ("/Yu", "-Yu") for a in args) else None
    plain = [a for a in args if a[:3] not in ("/Yu", "-Yu", "/Fp", "-Fp")]
    if pch in _PCH_LOCAL:           # a header the server refused before: the whole unit there, not a wine compile here
        args, pch = plain, None
    clients = [(os.environ["C2TRACE_REMOTE"], [])] if os.environ.get("C2TRACE_REMOTE") else REMOTE_CLIENTS
    for client, builds in clients:
        if not os.path.isfile(client) or (builds and not any(c2build.name().startswith(b) for b in builds)):
            continue
        r = _run_remote_client(client, args, cfg, log)
        if pch and (r is None or r[0] and PCH_REFUSED.search(r[1])):   # (None: the client would not ship it)
            _PCH_LOCAL.add(pch)                        # a header the cl there cannot use (made here, or its source
            if os.path.exists(log):                    # is gone there): the whole unit there instead
                os.remove(log)
            r = _run_remote_client(client, plain, cfg, log)
        if r is not None:
            return r
    return None


def _run_remote_client(client, args, cfg, log):
    # not msvc.winpath: it resolves symlinks, and the client tells a toolchain header (already on the server) from a
    # file to ship by the path as written
    # A path that already has a drive (`/IZ:\...`, as a caller that runs cl under wine itself spells it) is passed as
    # written: abspath would glue it under the cwd (Z:\cwd\Z:\...) and the client then misses the directory.
    wp = lambda q: q if re.match(r"[A-Za-z]:[\\/]", q) else "Z:" + os.path.abspath(q).replace("/", "\\")
    w = []
    for a in args:
        if a[:3] in ("/Fd", "-Fd"):
            continue                                   # only /Zi writes a PDB, and /Zi compiles stay here
        if a[:2] in ("/I", "-I") and len(a) > 2 and a[2] != "{":
            a = "/I" + wp(a[2:])
        elif a[:3] in ("/Fa", "/Fo", "/Fp") and len(a) > 3:
            a = a[:3] + wp(a[3:])
        elif a[:1] not in "/-" or os.path.isfile(a):   # a source: an absolute path here starts with "/" like an option
            a = wp(a)
        if a[:2] == "/E" and a not in ("/E", "/EP"):
            a = "-" + a[1:]                            # the client reads every /E... as "preprocess": -EHsc is the same option
        w.append(a)
    e = dict(os.environ, MB_RC_TC=os.path.basename(TRACE), MB_RC_TRACE_CFG=cfg, MB_RC_TRACE_LOG=log)
    for attempt in range(40):                          # 75: every slot there is taken (or a connect timed out); wait, a
        p = subprocess.run([sys.executable, client] + w, env=e, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                           errors="replace")           # compile there is far cheaper than one more wine process here
        if p.returncode != 75:
            break
        time.sleep(0.5 + 0.1 * attempt)
    if p.returncode in (75, 76) or (not os.path.exists(log) and p.returncode == 0):
        if os.environ.get("C2TRACE_REMOTE_DEBUG"):
            sys.stderr.write("c2trace: remote compile declined (%d), compiling here\n%s" % (
                p.returncode, (p.stdout + p.stderr)[-1500:]))
        return None
    if not _REMOTE_SAID:
        _REMOTE_SAID.append(1)
        sys.stderr.write("c2trace: traced compiles run on the remote compile server (%s); C2TRACE_REMOTE=0 keeps "
                         "them local\n" % os.path.basename(client))
    return p.returncode, p.stdout + p.stderr


_REMOTE_SAID = []
_PCH_LOCAL = set()         # /Fp options a compile server refused: those compiles go there without the header
PCH_REFUSED = msvc.PCH_REFUSED
_FPDUMP_SAID = []
# traced compiles run_trace started in this process: "compiles" (cl ran), "cached" (a ccache hit), "seconds" (both):
# a long-running tool's progress line (c2force's derive) reads them
STATS = {"compiles": 0, "cached": 0, "seconds": 0.0}


def steal_len(img, va):
    """Whole prologue instructions (>= 5 bytes) to move into the trampoline: (length, [(len, kind, cc, target)]).
    Relative jcc/jmp/call are re-encoded by the DLL (kind 1/2/3); anything else that is eip-relative is refused."""
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    n, ins = 0, []
    for i in md.disasm(img.read(va, 32), va):
        op = i.bytes
        imm = i.operands[0].imm if i.operands and i.operands[0].type == capstone.x86.X86_OP_IMM else None
        if i.group(capstone.CS_GRP_RET) or i.group(capstone.CS_GRP_INT) or (
                (i.group(capstone.CS_GRP_JUMP) or i.group(capstone.CS_GRP_CALL)) and imm is None) or \
                i.mnemonic in ("jecxz", "jcxz", "loop", "loope", "loopne"):
            raise SystemExit("%08x: cannot displace %s %s from the hooked prologue" % (i.address, i.mnemonic, i.op_str))
        if i.group(capstone.CS_GRP_CALL):
            kind, cc = 3, 0
        elif i.mnemonic == "jmp":
            kind, cc = 2, 0
        elif i.group(capstone.CS_GRP_JUMP):
            kind, cc = 1, (op[0] - 0x70) if 0x70 <= op[0] <= 0x7f else (op[1] - 0x80)
        else:
            kind, cc = 0, 0
        ins.append((i.size, kind, cc, (imm - img.base) if kind else 0))
        n += i.size
        if n >= 5 or kind == 2:
            break
    if n < 5:
        raise SystemExit("%08x: function too short to hook" % va)
    row = containing(img, va)
    if row:  # nothing in the function may branch into the moved bytes
        if row["va"] + row["size"] < va + n:
            raise SystemExit("%08x: the 5-byte detour would run past the end of %s" % (va, row["symbol"]))
        for i in md.disasm(img.read(row["va"], row["size"]), row["va"]):
            if i.group(capstone.CS_GRP_JUMP) and i.operands and i.operands[0].type == capstone.x86.X86_OP_IMM:
                if va < i.operands[0].imm < va + n:
                    raise SystemExit("%08x branches into the hooked prologue of %08x" % (i.address, va))
    return n, ins


def containing(img, va):
    import bisect
    k = bisect.bisect_right(img.starts, va) - 1
    r = img.by_va[img.starts[k]] if k >= 0 else None
    # a table build ships a sparse index (no PDB; functions scattered by BBT, sizes unknown): any address in
    # that image's own .text can be hooked. sparseness and the .text bounds belong to the image, taken when it
    # was loaded. ambient C2_BUILD and the import-time TEXT_HDR_VSIZE describe whichever build this process
    # started as, and a checker restores that before the lookup, so they are only the fallback for an image
    # that recorded neither. the caller still has to check the address is an instruction nothing branches into.
    sparse = getattr(img, "sparse", None)
    if sparse is None:
        sparse = bool(c2build.table())
    lo, hi = getattr(img, "text_lo", None), getattr(img, "text_hi", None)
    if lo is None or hi is None:
        lo, hi = img.base + 0x1000, img.base + TEXT_HDR_VSIZE + 0x1000
    if sparse and not (r and va < r["va"] + r["size"]) and lo <= va < hi:
        return dict(va=va, size=16, symbol="%08x" % va, flags="address")
    return r if r and va < r["va"] + r["size"] else None


def parse_hook(img, text):
    """NAME[+0xOFF] or VA, '=' entry specs, '/x' exit specs. A hook not at a function start is a probe:
    it logs registers/specs when that instruction is reached, sN are words at the current esp, no exit."""
    text, _, xspecs = text.partition("/x")
    name, _, specs = text.partition("=")
    base, _, off = name.partition("+")
    try:
        va = int(base, 16)
    except ValueError:
        r = img.func(base)
        if not r:
            sys.exit("no c2 function %s" % base)
        va = r["va"]
    va += int(off, 0) if off else 0
    fn = containing(img, va)
    if not fn:
        sys.exit("%08x is not inside a known c2 function" % va)
    entry = fn["va"] == va
    sym = fn["symbol"] + ("" if entry else "+0x%x" % (va - fn["va"]))
    loose = fn.get("flags") in ("probe", "address")     # another c2 build: a listed probe, or a bare address
    if loose:        # never given exit logging by --exit; a bare address counts as an entry only with /x specs
        entry = fn["flags"] == "address" and bool(xspecs)
    if xspecs and not entry:
        sys.exit("%s: exit specs need a function-entry hook" % sym)
    if not entry and not loose:  # a probe must sit on an instruction boundary (linear sweep of the function)
        import capstone
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        if va not in {i.address for i in md.disasm(img.read(fn["va"], fn["size"]), fn["va"])}:
            sys.exit("%s (%08x) is not an instruction boundary" % (sym, va))
    return dict(va=va, name=sym, entry=entry, fn=fn, e=[s for s in specs.split(",") if s],
                x=[s for s in xspecs.split(",") if s])


def decode(log, hooks, raw):
    if raw:
        return log
    out = []
    for ln in log.splitlines():
        if ln.startswith("#") or ln.startswith("T ") or "|" not in ln:
            out.append(ln)
            continue
        head, _, rest = ln.partition("|")
        f = head.split()
        h = hooks[int(f[3])]
        vals = _split(rest)
        ind = "  " * int(f[2])
        if f[0] == "E":
            regs = dict(zip("eax ecx edx ebx ebp esi edi esp".split(), f[4:12]))
            sp = " ".join("%s=%s" % (s, v) for s, v in zip(h["e"], vals))
            out.append("%5s %s> %s  ecx=%s edx=%s eax=%s esp=%s%s" % (f[1], ind, h["name"], regs["ecx"], regs["edx"],
                                                                    regs["eax"], regs["esp"], "  " + sp if sp else ""))
        else:
            sp = " ".join("%s=%s" % (s, v) for s, v in zip(h["x"], vals))
            out.append("%5s %s< %s  eax=%s%s" % (f[1], ind, h["name"], f[4], "  " + sp if sp else ""))
    return "\n".join(out) + "\n"


def _load_rs():
    """The Rust fast path (tools/c2rs, crate pyext: module c2scope_py), or None: not built, or C2SCOPE_PY=1. Its
    split / split_sval are _split / [c2regs.sval(x) for x in _split(s)] (tests/trace_rs_diff.py; tracer.md "Rust")."""
    if os.environ.get("C2SCOPE_PY", "") not in ("", "0"):
        return None
    if "c2scope_py" in sys.modules:
        m = sys.modules["c2scope_py"]
        return m if hasattr(m, "split_sval") else None
    d = os.path.join(os.path.dirname(os.path.abspath(__file__)), "c2rs", "target", "release")
    for n in ("libc2scope_py.dylib", "libc2scope_py.so", "c2scope_py.dll"):
        p = os.path.join(d, n)
        if os.path.isfile(p):
            try:
                import importlib.machinery, importlib.util
                ld = importlib.machinery.ExtensionFileLoader("c2scope_py", p)
                m = importlib.util.module_from_spec(importlib.util.spec_from_file_location("c2scope_py", p, loader=ld))
                ld.exec_module(m)
                sys.modules["c2scope_py"] = m
                return m if hasattr(m, "split_sval") else None    # an older build without the tokenizer
            except (ImportError, OSError):
                return None
    return None


_RS = _load_rs()


def _split(s):
    """The values of an event line after its `|`: blank-separated, a `[..]` (nested) or `".."` token kept whole."""
    if _RS is not None:
        return _RS.split(s)
    return _split_py(s)


def _split_py(s):
    out, cur, lvl, q = [], "", 0, False
    for ch in s.strip() + " ":
        if ch == '"':
            q = not q
        elif ch == "[" and not q:
            lvl += 1
        elif ch == "]" and not q:
            lvl -= 1
        if ch == " " and not lvl and not q:
            if cur:
                out.append(cur)
            cur = ""
        else:
            cur += ch
    return out


def func_filter(pat):
    """The `func` lines of the trace config for a --func value: the decorated-name text it is looked up as
    (func_pat), split around anonymous-namespace hashes (the DLL tests plain substrings; the hash depends on the
    compile's path). [] selects everything."""
    p = func_pat(pat) if pat else ""
    return [x for x in re.split(r"\?A0x[0-9a-fA-F]*@", p) if x and not x.isspace()][:4] if p else []


def curfunc_va():
    """c2 VA of _CurFunc (the FUNC being compiled) in this build."""
    return c2build.get("globals", {}).get("_CurFunc", "10d123ac") if c2build.table() else "10d123ac"


def write_cfg(cfg, img, hooks, maxn=None, exit_all=False, func=None, forced=None, byfunc=None):
    """The trace config c2trace.dll reads (%C2TRACE_CFG%) for these parsed hooks. `func` (or the environment
    variable C2TRACE_FUNC when func is None, else the tool's own --func; C2TRACE_FUNC= empty turns it off): log only
    while that function is compiled (DLL directive `func`).
    byfunc: (--func value, k, j) for a trace that needs a function's events from before _CurFunc names it: hooks[k] is
    SymInit (a function starts), hooks[j] the IL reader (DLL directives `begin`, `named`, `bfunc`; a DLL that does not
    know them logs every function: byfunc_said)."""
    if byfunc:
        func = False
    if func is None:   # C2TRACE_FUNC (set and empty: no filter), else the tool's --func
        func = (os.environ["C2TRACE_FUNC"] if "C2TRACE_FUNC" in os.environ else ARGV_FUNC) or None
    with open(cfg, "w") as f:
        if maxn is not None:
            f.write("max %d\n" % maxn)
        ff = func_filter(func)
        if ff:
            if c2build.table() and not (c2build.get("dll") or {}).get("curfunctls") and not (c2build.get("globals") or {}).get("_CurFunc"):
                sys.exit("c2trace: --func filter on %s requires dll.curfunctls or globals._CurFunc in "
                         "tools/c2builds/%s.json" % (c2build.name(), c2build.name()))
            f.write("set curfunc %s\n" % curfunc_va())
            f.writelines("func %s\n" % x for x in ff)
        elif ((force_file() if forced is None else forced) or os.environ.get("C2FEED")) and not c2build.get("gen17"):
            # c2force (T32), c2feed: the DLL reads _CurFunc
            f.write("set curfunc %s\n" % curfunc_va())
        rname = c2build.get("reader_name") if c2build.table() else "s1>4"      # the reader's FUNC argument -> its name
        if byfunc and rname and func_filter(byfunc[0]):
            f.write("begin %d\nnamed %d %s\n" % (byfunc[1], byfunc[2], rname))
            f.writelines("bfunc %s\n" % x for x in func_filter(byfunc[0]))
        if os.environ.get("C2TRACE_ILMAX"):
            f.write("ilmax %d\n" % int(os.environ["C2TRACE_ILMAX"]))
        if os.environ.get("C2TRACE_ILPAS"):          # memory leaves print their PAS index (tools/loadcse.py)
            f.write("set ilpas %s\n" % (os.environ["C2TRACE_ILPAS"] if os.environ["C2TRACE_ILPAS"] != "1" else
                                        c2build.get("dll", {}).get("ilpas_off", "1c")))
        if os.environ.get("C2TRACE_ILVIEW"):         # register leaves read as a view of another symbol: "a~b" (c2feed)
            f.write("set ilview 1\n")
        if os.environ.get("C2TRACE_ILRAW"):          # "T R" raw words after each tuple and leaf (c2ncol.py --il)
            f.write("set ilraw %x\n" % int(os.environ["C2TRACE_ILRAW"]))
        if os.environ.get("C2TRACE_CASEDBG"):        # raw switch case node words (porting casen/casenx)
            f.write("set casedbg 1\n")
        if os.environ.get("C2TRACE_PASDUMP"):        # alias data after each IL dump (tools/dagsim.py)
            f.write("set pasdump 1\n")
        if os.environ.get("C2TRACE_ILSYMW"):         # with ilraw: "T S" the words of each leaf's symbol
            f.write("set ilsymw %x\n" % int(os.environ["C2TRACE_ILSYMW"]))
        if os.environ.get("C2TRACE_ILNUM"):          # tuple numbers after each instruction (tools/c2ncol.py)
            f.write("set ilnum %s\n" % (os.environ["C2TRACE_ILNUM"] if os.environ["C2TRACE_ILNUM"] != "1" else
                                        c2build.get("dll", {}).get("ilnum_off", "28")))
        if c2build.table():
            f.write("set base %s\n" % c2build.get("image_base"))
            f.writelines("set %s %s\n" % kv for kv in sorted(c2build.get("dll", {}).items()))
            f.writelines("op %s %s\n" % kv for kv in sorted(c2build.get("opnames", {}).items()))
            f.writelines("kind %s %s\n" % kv for kv in sorted(c2build.get("kinds", {}).items()))
        if (force_file() if forced is None else forced) and (c2build.get("force") or {}).get("onethread"):
            pk = c2build.get("force")["onethread"]
            for q in range(0, len(pk), 2):
                f.write("poke32 %s %s\n" % (pk[q], pk[q + 1]))
        counts_cfg = False
        taken = {}
        for k, h in enumerate(hooks):
            n, ins = steal_len(img, h["va"])
            # two hooks on the same bytes: the second one would displace the first one's jmp, and c2 crashes (C1001)
            for va, (sz, nm) in taken.items():
                if va < h["va"] + n and h["va"] < va + sz:
                    raise SystemExit("hooks %s (%08x) and %s (%08x) displace the same bytes: move one of them (build table)"
                                     % (nm, va, h["name"], h["va"]))
            taken[h["va"]] = (n, h["name"])
            f.write("# %s\nhook %d %x %d %d\n" % (h["name"], k, h["va"] - img.base, n, int(h["entry"] and (exit_all or bool(h["x"])))))
            if any(kind for _, kind, _, _ in ins):
                f.writelines("i %d %d %d %x\n" % t for t in ins)
            f.writelines("e %s\n" % s for s in h["e"])
            f.writelines("x %s\n" % s for s in h["x"])
            if h.get("batch"):                  # several files in one process: _InvokeCompilerPassW, once per file
                f.write("batch %d\n" % k)
            if h.get("fslot") and h["fslot"].get("kind") == "stackpack":   # x64 (17.00): force_slot64's layout
                f.write("fslot64 %d %s\n" % (k, " ".join(h["fslot"][x] for x in SLOT64_KEYS)))
                if h["fslot"].get("x86"):       # 17.00 x86: 14.00's frame rules on StackPack (force_slot)
                    f.write("fslot86 %s\n" % " ".join(h["fslot"]["x86"]))
            elif h.get("fslot"):                # c2force slots (T32 M2): force_slot's globals
                f.write("fslot %d %s\n" % (k, " ".join(h["fslot"][x] for x in SLOT_KEYS)))
            if h.get("fslot2"):
                f.write("fslot2 %d\n" % k)
            if h.get("fslot") and h["fslot"].get("csize"):   # the colour record (13.00.9466: 0x18 bytes, no /GS byte)
                f.write("fcol %s %d\n" % (h["fslot"]["csize"], int(h["fslot"].get("cgs", "18"), 16)
                                          if h["fslot"].get("cgs", "18") != "-" else -1))
            if h.get("fcolour") and h["fcolour"].get("kind") == "stackpack":   # x64 (17.00): StackPack in a register
                f.write("fcolour86 %d %s %s\n" % (k, h["fcolour"]["cthis"], h["fcolour"]["step"]) if h["fcolour"].get("x86")
                        else "fcolour64 %d %s\n" % (k, h["fcolour"]["cthis"]))
            elif h.get("fcolour"):              # c2force colour order / width: after the colour sort
                f.write("fcolour %d %s %s\n" % (k, h["fcolour"]["nparams"], h["fcolour"]["step"]))
            if h.get("fcelem"):                 # c2force colour membership: colorElemental's element, return, npar
                f.write("fcelem %d %s %s %s%s\n" % (k, h["fcelem"]["sym"], h["fcelem"]["ret"], h["fcelem"]["npar"],
                                                        " %s 40" % h["fcelem"]["this"] if h["fcelem"].get("this") else ""))
            if h.get("ffp"):                    # c2force x87 stack or memory (T35 M3b): where the web is (14.00 /
                f.write("ffp %d %s%s\n" % (k, h["ffp"]["web"], " %s %s" % (h["ffp"]["cls"], h["ffp"].get("clsbase", "0"))
                                          if h["ffp"].get("cls") else ""))   # 15.00: and where Color's class is)
            if h.get("fconv"):                  # c2force callee conventions (T41): 1 MscRemoveDeadArguments' entry,
                f.write("fconv %d %s\n" % (k, h["fconv"]))   # 2 EncProcessSymbols' (the callee records put back)
            if h.get("fflow"):                  # c2force cross-block placement: the point, ret N, its locations
                pt, rn, locs = h["fflow"]
                f.write("fflow %d %d %d %s\n" % (k, pt, rn, " ".join(locs)))
            if h.get("fframel"):                # c2force frame alignment: another build's layout (14.00, 15.00)
                f.write("fframel %s\n" % h["fframel"])
            if h.get("fframeo"):                # c2force frame alignment on / off: their layout (14.00, 15.00)
                f.write("fframeo %s\n" % h["fframeo"])
            if h.get("fframew"):                # c2force frame alignment, `pad+untrained`: the weighing, the profile mode
                f.write("fframew %s\n" % h["fframew"])
            if h.get("fframe"):                 # c2force frame alignment: the point, the hint bit, the flags
                f.write("fframe %d %s\n" % (k, " ".join(str(x) for x in h["fframe"])))
            if h.get("fcounts"):                # c2force profile counts: the point, FUNC's location; c2's functions
                f.write("fcounts %d %d %s %d\n" % (k, h["fcounts"][0], h["fcounts"][1], h["fcounts"][2]))
                if not counts_cfg:
                    np = c2build.get("force")["counts"]
                    f.write("fcountscfg %s\n" % " ".join(np["fn"] + np["glob"] + np["tls"] + [np.get("machine", "14c")] + np["zero"]))
                    if np.get("rec"):           # the inlined helpers' and switches' offsets (fcountsx)
                        f.write("fcountsx %s\n" % " ".join([np["rec"]] + np["inl"]))
                    counts_cfg = True
            if h.get("fshrink"):                # c2force shrink-wrapping: the point and the fields its checks read
                f.write("fshrink %d %s\n" % (k, " ".join(str(x) for x in h["fshrink"])))
            if h.get("fspeed"):                 # c2force size or speed: the flag's TLS offset
                f.write("fspeed %d %s\n" % (k, " ".join(h["fspeed"])))
            if h.get("fspeednc"):               # c2force size or speed for NColor alone: the flag, the point
                f.write("fspeednc %d %s %d\n" % ((k,) + h["fspeednc"]))
            if h.get("flayout"):                # c2force block layout: FUNC's location, the pragma, c2's functions
                f.write("flayout %d %s\n" % (k, " ".join(h["flayout"][1:])))
                if force_point("layout_ccexclude"):     # TupCCExclude, for `B^`
                    f.write("flaypair %s\n" % force_point("layout_ccexclude"))
            if h.get("finl"):                   # c2force inline decisions: the point, the CANDIDATES' loc, node / flags
                f.write("finl %d %s\n" % (k, " ".join(str(x) for x in h["finl"])))
            if h.get("fxorder"):                # c2force prio on NColor: its candidate array, the non-integer count
                f.write("fporder %d %s %s\n" % (k, h["fxorder"]["array"], h["fxorder"]["nfp"]))
            if h.get("fsp"):                    # c2force spill: where SpillObvious holds the web
                f.write("fsp %d %s\n" % (k, h["fsp"]["web"]))
            if h.get("frc7"):                   # c2force recalc (17.00 x86): the step-7 test's locations
                f.write("fprc7 %d %s\n" % (k, " ".join(h["frc7"])))
            if h.get("frl"):                    # c2force recalcload (17.00 x86): NColLoadCanBeRecalcd's helpers, TLS
                f.write("frl %d %s\n" % (k, " ".join(h["frl"][x] for x in ("md", "get", "spill", "has", "tups", "webs",
                                                                            "func", "rng"))))
            if h.get("fgr"):                    # c2force riscify (13.10): GetReg's cursor, register list, count
                f.write("fgr %d %s %s %s\n" % (k, h["fgr"]["cursor"], h["fgr"]["list"], h["fgr"]["count"]))
            if h.get("fswap"):                  # c2force operand swaps (T35 M3a): where the sorted node is
                f.write("fswap %d %s %d %s\n" % (k, h["fswap"]["tup"], k + 1 if h["fswap"].get("pre") else -1,
                                                h["fswap"].get("fpcls", "4000")))
            if h.get("fdest"):                  # c2force dest (T35 M3c): LoLegalizeTuple's action word
                dp = h["fdest"]
                f.write("fdest %d %s %s %s\n" % (k, dp["tup"], dp["act"], dp["dope"]))
            if h.get("fscratch"):               # c2force scratch picks: force_scratch's locations and globals
                f.write("fscratch %d %s\n" % (k, " ".join(h["fscratch"][x] for x in SCRATCH_KEYS)))
            if h.get("fsched"):                 # c2force schedule (T32 M4): the pick hook, the region hook (next)
                f.write("fsched %d %d %s\n" % (k, k + 1, " ".join(h["fsched"][x] for x in SCHED_KEYS)))
                if h["fsched"].get("bad"):      # x87 picks (T35 M3c): SchmdBadForFPSch and where the unit / busy are
                    f.write("fsched2 %s\n" % " ".join(h["fsched"][x] for x in SCHED2_KEYS))
            if h.get("feed"):                   # c2feed: the IL replacement point (Lower's entry)
                f.write("ipoint %d\n# feed %s\n" % (k, h["feed"]))
            if h.get("force"):                  # c2force's decision point (force_point): no events of its own
                fp = h["force"]
                if fp.get("kind") == "ncol":    # x64 NColor (17.00, T32 M3): force_ncol's locations and functions
                    f.write("fpoint64 %d %s %s%s\n" % (k, " ".join(fp["locs"]), " ".join(
                        fp[x] for x in ("ffo", "covered", "regattrib", "phys", "init")),
                        " %s %s" % (fp["best"], fp["nranges"]) if fp.get("best") and fp.get("nranges") else ""))
                    if fp.get("benefit"):       # unspill / recalc: the stack word of the region's benefit (and
                        f.write("fpben %s\n" % " ".join([fp["benefit"]] + fp.get("bendef", [])))   # what its cost reads)
                    continue
                f.write("fpoint %d %s %s\n" % (k, fp["gr"], " ".join(fp["best"])))
                if fp.get("regavail"):
                    f.write("set regavail %s\n" % fp["regavail"])


def func_pat(pat):
    """The text a --func value is looked up as in decorated names (shared by every subcommand and the sweeps).
    `Class::method` -> `?method@Class@` (nested: `N::C::m` -> `?m@C@N@`; `C::C` / `C::~C` -> `??0C@` / `??1C@`):
    the qualifiers' end is left open, so a class inside any enclosing namespace matches too (`?method@Class@NS@@`);
    `::name` -> a global function (`?name@@` in C++ names; for C names use the plain form);
    anything else (a plain name, `method@Class`, a full decorated name) is returned unchanged: a substring (`_` = every C
    function); `=name` matches whole name parts only (`=n7`: ?n7@@.., _n7, @n7@8, not ?n7w@@..; namehas in the DLL)."""
    if not pat or "::" not in pat:
        return pat
    parts = [x for x in pat.split("::") if x]
    if not parts:
        return pat
    name, scope = parts[-1], parts[:-1]
    end = "@" if scope else "@@"
    if scope and name in (scope[-1], "~" + scope[-1]):      # constructor / destructor: ??0C@ / ??1C@ (no @ after 0/1)
        return "??" + ("1" if name[0] == "~" else "0") + "@".join(scope[::-1]) + end
    return "?" + "@".join([name] + scope[::-1]) + end


def func_decl(pat):
    """A --func value as the start of a decorated member name where one is needed to find the definition in the
    source (rwsweep, helpersweep): `Class::method` and `method@Class` -> `?method@Class@` (any enclosing namespace
    still matches); others unchanged."""
    pat = func_pat(pat)
    m = re.fullmatch(r"(\w+)@(\w+)", pat or "")
    return "?%s@%s@" % m.groups() if m else pat


_ANON_NS = re.compile(r"\?A0x[0-9a-fA-F]+@")


def anon_ns(s):
    """`s` with every anonymous namespace's hash removed (`?A0x1a2b3c4d@` -> `?A0x@`): cl hashes the source file's
    path into it, so the same function is named differently when compiled at another path (a compile server)."""
    return _ANON_NS.sub("?A0x@", s) if s and "?A0x" in s else s


_FUNCLET = re.compile(r"\?(?:dtor|catch|fin|filt|catchall|unwind)\$\d*")    # an EH funclet's decorated name


def func_match(pat, name):
    """True when the decorated `name` is selected by the --func value `pat` (None or '' selects everything).
    Anonymous-namespace hashes are ignored on both sides (anon_ns)."""
    p = anon_ns(func_pat(pat))
    name = anon_ns(name.strip('"'))  # some callers pass the logged value with its quotes (c2scratch)
    # an EH funclet (?dtor$14@?0??Parent@@...@4HA) contains its parent's decorated name: it is not the function a
    # pattern naming the parent selects (effectmine took a parent's ?dtor$14 funclet for the parent itself)
    # a pattern that names a funclet itself (`?dtor$14@...`, or `dtor$14` without the `?`) selects it
    if pat and _FUNCLET.match(name) and not re.search(r"(?:dtor|catch|fin|filt|catchall|unwind)\$", p or ""):
        return False
    # a c2trace.dll before FNMAX logged names cut to 79 characters (1,023 until FNMAX was 4097): a full decorated name
    # longer than that contains the cut name
    return not pat or p in name or (len(name) >= 79 and len(p) > len(name) and p.startswith(name))


def listing_proc(text, func):
    """(start, end) of the PROC..ENDP text of the function selected by `func` (any --func form) in a /FAsc listing;
    a PROC named exactly that wins, else the first whose name contains it (a decorated name is contained in the names
    of its local classes' members: `?normalize_inl@vec4n@?2??compute_normals@mesh@rgl@@QAEXXZ@QAEMXZ` comes before
    `?compute_normals@mesh@rgl@@QAEXXZ` in Mount & Blade's mesh listing).  KeyError when there is none."""
    pat = anon_ns(func_pat(func) or "")
    first = None
    for m in re.finditer(r"^(\S+)[ \t]+PROC\b", text, re.M):
        name = anon_ns(m.group(1))
        if name == pat:
            return m.start(), text.index("ENDP", m.end())
        if first is None and pat in name:
            first = m
    if first is not None:
        return first.start(), text.index("ENDP", first.end())
    raise KeyError("%s PROC not in the listing" % func)


def split_cl(argv):
    """(tool arguments, cl arguments): everything after the first `--` is passed to cl untouched, so the tool's own
    options may come anywhere before it (before or after the source path)."""
    if "--" in argv:
        k = argv.index("--")
        return argv[:k], argv[k + 1:]
    return argv, []


def keep_path(keep):
    """A --keep directory as an absolute path. Relative paths are taken against the caller's cwd, except that the
    repository root is not a scratch place: from there a relative path outside work/ goes under work/keep/ (a
    script that `cd`s here and passes its own relative `--keep b/k_x` wrote 512 such directories into the root)."""
    if os.path.isabs(keep):
        return keep
    ab = os.path.abspath(keep)
    root = os.path.abspath(ROOT)
    if os.path.abspath(os.getcwd()) == root and ab.startswith(root + os.sep) and \
            not ab.startswith(os.path.join(root, "work") + os.sep):
        ab = os.path.join(ROOT, "work", "keep", os.path.relpath(ab, ROOT))
        if not _KEEP_SAID:
            _KEEP_SAID.append(1)
            sys.stderr.write("c2trace: --keep %s is relative to the repository root: kept in %s instead\n" % (keep, ab))
    return ab


_KEEP_SAID = []


def force_hooks(img, hooks, fhooks, ff):
    """c2force's hooks for the directive file ff, appended to fhooks (hooks: the traced ones, for the overlap
    checks). run_trace for a compile; ltcgcfg for an /LTCG link (T41)."""
    fp = force_point("reg")
    if not fp:
        sys.exit("c2force: no register decision point for c2 %s (build table key \"force\"; docs/c2/c2force.md)"
                 % c2build.name())
    fh = parse_hook(img, fp["at"])
    fh["force"] = fp
    fhooks = fhooks + [fh]
    sp = force_point("slot")        # T32 M2: the slot decision point, where the build has one
    if sp:
        sh = parse_hook(img, sp["at"])
        sh["fslot"] = sp
        fhooks = fhooks + [sh]
        if sp.get("at2"):           # VC6 12.00.8966: separate EBP-frame exit hook
            sh2 = parse_hook(img, sp["at2"])
            sh2["fslot2"] = True
            fhooks = fhooks + [sh2]
        if sp.get("colour"):        # the colour order / width point (after the sort, before the offset loop)
            kh = parse_hook(img, sp["colour"])
            kh["fcolour"] = sp
            fhooks = fhooks + [kh]
        ep = sp.get("elem")           # colour membership (csplit / cjoin): colorElemental, after its first instructions
        if ep and not [h for h in hooks if h.get("va") is not None and abs(h["va"] - int(ep["at"], 16)) < 5]:
            eh = parse_hook(img, ep["at"])
            eh["fcelem"] = ep
            fhooks = fhooks + [eh]
        elif ep:
            print("c2force: the colour-membership point %s overlaps a traced hook; csplit / cjoin are off in this "
                  "compile" % ep["at"], file=sys.stderr)
    cp = force_point("scratch")     # the scratch-pick point (RegAssign's preference test)
    if cp:
        ch = parse_hook(img, cp["at"])
        ch["fscratch"] = cp
        fhooks = fhooks + [ch]
    xp = force_point("fpreg")       # T35 M3b: FPAddToPriorityList's insertion of one web (13.10); on 14.00 /
    if xp and xp.get("cls"):        # 15.00 (`cls`: Color's class 1) the spill point, shared with spill below
        pass
    elif xp and not [h for h in hooks if h.get("va") is not None and abs(h["va"] - int(xp["at"], 16)) < 7]:
        xh = parse_hook(img, xp["at"])
        xh["ffp"] = xp
        fhooks = fhooks + [xh]
    bp = force_point("spill")       # spill: SpillObvious' look at one web, after Spillcosts gave its benefit
    if bp:
        same = [h for h in hooks if h.get("va") == int(bp["at"], 16)]
        if same:                    # a traced probe at the point itself (regs' SpillObvious event): it does both
            same[0]["fsp"] = bp     # (the DLL forces first, then logs the event)
        elif [h for h in hooks if h.get("va") is not None and abs(h["va"] - int(bp["at"], 16)) < 7]:
            print("c2force: the spill point %s overlaps a traced hook; spill directives are off in this compile"
                  % bp["at"], file=sys.stderr)
            same = None
        else:
            same = [parse_hook(img, bp["at"])]
            same[0]["fsp"] = bp
            fhooks = fhooks + same
        if same and xp and xp.get("cls") and int(xp["at"], 16) == int(bp["at"], 16):
            same[0]["ffp"] = xp     # 14.00 / 15.00: fpreg at the same look (the DLL: fpreg, then spill)
    tp = force_point("recalc7")     # 17.00 x86: the region's second fold test (size); only with a recalc / ncollog line
    if tp and re.search(r"(?m)^\s*(?:recalc|ncollog)\s", open(ff, errors="replace").read()):
        if [h for h in hooks if h.get("va") is not None and abs(h["va"] - int(tp["at"], 16)) < 8]:
            print("c2force: the recalc point %s overlaps a traced hook; recalc lines act at step 6 only in this compile" %
                  tp["at"], file=sys.stderr)
        else:
            fhooks = fhooks + [dict(parse_hook(img, tp["at"]), frc7=tp["locs"])]
    rp = force_point("recalcload")  # 17.00 x86: NColLoadCanBeRecalcd, its entry and return; only with a recalcload line
    if rp and re.search(r"(?m)^\s*recalcload\s", open(ff, errors="replace").read()):
        if [h for h in hooks if h.get("va") is not None and abs(h["va"] - int(rp["at"], 16)) < 7]:
            print("c2force: the recalcload point %s overlaps a traced hook; recalcload lines are off in this compile" %
                  rp["at"], file=sys.stderr)
        else:
            fhooks = fhooks + [dict(parse_hook(img, rp["at"]), frl=rp)]
    gp = force_point("riscify")     # 13.10: Riscify's GetReg, its entry and return; only with a riscify line
    if gp and re.search(r"(?m)^\s*riscify\s", open(ff, errors="replace").read()):
        same = [h for h in hooks if h.get("va") == int(gp["getreg"], 16)]
        if same:                    # a traced GetReg (scratch's origin event): its exit forces first, then logs
            same[0]["fgr"] = gp
        else:
            gh = parse_hook(img, gp["getreg"])
            gh["fgr"] = gp
            fhooks = fhooks + [gh]
    wp = force_point("swap")        # T35 M3a: the operand sort's return (OptLeftWeightTree)
    if wp:
        lo = int(wp["at"], 16)
        clash = [h for h in hooks if h.get("va") is not None and any(
            abs(h["va"] - int(x, 16)) < 5 for x in (wp["at"], wp.get("pre") or wp["at"]))]
        if clash:                   # a probe in its displaced bytes (symkeys' sort3 on 14.00 / 15.00): no swaps
            print("c2force: the swap point %s overlaps a traced hook; operand swaps are off in this compile"
                  % wp["at"], file=sys.stderr)
        else:
            wh = parse_hook(img, wp["at"])
            wh["fswap"] = wp
            fhooks = fhooks + [wh] + ([parse_hook(img, wp["pre"])] if wp.get("pre") else [])
    dp = force_point("dest")        # T35 M3c: LoLegalizeTuple's action word; only with a dest line
    if dp and re.search(r"(?m)^\s*dest\s", open(ff, errors="replace").read()):
        if [h for h in hooks if h.get("va") is not None and abs(h["va"] - int(dp["at"], 16)) < 5]:
            print("c2force: the dest point %s overlaps a traced hook; dest directives are off in this compile"
                  % dp["at"], file=sys.stderr)
        else:
            fhooks = fhooks + [dict(parse_hook(img, dp["at"]), fdest=dp)]
    lp = force_point("flow")        # cross-block placement: the flow optimiser's points (docs/c2/c2force.md "Flow")
    if lp:
        for nm, pt in FLOW_POINTS:
            at = lp.get(nm)
            if not at:
                continue
            if [h for h in hooks if h.get("va") is not None and abs(h["va"] - int(at[0], 16)) < 7]:
                print("c2force: the flow point %s (%s) overlaps a traced hook; it is off in this compile" % (nm, at[0]),
                      file=sys.stderr)
                continue
            lh = parse_hook(img, at[0])
            lh["fflow"] = (pt, at[1], at[2:5])
            fhooks = fhooks + [lh]
    sp = force_point("speed")       # size or speed per function (cl 17.00): only with a speed line
    if sp and re.search(r"(?m)^\s*speed\s", open(ff, errors="replace").read()):
        fhooks = fhooks + [dict(parse_hook(img, sp[0]), fspeed=sp[1:])]
    if re.search(r"(?m)^\s*speed\s[^#\n]*\sncolor=", open(ff, errors="replace").read()):     # NColor alone (x86)
        np = force_point("speed_ncolor")
        clash = [at for at in (np or {}).get("points", [])
                 if [h for h in hooks if h.get("va") is not None and abs(h["va"] - int(at, 16)) < 7]]
        if not np or clash:
            print("c2force: speed .. ncolor= %s; it is not forced in this compile" % (
                "overlaps a traced hook (%s)" % ", ".join(clash) if clash else "is ported to cl 17.00.61030 x86 only"),
                file=sys.stderr)
        else:
            fhooks = fhooks + [dict(parse_hook(img, at), fspeednc=(np["flag"], min(k + 1, 2))) for k, at in enumerate(np["points"])]
    wp = force_point("shrinkwrap")  # shrink-wrapping (cl 17.00 x86): only with a shrinkwrap line
    if wp and re.search(r"(?m)^\s*shrinkwrap\s", open(ff, errors="replace").read()):
        pts = [(1, wp["prolog"]), (2, wp["gate"]), (3, wp["locs"])]
        clash = [at for _k, at in pts if [h for h in hooks if h.get("va") is not None and abs(h["va"] - int(at, 16)) < 7]]
        if clash:
            print("c2force: the shrinkwrap point(s) %s overlap a traced hook; shrinkwrap lines are off in this compile" %
                  ", ".join(clash), file=sys.stderr)
        else:
            more = wp["tls"] + wp["glob"] + [str(int(x, 16)) for x in wp["lists"]]
            fhooks = fhooks + [dict(parse_hook(img, at), fshrink=[k] + more) for k, at in pts]
    np = force_point("counts")      # profile counts (cl 17.00): only with a counts / countslog / countsmap line
    if np and re.search(r"(?m)^\s*counts(?:log|map)?\s", open(ff, errors="replace").read()):
        for p in np["points"]:          # [at, point, FUNC's location(, ret N: a skippable function entry)]
            if [h for h in hooks if h.get("va") is not None and abs(h["va"] - int(p[0], 16)) < 7]:
                print("c2force: the counts point %s overlaps a traced hook; counts lines are off in this compile" % p[0],
                      file=sys.stderr)
                break
        else:
            fhooks = fhooks + [dict(parse_hook(img, p[0]), fcounts=(p[1], p[2], p[3] if len(p) > 3 else -1))
                               for p in np["points"]]
    ap = force_point("frame")       # frame alignment (cl 17.00 x86; `pad` 14.00, 15.00): only with a frame line
    if isinstance(ap, dict) and re.search(r"(?m)^\s*frame\s", open(ff, errors="replace").read()):
        # 14.00 / 15.00: points 3 to 7 [VA, register]; the layout goes in one fframel line; `on` / `off` (the
        # table's onoff): point 8, MdmDetermineDoubleAlignAndFpo's entry, 9, MdmInsertEntryExit's join after its
        # MdmFixFrameAlignment call, and 10, its test that keeps a frameless function's alignment, with one fframeo line
        oo = ap.get("onoff")
        pts = [(k + 3, at) for k, (at, _r) in enumerate(ap["points"])] + ([(8, oo["entry"]), (9, oo["join"][0]),
                                                                           (10, oo["undo"][0])] if oo else [])
        clash = [at for _k, at in pts if [h for h in hooks if h.get("va") is not None and abs(h["va"] - int(at, 16)) < 7]]
        if clash:
            print("c2force: the frame point(s) %s overlap a traced hook; frame lines are off in this compile" %
                  ", ".join(clash), file=sys.stderr)
        else:
            lay = " ".join([ap["data"], ap["conv"]] + ap["layout"] + [r for _at, r in ap["points"]] + [ap["func7"], ap["dda"]])
            more = {"fframel": lay}
            if oo:
                more["fframeo"] = " ".join([oo["aflags"], oo["abit"], oo["lalign"], oo["oy"]] + oo["gates"] +
                                           [oo["join"][1]] + oo["undo"][1:])
            fhooks = fhooks + [dict(parse_hook(img, at), fframe=[k, 0, 0, 0, 0, 0, 0, ap["fix"], 0],
                                    **(more if k == 3 else {})) for k, at in pts]
    elif ap and re.search(r"(?m)^\s*frame\s", open(ff, errors="replace").read()):
        # [entry, after MdmCanDoubleAlign, hint bit, 4 TLS words, global(, `pad`: Lower's, StkSetStackAlignment's and
        # MdmInsertEntryExit's points, MdmFixFrameAlignment, its call-graph test, the TLS word "8-byte data")]:
        # points 1 and 2, and 3 to 6 for `pad` when ported
        v = ap[2:8] + ap[11:12] + ap[13:14]
        fw = force_point("frame_weights")   # `pad+untrained`: MdmComputeReferenceWeights, TLS word of the profile mode
        fhooks = fhooks + [dict(parse_hook(img, at), fframe=[k + 1] + v, **({"fframew": " ".join(fw)} if fw and not k else {}))
                           for k, at in enumerate(ap[:2] + (ap[8:11] + ap[12:13] if len(ap) >= 14 else []))]
    yp = force_point("layout")      # block layout (cl 17.00): only with a layout / blocks line
    if yp and re.search(r"(?m)^\s*(?:layout|blocks)\s", open(ff, errors="replace").read()):
        yh = parse_hook(img, yp[0])
        yh["flayout"] = yp
        fhooks = fhooks + [yh]
    ip = force_point("inline")      # inline decisions (docs/c2/c2force.md "Inline"): only with an inline line
    if ip and re.search(r"(?m)^\s*inline(?:log)?\s", open(ff, errors="replace").read()):
        ats = [(nm, pt, ip[nm]) for nm, pt in INLINE_POINTS if ip.get(nm)]
        clash = [nm for nm, _pt, at in ats if [h for h in hooks if h.get("va") is not None and
                                                abs(h["va"] - int(at, 16)) < 7]]
        if clash:                   # c2inline's own hooks sit on these entries: all four or none
            print("c2force: the inline point(s) %s overlap a traced hook; inline lines are off in this compile" %
                  ", ".join(clash), file=sys.stderr)
        else:
            for nm, pt, at in ats:
                ih = parse_hook(img, at)
                ih["finl"] = (pt, ip.get("cand", "-") if nm == "sict" else ip.get("nodeloc", "-") if nm == "nodeat"
                              else "-", ip.get("node", "0"), ip.get("nfl", "0")) + \
                    (tuple(ip["layout"]) if nm == "sict" and ip.get("layout") else ())
                fhooks = fhooks + [ih]
    op = force_point("order")       # 17.00: NColor's candidate order (prio)
    if op and re.search(r"(?m)^\s*(?:prio|fpreg)\s", open(ff, errors="replace").read()):
        same = [h for h in hooks if h.get("va") == int(op["at"], 16)]
        oh = same[0] if same else parse_hook(img, op["at"])     # c2ncol's state probe may sit on it: the DLL forces
        oh["fxorder"] = op                                      # first, then logs the event
        if not same:
            if [h for h in hooks if h.get("va") is not None and abs(h["va"] - int(op["at"], 16)) < 6]:
                print("c2force: the order point %s overlaps a traced hook; prio lines are off in this compile" % op["at"],
                      file=sys.stderr)
            else:
                fhooks = fhooks + [oh]
    cp = force_point("conv")        # callee conventions (T41): only with a conv line
    if cp and re.search(r"(?m)^\s*conv\s", open(ff, errors="replace").read()):
        if isinstance(cp, list):            # cl 17.00: MscRemoveDeadArguments' entry alone
            fhooks = fhooks + [dict(parse_hook(img, cp[0]), fconv="3 " + " ".join(cp[1:5]))] + [
                dict(parse_hook(img, x), fconv=4) for x in cp[5:]]          # x86: EncProcessSymbols (`sse` put back)
            al = force_point("conv_align")  # x86: MdmAlignCall's entry, only with an `align` line
            if al and re.search(r"(?m)^\s*conv\s+\S+\s.*\balign\b", open(ff, errors="replace").read()):
                fhooks = fhooks + [dict(parse_hook(img, al[0]), fconv="5 " + " ".join(al[1:]))]
            pr = force_point("conv_params")  # x86: RdrEntry and RdrFunction, only with a `params` line
            if pr and re.search(r"(?m)^\s*conv\s+\S+\s.*\bparams\b", open(ff, errors="replace").read()):
                fhooks = fhooks + [dict(parse_hook(img, pr[0]), fconv="6 " + " ".join(pr[2:])),
                                   dict(parse_hook(img, pr[1]), fconv=7)]
        else:
            ch, eh = parse_hook(img, cp["entry"]), parse_hook(img, cp["end"])
            ch["fconv"], eh["fconv"] = 1, 2
            fhooks = fhooks + [ch, eh]
    qp = force_point("sched")       # T32 M4: the scheduler's pick and region points
    if qp:
        qh, rh = parse_hook(img, qp["pick"]), parse_hook(img, qp["region"])
        qh["fsched"] = qp
        fhooks = fhooks + [qh, rh]
    return fhooks


PCH_HEAD = "#include <atomic>\n"
_PCH = {}
_IMAGES = {}


def atomic_pch(cl, src):
    """['/Yuatomic', '/Fp<pch>'] for a source whose first line is `#include <atomic>` (generated drafts that
    start with it: parsing <atomic> was ~0.29 s of a ~0.37 s x64 compile; c2 sees the same IL), or [] (no PCH: another first
    line, /Zi, /GL, /Y.. already given, a compile server configured, or the PCH did not build). The header is
    precompiled once per flag set and toolchain in the temp directory (a stable path: it is part of ccache's key),
    written under a temporary name and moved in, so parallel processes never read a half-written PCH."""
    import hashlib
    try:
        with open(src, errors="replace") as fh:
            if fh.read(len(PCH_HEAD) + 1).replace("\r\n", "\n")[:len(PCH_HEAD)] != PCH_HEAD:
                return []
    except OSError:
        return []
    if any(a[:3].upper() in ("/ZI", "/Z7", "/GL", "-ZI", "-Z7", "-GL") or a[:2] in ("/Y", "-Y") for a in cl):
        return []
    if os.environ.get("C2TRACE_REMOTE") != "0" and (os.environ.get("C2TRACE_REMOTE") or _remote_clients()):
        return []
    key = (tuple(cl), TRACE)
    if key in _PCH:
        return _PCH[key]
    d = os.path.join(tempfile.gettempdir(), "c2trace_pch_" + hashlib.md5(repr(key).encode()).hexdigest()[:12])
    pch = os.path.join(d, "atomic.pch")
    if not os.path.exists(pch):
        os.makedirs(d, exist_ok=True)
        tmp = os.path.join(d, "atomic.%d.pch" % os.getpid())
        cpp = os.path.join(d, "pch_%d.cpp" % os.getpid())
        with open(cpp, "w", newline="\n") as fh:
            fh.write(PCH_HEAD)
        rc, _out = run_tool(["/nologo", "/c", "/O2"] + list(cl) + [
            "/Ycatomic", "/Fp" + tmp, "/Fo" + os.path.join(d, "pch_%d.obj" % os.getpid()), cpp])
        if rc == 0 and os.path.exists(tmp):
            try:
                os.replace(tmp, pch)
            except OSError:              # another process moved its copy in first
                pass
        for x in (tmp, cpp, os.path.join(d, "pch_%d.obj" % os.getpid())):
            try:
                os.remove(x)
            except OSError:
                pass
    _PCH[key] = ["/Yuatomic", "/Fp" + pch] if os.path.exists(pch) else []
    return _PCH[key]


_BYFUNC_SAID = []


def _byfunc_ran(cfg_text, log_text):
    return "\nbegin " not in "\n" + cfg_text or "\n# byfunc " in "\n" + log_text[:4096]


def byfunc_said(cfg_text, log_text):
    """False (and one line on stderr per process) when the config asked for one function's events from its start
    (`begin`) and the c2trace.dll that ran does not know that: its log holds every function (the readers select the
    function from it, so results are the same, only slower)."""
    if _byfunc_ran(cfg_text, log_text):
        return True
    if not _BYFUNC_SAID:
        _BYFUNC_SAID.append(1)
        sys.stderr.write("c2trace: the c2trace.dll that ran this compile cannot start a function's log before c2 names it "
                         "(directive `begin`): every function was logged, slower with the same result; reinstall it: "
                         "C2_BUILD=%s uv run tools/c2trace.py install (%s, or a compile server's copy)\n" % (
                             c2build.name(), os.path.join(TBIN, "c2trace.dll")))
    return False


def run_trace(src, hook_texts, cl, maxn=None, keep=None, exit_all=False, quiet=False, func=None, force=None, byfunc=None):
    """Compile src with the traced c2; returns (img, hooks, rc, cl output, raw log text).
    Relative `src` and `keep` paths are taken against the caller's cwd (resolved here, before anything runs elsewhere).
    func: a --func value; events are then logged only while that function is compiled (write_cfg; default: the
    environment variable C2TRACE_FUNC if set, else the tool's own --func; False or C2TRACE_FUNC= empty: everything).
    force: c2force's directive file (False: none) instead of env C2FORCE (force_file), for compiles from threads.
    byfunc: (--func value, k, j): only that function's events, those before _CurFunc names it included; hook_texts[k] is
    SymInit's entry, hook_texts[j] the IL reader's (symkeys, opsites; write_cfg, byfunc_said)."""
    src = os.path.abspath(src)
    if not os.path.isfile(src):
        # before anything is written: a script that passed a relative source from the wrong cwd used to leave one
        # keep directory per call with only c2trace.cfg in it (the stray b/k_wm_b000.. at the repository root)
        sys.exit("c2trace: %s: no such source file" % src)
    keep = keep_path(keep) if keep else keep
    if (TBIN, ORIG_C2) not in _IMAGES and (
            open(os.path.join(TBIN, "c2.dll"), "rb").read() == open(ORIG_C2, "rb").read() or
            not os.path.exists(os.path.join(TBIN, "c2trace.dll"))):
        sys.exit("traced toolchain not installed: uv run tools/c2trace.py install")
    _IMAGES[(TBIN, ORIG_C2)] = True     # checked once per process (two whole DLLs read and compared each time)
    # one Image per process and build: reading c2.dll and its index was ~0.1 s of every traced compile (realize
    # compiles up to 80 variants in one process); parse_hook only reads it
    ik = (c2build.name(), ORIG_C2)
    img = _IMAGES.get(ik)
    if img is None:
        img = _IMAGES[ik] = Image("c2")
    hooks = [parse_hook(img, h) for h in hook_texts]
    ff = force_file(force)
    fhooks = hooks
    if os.environ.get("C2FEED"):        # c2feed (tools/c2feed.py): replace one function's IL at Lower's entry
        fd = parse_hook(img, os.environ.get("C2FEED_AT") or "@Lower@4")   # or an earlier pass (c2feed.md "Early")
        fd["feed"] = hashlib.sha1(open(os.environ["C2FEED"], "rb").read()).hexdigest()   # in the cfg: the cache key
        fhooks = hooks + [fd]
    if ff:               # c2force: the decision point goes last (it logs only `# c2force` lines); callers get `hooks`
        fhooks = force_hooks(img, hooks, fhooks, ff)
    d = keep or tempfile.mkdtemp(prefix="c2trace_")
    os.makedirs(d, exist_ok=True)
    cfg, log = os.path.join(d, "c2trace.cfg"), os.path.join(d, "c2trace.log")
    write_cfg(cfg, img, fhooks, maxn, exit_all, func, forced=bool(ff), byfunc=byfunc)
    if os.path.exists(log):
        os.remove(log)
    stem = os.path.splitext(os.path.basename(src))[0]
    asm, obj = os.path.join(d, stem + ".asm"), os.path.join(d, stem + ".obj")
    pdb = [] if any(a[:3] in ("/Fd", "-Fd") for a in cl) else ["/Fd" + os.path.join(d, stem + ".pdb")]
    # ^ with /Zi every compile would otherwise share vcNN.pdb in the cwd: parallel sweeps then fail with C1033
    ltcg_mode = os.environ.get("C2TRACE_LTCG", "") not in ("", "0")   # the code /LTCG generates (c2fltcg.py)
    yu = atomic_pch(cl, src) if not ff and not ltcg_mode else []
    args = ["/nologo", "/c", "/O2"] + cl + pdb + ["/FAsc", "/Fa" + asm, "/Fo" + obj] + yu + [os.path.abspath(src)]
    if ltcg_mode:
        import c2fltcg
        args = ["LTCG", c2fltcg.prepare(src, cl)["dir"]] + args + [open(os.environ["C2TRACE_LTCG_CONV"]).read()
                                                                   if os.environ.get("C2TRACE_LTCG_CONV") else ""]
    k = ccache.key(src, args, [open(cfg).read(), ccache.file_sha(os.path.join(TBIN, "c2.dll")),
                               ccache.file_sha(os.path.join(TBIN, "c2trace.dll")), "trace"] +
                   (["force", open(ff, errors="replace").read()] if ff else []))
    hit = ccache.get(k)
    # a full log an older c2trace.dll (a compile server's) wrote for a one-function trace: not a result to reuse
    whole = lambda p: bool(byfunc) and not _byfunc_ran(open(cfg).read(), open(p, encoding="latin-1").read(4096))
    if hit and whole(os.path.join(hit, "log")):
        hit = None
    ccache.disk_guard(d)            # a full disk truncates logs, listings and objects without an error: stop first
    t0 = time.time()
    STATS["cached" if hit else "compiles"] += 1
    if hit:
        info = ccache.meta(hit)
        for name, dst in (("log", log), ("asm", asm), ("obj", obj)):
            if os.path.exists(os.path.join(hit, name)):
                shutil.copy(os.path.join(hit, name), dst)
        rc, out = info["rc"], info["out"]
    else:
        r = None if ff or ltcg_mode else run_remote(args, cfg, log)    # c2force: this checkout's c2trace.dll (a server's may predate it)
        if ltcg_mode:
            r = c2fltcg.link_traced(src, cl, d, cfg, log, ff)
        if r and os.path.exists(log) and any(x.startswith("set fpdump 1") for x in open(cfg)) and \
                "# fpdump 1" not in open(log, errors="replace").read(4096):
            # the compile server's c2trace.dll predates the x87 view ('&', `set fpdump`): compile here instead
            if not _FPDUMP_SAID:
                _FPDUMP_SAID.append(1)
                sys.stderr.write("c2trace: the compile server's c2trace.dll has no x87 view ('&' spec): compiled here; "
                                 "redeploy %s there\n" % TBIN)
            os.remove(log)
            r = None
        if r and os.path.exists(log) and any(x.startswith("set gdump 1") for x in open(cfg)) and \
                "# gdump 1" not in open(log, errors="replace").read(4096):
            # the same for the globreg view ('^', `set gdump`, c2regs.py --pieces)
            if not _FPDUMP_SAID:
                _FPDUMP_SAID.append(1)
                sys.stderr.write("c2trace: the compile server's c2trace.dll has no globreg view ('^' spec): compiled "
                                 "here; redeploy %s there\n" % TBIN)
            os.remove(log)
            r = None
        env = dict({"C2TRACE_CFG": msvc.winpath(cfg), "C2TRACE_LOG": msvc.winpath(log)},
                   **({"C2FORCE": msvc.winpath(ff)} if ff else {}))
        rc, out = r or fecache.compile(         # the front end's output is reused when only the hooks differ
            args, src, TBIN, lambda a: run_tool(a, extra_env=env), _build_x86,
            clean=lambda: os.path.exists(log) and os.remove(log))
        if yu and rc != 0:              # the precompiled header refused (C2859 / C1083 ..): the plain compile decides
            if os.path.exists(log):
                os.remove(log)
            rc, out = run_tool([a for a in args if a not in yu],
                               extra_env={"C2TRACE_CFG": msvc.winpath(cfg), "C2TRACE_LOG": msvc.winpath(log)})
        if os.path.exists(log) and rc >= 0 and _log_ended(log) and not whole(log):
            # a compile killed by a signal (rc < 0) left a partial log: not a result; nor a log without the DLL's
            # closing `# end seq` line (its process killed with the caller's: a truncated 5 MB of 100 MB was cached
            # and replayed as a trace without the function, M&B 0x4caa40)
            ccache.put(k, {"log": log, "asm": asm, "obj": obj}, {"rc": rc, "out": out, "src": os.path.abspath(src)})
        ccache.disk_guard(d, when="after a compile")
        if os.path.exists(log) and rc == 0 and not _log_ended(log):
            # cl succeeded but the trace has no closing `# end seq` line: truncated (a full disk; M&B's RunPod run
            # read such logs as traces without the function, 26 garbage rows). Not a result.
            msg = ("the trace log %s has no closing `# end seq` line although cl succeeded: truncated (a full disk?); "
                   "not read" % log)
            sys.stderr.write("c2trace: " + msg + "\n")
            print("# ERROR " + msg)
            sys.stdout.flush()
            sys.exit(2)
    STATS["seconds"] += time.time() - t0
    if not os.path.exists(log):
        sys.stdout.write(out)
        sys.exit("no log: the compile failed before c2 ran (cl rc %d)" % rc if rc else
                 "no log written: c2trace.dll did not load or C2TRACE_* did not reach wine")
    if rc == LOGCAP_RC:             # a log at its size cap (GBs): only its tail, which says so
        with open(log, "rb") as f:
            f.seek(max(0, os.path.getsize(log) - 4096))
            text = f.read().decode("latin-1")
    else:
        text = open(log, errors="replace").read()
    if byfunc:
        byfunc_said(open(cfg).read(), text)
    if "\nset fename 1" in "\n" + open(cfg).read() and "# fename 1" not in text[:4096]:
        sys.stderr.write("c2trace: the c2trace.dll that ran this compile predates `set fename` (a compile server's copy: "
                         "redeploy %s there, or C2TRACE_REMOTE=0): call-target and label names in the plain IL dump "
                         "are the old, wrong ones\n" % TBIN)
    if c2build.get("dll", {}).get("ssrn") and "# c2trace" in text[:4096] and "# ssrn " not in text[:4096]:
        sys.stderr.write("c2trace: %s is older than this build's table (no `set ssrn`): the IL dump lacks callee names and "
                         "constants, and c2force's checks read less; reinstall it: C2_BUILD=%s uv run tools/c2trace.py "
                         "install\n" % (os.path.join(TBIN, "c2trace.dll"), c2build.name()))
    if keep:
        if not quiet:
            print("# kept %s" % d)
    else:
        shutil.rmtree(d, ignore_errors=True)
    return img, hooks, rc, out, text


def pipe_safe(fn, *args):
    """fn(*args), but a reader that goes away (`c2trace.py regmap ... | head`) ends the program quietly with status
    141 (128 + SIGPIPE, as a C tool would), instead of a BrokenPipeError traceback. Only stdout's own pipe counts: a
    broken pipe elsewhere (a socket) is re-raised."""
    try:
        try:
            return fn(*args)
        finally:                             # also on sys.exit (argparse --help): the buffer is written here
            sys.stdout.flush()
    except OSError as ex:                    # Windows: a closed pipe is EINVAL on flush, not EPIPE
        if not isinstance(ex, BrokenPipeError) and not (os.name == "nt" and ex.errno == 22):
            raise
        try:
            sys.stdout.flush()
            ours = _stdout_closed()
        except OSError:
            ours = True
        if not ours:
            raise
        try:                                 # the interpreter flushes stdout again at exit: send that to /dev/null
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except OSError:
            pass
        os._exit(141)


def _stdout_closed():
    """True when stdout is a pipe whose reader has closed it (a zero-byte write does not tell; poll does)."""
    import select
    try:
        p = select.poll()
        p.register(sys.stdout.fileno(), select.POLLOUT)
        return any(ev & (select.POLLERR | select.POLLHUP) for _, ev in p.poll(0))
    except (OSError, AttributeError, ValueError):
        return os.name != "nt"               # Windows has no poll: stdout just flushed fine, so it is not closed


def ltcgcfg(out, ff=None):
    """Write a trace config for an /LTCG link run with the traced toolchain (T41): VS8_ROOT=work/toolchain/vs2005-trace
    C2_BOX=0 C2TRACE_CFG=<Z: path> C2FORCE=<Z: path> tools/ltcg.py ... With the directive file ff, every c2force hook
    its lines need (as a compile's); without, only the callee-convention hook (`conv`)."""
    img = Image("c2.dll")
    if ff:
        hooks = force_hooks(img, [], [], ff)
    else:
        cp = force_point("conv")
        if not cp:
            sys.exit("c2trace ltcgcfg: no conv point for this build")
        h, e = parse_hook(img, cp["entry"]), parse_hook(img, cp["end"])
        h["fconv"], e["fconv"] = 1, 2
        hooks = [h, e]
    write_cfg(out, img, hooks, forced=True)
    print(out)


def main():
    if sys.argv[1:2] == ["install"]:
        return install()
    if sys.argv[1:2] == ["ltcgcfg"]:
        return ltcgcfg(sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else None)
    if sys.argv[1:2] == ["scratch"]:
        import c2scratch
        return c2scratch.main(sys.argv[2:])
    if sys.argv[1:2] == ["merges"] or sys.argv[1:2] == ["il"] and "--merges" in split_cl(sys.argv[2:])[0]:
        import c2merges
        return c2merges.main(sys.argv[2:])
    if sys.argv[1:2] == ["il"]:
        import c2il
        return c2il.main(sys.argv[2:])
    if sys.argv[1:2] == ["regmap"]:
        import regmap
        return regmap.main(sys.argv[2:])
    if sys.argv[1:2] == ["regs"]:
        import c2regs
        return c2regs.main(sys.argv[2:])
    if sys.argv[1:2] == ["slots"]:
        import c2slots
        return c2slots.main(sys.argv[2:])
    if sys.argv[1:2] == ["loopheads"]:
        import c2loops
        return c2loops.main(sys.argv[2:])
    ap = argparse.ArgumentParser(usage=__doc__.replace("%", "%%"))   # argparse %-formats the usage text
    ap.add_argument("-H", "--hook", action="append", default=[])
    ap.add_argument("--exit", action="store_true")
    ap.add_argument("--max", type=int)
    ap.add_argument("--raw", action="store_true")
    ap.add_argument("--keep")
    ap.add_argument("--func")            # log only while this function is compiled (default: C2TRACE_FUNC)
    ap.add_argument("src")
    ap.add_argument("cl", nargs="*")     # cl arguments without `--` (c2ltcg.py raw passes them so)
    argv, cl = split_cl(sys.argv[1:])    # options anywhere before `--`; everything after it goes to cl unchanged
    a = ap.parse_args(argv)
    img, hooks, rc, out, text = run_trace(a.src, a.hook or DEFAULT_HOOKS, a.cl + cl, a.max, a.keep, a.exit,
                                          func=a.func)
    sys.stdout.write(out)
    sys.stdout.write(decode(text, hooks, a.raw))
    return rc


if __name__ == "__main__":
    sys.exit(pipe_safe(main))
