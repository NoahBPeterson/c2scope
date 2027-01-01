#!/usr/bin/env python3
"""Scratch-register (tmpreg) picks for one function, mapped to listing offsets.  Doc: docs/c2/tracer.md (`scratch`)

usage: c2trace.py scratch <src> --func SUBSTR [--why] [--all] [--color] [--export snap.json] [--keep DIR] [-- <cl args>]
       c2trace.py scratch <src> --func SUBSTR --phase ORIG.s [--asm-func DEC] [--by case|block] [--top K]
                      [--no-scan] [--brief] [-- <cl args>]
       c2trace.py scratch <src> --func SUBSTR --cases ORIG.s [--asm-func DEC] [--image EXE [--va VA --size N]]
                      [--json OUT] [--keep DIR | --from DIR] [--all] [-- <cl args>]

regasg's RegSimpleAssignBody runs after Color and gives every short-lived temporary a register, one RegAssign call
per tmpreg operand (regalloc.md §6): its preferred register (a copy from / lea of a register) if free, else at /O2 the
next free of eax, ecx, edx from the function-wide cursor _NextIntPos, else first fit. For each pick this prints:

  n      pick number (RegAssign calls in IL order)
  cur    the cursor (_NextIntPos) before the pick: the register a rotation pick starts its search at
  pref   the temp's preferred register, if any
  how    ROT when the pick moved the cursor (CmdSetNextPos ran), else pref/first-fit
  reg    the register given
  off    listing offset of the instruction in the final code (from the encoded lengths at @Encode@4), or
         'gone' when the instruction was folded or deleted after the pick: such a pick still moved the cursor,
         which is how an invisible pick shifts the registers of every later one
  instr  the instruction at pick time (IL dump syntax, see `il`)

Class-5 (x87 GF) picks on 14.00 / 15.00 (`--why`/`--export`): cur is shown as the GF cursor (_NextGFXPos, GF0),
and the candidates and why use GF0..GF7: first fit over GF0..GF7 by _RegMap and _BvConflicts (a call's float
result takes the first GF free in _RegMap and ignores conflicts). GF0..GF7 busy/avail/conf, the tuple opcode and
the GF cursor are traced by extending the scratch_x RegAssign hook (regalloc.md 6.3, x87.md 2).

After the picks, rows marked C are registers in the code that are NOT scratch picks: values Color allocated (the
same Color / ChoosePhysReg events as `regs`, traced in the same compile), at each listing offset where the final
code writes one. By default only temporaries (t591, $S9: the ones that read like scratch temps; a load into a
Color temp looks exactly like a pick in the listing); --color lists every Color variable. Why such a value got its
register is `regs --why`, not this table.

Rows marked R (cl 13.10): Riscify's GetReg calls, after RegSimpleAssign: the register a memory operand split off into
a new temp gets (block, cursor > register, busy registers, temps made), and under it why the instruction was split
or not and whether the split survived (not split: no memory operand / no free register; split, undone by
RiscifyEarlyUndo or after Schedule; split, kept: what was scheduled in between). Rows marked ?: the other temps of the final
code that no pick, Color pop or GetReg call gave a register, with the phase that did (IL at RewriteAsReal and at
Riscify's entry). A pick whose IL name differs from the final code's ends with [temp tN in the final code]: tN is
the name a `scratch FUNC tN REG` line (c2force) uses; c2force also takes the IL name and maps it to tN.
docs/c2/regalloc.md 6.6.

--why (every c2 build: 14.00, 15.00, 13.10.3077, 13.10.3052; tools/c2builds/*.json hooks.scratch_x) adds what RegAssign saw: the cursor after the pick, the candidate set (which of eax ecx edx were
free in _RegMap and not in the temp's conflict set), and for every pick that is not "the cursor's register, taken
by rotation" the reason (preference taken / preference refused / register busy with which temp or coloured
variable / conflict). --all lists every RegSimpleAssignBody run (EH funclets, then the body) instead of the body
only. --export writes all of it as JSON for `rasim scratch` (predict the picks, what-if: tracer.md).

--phase ORIG.s (the original's disassembly, 'VA mnemonic operands' lines; or a /FAs listing NAME.asm of another
compile, read with --asm-func) reads the original's register for every
pick: our listing is aligned to ORIG.s (regmap's alignment) and the register in the position where our instruction
has the pick's register is the original's pick. Per group (a switch case: the code from one jump-table target to the
next in our layout; --by block: an IL block) it prints our picks against the original's, the cursor phase (how many
rotation steps the original is ahead of us: 0, +1, -1) and the first pick where they differ; then the runs of cases
in one phase, and (unless --no-scan) every single inserted / removed pick ranked by how many groups it re-aligns
(`rasim scratch SNAP --target`: the pick rule replayed with drop:N / ins:N).

--cases ORIG.s: one row per switch case in the original's order: what differs in it, and whether the case is wrong in
itself (own), follows from a cursor or frame shift that starts in an earlier, named case (inherited), or cannot be
told (unclear); on top the places to fix, each with the number of cases that hang on it. tracer.md "scratch --cases".

This file compiles and starts the engine: the hooks, the reading of the log, the report and the snapshot are
tools/c2rs/crates/trace (scratch*.rs). The functions below hand its records to the Python tools that import them.
"""
import argparse, json, os, re, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2trace
import c2regs
import unitcompose

_LISTS = c2regs.rust("hooks")
HOOKS = c2trace.c2build.Unported("scratch") if _LISTS["scratch"] is None else _LISTS["scratch"]
HOOKS_X = HOOKS if _LISTS["scratch_x"] is None else _LISTS["scratch_x"]     # with what RegAssign decides from
RNAME = dict(c2regs.rust("reg_names"))                                      # c2 register number -> name


def _color_hooks():
    """Color's own allocations: which registers in the code are not scratch picks."""
    return list(_LISTS["color"])


def origin_hooks():
    """[(role, hook)]: the IL at RewriteAsReal and, on cl 13.10, around Riscify, and every GetReg call."""
    return [tuple(h) for h in _LISTS["origin"]]


def parse_segments(log, funcpat, cbase=None, obase=None, oroles=()):
    """-> (runs, final IL at @Encode@4). One run per RegSimpleAssignBody call for the function (EH funclets, then the
    body): dict(picks, conflicts, blocks, spills, fixes, speed, color, origin); a pick traced with HOOKS_X also says what
    RegAssign saw and why it took its register. cbase / obase: where _color_hooks() / origin_hooks() (their roles:
    oroles) start in the hook list."""
    src = dict(func=funcpat or "", color_at=cbase, origin_at=obase, roles=list(oroles))
    d = c2regs.rust("scratch", log, **src)
    for k, r in enumerate(d["runs"]):
        r["color"] = {n: set(v) for n, v in r["color"].items()}
        r["_source"] = (log, src, k)
    return d["runs"], d["final"]


def parse(log, funcpat):
    """-> (picks of the function body, final IL at @Encode@4)."""
    segs, final = parse_segments(log, funcpat)
    return (max(segs, key=lambda s: len(s["picks"]))["picks"] if segs else []), final


def offsets(final):
    """{tuple: (listing offset, opcode)} of the final IL."""
    return {t: (p["off"], p["op"]) for t, p in c2regs.rust("offsets", final=final).items()}


def riscify_calls(seg, pos, final):
    """Riscify's GetReg calls of a run's function (cl 13.10; regalloc.md 6.6), in call order."""
    return c2regs.rust("riscify", origin=seg.get("origin") or {}, final=final)


def origins(seg, final, picked, rcalls):
    """[(temp, register, offset, phase, instruction)] for every temp the final code gives a register that is neither a
    pick (picked: their names), a Color pop nor a temp made by a Riscify call."""
    known = set(picked) | set(seg.get("color") or ()) | {t for c in rcalls for t in c["made"]}
    return [(u["tmp"], u["reg"], u["off"], u["phase"], u["instr"]) for u in c2regs.rust(
        "unmodelled", origin=seg.get("origin") or {}, final=final, known=sorted(known))]


def _how(p):
    return p["how"]


def _instr(p):
    """(opcode, line, operands) of the instruction at pick time."""
    return tuple(p["parts"])


def annotate(seg):
    """A run's picks carry their candidates and reasons already."""


def export(path, func, segs, pos, rcalls=(), orig=()):
    """Write the snapshot `rasim scratch` reads, of runs parse_segments gave (func: the --func it was given)."""
    log, src, _k = segs[0]["_source"]
    out = c2regs.rust("scratch_export", log, **src, runs=[s["_source"][2] for s in segs], others=bool(rcalls or orig))
    with open(path, "w") as f:
        json.dump(dict(out, func=func), f, indent=1)


def _sides(asm, func, orig_path):
    """Our listing and the original's instructions as the engine takes them; orig_path: a disassembly, or another
    compile's /FAs listing NAME.asm."""
    import tsweep
    listing = lambda path: sorted(tsweep.listing_cs_offsets(path, func).items())
    if orig_path.lower().endswith(".asm"):
        words = [t.split(None, 1) for _o, t in listing(orig_path)]
        orig = [(w[0], w[1] if len(w) > 1 else "") for w in words if w[0] not in ("DD", "DB")]
    else:
        orig = [tuple(x) for x in tsweep.orig_instrs(orig_path)]
    return dict(listing=listing(asm), orig=orig)


def _picks(picks):
    return [{k: p.get(k) for k in ("n", "tmp", "instr", "text", "reg", "cls")} | dict(rot=bool(p.get("rot")), block=p.get("block") or 0) for p in picks]


def orig_regs(picks, pos, asm, func, orig_path, final=None):
    """({pick n: (the original's register at the aligned instruction or None, why)}, aligned, ours, the original's
    instructions). With the final IL, a pick whose temp regmap judges as a whole takes that register instead."""
    d = c2regs.rust("orig_regs", picks=_picks(picks), offsets=pos, final=final, **_sides(asm, func, orig_path))
    return {int(n): tuple(v) for n, v in d["by"].items()}, d["aligned"], d["ours"], d["orig"]


def phase(a, picks, pos, asm, snap, body, final):
    """The --phase report, and (unless --no-scan) `rasim scratch`'s re-alignment scan of the snapshot `snap`."""
    func = a.asm_func or a.func
    text = open(asm, errors="replace").read()
    i, j = c2trace.listing_proc(text, func)
    lines = set(re.findall(r"^; (\d+)\s*:", text[i:j], re.M))
    out, target = c2regs.rust("phase", picks=_picks(picks), offsets=pos, final=final, func=a.func, by=a.by, brief=a.brief, proc=text[i:j],
                              labels={n: unitcompose.label(n) for n in lines}, **_sides(asm, func, a.phase))
    sys.stdout.write(out)
    if a.no_scan:
        return 0
    tgt = os.path.splitext(snap)[0] + "_target.json"
    json.dump(target, open(tgt, "w"))
    r = subprocess.run([c2trace.engine_exe(), "rasim", "scratch", snap, "--run", str(body + 1), "--target", tgt, "--top", str(a.top)],
                       capture_output=True, text=True)
    print("# re-alignment: every single inserted (ins:N) or removed (drop:N) pick, replayed with the pick rule")
    sys.stdout.write(r.stdout + r.stderr)
    print("# snapshot %s, target %s: rasim scratch %s --target %s [EDIT..] scans on top of EDITs" % (snap, tgt, snap, tgt))
    return 0


def main(argv):
    if any(x.split("=")[0] == "--cases" for x in c2trace.split_cl(argv)[0]):
        import c2slots
        sys.stdout.flush()
        return subprocess.call([c2trace.engine_exe(), "casereport"] + argv, env=c2slots.engine_env())
    if c2trace.c2build.get("arch") == "x64" or "ncol" in (c2trace.c2build.get("hooks") or {}):
        # Color / RegAssign only: cl 17.00 (x64 and x86) allocates with NColor (docs/c2/port-1700.md, tool status)
        sys.exit("c2trace.py scratch: %s has no RegAssign scratch path (temporaries are NColor candidates): "
                 "use tools/c2ncol.py / tools/ncolsim.py" % c2trace.c2build.name())
    ap = argparse.ArgumentParser(prog="c2trace.py scratch", usage=__doc__)
    ap.add_argument("--func", required=True)
    ap.add_argument("--keep")
    ap.add_argument("--why", action="store_true")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--export")
    ap.add_argument("--phase", metavar="ORIG.s")
    ap.add_argument("--asm-func")
    ap.add_argument("--by", choices=("case", "block"), default="case")
    ap.add_argument("--top", type=int, default=15)
    ap.add_argument("--no-scan", action="store_true")
    ap.add_argument("--brief", action="store_true", help="--phase: only groups that differ")
    ap.add_argument("--color", action="store_true", help="list every Color variable written in the code, not only temps")
    ap.add_argument("src")
    argv, cl = c2trace.split_cl(argv)
    a = ap.parse_args(argv)
    if a.phase:
        a.keep = a.keep or tempfile.mkdtemp(prefix="scratch_phase_")
        a.export = a.export or os.path.join(a.keep, "scratch_snap.json")
    ext = a.why or a.all or bool(a.export)
    if ext and _LISTS["scratch_x"] is None:
        sys.exit("scratch --why/--all/--export: the probes are not ported to c2 %s (no hooks.scratch_x in its table)"
                 % c2trace.c2build.name())
    hooks, color, oh = HOOKS_X if ext else HOOKS, _color_hooks(), origin_hooks()
    with tempfile.TemporaryDirectory(prefix="c2scratch_") as tmp:
        keep = a.keep or tmp
        _, _, rc, out, log = c2trace.run_trace(a.src, hooks + color + [h for _, h in oh], cl, keep=keep)
        if rc:
            sys.stdout.write(out)
        if a.phase:
            segs, final = parse_segments(log, a.func, len(hooks), len(hooks) + len(color), [r for r, _ in oh])
            segs = [s for s in segs if s["picks"]]
            if not segs:
                sys.exit("no scratch picks seen for %r" % a.func)
            body = max(range(len(segs)), key=lambda k: len(segs[k]["picks"]))
            export(a.export, a.func, segs, None, True)
            asm = os.path.join(keep, os.path.splitext(os.path.basename(a.src))[0] + ".asm")
            return phase(a, segs[body]["picks"], offsets(final), asm, a.export, body, final)
        cmd = [c2trace.engine_exe(), "trace", "scratch", os.path.join(keep, "c2trace.log"), "--func", a.func, "--c2", c2trace.c2build.name()]
        cmd += [o for o, v in (("--plain", not ext), ("--why", a.why), ("--all", a.all), ("--color", a.color)) if v]
        sys.stdout.flush()
        return subprocess.call(cmd + (["--export", a.export] if a.export else [])) or rc


if __name__ == "__main__":
    sys.exit(c2trace.pipe_safe(main, sys.argv[1:]))
