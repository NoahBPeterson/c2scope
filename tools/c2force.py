#!/usr/bin/env python3
"""c2force: compile with c2's register choices forced, as an oracle.  Doc: docs/c2/c2force.md (ticket T32)

The x86 run is the engine's (`c2scope c2force run`, tools/c2rs/crates/forcerun); the x64 run (cl 17.00) and --hookchk are here.

usage: c2force.py --hookchk [BUILD..]     offline: check each build's decision point in its pristine c2.dll
       c2force.py SRC --func F [--force reg:VAR=REG ...] [--directives FILE] [--asm-vs ORIG.s [--asm-func DEC]]
                  [--ltcg [--ltcg-conv FILE]]
                  [--run DRIVER.c] [--keep DIR] [--c2 BUILD] [-- <cl args>]

Compiles SRC twice with the traced c2 (tools/c2trace.py): as it is, and with directives that make ChoosePhysReg
give VAR the register REG (docs/c2/regalloc.md section 4) when that is legal. VAR is a `regs` row name (`i`, `this`,
`t132`, `local386`, `imm0` = every constant, `k0` / `k-1` = the constant 0 / -1); `VAR#k` names VAR's k-th colouring
only (a split variable's pieces, in pop order).
A directive is refused, with the reason, and the compiler's own choice kept, when REG is
  class       another register class than the web's (an XMM register for an int value, or the other way round)
  reserved    esp, or a register the function cannot use (_regAvail: ebx for an aligned frame / EH, ebp as the
              frame pointer)
  byte        the web needs a byte register (GLOBREG fl5 & 0x80) and REG has none (esi, edi, ebp)
  interferes  REG is not in the web's avail set: a coloured neighbour, a call's clobber or a fixed register has it
Every directive is reported as applied (with each colouring it changed), same (the compiler's choice already),
refused (why), or not reached (no colouring of VAR in F: the reason from `regs`).

--asm-vs ORIG.s     also score both listings against the original (tsweep bdiff / rdiff) and show where the forced
                    one still differs. Without --force / --directives the directives are derived from the original:
                    regmap's WANTS rows (int and XMM) for the values Color colours.
--run DRIVER.c      link the unforced and the forced object each with DRIVER.c (stock cl, main() prints results)
                    and run both: the outputs must be equal (the forced code is still correct code)
--directives FILE   more directives, the C2FORCE format: `reg FUNC VAR REG` (FUNC as c2 names it: `_f` / `?f@@..`),
                    `slot`, `corder FUNC A < B`, `cwidth FUNC VAR N`, `csplit FUNC VAR`, `cjoin FUNC A B`,
                    `scratch`, `order`, `prio FUNC VAR[#k] first|last|before:OTHER|after:OTHER|N` (Color's pop
                    order; docs/c2/c2force.md "Pop order"), `riscify FUNC K REG|none` (cl 13.10: Riscify's K-th
                    GetReg call; "Riscify"), `dest FUNC K 1|2` (cl 13.10.3052: which source a commutative
                    two-address instruction overwrites; `--force dest:K:N`, `--force dest:list` lists them; "The
                    two-address destination"), `hold` (an order chain that
                    holds a later node back while an earlier one is not ready), `spill` / `unspill` (a web kept in
                    memory / one c2 spilled for its benefit kept in a register), and the cross-block placements
                    `tailmerge FUNC L<a>,L<b>[#k] on|off`, `codemotion FUNC L<a>[#k] on|off`, `blockmove` / `headmerge`
                    / `ftail` / `crossjump FUNC L<a>[#k] off`, `flowlog FUNC` (docs/c2/c2force.md "Flow"; `--force
                    KIND:SITE=on|off`, `--force flowlog:`; `--derive ...,flow` tries the flips one at a time, nearest
                    the differing code first, `--flow-cap N` compiles / `--flow-time SEC`; no `on` for the four
                    without a size rule: refused, `c2trace.py merges --pairs` says per site why c2 did nothing),
                    and the inliner's per-site choice `inline FUNC CALLEE[#k] yes|no` (a site inside inlined copies:
                    `A#i/B#j/CALLEE#k`; `inlinelog FUNC` lists the sites; `--force inline:[CALLER,]PATH=yes|no`,
                    `--force inlinelog:`): `no` keeps a call, `yes` overrides only the cost model and is refused
                    where another test of c2 stops it (docs/c2/c2force.md "Inline decisions"; derived first, kind
                    `inline`, and every later compile of the run has these lines), and `frame FUNC align on|off|pad`
                    (cl 14.00 and 15.00: `on` / `off` the double-aligned frame, `and esp, -8`; `pad` the frame a
                    whole-program link gives a function whose callers keep the stack 8-aligned, rounded up to a
                    multiple of 8; `--force frame:align=on|off|pad`; cl 17.00 x86 also `pad+callee` and `pad-callee`:
                    whether a callee relies on the alignment; docs/c2/c2force.md "Frame alignment"; every
                    compile of the run has it, as the flow lines)

                    A `scratch` line names the final code's temp (`[temp tN in the final code]` in `c2trace.py
                    scratch`); a line naming the IL name before it is mapped to that temp (one scratch trace).

The derive re-pins what its own lines knock off the original (docs/c2/c2force.md "Cascades"): a scratch pick stock
had right that the forced picks' rotation cursor moves (re-pinned one per forced compile, to a fixed point, at most
6), and a value whose register stock had right that a derived reg line moves (re-pinned; a line that drops a
callee-saved register stock and the original save is left out when the code is closer without it). An XMM temp
that takes its register from a Color web gets a trial `reg` line for that web. A STUCK verdict with issue order left
quotes schedwant's WANTED perturbations of the stock compile (source levers; --json `source_levers`). Every command
a hint quotes names the build (`--c2 B`).

--slim              delete each trial compile's trace log (tens of MB) once it is read; KEEP/base and KEEP/forced keep
                    theirs (C2FORCE_SLIM=1 the same). A disk under C2_MIN_FREE_GB (default 2) free stops any traced
                    compile with `# ERROR disk full` (exit 28): a full disk truncates cl's output without an error.
prio guard          a derive with prio (a default kind) that keeps a prio line and ends short of bdiff 0 is made again
                    without prio, and the closer end is the result (`# prio guard:` lines; --json `prio_guard`; the
                    other run in KEEP/noprio or KEEP/forced.prio). C2FORCE_PRIO_GUARD=0 turns it off.
--pairs N           the pair trials (default 6; 0 = off): after each derive search (the reg web search, colour
                    membership, unspill, fpreg, spill) and after the leave-out checks (per kind: the derived lines
                    left out), the top N moves not kept alone are tried in pairs on top of the kept ones (at most 15
                    pairs, 16 compiles a search, within --budget); a pair is kept when the code comes closer and both
                    lines apply (`# pair kept: ...`). A kept reg line refused `interferes` is tried with the move of
                    the value holding its register (a swap). --json `pairs`: {n, tried, kept, stages}

--cheap MODE        a derive's trial compiles use a cheaper unit (tools/c2fcheap.py; cheapunit.py as rwsweep's --cheap): a
                    precompiled header of the text before the function (pch) and / or the definitions it does not
                    reach removed (trim). MODE: auto (default), full, pch, trim, pch+trim. A unit is used only when its
                    base compile has the full unit's code bytes, relocations and element names (`$T` numbers may move
                    by one constant, translated at the run's edges); else the full unit. KEEP/base and KEEP/forced are
                    always the full unit. `# unit trial:` lines say what each candidate did; --json `cheap`.
--jobs N            traced compiles at once (default 2): the first unforced traces, drop_worse's trials, the pair
                    trials and every per-kind search (reg web, fpreg, spill, prio, colour membership, riscify), whose
                    next N trials compile together and are taken in the serial order
--score MODE        auto (default), whole, regions: what a trial is judged on. regions (tools/c2fregions.py): the
                    original's basic blocks, each scored on its own; a block with other mnemonics than ours (structural)
                    keeps its unforced score, one worse than unforced counts double. auto: regions from 500 original
                    instructions when the base compile has both kinds of block. The verdict stays the whole function's.
                    The report gets `# regions:` lines (N of M regions shape-equal, K exact, the structural ones with
                    the original's address ranges) and the STUCK verdict says how much is forced-equal except structure.
--follow MODE       auto (default: on under a derive), on, off: on a STUCK end, slotwant for the slot moves skipped as a
                    cjoin conflict (--follow-cap N wants, 3) and icount when the residual has icount, its runs sorted
                    into the structural regions (--follow-time SEC in all, 600). tools/c2ffollow.py; --json `follow`.

--json FILE         the run's record as JSON (verdict, exit status, bdiff / rdiff, eligibility counts, residual class,
                    kinds that ran, compiles, seconds, one entry per round, source_levers), written however the run
                    ends
--force-eligible    derive even when the shape differs (see exit status 4)
--target upstream4  derive and write only what spore-decomp's replay reads (UPSTREAM4_KINDS: reg, scratch, slot,
                    order; never `hold`: a chain that would become one is a `# dropped:` block) within its limits
                    (64 lines, 511 bytes a line, a FUNC of 255 characters); a file that breaks one: exit 6
--rounds N          derive up to N rounds (at most 4), each on the previous round's file with --revise; stop at bdiff
                    0, when bdiff does not fall or the directive set repeats; the best round's file is written
--revise            (with --directives / --force and --derive) judge the given lines with the derived ones, and
                    derive a given order chain whose region still differs again without it, in its place

Exit status (x86; EXIT): 0 done, or with --asm-vs the forced code is the original's (bdiff 0; with nothing to force,
the unforced code is); 1 a usage or setup error; 2 a compile failed (or argparse's usage error); 3 a test-only pad
(never an equivalent); with --asm-vs: 4 not eligible (the calls or conditional branches differ, which no forced
choice changes: nothing derived; --force-eligible or --derive ...,flow derives anyway), 5 stuck (bdiff above 0 after
forcing, or nothing derived), 6 the written file breaks --target, 7 REVIEW: bdiff 0, but a forced choice left a
value where the ABI hands it on and our source has no use for it: our source returns void (or a narrower type) where
the forced code and the original leave a value in eax (edx:eax; x64 rax, xmm0) at a ret (docs/c2/c2force.md "Return
values"), or our callee takes nothing in a register (ecx, edx; x64 rcx, rdx, r8, r9, xmm0..3) where the forced code
and the original's call leave a value (docs/c2/c2force.md "Register arguments at a call"): byte equality may hide a
missing return value or argument. An x64 run (cl 17.00) ends 0, or 7 for the same reviews.

Forced output is an oracle, never a match: it says whether the forced choices are the only difference, not that a
source exists for them. Do not submit or land it as a match.
"""
import argparse, collections, difflib, json, os, re, subprocess, sys, tempfile, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2trace, tsweep, msvc

c2trace.engine()        # the derives, the reports and the log readers are Rust (tools/c2rs/crates/c2force)

NOTE = ("NOTE: forced output is an oracle, not a match. The forced listing was made by a patched c2 and must never be "
        "submitted or landed as a match; a match is stock cl compiling the source to the original's bytes.")


# Progress and the time budget of a derive (--budget SEC). A derive is a sequence of phases (one per kind, then the
# checks); each phase start and end prints one line to stderr, flushed at once, so an agent with a shell timeout sees
# where the time goes. With a budget, no new kind is started past the deadline, and the searches and checks inside a
# phase stop starting compiles; what was left out is listed (SKIPPED) and written into the directive file.
T0 = [None]
DEADLINE = [None]
SKIPPED = []


def progress(what):
    """`c2force: [12.3 s] WHAT (N compiles, M cached)` on stderr, flushed: one line per phase or kind."""
    if T0[0] is None:
        T0[0] = time.time()
    st = c2trace.STATS
    sys.stderr.write("c2force: [%.1f s] %s (%d compile(s), %d cached)\n" % (time.time() - T0[0], what, st["compiles"],
                                                                             st["cached"]))
    sys.stderr.flush()


JOBS = [2]      # --jobs: traced compiles at once (the derive's independent trials and its first unforced traces)


def pmap(fn, items):
    """[fn(x) for x in items], up to JOBS at once (threads: each compile is its own wine process). fn must not touch
    the environment's C2FORCE (compile_one passes its file to run_trace). A SystemExit in a thread (a failed compile:
    compile_failed) is raised here, in order."""
    items = list(items)
    if JOBS[0] <= 1 or len(items) <= 1:
        return [fn(x) for x in items]
    import concurrent.futures as cf
    with cf.ThreadPoolExecutor(max_workers=min(JOBS[0], len(items))) as ex:
        return list(ex.map(fn, items))


_TRIAL_NO = iter(range(1, 10 ** 9))


def pmap_trials(fn, items):
    """pmap for trial compiles whose searches name a directory by a counter they bump themselves (`t%d` % cnt[0],
    not safe from two threads): each parallel worker compiles in a directory of its own under that name (TLS.sub)."""
    items = list(items)
    if JOBS[0] <= 1 or len(items) <= 1:
        return [fn(x) for x in items]

    def run(x):
        TLS.sub = "p%d" % next(_TRIAL_NO)
        try:
            return fn(x)
        finally:
            TLS.sub = None
    return pmap(run, items)


def out_of_time():
    """True past the --budget deadline."""
    return DEADLINE[0] is not None and time.time() >= DEADLINE[0]


def skip_for_budget(what):
    """Note a phase or check left out for the budget (printed now, listed again in the report and the file)."""
    SKIPPED.append(what)
    print("# budget: %s not done (the --budget deadline passed)" % what)
    progress("budget: skipped %s" % what)


# The pair trials (--pairs N): every derive search is greedy (one move at a time on top of the kept ones, after an
# all-at-once trial where it has one; drop_worse leaves a kind or a line out when the code is closer without it), so
# two moves that only help together, each refused or worse alone, were found only when the all-at-once trial worked.
# pair_stage tries the top N moves a search did not keep, in pairs on top of what it kept (and a move refused
# `interferes` together with the move of the value that holds its register: a swap), at most PAIR_CAP compiles per
# search, within --budget. PAIRSTAT is the run's count (the report and --json `pairs`).
PAIRS = [6]
PAIR_CAP = 16
PAIRSTAT = {"tried": 0, "kept": [], "stages": 0}


def pair_stage(what, cands, best, trial, say=print, partners=(), text=None, compat=None, key=None, n=None, cap=None):
    """The moves of one search that only help together. `cands`: the moves (units: a move is one directive line, a
    tuple of lines, or a search's own key) the search did not keep, best first (closest alone, else vote order);
    `best`: the score of what it kept; trial(units) -> None (no compile left: the search's own cap) or (score, ok),
    the score of the kept moves plus `units`, and ok(unit) True when every line of that unit applied in that compile
    (not refused, not reached, not c2's own choice). Pairs from the first `n` (PAIRS: --pairs) of cands, after the
    `partners` pairs (a refused move with the move of the value that holds its register), in rank order; a pair is
    kept when its score is below `best` (key(score) compared) and both moves applied, and each move of it is then
    tried alone (kept alone instead when that is as close); later pairs are tried on top of the kept ones. At most
    `cap` (PAIR_CAP) trial compiles, none past the --budget deadline. -> ([units kept], best).
    (Rust: tools/c2rs/crates/c2force/src/search.rs.)"""
    n = PAIRS[0] if n is None else n
    cap = PAIR_CAP if cap is None else cap
    key = key or (lambda s: s)
    text = text or (lambda u: u if isinstance(u, str) else "; ".join(map(str, u)) if isinstance(u, tuple) else str(u))
    if n <= 0 or (isinstance(key(best), tuple) and not any(key(best))):    # off, or nothing left to gain
        return [], best
    cands, partners = list(cands), [tuple(p) for p in partners]
    pool = cands[:n]
    units = pool + [u for p in partners for u in p]
    inp = json.dumps({"what": what, "pool": list(range(len(pool))),
                      "partners": [[len(pool) + 2 * k, len(pool) + 2 * k + 1] for k in range(len(partners))],
                      "eq": [next(j for j, v in enumerate(units) if v == u) for u in units],
                      "text": [text(u) for u in units], "best": {"key": key(best), "fmt": fmt_score(best)},
                      "cap": cap, "jobs": JOBS[0], "compat": compat is not None})
    results = []

    def res(r):
        if r is None:
            return None
        results.append(r)
        return {"id": len(results) - 1, "key": None if r[0] is None else key(r[0]), "fmt": "" if r[0] is None else fmt_score(r[0])}

    def call(q, arg):
        arg = json.loads(arg)
        if q == "trial":
            return json.dumps(res(trial([units[i] for i in arg])))
        if q == "trial_many":
            return json.dumps([res(r) for r in pmap_trials(lambda t: trial(list(t)), [[units[i] for i in t] for t in arg])])
        if q == "ok":
            return json.dumps(bool(results[arg["id"]][1](units[arg["unit"]])))
        if q == "compat":
            return json.dumps(bool(compat(units[arg[0]], units[arg[1]])))
        if q == "out_of_time":
            return json.dumps(bool(out_of_time()))
        (say if q == "say" else progress)(arg)
        return "null"
    r = json.loads(sys.modules["c2scope_py"].c2force_pair_stage(inp, call))
    if not r["pairs"]:
        return [], best
    PAIRSTAT["stages"] += 1
    added = [units[i] for i in r["added"]]
    PAIRSTAT["kept"].extend(text(u) for u in added)
    if r["best"] is not None:
        best = results[r["best"]][0]
    PAIRSTAT["tried"] += r["tried"]
    pairs_json()
    if r["stop"] == "budget":
        skip_for_budget("the rest of the pair trials (%s)" % what)
    say("# pair trials (%s): %d move(s) not kept alone, %d pair(s) (%d of them a refused move with its register's "
        "holder), %d trial compile(s)%s; %s" % (
            what, len(cands), r["pairs"], len(partners), r["tried"], " (the cap, %d, reached)" % cap if r["stop"] == "cap"
            else "", "kept: " + "; ".join(text(u) for u in added) if added else "none kept"))
    return added, best


def set_pairs(n):
    """--pairs N: the run's setting, and its count (PAIRSTAT) in the --json record as `pairs`."""
    if n < 0:
        sys.exit("c2force: --pairs %d: 0 (off) or more" % n)
    PAIRS[0] = n
    PAIRSTAT.update(tried=0, kept=[], stages=0)
    pairs_json()


def pairs_json():
    """The --json `pairs` record as it stands: {n, tried, kept: [lines], stages}."""
    JSON["pairs"] = dict(n=PAIRS[0], tried=PAIRSTAT["tried"], kept=list(PAIRSTAT["kept"]), stages=PAIRSTAT["stages"])


def fmt_score(sc):
    """A score for the pair lines: (bdiff, rdiff), x64's (edits, mapcost, errors) or a metrics dict."""
    if isinstance(sc, dict):
        return "edits %d mapcost %d" % (sc["edits"], sc["mapcost"])
    if isinstance(sc, tuple) and len(sc) == 2:
        return "bdiff %d rdiff %d" % sc
    return str(sc)


# Name limits, the same as c2trace.dll's (FNMAX - 1, VNMAX - 1 in tools/c2trace.py's DLL_SRC): a FUNC of up to
# FUNC_MAX characters and a VAR (a web's, a frame element's or a temp's name; each name of a corder chain) of up to
# VAR_MAX, a PATH of an `inline` line of up to INPATH_MAX. The DLL reports a longer one as a `bad` line; c2force stops on
# it first, with the line. 4096: cl's own limit for a decorated name (C4503).
FUNC_MAX = 4096
VAR_MAX = 255
INPATH_MAX = 16383


def name_limits(where, line):
    """sys.exit when a directive line's FUNC (its second word) or a later word is longer than the DLL reads."""
    w = re.sub(r"\s#.*", "", line).split()
    if len(w) > 1 and len(w[1]) > FUNC_MAX:
        sys.exit("c2force: %s: FUNC of %d characters (c2trace.dll reads at most %d): %s..." % (
            where, len(w[1]), FUNC_MAX, line[:120]))
    if w[:1] and w[0] in ("counts", "countslog", "countsmap", "layout"):
        return                       # their later words are read whole by cnload / lyload (8191), not as VARs
    if w[:1] == ["inline"] and len(w) > 2:      # a PATH of callee names, each a function's
        if len(w[2]) > INPATH_MAX or any(len(x.split("#")[0]) > FUNC_MAX for x in w[2].split("/")):
            sys.exit("c2force: %s: an inline PATH of %d characters (c2trace.dll reads at most %d, and %d for each callee "
                     "name): %s..." % (where, len(w[2]), INPATH_MAX, FUNC_MAX, line[:120]))
        return
    long_ = [x for x in w[2:] if len(x) > VAR_MAX]
    if long_:
        sys.exit("c2force: %s: a VAR of %d characters (c2trace.dll reads at most %d): %s..." % (
            where, len(long_[0]), VAR_MAX, long_[0][:120]))


def cheap_names(text):
    """A given file's text in the names of the cheap unit in use (c2fcheap.to_cheap); as it is when there is none."""
    m = sys.modules.get("c2fcheap")
    return m.to_cheap(text) if m else text


def file_text_lines(path):
    """open(path)'s lines, in the cheap unit's names when one is in use."""
    with open(path) as f:
        return cheap_names(f.read()).splitlines(True)


def read_directives(path):
    out = []
    for ln in file_text_lines(path):
        ln = re.sub(r"\s#.*", "", ln).strip()
        if not ln or ln.startswith("#"):
            continue
        f = ln.split()
        if f[0] in ("inline", "inlinelog"):            # read_more (its own limits: callee names, inline_line)
            continue
        name_limits(path, ln)
        if f[0] in ("slot", "sswap", "order", "hold", "scratch", "corder", "cwidth", "csplit", "cjoin", "swap", "fpreg",
                    "spill", "unspill", "pad", "prio", "riscify", "frame", "dest") + FLOW_KINDS + ("flowlog",):   # read_more
            continue
        if f[0] != "reg" or len(f) != 4:
            sys.exit("c2force: %s: %r: want `reg FUNC VAR REG`, `slot FUNC VAR OFF`, `corder FUNC A < B`, `cwidth FUNC "
                     "VAR N`, `scratch ...` or `order ...`" % (path, ln))
        out.append((f[1], f[2], f[3]))
    return out


# (jumps to other targets), issue order, register reads, displacements or immediates, alignment pads.
KIND_FAILED = []        # derive kinds that ended in a Python error (reported, not fatal)


# ------------------------------------------------------------------------- return values (audit R1, the void / eax hole)
# docs/c2/c2force.md "Return values". A forced pick decides things our source leaves open: in a function our source
# declares `void`, a `scratch ... eax` (or `reg VAR eax`) line can put a value in eax that stays there to the `ret`,
# so the bytes match retail's, which returns that value (Spore 0x00ebbd70: retail returns `o`; adding `return o` made
# stock cl produce the forced code). Byte equality then hides a missing return value. The check reads, for each `ret`
# of the forced code and of the original's, which instruction last wrote each ABI output register on every path to it
# (ret_writers), and our function's return type from c2's IL (OPRET's operand: our_return). An output that our return
# type does not use, that the forced code and the original both leave written by the function itself at a `ret`, is
# REVIEW when forcing put it there (a kept line gives that register, or the unforced compile does not leave it
# written at that ret); the run's verdict is then REVIEW (exit 7), never an equivalent. Left there by stock cl too, it
# is a NOTE (a temporary's last use: no forced choice made it). The x87 stack is not checked: its depth at the ret is
# the IL's (no forced choice pushes or pops), so a float return value retail has and our source lacks is an
# instruction count difference, never hidden.
RET_REGS = {"x86": {"eax": ("eax", "ax", "al", "ah"), "edx": ("edx", "dx", "dl", "dh")},
            "x64": {"rax": ("rax", "eax", "ax", "al", "ah"), "xmm0": ("xmm0", "ymm0")}}
# the outputs each return kind of our source uses (our_return): x86 int / pointer in eax, a 64-bit value (and an
# 8-byte struct) in edx:eax; x64 int / pointer / struct (its address or a small one in rax) in rax, float in xmm0
_READ_FIRST = {"cmp", "test", "bt", "push", "ucomiss", "ucomisd", "comiss", "comisd", "ptest", "out", "call", "jmp",
               "nop", "npad", "prefetcht0", "prefetcht1", "prefetcht2", "prefetchnta", "fst", "fstp", "fist", "fistp",
               "fisttp", "fnstcw", "fstcw", "fldcw", "fbstp", "movntps", "movnti", "clflush", "ret", "retn", "int3"}
_IMPLICIT = {   # (eax family, edx family) writes an instruction makes without naming them
    "mul": (1, 1), "div": (1, 1), "idiv": (1, 1), "cdq": (0, 1), "cwd": (0, 1), "cqo": (0, 1), "cbw": (1, 0),
    "cwde": (1, 0), "cdqe": (1, 0), "lahf": (1, 0), "xlatb": (1, 0), "rdtsc": (1, 1), "cpuid": (1, 1),
    "lodsb": (1, 0), "lodsw": (1, 0), "lodsd": (1, 0), "lodsq": (1, 0), "cmpxchg": (1, 0), "cmpxchg8b": (1, 1),
}
_JCC = re.compile(r"j[a-z]+|loop\w*|jecxz|jrcxz")


def _ops(ops):
    out, d, cur = [], 0, ""
    for ch in ops:
        d += ch == "["
        d -= ch == "]"
        if ch == "," and d == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def _target(ops):
    """A direct branch's target in any listing form we read (`0x1c`, `+0x1c`, `SHORT 0x1c`), else None."""
    m = re.fullmatch(r"(?:short\s+)?\+?(0x[0-9a-f]+|[0-9a-f]+h?)", ops.strip().lower())
    if not m:
        return None
    t = m.group(1)
    return int(t[:-1], 16) if t.endswith("h") else int(t, 16)


def insn_writes(mn, ops, fam, edx_fam=False, ecx_fam=False):
    """True when the instruction writes a register of `fam` (one name family: eax ax al ah), named or implicit.
    edx_fam: fam is the edx / rdx family (for the implicit writes of mul, div, cdq ...); ecx_fam: the ecx / rcx family
    (a rep prefix, loop, cpuid, rdtscp count or write it)."""
    mn = mn.lower()
    ops_ = _ops(ops.lower())
    imp = _IMPLICIT.get(mn)
    if ecx_fam:
        if mn.startswith("rep") or mn.startswith("loop") or mn in ("cpuid", "rdtscp"):
            return True
        imp = None                                  # (mul, div, cdq ... write eax / edx, never ecx)
    if imp and imp[1 if edx_fam else 0]:
        return True
    if mn == "imul" and len(ops_) == 1:
        return not ecx_fam
    if mn in ("xchg", "xadd"):
        return any(o in fam for o in ops_)
    if mn in _READ_FIRST or _JCC.fullmatch(mn) or not ops_:
        return False
    return ops_[0] in fam


def _flow(rows, fam, edx_fam=False, ecx_fam=False, pop_junk=False):
    """The data flow under ret_writers and call_writers: (rows, {index: the writer set on entry to that instruction},
    [indices of the rets]). pop_junk: a `pop` into fam is no value of the function's own (`pop`: x86 cleans a cdecl
    call's argument with `pop ecx`)."""
    at = {a: k for k, (a, _m, _o) in enumerate(rows)}
    starts = [rows[k + 1][0] for k in range(len(rows) - 1)
              if rows[k][1].lower().startswith(("ret", "jmp")) or rows[k][1].lower() in ("int3", "hlt", "ud2")]
    starts += [t for _a, m, o in rows if (m.lower() == "jmp" or _JCC.fullmatch(m.lower())) for t in [_target(o)]
               if t is not None and t in at]

    def succ(k):
        a, mn, ops = rows[k]
        mn = mn.lower()
        nxt = [rows[k + 1][0]] if k + 1 < len(rows) else []
        if mn.startswith("ret") or mn in ("int3", "hlt", "ud2"):
            return []
        if mn == "jmp":
            t = _target(ops)
            if t is not None:
                return [t] if t in at else []
            if _tail_jump(ops):
                return []                                   # a tail call to a named function
            return sorted(set(starts))                      # a switch through a table
        if _JCC.fullmatch(mn):
            t = _target(ops)
            return nxt + ([t] if t is not None and t in at else [])
        return nxt

    if not rows:
        return rows, {}, []
    state = {0: frozenset(["entry"])}
    work, rets = [0], []
    while work:
        k = work.pop()
        a, mn, ops = rows[k]
        if mn.lower().startswith("ret"):
            rets.append(k)
        if mn.lower() == "call":
            out = frozenset(["call"])
        elif insn_writes(mn, ops, fam, edx_fam, ecx_fam):
            out = frozenset(["pop" if pop_junk and mn.lower() == "pop" else "set@%x" % a])
        else:
            out = state[k]
        for t in succ(k):
            j = at[t]
            new = state.get(j, frozenset()) | out
            if new != state.get(j):
                state[j] = new
                work.append(j)
    return rows, state, sorted(set(rets))


def _tail_jump(ops):
    """A `jmp` operand that names another function (a tail call), not a switch through a register or a table."""
    return "<target>" in ops or bool(re.fullmatch(r"\w+", ops.strip()) and not re.fullmatch(r"[re]?[a-d]x|[re]?[sd]i|r\d+",
                                                                                           ops.strip()))


def ret_writers(rows, fam, edx_fam=False):
    """[(ret address, {writer})] for each `ret` of a function given as rows [(address, mnemonic, operands)] (one
    function, in address order): on the paths from the entry to that ret, which instruction last wrote a register of
    `fam` (`set@ADDR`), or `call` (a call clobbers eax, edx, rax, xmm0), or `entry` (no write: the caller's value). A
    jump out of the function (a tail call) ends its path with no ret; an indirect jump (a switch) goes to every block
    start that no fall-through reaches (an over-approximation: more writers merge, so fewer rets look set). Only a ret
    whose every writer is `set@...` holds a value the function itself computed."""
    rows, state, rets = _flow(rows, fam, edx_fam)
    return [(rows[k][0], state[k]) for k in rets]


def is_set(ws):
    return bool(ws) and all(w.startswith("set@") for w in ws)


class Rows(list):
    """rows_x86's result; `text` (our listings only): {address: the listing's text with frame operands by name};
    `callee` (our listings only): {address of a call or tail jump: callee_key of its operand}."""
    text = None
    callee = None


def rows_x64(rows, func=None):
    """The same from x64check.listing / orig_rows64 rows [("+0x0004", "mov eax, ecx")]. func: obj_func64's (coff,
    symbol, rows, extent) of our object, whose relocations name each call's callee (`callee`, as rows_x86's)."""
    out = Rows()
    for o, t in rows or []:
        p = t.split(None, 1)
        out.append((int(o.lstrip("+"), 16), p[0], p[1] if len(p) > 1 else ""))
    if func is not None:
        coff, sym, _r, extent = func
        sec = coff.sections[sym["section"]]
        base = sym["value"]
        out.callee = {}
        for k, (a, mn, ops) in enumerate(out):
            if mn != "call" and not (mn == "jmp" and ops == "<target>"):
                continue
            end = out[k + 1][0] if k + 1 < len(out) else extent
            names = [coff.symbols.get(si, {}).get("name") for va, si, _t in sec["relocs"] if base + a < va < base + end]
            nm = next((n for n in names if n), None)
            out.callee[a] = ("indirect" if not nm or re.search(r"\[(?!rip\])", ops) or re.fullmatch(r"r\w+", ops)
                             else ("mem:" + nm) if "[rip]" in ops else nm)
    return out


RETURN_KIND = {}    # {(src, fname, cl): (kind, how)}: one IL trace per function and run


def our_return(src, fname, cl, keep):
    """(kind, how) of our function's return (il_return) from one traced compile at Lower (tools/il2c.py trace_il),
    or (None, why) when the IL cannot be read on this build."""
    key = (src, fname, tuple(cl))
    if key not in RETURN_KIND:
        try:
            import il2c
            RETURN_KIND[key] = il_return(il2c.trace_il(src, fname, list(cl), keep))
        except Exception as e:                      # il2c.Unsupported (no Lower hook), a parse failure
            RETURN_KIND[key] = (None, "the IL could not be read (%s)" % (str(e) or type(e).__name__))
    return RETURN_KIND[key]


def return_check(arch, src, fname, cl, keep, forced, orig, unforced, lines):
    """The return-value review of one forced compile (return_review), printed: `# REVIEW: ...` / `# NOTE: ...` lines.
    Our return type is read (one IL trace) only when the forced code leaves some output register written at a ret.
    -> {"kind", "how", "review": [line], "note": [line]} for --json; review non-empty = not an equivalent."""
    res = {"kind": None, "how": None, "review": [], "note": []}
    if forced is None:
        return res
    regs = RET_REGS[arch]
    if not any(is_set(w) for r, fam in regs.items() for _a, w in ret_writers(forced, fam, r in ("edx", "rdx"))):
        res["how"] = "no ret leaves eax / edx / rax / xmm0 written by the function: nothing to review"
        return res
    kind, how = our_return(src, fname, cl, keep)
    res.update(kind=kind, how=how)
    if kind is None:
        print("# return value: our return type is unknown (%s); the void / eax review did not run" % how)
        return res
    for sev, _r, text in return_review(arch, kind, how, forced, orig, unforced, lines):
        print("# %s: %s" % (sev, text))
        res["review" if sev == "REVIEW" else "note"].append(text)
    return res


# ------------------------------------------------------------- register arguments at a call (the second hole)
# docs/c2/c2force.md "Register arguments at a call". The return value's hole, at a call: a forced pick can leave a
# value in a register the ABI makes an input of the callee (x86 ecx for __thiscall, ecx / edx for __fastcall; x64 rcx,
# rdx, r8, r9 and xmm0..3 by argument slot) while our call passes nothing there. If our source declares the callee
# with fewer register arguments than retail's (a free function where retail calls a method, a missing parameter), the
# call's bytes match and retail's callee reads the value; ours takes nothing. Which registers our call passes is read
# from c2's IL after lowering (CALL_PASS: each call tuple names its register sources, `ecx=t64`, whatever the
# convention, indirect and virtual calls too); each call of the forced code is paired with the IL's by its callee (the
# listing's operand or, on x64, the object's relocation), indirect calls by their order. For each register our call
# does not pass, call_writers finds the instruction that last wrote it before the call (ret_writers' data flow; a call
# kills it, a `pop ecx` cleaning a cdecl call's argument is no value), in the forced code, the original's and the
# unforced compile's; call_review is return_review's rule at a call.
ARG_REGS = {"x86": (("ecx", ("ecx", "cx", "cl", "ch"), 0), ("edx", ("edx", "dx", "dl", "dh"), 1)),
            "x64": (("rcx", ("rcx", "ecx", "cx", "cl", "ch"), 0), ("rdx", ("rdx", "edx", "dx", "dl", "dh"), 1),
                    ("r8", ("r8", "r8d", "r8w", "r8b"), 2), ("r9", ("r9", "r9d", "r9w", "r9b"), 3),
                    ("xmm0", ("xmm0", "ymm0"), 0), ("xmm1", ("xmm1", "ymm1"), 1), ("xmm2", ("xmm2", "ymm2"), 2),
                    ("xmm3", ("xmm3", "ymm3"), 3))}
CALL_PASS = "@dop2_PostLowerPreRegAllocGlobalOpts@4"     # the first pass after lowering: OPARGs are register moves


CALL_ARGS = {}      # {(src, fname, cl, inline lines): (il_calls, how)}: one IL trace per function and run


def our_calls(arch, src, fname, cl, keep):
    """(il_calls, how) of our function from one traced compile at CALL_PASS (with the run's inline lines,
    C2FORCE_MORE, so the calls are the forced compile's), or (None, why) when the IL cannot be read."""
    more = os.environ.get("C2FORCE_MORE")
    key = (src, fname, tuple(cl), open(more).read() if more and os.path.isfile(more) else None)
    if key not in CALL_ARGS:
        try:
            import c2il
            spec = c2il.SPEC + ("+" if c2trace.c2build.get("arch") == "x64" and c2il.SPEC.endswith("%") else "")
            _i, hk, rc, out, log = c2trace.run_trace(src, [CALL_PASS + spec], list(cl), keep=keep, quiet=True,
                                                     func=fname, force=False)
            got = c2il.parse(log, hk, fname)
            base = lambda n: n.strip('"').lstrip("?_@").split("@")[0]
            lines = next((ls for _p, ls, f_ in [g for g in got if g[2].strip('"') == fname or base(g[2]) == base(fname)]
                          + got), None)
            if lines is None:
                raise ValueError("function not seen at %s (rc %s)" % (CALL_PASS, rc))
            calls = il_calls(lines, arch)
            CALL_ARGS[key] = (calls, "our calls' register arguments from c2's IL at %s (%d call(s))" % (
                CALL_PASS.strip("@").split("@")[0], len(calls)))
        except Exception as e:                      # a build whose pass does not resolve, a parse failure
            CALL_ARGS[key] = (None, "the IL after lowering could not be read (%s)" % (str(e) or type(e).__name__))
    return CALL_ARGS[key]


def call_sites(rows):
    """Indices of the calls and tail jumps (a jump out of the function, or to a named one) in rows."""
    at = {a for a, _m, _o in rows or []}
    out = []
    for k, (a, mn, ops) in enumerate(rows or []):
        m = mn.lower()
        if m == "call":
            out.append(k)
        elif m == "jmp":
            t = _target(ops)
            if t is not None and t not in at or t is None and _tail_jump(ops):
                out.append(k)
    return out


def call_writers(rows, fam, edx_fam=False, ecx_fam=False):
    """{index of a call site: the writers of `fam` on entry to it} (ret_writers' flow at calls: `set@ADDR`, `call`,
    `entry`, or `pop`: a pop into a scratch register, the stack cleanup of a cdecl call, is no value)."""
    rows, state, _rets = _flow(rows or [], fam, edx_fam, ecx_fam, pop_junk=True)
    return {k: state.get(k, frozenset()) for k in call_sites(rows)}


def _occurrences(rows, sites):
    """{site index: (callee key, its occurrence among the sites with that key)}."""
    names, seen, out = getattr(rows, "callee", None) or {}, {}, {}
    for k in sites:
        key = names.get(rows[k][0])
        seen[key] = seen.get(key, -1) + 1
        out[k] = (key, seen[key])
    return out


def call_passed(calls, keys):
    """{site index: frozenset of the slots our call passes, or None (no IL call to pair it with: a helper c2 adds after
    lowering, whose convention is fixed and retail's the same)} for keys {site index: (callee key, occurrence)}."""
    by = {}
    for key, slots, _n in calls or []:
        by.setdefault(key, []).append(slots)
    nind = sum(1 for key, _o in keys.values() if key == "indirect")
    out = {}
    for k, (key, occ) in keys.items():
        got = by.get(key)
        if key is None or not got:
            out[k] = None
        elif key == "indirect" and len(got) == nind:
            out[k] = got[occ]
        else:                                       # the union: a slot any of them passes is not reviewed
            out[k] = frozenset().union(*got)
    return out


def unpaired_calls(calls, keys):
    """The callee keys of IL calls (il_calls) that no call site of the listing has (keys: _occurrences' values); for the
    indirect ones, as many as the IL has more than the listing. (il_calls also has the jumps to labels: not calls.)"""
    have = {}
    for key, _occ in keys.values():
        have[key] = have.get(key, 0) + 1
    ind = sum(1 for key, _s, _n in calls if key == "indirect") - have.get("indirect", 0)
    return [key for key, _s, _n in calls if key[:1] in "_?@" and key not in have] + ["indirect"] * max(0, ind)


def call_check(arch, src, fname, cl, keep, forced, orig, unforced, lines):
    """The register-argument review of one forced compile (call_review), printed: `# REVIEW: ...` / `# NOTE: ...`
    lines. Our calls are read (one IL trace) only when the forced code leaves some argument register written at a call.
    -> {"how", "calls", "helpers", "review": [line], "note": [line]} for --json; review non-empty = not an
    equivalent."""
    res = {"how": None, "calls": None, "helpers": [], "review": [], "note": []}
    if forced is None:
        return res
    sf = call_sites(forced)
    if not sf or not any(is_set(w) for r, fam, _s in ARG_REGS[arch]
                         for w in call_writers(forced, fam, r in ("edx", "rdx"), r in ("ecx", "rcx")).values()):
        res["how"] = ("no call" if not sf else "no call has an argument register written by the function before it") + \
            ": nothing to review"
        return res
    calls, how = our_calls(arch, src, fname, cl, keep)
    res.update(how=how, calls=None if calls is None else [{"callee": k, "regs": n} for k, _s, n in calls])
    if calls is None:
        print("# register arguments: our calls' conventions are unknown (%s); the call review did not run" % how)
        return res
    kf = _occurrences(forced, sf)
    res["helpers"] = sorted({kf[k][0] or "?" for k, v in call_passed(calls, kf).items() if v is None})
    lost = unpaired_calls(calls, kf)
    if res["helpers"] and lost:
        # a call c2 adds after lowering (a helper) has no IL call; an IL call without a listing call means the names do
        # not pair on this build (12.00.8966 before its extended IL dump: every callee read as `indirect`)
        res["unpaired"] = lost
        print("# register arguments: %d of our call(s) in c2's IL (%s) pair with no call of the listing; the call review "
              "did not cover: %s. Check ecx / edx at them by hand" % (len(lost), ", ".join(sorted(set(lost))[:4]),
                                                                      ", ".join(res["helpers"][:4])))
    for sev, _r, text in call_review(arch, calls, how, forced, orig, unforced, lines):
        print("# %s: %s" % (sev, text))
        res["review" if sev == "REVIEW" else "note"].append(text)
    return res


# The two reviews run in the Rust engine (tools/c2rs/crates/c2force/src/review.rs).
def _rs_rows(rows):
    if rows is None:
        return None
    text, callee = getattr(rows, "text", None), getattr(rows, "callee", None)
    return {"rows": [[a, m, o] for a, m, o in rows],
            "text": None if text is None else {str(a): t for a, t in text.items() if t},
            "callee": None if callee is None else {str(a): t for a, t in callee.items() if t is not None}}


def rs_call(cmd, payload):
    """The Rust engine's answer to one question of tools/c2rs/crates/c2force (a JSON payload, or its text)."""
    return json.loads(rs_text(cmd, payload if isinstance(payload, str) else json.dumps(payload)))


def rs_text(cmd, text):
    """One question to the Rust engine (c2scope_py, loaded by tools/c2trace.py), answered as JSON text."""
    try:
        return sys.modules["c2scope_py"].c2force(cmd, text)
    except ValueError as e:
        raise SystemExit("c2force: the Rust %s code failed (%s)" % (cmd, e))


def rs_review(op, arch, **kw):
    """The answer of `c2scope c2force review` for one op (review.rs's head lists them)."""
    for k in ("forced", "orig", "unforced"):
        if k in kw:
            kw[k] = _rs_rows(kw[k])
    if "lines" in kw:
        kw["lines"] = [directive_text(x) for x in kw["lines"]]
    payload = json.dumps(dict(kw, op=op, arch=arch))
    return json.loads(rs_text("review", payload))


def il_return(il_lines):
    got = rs_review("il_return", "x86", il=list(il_lines or []))
    return tuple(got)


def return_review(arch, kind, how, forced, orig, unforced, lines):
    if kind is None or kind == "mixed" or forced is None:
        return []
    got = rs_review("ret", arch, kind=kind, how=how, forced=forced, orig=orig, unforced=unforced, lines=lines)
    return [tuple(x) for x in got]


def il_calls(il_lines, arch):
    got = rs_review("il_calls", arch, il=list(il_lines or []))
    return [(k, frozenset(s), n) for k, s, n in got]


def call_review(arch, calls, how, forced, orig, unforced, lines):
    if forced is None or calls is None:
        return []
    got = rs_review("call", arch, calls=[[k, sorted(s), list(n)] for k, s, n in calls], how=how, forced=forced,
                    orig=orig, unforced=unforced, lines=lines)
    return [tuple(x) for x in got["review"]]


def review_what(rr, cr):
    """What the REVIEW lines of a run (return_check's rr, call_check's cr) say, for the `not an equivalent` line."""
    return " and ".join(x for x, on in (("our source drops a value retail returns", rr["review"]),
                                        ("retail's call may pass an argument our callee does not take",
                                         cr["review"])) if on)


def compile_failed(out, rc, keep):
    """A traced compile that failed: cl's output, then one `# ERROR` line on stdout and the same on stderr naming
    cl's error (C1001 ...) and the directive file, exit status 2. A wrapper that reads stdout (M&B c2force_derive)
    or the status sees it. A forced compile that dies is a c2force bug (the DLL refuses a directive, it must never
    crash c2: M&B 0x448eb0 and 0x49fa10, C1001 at P2\\main.c line 148, were reads past the reg table): report it with
    the kept directive file."""
    sys.stdout.write(out)
    errs = [x.strip() for x in out.splitlines() if re.search(r"\b(?:fatal )?error [CD]\d{4}\b", x)]
    dfile = os.environ.get("C2FORCE") or (os.path.join(keep, "c2force.txt")
                                          if os.path.exists(os.path.join(keep, "c2force.txt")) else None)
    msg = "c2force: %scompile failed (cl rc %d)%s%s" % (
        "the forced " if dfile else "the ", rc, ": " + " | ".join(errs[:3]) if errs else "",
        "; directives: %s (an internal compiler error in a forced compile is a c2force bug: report it)" % dfile
        if dfile else "")
    print("# ERROR " + msg)
    sys.stdout.flush()
    sys.stderr.write(msg + "\n")
    JSON.update(compile_failed=True, error=msg)
    sys.exit(2)


SLIM = []                           # --slim / C2FORCE_SLIM=1: [the run's keep root]


def set_slim(on, keep):
    """--slim: a trial compile's trace log (tens of MB: c2trace.log, the .pdb) is deleted once it is read; only the
    keep root's base/ and forced/ keep theirs, and the listings, objects and directive files stay everywhere. A
    derive kept 0.2 to 2 GB a row without it (M&B's RunPod run: 18 GB across workers filled the disk)."""
    del SLIM[:]
    if on or os.environ.get("C2FORCE_SLIM", "") not in ("", "0"):
        SLIM.append(os.path.realpath(keep))
        import atexit
        atexit.register(slim_sweep, SLIM[0])
        os.environ["C2FORCE_SLIM"] = "1"            # a nested c2force (--rounds' rounds) is slim too


def _slim_keep(d, root):
    d = os.path.realpath(d)
    return d in (root, os.path.join(root, "base"), os.path.join(root, "forced"))


def slim_dir(d):
    """Under --slim: drop d's trace log and .pdb, unless d is the root's base/ or forced/."""
    if not SLIM or _slim_keep(d, SLIM[0]):
        return
    for f in os.listdir(d) if os.path.isdir(d) else []:
        if f == "c2trace.log" or f.endswith(".pdb"):
            try:
                os.remove(os.path.join(d, f))
            except OSError:
                pass


def slim_sweep(root):
    """At exit under --slim: every trace log and .pdb under root but base/'s and forced/'s (the ones compile_one did
    not drop: the reviews', schedwant's)."""
    for d, _dirs, files in os.walk(root):
        if not _slim_keep(d, root) and any(f == "c2trace.log" or f.endswith(".pdb") for f in files):
            for f in files:
                if f == "c2trace.log" or f.endswith(".pdb"):
                    try:
                        os.remove(os.path.join(d, f))
                    except OSError:
                        pass


TLS = threading.local()             # .sub: a parallel trial's own directory under the caller's keep (pmap_trials)


# ---------------------------------------------------------------------------------- slots (T32 M2)
# docs/c2/c2force.md "Slots". `slot FUNC VAR OFF`: after the packer placed every frame element (ColorStackElements'
# exit), VAR (the listing name _x$802 / $T815 / tv12, its stem x, or @IDX) moves to OFF (the listing's `name$ = N`
# coordinates) when the new range lies in one colour's slot and overlaps no element live at the same time.


def read_more(path):
    """The slot / order / scratch directives of a C2FORCE file: {kind: [fields after the kind]}.
    (Rust: tools/c2rs/crates/c2force/src/lib.rs.)"""
    r = rs_call("readmore", {"path": path, "lines": file_text_lines(path),
                                                     "flow_kinds": FLOW_KINDS, "flow_no_on": FLOW_NO_ON})
    out = collections.defaultdict(list)
    for k, v in r["out"]:
        out[k] = v
    for f in out["inline"]:
        if len(f) != 3:
            sys.exit("c2force: %s: %r: want `inline FUNC CALLEE[#k] yes|no`" % (path, " ".join(["inline"] + f)))
        inline_line(f[0], f[1], f[2], "%s: %r" % (path, " ".join(["inline"] + f)))
    if r["exit"] and not r["after_frame"]:
        sys.exit(r["exit"])
    for k in r["order"]:
        out[k]
        if k == "frame":
            for f in out["frame"]:
                frame_line(f, "%s: %r" % (path, " ".join(["frame"] + f)))
    if r["exit"]:
        sys.exit(r["exit"])
    return out


def slots_snap(src, fname, cl, keep, lines=()):
    """The unforced compile's slots snapshot of fname (c2slots: elements, colours, the listing's names), the model's
    result and the listing path; (None, None, None) when the packer did not run for it (no frame elements). With
    `lines` (C2FORCE directive lines: the colour directives) the compile is forced with them."""
    import c2slots
    old = os.environ.pop("C2FORCE", None)
    try:
        if lines:
            os.makedirs(keep, exist_ok=True)
            path = os.path.join(keep, "c2force.txt")
            with open(path, "w") as f:
                f.writelines(x + "\n" for x in lines)
            os.environ["C2FORCE"] = path
        info, funcs, asm, d = c2slots.trace(src, fname, cl, keep)
    finally:
        os.environ.pop("C2FORCE", None)
        if old is not None:
            os.environ["C2FORCE"] = old
    F = next((F for F in funcs if (F["name"] or "").strip('"') in (fname, "_" + fname)), funcs[0] if funcs else None)
    if F is None:
        return None, None, asm
    lst = c2slots.attach_listing(F, c2slots.listing_slots(asm, F["name"])) if os.path.exists(asm) else {}
    s = c2slots.snapshot(F, info, lst)
    return s, c2slots.model_of(s).run(c2slots.base_order(s), record=True), asm


def _rs_snap(s):
    """The part of a slots snapshot the frame derives read (frame.rs)."""
    return {"fn": s["fn"], "elems": s["elems"], "listing": s["listing"], "obs": {"cols": s["obs"]["cols"]},
            "params": s.get("params") or []}


def _rs_om(om):
    return [[i, o, n, t] for i, (o, n, t) in om.items()]


def parse_colour(text):
    """corder:A<B[<..] / cwidth:VAR=N -> (kind, rest of the file line)."""
    m = re.fullmatch(r"corder:([^<\s]+(?:<[^<\s]+)+)", text)
    if m:
        return "corder", " < ".join(m.group(1).split("<"))
    m = re.fullmatch(r"cwidth:([^=\s]+)=(\d+)", text)
    if m:
        return "cwidth", "%s %s" % (m.group(1), m.group(2))
    m = re.fullmatch(r"csplit:([^\s,]+)", text)
    if m:
        return "csplit", m.group(1)
    m = re.fullmatch(r"cjoin:([^\s,]+),([^\s,]+)", text)
    if m:
        return "cjoin", "%s %s" % (m.group(1), m.group(2))
    sys.exit("c2force: --force %r: want corder:VAR<VAR[<..], cwidth:VAR=N, csplit:VAR or cjoin:A,B" % text)


def colour_lines(kdirs):
    return ["%s %s %s" % (k, f, rest) for f, k, rest in kdirs]


def derive_colours(s, om, fname, widths=(2, 4, 8), name=None, up=False):
    got = rs_call("frame", dict(op="colours", s=_rs_snap(s), om=_rs_om(om), fname=fname, widths=list(widths), up=up,
                                names={i: name(s, i) for i in s["elems"]} if name else None))
    return [tuple(x) for x in got]


# ---------------------------------------------------------------------------------- schedule (T32 M4)
# docs/c2/c2force.md "Schedule". `order FUNC R L1 < L2 [< ..]`: in scheduling region R (c2sched.py's region number),
# the DAG nodes of lexical index L1, L2, .. (c2sched's `lex`) issue in that order wherever the DAG lets them: when the
# scheduler picks a node with an earlier node of its chain unissued and ready, that one issues instead.


class Capture:
    """stdout while the report is printed: everything passes through, and the complete lines are kept (Dead reads a
    directive's report lines from them)."""

    def __init__(self, out):
        self.out, self.lines, self.part = out, [], ""

    def write(self, x):
        self.out.write(x)
        self.part += x
        *done, self.part = self.part.split("\n")
        self.lines.extend(done)
        return len(x)

    def flush(self):
        self.out.flush()

    def __getattr__(self, name):
        return getattr(self.out, name)


class Dead(set):
    """The indices of directives the forced compile refused or never reached (left out of --write-directives), with
    why: {index: the report's lines for it} (its head line, `refused A<B: ...` pairs, the dagdiff's `BLOCKS cut:X>Y`
    edges), read from the captured report when the index is added (every report prints a directive's lines first)."""

    def __init__(self, cap=None):
        super().__init__()
        self.cap, self.why = cap, {}

    def add(self, k):
        super().add(k)
        if self.cap is not None and k not in self.why:
            self.why[k] = report_reason(self.cap.lines)


HEADLINE = re.compile(r"^  [a-z]")


def report_reason(lines, cap=8):
    """The last directive's report lines (from its head line `  KIND ...` on): the head and the lines that say why
    (refused pairs, BLOCKS edges, a not-reached reason), each stripped, at most `cap`."""
    i = len(lines) - 1
    while i >= 0 and not HEADLINE.match(lines[i]):
        i -= 1
    if i < 0:
        return []
    out = [" ".join(lines[i].split())]
    for x in lines[i + 1:]:
        t = " ".join(x.split())
        if t.startswith(("refused ", "BLOCKS ", "(", "cutting ", "no edge ")) or "not reached" in t:
            out.append(t)
    return out[:cap]


def dead_status(why):
    """REFUSED / NOT REACHED / BAD / SAME for a dead directive's report lines."""
    m = re.search(r" (REFUSED|not reached|BAD|same) ", why[0] if why else "")   # the first: the status word
    return {"not reached": "NOT REACHED", "BAD": "BAD", "same": "SAME"}.get(m.group(1) if m else "", "REFUSED")


def rewrite_directives(path, lines, dead, fix=None, extra=()):
    """Rewrite a --write-directives FILE without the directives the forced compile refused or never reached (index
    order = the file's directive order). A refused or unreached directive keeps c2's own choice, so leaving it out
    gives the same forced object (main re-verifies the kept set with one compile); a kept one would make every later
    check report a refusal. Each stays as a comment, `# REFUSED: LINE` (or NOT REACHED, BAD, SAME), followed by why
    (`dead.why`: the report's lines; for an order chain the refused pairs and the dagdiff's `BLOCKS cut:X>Y` edges).
    `fix` ({index: replacement lines}, trim_partly): a PARTLY directive trimmed to its applied pairs, or left out.
    `extra`: comment lines written last (note_lines: the `# dropped:` blocks)."""
    fix = fix or {}
    why = getattr(dead, "why", {})
    with open(path) as f:
        head = [x for x in f if x.startswith("#") and not x.startswith(("# dropped", "# trimmed", "# REFUSED",
                                                                        "# NOT REACHED", "# BAD", "# SAME", "#   ",
                                                                        "# REVIEW"))]
    with open(path, "w") as f:
        f.writelines(head)
        f.writelines(y + "\n" for k, x in enumerate(lines) if k not in dead for y in fix.get(k, [x]))
        for k, x in enumerate(lines):
            if k in dead:
                f.write("# %s: %s\n" % (dead_status(why.get(k)), x))
                f.writelines("#   %s\n" % y for y in why.get(k, []))
        for k, x in enumerate(lines):
            if k in fix:
                f.write("# trimmed (applied in part; the forced code holds %s): %s\n" % (
                    "with the part that applied" if fix[k] else "without it", x))
        f.writelines(extra)
    print("# %s rewritten: %d directive(s) that did nothing left out (refused or not reached; kept as `# REFUSED:` "
          "comments with the reason)%s" % (path, len(dead), ", %d applied in part trimmed or left out" % len(fix)
                                           if fix else ""))


KINDS = ("reg", "slot", "scratch", "order", "colour", "swap")     # the order compile_one / forced_score number them in


# ---------------------------------------------------------------------------------- cross-block placement (flow)
# docs/c2/c2force.md "Flow": the late flow optimiser's choices after register allocation, per site (the jumps' source
# lines, relative to the function, as `c2trace.py merges` prints them): FgDoCommonTailMerge (tailmerge on|off),
# FgCodeMotion's copy of a small join (codemotion on|off) and block move (blockmove off), head merges (headmerge off),
# FgTryTailMerge (ftail off), FgCrossJumpRemove (crossjump off). The lines go to every compile of the run through
# C2FORCE_MORE (c2trace.force_file joins them to the run's directive file), after the other kinds.
FLOW_KINDS = ("tailmerge", "codemotion", "blockmove", "headmerge", "ftail", "crossjump", "copyprop", "cse")
# `on` exists only where c2 weighs bytes (the tail merge's and the copy's size rules). These four make no size or
# profitability test: a site where they did nothing is one whose code differs, so `on` would make code c2 cannot
# (M&B F18, 2026-11-30; read in 14.00 and 13.10.3052, docs/c2/c2force.md "Flow": `crossjump on`, `headmerge on`)
FLOW_NO_ON = {
    "copyprop": "only `off` is built (T40 M1): not propagating a copy is always correct; propagating where c2 did not "
                "needs GoptCopyPropagation's own legality tests, which no hook calls yet",
    "cse": "only `off` is built (T40 M1): recomputing instead of reusing an available temp is always correct; "
           "reusing where c2 did not needs availability (GoptIsSymAvail) on every path, which no hook decides",
    "crossjump": "FgCrossJumpRemove has no size or profitability rule. It returns 0 when the code is not `jcc L1; d = "
                 "s1; jmp L2; L1: d = s2; L2:` (one assignment to the same destination in each arm, the jcc's target "
                 "right after the jmp) or when the arms interfere; putting an assignment above the branch anywhere "
                 "else changes what the other path reads. `c2trace.py merges SRC --func F --pairs` says per site "
                 "which test failed",
    "headmerge": "FgTryHeadMerge / FgDoCommonHeadMerge have no size or profitability rule: they hoist every leading "
                 "instruction FgMdInstrsMatch finds identical in both successors (and not interfering with the "
                 "branch's flags); a head they left differs (another register, operand or instruction), so there "
                 "is nothing c2 could hoist. `c2trace.py merges SRC --func F --pairs` prints both heads per site",
    "ftail": "FgTryTailMerge has no size rule: it merges every instruction FgMdInstrsMatch pairs; an unmerged tail "
             "differs (a register, an operand, an esp reference under _FCantMergeStackRef)",
    "blockmove": "FgCanMoveCode tests reachability, not size: a block it does not move is entered by fall-through or "
                 "does not end in a jump or return, and moving it would change the control flow",
}
# frame alignment (`frame FUNC align on|off|pad`, 14.00 / 15.00; docs/c2/c2force.md "Frame alignment"): its events


def frame_line(f, where):
    """Check the fields of a `frame FUNC align MODE` line against the build (sys.exit when it cannot be forced)."""
    fp = c2trace.force_point("frame")
    callee = len(f) == 3 and re.fullmatch(r"pad[+-]callee|pad([+-]callee)?\+untrained", f[2])
    if len(f) != 3 or f[1] != "align" or not (callee or f[2] in ("on", "off", "pad")):
        sys.exit("c2force: %s: want `frame FUNC align on|off|pad` (17.00 x86: also pad+callee, pad-callee, and each pad "
                 "with +untrained)" % where)
    if not fp:
        sys.exit("c2force: %s: frame alignment is not ported to c2 %s (14.00, 15.00, 17.00 x86: on, off, pad; "
                 "docs/c2/c2force.md \"Frame alignment\")" % (where, c2trace.c2build.name()))
    if isinstance(fp, dict) and callee:
        sys.exit("c2force: %s: `frame FUNC align %s` is not ported to c2 %s, only to 17.00 x86 "
                 "(docs/c2/c2force.md \"Frame alignment\")" % (where, f[2], c2trace.c2build.name()))
    if isinstance(fp, dict) and f[2] != "pad" and not fp.get("onoff"):
        sys.exit("c2force: %s: `frame FUNC align %s` is not ported to c2 %s, only `pad` (its table has no "
                 "force.frame.onoff; docs/c2/c2force.md \"Frame alignment\")" % (where, f[2], c2trace.c2build.name()))


DEST_MORE = []          # the run's `dest` lines, after the inline ones: they too renumber the temps the other kinds name
INLINE_MORE = []        # the run's inline lines: every compile after the inline phase (C2FORCE_MORE, before the flow lines)


def set_flow(lines, keep):
    """The run's flow lines (docs/c2/c2force.md "Flow") go to every later compile: C2FORCE_MORE names a file of them,
    which c2trace.force_file joins to each compile's directive file (or uses alone). The inline lines (INLINE_MORE,
    "Inline") come first, then the `dest` lines (DEST_MORE): they decide the IL every other kind is named on."""
    up = INLINE_MORE + DEST_MORE
    lines = up + [x for x in lines if x not in up]
    if lines:
        path = os.path.join(keep, "flow.c2force")
        os.makedirs(keep, exist_ok=True)
        with open(path, "w") as f:
            f.writelines(x + "\n" for x in lines)
        os.environ["C2FORCE_MORE"] = path
    else:
        os.environ.pop("C2FORCE_MORE", None)


# ---------------------------------------------------------------------------------- inline decisions
# docs/c2/c2force.md "Inline". `inline FUNC PATH yes|no`, PATH = CALLEE[#k] or A[#i]/../CALLEE[#k] (a site inside
# inlined copies), `inlinelog FUNC`: c2's inliner (inline.md) per call site, before Globopt, so these lines reach every
# compile of the run (C2FORCE_MORE, before the flow lines) and every other kind's names are read on the compile they
# give. `no` keeps a call (always legal); `yes` overrides only the cost model (InlCallGraphDecision): every legality
# test outside it still applies, and a site it stops is refused with the test (depth, il-path, later).
INSEG = re.compile(r"[^\s/#]+(?:#[1-9]\d*)?")


def inline_line(func, path, yn, where):
    """The directive line `inline FUNC PATH yes|no`, checked (as the DLL reads it: its limits are FUNC_MAX for FUNC and
    for each callee name, INPATH_MAX characters for PATH, 32 sites a PATH)."""
    segs = path.split("/")
    if yn not in ("yes", "no") or not all(INSEG.fullmatch(s) for s in segs) or len(segs) > 32 or \
            len(path) > INPATH_MAX:
        sys.exit("c2force: %s: want `inline FUNC CALLEE[#k] yes|no` (or a PATH A[#i]/B[#j]/CALLEE[#k] of at most 32 "
                 "sites, %d characters; #k from 1)" % (where, INPATH_MAX))
    if len(func) > FUNC_MAX or any(len(s.split("#")[0]) > FUNC_MAX for s in segs):
        sys.exit("c2force: %s: a name longer than %d characters (FNMAX)" % (where, FUNC_MAX))
    return "inline %s %s %s" % (func, path, yn)


def parse_inline(text, fname):
    """--force inline:[CALLER,]PATH=yes|no / inlinelog:[CALLER] -> the directive line (CALLER: --func's name)."""
    if text.startswith("inlinelog:"):
        return "inlinelog %s" % (text[len("inlinelog:"):] or fname)
    m = re.fullmatch(r"inline:(?:([^,=\s]+),)?([^,=\s]+)=(yes|no)", text)
    if not m:
        sys.exit("c2force: --force %r: want inline:[CALLER,]CALLEE[#k]=yes|no (a nested site: A[#i]/CALLEE[#k])" % text)
    return inline_line(m.group(1) or fname, m.group(2), m.group(3), "--force %r" % text)


def is_inline(line):
    return line.split(None, 1)[0] in ("inline", "inlinelog")


def print_sites(sites, head="# the sites c2's inliner weighed"):
    """The numbering users write lines with: one row per site, `PATH` as a line names it."""
    print("%s (%d; `inline FUNC PATH yes|no`, PATH as listed, a nested site after its enclosing one):" % (
        head, len(sites)))
    for s in sites:
        why = "the cost model said %s" % ("yes" if s["cost"] else "no") if s["cost"] is not None else \
            "decided before the cost model (__forceinline, the depth limit, or the IL-size path)"
        print("#   %-48s depth %d line %-4d %-6s (%s)" % (s["path"], s["depth"], s["line"],
                                                         "INLINE" if s["inlined"] else "call", why))


def listing_calls(asm, fname):
    """The call targets our listing names (`call _f`, `call ?f@@..`), in order."""
    return [ops.split()[-1] for mn, ops in tsweep.listing_instrs(asm, fname) if mn == "call" and ops]


def inline_cands(fname, sites, size, fit, near, mine, more, less, net, seen):
    """One round's candidate lines of the inline derive (derive_inline, derive_inline64), best first: [(line, site
    or None for a plain line)], and (names, inlined sites, sites the cost model kept a call) for the message when
    there are none. `net`: how many instructions ours has more than the original.
    (Rust: tools/c2rs/crates/c2force/src/lib.rs.)"""
    names = {t for _i, t in mine}
    fits = [fit(s, near) if near and s["inlined"] else None for s in sites]
    r = rs_call("inlinecands", {
        "sites": [{"inlined": bool(s["inlined"]), "costfalse": s["cost"] is False, "callee": s["callee"],
                   "depth": s["depth"], "seq": s["seq"], "fit": f} for s, f in zip(sites, fits)],
        "size": size, "near": bool(near), "names": sorted(names), "more": bool(more), "less": bool(less),
        "net": net})
    inl = [s for s in sites if s["inlined"]]
    kept = [s for s in sites if not s["inlined"] and s["cost"] is False]
    cands = [(dict(sites[k], path=sites[k]["callee"]) if plain else sites[k], yn) for k, plain, yn in r]
    lines, dup = [], set()
    for s_, yn in cands:
        ln = inline_line(fname, s_["path"], yn, "derived")
        if ln not in seen and ln not in dup and not avoided(ln):
            dup.add(ln)
            lines.append((ln, s_))
    per = collections.Counter((s_["callee"], ln.split()[-1]) for ln, s_ in lines)
    for (c, yn), n in per.items():
        ln = inline_line(fname, c, yn, "derived")
        if n > 1 and ln not in seen and ln not in dup and not avoided(ln):
            lines.append((ln, None))
    return lines, names, inl, kept


def derive_inline64(src, cl, keep, fname, orig, log0, obj0, given, cap=16, say=print):
    """derive_inline on x64 (cl 17.00, main64): the same candidates (inline_cands) and rounds, on x64check listings.
    `orig`: the original's rows (x64check.listing / orig_rows64); the score is (how far the call counts are apart,
    x64metrics' shape edits (registers and stack slots masked: the registers are derived after the inline lines),
    its edits); a call only ours makes is named by our object's relocation; a callee's size is its out-of-line copy in
    our object. No source lines (the x64 listing's are not read): candidates of one body size go in IL order. ->
    (the derived lines, the last compile's (log, obj))."""
    import x64metrics
    n_orig = sum(1 for _o, k in orig if k.split()[0] == "call")
    cur, cur_log, cur_obj, out = list(given), log0, obj0, []
    seen = set(cur)

    def score(obj):
        f = obj_func64(obj, fname)
        if f is None:
            return (999999, 999999, 999999), None
        m = x64metrics.metrics(orig, f[2])
        return (abs(sum(1 for _o, k in f[2] if k.split()[0] == "call") - n_orig), m["edits_noreg"], m["edits"]), f

    best, f = score(cur_obj)
    say("# inline derive against the original: calls the original %d, ours %d (%d apart); shape %d edits %d" % (
        n_orig, sum(1 for _o, k in f[2] if k.split()[0] == "call") if f else -1, best[0], best[1], best[2]))
    compiles, rnd = 0, 0
    while f and best[2] and compiles < cap and not out_of_time():
        rnd += 1
        sites = inline_sites(cur_log, fname)
        r = rows_x64(f[2], f)
        near, mine, more, less = call_stretches([k for _o, k in f[2]], [k for _o, k in orig], None,
                                                [r.callee.get(a, "") for a, _m, _p in r], x64=True)
        size = {}
        for s_ in sites:
            if s_["callee"] not in size:
                g = obj_func64(cur_obj, s_["callee"])
                size[s_["callee"]] = len(g[2]) if g else None

        def fit(s_, blocks):
            n = size.get(s_["callee"])
            return min([(abs(n - u) if n else 999, 0) for _x, u in blocks] or [(999, 0)])
        lines, names, inl, kept = inline_cands(fname, sites, size, fit, near, mine, more, less,
                                               len(f[2]) - len(orig), seen)
        lines = lines[:max(1, min(8, cap - compiles))]
        if not lines:
            say("#   no candidate site: %d call(s) only the original makes, %d only ours makes (%s), %d stretch(es) "
                "where ours is longer, %d shorter; %d site(s) weighed, %d inlined, %d kept a call by the cost model" % (
                    len(near), len(mine), ", ".join(sorted(names))[:200] or "none direct", len(more), len(less),
                    len(sites), len(inl), len(kept)))
            break
        say("#   round %d, %d trial(s): %s" % (rnd, len(lines), "; ".join(l.split(None, 2)[2] for l, _s in lines)))

        def trial(item):
            return compile64(src, cl, os.path.join(keep, "r%d_%d" % (rnd, lines.index(item))), [],
                             more=cur + [item[0], "inlinelog %s" % fname])
        res = pmap(trial, lines)
        compiles += len(lines)
        pick = None
        for (ln, _s), (lg, ob) in zip(lines, res):
            seen.add(ln)
            sc, _f = score(ob)
            say("#     %-70s calls %d apart, shape %d edits %d" % (ln.split(None, 2)[2][:70], sc[0], sc[1], sc[2]))
            if sc[0] <= best[0] and sc[1:] < best[1:] and (pick is None or sc[1:] < pick[0][1:]):
                pick = (sc, ln, lg, ob)
        if pick is None:
            say("#   no trial brought the code closer: stopped")
            break
        best, ln, cur_log, cur_obj = pick
        _sc, f = score(cur_obj)
        cur.append(ln)
        out.append(ln)
        say("#   kept: %s (calls %d apart, shape %d edits %d)" % (ln, best[0], best[1], best[2]))
    if compiles >= cap and best[2]:
        say("#   the inline derive's %d trial compiles are spent (calls %d apart, shape %d)" % (cap, best[0], best[1]))
    return out, (cur_log, cur_obj)


def _rs_log_report(op, dirs, log, dead, **kw):
    """report.rs's lines for the flow / inline directives of a log (printed here); -> Counter."""
    got = rs_log(log)
    t = got["report"]
    keys = ("flowdirs", "flowev", "frameev", "nbad") if op == "flow" else ("inlinedirs", "inlineev")
    text = json.dumps(dict(kw, op=op, dirs=list(dirs), **{k: t[k] for k in keys}))
    r = rs_call("report", text)
    for ln in r["lines"]:
        print(ln)
    dead.update(r["dead"])
    return collections.Counter(dict(r["counts"]))


def report_inline(idirs, log, dead, asm=None, calls=None):
    got0 = rs_log(log)
    t = got0["report"]
    num = {}
    for n, text in t["inlinedirs"]:
        num.setdefault(text, n)
    have = {e[0] for e in t["inlineev"]}
    ours = {}
    for line in idirs:                      # our calls, for the lines no site answered (`not a candidate`)
        f = line.split()
        if f[0] == "inlinelog" or num.get(" ".join(f)) is None or num[" ".join(f)] in have or f[1] in ours:
            continue
        try:
            ours[f[1]] = list(calls(f[1]) if calls else listing_calls(asm, f[1]) if asm else [])
        except KeyError:
            ours[f[1]] = []
    got = _rs_log_report("inline", idirs, log, dead, sites=inline_sites(log), calls=ours)
    return got


def _rs_report_rows(op, dirs, base, ev, echo, **kw):
    """report.rs's rows for the directives `dirs` (indices base + k)."""
    text = json.dumps(dict(kw, op=op, dirs=[list(d) for d in dirs], echo=[echo.get(base + k) for k in range(len(dirs))],
                           evs=[ev.get(base + k, []) for k in range(len(dirs))]))
    return rs_call("report", text)


def _rows_out(rows, base, dead, counts):
    for k, r in enumerate(rows):
        for ln in r["lines"]:
            print(ln)
        counts[r["count"]] += 1
        if r["dead"]:
            dead.add(base + k)


def report_colours(kdirs, base, ev, echo, fname, dead=None):
    rows = _rs_report_rows("colours", kdirs, base, ev, echo, fname=fname)
    dead, counts = set() if dead is None else dead, collections.Counter()
    _rows_out(rows, base, dead, counts)
    return counts


def report_slots(sdirs, base, ev, echo, s0, fname, dead=None):
    rows = _rs_report_rows("slots", sdirs, base, ev, echo, fname=fname, s0="x64" if s0 == "x64" else "none" if s0 is None else "snap")
    dead, counts = set() if dead is None else dead, collections.Counter()
    _rows_out(rows, base, dead, counts)
    return counts


def _rec64(rec):
    """The part of an NColor record report.rs reads."""
    if rec is None:
        return None
    return {"cands": [{"name": c["name"], "regions": [{k: r.get(k) for k in ("reg", "first", "last")} for r in c.get("regions", [])],
                       "final": c.get("final") or []} for c in rec.get("cands", [])], "given": list(rec.get("given", []))}


def report_regs64(dirs, ev, echo, fname, rec0, rec1, dead, base, counts):
    rows = _rs_report_rows("regs64", dirs, base, ev, echo, fname=fname, rec0=_rec64(rec0), rec1=_rec64(rec1))
    _rows_out(rows, base, dead, counts)


# The `# c2force` lines of a trace log are read in one pass by the Rust engine (tools/c2rs/crates/c2force/src/log.rs:
# `c2scope c2force log`), once per log: every *_log table below comes from that answer.
_RS_LOGS = collections.OrderedDict()        # {(len, hash) of a log: the tables}: the last few logs
_RS_LOCK = threading.Lock()


def _table(rows, fix=None):
    ev = collections.defaultdict(list)
    for k, es in rows:
        if fix:
            for e in es:
                fix(e)
        ev[k] = es
    return ev


def rs_log(log):
    """The tables of `c2scope c2force log` for a log's text. A log without a `# c2force`
    line has none: the empty tables, without a run."""
    key = (len(log), hash(log))
    with _RS_LOCK:
        got = _RS_LOGS.get(key)
        if got is not None:
            _RS_LOGS.move_to_end(key)
            return got
    if "# c2force " in log:
        d = json.loads(rs_text("log", log))
    else:
        d = {}

    def slot_fix(e):
        e["slot"] = tuple(e["slot"]) if e["slot"] is not None else None

    def cand_fix(e):
        e["temp"] = tuple(e["temp"])
    cand = collections.defaultdict(list)
    for fn, cs in d.get("destcand", []):
        for c in cs:
            cand_fix(c)
        cand[fn] = cs
    picks = collections.defaultdict(list)
    for fn, r_, lex in d.get("picks", []):
        picks[(fn, r_)] = lex
    got = {"force": (_table(d.get("force", [])), dict((k, v) for k, v in d.get("echo", []))),
           "slot": _table(d.get("slot", []), slot_fix), "colour": _table(d.get("colour", [])),
           "order": (_table(d.get("order", [])), picks), "dest": (_table(d.get("dest", [])), cand),
           "swap": _table(d.get("swap", [])), "spill": _table(d.get("spill", [])), "fpreg": _table(d.get("fpreg", [])),
           "prio": _table(d.get("prio", [])), "riscify": _table(d.get("riscify", [])),
           "scratch": _table(d.get("scratch", [])),
           "force64": (_table(d.get("force64", [])), dict((k, v) for k, v in d.get("echo", []))),
           "flowsites": d.get("flowsites", []), "inlinesites": d.get("inlinesites", []),
           "report": {k: d.get(k, 0 if k == "nbad" else []) for k in ("flowdirs", "flowev", "frameev", "inlinedirs", "inlineev",
                                                                       "nbad")}}
    with _RS_LOCK:
        _RS_LOGS[key] = got
        while len(_RS_LOGS) > 6:
            _RS_LOGS.popitem(last=False)
    return got


def _log_table(name):
    def f(log):
        t = rs_log(log)[name]   # a caller may add to a table (a defaultdict): each gets its own
        return tuple(_copy_table(x) for x in t) if isinstance(t, tuple) else _copy_table(t)
    f.__name__ = name + "_log"
    return f


def _copy_table(t):
    c = collections.defaultdict(list) if isinstance(t, collections.defaultdict) else {}
    for k, v in t.items():
        c[k] = list(v) if isinstance(v, list) else v
    return c


def inline_sites(log, fname=None):
    got = rs_log(log)
    out = [dict(x) for x in got["inlinesites"] if not fname or x["func"] in (fname, "_" + fname)]
    out.sort(key=lambda x: (x["func"], x["seq"]))
    return out


# {directive index: [event]} from the slot `# c2force` lines.
slot_log = _log_table('slot')
colour_log = _log_table('colour')


def hookchk_more(build):
    """The same offline check for the slot and schedule decision points (T32 M2, M4) a build's table has: >= 5 bytes
    of whole instructions at each `at`, no rel8 / rel32 branch or call anywhere in .text into the displaced bytes,
    and each point's own shape: slot, the function's exit (`ret 8` within 8 instructions); colour (13.10), the
    reset of the overlay list that starts the offset loop, after the colour sort; sched_pick, the
    ready-list unlink (`cmp [readyhead], edi` within 4); sched_region, SchSchedGraph's entry. -> problems."""
    import capstone, pefile
    old = os.environ.get("C2_BUILD")
    os.environ["C2_BUILD"] = build
    try:
        if c2trace.c2build.get("arch") == "x64":       # 17.00: the slot point (StackPacking after CSE), the colour point
            sp = c2trace.force_point("slot") or {}
            q = None
            pts = {"slot64": c2trace.force_point("slot"),
                   "colour64": sp.get("colour") and {"at": sp["colour"], "tovl": sp["tovl"]}}
            _im = None
        else:
            q = c2trace.force_point("sched") or {}
            sp = c2trace.force_point("slot") or {}
            from image import Image as _Image
            _im = None
            pts = {"slot": c2trace.force_point("slot"), "scratch": c2trace.force_point("scratch"),
                   "slot2": sp.get("at2") and {"at": sp["at2"], "ret": sp.get("ret", "4")},
                   "sched_pick": q.get("pick") and {"at": q["pick"], "pickloc": q.get("pickloc", "edi")},
                   "sched_region": q.get("region") and {"at": q["region"]},
                   "colour": sp.get("colour") and {"at": sp["colour"], "overlays": sp["overlays"]},
                   "elem": sp.get("elem") and dict(sp["elem"], colours=sp["colours"], ncolours=sp["ncolours"]),
                   "swap": c2trace.force_point("swap"), "fpreg": c2trace.force_point("fpreg"),
                   "spill": c2trace.force_point("spill")}
            gp = c2trace.force_point("riscify")         # 13.10: Riscify's GetReg (entry and return)
            if gp:
                _im = _im or _Image("c2")
                row = _im.func(int(gp["getreg"], 16))
                pts["riscify"] = dict(gp, at=gp["getreg"], sym=row["symbol"] if row else None,
                                      size=row["size"] if row else 0)
            # cross-block placement ("Flow"): every point; a function entry is checked against the index's name
            for nm, v in (c2trace.force_point("flow") or {}).items():
                fn = FLOW_ENTRY.get(nm)
                if fn:
                    _im = _im or _Image("c2")
                    row = _im.func(int(v[0], 16))
                    v = v + [row["symbol"] if row else None, fn]
                pts["flow_" + nm] = {"at": v[0], "flow": v}
            fr = c2trace.force_point("frame")          # 14.00 / 15.00: points 3 to 7 ("Frame alignment") and `on` /
            if isinstance(fr, dict):                    # `off`'s 8 to 10: displaced bytes here, shapes in frame_shape
                for k, (at, rg) in enumerate(fr["points"]):
                    pts["frame_%d" % (k + 3)] = {"at": at}
                oo = fr.get("onoff")
                if oo:
                    pts.update({"frame_8": {"at": oo["entry"]}, "frame_9": {"at": oo["join"][0]},
                                "frame_10": {"at": oo["undo"][0]}})
            xp = pts["fpreg"]
            if xp and xp.get("cls"):                  # 14.00 / 15.00: Color's class 1 at the spill point: the function
                _im = _im or _Image("c2")             # that holds it (SpillObvious) and its entry, for the class check
                row = _im.func("@SpillObvious@16")
                inside = row and row["va"] <= int(xp["at"], 16) < row["va"] + row["size"]
                pts["fpreg"] = dict(xp, fn=inside and (row["va"], row["symbol"]))
        # inline decisions ("Inline"): four function entries, each the index's function of that name (both arches),
        # and on 17.00 the probe after SICT's depth tests (nodeat), inside SICT
        from image import Image as _Image
        ipt = c2trace.force_point("inline")
        for nm, want in (INLINE_ENTRY.items() if ipt else ()):
            if not ipt.get(nm):
                continue
            _im = _im or _Image("c2")
            row = _im.func(int(ipt[nm], 16)) if nm != "nodeat" else c2trace.containing(_im, int(ipt[nm], 16))
            pts["inline_" + nm] = {"at": ipt[nm], "inline": ipt, "sym": row["symbol"] if row else None,
                                   "want": want}
        path = c2trace.c2build.orig_c2() if c2trace.c2build.table() else os.path.join(c2trace.ROOT, "Bin", "c2.dll")
    finally:
        if old is None:
            os.environ.pop("C2_BUILD", None)
        else:
            os.environ["C2_BUILD"] = old
    pe = pefile.PE(path, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    img = pe.get_memory_mapped_image()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    rs = rs_call("hookmore", {"path": path, "pts": list(pts.items()), "flow_entry": FLOW_ENTRY, "q": q})
    probs, spans = rs["probs"], [tuple(x) for x in rs["spans"]]
    hits = rs_call("branchscan", {"path": path, "spans": [[at, n] for _k, at, n in spans]})
    for k, va in hits:
        kind, at, n = spans[k]
        if _insn_start(build, md, img, base, va):
            probs.append("%s: %x may branch into the displaced bytes %x..%x" % (kind, va, at, at + n))
    return probs


# cl 17.00 x86's frame layout, as c2trace.dll's `dal` defaults have it (FUNC: stack alignment, run-time-aligned byte,
# the hint word; SYM: the call-graph node; node: flags, padded bit, relies bit)
FRAME17 = dict(align=0x4c, rt=0x56, hintw=0xc0, node=0x5c, nflags=0x104, padded=0x400000, relies=0x200000)


def frame_shape(build, fr=None):
    """hookchk of every frame point (docs/c2/c2force.md "Frame alignment") of BUILD's table (or FR, a table to check
    instead): each point must be the instruction the hook expects, in the function it expects (when the index covers
    it), with the registers and field offsets the DLL reads there. 14.00 / 15.00 (a dict): points 3 to 7, and
    `on` / `off`'s 8 to 10; 17.00 x86 (a list): points 1 to 6. -> problems."""
    from image import Image as _Image
    old = os.environ.get("C2_BUILD")
    os.environ["C2_BUILD"] = build
    try:
        fr = c2trace.force_point("frame") if fr is None else fr
        if not fr or c2trace.c2build.get("arch") == "x64":
            return []
        im = _Image("c2")
        rows = bool(im.rows)
        path = c2trace.c2build.orig_c2() if c2trace.c2build.table() else os.path.join(c2trace.ROOT, "Bin", "c2.dll")
    finally:
        if old is None:
            os.environ.pop("C2_BUILD", None)
        else:
            os.environ["C2_BUILD"] = old
    hx = lambda x: int(x, 16) if isinstance(x, str) else x      # noqa: E731
    if isinstance(fr, dict):
        oo = fr.get("onoff") or {}
        vas = [hx(a_) for a_, _r in fr["points"]] + [hx(fr["fix"])] + \
            ([hx(oo["join"][0]), hx(oo["entry"]), hx(oo["undo"][0])] if oo else [])
    else:
        vas = [hx(x) for x in fr]
    at = {}
    for va in vas:
        r = c2trace.containing(im, va) if rows else None
        at[str(va)] = dict(va=r["va"], symbol=r["symbol"], flags=r.get("flags")) if r else None
    return rs_call("frameshape", dict(path=path, fr=fr, rows=rows, at=at, f17=FRAME17))


def shrink_shape(build, sw=None):
    """hookchk of the shrinkwrap points (docs/c2/c2force.md "Shrink-wrapping") of BUILD's table (or SW, a table to check
    instead): 1 is MdmGenProlog's entry (FUNC in ecx); 2 the instruction after its call of MdmCanShrinkWrap (FUNC in
    ebx, the answer in eax, the call's `mov ecx, ebx` before it); 3 the instruction after MscShrinkWrap's call of
    MscSWSaveRestoreLoc (FUNC in esi, the two list arrays' addresses passed to it from ebp+save and ebp+restore, the
    register loop's `xor edi, edi; ... inc edi` after it); MdmCanShrinkWrap reads the TLS and global words and the FUNC
    fields the DLL's own copy of its tests reads (c2trace.py swwhy), in that order. -> problems."""
    from image import Image as _Image
    old = os.environ.get("C2_BUILD")
    os.environ["C2_BUILD"] = build
    try:
        sw = c2trace.force_point("shrinkwrap") if sw is None else sw
        if not sw:
            return []
        im = _Image("c2")
        rows = bool(im.rows)
        path = c2trace.c2build.orig_c2()
    finally:
        if old is None:
            os.environ.pop("C2_BUILD", None)
        else:
            os.environ["C2_BUILD"] = old
    h = lambda x: int(x, 16)        # noqa: E731
    at = {}
    for k in ("prolog", "gate", "can", "locs"):
        r = c2trace.containing(im, h(sw[k])) if rows else None
        at[k] = dict(va=r["va"], symbol=r["symbol"], flags=r.get("flags")) if r else None
    return rs_call("shrinkshape", dict(
        path=path, at=at, tls=[h(x) for x in sw["tls"]], glob=[h(x) for x in sw["glob"]],
        lists=[h(x) for x in sw["lists"]], **{k: h(sw[k]) for k in ("prolog", "gate", "locs", "can", "wrap")}))


INLINE_ENTRY = {"top": "Inline@", "sict": "ShouldInlineCallTuple", "icgd": "InlCallGraphDecision",
                "cc": "ConsiderCandidate", "nodeat": "ShouldInlineCallTuple"}


FLOW_ENTRY = {"tail": "FgDoCommonTailMerge", "move": "FgCanMoveCode", "jcchead": "FgTryHeadMerge",
              "dohead": "FgDoCommonHeadMerge", "ftail": "FgTryTailMerge", "cross": "FgCrossJumpRemove",
              "cv": "GoptFindCopyValue", "cantcse": "GoptCantCse"}


def _insn_start(build, md, img, base, va):
    """False when a linear sweep of the c2 function holding va (the build's index) shows va inside an instruction:
    a byte pattern that only looks like a branch. True when it is an instruction start or the function is unknown."""
    old = os.environ.get("C2_BUILD")
    os.environ["C2_BUILD"] = build
    try:
        fn = c2trace.containing(c2trace.Image("c2"), va)
    except Exception:
        fn = None
    finally:
        if old is None:
            os.environ.pop("C2_BUILD", None)
        else:
            os.environ["C2_BUILD"] = old
    if not fn or fn.get("flags") == "address":
        return _explored_start(build, va)
    starts = {i.address for i in md.disasm(img[fn["va"] - base:fn["va"] - base + fn["size"]], fn["va"])}
    return va in starts


_EXPLORED = {}
def _explored_start(build, va):
    """A build with no function index (13.00.9466: no PDB): False when c2port's flow-followed disassembly of its
    c2.dll (every export and table function as an entry) has an instruction that covers va without starting there;
    True otherwise (an instruction start, or code it never reached)."""
    if build not in _EXPLORED:
        cov = None
        try:
            import c2build, c2port
            b = c2build.ALIASES.get(build, build)
            t = c2build._table_of(b)
            dll = c2build.tcpath(c2build.toolchain(build=b), "VC", "Bin", "c2.dll") if t else None
            if dll and os.path.isfile(dll):
                I = c2port.Img(dll)
                I.exports = list(set(I.exports) | {int(v[0], 16) for v in t.get("functions", {}).values()})
                I.explore()
                cov = {}
                for r, (size, *_x) in I.ins.items():
                    for k in range(1, size):
                        cov[I.base + r + k] = True
        except Exception:
            cov = None
        _EXPLORED[build] = cov
    cov = _EXPLORED[build]
    return not (cov and cov.get(va))


def slot_moves(asm0, asm1, fname):
    """Listing names whose `name$ = N` differs between the unforced and the forced listing."""
    import c2slots
    try:
        a, b = c2slots.listing_slots(asm0, fname), c2slots.listing_slots(asm1, fname)
    except KeyError:
        return []
    return ["%s %s->%s" % (n, a[n]["off"], b[n]["off"]) for n in sorted(a) if n in b and a[n]["off"] != b[n]["off"]]


def c2_here(build):
    """Is build's pristine c2.dll on this machine?"""
    old = os.environ.get("C2_BUILD")
    os.environ["C2_BUILD"] = build
    try:
        return os.path.isfile(c2trace.c2build.orig_c2() if c2trace.c2build.table() else
                              os.path.join(c2trace.ROOT, "Bin", "c2.dll"))
    finally:
        os.environ.pop("C2_BUILD") if old is None else os.environ.update(C2_BUILD=old)


def hookchk(build):
    """Offline check of a build's register decision point in its pristine c2.dll: the hooked instructions decode and
    are >= 5 bytes, the instruction after the hook writes gr.color (`mov [gr+0x10], r`) from the pick within 12
    instructions, and no rel8 / rel32 jmp, jcc or call anywhere in the image lands inside the displaced bytes (a
    byte scan: it over-reports, never under-reports). -> list of problems (empty = ok)."""
    old = os.environ.get("C2_BUILD")
    os.environ["C2_BUILD"] = build
    try:
        fp = c2trace.force_point("reg") if c2trace.c2build.table() else c2trace.FORCE14
        fp = fp.get("reg", fp) if "at" not in fp else fp
        path = c2trace.c2build.orig_c2() if c2trace.c2build.table() else os.path.join(c2trace.ROOT, "Bin", "c2.dll")
    finally:
        if old is None:
            os.environ.pop("C2_BUILD", None)
        else:
            os.environ["C2_BUILD"] = old
    if not fp:
        return ["no force point"]
    if fp.get("kind") == "ncol":            # x64 NColor (17.00, T32 M3)
        return hookchk64(fp, path)
    return rs_call("hookchk", {"path": path, "at": int(fp["at"], 16)})


# ---------------------------------------------------------------------------------- x64: cl 17.00 NColor (T32 M3)
# docs/c2/c2force.md "x64". The decision point is NColor's: NColProcessCandidateRegion just after
# NColDeterminePhysregAvail returned. VAR is the c2ncol row name (i$1, t327, s9; a name without $N also matches its
# $N lifetimes), `VAR#k` its k-th region; REG rax..r15 / xmm0..xmm15 (the DLL takes the register of the same width or
# view as c2's pick: rbx for a dword candidate is ebx). The original is the image's bytes (--image EXE --va VA, the
# x64check compare) or a listing (--asm-vs FILE: rows `+0x0000  mnem ops`).

USAGE64 = """c2force.py --c2 17.00 SRC --func F [--force reg:VAR=REG ...] [--directives FILE]
                  [--force inline:[CALLER,]CALLEE[#k]=yes|no ...] [--force inlinelog:[CALLER]]
                  [--image EXE --va VA [--size N] | --asm-vs ORIG.txt] [--max-compiles N] [--run DRIVER.c[pp]]
                  [--write-directives FILE] [--keep DIR] [--pairs N] [--json FILE] [-- <cl args>]
  inline lines (`inline FUNC PATH yes|no`, docs/c2/c2force.md "Inline decisions") reach every compile of the run;
  with an original and nothing given they are derived first, then the registers, slots and colours on them

--pairs N  deriving (--asm-vs / --image): after the register, slot and colour searches' greedy steps, the top N moves
           no step kept are tried in pairs on top of the kept ones (default 6; 0 = off; within --max-compiles, 16 a
           search), and a move refused `interferes` with the move of the candidate holding its register to the one
           it kept (a swap): two moves that only help together. --json `pairs`: {n, tried, kept, stages}"""
GPR64 = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi") + tuple("r%d" % k for k in range(8, 16))
XMM64 = tuple("xmm%d" % k for k in range(16))
CS64 = {"rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"} | {"xmm%d" % k for k in range(6, 16)}
K32 = os.path.join(c2trace.ROOT, "work", "c2force64", "lib")


def master64(name):
    """A c2 or capstone register name -> its 64-bit GPR or xmm<n> (r8d -> r8, fxmm3l -> xmm3), else None."""
    import x64metrics
    if not name or name == "-":
        return None
    if name in x64metrics.FULL:
        return x64metrics.FULL[name]
    m = re.fullmatch(r"[fdi]?[xy]mm(\d+)[lsh]?", name)
    return "xmm%s" % m.group(1) if m else None


def parse_force64(text):
    m = re.fullmatch(r"reg:([^=\s]+)=(\w+)", text)
    reg = m and (m.group(2) if m.group(2) in GPR64 + XMM64 else master64(m.group(2)))   # esi, r12d: as c2 logs them
    if reg not in GPR64 + XMM64:
        sys.exit("c2force: --force %r: want reg:VAR=REG (REG rax..r15, a narrower name of one, or xmm0..xmm15)" % text)
    return m.group(1), reg


# {directive index: [event]} from the x64 `# c2force` lines, and the directive echo.
force_log64 = _log_table('force64')


def write_force64(path, directives, slots=(), colours=(), more=()):
    """The C2FORCE file: reg lines, then slot lines, then colour lines (the DLL numbers them in that order), then
    `more` (whole lines: the inline derive's trials, `inlinelog`)."""
    with open(path, "w") as f:
        f.write("# c2force directives (docs/c2/c2force.md, x64): reg FUNC VAR REG / slot FUNC VAR OFF|pI / corder FUNC "
                "A < B / cwidth FUNC VAR N\n")
        f.writelines("reg %s %s %s\n" % d for d in directives)
        f.writelines("slot %s %s %s\n" % d for d in slots)
        f.writelines(x + "\n" for x in colour_lines(colours))
        f.writelines(x + "\n" for x in more)


def compile64(src, cl, keep, directives=None, slots=(), colours=(), more=()):
    """A traced compile with c2ncol's hooks (every function's NColor run); with directives (reg), slots or colours
    (kdirs: (FUNC, corder|cwidth, rest)) or `more` (whole lines), forced; the run's inline lines (C2FORCE_MORE) reach
    every compile. The directive file goes to run_trace, not through the environment: the inline derive compiles from
    threads (pmap). -> (log, obj path)."""
    import c2ncol
    os.makedirs(keep, exist_ok=True)
    path = False
    if directives is not None or slots or colours or more:
        path = os.path.join(keep, "c2force.txt")
        write_force64(path, directives or [], slots, colours, more)
    # c2ncol's kinds: CAND..REWRITE, STATE (small: only its place in the list matters), FN (the function's name)
    hk = list(c2ncol.hooks()) + [c2trace.c2build.hooks("ncol_state", None) % dict(nblk=1, ntup=1, ninfo=1),
                                 c2trace.c2build.hooks("ncol_fn", None)]
    _, _, rc, out, log = c2trace.run_trace(src, hk, cl, keep=keep, quiet=True, force=path)
    if rc:
        if path:
            os.environ["C2FORCE"] = path            # (compile_failed names the directive file from it)
        compile_failed(out, rc, keep)
    slim_dir(keep)
    stem = os.path.splitext(os.path.basename(src))[0]
    return log, os.path.join(keep, stem + ".obj")


def ncol_rec(log, func):
    """The NColor record (c2ncol.parse_all) of the function named func: exact, ?func@.., or the one containing it."""
    import c2ncol
    fns = [f for f in c2ncol.parse_all(log) if f["cands"] and f.get("func")]
    for test in (lambda n: n == func, lambda n: n.startswith("?%s@" % func), lambda n: func in n):
        hit = [f for f in fns if test(f["func"])]
        if hit and len({f["func"] for f in hit}) == 1:
            return hit[-1]
        if hit:
            sys.exit("c2force: --func %r matches %s: give the decorated name" % (func, ", ".join(sorted({f["func"] for f in hit}))))
    return None


def obj_func64(obj, fname):
    """(Coff, symbol, listing rows, extent) of fname in an AMD64 object, or None."""
    import x64check
    coff = x64check.Coff(obj)
    fns = [s for s in coff.functions() if s["name"] == fname]
    if not fns:
        return None
    s = fns[0]
    sec = coff.sections[s["section"]]["data"]
    nxt = [x["value"] for x in coff.functions() if x["section"] == s["section"] and x["value"] > s["value"]]
    end = min(nxt) if nxt else len(sec)
    return coff, s, [(o, k.strip()) for o, k in x64check.listing(sec[s["value"]:end], 0)], end - s["value"]


def orig_rows64(path):
    """Rows (offset, key) of an original listing file (`+0x0000  mov  qword ptr [rsp + 8], rbx` per line, or the
    orig.s form `VA mnemonic operands`), in x64check.listing's spelling: [rip ...] -> [rip], a direct call -> call <target>.
    (Rust: tools/c2rs/crates/c2force/src/lib.rs.)"""
    text = open(path, errors="replace").read()
    return [tuple(x) for x in rs_call("origrows64", {"text": text})]


def unwind64(coff, sym, extent):
    """The non-volatile registers the function's unwind data saves (every .pdata fragment that starts inside it:
    UWOP_PUSH_NONVOL, SAVE_NONVOL(_FAR), SAVE_XMM128(_FAR)), the frame register (SET_FPREG) and the fragment count.
    (Rust: tools/c2rs/crates/c2force/src/lib.rs.)"""
    got = _rs_unwind64(coff, sym, extent)
    return (set(got["saved"]), got["frame"], got["frags"])


def cs_used64(rows):
    """Callee-saved registers the listing names (any width)."""
    import x64metrics
    out = set()
    for _, k in rows:
        for r in x64metrics.REGS.findall(k):
            m = master64(r)
            if m in CS64:
                out.add(m)
    return out


def highbyte64(asm, fname):
    """Instructions of fname in c2's own listing (/FAsc) that name ah/bh/ch/dh together with a register that needs a
    REX prefix (spl bpl sil dil, r8..r15 in any width): x64 cannot encode them. NColor never allocates the high-byte
    registers (no order list or initial set has them), so only a fixed ah (lahf / sahf, an 8-bit div) could meet a
    forced REX byte register; the listing shows c2's intent, which a decode of the bytes would not."""
    if not os.path.exists(asm):
        return []
    bad, on = [], False
    for ln in open(asm, errors="replace"):
        if re.match(r"^%s\s+PROC\b" % re.escape(fname), ln):
            on = True
        elif on and re.match(r"^%s\s+ENDP\b" % re.escape(fname), ln):
            break
        elif on and "\t" in ln and not ln.lstrip().startswith(";"):
            ins = ln.split(";")[0]
            if re.search(r"\b[abcd]h\b", ins) and re.search(r"\b(?:spl|bpl|sil|dil|r(?:8|9|1[0-5])[dwb]?)\b", ins):
                bad.append(ins.strip())
    return bad


def score64(rows, orig, coff=None, sym=None, image=None, va=None, size=None):
    """x64metrics against the original listing; with the image, also x64check's byte compare (errors)."""
    import x64metrics, x64check
    m = x64metrics.metrics(orig, rows)
    if image is not None:
        m["errors"] = x64check.compare(coff, image, sym, va, size)
    return m


def _rs64(op, **kw):
    """report.rs's answer for one x64 helper op."""
    return rs_call("report", dict(kw, op=op))


def derive64(rec, pairs, fname, have=None):
    """Directives from x64metrics' regpairs {our register: the original's}: every candidate region whose register's
    master maps to another register. have: {(VAR, k): REG} directives so far (kept unless re-derived).
    (Rust: tools/c2rs/crates/c2force/src/report.rs.)"""
    got = _rs64("derive64", rec={"cands": [{"name": c["name"], "regions": [{"reg": r["reg"]} for r in c["regions"]]}
                                           for c in rec["cands"]]},
                pairs={k: v for k, v in pairs.items() if type(k) is str and type(v) is str})
    out = dict(have or {})
    for nm, k, w in got:
        out[(nm, k)] = w
    return out


def search64(src, cl, keep, fname, rec0, m0, score, max_compiles=30, say=print):
    """Directives from the original, by trial (a forced choice moves other candidates, and a register pair of
    x64metrics' map is shared by every candidate that had the register, of which often only one differs). Each step
    takes the moves derive64 reads off the current compile's map (every candidate region whose register maps to
    another), tries them all at once and then each one alone on top of the directives kept so far, and keeps the
    trial closest to the original (edits, then mapcost, then the byte compare); it stops at the original, when no
    trial is closer, or after max_compiles compiles. -> ({(VAR, k): REG}, metrics, compiles)."""
    cache, n = {}, [0]

    def trial(d):
        t = tuple(sorted(d.items()))
        if t not in cache:
            if n[0] >= max_compiles:
                return None
            n[0] += 1
            log, obj = compile64(src, cl, os.path.join(keep, "try%d" % n[0]), dirs_of(fname, d))
            rec, f = ncol_rec(log, fname), obj_func64(obj, fname)
            cache[t] = (score(f), rec, log) if f and rec else (None, None, log)
        return cache[t]
    trial.cache = cache

    def k(m):
        return (m["edits"], m["mapcost"], len(m.get("errors") or []))
    cur, cm, crec = {}, m0, rec0
    seen = {}                                       # every move a step proposed: (key, REG) -> its step's order
    for _round in range(3):                         # the greedy steps, then the pair trials, then the steps again
        while cm["edits"] or cm.get("errors"):
            moves = {kk: v for kk, v in derive64(crec, cm["regpairs"], fname).items() if cur.get(kk) != v}
            if not moves:
                break
            for u in sorted(moves.items()):
                seen.setdefault(u, len(seen))
            best = None
            for d in [{**cur, **moves}] + [{**cur, kk: v} for kk, v in sorted(moves.items())]:
                r = trial(d)
                if r is None:
                    break
                m, rec, _log = r
                if m is not None and (best is None or k(m) < k(best[1])):
                    best = (d, m, rec)
                if m is not None and not m["edits"] and not m.get("errors"):
                    break
            if best is None or k(best[1]) >= k(cm):
                break
            cur, cm, crec = best
            say("# search: %s" % " ".join("%s=%s" % (v, r) for _, v, r in dirs_of(fname, cur)))
            say(cm)
        if not (cm["edits"] or cm.get("errors")) or PAIRS[0] <= 0 or n[0] >= max_compiles:
            break
        kept, cm2, rec2 = pairs64(cur, cm, crec, seen, trial, k, fname, say)
        if not kept:
            break
        cur = {**cur, **dict(kept)}
        cm, crec = cm2, rec2 or crec
        say("# search (with the pair): %s" % " ".join("%s=%s" % (v, r) for _, v, r in dirs_of(fname, cur)))
        say(cm)
    return cur, cm, n[0]


def pairs64(cur, cm, crec, seen, trial, k, fname, say=print):
    """search64's pair trials: the moves its steps proposed that are not kept (the last step's first, each ranked by
    its trial alone on top of cur when one was compiled), in pairs on top of cur, and a move refused `interferes`
    with the move of the candidate that holds its register (holder64) to the register the refused one kept: two
    moves that only help together (the all-at-once trial spoiled by a move a shared register pair names, each alone
    refused or worse). -> ([(key, REG)] kept, metrics, ncol record of the kept set)."""
    last = {kk: v for kk, v in derive64(crec, cm["regpairs"], fname).items() if cur.get(kk) != v}
    pool = [u for u in seen if cur.get(u[0]) != u[1]]
    alone = {u: trial.cache.get(tuple(sorted({**cur, u[0]: u[1]}.items()))) for u in pool}
    rank = sorted(pool, key=lambda u: (u not in last.items(), alone[u] is None or alone[u][0] is None,
                                       k(alone[u][0]) if alone[u] and alone[u][0] else (), seen[u]))
    nm = lambda kk: kk[0] + ("#%d" % kk[1] if kk[1] else "")      # noqa: E731
    partners = []
    for u in rank:
        r = alone[u]
        if not r or r[1] is None:
            continue
        ix = [x[1] for x in dirs_of(fname, {**cur, u[0]: u[1]})].index(nm(u[0]))
        for e in force_log64(r[2])[0].get(ix, []):
            hm = re.match(r"(\S+) holds (\S+) over ([0-9a-f]+)\.\.([0-9a-f]+)", holder64(r[1], e)) \
                if e["what"] == "refused" and (e["why"] or "").startswith("interferes") else None
            c = next((c for c in r[1]["cands"] if c["name"] == hm.group(1)), None) if hm else None
            if c is None:
                continue
            j = next((j for j, g in enumerate(c["regions"]) if g["reg"] == hm.group(2) and
                      "%x" % g["first"] == hm.group(3)), 0)
            hk = (c["name"], j + 1 if len(c["regions"]) > 1 else 0)
            mv = (hk, master64(e["had"]))
            if mv[1] and hk not in cur and hk != u[0] and (u, mv) not in partners:
                partners.append((u, mv))
    got = {}

    def ptrial(units):
        d = {**cur, **dict(units)}
        r = trial(d)
        if r is None:
            return None
        m, rec, log = r
        got[tuple(sorted(d.items()))] = rec
        names = [x[1] for x in dirs_of(fname, d)]
        ev, _ = force_log64(log)
        return m, lambda u: any(e["what"] in ("applied", "same") for e in ev.get(names.index(nm(u[0])), []))
    kept, best = pair_stage("x64 register search", rank, cm, ptrial, say=say, partners=partners, key=k,
                            text=lambda u: "%s=%s" % (nm(u[0]), u[1]), compat=lambda a_, b_: a_[0] != b_[0])
    return kept, best, got.get(tuple(sorted({**cur, **dict(kept)}.items())))


def dirs_of(fname, d):
    return [(fname, v + ("#%d" % k if k else ""), r) for (v, k), r in sorted(d.items())]


def holder64(rec, e):
    """For an `interferes` refusal: the candidate allocated before whose region holds the register over the range.
    (Rust: tools/c2rs/crates/c2force/src/report.rs.)"""
    if rec is None:
        return ""
    got = _rs64("holder64", rec={"cands": [{"name": c["name"], "regions": [
        {"reg": r["reg"], "first": r["first"], "last": r["last"]} for r in c["regions"]]} for c in rec["cands"]]},
        e={k: e[k] for k in ("var", "want", "first", "last")})
    return got


def run_check64(driver, objs, keep):
    """Link each object with DRIVER (stock cl 17.00 x64 and link; kernel32.lib made from wine's exports) and run it
    under wine; [(rc, output)]."""
    d = os.path.join(keep, "run")
    os.makedirs(d, exist_ok=True)
    if not os.path.exists(os.path.join(K32, "kernel32.lib")):
        import glob, pefile
        dll = (glob.glob("/Applications/Wine*.app/Contents/Resources/wine/lib/wine/x86_64-windows/kernel32.dll") +
               glob.glob("/usr/lib/wine/x86_64-windows/kernel32.dll") + glob.glob("/usr/lib*/wine/x86_64-windows/kernel32.dll"))
        if not dll:
            sys.exit("c2force: --run on x64 needs an x64 kernel32.lib (the SDK copy has none) and found no wine "
                     "x86_64-windows/kernel32.dll to make one from")
        os.makedirs(K32, exist_ok=True)
        pe = pefile.PE(dll[0])
        with open(os.path.join(K32, "kernel32.def"), "w") as f:
            f.write("LIBRARY kernel32.dll\nEXPORTS\n")
            f.writelines("  %s\n" % e.name.decode() for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name)
        rc, out = msvc.run("lib", ["/nologo", "/machine:x64", "/def:" + os.path.join(K32, "kernel32.def"),
                                   "/out:" + os.path.join(K32, "kernel32.lib")], capture=True)
        if rc:
            sys.exit("c2force: lib /def failed\n" + out[-1500:])
    dobj = os.path.join(d, "driver.obj")
    rc, out = msvc.run("cl", ["/nologo", "/c", "/O2", "/EHsc", "/Fo" + dobj, os.path.abspath(driver)], capture=True)
    if rc:
        sys.exit("c2force: driver compile failed\n" + out[-1500:])
    res = []
    for k, o in enumerate(objs):
        exe = os.path.join(d, "p%d.exe" % k)
        rc, out = msvc.run("link", ["/nologo", "/OUT:" + exe, "/LIBPATH:" + K32, "/NODEFAULTLIB:uuid.lib", dobj, o],
                           capture=True)
        if rc:
            sys.exit("c2force: link failed\n" + out[-1500:])
        e = msvc.env()
        msvc.ensure_wine(e)
        with tempfile.TemporaryFile() as f:
            p = subprocess.run(([] if msvc.NATIVE else ["wine"]) + [exe], env=e, stdin=subprocess.DEVNULL, stdout=f,
                               stderr=subprocess.STDOUT, timeout=120)
            f.seek(0)
            res.append((p.returncode, f.read().decode("latin-1").replace("\r\n", "\n")))
    return res


def hookchk64(fp, path):
    """The x64 decision point in the pristine c2.dll: `call NColDeterminePhysregAvail` right before it, >= 5 bytes of
    whole instructions there, no rel8 / rel32 branch into the displaced bytes, and the c2 functions the DLL calls
    begin as functions (push ebp; mov ebp, esp); for partial covers, that DPA hands BestCoverage its &benefit (PCR's
    [esp+0x20], the `nranges` loc) as &nRanges.
    (Rust: tools/c2rs/crates/c2force/src/lib.rs.)"""
    h = lambda k: int(fp[k], 16) if fp.get(k) else None      # noqa: E731
    return rs_call("hookchk64", dict(
        path=path, at=h("at"), dpa=h("dpa"), ffo=h("ffo"), covered=h("covered"), best=h("best"),
        nranges=fp.get("nranges"), func=[int(x, 16) for x in fp["func"]],
        names={k: fp.get(k) for k in ("dpa", "ffo", "covered", "best")}))


# ---------------------------------------------------------------------------------- x64 slots (17.00 StackPack)
# docs/c2/c2force.md "x64 slots". `slot FUNC VAR OFF`: OFF `pI` (parameter home I, the packer's 8 + 8I) or an integer
# (a packed local offset: the `offset` column of `c2trace.py slots`; the listing's `name$ = N` is that + A).

def parse_slot64(text):
    """slot:VAR=OFF -> (VAR, OFF as text: pI or a decimal integer)."""
    m = re.fullmatch(r"slot:([^=\s]+)=(p\d+|-?(?:0x[0-9a-fA-F]+|\d+))", text)
    if not m:
        sys.exit("c2force: --force %r: want slot:VAR=OFF (OFF pI for parameter home I, or a packed local offset)" % text)
    o = m.group(2)
    return m.group(1), o if o.startswith("p") else str(int(o, 0))


def _rs_unwind64(coff, sym, extent):
    """lib.rs's unwind64 for one function of an object file, or None (no engine, a Coff not read from a file)."""
    return rs_call("unwind64", {"path": coff.path, "section": sym["section"],
                                                        "value": sym["value"], "extent": extent})


def frame_sig64(f):
    """The function's frame as its object describes it: per .pdata fragment that starts inside it, (begin, end
    relative to the function, the UNWIND_INFO bytes: version / flags, prolog size, code count, frame register and
    every unwind code: pushes, saves with their offsets, the allocation), and the listing's `sub rsp, N`.
    (Rust: tools/c2rs/crates/c2force/src/lib.rs.)"""
    got = _rs_unwind64(f[0], f[1], f[3])
    subs = [k for _, k in f[2] if re.match(r"^sub rsp, ", k)]
    return [(a, b, bytes.fromhex(h)) for a, b, h in got["sig"]], subs[:1]


def frame_cmp64(want, got):
    """None when the frames are the same; ("size", text) when the allocation, the pushes, the frame register or the
    set of saved registers differ (a slot move must not change them); ("rehomed", text) when only where a save is
    stored moved (c2 puts a shrink-wrapped save into the lowest home the packing left free: slots.md 6.3).
    (Rust: tools/c2rs/crates/c2force/src/report.rs.)"""
    if want == got:
        return None
    r = _rs64("frame_cmp64", want=[[a, b, list(x)] for a, b, x in want[0]], got=[[a, b, list(x)] for a, b, x in got[0]],
              subs_differ=want[1] != got[1])
    return tuple(r)


def slots_snap64(src, fname, cl, keep, regdirs=(), colours=()):
    """slots_snap on the compile forced with regdirs (the registers derived first) and colours: its packing, model,
    listing."""
    old = os.environ.pop("C2FORCE", None)
    try:
        if regdirs or colours:
            os.makedirs(keep, exist_ok=True)
            path = os.path.join(keep, "c2force-regs.txt")
            write_force64(path, regdirs, (), colours)
            os.environ["C2FORCE"] = path
        return slots_snap(src, fname, cl, keep)
    finally:
        os.environ.pop("C2FORCE", None)
        if old is not None:
            os.environ["C2FORCE"] = old


def orig_ins64(orig_rows=None, image=None, va=None):
    """The original as c2slots' walk reads it: [(va, mnemonic, operands)]: the image's recursive descent, or an
    `--asm-vs` listing (`+0x0000  mnem ops`: offsets as addresses, jump targets `+0x4d` likewise)."""
    import c2slots
    if image:
        return c2slots.read_orig(image=image, va=va)
    out = []
    for off, k in orig_rows:
        mn, _, ops = k.partition(" ")
        out.append((int(off.lstrip("+"), 16), mn, ops[1:] if re.fullmatch(r"\+0x[0-9a-f]+", ops) else ops))
    return out


def derive_slots64(s, res, asm, ins):
    """[(listing name, OFF, note)] for the elements c2slots' alignment with the original puts elsewhere (another
    home, a home instead of a local colour, another packed offset); split votes are not derived."""
    import c2slots
    om, oi = c2slots.orig_map(s, asm, ins)
    region = oi.get("region", {})
    home = {m for k, C in enumerate(res["cols"]) if k < res["nfixed"] for m in C["members"]}
    out = []
    for i, (o, n, t) in sorted(om.items(), key=lambda kv: (kv[1][0], kv[0])):
        if s["elems"][i].get("param"):
            continue
        oh = region.get(i) == 1
        if oh == (i in home) and res["offs"].get(i) == o:
            continue
        nm = dllname64(s, i)        # the DLL's name: the stem `x$` (or @IDX), never the listing's block-local `x$1`
        if oh and (o < 8 or (o - 8) % 8):
            out.append((nm, None, "the original's %d is no home of ours (%d of %d votes)" % (o, n, t)))
        elif not oh and o < 0:
            out.append((nm, None, "the original's packed offset %d is below ours (%d of %d votes)" % (o, n, t)))
        else:
            out.append((nm, "p%d" % ((o - 8) // 8) if oh else str(o),
                        "%d of %d votes%s" % (n, t, "" if 2 * n > t else ": split, not derived")))
    return out, oi


def _grow64(n, trial, k0, done0, slots, capped=None, step=None):
    """The greedy loop of search_slots64 (slots) and search_colours64 over candidate indices: all the candidates not
    kept at once, then each alone, on top of the kept ones; trial([index]) -> None or (key, done); the closest is kept
    while it gets closer than k0 / the last kept. The slot search stops a round at a trial that is done or when the
    compiles are spent (capped()) and reports each kept step (step([index])). -> ([index], whether a step was kept).
    (Rust: tools/c2rs/crates/c2force/src/search.rs.)"""

    def call(q, arg):
        arg = json.loads(arg)
        if q == "trial":
            r = trial(arg)
            return json.dumps(None if r is None else {"k": list(r[0]), "done": bool(r[1])})
        if q == "capped":
            return json.dumps(bool(capped()))
        step(arg)
        return "null"
    r = json.loads(sys.modules["c2scope_py"].c2force_grow64(json.dumps({"n": n, "k0": None if k0 is None else list(k0), "done0": bool(done0),
                                                "slots": bool(slots)}), call))
    return r["cur"], r["moved"]


def search_slots64(src, cl, keep, fname, regdirs, m0, score, ins, max_compiles, say=print, colours=()):
    """Slot directives from the original on the compile forced with regdirs (the registers first): c2slots' map of
    the original, then by trial as search64 does (all the moves at once, then each alone on top of the kept ones,
    the closest kept while it gets closer). A trial whose frame (unwind data, `sub rsp`) is not the register-forced
    compile's is not counted. -> ([(FUNC, VAR, OFF)], metrics, compiles, notes)."""
    s, res, asm = slots_snap64(src, fname, cl, os.path.join(keep, "slots"), regdirs, colours)
    if s is None:
        return [], m0, 0, ["the packer coloured nothing (parameters only): no slot to move"]
    cand, oi = derive_slots64(s, res, asm, ins)
    notes = ["%s -> %s: %s" % (nm, o, note) for nm, o, note in cand if o is None or "not derived" in note]
    moves = [(fname, nm, o) for nm, o, note in cand if o is not None and "not derived" not in note]
    if not moves:
        return [], m0, 0, notes
    lr, orf = compile64(src, cl, os.path.join(keep, "sref"), regdirs)
    fr = obj_func64(orf, fname)
    ref = frame_sig64(fr) if fr else None
    n, cache, logs = [0], {}, {}

    def trial(sl):
        t = tuple(sl)
        if t not in cache:
            if n[0] >= max_compiles:
                return None
            n[0] += 1
            log, obj = compile64(src, cl, os.path.join(keep, "stry%d" % n[0]), regdirs, sl, colours)
            f = obj_func64(obj, fname)
            cache[t] = score(f) if f and (frame_cmp64(ref, frame_sig64(f)) or ("",))[0] != "size" else None
            logs[t] = log
        return cache[t]

    def k(m):
        return (m["edits"], m["mapcost"], len(m.get("errors") or []))
    def fin(m):
        return not m["edits"] and not m.get("errors")

    def tr(ix):
        r = trial([moves[i] for i in ix])
        return None if r is None else (k(r), fin(r))

    def step(ix):
        say("# slot search: %s" % " ".join("%s=%s" % (v, o) for _, v, o in (moves[i] for i in ix)))
        say(cache[tuple(moves[i] for i in ix)])
    ix, moved = _grow64(len(moves), tr, k(m0), fin(m0), True, lambda: n[0] >= max_compiles, step)
    cur = [moves[i] for i in ix]
    cm = cache[tuple(cur)] if moved else m0
    if (cm["edits"] or cm.get("errors")) and PAIRS[0] > 0:
        # the pair trials: the moves no step kept, closest alone first, in pairs on top of cur (a frame that is not
        # the register-forced compile's does not count)
        def k2(m):
            return k(m) if m else (1 << 30,)
        rest = sorted((x for x in moves if x not in cur), key=lambda x: k2(cache.get(tuple(cur + [x]))))

        def ptrial(units):
            if n[0] >= max_compiles and tuple(cur + list(units)) not in cache:
                return None
            sl = cur + list(units)
            m = trial(sl)
            ev = slot_log(logs.get(tuple(sl), ""))
            return m, lambda u: any(e["what"] in ("applied", "same") for e in ev.get(len(regdirs) + sl.index(u), []))
        kept, best_ = pair_stage("x64 slot search", rest, cm, ptrial, say=say, key=k2,
                                 text=lambda u: "%s=%s" % (u[1], u[2]), compat=lambda a_, b_: a_[1] != b_[1])
        if kept:
            cur, cm = cur + kept, best_
            say(cm)
    return cur, cm, n[0], notes


def dllname64(s, i):
    """The name the x64 DLL matches an element by: the listing's name with a block local's number cut (`x$1` -> the
    stem `x$`, as fsname names every auto), `@IDX` when another element has that stem."""
    import c2slots
    nm = c2slots.ename(s, i)
    m = re.fullmatch(r"(\w+\$)\d+", nm)
    if not m:
        return nm
    stem = lambda x: (re.fullmatch(r"(\w+\$)\d*", x) or re.fullmatch(r"(.*)", x)).group(1)
    return m.group(1) if sum(stem(c2slots.ename(s, j)) == m.group(1) for j in s["elems"]) == 1 else "@%d" % i


def search_colours64(src, cl, keep, fname, regdirs, sdirs, m0, score, ins, max_compiles, say=print):
    """Colour directives from the original, after the registers and the slots (docs/c2/c2force.md "x64 colours"):
    c2slots' map of the original on the register-forced compile, the local colours only (a home is region 1: its
    own space, never reordered), derive_colours (cwidth up to 16, corder by the original's bases); tried as the
    others are, all at once then each alone on top of the kept ones, with the slot lines found before and without
    them (a colour move changes what a packed offset names), and the slots derived again on the best colour-forced
    compile. A trial whose frame is not the register-only compile's does not count. -> (colour dirs, slot dirs,
    metrics, compiles, notes)."""
    import c2slots
    s, res, asm = slots_snap64(src, fname, cl, os.path.join(keep, "kslots"), regdirs)
    if s is None:
        return [], sdirs, m0, 0, ["the packer coloured nothing (parameters only): no colour to move"]
    om, oi = c2slots.orig_map(s, asm, ins)
    region = oi.get("region", {})
    om = {i: v for i, v in om.items() if region.get(i) != 1 and not s["elems"][i].get("param")}
    cand = [(f, k, r) for f, k, r, note in derive_colours(s, om, fname, (2, 4, 8, 16), dllname64, up=True) if k != "skip"]
    notes = ["%s %s" % (k, r) for _, k, r in cand]
    if not cand:
        return [], sdirs, m0, 0, ["no local colour of ours sits elsewhere in the original's order or alignment"]
    lr, orf = compile64(src, cl, os.path.join(keep, "kref"), regdirs)
    fr = obj_func64(orf, fname)
    ref = frame_sig64(fr) if fr else None
    n, cache, logs = [0], {}, {}

    def trial(kd, sl):
        t = (tuple(kd), tuple(sl))
        if t not in cache:
            if n[0] >= max_compiles:
                return None
            n[0] += 1
            log, obj = compile64(src, cl, os.path.join(keep, "ktry%d" % n[0]), regdirs, sl, kd)
            f = obj_func64(obj, fname)
            cache[t] = score(f) if f and (frame_cmp64(ref, frame_sig64(f)) or ("",))[0] != "size" else None
            logs[t] = log
        return cache[t]

    def k(m):
        return (m["edits"], m["mapcost"], len(m.get("errors") or []))
    best = (k(m0), [], list(sdirs), m0)
    for sl in ([list(sdirs), []] if sdirs else [[]]):
        def tr(ix, sl=sl):
            r = trial([cand[i] for i in ix], sl)
            return None if r is None else (k(r), not r["edits"] and not r.get("errors"))
        ix, moved = _grow64(len(cand), tr, None, False, False)
        cur = [cand[i] for i in ix]
        cm = cache[(tuple(cur), tuple(sl))] if moved else None
        if cm is not None and k(cm) < best[0]:
            best = (k(cm), cur, sl, cm)
    if (best[3]["edits"] or best[3].get("errors")) and PAIRS[0] > 0:
        # the pair trials: the colour lines not kept, closest alone first, in pairs on top of the best set (with its
        # slot lines); a corder and a cwidth of one colour, or two corders, are tried together as well
        cur, sl = best[1], best[2]

        def k2(m):
            return k(m) if m else (1 << 30,)
        rest = sorted((x for x in cand if x not in cur), key=lambda x: k2(cache.get((tuple(cur + [x]), tuple(sl)))))

        def ptrial(units):
            kd = cur + list(units)
            if n[0] >= max_compiles and (tuple(kd), tuple(sl)) not in cache:
                return None
            m = trial(kd, sl)
            ev = colour_log(logs.get((tuple(kd), tuple(sl)), ""))
            return m, lambda u: any(e["what"] in ("applied", "same") for e in ev.get(len(regdirs) + len(sl) + kd.index(u), []))
        kept, cm_ = pair_stage("x64 colour search", rest, best[3], ptrial, say=say, key=k2,
                               text=lambda u: "%s %s" % (u[1], u[2]))
        if kept:
            best = (k(cm_), cur + kept, sl, cm_)
    kd, sl, cm = best[1], best[2], best[3]
    if kd:
        say("# colour search: %s%s" % ("; ".join("%s %s" % (x[1], x[2]) for x in kd),
                                         " with slots %s" % " ".join("%s=%s" % (v, o) for _, v, o in sl) if sl else ""))
        say(cm)
    if kd and (cm["edits"] or cm.get("errors")) and n[0] < max_compiles:   # the slots again, on the colour-forced compile
        sl2, cm2, n2, notes2 = search_slots64(src, cl, os.path.join(keep, "kslot2"), fname, regdirs, cm, score, ins,
                                              max_compiles - n[0], say=say, colours=kd)
        n[0] += n2
        if sl2 and k(cm2) < k(cm):
            sl, cm = sl2, cm2
    return kd, sl, cm, n[0], notes


DERIVE64 = ("inline", "reg", "slot", "colour")     # the x64 derive's kinds, in the order it runs them


def main64(argv):
    import x64check
    ap = argparse.ArgumentParser(prog="c2force.py", usage=USAGE64)
    ap.add_argument("src")
    ap.add_argument("--func", required=True)
    ap.add_argument("--force", action="append", default=[])
    ap.add_argument("--directives")
    ap.add_argument("--image", help="the original PE32+ executable (with --va): x64check's byte compare")
    ap.add_argument("--va")
    ap.add_argument("--size", type=int)
    ap.add_argument("--asm-vs", help="the original's listing (rows `+0x0000  mnem ops`)")
    ap.add_argument("--max-compiles", type=int, default=30, help="deriving directives: at most N forced compiles "
                    "in the search (default 30)")
    ap.add_argument("--run", help="DRIVER.c / .cpp: link both objects with it, run under wine, compare the outputs")
    ap.add_argument("--write-directives", help="write the directives used (given or derived) to FILE, the C2FORCE "
                    "format: the file to check in beside the source and give to --directives")
    ap.add_argument("--keep")
    ap.add_argument("--slim", action="store_true", help="delete each trial compile's trace log (tens of MB) once "
                    "it is read; base/ and forced/ keep theirs, listings and objects stay (C2FORCE_SLIM=1 the same)")
    ap.add_argument("--json", metavar="FILE", help="the run's record (main writes it): verdict MATCH / STUCK / REVIEW "
                    "(or DONE without an original), edits, return_review, call_review, pairs")
    ap.add_argument("--pairs", type=int, default=6, metavar="N", help="deriving: after each search's greedy steps, "
                    "try the top N moves no step kept in pairs on top of the kept ones (default 6; 0 = off), and a "
                    "move refused `interferes` with the move of the candidate that holds its register; within "
                    "--max-compiles")
    ap.add_argument("--derive", metavar="KINDS", help="deriving: only these kinds, comma-separated, of %s (default: all, "
                    "in that order; issue #13)" % ",".join(DERIVE64))
    tool, cl = c2trace.split_cl(argv)
    a = ap.parse_args(tool)
    dk = set(DERIVE64)
    if a.derive is not None:
        dk = {k.strip() for k in a.derive.split(",") if k.strip()}
        bad = sorted(dk - set(DERIVE64))
        if bad:
            sys.exit("c2force: --derive %s: no such kind on x64 (the x64 derive has %s)" % (",".join(bad),
                                                                                         ",".join(DERIVE64)))
    set_pairs(a.pairs)
    keep = c2trace.keep_path(a.keep) if a.keep else tempfile.mkdtemp(prefix="c2force64_")
    set_slim(a.slim, keep)
    src = os.path.abspath(a.src)
    pe = orig = None
    if a.image:
        if not a.va:
            sys.exit("c2force: --image needs --va")
        pe = x64check.Pe(a.image)
        va = int(a.va, 16)
        size = a.size
        if not size:
            import lift2il64
            size = (lift2il64.index(lift2il64.Image(a.image)).get(va) or {}).get("size")
            if not size:
                sys.exit("c2force: no size for %s (give --size)" % a.va)
        orig = x64check.listing(pe.read(va, size), va)
        orig = [(o, k.strip()) for o, k in orig]
    elif a.asm_vs:
        orig = orig_rows64(a.asm_vs)

    # inline decisions (docs/c2/c2force.md "Inline decisions", x64): given lines, or the inline derive, first (before
    # every other kind) when nothing is given and there is an original. The base compile is then stock c2 with every
    # site logged (`inlinelog *`); the inline lines go to every later compile (C2FORCE_MORE), whose names the other
    # kinds are read on, and a second base compile has them.
    iforce = [x for x in a.force if x.startswith(("inline:", "inlinelog:"))]
    imore = read_more(a.directives) if a.directives else {}
    inl_given = bool(iforce or imore.get("inline") or imore.get("inlinelog"))
    others = [x for x in a.force if not x.startswith(("inline:", "inlinelog:"))] or \
        (a.directives and [x for x in file_lines(a.directives) if not is_inline(x)])
    inl_derive = bool(orig is not None and not inl_given and not others and c2trace.force_point("inline")
                      and "inline" in dk)
    if inl_given and not c2trace.force_point("inline"):
        sys.exit("c2force: c2 %s has no inline decision points in its build table (\"force\": \"inline\")" %
                 c2trace.c2build.name())
    inl_on = inl_given or inl_derive
    INLINE_MORE[:] = []
    set_flow([], keep)
    log0, obj0 = compile64(src, cl, os.path.join(keep, "base"), more=["inlinelog *"] if inl_on else ())
    rec0 = ncol_rec(log0, a.func)
    if rec0 is None:
        sys.exit("c2force: no NColor run for a function matching %r" % a.func)
    fname = rec0["func"]
    f0 = obj_func64(obj0, fname)
    idirs, stock = [], None
    if inl_on:
        idirs = [parse_inline(x, fname) for x in iforce]
        idirs += ["inline %s" % " ".join(f) for f in imore.get("inline", [])]
        idirs += ["inlinelog %s" % f[0] for f in imore.get("inlinelog", [])]
        if [x for x in idirs if x.startswith("inlinelog")] or inl_derive:
            print_sites(inline_sites(log0, fname), "# the sites c2's inliner weighed in %s (stock c2)" % fname)
        if inl_derive:
            new, _last = derive_inline64(src, cl, os.path.join(keep, "inline"), fname, orig, log0, obj0, idirs)
            print("# inline lines derived from the original (%d)%s" % (len(new), ":" if new else ""))
            for x in new:
                print("#   inline %s" % x.split(None, 1)[1])
            idirs += new
        INLINE_MORE[:] = [x for x in idirs if x.startswith("inline ")]
        set_flow([], keep)
        stock = (log0, obj0, f0)
        if INLINE_MORE:
            log0, obj0 = compile64(src, cl, os.path.join(keep, "base-inline"))
            rec0 = ncol_rec(log0, fname)
            if rec0 is None:
                sys.exit("c2force: no NColor run for %s with the inline lines forced" % fname)
            f0 = obj_func64(obj0, fname)
            print("# the inline lines (%d) reach every compile of this run; the other kinds are read on that compile" %
                  len(INLINE_MORE))
        elif not others and orig is None:
            print("# no inline line to force (inlinelog only: the sites above are the answer)")
            print(NOTE)
            return 0
    JSON["inline_lines"] = list(INLINE_MORE)

    def score(f):
        if orig is None or f is None:
            return None
        coff, sym, rows, ext = f
        return score64(rows, orig, coff, sym, pe, va if pe else None, size if pe else None)

    def line(tag, m):
        return "%s: edits %d shape %d mapcost %d%s" % (tag, m["edits"], m["edits_noreg"], m["mapcost"],
                                                        "; bytes: %s" % (m["errors"][0] if m["errors"] else "MATCH")
                                                        if "errors" in m else "")
    m0 = score(f0)
    dirs = [(fname, v, r) for v, r in (parse_force64(x) for x in a.force
                                       if not x.startswith(("slot:", "corder:", "cwidth:", "inline:", "inlinelog:")))]
    sdirs = [(fname, v, o) for v, o in (parse_slot64(x) for x in a.force if x.startswith("slot:"))]
    kdirs = [(fname,) + parse_colour(x) for x in a.force if x.startswith(("corder:", "cwidth:"))]   # x64 colours
    if a.directives:
        dirs += read_directives(a.directives)
        more = read_more(a.directives)
        sdirs += [(f, v, o if o.startswith("p") else str(int(o, 0))) for f, v, o in more.get("slot", [])]
        kdirs += [(f[0], "corder", " < ".join(re.split(r" *< *", " ".join(f[1:])))) for f in more.get("corder", [])]
        kdirs += [(f[0], "cwidth", "%s %s" % (f[1], f[2])) for f in more.get("cwidth", [])]
    derived = None
    if not dirs and not sdirs and not kdirs and orig is not None:
        say = lambda t: print(t if not isinstance(t, dict) else line("#   ", t))
        if "reg" in dk:
            derived, ms, n = search64(src, cl, keep, fname, rec0, m0, score, a.max_compiles, say=say)
            print("# directives derived from the original (x64metrics' register map, tried one move at a time, then "
                  "in pairs, %d compile(s)): %s" % (n, " ".join("%s=%s" % (v, r) for _, v, r in dirs_of(fname, derived))
                                                    or "none"))
            dirs = dirs_of(fname, derived)
        else:
            derived, ms, n = {}, m0, 0
            print("# reg not derived (--derive %s)" % a.derive)
        if (ms["edits"] or ms.get("errors")) and "slot" not in dk:
            print("# slot and colour not derived (--derive %s)" % a.derive)
        elif ms["edits"] or ms.get("errors"):            # then the slots, on the register-forced compile (T32 M2 x64)
            ins = orig_ins64(orig, a.image, va if pe else None)
            sdirs, ms2, n2, notes = search_slots64(src, cl, keep, fname, dirs, ms, score, ins,
                                                   max(a.max_compiles - n, 0), say=say)
            for t in notes:
                print("#   slot not derived: " + t)
            print("# slot directives derived from the original (c2slots' map of its frame, tried one move at a time on "
                  "the register-forced compile, %d compile(s)): %s" % (
                      n2, " ".join("%s=%s" % (v, o) for _, v, o in sdirs) or "none"))
            if (ms2["edits"] or ms2.get("errors")) and (c2trace.force_point("slot") or {}).get("colour") \
                    and "colour" in dk:
                # then the colours (order and width of whole local colours), after the registers and the slots
                kdirs, sdirs, ms3, n3, knotes = search_colours64(src, cl, keep, fname, dirs, sdirs, ms2, score, ins,
                                                                  max(a.max_compiles - n - n2, 0), say=say)
                print("# colour candidates from the original (its base per local colour, from its members): %s" % (
                    "; ".join(knotes) or "none"))
                print("# colour directives derived from the original (tried one at a time on the register- and "
                      "slot-forced compile, %d compile(s)): %s" % (n3, "; ".join("%s %s" % (x[1], x[2]) for x in kdirs)
                                                                 or "none"))
        if not dirs and not sdirs and not kdirs and not INLINE_MORE:
            print(line("# unforced against the original", m0))
            print("# oracle: no NColor candidate's register move and no slot move brings the code closer (regpairs "
                  "%s): nothing to force" % ({k: v for k, v in m0["regpairs"].items() if k != v} or "{}"))
            print(NOTE)
            return 0
    if not dirs and not sdirs and not kdirs and not INLINE_MORE:
        sys.exit("c2force: nothing to force (give --force reg:VAR=REG / slot:VAR=OFF / corder:A<B / cwidth:VAR=N, "
                 "--directives, or --image / --asm-vs to derive)")

    def forced(sd, tag, kd=()):
        lg, ob = compile64(src, cl, os.path.join(keep, tag), dirs, sd, kd)
        if "# c2force point" not in lg or "# c2force point -1" in lg or (sd and "# c2force slotpoint -1" in lg) or \
                (kd and "# c2force colourpoint -1" in lg):
            sys.exit("c2force: the traced c2trace.dll did not set up the decision point (old DLL? run "
                     "`c2trace.py install` under --c2 17.00)")
        return lg, ob, obj_func64(ob, fname)
    log1, obj1, f1 = forced(sdirs, "forced", kdirs)
    frame_note, frame_dead, live = None, set(), list(range(len(sdirs)))    # live: the final compile's slot lines
    kframe_note, klive = None, bool(kdirs)            # the colour lines in the final compile (all or none)
    if (sdirs or kdirs) and f1:
        # the frame check: c2 decides the frame after packing (MdmCalculateFrameInfo: which homes are free for the
        # callee-saved saves, F, the pushes); a slot move or a colour layout must leave it as the register-only
        # compile has it
        fref = obj_func64(compile64(src, cl, os.path.join(keep, "ref"), dirs)[1] if dirs else obj0, fname)
        want = frame_sig64(fref) if fref else None
        verdict = frame_cmp64(want, frame_sig64(f1)) if want is not None else None
        if verdict and verdict[0] == "size" and kdirs:
            # the colour lines first: a new colour order or a wider colour changes the padding allotemp adds, so the
            # locals' size and with it F (and which saves fit); refused as a whole, the function compiled without them
            kframe_note = "the frame c2 decided with the colour lines is not the register-only compile's (%s)" % verdict[1]
            klive = False
            log1, obj1, f1 = forced(sdirs, "forced-nocolour")
            verdict = frame_cmp64(want, frame_sig64(f1)) if f1 and want is not None else None
        if not sdirs:
            verdict = None
        if verdict and verdict[0] == "rehomed":
            frame_note = ("the saves moved, c2's own follow-up of the homes the packing leaves free (frame size, "
                          "pushes and saved registers unchanged): %s" % verdict[1])
        elif verdict:
            sev = slot_log(log1)
            homes = {k for k in range(len(sdirs)) if any(e["what"] == "applied" and (
                str(e["off"]).startswith("p") or str(e["to"]).startswith("p")) for e in sev.get(len(dirs) + k, []))}
            frame_dead = homes or set(range(len(sdirs)))
            keepl = [d for k, d in enumerate(sdirs) if k not in frame_dead]
            frame_note = ("the frame c2 decided with %s is not the register-only compile's (%s): refused" % (
                " ".join("%s=%s" % (sdirs[k][1], sdirs[k][2]) for k in sorted(frame_dead)), verdict[1]))
            live = [k for k in range(len(sdirs)) if k not in frame_dead]
            log1, obj1, f1 = forced(keepl, "forced2")
            if f1 and (frame_cmp64(want, frame_sig64(f1)) or ("",))[0] == "size":
                frame_dead, live = set(range(len(sdirs))), []
                log1, obj1, f1 = forced([], "forced3")
    if a.write_directives:
        with open(a.write_directives, "w") as f:
            f.write("# c2force directives (docs/c2/c2force.md, x64; cl 17.00 NColor, StackPack) for %s: reg FUNC VAR "
                    "REG / slot FUNC VAR OFF|pI\n# an oracle's input: a build forced with them is never a match\n"
                    % os.path.basename(src))
            f.writelines(x + "\n" for x in INLINE_MORE)     # first: they decide the IL the others are named on
            f.writelines("reg %s %s %s\n" % d for d in dirs)
            f.writelines("slot %s %s %s\n" % d for d in sdirs)
            f.writelines(x + "\n" for x in colour_lines(kdirs))
        print("# directives written to %s" % a.write_directives)
    rec1 = ncol_rec(log1, fname)
    m1 = score(f1)

    ev, echo = force_log64(log1)
    print("%s  c2 %s (x64 NColor)  %d directive(s)%s" % (fname, c2trace.c2build.name(), len(dirs) + len(INLINE_MORE),
                                                          "  (derived)" if derived is not None else ""))
    counts = collections.Counter()
    dead, base = set(), 0                       # directives that did nothing: left out of --write-directives
    report_regs64(dirs, ev, echo, fname, rec0, rec1, dead, base, counts)
    kecho = {k: echo.get(len(dirs) + len(live) + k) for k in range(len(kdirs))}   # before the slot lines' renumbering
    if sdirs:
        sev0, sev = slot_log(log1), {}
        for j, k in enumerate(live):            # the final compile's line j is sdirs[k]
            sev[len(dirs) + k] = sev0.get(len(dirs) + j, [])
            if len(dirs) + j in echo and j != k:
                echo[len(dirs) + k] = echo.pop(len(dirs) + j)
        for k in frame_dead:                    # refused by the frame check: reported as such, not as the last run
            sev[len(dirs) + k] = [dict(what="refused", name=sdirs[k][1], elem=-1, off=None,
                                       why="frame (" + frame_note.replace(": refused", "") + ")")]
        c2 = report_slots(sdirs, len(dirs), sev, echo, "x64", fname, dead)
        counts.update(c2)
        sm = slot_moves(os.path.splitext(obj0)[0] + ".asm", os.path.splitext(obj1)[0] + ".asm", fname)
        print("# listing names that moved (name$ = N, unforced -> forced): %s" % (" ".join(sm) or "none"))
        if frame_note:
            print("# frame check: " + frame_note)
            frame_note = frame_note if frame_dead else None
        elif f1:
            print("# frame check: unwind data and frame size as the register-only compile has them")
    if kdirs:
        kb = len(dirs) + len(live)             # the colour lines' index in the final compile
        kev0, kev = colour_log(log1), {}
        for k in range(len(kdirs)):
            if klive:
                kev[len(dirs) + len(sdirs) + k] = kev0.get(kb + k, [])
                echo[len(dirs) + len(sdirs) + k] = kecho[k]
            else:
                kev[len(dirs) + len(sdirs) + k] = [dict(what="refused", func=fname, kind=kdirs[k][1],
                                                        text="frame (" + kframe_note + ")")]
        counts.update(report_colours(kdirs, len(dirs) + len(sdirs), kev, echo, fname, dead))
        if not sdirs:
            sm = slot_moves(os.path.splitext(obj0)[0] + ".asm", os.path.splitext(obj1)[0] + ".asm", fname)
            print("# listing names that moved (name$ = N, unforced -> forced): %s" % (" ".join(sm) or "none"))
        if kframe_note:
            print("# frame check (colours): " + kframe_note + ": refused")
        elif f1:
            print("# frame check (colours): unwind data and frame size as the register-only compile has them")
    icap = Capture(sys.stdout)                  # the inline report's lines: each dead line's reason, for the file
    idead = Dead(icap)
    if INLINE_MORE:                             # inline decisions: upstream of everything, reported last
        if "# c2force inlinepoint 4" not in log1:
            sys.exit("c2force: the traced c2trace.dll did not set up the inline points (old DLL? run `c2trace.py "
                     "install` under --c2 17.00)")

        def calls1(fn):                         # the callees our forced object's fn calls (its call relocations)
            g = obj_func64(obj1, fn) or obj_func64(obj1, "_" + fn)
            return sorted(set(rows_x64(g[2], g).callee.values())) if g else []
        sys.stdout = icap
        try:
            counts.update(report_inline(INLINE_MORE, log1, idead, calls=calls1))
        finally:
            sys.stdout = icap.out
    print("# %s" % ", ".join("%d %s" % (n, k) for k, n in sorted(counts.items())))
    if a.write_directives and (dead or idead):  # the inline lines first
        nI, alldead = len(INLINE_MORE), Dead()
        for k in idead:
            alldead.add(k)
            alldead.why[k] = idead.why.get(k, [])
        for k in dead:
            alldead.add(nI + k)
        rewrite_directives(a.write_directives, INLINE_MORE + ["reg %s %s %s" % d for d in dirs] +
                           ["slot %s %s %s" % d for d in sdirs] + colour_lines(kdirs), alldead)
    ilive = [x for k, x in enumerate(INLINE_MORE) if k not in idead]
    fs, ms_ = (stock[2], score(stock[2])) if stock else (f0, m0)   # "unforced": stock c2 (inline lines are choices too)

    if rec1 is not None:
        b0 = {c["name"]: [r["reg"] for r in c["regions"]] for c in rec0["cands"]}
        moved = ["%s %s->%s" % (c["name"], ",".join(b0.get(c["name"], ["?"])), ",".join(r["reg"] for r in c["regions"]))
                 for c in rec1["cands"] if b0.get(c["name"]) != [r["reg"] for r in c["regions"]]]
        print("# registers that moved (c2ncol regions, unforced -> forced): %s" % (" ".join(moved) or "none"))
    if fs and f1:
        import x64metrics
        print("# forced listing against the unforced one: %d edits (%d -> %d instructions)" % (
            x64metrics.lev(x64metrics.keys(fs[2]), x64metrics.keys(f1[2])), len(fs[2]), len(f1[2])))
        u0, u1 = unwind64(fs[0], fs[1], fs[3]), unwind64(f1[0], f1[1], f1[3])
        used = cs_used64(f1[2])
        miss = sorted(used - u1[0] - ({u1[1]} if u1[1] else set()))
        print("# prologue / unwind: unforced saves %s, forced saves %s (%d .pdata fragment(s)); forced code names "
              "callee-saved %s: %s" % (",".join(sorted(u0[0])) or "-", ",".join(sorted(u1[0])) or "-", u1[2],
                                       ",".join(sorted(used)) or "-",
                                       "every one saved in the unwind data" if not miss else
                                       "NOT SAVED: %s (the unwind data does not restore them)" % ",".join(miss)))
        hb = highbyte64(os.path.splitext(obj1)[0] + ".asm", fname)
        if hb:
            print("# HIGH-BYTE CONFLICT: ah/bh/ch/dh with a REX register in one instruction (no encoding): %s" % hb[:3])
    if ms_ is not None and m1 is not None:
        print(line("# unforced against the original", ms_))
        if stock and INLINE_MORE and m0 is not None:
            print(line("# with only the inline lines forced, against the original", m0))
        print(line("# forced against the original", m1))
        exact = m1["edits"] == 0 and not m1.get("errors")
        if exact:
            kl = klive and any(e["what"] == "applied" for es in colour_log(log1).values() for e in es)
            what = [x for x, on in (("inline decision", ilive), ("register", dirs), ("slot", sdirs), ("colour", kl))
                    if on]
            print("# oracle: with these %s forced the code is the original's%s: %s choice is the only "
                  "difference. Next: the source edit that makes stock c2 choose them (%s)." % (
                      " and ".join(x + "s" for x in what), " (bytes equal)" if pe else " (listing equal)",
                      " and ".join(what),
                      ("inline.md's source levers for the inline lines; " if ilive else "") +
                      ("realize --from-ncol, ncolsim want; c2trace.py slots --search" if sdirs or kl else
                       "realize --from-ncol, ncolsim want")))
        else:
            print("# oracle: still %d edits (shape %d) from the original with these choices forced: a difference "
                  "besides NColor's / the packer's choice (or a choice refused / not reached). Remaining pairs: %s" % (
                      m1["edits"], m1["edits_noreg"], {k: v for k, v in m1["regpairs"].items() if k != v} or "-"))
    # the return-value review (audit R1) on x64: rax / xmm0 left written at a ret our return type does not use. Its
    # unforced side (and the call review's) is the compile with only the inline lines forced: the reviews ask whether
    # a forced *pick* left a value there, and an inlined body's temporary is none
    rr = return_check("x64", src, fname, cl, os.path.join(keep, "ret-il"), rows_x64(f1[2]) if f1 else None,
                      rows_x64(orig) if orig is not None else None, rows_x64(f0[2]) if f0 else None,
                      ["reg %s %s %s" % d for k, d in enumerate(dirs) if k not in dead])
    # the register-argument review: rcx, rdx, r8, r9 / xmm0..3 left written at a call that passes nothing there
    cr = call_check("x64", src, fname, cl, os.path.join(keep, "call-il"), rows_x64(f1[2], f1) if f1 else None,
                    rows_x64(orig) if orig is not None else None, rows_x64(f0[2], f0) if f0 else None,
                    ["reg %s %s %s" % d for k, d in enumerate(dirs) if k not in dead])
    review = bool(rr["review"] or cr["review"]) and m1 is not None and m1["edits"] == 0 and not m1.get("errors")
    JSON.update(func=fname, c2=c2trace.c2build.name(), return_review=rr, call_review=cr, verdict="DONE" if m1 is None
                else "REVIEW" if review else "MATCH" if m1["edits"] == 0 and not m1.get("errors") else "STUCK",
                edits=m1["edits"] if m1 is not None else None)
    if review:
        print("# not an equivalent: the code matches, but %s (the REVIEW line above); verdict REVIEW (exit 7)" %
              review_what(rr, cr))
    if a.run:
        res = run_check64(a.run, [stock[1] if stock else obj0, obj1], keep)
        same = res[0] == res[1]
        print("# run %s: unforced rc %d, forced rc %d, outputs %s (%d lines)" % (
            os.path.basename(a.run), res[0][0], res[1][0], "EQUAL" if same else "DIFFER", res[0][1].count("\n")))
        if not same:
            for x in difflib.unified_diff(res[0][1].splitlines(), res[1][1].splitlines(), "unforced", "forced", lineterm="", n=1):
                print("    " + x)
    print("# kept %s (base/, forced*/: logs, listings, objects; c2force.txt: the directives)" % keep)
    print(NOTE)
    return EXIT["REVIEW"] if review else 0


# Text helpers in the Rust engine (tools/c2rs/crates/c2force/src/text.rs).
def rs_textop(op, **kw):
    return rs_call("text", dict(kw, op=op))


def directive_text(line):
    """A directive file's line without its comment, as the DLLs read it (c2trace.c; upstream's strip_comment): a line
    whose first word starts with `#` is a comment, otherwise `#` starts one only after a blank (`x#1` stays); blanks
    collapsed. '' for a comment or a blank line."""
    s_ = line.rstrip("\r\n")
    w = s_.split(None, 1)
    if not w or w[0].startswith("#"):
        return ""
    m = re.search(r"[ \t]#", s_)
    return " ".join((s_[:m.start()] if m else s_).split())


def call_stretches(a, b, srcl, targets, x64=False):
    got = rs_textop("call_stretches", a=list(a), b=list(b), srcl=list(srcl or []), targets=list(targets), x64=bool(x64))
    return tuple([tuple(x) for x in part] for part in got)


def file_lines(path):
    """The directive lines of a C2FORCE file (directive_text), in order."""
    lines = file_text_lines(path)
    got = rs_textop("directive_text", lines=lines)
    return [x for x in (got) if x]


# --target upstream4: what spore-decomp's replay reads (tools/c2force/c2force.py and its vendored c2trace.c). Under it
# the derive writes only these kinds, never turns an order chain into `hold`, and refuses a final file that breaks a
# limit below (exit 6). Whether upstream keeps `slot` is open (audit A3: no recorded row uses it, and its overlap test
# misses a second element sharing one storage record); taking it out of this tuple is the whole change. Constants keep
# c2scope's `k<value>` names (upstream accepts them beside its own `imm<key>`).
UPSTREAM4_KINDS = ("reg", "scratch", "slot", "order")
UPSTREAM4_MAX_LINES = 64            # c2trace.c's directive tables have 64 entries (MAXFD): later lines are not read
UPSTREAM4_MAX_LINE_BYTES = 511      # fgets(line[512]): a longer line, a comment too, is read as two lines
UPSTREAM4_MAX_FUNC = 255            # fn[256]: a longer FUNC never equals c2's name, so its line never applies
TARGETS = {"upstream4": {"kinds": UPSTREAM4_KINDS, "lines": UPSTREAM4_MAX_LINES,
                         "line_bytes": UPSTREAM4_MAX_LINE_BYTES, "func": UPSTREAM4_MAX_FUNC}}


AVOID = {}      # {directive line: how a given file left it out}: lines a derive does not derive again (dropped_lines)
AVOIDED = []    # the derived lines this run skipped for it


def avoided(line):
    """True, and said, when a derived line is one the given file left out (AVOID)."""
    if directive_text(line) in AVOID:
        print("#   skip %s: %s" % (line, AVOID[directive_text(line)]))
        AVOIDED.append(directive_text(line))
        return True
    return False


# The exit status of an x86 run (and `verdict` in --json). c2force's earlier statuses keep their meaning: 1 a usage or
# setup error (a message on stderr), 2 a compile that failed (compile_failed; argparse's usage errors are 2 too), 3 a
# test-only pad. With --asm-vs, the verdicts take 0 and the next free numbers, so a wrapper can tell every outcome
# apart (audit C2): 0 the forced code is the original's (bdiff 0; also the unforced code, with nothing to force),
# 4 not eligible (the shape differs: no choice adds or removes a call or a branch; --force-eligible derives anyway),
# 5 stuck (bdiff above 0 after forcing, or nothing derived), 6 the written file breaks --target, 7 review (bdiff 0,
# but our source returns void, or a narrower type, where the forced code and retail leave a value in eax / edx:
# return_review; or our callee takes nothing in an argument register the forced code and retail's call leave a value
# in: call_review). Without --asm-vs a run ends 0 as before (a REVIEW line is still printed).
EXIT = {"MATCH": 0, "ERROR": 1, "COMPILE_FAILED": 2, "PAD": 3, "NOT_ELIGIBLE": 4, "STUCK": 5, "NOTHING_DERIVED": 5,
        "TARGET": 6, "REVIEW": 7}


JSON = {}       # the run's --json record: _main fills it, main writes it however the run ends


def json_path(argv):
    """The --json FILE of a command line (before any `--`), or None."""
    tool, _ = c2trace.split_cl(argv)
    for k, x in enumerate(tool):
        if x == "--json" and k + 1 < len(tool):
            return tool[k + 1]
        if x.startswith("--json="):
            return x[len("--json="):]
    return None


def write_json(path, rec):
    if KIND_FAILED:
        rec = dict(rec, kind_failed=list(KIND_FAILED))
    with open(path + ".tmp", "w") as f:
        json.dump(rec, f, indent=1, sort_keys=True)
        f.write("\n")
    os.replace(path + ".tmp", path)


def main(argv):
    """_main, with the --json record written however the run ends: a verdict, a usage error, a failed compile; stdout
    names the build in every quoted command (HintBuild) while it runs."""
    if whole_run(argv):
        return engine(argv)
    old = sys.stdout
    try:
        return _main_json(argv)
    finally:
        if isinstance(sys.stdout, HintBuild) and not isinstance(old, HintBuild):
            sys.stdout = old


def _main_json(argv):
    path = json_path(argv) if argv[:1] != ["--hookchk"] else None
    JSON.clear()
    if not path:
        return _main(argv)
    code, t0 = 1, time.time()
    try:
        code = _main(argv)
        return code
    except SystemExit as e:
        code = e.code if isinstance(e.code, int) else 0 if e.code is None else 1
        if e.code and not isinstance(e.code, int):
            JSON.setdefault("error", str(e.code))
        raise
    finally:
        rec = dict(JSON)
        if "verdict" not in rec:
            rec["verdict"] = "COMPILE_FAILED" if code == 2 and rec.get("compile_failed") else \
                "ERROR" if code else "DONE"
            rec.setdefault("error", None if not code else "exit status %s (the output says why)" % code)
        rec["exit"] = code
        st = c2trace.STATS
        rec.setdefault("compiles", st["compiles"])
        rec.setdefault("cached", st["cached"])
        rec.setdefault("seconds", round(time.time() - t0, 1))
        rec.setdefault("rounds", [{k: rec.get(k) for k in ("bdiff", "rdiff", "lines", "compiles", "cached", "seconds",
                                                            "verdict", "exit", "file")} | {"round": 1}])
        write_json(path, rec)


HINT_TOOL = re.compile(r"`((?:c2trace|schedwant|icount|realize|slotwant|framefields|c2force|opsites|tsweep|regmap)"
                       r"(?:\.py)?) (?!--c2 )")


class HintBuild:
    """stdout with the c2 build named in every command a hint quotes: `schedwant.py SRC ...` -> `schedwant.py --c2 15.00
    SRC ...` (spore-decomp: schedwant without --c2 runs 14.00, and the hint did not say which build the derive used)."""

    def __init__(self, out, build):
        self.out, self.rep = out, r"`\1 --c2 %s " % build

    def write(self, x):
        return self.out.write(HINT_TOOL.sub(self.rep, x) if "`" in x else x)

    def flush(self):
        self.out.flush()

    def __getattr__(self, name):
        return getattr(self.out, name)


def arg_parser():
    """The x86 run's options."""
    import c2fregions
    ap = argparse.ArgumentParser(prog="c2force.py", usage=__doc__)
    ap.add_argument("src")
    ap.add_argument("--func", required=True)
    ap.add_argument("--force", action="append", default=[])
    ap.add_argument("--directives")
    ap.add_argument("--asm-vs")
    ap.add_argument("--asm-func")
    ap.add_argument("--run", help="DRIVER.c: link both objects with it, run, compare the outputs")
    ap.add_argument("--keep")
    ap.add_argument("--slim", action="store_true", help="delete each trial compile's trace log (tens of MB) once "
                    "it is read; base/ and forced/ keep theirs, listings and objects stay (C2FORCE_SLIM=1 the same)")
    ap.add_argument("--write-directives", help="write the directives used (given or derived) to FILE (C2FORCE format)")
    ap.add_argument("--stable-names", metavar="OUT", help="with --directives FILE: write FILE to OUT with its frame "
                    "element names (slot, sswap, cjoin, csplit, corder, cwidth lines) in the spelling that survives "
                    "an edit before the function: STEM#k where several elements share a stem, renumbered `stem$N` "
                    "names repaired; the run then goes on as without it (docs/c2/c2force.md \"Names that survive an "
                    "edit\")")
    ap.add_argument("--minimize", action="store_true", help="with --asm-vs and --write-directives, when the forced "
                    "compile is the original's: leave out every directive (and order-chain node) the match does not "
                    "need, one forced compile per trial, and write the rest")
    ap.add_argument("--derive", default=None,
                    help="with --asm-vs: the kinds to derive from the original (reg,slot,scratch,order; the default "
                         "when no directives are given; `flow`, the cross-block placements, only when named). Given "
                         "together with --directives / --force, it derives a second round on a compile forced with "
                         "them, and adds what it finds. An unknown kind is an error; the run prints the kinds that "
                         "ran (and those this c2 build lacks)")
    ap.add_argument("--flow-cap", type=int, default=24, help="--derive flow: at most N trial compiles (default 24), "
                    "the candidates nearest the differing code first")
    ap.add_argument("--flow-time", type=int, default=None, help="--derive flow: stop starting trials after SEC "
                    "seconds (the candidates left are listed)")
    ap.add_argument("--budget", type=float, default=None, help="with --asm-vs: stop deriving after SEC seconds (no "
                    "kind is started past it, searches and checks stop starting compiles), then force and write the "
                    "best set so far, with what was skipped listed in the report and the file")
    ap.add_argument("--jobs", type=int, default=2, help="traced compiles at once (default 2): the derive's first "
                    "unforced traces, and the checks' and trims' independent trials (speculative: a trial made stale "
                    "by an earlier drop is compiled again). --jobs 1 on a host whose cores are all busy")
    ap.add_argument("--ltcg", action="store_true", help="compile as /LTCG does (tools/c2fltcg.py: the source's /GL "
                    "object linked /LTCG with the traced c2, the way tools/ltcg.py --all-internal builds it; c2.dll's "
                    "custom conventions). Implies --cheap full")
    ap.add_argument("--ltcg-conv", metavar="FILE", help="with --ltcg: `conv` lines (tools/convsearch.py's "
                    "work/conv/<module>.force) added to every compile's directives")
    ap.add_argument("--cheap", default="auto", metavar="MODE", help="how the derive's trial compiles are made "
                    "(tools/c2fcheap.py, cheapunit.py): auto (default: the full unit where its front end's output is "
                    "reused, tools/fecache.py; elsewhere the fastest cheap unit that reproduces the base "
                    "compile's code bytes, relocations and element names, else the full unit), full, pch (a precompiled "
                    "header of the text before the function), trim (definitions the function does not reach removed), "
                    "pch+trim. The result's own compile (KEEP/forced) is always the full unit")
    ap.add_argument("--score", default="auto", choices=("auto", "whole", "regions"), help="what a derive trial is "
                    "judged on: whole (the whole function's bdiff, rdiff), regions (only the regions whose instructions "
                    "are the original's up to registers, slots and order; the others are reported: tools/c2fregions.py) "
                    "or auto (default: regions for a function of %d or more instructions that has such regions and "
                    "others, else whole)" % c2fregions.MIN)
    ap.add_argument("--follow", default="auto", choices=("auto", "on", "off"), help="what to run on a dead end "
                    "(tools/c2ffollow.py): slotwant on the slot moves skipped as a cjoin conflict, icount on the "
                    "structural regions. auto (default): on under a derive")
    ap.add_argument("--follow-cap", type=int, default=3, metavar="N", help="--follow: at most N slotwant wants (default 3)")
    ap.add_argument("--follow-suggest", type=int, default=0, metavar="N", help="--follow: icount --suggest on its N "
                    "largest runs (source edits compiled and judged; slow: a compile each; default 0 = off)")
    ap.add_argument("--follow-time", type=int, default=600, metavar="SEC", help="--follow: stop starting follow-ups "
                    "after SEC seconds in all (default 600)")
    ap.add_argument("--json", metavar="FILE", help="write the run's record to FILE (JSON): the verdict and exit "
                    "status, bdiff / rdiff, the eligibility counts, the residual class, the kinds that ran, compiles, "
                    "seconds and one entry per round; written however the run ends")
    ap.add_argument("--force-eligible", action="store_true", help="derive even when the shape differs (calls or "
                    "conditional branches: exit 4, not eligible, without it)")
    ap.add_argument("--target", choices=sorted(TARGETS), help="write only what this replay reads: upstream4 = "
                    "spore-decomp's tools/c2force (reg, scratch, slot, order: UPSTREAM4_KINDS; derives only those "
                    "kinds, never turns a chain into hold, keeps comment lines within its line length) and fail (exit "
                    "6) if the final file breaks its limits (64 lines, 511 bytes a line, a FUNC of 255 characters)")
    ap.add_argument("--rounds", type=int, default=None, help="with --asm-vs: derive up to N rounds (1 to 4; default "
                    "1), each on the previous round's file with the same kinds and --revise; stop at bdiff 0, when "
                    "bdiff does not fall or the directive set repeats; the best round's file is written")
    ap.add_argument("--pairs", type=int, default=6, metavar="N", help="with --asm-vs: after each derive search (and "
                    "drop_worse's leave-out checks), try the top N moves it did not keep in pairs on top of what it "
                    "kept (default 6: at most 15 pairs, %d compiles a search), and a reg line refused `interferes` "
                    "with the move of the value holding its register; 0 = off" % PAIR_CAP)
    ap.add_argument("--revise", action="store_true", help="with --directives / --force and --derive (a later round): "
                    "the given lines are judged with the derived ones (left out when the code is closer without "
                    "them), and a given order chain whose region still differs is derived again without it and "
                    "replaced")
    return ap


def whole_run(argv):
    """True for an x86 run: the engine's (crates/forcerun)."""
    if argv[:1] == ["--hookchk"] or c2trace.c2build.get("gen17") or \
            c2trace.c2build.get("arch") == "x64" or \
            (c2trace.c2build.table() is not None and not c2trace.c2build.get("force")):
        return False
    arg_parser().parse_args(c2trace.split_cl(argv)[0])      # (--help, a usage error)
    return True


def engine(argv):
    """`c2scope c2force run ARGV` (tools/c2rs/crates/forcerun): its stdout line by line on ours -> its exit status."""
    env = {k: v for k, v in os.environ.items() if k not in ("C2FORCE", "C2FORCE_MORE")}
    sys.stdout.flush()
    p = subprocess.Popen([c2trace.engine_exe(), "c2force", "run"] + list(argv), stdout=subprocess.PIPE, env=env)
    try:
        for ln in iter(p.stdout.readline, b""):
            sys.stdout.write(ln.decode("utf-8", "replace"))
            sys.stdout.flush()
    except BaseException:
        p.kill()
        raise
    finally:
        p.stdout.close()
        rc = p.wait()
    return rc


def _main(argv):
    try:                        # one line at a time even into a file or pipe: a derive runs 3..25 minutes (M&B 0x5213d0)
        sys.stdout.reconfigure(line_buffering=True)
    except (AttributeError, ValueError):
        pass
    if not isinstance(sys.stdout, HintBuild):
        sys.stdout = HintBuild(sys.stdout, c2trace.c2build.cli_name())     # (main puts the old one back)
    if argv[:1] == ["--hookchk"]:
        bad = 0
        for b in argv[1:] or ["14.00", "15.00", "13.10.3077", "13.10.3052", "17.00", "17.00-x86", "13.00.9466", "12.00.8966"]:
            if not argv[1:] and not c2_here(b):       # the whole list: only the compilers set up here
                print("%-12s not set up here, not checked" % b)
                continue
            if b in ("17.00", "17.00-x86"):           # every point of both 2012 compilers
                import c2force17
                p = c2force17.hookchk(b) + (hookchk(b) + hookchk_more(b) if b == "17.00" else
                                            frame_shape(b) + shrink_shape(b))
            else:
                p = hookchk(b) + hookchk_more(b) + frame_shape(b)   # (T32 M2/M4: the slot and schedule points)
            print("%-12s %s" % (b, "ok" if not p else "; ".join(p)))
            bad += bool(p)
        return int(bad > 0)
    if c2trace.c2build.table() is not None and not c2trace.c2build.get("force"):
        b = c2trace.c2build.name()
        sys.exit("c2force: build %s has no ported force decision points in tools/c2builds/%s.json (mid-function "
                 "probes and internal NColor hooks are not ported; only pass-level tracing via `c2trace.py` is "
                 "available)" % (b, b))
    if c2trace.c2build.get("gen17"):                  # cl 17.00: the x86 compiler, and the kinds main64 does not have
        import c2force17
        if c2force17.wanted(argv, c2trace.c2build.get("arch")):
            rc = c2force17.main(argv)
            JSON.update(c2force17.RESULT)             # (the record is written when the run ends, with the verdict)
            return rc
    if c2trace.c2build.get("arch") == "x64":          # cl 17.00: NColor (T32 M3)
        return main64(argv)
    return engine(argv)


if __name__ == "__main__":
    sys.exit(c2trace.pipe_safe(main, sys.argv[1:]))
