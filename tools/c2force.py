#!/usr/bin/env python3
"""c2force: compile with c2's register choices forced, as an oracle.  Doc: docs/c2/c2force.md (ticket T32)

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
import argparse, bisect, collections, difflib, json, os, re, shutil, subprocess, sys, tempfile, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import seqmatch
import c2trace, c2regs, tsweep, msvc

NOTE = ("NOTE: forced output is an oracle, not a match. The forced listing was made by a patched c2 and must never be "
        "submitted or landed as a match; a match is stock cl compiling the source to the original's bytes.")
REGS = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"] + ["xmm%d" % k for k in range(8)]
LINE = re.compile(r"^# c2force (\d+) (applied|same|refused) (\S+) (\S+) web ([0-9a-f]+) gr ([0-9a-f]+) #(\d+) (\S+) "
                  r"(?:-> (\S+) |want (\S+) )?avail (\S+)(?: fl5 [0-9a-f]+: (.*))?$")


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


def spec_scan(items, evaluate, take):
    """A greedy search's loop with up to --jobs trials compiled at once. Serially: for each item, r = evaluate(item),
    then take(item, r), which keeps the item (and says so: True) when it improves on what is kept. Here the next
    JOBS items are evaluated together, all against the state as it is; they are then taken in order, and after one is
    kept (True: the state moved) the rest of that batch is evaluated again against the new state, so the result is the
    serial one: only the waiting is shared, and a kept move costs the batch's other compiles. evaluate(item) must
    read the kept state when it runs (not before) and return what take needs (None: nothing to take)."""
    items = list(items)
    i = 0
    while i < len(items):
        batch = items[i:i + max(1, JOBS[0])]
        for it, r in zip(batch, pmap_trials(evaluate, batch)):
            i += 1
            if take(it, r):
                break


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
    `cap` (PAIR_CAP) trial compiles, none past the --budget deadline. -> ([units kept], best)."""
    import itertools
    n = PAIRS[0] if n is None else n
    cap = PAIR_CAP if cap is None else cap
    key = key or (lambda s: s)
    text = text or (lambda u: u if isinstance(u, str) else "; ".join(map(str, u)) if isinstance(u, tuple) else str(u))
    if n <= 0 or (isinstance(key(best), tuple) and not any(key(best))):    # off, or nothing left to gain
        return [], best
    pool = list(cands)[:n]
    pairs = [tuple(p) for p in partners]
    pairs += [p for p in itertools.combinations(pool, 2) if p not in pairs and p[::-1] not in pairs and
              (compat is None or compat(*p))]
    if not pairs:
        return [], best
    PAIRSTAT["stages"] += 1
    added, tried, stop, memo, pre = [], [0], None, {}, {}

    def run(units):
        k = repr(list(units))              # (an order unit holds its chain as a list)
        if k not in memo:
            if tried[0] >= cap:
                return "cap"
            if out_of_time():
                return "budget"
            tried[0] += 1
            progress("pair trial %d (%s): %s" % (tried[0], what, " + ".join(text(u) for u in units[len(added):])))
            memo[k] = pre.pop(k) if k in pre else trial(list(units))
        return memo[k]

    def skip(p):
        a_, b_ = p
        return a_ in added or b_ in added or bool(compat and any(not compat(x, y) for x in added for y in (a_, b_)))

    def prefetch(at):
        """--jobs > 1: the pair trials the loop will reach next (pairs[at:], on top of what is kept now) compiled
        together. They are the serial ones; one that a kept pair makes stale (its `added` differs) is not used."""
        if JOBS[0] <= 1:
            return
        todo, seen = [], set()
        for p in pairs[at:]:
            if len(todo) >= JOBS[0] or tried[0] + len(todo) >= cap:
                break
            k = repr(list(added + list(p)))
            if skip(p) or k in memo or k in pre or k in seen:
                continue
            seen.add(k)
            todo.append((k, added + list(p)))
        if len(todo) > 1 and not out_of_time():
            for (k, _u), r in zip(todo, pmap_trials(lambda t: trial(list(t[1])), todo)):
                pre[k] = r
    for at, (a_, b_) in enumerate(pairs):
        if skip((a_, b_)):
            continue
        if repr(list(added + [a_, b_])) not in pre and repr(list(added + [a_, b_])) not in memo:
            prefetch(at)
        r = run(added + [a_, b_])
        if r in ("cap", "budget") or r is None:
            stop = r or "cap"
            break
        sc, ok = r
        if sc is None or not key(sc) < key(best) or not (ok(a_) and ok(b_)):
            continue
        keep_, alone_ = [a_, b_], ""
        for u in (a_, b_):                          # one of them alone as close: that one only
            r1 = run(added + [u])
            if r1 not in ("cap", "budget") and r1 is not None and r1[0] is not None and \
                    not key(sc) < key(r1[0]) and r1[1](u):
                keep_, sc = [u], r1[0]
                alone_ = " (of the pair %s + %s, this one alone is as close)" % (text(a_), text(b_))
                break
        say("# pair kept (%s): %s (%s -> %s)%s" % (what, " + ".join(text(u) for u in keep_), fmt_score(best),
                                                  fmt_score(sc), alone_))
        PAIRSTAT["kept"].extend(text(u) for u in keep_)
        added += keep_
        pre.clear()                                 # (trials made on the old `added` are stale)
        best = sc
    PAIRSTAT["tried"] += tried[0]
    pairs_json()
    if stop == "budget":
        skip_for_budget("the rest of the pair trials (%s)" % what)
    say("# pair trials (%s): %d move(s) not kept alone, %d pair(s) (%d of them a refused move with its register's "
        "holder), %d trial compile(s)%s; %s" % (
            what, len(cands), len(pairs), len(partners), tried[0], " (the cap, %d, reached)" % cap if stop == "cap"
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


def did_apply(log, i, same=True):
    """True when directive i (the DLL's number: reg lines first, then the others in file order) held in the compile
    that logged `log`: applied (a reg, slot, scratch, colour, swap line; with `same`, also c2's own choice already), a
    pick forced or held (an order / hold chain), a spill / unspill / fpreg line that met its web. Refused or not
    reached: False. (A pair's line that is c2's own choice once the other is forced is redundant, not refused: the
    pair stage's one-alone trial then keeps the other line only.)"""
    ok = ("applied", "same") if same else ("applied",)
    if any(e["what"] in ok for e in force_log(log)[0].get(i, [])):
        return True
    for ev in (slot_log(log), scratch_log(log), colour_log(log), swap_log(log)):
        if any(e["what"] in ok for e in ev.get(i, [])):
            return True
    if any(e["what"] in ("applied", "held") for e in order_log(log)[0].get(i, [])):
        return True
    if any(e["what"] in ok for e in riscify_log(log).get(i, [])) or any(e["what"] in ok for e in dest_log(log)[0].get(i, [])):
        return True
    return bool(spill_log(log).get(i) or fpreg_log(log).get(i) or prio_log(log).get(i))


def dll_order(lines):
    """Whole directive lines in the order compile_one writes them (and the DLL numbers them): reg lines first."""
    return [x for x in lines if x.startswith("reg ")] + [x for x in lines if not x.startswith("reg ")]


def search_pairs(what, cands, base, best, score_log, say=print, compat=None):
    """pair_stage for an x86 search whose moves are whole lines (a unit: a tuple of lines): `base()` the lines the
    trial adds to (given and kept so far), score_log(lines) -> ((bdiff, rdiff), log). -> ([lines kept], best)."""
    def trial(units):
        lines = list(base()) + [x for u in units for x in u]
        sc, log = score_log(lines)
        order = dll_order(lines)
        return sc, lambda u: all(did_apply(log, order.index(x)) for x in u)
    kept, best = pair_stage(what, [tuple(c) for c in cands], best, trial, say=say, compat=compat)
    return [x for u in kept for x in u], best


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


def parse_force(text):
    """reg:VAR=REG -> (VAR, REG)."""
    m = re.fullmatch(r"reg:([^=\s]+)=(\w+)", text)
    if not m or m.group(2) not in REGS:
        sys.exit("c2force: --force %r: want reg:VAR=REG (REG one of %s)" % (text, " ".join(REGS)))
    name_limits("--force", "reg - %s %s" % m.groups())
    return m.group(1), m.group(2)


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


def force_log(log):
    """{directive index: [event dict]} from the `# c2force` lines of a trace log, and the directive list echoed."""
    ev, echo = collections.defaultdict(list), {}
    for ln in log.splitlines():
        if not ln.startswith("# c2force "):
            continue
        m = LINE.match(ln)
        if m:
            k, what, fn, var, web, gr, nth, had, to, want, av, why = m.groups()
            ev[int(k)].append(dict(what=what, func=fn, var=var, web=int(web, 16), gr=int(gr, 16), nth=int(nth), had=had,
                                   want=to or want or had, avail=av.split(","), why=why))
            continue
        f = ln.split()
        if len(f) > 3 and f[3] in ("directive", "unsupported", "bad"):
            echo[int(f[2])] = f[3]
    return ev, echo


def rows_of(log, func):
    funcs = c2regs.parse(log, func)
    return funcs


def pick_func(funcs, func, asm=None, asm_vs=None):
    """The regs report of --func. Several functions fit (template instances of one name: M&B 0x41a6b0, 17
    _Insert_n): with --asm-vs, the one whose instruction count in our listing is nearest the original's, when it is
    the only one that near; else an error listing them."""
    if not funcs:
        return None
    exact = [f for f in funcs if f["name"] in (func, "_" + func)]
    if exact:
        return exact[0]
    if len(funcs) > 1 and asm and asm_vs:
        n = len(tsweep.orig_instrs(asm_vs))
        near = sorted((abs(len(tsweep.listing_instrs(asm, f["name"])) - n), i) for i, f in enumerate(funcs))
        if near[0][0] < near[1][0]:
            f = funcs[near[0][1]]
            print("# --func %r: %d functions fit; %s is the one nearest the original's %d instructions (%d off)" % (
                func, len(funcs), f["name"], n, near[0][0]))
            return f
    if len(funcs) > 1:
        sys.exit("c2force: --func %r matches %d functions (%s): give the decorated name" % (
            func, len(funcs), ", ".join(f["name"] for f in funcs[:6])))
    return funcs[0]


def marker_func(src, va):
    """The qualified name of the function a source marks with VA: the definition after a `// @ 0xVA` line (comments,
    blank lines, template and attribute lines skipped), else a comment that names it after the address (`// 0xVA
    Class::name`, a slice header). None when the source has neither."""
    lines = open(src, encoding="utf-8", errors="replace").read().split("\n")
    mark = re.compile(r"//.*@\s*0x0*%x\b" % va, re.I)
    named = re.compile(r"//\s*(?:@\s*)?0x0*%x\b[\s:,-]*((?:[A-Za-z_]\w*::)*~?[A-Za-z_]\w*)\b(?!\s+\w)" % va, re.I)   # (a word followed by more words is prose)
    for i, ln in enumerate(lines):
        if not mark.search(ln):
            continue
        buf = ""
        for x in lines[i + 1:i + 80]:
            x = x.split("//")[0].strip()
            if not x or x.startswith(("#", "/*", "*")):
                continue
            buf += " " + re.sub(r"__declspec\s*\([^)]*\)", " ", x)
            if "{" in buf or ";" in buf:
                head = buf[:buf.index("(")] if "(" in buf else ""
                m = re.search(r"((?:[A-Za-z_]\w*\s*(?:<[^()]*>)?\s*::\s*)*~?(?:operator\s*\S+|[A-Za-z_]\w*))\s*$", head)
                if m:
                    return re.sub(r"<[^()]*>", "", re.sub(r"\s+", "", m.group(1)))
                break
    for ln in lines:
        m = named.search(ln)
        if m:
            return m.group(1)
    return None


def full_name(asm, fname):
    """The whole decorated name for a name the trace cut to 79 characters, from our listing's PROC lines (one that
    starts with it), or None."""
    try:
        names = set(re.findall(r"^(\S+)\s+PROC\b", open(asm, errors="replace").read(), re.M))
    except OSError:
        return None
    hit = [n for n in names if n.startswith(fname) and len(n) > len(fname)]
    return hit[0] if len(hit) == 1 else None


def holder(fn, e):
    """For an `interferes` refusal: the coloured neighbour that took the register (an earlier colouring that listed
    this web among its uncoloured neighbours and got the register), else what else removes a register from a web."""
    if fn is None:
        return ""
    mine = [r for r in fn["rows"] if r["gr"] == e["gr"] and r.get("out") == e["had"]]
    upto = mine[-1]["pop"] if mine else len(fn["rows"]) + 1
    for r in fn["rows"]:
        if r["pop"] >= upto or r.get("out") != e["want"]:
            continue
        if any(n.get("gr") == e["gr"] for n in (r.get("choice") or {}).get("nbrs", [])):
            return "%s holds it (pop %d, coloured %s; it lists %s as a neighbour)" % (r["name"], r["pop"], e["want"], e["var"])
    if e["want"] in ("eax", "ecx", "edx"):
        return "no coloured neighbour has it: a call (eax ecx edx), a shift count (ecx), a division (eax edx) or an " \
               "argument register in the web's range clobbers it"
    return "no coloured neighbour has it: a fixed use of %s in the web's range" % e["want"]


def named(r, name):
    """True when a `reg` directive's VAR names regs row r: its name (`imm0` for every constant), or for an integer
    constant its value name `k<value>` (k0, k-1: c2regs.kname; the DLL matches both the same way)."""
    return r["name"] == name or (name[:1] == "k" and c2regs.kname(r) == name)


def not_reached(fn, var):
    """Why a directive for var met no colouring in fn (the unforced compile's regs report)."""
    if fn is None:
        return "the function was not register-allocated (not compiled, inlined away, or another name)"
    base, _, nth = var.partition("#")
    rows = [r for r in fn["rows"] if named(r, base)]
    col = [r for r in rows if r.get("out") and r["out"] not in ("spill/defer", "uncolourable")]
    if nth and col and int(nth) > len(col):
        return "%s has %d colourings, not %s" % (base, len(col), nth)
    if rows and not col:
        return "%s has %d web(s), none coloured (%s): no ChoosePhysReg call to force%s" % (
            base, len(rows), ", ".join(sorted({r.get('out') or '?' for r in rows})),
            "; `unspill %s` keeps a spilled or deferred one (section \"Constants\")" % var
            if any(r.get("out") == "spill/defer" for r in rows) else "")
    if not rows:
        miss = {m[0]: m for m in (c2regs.missing(fn) or [])}
        if base in miss:
            return "%s has no web: %s" % (base, miss[base][2])
        m = re.fullmatch(r"t(\d+)", base)
        if m:
            # a temp's number is the compile's own (the IL's tN): an edit, other flags or another round renumbers
            # them, so a line derived on one source names nothing (or another value) in the next
            near = sorted({r["name"] for r in fn["rows"] if re.fullmatch(r"t\d+", r["name"])},
                          key=lambda x: (abs(int(x[1:]) - int(m.group(1))), x))[:8]
            return ("no web named %s in %s: temp names are per source and per compile (an edit to the function, "
                    "other flags or a forced choice upstream renumbers them), so this line was written for another "
                    "compile; re-derive after editing (`--asm-vs ORIG --derive reg`, or the whole derive) instead of "
                    "renaming by hand. The nearest temps with a web here: %s" % (
                        base, fn["name"], " ".join(near) or "none (no temp has a Color web)"))
        return "no web named %s in %s (regs rows: %s)" % (base, fn["name"], " ".join(r["name"] for r in fn["rows"][:24]))
    return "not seen in the forced compile (an earlier forced choice changed the splits?)"


def spilled_webs(fn, var):
    """The number of VAR's webs (a whole name; 0 for VAR#k) that SpillObvious or SpillOrDefer kept out of
    ChoosePhysReg (regs rows `spill/defer`): a reg line names them but cannot reach them."""
    if fn is None or "#" in var:
        return 0
    return sum(1 for r in fn["rows"] if named(r, var) and r.get("out") == "spill/defer")


def regmap_wants(src, func, asm_vs, asm_func, cl, keep):
    """[(regs name, wanted register, note)] from regmap's votes against the original (int and XMM rows)."""
    import regmap, c2scratch
    d = os.path.join(keep, "regmap")
    hooks = c2scratch.HOOKS + c2scratch._color_hooks() + [h for _, h in c2scratch.origin_hooks()]
    _, _, rc, out, log = c2trace.run_trace(src, hooks, cl, keep=d, quiet=True)
    srcs, final = regmap.sources(log, func, len(c2scratch.HOOKS))
    if not final:
        sys.exit("c2force: regmap found no final IL for %r (compile error?)\n%s" % (func, out[-500:]))
    FINAL[:] = final
    asm = os.path.join(d, os.path.splitext(os.path.basename(src))[0] + ".asm")
    have, votes, where, agree, order, notes = regmap.analyse(final, asm, asm_func, tsweep.orig_instrs(asm_vs))
    out = []
    WSEG.clear()
    AGREE.clear()                   # the values whose every vote agrees with our register (reg_cascade re-pins them)
    VOTED.clear()
    VOTED.update(regmap.regs_name(k[0]) for k in have if votes[k])
    for key in have:
        if key[1] in ("int", "xmm") and votes[key] and not where[key] and len(have[key]) == 1:
            AGREE[regmap.regs_name(key[0])] = next(iter(have[key]))
    for key in sorted(have, key=lambda v: -sum(have[v].values())):
        var, cls = key
        if cls not in ("int", "xmm") or not votes[key]:
            continue
        bad = collections.Counter((w[3], w[4]) for w in where[key])
        mine = have[key].most_common()
        if not bad:
            continue
        if len(bad) == 1 and sum(bad.values()) >= agree[key]:
            (fr, to), = bad
            out.append((regmap.regs_name(var), to, "" if len(mine) == 1 else "only where it has %s" % fr, fr))
        else:
            out.append((regmap.regs_name(var), None, "mixed votes (%s): not derived" % " ".join(
                "%s->%s:%d" % (a, b, c) for (a, b), c in bad.most_common(3)), None))
            if cls == "int":                # the registers the differing votes want: the web search's candidates
                WSEG[regmap.regs_name(var)] = collections.Counter({to: n for (_fr, to), n in bad.items()})
    KSEG.clear()                    # a constant with mixed votes: the votes of each stretch from one load to the next
    mixed = {v for v, r, _n, _f in out if r is None and KNAME.fullmatch(v)}
    if mixed:
        have, votes, where, agree, order, notes = regmap.analyse(final, asm, asm_func, tsweep.orig_instrs(asm_vs), True)
        for (var, cls), c in have.items():
            base = var.partition("@")[0]
            if cls != "int" or base not in mixed or "@" not in var:
                continue
            bad = collections.Counter((w[3], w[4]) for w in where[(var, cls)])
            if len(bad) == 1 and sum(bad.values()) >= agree[(var, cls)]:
                (fr, to), = bad
                KSEG.setdefault(base, []).append((int(var.partition("@")[2]), fr, to, sum(bad.values())))
    return out, srcs


KNAME = re.compile(r"k-?\d+")
KSEG = {}       # {k<value>: [(stretch, our register, the original's, votes)]}: regmap_wants' stretches of a mixed constant
WSEG = {}       # {regs name: Counter(the original's register: votes)}: the differing votes of a value with mixed votes
FINAL = []      # regmap_wants' final IL (the reg derive's compile)
VOTED = set()   # regs names regmap_wants had votes for (int and XMM)
INHERIT = {}    # {Color web: Counter(register)}: the reg derive's temps that take their register from that web
AGREE = {}      # {regs name: register}: regmap_wants' values whose every vote agrees with ours (stock = the original's)
CALLEE_SAVED = ("ebx", "esi", "edi", "ebp")


def saved_regs(instrs):
    """The callee-saved registers a listing restores (`pop REG`): what its prologue saves."""
    out = set()
    for x in instrs:
        ops = (x[1] if isinstance(x[1], str) else ", ".join(x[1])).strip() if len(x) > 1 else ""
        if x[0] == "pop" and ops in CALLEE_SAVED:
            out.add(ops)
    return out


def moved_values(fn0, fn1, lines):
    """[(directive name VAR[#k], stock register, forced register)] for the colourings whose register differs between
    stock (fn0) and a forced compile (fn1) that no line in `lines` (reg tuples) names, and whose every regmap vote
    agreed with the stock register (AGREE): values the forced lines displaced from the original's register."""
    named_ = {d[1].partition("#")[0] for d in lines}
    out = []
    for name in sorted({r["name"] for r in (fn0 or {}).get("rows", [])}):
        if name in named_ or name not in AGREE or KNAME.fullmatch(name) or name.startswith("imm"):
            continue
        c0, c1 = colourings(fn0, name), colourings(fn1, name)
        if len(c0) != len(c1):
            continue
        for k, (r0, r1) in enumerate(zip(c0, c1)):
            if r0["out"] != r1["out"] and r0["out"] == AGREE[name]:
                out.append((name if len(c0) == 1 else "%s#%d" % (name, k + 1), r0["out"], r1["out"]))
    return out


def reg_cascade(src, cl, keep, func, fname, asm_vs, fn0, asm0, dirs, mine, other, say=print, rounds=3):
    """Bug 3 of spore-decomp's c2force misses (0x00ba85c0: `reg compare ebp` is right for compare, but stock kept it in
    ebx, and with it forced no value is in ebx: retail's push ebx / pop ebx vanish) and the reg side of the rotation
    cascade: a forced Color choice can move another value that stock already had in the original's register. One
    compile with the reg lines (`dirs`; `mine`: the derived ones) and the other kinds' lines (`other`) finds the values
    that moved (moved_values) and the callee-saved registers stock and the original both save that the forced code no
    longer does. Then, as trials: the lines plus a re-pin of each moved value to its stock register (repeated while
    re-pins move others, `rounds` compiles at most), and, for a lost callee-saved register, the lines without the
    derived ones that moved a value off it (with the re-pins). The best by (bdiff, rdiff) is kept; on a tie the lines
    as derived. -> (reg lines as kept, [(line, why)] dropped)."""
    if not mine or out_of_time():
        return dirs, []
    orig = tsweep.orig_instrs(asm_vs)
    n = [0]

    def run(ds, what):
        n[0] += 1
        progress("reg cascade %d: %s" % (n[0], what))
        log, asm, _ = compile_one(src, cl, os.path.join(keep, "regcascade%d" % n[0]), func, list(ds), list(other))
        L = tsweep.listing_instrs(asm, fname)
        return pscore(L, orig), pick_func(rows_of(log, func), func), L
    sc, fn1, L1 = run(dirs, "the derived reg lines")
    if fn1 is None:
        return dirs, []
    moved = moved_values(fn0, fn1, dirs)
    s0 = saved_regs(tsweep.listing_instrs(asm0, fname))
    lost = sorted((s0 & saved_regs(orig)) - saved_regs(L1))
    if not moved and not lost:
        return dirs, []
    say("# reg cascade: with the derived reg lines bdiff %d rdiff %d; %s%s" % (
        sc[0], sc[1], "moved off the original's register: %s" % " ".join("%s %s->%s" % m for m in moved)
        if moved else "no value moved", "; callee-saved register(s) stock and the original save, the forced code "
        "not: %s" % " ".join(lost) if lost else ""))
    trials = [(sc, list(dirs), [], "the lines as derived")]
    pins, cur = [], list(dirs)
    for _ in range(rounds):
        if not moved or out_of_time():
            break
        pins += [(fname, nm, r0) for nm, r0, _r1 in moved if (fname, nm, r0) not in pins]
        cur = list(dirs) + pins
        sc2, fn2, _L2 = run(cur, "with %d re-pin(s)" % len(pins))
        trials.append((sc2, list(cur), [], "with the re-pins (%s)" % ", ".join("%s %s" % p[1:] for p in pins)))
        moved = moved_values(fn0, fn2, cur) if fn2 is not None else []
    if lost and not out_of_time():
        off = []
        for d in mine:
            if any(r["out"] in lost for r in colourings(fn0, d[1].partition("#")[0])):
                off.append(d)
        if off:
            keep_ = [x for x in dirs if x not in off]
            ds = keep_ + [p for p in pins if p[1].partition("#")[0] not in {d[1].partition("#")[0] for d in off}]
            sc3, _fn3, _L3 = run(ds, "without the line(s) that take %s" % "/".join(lost))
            trials.append((sc3, ds, off, "without %s (they take %s off stock's value; re-pins kept)" % (
                ", ".join("reg %s %s" % d[1:] for d in off), "/".join(lost))))
    best = min(trials, key=lambda t: t[0])         # (a tie: the earliest, the lines as derived)
    for t in trials[1:]:
        say("#   %s: bdiff %d rdiff %d%s" % (t[3], t[0][0], t[0][1], "  <- kept" if t is best else ""))
    if best is trials[0]:
        say("#   kept the reg lines as derived (no trial is closer)")
        return dirs, []
    dropped = [("reg %s %s %s" % d, ["displaced a callee-saved register stock and the original save (%s); closer "
                                     "without it (bdiff %d rdiff %d with, %d %d without)" % (
                                         "/".join(lost), sc[0], sc[1], best[0][0], best[0][1])]) for d in best[2]]
    for d in best[1]:
        if d not in dirs:
            say("#   reg %s %s %s   (re-pinned: stock had the original's register; a forced line moved it)" % d)
    for x, _w in dropped:
        say("#   dropped  %s" % x)
    return best[1], dropped


def inherits(final, var, colour, depth=6):
    """[IL names] of the chain a temp's register comes from: a destination that takes its source's register
    (RewriteAsReal / RegSimpleAssign with no RegAssign call: `add eax=t817 <- eax=t81 ...`) followed source by source
    to the first value in `colour` (a Color web, the one a `reg` line moves), at most `depth` steps. M&B 0x5284a0:
    t817 (the result of `&agents[id]`'s and / imul / add chain) is eax because t1211 (the id) is; `reg t1211#1 esi`
    puts the whole chain, and the copy into `a`, in esi."""
    import regmap
    chain, cur = [], var
    for _ in range(depth):
        nxt = None
        for ln in final:
            if not ln.startswith("I ") or "|" not in ln:
                continue
            dst, sep, src_ = ln.split("|", 1)[1].partition("<-")
            if not sep:
                continue
            ds = [(r, v) for r, v in regmap.OPREG.findall(dst) if v == cur]
            if not ds:
                continue
            ss = [v for r, v in regmap.OPREG.findall(src_) if regmap.wide(r) == regmap.wide(ds[0][0]) and v != cur]
            if ss:
                nxt = ss[0]
                break
        if nxt is None or nxt in chain:
            break
        chain.append(nxt)
        if regmap.regs_name(nxt) in colour:
            return chain
        cur = nxt
    return []


def derive_kwebs(src, cl, keep, func, fname, asm_vs, fn, given, var, say=print, cap=8, want=None):
    """[(fname, VAR#k, REG)] for a constant whose votes are mixed because two of its webs (each a ChoosePhysReg
    colouring `VAR#k`, in pop order) want different registers (M&B 0x5261e0: the zero in esi up to one reload, in ebx
    after it). regmap cannot tell which colouring covers which stretch (both are `edi=k0` in the final IL), so this is a
    greedy search: each colouring k with each register a stretch of it wants (KSEG), on top of `given` (whole directive
    lines) and the lines kept so far, kept when the forced code comes closer (bdiff, then rdiff); at most `cap` trials."""
    if want is None:
        want = collections.Counter()
        for _s, _fr, to, n in KSEG.get(var, ()):
            want[to] += n
    cols = colourings(fn, var)
    if not want or not cols:
        return []
    orig = tsweep.orig_instrs(asm_vs)
    tried, kept, alone, cnt = [], [], [], [0]

    def score_log(lines):
        dirs = [tuple(x.split()[1:4]) for x in lines if x.startswith("reg ")]
        cnt[0] += 1
        log, asm, _ = compile_one(src, cl, os.path.join(keep, "k%s%d" % (re.sub(r"\W", "_", var), cnt[0])), func, dirs,
                                  [x for x in lines if not x.startswith("reg ")])
        L = tsweep.listing_instrs(asm, fname)
        return pscore(L, orig), log

    def score(lines):
        return score_log(lines)[0]
    best = score(list(given))
    say("# %s web search: %d colouring(s) (%s), %s want %s; with the other lines bdiff %d rdiff %d" % (
        var, len(cols), " ".join(r["out"] for r in cols), "stretches" if var in KSEG else "the differing votes",
        " ".join("%s:%d" % x for x in want.most_common()), best[0], best[1]))
    items = [(k, reg) for k in range(1, len(cols) + 1) for reg, _n in want.most_common()
             if reg != cols[k - 1]["out"]][:cap]
    done_k, stop = set(), []

    def ev_kw(c):
        k, reg = c
        if k in done_k:                         # a line for this colouring kept: its other registers are not tried
            return None
        if out_of_time():
            stop.append(1)
            return None
        nm = var if len(cols) == 1 else "%s#%d" % (var, k)
        line = "reg %s %s %s" % (fname, nm, reg)
        return nm, line, score(list(given) + ["reg %s %s %s" % d for d in kept] + [line])

    def take_kw(c, r):
        nonlocal best
        if r is None:
            return False
        k, reg = c
        nm, line, sc = r
        tried.append(c)
        if sc < best:
            kept.append((fname, nm, reg))
            best = sc
            done_k.add(k)
            say("#   reg %s %s %s   (bdiff %d rdiff %d)" % (fname, nm, reg, sc[0], sc[1]))
            return True
        alone.append((sc, line))
        return False
    spec_scan(items, ev_kw, take_kw)
    if stop:
        skip_for_budget("the rest of the %s web search" % var)
        return kept
    # two colourings that only move together (each refused or worse alone: they trade registers): pairs of the lines
    # not kept, the closest alone first, two different colourings each, on top of the lines kept
    kd = {d[1].partition("#")[2] for d in kept}
    rest = [ln for _sc, ln in sorted(alone, key=lambda t: t[0]) if ln.split()[2].partition("#")[2] not in kd]
    more, best = search_pairs("%s web search" % var, [(x,) for x in rest],
                              lambda: list(given) + ["reg %s %s %s" % d for d in kept], best, score_log, say=say,
                              compat=lambda a_, b_: a_[0].split()[2] != b_[0].split()[2])
    return kept + [tuple(x.split()[1:4]) for x in more]


def colourings(fn, name):
    """The rows of fn's regs report that reach ChoosePhysReg for webs named `name`, in pop order: the k-th is what a
    directive `name#k` forces (the DLL counts every colouring of that name; spilled, deferred and uncolourable rows
    and x87 stack rows never reach it)."""
    return [r for r in (fn or {}).get("rows", []) if named(r, name) and r.get("out") and
            r["out"] not in ("spill/defer", "uncolourable") and not r["out"].startswith("x87")]


def reg_targets(fn, name, fr):
    """The directive names for moving `name` off register `fr`: `name` when one web of that name is coloured, else
    `name#k` for each colouring k that got fr (M&B 0x4c25e0: two webs named `a`; `reg a edx` hit both and gave aligned
    21, `reg a#2 edx` 10). -> ([VAR or VAR#k], note)."""
    cols = colourings(fn, name)
    if len(cols) <= 1:
        return [name], ""
    ks = [k + 1 for k, r in enumerate(cols) if fr is None or r["out"] == fr]
    return ["%s#%d" % (name, k) for k in ks], "%d webs named %s coloured (%s): the %s with %s" % (
        len(cols), name, " ".join(r["out"] for r in cols), "#" + ",#".join(map(str, ks)) if ks else "none", fr)


def mixed_note(fn, var, note):
    """The skip line of a value whose regmap votes disagree (`mixed votes (eax->esi:3 eax->ecx:1)`): which of its
    webs want which register (a vote is cast at a use in our register R, so it belongs to the colourings that got R),
    and what names one of them: `reg VAR#k REG` (the web search tries those lines), or, for one web, a split."""
    votes = re.findall(r"(\w+)->(\w+):(\d+)", note)
    cols = colourings(fn, var)
    if not cols:
        return "%s; %s has no coloured web, so no `reg` line reaches it" % (note, var)
    if len(cols) == 1:
        return ("%s; %s is one web (%s) whose uses want different registers: the original keeps it in two registers "
                "(two values, or a split at a call or a loop: `c2trace.py regs --why %s`, `rasim want`), or regmap "
                "paired some uses wrongly; no single `reg` line gives it" % (note, var, cols[0]["out"], var))
    per = []
    for fr, to, nv in votes:
        ks = [k + 1 for k, r in enumerate(cols) if r["out"] == fr]
        per.append("%s (%s) wants %s (%s vote%s)" % (",".join("#%d" % k for k in ks) or "a web", fr, to, nv,
                                                    "" if nv == "1" else "s"))
    searched = var in WSEG or var in KSEG
    return ("%s; %s has %d coloured webs (%s), and the votes differ per web: %s. A line for the whole name moves them "
            "all; `reg FUNC %s#k REG` moves the k-th colouring only%s" % (
                note, var, len(cols), " ".join("#%d %s" % (k + 1, r["out"]) for k, r in enumerate(cols)),
                "; ".join(per), var, " (the derive's web search tries them next: `# %s web search`)" % var
                if searched else " (no web search for this one: write the `#k` line by hand)"))


def ebp_frame(instrs):
    """True when a listing's prologue sets up ebp as the frame pointer (`mov ebp, esp` among its first 8
    instructions)."""
    for x in list(instrs)[:8]:
        if x[0] == "mov" and re.fullmatch(r"ebp,\s*esp", (x[1] if isinstance(x[1], str) else ", ".join(x[1])).strip()):
            return True
    return False


FRAME_WHY = ("an EBP frame comes from _alloca, a stack aligned beyond 4 (`and esp, -8`: an 8-byte or __declspec(align) "
             "local), __try / setjmp, inline asm that names ebp, or /Oy-; c2force cannot change the frame kind "
             "(docs/c2/frame.md; the source construct is the lever), except the double-aligned frame on cl 17.00 x86: "
             "`frame FUNC align on|off|pad`, and on 14.00 / 15.00 a frame rounded up to a multiple of 8 (one unused "
             "4-byte slot, push ecx / pop ecx): `frame FUNC align pad` (docs/c2/c2force.md \"Frame alignment\")")


# The classes of what is left after forcing (residual(); --json `residual.class`: the first that applies, in this
# order): frame size and frame kind (decided before allocation), instructions on one side only (icount), block layout
# (jumps to other targets), issue order, register reads, displacements or immediates, alignment pads.
RESIDUAL_CLASSES = ("frame", "frame-kind", "icount", "layout", "order", "register", "fields", "pad")


def rest_kinds(ours, orig, fname=None):
    """What kind of difference is left between a listing and the original's when no directive (or none that
    applied) explains it, each with the tool to use (AGENTS.md's cannot-force table): frame size, frame kind,
    instructions on one side only (instruction selection, a dead store, a hoisted value, a spill split), block layout
    (jumps to other targets), register reads, issue order, displacements, alignment pads. -> [line]."""
    return [x for _, x in residual(ours, orig, fname)]


def residual(ours, orig, fname=None):
    """rest_kinds' lines with their class (RESIDUAL_CLASSES): [(class, line)]."""
    out = []
    a, b = tsweep.cs_text(ours), list(orig)

    def frame(x):
        for i in x[:12]:
            m = re.fullmatch(r"esp,\s*(0x[0-9a-f]+|\d+)", i[1].strip()) if i[0] == "sub" and isinstance(i[1], str) else None
            if m:
                return int(m.group(1), 0)
        return 0
    fa, fb = frame(a), frame(b)
    # the original 4 bytes larger, or with a push ecx / pop ecx ours has not: c2's whole-program pad (14.00, 15.00,
    # 17.00 x86), which `frame FUNC align pad` gives in one compile (docs/c2/c2force.md "Frame alignment")
    pcx = lambda x: any(i[0] == "push" and str(i[1]).strip() == "ecx" for i in x[:6]) and \
        any(i[0] == "pop" and str(i[1]).strip() == "ecx" for i in x)
    pad = ("; 4 bytes more in the original may be c2's whole-program pad: `--force frame:align=pad`"
           if c2trace.force_point("frame") and (fb == fa + 4 or (pcx(b) and not pcx(a))) else "")
    if fa != fb:
        out.append(("frame", "frame size: ours %d bytes, the original %d (an element more or fewer, or another size): "
                    "`slotwant.py SRC --func F --asm-vs ORIG --diag` then `--want` (scope, share, size levers); "
                    "elements c2 made but coloured apart or together are `csplit` / `cjoin` (`--derive colour`)%s"
                    % (fa, fb, pad)))
    elif pad:
        out.append(("frame", "the original has push ecx / pop ecx around the body and ours not%s" % pad))
    ea, eb = ebp_frame(a), ebp_frame(b)
    if ea != eb:
        out.append(("frame-kind", "frame kind: %s uses ebp as its frame pointer and %s does not: %s" % (
            "ours" if ea else "the original", "the original" if ea else "ours", FRAME_WHY)))
    try:
        bp, rp = tsweep._bparts(ours, orig), tsweep._rparts(ours, orig)
    except Exception:                               # (a listing the scorer cannot read: no breakdown)
        return out
    pads, _other = pad_diffs(ours, orig)
    if rp.get("unmatched"):
        out.append(("icount", "%d instruction(s) on one side only (instruction selection, an extra or missing load / "
                    "store / compare, a hoisted or sunk value, a value kept in memory in one stretch: a spill split): "
                    "`icount.py SRC --func F --asm-vs ORIG` names each one's pass and lever; a dead store kept or "
                    "dropped: `realize.py edit SRC --func F keep:VAR`; a split: `c2trace.py regs` / `rasim want`"
                    % rp["unmatched"]))
    if bp.get("jumps"):
        out.append(("layout", "block layout: %d aligned jump(s) to another target (the block order, a tail merged or "
                    "copied, jump threading): `c2trace.py il --diff` for the pass, docs/c2/layout.md; post-allocation "
                    "merges and copies: `--derive ...,flow`, `c2trace.py merges SRC --func F --pairs`" % bp["jumps"]))
    if rp.get("moved"):
        out.append(("order", "issue order: %d instruction(s) moved within a region and no order line applies: "
                    "`schedwant.py SRC --func F --asm-vs ORIG` (the original's order per region, and --dagdiff for "
                    "the edge that blocks it)" % rp["moved"]))
    if rp.get("reads"):
        out.append(("register", "registers: %d read(s) of another register than the value's binding, no reg / "
                    "scratch line derived for them (the `skip` lines above say why per value): `c2trace.py regmap`, "
                    "`rasim want`; eax/ecx/edx picks: `c2trace.py scratch --why`" % rp["reads"]))
    if rp.get("fields") and not (fa != fb):
        out.append(("fields", "%d aligned instruction(s) differ in a displacement or immediate (a frame offset: "
                    "`c2trace.py slots SRC --func F --orig ORIG`; a constant or a member offset: the source's types, "
                    "`framefields.py`)" % rp["fields"]))
    if pads:
        out.append(("pad", "alignment pads at %s: `c2trace.py loopheads SRC --func F --orig ORIG`" % " ".join(
            "+0x%x" % o for o, _na, _nb in pads[:4])))
    return out


def residual_class(ours, orig):
    """What is left after forcing, for --json: {class: the first of RESIDUAL_CLASSES that applies, classes: all of
    them, detail: rest_kinds' lines}; class None at bdiff 0. bdiff above 0 at rdiff 0 is `register` (the same
    instructions in the same order, other registers: a choice not forced, or refused), and a difference none of the
    classes covers (bdiff counts relocations, call targets or a range past the function's end) is `other`."""
    if not tsweep.bdiff(ours, orig):
        return {"class": None, "classes": [], "detail": []}
    ks = residual(ours, orig)
    cls = [c for c, _ in ks]
    try:
        if not tsweep.rdiff(ours, orig) and "register" not in cls:
            cls.append("register")
            ks.append(("register", "registers only (rdiff 0): the same instructions, other registers: a reg or "
                       "scratch choice not forced or refused (the lines above), or an XMM scratch (not forced)"))
    except Exception:
        pass
    first = min(cls, key=RESIDUAL_CLASSES.index) if cls else "other"
    return {"class": first, "classes": sorted(set(cls), key=RESIDUAL_CLASSES.index), "detail": [x for _, x in ks]}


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
RET_USES = {"x86": {"void": (), "int": ("eax",), "int64": ("eax", "edx"), "x87": (), "other": ("eax", "edx")},
            "x64": {"void": (), "int": ("rax",), "int64": ("rax",), "xmm": ("xmm0",), "other": ("rax", "xmm0")}}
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


def writer_text(rows, ws):
    """The instructions (mnemonic and operands) at the `set@ADDR` writers of a ret_writers set."""
    names = getattr(rows, "text", None) or {}
    at = {"set@%x" % a: names.get(a) or "%s %s" % (m, " ".join(o.lower().split())) for a, m, o in rows or []}
    return sorted(at.get(w, w) for w in ws)


def is_set(ws):
    return bool(ws) and all(w.startswith("set@") for w in ws)


def rows_x86(ins):
    """[(address, mnemonic, operands)] of a tsweep listing_instrs / orig_instrs result in capstone's text (our
    listing's bytes decoded at their offsets: its branch targets are offsets too), or None without addresses."""
    addrs = getattr(ins, "addrs", None)
    txt = tsweep.cs_text(ins)
    if not addrs or len(addrs) < len(txt):
        return None
    if getattr(ins, "listing", False):              # our EH funclets after the function's own code: not its paths
        cut = next((k for k in range(1, len(addrs)) if addrs[k] < addrs[k - 1]), len(txt))
        txt = list(txt[:cut])
        for k, (mn, ops) in enumerate(txt):
            # a jump to a symbol (a tail call) is relocated: its rel32 is 0 in the object, so its bytes decode as a
            # jump to the next instruction; the listing's text names the symbol (a label jump names $LN..)
            if mn == "jmp" and k < len(ins) and not re.search(r"\$L|\[|^\s*(?:SHORT\s+)?e?[a-d]x\s*$|^\s*e?[sd]i\s*$",
                                                                  ins[k][1]):
                txt[k] = (mn, "<target>")
    out = Rows((addrs[k], mn, ops) for k, (mn, ops) in enumerate(txt) if mn not in ("npad", "db"))
    if getattr(ins, "listing", False):
        # writer_text compares our listings by the listing's own text, frame operands by name: `_dir_out$[esp+28]`
        # and `_dir_out$[esp+36]` are one parameter when a push or pop moved (M&B 0x43f560, an order line)
        out.text = {addrs[k]: "%s %s" % (x[0], " ".join(re.sub(r"(\$\w*|\btv\d+)\[e[sb]p[^\]]*\]", r"\1",
                                                               x[1]).lower().split()))
                    for k, x in enumerate(list(ins)[:len(txt)])}
        # the call review names each call's callee from the listing's text (the bytes hold a relocation)
        out.callee = {addrs[k]: callee_key(x[1]) for k, x in enumerate(list(ins)[:len(txt)])
                      if x[0].lower() == "call" or x[0].lower() == "jmp" and txt[k][1] == "<target>"}
    return out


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


def il_return(il_lines):
    """Our function's return kind from c2's IL at Lower: `void` when there is no OPRET (an OPEXIT only), else by the operand's
    type code (1004 int, 1008 / 2008 a 64-bit int, 4008 / 5008 x87, e004 / e008 SSE; tools/il2c.py CTYPE), or None
    when no OPRET was seen. -> (kind, text)."""
    kinds, exit_ = [], False
    for ln in il_lines or []:
        f = ln.split(None, 5)
        exit_ |= len(f) >= 3 and f[2] == "OPEXIT"
        if len(f) < 3 or f[2] != "OPRET":
            continue
        rest = f[5].split("|", 1)[1] if len(f) > 5 and "|" in f[5] else ""
        rest = rest.partition(" ; ")[0]
        src = rest.partition("<-")[2].strip()
        if not src:
            kinds.append(("void", "OPRET without an operand"))
            continue
        m = re.search(r":([0-9a-f]{4})\b", src)
        ty = m.group(1) if m else ""
        k = ("x87" if ty[:1] in ("4", "5") else "xmm" if ty[:1] == "e" else
             ("int64" if ty[1:] == "008" else "int") if ty[:1] in ("1", "2") else "other")
        kinds.append((k, "OPRET %s" % src[:60]))
    if not kinds:              # a void function has no OPRET at all, only its OPEXIT
        return ("void", "no OPRET, an OPEXIT: a void function") if exit_ else (None, "no OPRET and no OPEXIT in the IL")
    ks = sorted({k for k, _ in kinds})
    if len(ks) == 1:
        return ks[0], kinds[0][1]
    return ("other" if "void" not in ks else "mixed"), "; ".join(sorted({t for _, t in kinds}))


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


def line_targets(lines, regs):
    """The directive lines (reg / scratch; x64 reg) that give one of `regs` (a family: eax ax al ah) to a value."""
    out = []
    for x in lines:
        f = directive_text(x).split()
        if len(f) >= 4 and f[0] in ("reg", "scratch") and f[3].lower() in regs:
            out.append(directive_text(x))
    return out


def return_review(arch, kind, how, forced, orig, unforced, lines):
    """The return-value review (see above): [(severity, register, line)] with severity REVIEW (not an equivalent) or
    NOTE. forced / orig / unforced: rows (rows_x86 / rows_x64; orig None without --asm-vs); lines: the directive
    lines of the forced compile."""
    out = []
    if kind is None or kind == "mixed" or forced is None:
        return out
    uses = RET_USES[arch].get(kind, ())
    regs = RET_REGS[arch]
    lo = "eax" if arch == "x86" else "rax"
    for r, fam in regs.items():
        if r in uses:
            continue
        edx = r in ("edx", "rdx")
        wf = ret_writers(forced, fam, edx)
        wo = ret_writers(orig, fam, edx) if orig is not None else None
        wu = ret_writers(unforced, fam, edx) if unforced is not None else []
        if r == "edx":
            # edx alone is a scratch; beside a 32-bit return in eax it may be the high half of a 64-bit value our
            # return drops. A void function's edx adds nothing to its eax review
            if kind != "int":
                continue
            ea = ret_writers(forced, regs["eax"])
            wf = [(a, w if any(b == a and is_set(v) for b, v in ea) else frozenset(["entry"])) for a, w in wf]
        hits = []
        for k, (a, w) in enumerate(wf):
            if not is_set(w):
                continue
            if wo is not None:
                o = wo[k] if len(wo) == len(wf) else next(((b, v) for b, v in wo if is_set(v)), None)
                if o is None or not is_set(o[1]):
                    continue
            u = wu[k] if len(wu) == len(wf) else None
            # forcing put the value there when the unforced compile leaves no value of its own there, or another one:
            # other instructions write the register last (`i eax->ecx s ecx->eax` swaps roles in place, so the
            # writers' addresses stay and their text changes)
            made = ("the unforced compile has no ret to compare" if u is None else
                    "the unforced compile leaves no value of its own in %s there" % r if not is_set(u[1]) else
                    "the unforced compile leaves another value there (%s; forced: %s)" % (
                        "; ".join(writer_text(unforced, u[1])), "; ".join(writer_text(forced, w)))
                    if writer_text(forced, w) != writer_text(unforced, u[1]) else None)
            hits.append((a, w, made))
        if not hits:
            continue
        tg = line_targets(lines, fam)
        # a kept line that gives this register decides only where the writers differ: the same instructions writing it
        # last before the ret (M&B 0x51ee80: `mov eax, [esp+0x10]`, the loop bound reloaded, in both compiles; its
        # `scratch ... eax` lines are two picks earlier) hold the same value, unless a slot / colour line moved what
        # a frame operand names
        moved = any(directive_text(x).split()[:1] in (["slot"], ["sswap"], ["corder"], ["cwidth"], ["csplit"],
                                                       ["cjoin"]) for x in lines)
        forced_made = any(h[2] for h in hits) or bool(tg and moved)
        rets = ", ".join("ret at +0x%x (last written at %s)" % (a, ",".join(sorted(x[4:] for x in w))) for a, w, _ in hits[:4])
        ours = {"void": "returns void", "int": "returns a 32-bit value (eax)", "int64": "returns a 64-bit value",
                "x87": "returns a float on the x87 stack", "xmm": "returns a float in xmm0",
                "other": "returns another kind"}.get(kind, kind)
        what = ("retail returns a value in %s; our source %s" % (r if r != "edx" or kind == "void" else "edx:eax", ours))
        if forced_made:
            made = next((h[2] for h in hits if h[2]), None)
            why = "; ".join(x for x in ("; ".join("`%s`" % t for t in tg[:3]) + " gives %s" % r if tg else None,
                                        made + ": a forced choice put it there" if made else None) if x)
            out.append(("REVIEW", r, "%s (%s; %s%s). Byte equality can hide a missing return value: check retail's "
                        "callers (do they read %s after the call?) and add the return to the source, or show the "
                        "value is a dead temporary." % (
                            what, rets, why, "" if orig is not None else "; no --asm-vs: whether retail leaves it "
                            "there too is not checked", r)))
        elif r not in ("edx",):                     # edx beside a 32-bit return: a stock temporary is no news
            out.append(("NOTE", r, "%s at %s, as the unforced compile does too, by the same instructions (a "
                        "temporary's last write, not a forced choice%s; how: %s)" % (
                            "the forced code and the original leave a value written in %s" % r if orig is not None
                            else "the forced code leaves a value written in %s" % r, rets,
                            "; %s give %s elsewhere" % (", ".join("`%s`" % t for t in tg[:3]), r) if tg else "", how)))
    return out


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
_REGNAME = re.compile(r"(?:[re]?[a-d]x|[a-d][lh]|[re]?[sd]il?|[re]?[sb]pl?|r\d+[dwb]?|[xy]mm\d+)", re.I)


def arg_slot(arch, name):
    """(our ARG_REGS register, its argument slot) of a register name as the IL or a listing writes it, or None."""
    n = name.lower()
    return next(((r, sl) for r, fam, sl in ARG_REGS[arch] if n in fam), None)


def callee_key(ops):
    """A call's callee as the listing names it: the symbol (`_h`, `@hf@4`, `?m@C@@QAEXH@Z`), `mem:SYM` for a call
    through a named pointer (`DWORD PTR __imp__f@4`), `indirect` for one through a register or an address."""
    o = re.sub(r"\s+", " ", ops.strip())
    o = re.sub(r"^(?:SHORT|NEAR|FAR) ", "", o, flags=re.I)
    m = re.fullmatch(r"(?:[A-Z]*WORD PTR )(?:\w+:)?\[?([^\s\[\]+*]+)\]?", o, re.I)
    if m and not _REGNAME.fullmatch(m.group(1)):
        return "mem:" + m.group(1)
    if re.fullmatch(r"[^\s\[\]+*,]+", o) and not _REGNAME.fullmatch(o) and o != "<target>":
        return o
    return "indirect"


def il_calls(il_lines, arch):
    """[(callee key, frozenset of argument slots our call passes in registers, register names)] for each call (and
    tail jump to a function) in c2's IL after lowering, in order. The call tuple's sources name every register
    argument (`ecx=t64:1004`); the callee is the `s0=NAME` note (a direct call), a named pointer (`mem:NAME`), or
    `indirect`."""
    out = []
    for ln in il_lines or []:
        f = ln.split(None, 5)
        if len(f) < 6 or f[0] != "I" or f[2] not in ("call", "jmp"):
            continue
        body, _, notes = f[5].partition(" ; ")
        s0 = re.search(r"(?:^| )s0=(\S+)", notes)
        if f[2] == "jmp" and not s0:
            continue                                # a jump to a label
        srcs = body.partition("<-")[2].split()
        if s0:
            key = s0.group(1)
        else:
            m = re.fullmatch(r"([^\[\]:\s=]+):[0-9a-f]+", srcs[0]) if srcs else None
            key = "mem:" + m.group(1) if m and not re.fullmatch(r"[tks]\d+", m.group(1)) else "indirect"
        names = [m.group(1) for t in srcs for m in [re.match(r"(\w+)=", t)] if m]
        slots = frozenset(x[1] for x in (arg_slot(arch, n) for n in names) if x)
        out.append((key, slots, names))
    return out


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


def arg_consumed(rows, k, fam, edx_fam=False, ecx_fam=False):
    """True when the value in `fam` at the call rows[k] is this call's own operand: the call reads it (`call dword ptr
    [edx+8]`, through a vtable), or it is pushed as a stack argument after its last write in the call's block (`lea
    ecx, _buf$; push ecx; call _f`). A callee that also read it in a register would get one value twice: c2 put it
    there to push it, not to pass it."""
    if any(o in fam for o in re.findall(r"[a-z]\w*", rows[k][2].lower())):
        return True
    targets = {t for _a, m, o in rows if m.lower() == "jmp" or _JCC.fullmatch(m.lower()) for t in [_target(o)]
               if t is not None}
    for j in range(k - 1, -1, -1):
        a, mn, ops = rows[j]
        m = mn.lower()
        if m == "push" and ops.strip().lower() in fam:
            return True
        if m == "call" or m.startswith(("ret", "jmp")) or _JCC.fullmatch(m) or insn_writes(mn, ops, fam, edx_fam, ecx_fam):
            return False
        if a in targets:                            # a block start: another path joins here
            return False
    return False


def half_of_64(rows, k, w):
    """True when the value at the call rows[k] is a half of a 64-bit value: written by adc / sbb (the high half), or by
    add / sub whose carry an adc / sbb before the call takes (the low half). No x86 convention passes a register
    argument that way (__fastcall passes an __int64 on the stack): `sub ecx, [esi+104]; sbb edx, [esi+108]` is a 64-bit
    difference on its way to fild (M&B 0x4b71e0)."""
    at = {a: j for j, (a, _m, _o) in enumerate(rows)}
    for x in w:
        j = at.get(int(x[4:], 16)) if x.startswith("set@") else None
        if j is None:
            continue
        m = rows[j][1].lower()
        if m in ("adc", "sbb"):
            return True
        if m in ("add", "sub") and j < k and any(rows[i][1].lower() in ("adc", "sbb") for i in range(j + 1, k)):
            return True
    return False


_THISCALL = re.compile(r"@@[ABEFIJMNQRUV][A-D]E")       # a C++ member's decorated name: access, this cv, __thiscall


def thiscall_callee(key, passed):
    """True when our callee is a __thiscall member: its decorated name says so (`?clear_flags@Terrain@@QAEXI@Z`), or an
    indirect call passing ecx alone (a virtual call)."""
    return bool(key and (_THISCALL.search(key) and key.startswith("?") or key == "indirect" and passed == {0}))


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


def call_review(arch, calls, how, forced, orig, unforced, lines):
    """The register-argument review (see above): [(severity, register, line)], severity REVIEW (not an equivalent) or
    NOTE. calls: il_calls of our function; forced / orig / unforced: rows (rows_x86 / rows_x64, forced and unforced
    with `callee`; orig None without --asm-vs); lines: the forced compile's directive lines."""
    out = []
    if forced is None or calls is None:
        return out
    sf = call_sites(forced)
    so = call_sites(orig) if orig is not None else None
    su = call_sites(unforced) if unforced is not None else []
    kf, ku = _occurrences(forced, sf), _occurrences(unforced or [], su)
    upair = {v: k for k, v in ku.items()}
    passed = call_passed(calls, kf)
    for r, fam, slot in ARG_REGS[arch]:
        edx, ecx = r in ("edx", "rdx"), r in ("ecx", "rcx")
        sites = [k for k in sf if passed.get(k) is not None and slot not in passed[k]]
        if not sites:
            continue
        wf = call_writers(forced, fam, edx, ecx)
        wo = call_writers(orig, fam, edx, ecx) if orig is not None else None
        wu = call_writers(unforced, fam, edx, ecx) if unforced is not None else {}
        hits = []
        for k in sites:
            w = wf.get(k, frozenset())
            if not is_set(w) or arg_consumed(forced, k, fam, edx, ecx) or arch == "x86" and half_of_64(forced, k, w):
                continue
            if wo is not None:
                # retail's call at the same place in the call order (bdiff 0: the same calls, in order)
                j = so[sf.index(k)] if len(so) == len(sf) else None
                if j is None or not is_set(wo.get(j, frozenset())):
                    continue
            ku_ = upair.get(kf[k])
            u = wu.get(ku_) if ku_ is not None else None
            # forcing put the value there when the unforced compile leaves no value of its own there, or another one
            made = ("the unforced compile has no such call to compare" if u is None else
                    "the unforced compile leaves no value of its own in %s there" % r if not is_set(u) else
                    "the unforced compile leaves another value there (%s; forced: %s)" % (
                        "; ".join(writer_text(unforced, u)), "; ".join(writer_text(forced, w)))
                    if writer_text(forced, w) != writer_text(unforced, u) else None)
            # x86 edx is an argument only of a __fastcall: at a call to a __thiscall member of ours, retail's callee
            # would have to be a __fastcall method to read it (a NOTE, not a REVIEW)
            weak = arch == "x86" and edx and thiscall_callee(kf[k][0], passed[k])
            hits.append((forced[k][0], w, made, kf[k][0], weak))
        if not hits:
            continue
        tg = line_targets(lines, fam)
        # a kept line giving this register decides only beside a slot / colour line, as in return_review
        moved = any(directive_text(x).split()[:1] in (["slot"], ["sswap"], ["corder"], ["cwidth"], ["csplit"],
                                                       ["cjoin"]) for x in lines)

        def where(hs):
            return ", ".join("call `%s` at +0x%x (%s last written by %s)" % (
                key if key != "indirect" else "(indirect)", a, r, "; ".join("`%s`" % x for x in writer_text(forced, w)))
                for a, w, _m, key, _w in hs[:3]) + (" and %d more" % (len(hs) - 3) if len(hs) > 3 else "")
        strong = [h for h in hits if not h[4]]
        weak = [h for h in hits if h[4] and (h[2] or tg and moved)]
        if weak:
            out.append(("NOTE", r, "a forced choice put a value in %s at %d call(s) to a __thiscall member of our "
                        "source (%s; %s): retail's callee reads %s only if it is a __fastcall method, which our "
                        "declaration says it is not. Worth a look at retail's callee if it is a guess." % (
                            r, len(weak), where(weak), next((h[2] for h in weak if h[2]), "a kept line gives it"), r)))
            hits = [h for h in hits if h not in weak]
            if not hits:
                continue
        forced_made = any(h[2] for h in strong) or bool(tg and moved and strong)
        # the REVIEW names the calls forcing changed (all of them beside a slot / colour line), a NOTE every one
        shown = [h for h in hits if h[2]] if forced_made and any(h[2] for h in hits) else hits
        at = where(shown)
        if forced_made:
            made = next((h[2] for h in hits if h[2]), None)
            why = "; ".join(x for x in ("; ".join("`%s`" % t for t in tg[:3]) + " gives %s" % r if tg else None,
                                        made + ": a forced choice put it there" if made else None) if x)
            out.append(("REVIEW", r, "retail's call may pass a value in %s; our source's callee takes nothing there "
                        "(%s; %s%s). Byte equality can hide a missing argument: check retail's callee (does it read "
                        "%s: %s?) and declare it so in the source, or show the value is a dead temporary." % (
                            r, at, why, "" if orig is not None else "; no --asm-vs: whether retail's call has it "
                            "there too is not checked", r, "a __thiscall / __fastcall function, a method, a missing "
                            "parameter" if arch == "x86" else "a missing parameter, a method's this")))
        else:
            out.append(("NOTE", r, "%s at %d call(s) whose callee takes nothing there in our source (%s), as the "
                        "unforced compile does too, by the same instructions (a temporary's last write, not a forced "
                        "choice%s; how: %s)" % (
                            "the forced code and the original leave a value written in %s" % r if orig is not None
                            else "the forced code leaves a value written in %s" % r, len(hits), at,
                            "; %s give %s elsewhere" % (", ".join("`%s`" % t for t in tg[:3]), r) if tg else "", how)))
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


def review_what(rr, cr):
    """What the REVIEW lines of a run (return_check's rr, call_check's cr) say, for the `not an equivalent` line."""
    return " and ".join(x for x, on in (("our source drops a value retail returns", rr["review"]),
                                        ("retail's call may pass an argument our callee does not take",
                                         cr["review"])) if on)


def review_comments(path, texts):
    """A written directive file's `# REVIEW ...` comment lines: the run's REVIEW lines (return value, register
    arguments), replacing the ones an earlier run wrote. A replay of the file is still not an equivalent."""
    with open(path) as f:
        text = [x for x in f if not x.startswith("# REVIEW")]
    text += ["# REVIEW (not an equivalent: verdict REVIEW at bdiff 0): %s\n" % t for t in texts]
    with open(path, "w") as f:
        f.writelines(text)


def run_check(driver, objs, keep, cl):
    """Link each object with the driver (stock cl and link of the selected build), run it; [(rc, output)]."""
    d = os.path.join(keep, "run")
    os.makedirs(d, exist_ok=True)
    dobj = os.path.join(d, "driver.obj")
    rc, out = msvc.run("cl", ["/nologo", "/c", "/O2", "/Fo" + dobj, os.path.abspath(driver)], capture=True)
    if rc:
        sys.exit("c2force: driver compile failed\n" + out[-1500:])
    res = []
    for k, o in enumerate(objs):
        exe = os.path.join(d, "p%d.exe" % k)
        rc, out = msvc.run("link", ["/nologo", "/OUT:" + exe, dobj, o], capture=True)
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


SEARCH = [False]    # a derive's searches are running: a trial compile that crashes c2 is a failed trial (trial_crash)
CRASHES = []        # [directive file] of the trials that crashed c2 (--json trial_crashes)


def trial_crash(out, rc, keep, path, func, stem):
    """A search's trial compile that died in c2 (C1001: an exception inside c2, e.g. M&B NavData::find_path
    0x4b6b40, `fpreg F df+8#2 st` beside other lines: a jump to address 0 in 13.10.3052's register allocation, in some
    hook layouts only) is a trial that failed, not the end of the run: reported, and scored as the worst trial (an
    empty listing, a log with nothing applied), so no search keeps its lines. -> (log, asm, obj) or None (not such a
    case: compile_failed ends the run)."""
    capped = rc == c2trace.LOGCAP_RC or "# log cap reached" in out
    if not (SEARCH[0] and path and ("C1001" in out or "INTERNAL COMPILER ERROR" in out or capped)):
        return None
    if capped:
        out = "C1001-like: the trace log reached its cap (C2TRACE_MAXLOG_MB): c2 looped under the forced lines\n" + out
    CRASHES.append(path)
    JSON["trial_crashes"] = list(CRASHES)
    errs = [x.strip() for x in out.splitlines() if "C1001" in x][:1]
    if capped:
        errs = ["the trace log reached its cap: c2 looped"]
    try:                                            # its log: tens of GB at the cap, of no use
        if capped:
            os.remove(os.path.join(keep, "c2trace.log"))
    except OSError:
        pass
    print("# trial crashed c2 (%s, cl rc %d): its lines are not kept; directives %s (a c2force bug or a choice c2 "
          "cannot take: report it)" % (" | ".join(errs) or "C1001", rc, path))
    sys.stdout.flush()
    asm = os.path.join(keep, stem + ".asm")
    with open(asm, "w") as f:                       # the function with no instructions: the worst score
        f.write("%s PROC\n%s ENDP\n" % (func, func))
    return "", asm, os.path.join(keep, stem + ".obj")


TLS = threading.local()             # .sub: a parallel trial's own directory under the caller's keep (pmap_trials)


def compile_one(src, cl, keep, func, directives=None, more=(), full=False):
    """A traced regs compile; with directives (reg tuples, then `more`: whole slot / order lines), forced.
    full: the whole unit even when a cheap unit is in use (c2fcheap; the result's own compile).
    -> (log, asm path, obj path)."""
    if getattr(TLS, "sub", None):       # a trial running beside others: its own directory, whatever the search names
        keep = os.path.join(keep, TLS.sub)
    os.makedirs(keep, exist_ok=True)
    if full and sys.modules.get("c2fcheap"):     # the lines are in the cheap unit's names: the full unit's are its own
        more = [sys.modules["c2fcheap"].to_full(x) for x in more]
    path = False                    # the directive file goes to run_trace, not through the environment: compile_one
    if directives is not None:      # runs from threads (pmap: drop_worse's and trim_partly's trials)
        path = os.path.join(keep, "c2force.txt")
        with open(path, "w") as f:
            f.write("# c2force directives (docs/c2/c2force.md): reg FUNC VAR REG\n")
            f.writelines("reg %s %s %s\n" % d for d in directives)
            f.writelines(dll_line(x) + "\n" for x in more)
    if full:
        import c2fcheap
        with c2fcheap.full():
            _, _, rc, out, log = c2trace.run_trace(src, c2regs.HOOKS, cl, keep=keep, quiet=True, force=path)
    else:
        _, _, rc, out, log = c2trace.run_trace(src, c2regs.HOOKS, cl, keep=keep, quiet=True, force=path)
    if rc:
        if "# log cap reached" in log[-300:]:
            out += "\n# log cap reached (C2TRACE_MAXLOG_MB): c2 wrote more trace than the cap allows\n"
        tc = trial_crash(out, rc, keep, path, func, os.path.splitext(os.path.basename(src))[0])
        if tc:
            return tc
        if path:
            os.environ["C2FORCE"] = path            # (compile_failed names the directive file from it)
        compile_failed(out, rc, keep)
    slim_dir(keep)
    stem = os.path.splitext(os.path.basename(src))[0]
    return log, os.path.join(keep, stem + ".asm"), os.path.join(keep, stem + ".obj")


def show_diff(ours, orig, n=40):
    """The forced listing against the original, as aligned shape keys: lines only on one side or differing."""
    a = [" ".join(x) for x in tsweep.cs_text(ours)]
    b = [" ".join(x) for x in orig]
    sm = seqmatch.SequenceMatcher(None, a, b, autojunk=False)
    shown = 0
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        for k in range(max(i2 - i1, j2 - j1)):
            if shown >= n:
                print("    ... (more)")
                return
            x = a[i1 + k] if i1 + k < i2 else ""
            y = b[j1 + k] if j1 + k < j2 else ""
            print("    %4s  %-44s | %s" % (i1 + k if x else "", x[:44], y))
            shown += 1


def pad_diffs(ours, orig):
    """The alignment pads one listing has and the other not (or of another length). Both sides are aligned on their
    instruction keys with the pads taken out (tsweep._key: npad, `lea r, [r]`, `nop`, `mov edi, edi` are pads); a
    pad sits before the next real instruction, and is a difference unless the other side has a pad of the same size
    before the instruction aligned with that one. -> ([(our offset, our pad bytes, the original's pad bytes)], the
    number of other differing stretches; those past the last match on one side only are not counted: our EH
    funclets, the original's range running into its neighbour). M&B 0x40dc50: forced aligned 8 from one `npad 1`
    before a loop's tail label the original does not have."""
    pad = ("npad", ())

    def strip(keys, at):
        real, pads, run = [], {}, None
        for k, key in enumerate(keys):
            if key == pad:
                run = (run or (k, 0))
                run = (run[0], run[1] + ((at[k + 1] - at[k]) if at and k + 1 < len(at) else 1))
                continue
            if run:
                pads[len(real)] = run
                run = None
            real.append((k, key))
        if run:
            pads[len(real)] = run
        return real, pads
    at_a = list(getattr(ours, "addrs", None) or [])
    at_b = list(getattr(orig, "addrs", None) or [])
    ka = [tsweep._key(x) for x in tsweep.cs_text(ours)]
    kb = [tsweep._key(x) for x in orig]
    ra, pa = strip(ka, at_a if len(at_a) == len(ka) else None)
    rb, pb = strip(kb, at_b if len(at_b) == len(kb) else None)
    sm = seqmatch.SequenceMatcher(None, [x[1] for x in ra], [x[1] for x in rb], autojunk=False)
    amap, other = {}, 0
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            amap.update({i1 + d: j1 + d for d in range(i2 - i1)})
        elif not ((i1 >= len(ra) or j1 >= len(rb)) and (i1 == i2 or j1 == j2)):
            other += 1
    back = {j: i for i, j in amap.items()}
    off = lambda k: (at_a[min(k, len(at_a) - 1)] - at_a[0]) if len(at_a) == len(ka) and at_a else k
    out = []
    for i, (k, n) in sorted(pa.items()):           # a pad of ours: at its own offset
        j = amap.get(i, len(rb) if i >= len(ra) else None)
        if j is not None and (pb.get(j) or (0, 0))[1] != n:
            out.append((off(k), n, (pb.get(j) or (0, 0))[1]))
    for j, (k, n) in sorted(pb.items()):           # one only the original has: where ours would have it
        i = back.get(j)
        if i is not None and i not in pa:
            out.append((off(ra[i][0]), 0, n))
    return sorted(out), other


# ---------------------------------------------------------------------------------- slots (T32 M2)
# docs/c2/c2force.md "Slots". `slot FUNC VAR OFF`: after the packer placed every frame element (ColorStackElements'
# exit), VAR (the listing name _x$802 / $T815 / tv12, its stem x, or @IDX) moves to OFF (the listing's `name$ = N`
# coordinates) when the new range lies in one colour's slot and overlaps no element live at the same time.
SLINE = re.compile(r"^# c2force (\d+) (applied|same|refused) (\S+) (\S+) elem (-?\d+)(?: size (-?\d+) (p?-?\d+))?"
                   r"(?: -> (p?-?\d+) slot (p?-?\d+) (-?\d+)| want (p?-?\d+))?(?:: (.*))?$")    # x64: pI = home I


def parse_slot(text):
    """slot:VAR=OFF -> (VAR, OFF)."""
    m = re.fullmatch(r"slot:([^=\s]+)=(-?(?:0x[0-9a-fA-F]+|\d+))", text)
    if not m:
        sys.exit("c2force: --force %r: want slot:VAR=OFF (OFF the listing's offset, e.g. -16)" % text)
    return m.group(1), int(m.group(2), 0)


def read_more(path):
    """The slot / order / scratch directives of a C2FORCE file: {kind: [fields after the kind]}."""
    out = collections.defaultdict(list)
    for ln in file_text_lines(path):
        ln = re.sub(r"\s#.*", "", ln).strip()
        f = ln.split()
        if not f or f[0] not in ("slot", "sswap", "order", "hold", "scratch", "corder", "cwidth", "csplit", "cjoin",
                                 "swap", "fpreg", "spill", "unspill", "pad", "inline", "inlinelog",
                                 "prio", "riscify", "frame", "dest") + FLOW_KINDS + ("flowlog",):
            continue
        out[f[0]].append(f[1:])
    for f in out["inline"]:
        if len(f) != 3:
            sys.exit("c2force: %s: %r: want `inline FUNC CALLEE[#k] yes|no`" % (path, " ".join(["inline"] + f)))
        inline_line(f[0], f[1], f[2], "%s: %r" % (path, " ".join(["inline"] + f)))
    for f in out["inlinelog"]:
        if len(f) != 1:
            sys.exit("c2force: %s: %r: want `inlinelog FUNC`" % (path, " ".join(["inlinelog"] + f)))
    for f in out["swap"]:
        if len(f) != 2 or not re.fullmatch(r"\d+", f[1]):
            sys.exit("c2force: %s: %r: want `swap FUNC K` (K: the function's K-th operand sort)" % (path, " ".join(["swap"] + f)))
    for f in out["sswap"]:
        if len(f) != 3:
            sys.exit("c2force: %s: %r: want `sswap FUNC A B` (A and B trade slots)" % (path, " ".join(["sswap"] + f)))
    for f in out["dest"]:
        if len(f) != 3 or not re.fullmatch(r"\d+", f[1]) or f[2] not in ("1", "2"):
            sys.exit("c2force: %s: %r: want `dest FUNC K N` (K: the function's K-th two-address candidate, N 1|2 the "
                     "source that becomes the destination; `--force dest:list` lists them)" % (path, " ".join(["dest"] + f)))
    for f in out["pad"]:
        if len(f) != 3 or not re.fullmatch(r"-?(?:0x[0-9a-fA-F]+|\d+)", f[1]) or not re.fullmatch(r"\d+", f[2]):
            sys.exit("c2force: %s: %r: want `pad FUNC OFF N` (test only: a hole of N bytes below offset OFF)" % (
                path, " ".join(["pad"] + f)))
    for kw in ("spill", "unspill"):
        for f in out[kw]:
            if len(f) != 2:
                sys.exit("c2force: %s: %r: want `%s FUNC VAR[#k]`" % (path, " ".join([kw] + f), kw))
    for f in out["riscify"]:
        if len(f) != 3 or not re.fullmatch(r"\d+", f[1]) or int(f[1]) < 1 or \
                f[2] not in ("eax", "ecx", "edx", "ebx", "ebp", "esi", "edi", "none"):
            sys.exit("c2force: %s: %r: want `riscify FUNC K REG|none` (cl 13.10: the K-th GetReg call)" % (
                path, " ".join(["riscify"] + f)))
    for f in out["prio"]:
        if len(f) != 3 or not PRIO_MODE.fullmatch(f[2]):
            sys.exit("c2force: %s: %r: want `prio FUNC VAR[#k] first|last|before:OTHER[#k]|after:OTHER[#k]|N`" % (
                path, " ".join(["prio"] + f)))
    for f in out["fpreg"]:
        if len(f) != 3 or f[2] not in ("st", "mem"):
            sys.exit("c2force: %s: %r: want `fpreg FUNC VAR[#k] st|mem`" % (path, " ".join(["fpreg"] + f)))
    for f in out["corder"]:
        if len(f) < 2 or not re.fullmatch(r"\S+(?: *< *\S+)+", " ".join(f[1:])):
            sys.exit("c2force: %s: %r: want `corder FUNC VAR < VAR [< ..]`" % (path, " ".join(["corder"] + f)))
    for f in out["cwidth"]:
        if len(f) != 3 or not re.fullmatch(r"\d+", f[2]):
            sys.exit("c2force: %s: %r: want `cwidth FUNC VAR N`" % (path, " ".join(["cwidth"] + f)))
    for f in out["csplit"]:
        if len(f) != 2:
            sys.exit("c2force: %s: %r: want `csplit FUNC VAR` (VAR opens a colour of its own)" % (path, " ".join(["csplit"] + f)))
    for f in out["cjoin"]:
        if len(f) != 3:
            sys.exit("c2force: %s: %r: want `cjoin FUNC A B` (A and B share a colour)" % (path, " ".join(["cjoin"] + f)))
    for f in out["frame"]:
        frame_line(f, "%s: %r" % (path, " ".join(["frame"] + f)))
    for k in FLOW_KINDS:
        for f in out[k]:
            if len(f) == 3 and f[2] == "on" and k in FLOW_NO_ON:
                sys.exit("c2force: %s: %r: refused: %s" % (path, " ".join([k] + f), FLOW_NO_ON[k]))
            if len(f) != 3 or not FLOW_SITE.fullmatch(f[1]) or f[2] not in ("on", "off") or \
                    (f[2] == "on" and k not in ("tailmerge", "codemotion")) or (k == "tailmerge" and "," not in f[1]):
                sys.exit("c2force: %s: %r: want `%s FUNC %s %s` (docs/c2/c2force.md \"Flow\")" % (
                    path, " ".join([k] + f), k, "L<a>,L<b>[#k]" if k == "tailmerge" else "L<a>[,L<b>][#k]" if
                    k == "headmerge" else "L<a>[#k]", "on|off" if k in ("tailmerge", "codemotion") else "off"))
    for f in out["slot"]:
        if len(f) != 3 or not re.fullmatch(r"-?(?:0x[0-9a-fA-F]+|\d+)|p\d+", f[2]):
            sys.exit("c2force: %s: %r: want `slot FUNC VAR OFF` (x64: OFF pI for home I)" % (path, " ".join(["slot"] + f)))
    return out


def slot_log(log):
    """{directive index: [event]} from the slot `# c2force` lines."""
    ev = collections.defaultdict(list)
    for ln in log.splitlines():
        if ln.startswith("# c2force "):
            m = SLINE.match(ln)
            if m:
                k, what, fn, nm, e, sz, off, to, b, bs, want, why = m.groups()
                num = lambda x: None if x is None else x if x.startswith("p") else int(x)
                ev[int(k)].append(dict(what=what, func=fn, name=nm, elem=int(e), size=int(sz) if sz else None,
                                       off=num(off), to=num(to), slot=(num(b), int(bs)) if b else None, want=num(want),
                                       why=why))
    return ev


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


def derive_slots(s, res, asm, asm_vs, model=True):
    """[(listing name, the original's offset, note)] for the elements c2slots' alignment with the original puts at
    another offset (most votes; x86: our packer's coordinates, the fitted frame shift). In an ESP frame the original's
    offsets are also read with OUR push depth at each aligned instruction (slotwant's orig_keys_ourdepth, what
    `slotwant --diag` reports) and the better-voted reading kept per element: the original's own depth walk loses a
    push here and there (a cdecl cleanup merged across calls, a by-value argument) and shifts a stretch of its keys,
    which made M&B 0x507400 / 0x4fc820 / 0x50ec40 propose moves for frames that already were the original's. An
    element already at that offset (our listing or the model), or a parameter, gets no directive. The info dict also
    carries the frame check: frames (ours, the original's), seen, agree."""
    import c2slots, slotwant
    ins = c2slots.read_orig(asm_vs)
    om, oi = c2slots.orig_map(s, asm, ins)
    if not s["fn"].get("ebp"):
        try:
            om = slotwant.merge_orig(om, slotwant.orig_keys_ourdepth(s, asm, ins))
        except (KeyError, ValueError):
            pass
    try:
        oi["frames"] = (slotwant.our_frame(asm, s["func"]), slotwant.frame_alloc([(mn, ops) for _, mn, ops in ins]))
    except (KeyError, ValueError):
        oi["frames"] = (None, None)
    out, agree, moves = [], 0, []
    for i, (o, n, t) in sorted(om.items(), key=lambda kv: kv[1][0]):
        nm = c2slots_ename(s, i)
        L = s["listing"].get(i) or {}
        if (model and res["offs"].get(i) == o) or L.get("loff") == o:
            agree += 1
            continue
        if s["elems"][i].get("param"):
            out.append((nm, o, "a parameter: its home is fixed, not derived"))
            continue
        out.append((nm, o, "%d of %d votes%s" % (n, t, "" if 2 * n > t else ": split, not derived")))
        if 2 * n > t:
            moves.append((len(out) - 1, i, o, n))
    # Two derived moves onto overlapping bytes of elements that are live at the same time in our compile can never
    # both apply (the DLL refuses the layout `overlap`), and the refusals hide which line is the useful one. The
    # original has them in one slot because its elements share a colour (one variable, scopes that end): a source
    # lever, not a slot choice. Keep the best-voted move per overlapping group, skip the others with the reason.
    # M&B 0x42a480: _t$, _tmp$ and $T98787 all derived to -32996 (the original's shared slot), every one refused.
    E = s["elems"]

    def conf(x, y):
        return E[x].get("never") or E[y].get("never") or y in (E[x].get("lod") or ()) or x in (E[y].get("lod") or ())
    kept = []
    for k, i, o, n in sorted(moves, key=lambda m: (-m[3], m[0])):
        sz = E[i].get("size") or 4
        hit = next(((j, oj) for _, j, oj, _n in kept if o < oj + (E[j].get("size") or 4) and oj < o + sz and conf(i, j)),
                   None)
        if hit:
            nm, o_, note = out[k]
            hn, hs = c2slots_ename(s, hit[0]), E[hit[0]].get("size") or 4
            if hit[1] == o:
                why = ("the original has it at %d with %s (%d bytes at %d), which ours keeps live at the same time (the "
                       "original shares that slot: one variable or a scope there, a source lever; `cjoin` is refused "
                       "conflict; slotwant --want with:%s,%s)" % (o, hn, hs, hit[1], nm, hn))
                import c2ffollow
                c2ffollow.note_conflict(nm, hn, o)
            else:
                # A partial overlap is no colouring at all: a colour's members share its base, so two elements at
                # different offsets whose bytes meet are in different colours that overlap. The original's element
                # at the lower offset is smaller than ours (or one reading is off). M&B 0x51a420: _pt$ (16 bytes,
                # vector4) at -52 and _pos$ at -44: the original's pt is an 8-byte pair, in this's colour (frame 60).
                lo, lo_o, lo_s = (nm, o, sz) if o < hit[1] else (hn, hit[1], hs)
                gap = abs(hit[1] - o)
                mates = [c2slots_ename(s, j) for j, v in om.items() if v[0] == lo_o and c2slots_ename(s, j) != lo]
                wants = " ".join((["--want frame=%d" % oi["frames"][1]] if (oi.get("frames") or (0, 0))[1] else []) +
                                 (["--want with:%s,%s" % (lo, mates[0])] if mates else [])) or "--diag"
                import c2ffollow
                if mates:
                    c2ffollow.note_conflict(lo, mates[0], lo_o, ["frame=%d" % oi["frames"][1]]
                                            if (oi.get("frames") or (0, 0))[1] else [])
                why = ("the original has it at %d and %s (%d bytes) at %d: their bytes overlap at different offsets, "
                       "which no colouring makes (a colour's members share its base; not a `cjoin`, and ours keeps "
                       "them live at the same time); the original's %s is at most %d bytes (ours %d): its type or "
                       "size differs, a source question: slotwant %s (its model's size:%s edits)" % (
                           o, hn, hs, hit[1], lo, gap, lo_s, wants, lo))
            out[k] = (nm, o_, "%s; not derived: %s" % (note, why))
        else:
            kept.append((k, i, o, n))
    oi["seen"], oi["agree"], oi["om"] = len(om), agree, om
    return out, oi


# ---------------------------------------------------------------------------------- colour order / width
# docs/c2/c2force.md "Colours". `corder FUNC A < B [< ..]`: the colours holding A, B, .. take the positions they occupy
# in the address order of the chain (A's slot below B's); `cwidth FUNC VAR N`: VAR's colour gets allotemp alignment
# N (its slot aligned to N, its size rounded up to N). At ColorStackElements after the colour sort (13.10).
KLINE = re.compile(r"^# c2force (\d+) (applied|same|refused) (\S+) (corder|cwidth|pad|csplit|cjoin) ?(.*)$")
PADNOTE = ("PAD (TEST ONLY): a pad line put a hole in the frame. A hole is not one of c2's choices, so this compile is "
           "NOT an equivalent and NOT a match, whatever its bytes: it only tests a reading of the original's frame.")


def parse_pad(text):
    """pad:OFF=N -> (OFF, N)."""
    m = re.fullmatch(r"pad:(-?(?:0x[0-9a-fA-F]+|\d+))=(\d+)", text)
    if not m:
        sys.exit("c2force: --force %r: want pad:OFF=N (OFF the listing's offset, N bytes)" % text)
    return int(m.group(1), 0), int(m.group(2))


def resolve_pad(s, off, n):
    """(element name for the DLL's `pad FUNC VAR N`, note) or (None, why): the colour whose growth by N bytes puts the
    hole right below frame offset OFF (listing coordinates). An ESP frame allocates from the top colour down with
    members at a colour's base, so the colour wholly below OFF with the highest top grows (its hole is at its top);
    an EBP frame puts members at a colour's top, so the colour at or above OFF with the lowest base grows (its hole
    at its bottom). Either way everything below the hole moves N bytes further down."""
    if s is None:
        return None, "the packer never ran (no local frame elements)"
    els, cols, npar = s["elems"], s["obs"]["cols"], s["fn"].get("nparams") or 0
    ext = []
    for c in cols:
        if c["c"] < npar or not c["members"] or c["base"] is None:
            continue
        mem = [(m[0], m[1]) if isinstance(m, (list, tuple)) else (m, c["base"]) for m in c["members"]]
        lo_ = min(o for _, o in mem)
        hi_ = max(o + int((els.get(i) or els.get(str(i)))["size"]) for i, o in mem)
        ext.append((lo_, hi_, dict(c, members=[i for i, _ in mem])))
    if s["fn"].get("ebp"):
        up = [x for x in ext if x[0] >= off]
        if not up:
            return None, "noboundary (no local colour at or above %d)" % off
        b, t, c = min(up, key=lambda x: x[0])
    else:
        lo = [x for x in ext if x[1] <= off]
        if not lo:
            return None, "noboundary (no local colour wholly below %d)" % off
        b, t, c = max(lo, key=lambda x: x[1])
    m = min(c["members"], key=int)
    return "@%d" % int(m), "colour %d at %d..%d (%s), %d bytes" % (c["c"], b, t, c2slots_ename(s, m), n)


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


def pad_lines(pdirs):
    """The user's form `pad FUNC OFF N` (pdirs: (FUNC, OFF, N, resolved VAR or None))."""
    return ["pad %s %d %d" % d[:3] for d in pdirs]


def colour_log(log):
    ev = collections.defaultdict(list)
    for ln in log.splitlines():
        m = KLINE.match(ln) if ln.startswith("# c2force ") else None
        if m:
            ev[int(m.group(1))].append(dict(what=m.group(2), func=m.group(3), kind=m.group(4),
                                            text=re.sub(r"^: ", "", m.group(5))))
    return ev


def report_colours(kdirs, base, ev, echo, fname, dead=None):
    dead = set() if dead is None else dead
    counts = collections.Counter()
    for k, (f, kind, rest) in enumerate(kdirs):
        head = "  %s %-22s" % (kind, rest)
        if echo.get(base + k) in ("unsupported", "bad"):
            print(head + " BAD directive (the DLL could not read it)")
            counts["bad"] += 1
            dead.add(base + k)
            continue
        es = ev.get(base + k, [])
        if not es and kind in ("csplit", "cjoin"):
            print(head + " not reached: colorElemental coloured no element named %s (a parameter, an element a "
                  "parameter's home took, a name of no element, or no local frame elements)" % rest.replace(" ", " / "))
            counts["not reached"] += 1
            dead.add(base + k)
            continue
        if not es:
            print(head + " not reached: the packer never ran for %s (no local frame elements, or not compiled)" % f)
            counts["not reached"] += 1
            dead.add(base + k)
            continue
        e = es[-1]
        print(head + " %s  %s" % ({"applied": "applied ", "same": "applied ", "refused": "REFUSED "}[e["what"]],
                                  ("already: " if e["what"] == "same" else "") + e["text"].strip()))
        counts["refused" if e["what"] == "refused" else "applied"] += 1
        if e["what"] == "refused":
            dead.add(base + k)
            if kind == "cjoin" and re.search(r"\b(conflict|size)\b", e["text"]):
                # c2's own tests refused the colour: no colouring of our elements joins them (M&B 0x51a420's
                # `cjoin _pt$ _pos$`: the original never shared them, its pt is smaller)
                a_, b_ = rest.split()[:2]
                print("      (colorElemental's own %s test: no colouring of our elements puts them together, so the "
                      "original's liveness, scopes or sizes differ: a source question; `slotwant.py SRC --func %s "
                      "--asm-vs ORIG --diag` gives the wants the original's offsets show (its frame; which elements "
                      "share), then `--want` them (with:%s,%s if the original really shares them at one offset; "
                      "partly overlapping offsets mean a smaller element, not a share): the model's edits and the "
                      "source levers)" % ("conflict" if "conflict" in e["text"] else "size", fname, a_, b_))
    return counts


def report_pads(pdirs, base, ev, echo, dead):
    """One line per pad directive (index base + k); -> (Counter, any applied). An applied pad counts as `test-only
    pad`, never as `applied`: a check that wants every directive applied (M&B's c2force_chk) then fails on it."""
    counts, any_ = collections.Counter(), False
    for k, (f, off, n, r) in enumerate(pdirs):
        head = "  pad %-6s %-3d" % (off, n)
        if echo.get(base + k) in ("unsupported", "bad"):
            print(head + " BAD directive (the DLL could not read it)")
            counts["bad"] += 1
            dead.add(base + k)
            continue
        if r[0] is None:
            print(head + " REFUSED  %s" % r[1])
            counts["refused"] += 1
            dead.add(base + k)
            continue
        es = ev.get(base + k, [])
        if not es:
            print(head + " not reached: the packer never ran for %s" % f)
            counts["not reached"] += 1
            dead.add(base + k)
            continue
        e = es[-1]
        if e["what"] == "applied":
            print(head + " TEST ONLY %s: %s (a hole: never an equivalent)" % (r[1], e["text"].strip()))
            counts["test-only pad"] += 1
            any_ = True
        else:
            print(head + " REFUSED  %s: %s" % (r[1], e["text"].strip()))
            counts["refused"] += 1
            dead.add(base + k)
    return counts, any_


def derive_colours(s, om, fname, widths=(2, 4, 8), name=None, up=False):
    """[(fname, kind, rest, note)]: colour directives that put our local colours where the original's are, from the
    original's offset per element (derive_slots' map): a colour's original base is its members' (majority of the
    well-voted ones; a member's place in its colour as ours). cwidth N where our base is the original's plus 1..N-1 and
    the original's is N-aligned for a colour smaller than N (13.10's unaligned 1-byte colour: M&B 0x4b9110); corder for
    the colours whose address order differs (the chain without the ends already in place). Colours whose members
    disagree, or that share an original base, are left out. x64 passes widths up to 16 (its cap) and `name`, the
    directive name of an element (the DLL's stem `x$` for the listing's `x$1`), and up=True: its frame grows upward
    (allotemp rounds a widened colour's base up, so ours sits 1..N-1 below the original's)."""
    npar = s["fn"].get("nparams") or len(s.get("params") or [])
    cols = [c for c in s["obs"]["cols"] if c["c"] >= npar and c["base"] is not None]
    est, rep = {}, {}
    for c in cols:
        votes = collections.Counter()
        best = None
        for i, off in c["members"]:
            v = om.get(i)
            if v is None or off is None or not 2 * v[1] > v[2]:
                continue
            votes[v[0] - (off - c["base"])] += v[1]
            if best is None or v[1] > best[1]:
                best = (i, v[1])
        if votes:
            (b, n), = votes.most_common(1)
            if 2 * n > sum(votes.values()):
                est[c["c"]], rep[c["c"]] = b, best[0]
    out = []
    size = {c["c"]: max(s["elems"][i]["size"] or 0 for i, _ in c["members"]) for c in cols}
    base = {c["c"]: c["base"] for c in cols}
    cmem = {c["c"]: c["members"] for c in cols}
    shift = 0                               # up: what the colours widened so far add below the next one
    # the DLL refuses a width above the function's alignment cap (FUNC+cap, else the default: 4 on x86) `align`, as
    # allotemp would cut it to the cap: no such line is derived (M&B 0x52b5c0 `_this$ 8`, 0x4b5c30 `_total$ 8`)
    cap = s["fn"].get("cap") or s["fn"].get("capdef") or 4
    skipped = []
    for c, b in sorted(est.items(), key=lambda kv: base[kv[0]] if up else kv[0]):
        ob = base[c]
        if up:                              # our base once the colours widened below it pushed it up (allotemp's rounding)
            al = max((1 << (s["elems"][i].get("align") or 1) - 1) for i, _ in cmem[c])
            ob = -(-(base[c] + shift) // al) * al
        for n in widths:
            if size[c] < n and b % n == 0 and ob % n and ((b - n < ob < b) if up else (b < ob < b + n)):
                nm = (name or c2slots_ename)(s, rep[c])
                if n > cap:
                    skipped.append("%s %d: not derived, %d is above the function's alignment cap %d (colour %d at %d, "
                                   "the original's at %d)" % (nm, n, n, cap, c, base[c], b))
                    est[c] = base[c]            # not an order difference either
                    break
                out.append((fname, "cwidth", "%s %d" % (nm, n), "colour %d (%d bytes) at %d, the original's at %d" % (
                    c, size[c], base[c], b)))
                if up:
                    shift = b - base[c]
                est[c] = b if up else base[c]   # in place once widened: not an order difference
                break
    dup = collections.Counter(est.values())
    ok = [c for c in est if dup[est[c]] == 1]
    ours = sorted(ok, key=lambda c: base[c])
    want = sorted(ok, key=lambda c: est[c])
    if ours != want:
        i = 0
        while i < len(want) and want[i] == ours[i]:
            i += 1
        j = 0
        while j < len(want) - i and want[-1 - j] == ours[-1 - j]:
            j += 1
        ch = want[i:len(want) - j]
        if len(ch) >= 2:
            out.append((fname, "corder", " < ".join((name or c2slots_ename)(s, rep[c]) for c in ch),
                        "colours %s by the original's offsets %s (ours %s)" % (
                            " ".join(map(str, ch)), " ".join(str(est[c]) for c in ch), " ".join(str(base[c]) for c in ch))))
    out += [(fname, "skip", "cwidth " + x, "") for x in skipped]
    return out


def derive_members(s, om, fname):
    """[(kind, rest, note)]: colour-membership candidates (csplit / cjoin) from the original's offset per element
    (derive_slots' map, well-voted members only): a member of one of our local colours that the original has at
    another offset than the colour's other members (the colour's majority) is a `csplit` candidate (the original has
    it in a colour of its own, or in another); two of our local colours whose members all sit at one offset in the
    original are a `cjoin` candidate. Candidates only: derive_member_search keeps the ones that bring the forced code
    closer."""
    npar = s["fn"].get("nparams") or len(s.get("params") or [])
    cols = [c for c in s["obs"]["cols"] if c["c"] >= npar and c["base"] is not None]
    out, est = [], {}
    for c in cols:
        good = [(i, om[i][0] - (off - c["base"])) for i, off in c["members"]
                if off is not None and om.get(i) is not None and 2 * om[i][1] > om[i][2]]
        if not good:
            continue
        votes = collections.Counter(b for _, b in good)
        (b, n), = votes.most_common(1)
        if len(votes) == 1:
            est[c["c"]] = (b, good[0][0])
        elif 2 * n > len(good):
            est[c["c"]] = (b, next(i for i, x in good if x == b))
        if len(votes) > 1:      # the group of the colour's first member (element numbers are the visiting order:
            first = min(int(i) for i, _ in c["members"])  # it opened the colour) stays; each other group's first
            stay = next((x for i, x in good if int(i) == first), b)   # member is split off (the rest of its group
            for x in sorted(set(votes) - {stay}):                     # then finds that newer colour by itself)
                i = min((i for i, y in good if y == x), key=int)
                out.append(("csplit", c2slots_ename(s, i), "%s is at %d in the original, colour %d's first member at "
                            "%s" % (c2slots_ename(s, i), om[i][0], c["c"], stay)))
    by = collections.defaultdict(list)
    for c, (b, i) in est.items():
        by[b].append((c, i))
    for b, cs in sorted(by.items()):
        for (c1, i1), (c2, i2) in zip(cs, cs[1:]):
            out.append(("cjoin", "%s %s" % (c2slots_ename(s, i1), c2slots_ename(s, i2)),
                        "colours %d and %d both at %d in the original" % (c1, c2, b)))
    return out


def derive_member_search(src, cl, keep, func, fname, asm_vs, cands, given, say=print, cap=6):
    """[(fname, csplit|cjoin, rest)]: derive_members' candidates tried one at a time on top of `given` (whole directive
    lines) and the lines kept so far, kept when the forced code comes closer to the original (bdiff, then rdiff); at
    most `cap` trials (one forced compile each)."""
    orig = tsweep.orig_instrs(asm_vs)
    tried, kept, alone, cnt = [], [], [], [0]

    def score_log(lines):
        dirs = [tuple(x.split()[1:4]) for x in lines if x.startswith("reg ")]
        cnt[0] += 1
        log, asm, _ = compile_one(src, cl, os.path.join(keep, "m%d" % cnt[0]), func, dirs,
                                  [x for x in lines if not x.startswith("reg ")])
        L = tsweep.listing_instrs(asm, fname)
        return pscore(L, orig), log

    def score(lines):
        return score_log(lines)[0]
    best = score(list(given))
    say("# colour membership search: %d candidate(s); with the other lines bdiff %d rdiff %d" % (len(cands), best[0],
                                                                                                 best[1]))
    stop = []

    def ev_mb(c):
        kind, rest, note = c
        if out_of_time():
            stop.append(1)
            return None
        return score(list(given) + colour_lines(kept) + ["%s %s %s" % (kind, fname, rest)])

    def take_mb(c, sc):
        nonlocal best
        kind, rest, note = c
        if sc is None:
            return False
        tried.append(rest)
        if sc < best:
            kept.append((fname, kind, rest))
            best = sc
            say("#   %s %s %s   (%s; bdiff %d rdiff %d)" % (kind, fname, rest, note, sc[0], sc[1]))
            return True
        say("#   not kept: %s %s   (%s; bdiff %d rdiff %d)" % (kind, rest, note, sc[0], sc[1]))
        alone.append((sc, "%s %s %s" % (kind, fname, rest)))
        return False
    spec_scan(cands[:cap], ev_mb, take_mb)
    if stop:
        skip_for_budget("the rest of the colour membership search")
    more, best = search_pairs("colour membership search", [(x,) for _sc, x in sorted(alone, key=lambda t: t[0])],
                              lambda: list(given) + colour_lines(kept), best, score_log, say=say)
    return kept + [(fname, x.split()[0], x.split(None, 2)[2]) for x in more]


def fsmatch(want, nm):
    """The DLL's element-name test (c2trace.py fsmatch): the exact listing name, or (no '$' in want, or a '$' only
    at its end) its stem: x, _x and _x$ all name _x$815."""
    if want == nm:
        return True
    if "$" in want and not (want.endswith("$") and want.index("$") == len(want) - 1 and not want.startswith("$")):
        return False
    a = (want[1:] if want.startswith("_") else want).split("$")[0]
    b = nm[1:] if nm.startswith("_") else nm
    return b.split("$")[0] == a and b[len(a):len(a) + 1] == "$"


def expand_sswap(s, f, a, b):
    """`sswap FUNC A B` -> the two slot lines (A at B's offset, B at A's) on the layout snapshot s, or exit."""
    import c2slots
    if s is None:
        sys.exit("c2force: sswap %s %s: the packer never ran for %s" % (a, b, f))

    def find(v):
        hits = []
        for i in s["elems"]:
            nm = c2slots.ename(s, i)
            st = lambda x: x.lstrip("_").split("$")[0]
            if v == nm or ("$" not in v.rstrip("$") and st(v) == st(nm)) or v == "@%s" % i:
                off = (s["listing"].get(i) or {}).get("loff")
                hits.append((nm, off))
        if len(hits) != 1 or hits[0][1] is None:
            sys.exit("c2force: sswap %s: %s" % (v, "no frame element of that name" if not hits else
                                                 "ambiguous: %s (give the listing name or @IDX)" % " ".join(h[0] for h in hits)
                                                 if len(hits) > 1 else "no listing offset"))
        return hits[0]
    (na, oa), (nb, ob) = find(a), find(b)
    return [(f, na, ob), (f, nb, oa)]


def pair_slots(src, cl, keep, func, fname, sdirs, more, say=print):
    """Derive support for two elements that trade slots: the derived slot lines are compiled alone (with `more`, the
    colour and swap lines) and every line refused `overlap` by an element X that has no line, sits in the wanted
    slot and (moved into the slot VAR leaves) would vacate it, gets the partner line `slot FUNC X <VAR's offset>`:
    the pair is checked as one layout by the DLL, and the pair is kept only if both lines then apply.
    -> the partner lines to add."""
    lines = ["slot %s %s %d" % d for d in sdirs]
    log, _, _ = compile_one(src, cl, os.path.join(keep, "pair0"), func, [], lines + list(more))
    ev = slot_log(log)
    stem = lambda x: x if x.startswith("$") else x.lstrip("_").split("$")[0]    # _po$104354, _po$, po: one element
    have = {stem(d[1]) for d in sdirs} | {d[1] for d in sdirs}
    add = []
    for k, (f, v, off) in enumerate(sdirs):
        e = (ev.get(k) or [{}])[-1]
        if e.get("what") != "refused" or not (e.get("why") or "").startswith("overlap"):
            continue
        m = re.match(r"overlap \((\S+?) at (-?\d+) size (\d+)", e["why"])
        if not m or m.group(1) in have or stem(m.group(1)) in have or "(moved)" in e["why"] or \
                any(x[1] == m.group(1) for x in add):
            continue
        x, xo = m.group(1), int(m.group(2))
        if xo != off or e.get("off") is None:
            continue
        add.append((fname, x, e["off"]))
    if not add:
        return []
    log, _, _ = compile_one(src, cl, os.path.join(keep, "pair1"), func, [], lines + ["slot %s %s %d" % d for d in add] +
                            list(more))
    ev = slot_log(log)
    keep_ = []
    for k, d in enumerate(add):
        e = (ev.get(len(sdirs) + k) or [{}])[-1]
        if e.get("what") == "applied":
            keep_.append(d)
            say("#   slot %s %s %d   (pair: the partner of a line refused overlap; the two trade slots as one layout)"
                % d)
        else:
            say("#   no pair: slot %s %s %d refused too (%s)" % (d + (e.get("why") or "not reached",)))
    return keep_


def c2slots_ename(s, i):
    """The name a derived slot / colour line gives element i: its listing name, or `@IDX` when that name would
    match another element as well (the DLL refuses such a line `ambiguous`; two elements printed alike)."""
    import c2slots
    nm = c2slots.ename(s, i)
    if sum(fsmatch(nm, c2slots.ename(s, j)) for j in s["elems"]) > 1:
        return "@%d" % i
    return nm


def report_slots(sdirs, base, ev, echo, s0, fname, dead=None):
    """Print one line per slot directive (index base + k); -> Counter of outcomes. Indices of directives that did
    nothing (bad, not reached, refused) are added to `dead`."""
    dead = set() if dead is None else dead
    counts = collections.Counter()
    for k, (f, v, off) in enumerate(sdirs):
        es = ev.get(base + k, [])
        head = "  slot %-12s %-6s" % (v, off)
        if echo.get(base + k) in ("unsupported", "bad"):
            print(head + " BAD directive (the DLL could not read it)")
            counts["bad"] += 1
            dead.add(base + k)
            continue
        if not es:
            why = ("the packer coloured nothing for %s (its only frame elements are parameters: StackPacking returns "
                   "before ColorStackElements; or not compiled)" % f if f == fname and s0 == "x64" else
                   "the packer never ran for %s (no local frame elements: parameters only, or not compiled)" % f
                   if f == fname and s0 is None else "%s was not compiled (or another name)" % f if f != fname else
                   "not seen (the function's packing ran without reaching ColorStackElements' exit)")
            print(head + " not reached: " + why)
            counts["not reached"] += 1
            dead.add(base + k)
            continue
        e = es[-1]
        if e["what"] == "applied":
            print(head + " applied  %s (elem %d, %d bytes): %s -> %s, in the slot at %s (%d bytes)" % (
                e["name"], e["elem"], e["size"], e["off"], e["to"], e["slot"][0], e["slot"][1]))
        elif e["what"] == "same":
            print(head + " applied  %s (elem %d): already at %s (the packer's own choice)" % (e["name"], e["elem"], e["off"]))
        else:
            # the element, its size, where it stays and where it was wanted: an overlap names every element live at
            # the same time on those bytes (each with its offset and size, `(moved)` for one another line moves)
            print(head + " REFUSED  %s%s: %s" % (e["name"], " (elem %d%s, kept at %s%s)" % (
                e["elem"], ", %d bytes" % e["size"] if e.get("size") is not None else "", e["off"],
                "; wanted %s..%s" % (e["want"], e["want"] + e["size"] - 1) if isinstance(e.get("want"), int) and
                e.get("size") else "") if e["elem"] >= 0 else "", e["why"]))
        counts["refused" if e["what"] == "refused" else "applied"] += 1
        if e["what"] == "refused":
            dead.add(base + k)
    return counts


# ---------------------------------------------------------------------------------- schedule (T32 M4)
# docs/c2/c2force.md "Schedule". `order FUNC R L1 < L2 [< ..]`: in scheduling region R (c2sched.py's region number),
# the DAG nodes of lexical index L1, L2, .. (c2sched's `lex`) issue in that order wherever the DAG lets them: when the
# scheduler picks a node with an earlier node of its chain unissued and ready, that one issues instead.
OLINE = re.compile(r"^# c2force (\d+) (applied|refused) (\S+) r (\d+) lex (\d+) < (\d+)(?:: (.*))?$")
PLINE = re.compile(r"^# c2force pick (\S+) (\d+) (\d+)$")
HLINE = re.compile(r"^# c2force (\d+) (held|hold) (\S+) r (\d+) lex (\d+) for (\d+): (?:issued lex (\d+)|(.*))$")


class Hold(list):
    """The chain of a `hold FUNC R L1 < L2 ..` directive: an order chain whose later nodes wait for its earlier ones
    (the DLL issues another ready node while an earlier one is not ready). A plain list is an `order` chain."""


def parse_order(text):
    """order:R:L1<L2[<..] -> (R, [L1, L2, ..]); hold:R:L1<L2[<..] -> (R, Hold([..]))."""
    m = re.fullmatch(r"(order|hold):(\d+):(\d+(?:<\d+)+)", text)
    if not m:
        sys.exit("c2force: --force %r: want order:R:L1<L2[<..] or hold:R:L1<L2[<..] (region R, c2sched's lex numbers)"
                 % text)
    ch = [int(x) for x in m.group(3).split("<")]
    return int(m.group(2)), (Hold(ch) if m.group(1) == "hold" else ch)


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


# {directive index: the refused pairs' lines and the dagdiff's BLOCKS edges} of the order chains the last report
# printed REFUSED or PARTLY (report_orders): the comment of a chain --write-directives trims
ORDERWHY = {}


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
                f.writelines("#   %s\n" % y for y in ORDERWHY.get(k, []))
        f.writelines(extra)
    print("# %s rewritten: %d directive(s) that did nothing left out (refused or not reached; kept as `# REFUSED:` "
          "comments with the reason)%s" % (path, len(dead), ", %d applied in part trimmed or left out" % len(fix)
                                           if fix else ""))


def trim_partly(src, cl, keep, func, fname, lines, flines, dead, L1, say=print):
    """The directives the report called PARTLY (an order chain with refused pairs, an fpreg or spill that held for
    some pieces only), so the written file has none: each is left out if the forced code is the same without it,
    else (an order chain) cut to the part that applied (its runs of applied pairs; the chain without the nodes that
    waited, the first of each refused pair; without each refused pair's second node: sched.c `args` 4<6<2 -> 4<2:
    what the chain forced is 4 before 2, and the run 4<6 alone leaves 2 first); each trial is one forced compile,
    kept only when it gives the same instructions as the forced compile (L1; a match or not) and the trimmed chain's
    pairs all hold. A directive no trial can replace stays, with a note (M&B's c2force_chk fails a PARTLY line:
    0x4e85d0's chain pair 16<15, not ready). Past the --budget deadline no trial is started. `lines` / `flines`:
    every directive as compiled / as the file has it (index = directive index). -> ({index: replacement lines ([] =
    left out)}, True when the last compile that held was of the whole result: the written set is verified)."""
    import itertools
    fix, num, ok = {}, itertools.count(1), [None]

    def same(cand):
        ls = [y for k, x in enumerate(lines) if k not in dead for y in cand.get(k, [x])]
        log, asm, _ = compile_one(src, cl, os.path.join(keep, "t%d" % next(num)), func,
                                  [tuple(x.split()[1:4]) for x in ls if x.startswith("reg ")],
                                  [x for x in ls if not x.startswith("reg ")])
        L = tsweep.listing_instrs(asm, fname)
        if list(L) != list(L1) or tsweep.bdiff(L, L1):
            return False
        _, picks = order_log(log)
        for k, rep in cand.items():
            for x in rep:
                m = re.match(r"(?:order|hold) (\S+) (\d+) (.*)", x)
                if m:
                    got = next((v for (fn, rr), v in picks.items() if rr == int(m.group(2)) and
                                fn in (m.group(1), "_" + m.group(1))), None)
                    if chain_bad([int(y) for y in m.group(3).split("<")], got):
                        return False
        return True
    for k in sorted(PARTLY):
        if k in dead:
            continue
        x = flines[k]
        got, forced = PARTGOT.get(k, (None, None))
        # left out entirely: not when the chain forced a pick or held a node (the code then changes without it)
        tries = [[]] if not forced else []
        m = re.match(r"(order|hold) (\S+) (\d+) (.*)", x)
        if m and PARTLY[k]:
            ch, bad = [int(y) for y in m.group(4).split("<")], PARTLY[k]
            line = lambda c: "%s %s %s %s" % (m.group(1), m.group(2), m.group(3), " < ".join(map(str, c)))   # noqa: E731
            # the chain cut at its refused pairs; the chain without the nodes that waited (each refused pair's
            # first: its applied pairs, and the picks they forced past it, kept as one chain); without each refused
            # pair's second node; last, the chain's nodes in the order they issued (every pair holds by construction)
            iss = [[[[y for y in got if y in set(ch)]]]] if got else []     # (one candidate: [[chain]])
            for c in [[chain_runs(ch, set(bad))], [[[y for y in ch if y not in {a_ for a_, _ in bad}]]],
                      [[[y for y in ch if y not in {b_ for _, b_ in bad}]]]] + iss:
                c = [r for r in c[0] if len(r) >= 2]
                if c and [line(r) for r in c] not in tries and [line(r) for r in c] != [x]:
                    tries.append([line(r) for r in c])
        if out_of_time():
            skip_for_budget("trimming %s (kept as it is)" % x)
            continue
        # every trial of this line at once (--jobs); the first in the order above that holds is taken
        res = pmap(same, [{**fix, k: t} for t in tries]) if JOBS[0] > 1 else None
        for q, t in enumerate(tries):
            if res is None and out_of_time():
                skip_for_budget("trimming %s (kept as it is)" % x)
                break
            if (res[q] if res is not None else same({**fix, k: t})):
                fix[k] = t
                ok[0] = dict(fix)
                say("# trimmed a directive applied in part (the forced code holds %s): %s%s" % (
                    "with the part that applied" if t else "without it", x, "".join(" -> " + y for y in t)))
                break
        else:
            say("# WARNING: kept a directive applied in part: the forced code is not the same without it%s: %s" % (
                " or with only the part that applied" if len(tries) > 1 else "", x))
    return fix, ok[0] == fix


def forced_holds(src, cl, keep, func, lines, orig, fname):
    """(bdiff of the compile forced with these directive lines against the original's instructions, the order / hold
    lines whose pairs do not all hold in it: a chain applied in part, which a replay reports PARTLY). --minimize keeps
    a trial only when both are nothing (audit C5: bdiff 0 alone let a shortened chain come out applied in part)."""
    dirs = [tuple(x.split()[1:4]) for x in lines if x.startswith("reg ")]
    log, asm, _ = compile_one(src, cl, keep, func, dirs, [x for x in lines if not x.startswith("reg ")])
    _, picks = order_log(log)
    bad = []
    for x in lines:
        m = re.match(r"(?:order|hold) (\S+) (\d+) (.*)", x)
        if m:
            got = next((v for (fn, rr), v in picks.items() if rr == int(m.group(2)) and
                        fn in (m.group(1), "_" + m.group(1))), None)
            if chain_bad([int(y) for y in m.group(3).split("<")], got):
                bad.append(x)
    return tsweep.bdiff(tsweep.listing_instrs(asm, fname), orig), bad


def swap_lines(xdirs):
    """The T35 kinds' lines and spill's: (FUNC, K) a swap, (FUNC, VAR, st|mem) an fpreg, (FUNC, VAR, "spill") /
    (FUNC, VAR, "unspill")."""
    return ["swap %s %d" % d if len(d) == 2 else "%s %s %s" % (d[2], d[0], d[1]) if is_spill(d) else
            "prio %s %s %s" % (d[0], d[1], d[3]) if is_prio(d) else
            "riscify %s %d %s" % (d[0], d[1], d[3]) if is_riscify(d) else
            "dest %s %d %s" % (d[0], d[1], d[3]) if is_dest(d) else "fpreg %s %s %s" % d for d in xdirs]


def is_fpreg(d):
    return len(d) == 3 and d[2] not in ("spill", "unspill")


def is_prio(d):
    """A pop-order line: (FUNC, VAR, "prio", first|last|before:OTHER|after:OTHER|N) (section "Pop order")."""
    return len(d) == 4 and d[2] == "prio"


def is_spill(d):
    """A spill or an unspill line (both act at SpillObvious' look at a web: section "Spill", "Constants")."""
    return len(d) == 3 and d[2] in ("spill", "unspill")


def forced_score(src, cl, keep, func, fname, orig, dirs, sdirs, cdirs, odirs, kdirs=(), xdirs=(), with_log=False):
    """(bdiff, rdiff) against the original of one compile forced with these directives (an aligned measure: one
    inserted or moved instruction counts where it is, not against every later byte); with_log: ((bdiff, rdiff), the
    compile's trace log)."""
    more = ["slot %s %s %d" % d for d in sdirs] + ["scratch %s %s %s" % d for d in cdirs] + order_lines(odirs) + \
        colour_lines(kdirs) + swap_lines(xdirs)
    log, asm, _ = compile_one(src, cl, keep, func, list(dirs), more)
    L = tsweep.listing_instrs(asm, fname)
    sc = pscore(L, orig)
    return (sc, log) if with_log else sc


SCORER = [None]         # c2fregions.Regions when --score regions is in use (tools/c2fregions.py)


def pscore(L, orig):
    """(bdiff, rdiff) a search judges one trial's listing by: the whole function's (tsweep), or region by region
    (--score regions). The searches compare these; the verdict is always the whole function's bdiff."""
    r = SCORER[0]
    if r is not None and len(orig) == len(r.orig):
        return r.score(L)
    return tsweep.bdiff(L, orig), tsweep.rdiff(L, orig)


KINDS = ("reg", "slot", "scratch", "order", "colour", "swap")     # the order compile_one / forced_score number them in


def noops(cur, log):
    """{(kind, directive index)}: the directives of `cur` (forced_score's lists, numbered in KINDS order) that did
    nothing in the compile that logged `log`: a reg, slot or scratch line refused, not reached or already c2's choice,
    an order / hold chain that forced no pick and held nothing. Leaving such a line out gives the same code (the DLL
    kept c2's own choice), so drop_worse needs no compile to know it. Other kinds are never counted as no-ops."""
    out, base = set(), 0
    rev, _echo = force_log(log)
    sev, cev = slot_log(log), scratch_log(log)
    oev, _ = order_log(log)
    for kind in KINDS:
        for k, d in enumerate(cur[kind]):
            i = base + k
            if kind == "reg":
                nop = all(e["what"] in ("same", "refused") for e in rev.get(i, []))
            elif kind == "slot":
                nop = all(e["what"] in ("same", "refused") for e in sev.get(i, []))
            elif kind == "scratch":
                nop = all(e["what"] == "refused" for e in cev.get(i, []))
            elif kind == "order":
                nop = not any(e["what"] in ("applied", "held") for e in oev.get(i, []))
            else:
                nop = False
            if nop:
                out.add((kind, i))
        base += len(cur[kind])
    return out


def not_ready_pairs(cur, log):
    """{index in cur["order"]: [(A, B, {lex A waits on})]}: the pairs of each order chain the compile refused
    not-ready (`lex A waits on unissued lex P,Q`), from the compile's log."""
    base = len(cur["reg"]) + len(cur["slot"]) + len(cur["scratch"])
    oev, _ = order_log(log)
    out = {}
    for k in range(len(cur["order"])):
        for e in oev.get(base + k, []):
            m = re.search(r"not-ready \(lex \d+ waits on unissued lex ([\d,]+)", e.get("why") or "")
            if e["what"] == "refused" and m:
                out.setdefault(k, []).append((e["a"], e["b"], {int(x) for x in m.group(1).split(",")}))
    return out


def dag_after(reg, x):
    """The lex numbers that wait on lex x in a schedwant Region's DAG (its successors, transitively; dag_preds'
    edges: breakable ones do not hold)."""
    succ = collections.defaultdict(set)
    for b, ps in dag_preds(reg).items():
        for a in ps:
            succ[a].add(b)
    seen, todo = set(), [x]
    while todo:
        for y in succ.get(todo.pop(), ()):
            if y not in seen:
                seen.add(y)
                todo.append(y)
    return seen


def hold_pairs(chains, refused, dags):
    """The `hold R A < B` lines worth a trial for order chains with pairs refused not-ready: a pair whose waiting node
    A, and every unissued node P it waits on, is not a DAG successor of B. Holding B back then lets c2 issue P, and A
    after it; a P that waits on B can never come first (the DLL refuses such a hold: `it waits on this node through
    the DAG`). M&B 0x51a420 needed `hold 9 2<4` and `hold 9 3<4` where its order chain's pairs were refused.
    `chains`: [(func, region, chain)], `refused`: not_ready_pairs, `dags`: {region: (Region, want)}.
    -> [(func, region, Hold([A, B]))]."""
    out = []
    for k, (f, r, ch) in enumerate(chains):
        if isinstance(ch, Hold) or k not in refused:
            continue
        d = (dags or {}).get(r)
        for a_, b_, ps in refused[k]:
            if b_ in ps:                            # A waits on B itself: no hold can put A first
                continue
            if d is not None and d[0] is not None:
                after = dag_after(d[0], b_)
                if a_ in after or ps & after:
                    continue
            h = (f, r, Hold([a_, b_]))
            if h not in out:
                out.append(h)
    return out


def drop_worse(src, cl, keep, func, fname, asm_vs, dirs, sdirs, cdirs, odirs, der, kdirs=(), say=print, per_line=4,
               xdirs=(), fixes=None, dags=None, hold=True, dropped=None):
    """The derived directives of a kind (`der`: what this run derived, per kind) are left out when the forced code is
    closer to the original without them (bdiff, then rdiff: aligned scores). Kinds are tried downstream first (order,
    scratch, slot, reg: leaving out a later kind never invalidates the names an earlier one derived); a kept order or
    slot kind of 2..per_line lines is then tried line by line the same way, and so is each kept reg line of a guess:
    2..per_line `VAR#k` lines for one name (reg_targets names every web of that name in the register it moves off,
    since it cannot tell which one the original moved). Every leaving-out is printed as a WARNING
    naming the lines. M&B 0x51ee80: an order chain derived through a mislocated lex (the original's load folded into a
    cmp after scheduling) took the forced code from 0 to 4 (bdiff) and nothing said so. `fixes` ({derived order
    directive: the same chain closed over the DAG predecessors it waits on}, derive_orders): those closed chains are
    tried first, and kept unless worse. Then the pairs of derived chains refused not-ready whose blocking nodes do not
    wait on the later node get `hold` lines (hold_pairs; `dags` from the order derive), kept when bdiff + rdiff drops,
    else the refused chains as hold. A kind or line whose every directive did nothing in the best compile so far
    (noops: refused, not reached, c2's own choice) is not compiled again: leaving it out gives the same code. Past the
    --budget deadline no further trial is started. hold=False (--target upstream4, whose replay has no `hold`): no
    chain is turned into hold lines; each hold line that would have been tried is noted instead, and the chain goes
    through the leave-out trials as an order line. `dropped`, a list, gets (line, [why]) for each line this left out
    or did not try (the file's `# dropped:` comments). -> the lists, as kept."""
    orig = tsweep.orig_instrs(asm_vs)
    cur = {"reg": list(dirs), "slot": list(sdirs), "scratch": list(cdirs), "order": list(odirs), "colour": list(kdirs),
           "swap": list(xdirs)}
    import itertools
    num = itertools.count(1)
    last = [None]
    memo = {}           # the trials' lines -> (score, log): a trial compiled ahead (score_many) is not compiled again

    def key(c):
        return tuple(["reg %s %s %s" % d for d in c["reg"]] + ["slot %s %s %d" % d for d in c["slot"]] +
                     ["scratch %s %s %s" % d for d in c["scratch"]] + order_lines(c["order"]) +
                     colour_lines(c["colour"]) + swap_lines(c["swap"]))

    def run(cw):
        c, what = cw
        k = next(num)
        progress("check %d: %s" % (k, what))
        return forced_score(src, cl, os.path.join(keep, "trial%d" % k), func, fname, orig, c["reg"], c["slot"],
                            c["scratch"], c["order"], c["colour"], c["swap"], with_log=True)

    def score(c, what):
        if key(c) not in memo:
            memo[key(c)] = run((c, what))
        sc, log = memo[key(c)]
        last[0] = log
        return sc

    def score_many(cws):
        """The trials that the next steps may need, compiled ahead together (--jobs at once): each step then reads
        its score from memo; a step whose state changed meanwhile compiles its own trial as before."""
        todo, seen = [], set()
        for c, w in cws:
            if key(c) not in memo and key(c) not in seen:
                seen.add(key(c))
                todo.append((c, w))
        if len(todo) > 1 and JOBS[0] > 1:
            for (c, w), r in zip(todo, pmap(run, todo)):
                memo[key(c)] = r
    best = score(cur, "every derived directive")
    blog = last[0]
    say("# derived directives checked against leaving each kind out: with all of them bdiff %d rdiff %d" % best)
    text = {"reg": lambda d: "reg %s %s %s" % d, "slot": lambda d: "slot %s %s %d" % d,
            "scratch": lambda d: "scratch %s %s %s" % d, "order": lambda d: order_lines([d])[0],
            "colour": lambda d: colour_lines([d])[0], "swap": lambda d: swap_lines([d])[0]}
    fixes = fixes or {}
    fk = lambda d: (d[0], d[1], tuple(d[2]))     # noqa: E731  (an order directive's chain is a list)
    fx = lambda d: fixes.get(fk(d), d)           # noqa: E731
    stopped = []

    def budget(what):
        if out_of_time():
            stopped.append(what)
            return True
        return False
    dropped = dropped if dropped is not None else []
    nohold = ("not tried: upstream's replay (--target upstream4) has no hold; the chain stays an order line, kept only "
              "if it brings the code closer, and cut to the part that applies")
    rep = [d for d in der.get("order", []) if fk(d) in fixes and d in cur["order"]]
    if rep and not out_of_time():                   # the closed chains and the same as hold, compiled together
        score_many([(dict(cur, order=[fx(d) for d in cur["order"]]), "the order chains closed over our DAG")] +
                   ([(dict(cur, order=[(d[0], d[1], Hold(d[2])) if fk(d) in {fk(x) for x in rep} else d
                                       for d in cur["order"]]), "the order chains as hold")] if hold else []))
    if rep and not budget("the closed order chains"):
        # a chain with a node before a predecessor it waits on in our DAG (mislocated by the alignment) is closed over
        # those predecessors first, and only then, if that is still worse than without it, dropped below. The closed
        # chain is kept on a tie: every pair of it can hold, so no pair is refused not-ready.
        trial = dict(cur, order=[fx(d) for d in cur["order"]])
        sc = score(trial, "the order chains closed over our DAG")
        if sc <= best:
            say("# order chain(s) closed over the DAG predecessors they wait on (bdiff %d rdiff %d with the derived "
                "chains, %d %d closed):" % (best[0], best[1], sc[0], sc[1]))
            for d in rep:
                say("#   %s -> %s" % (text["order"](d), text["order"](fx(d))))
            der = dict(der, order=[fx(d) for d in der["order"]])
            cur, best, blog = trial, sc, last[0]
        elif not hold:
            say("# order chain(s) closed over the DAG predecessors they wait on: worse (bdiff %d rdiff %d with the "
                "derived chains, %d %d closed), not used; as hold: not tried (--target upstream4)" % (
                    best[0], best[1], sc[0], sc[1]))
            dropped.extend((text["order"]((d[0], d[1], Hold(d[2]))), [nohold]) for d in rep)
        elif not budget("the closed chains as hold"):
            say("# order chain(s) closed over the DAG predecessors they wait on: worse (bdiff %d rdiff %d with the "
                "derived chains, %d %d closed), not used" % (best[0], best[1], sc[0], sc[1]))
            # the same chains as `hold`: a later node waits while an earlier one is not ready, and c2 issues other
            # ready nodes meanwhile (instead of the closure's fixed place for the predecessors)
            hd = {fk(d): (d[0], d[1], Hold(d[2])) for d in rep}
            trial = dict(cur, order=[hd.get(fk(d), d) for d in cur["order"]])
            sc = score(trial, "the order chains as hold")
            if sc < best:
                say("# order chain(s) with a node before a predecessor it waits on, as hold (bdiff %d rdiff %d as "
                    "order, %d %d as hold):" % (best[0], best[1], sc[0], sc[1]))
                for d in rep:
                    say("#   %s -> %s" % (text["order"](d), text["order"](hd[fk(d)])))
                der = dict(der, order=[hd.get(fk(d), d) for d in der["order"]])
                cur, best, blog = trial, sc, last[0]
            else:
                say("# the same chain(s) as hold: not better (bdiff %d rdiff %d), not used" % sc)
    # pairs of derived chains refused not-ready in the best compile: hold lines for those whose blocking nodes do not
    # wait on the later node (the DLL holds the later node back while c2 issues them); else the whole chain as hold
    mine = [d for d in cur["order"] if d in der.get("order", [])]
    refused = {k: v for k, v in not_ready_pairs(cur, blog).items() if cur["order"][k] in mine}
    hp = hold_pairs(cur["order"], refused, dags)
    # (a pair that is the whole chain is the chain as hold, the second trial; a list compares equal to a Hold)
    hl = [h for h in hp if not any(h[:2] == c[:2] and list(h[2]) == list(c[2]) for c in cur["order"])]
    whole = [k for k in refused if not isinstance(cur["order"][k][2], Hold) and
             any(h[:2] == cur["order"][k][:2] for h in hp)]
    if refused:
        say("# order pairs refused not-ready in the derived chains: %s" % "; ".join(
            "r%d %s" % (cur["order"][k][1], " ".join("%d<%d (lex %d waits on %s)" % (
                a_, b_, a_, ",".join(map(str, sorted(ps)))) for a_, b_, ps in v)) for k, v in sorted(refused.items())))
        if not hp:
            say("#   no hold line: every blocking node waits on the later node through our DAG (a real edge: "
                "`schedwant.py ... --dagdiff` names it)")
    hv = (("hold lines for the refused pairs", cur["order"] + hl, hl),
          ("the refused chains as hold", [(f, r, Hold(ch)) if k in whole else (f, r, ch)
                                          for k, (f, r, ch) in enumerate(cur["order"])], None))
    if not hold:                                    # --target upstream4: noted, not tried
        hn = hl + [(f, r, Hold(ch)) for k, (f, r, ch) in enumerate(cur["order"]) if k in whole]
        if hn:
            say("# hold lines for the refused pairs: not tried (--target upstream4 replays no hold): %s" % "; ".join(
                text["order"](h) for h in hn))
            dropped.extend((text["order"](h), [nohold]) for h in hn)
        hv = ()
    if not out_of_time():
        score_many([(dict(cur, order=o_), lb) for lb, o_, ad in hv if (ad if ad is not None else whole)])
    for label, trial_order, add in hv:
        if not (add if add is not None else whole) or budget(label):
            continue
        trial = dict(cur, order=trial_order)
        sc = score(trial, label)
        if sum(sc) < sum(best):
            say("# %s: bdiff %d rdiff %d -> %d %d, kept:" % (label, best[0], best[1], sc[0], sc[1]))
            for d in (add if add is not None else [trial_order[k] for k in whole]):
                say("#   %s" % text["order"](d))
            if add is not None:
                der = dict(der, order=list(der.get("order", [])) + add)
            else:
                der = dict(der, order=[trial_order[cur["order"].index(d)] if d in cur["order"] else d
                                       for d in der.get("order", [])])
            cur, best, blog = trial, sc, last[0]
            break
        say("# %s: not better (bdiff %d rdiff %d with them, %d %d without), not used" % (
            label, sc[0], sc[1], best[0], best[1]))

    def kind_trial(kind):
        """The trial without the derived lines of kind (None: none, or all of them did nothing in the best compile)."""
        mine = [d for d in der.get(kind, []) if d in cur[kind]]
        nop = noops(cur, blog)
        base = sum(len(cur[k]) for k in KINDS[:KINDS.index(kind)])
        if not mine or all((kind, base + k) in nop for k, d in enumerate(cur[kind]) if d in mine):
            return None
        return dict(cur, **{kind: [d for d in cur[kind] if d not in mine]})
    if not out_of_time():                           # every kind's trial at once (speculative: a drop redoes the rest)
        score_many([(kind_trial(k), "without the derived %s directives" % k) for k in
                     ("order", "scratch", "slot", "colour", "reg", "swap") if kind_trial(k) is not None])
    for kind in ("order", "scratch", "slot", "colour", "reg", "swap"):
        mine = [d for d in der.get(kind, []) if d in cur[kind]]
        if not mine:
            continue
        nop = noops(cur, blog)
        base = sum(len(cur[k]) for k in KINDS[:KINDS.index(kind)])
        idle = [d for k, d in enumerate(cur[kind]) if (kind, base + k) in nop]
        if all(d in idle for d in mine):
            say("# the derived %s directive(s) did nothing in the forced compile (refused, not reached or c2's own "
                "choice): leaving them out gives the same code, not compiled again" % kind)
            continue
        if budget("leaving out the derived %s directives" % kind):
            break
        trial = dict(cur, **{kind: [d for d in cur[kind] if d not in mine]})
        sc = score(trial, "without the derived %s directives" % kind)
        if sc < best:
            say("# WARNING: the derived %s directive(s) made the forced code worse (bdiff %d rdiff %d with them, %d %d "
                "without): dropped:" % (kind, best[0], best[1], sc[0], sc[1]))
            for d in mine:
                say("#   dropped  %s" % text[kind](d))
                dropped.append((text[kind](d), ["made the forced code worse with the other derived %s lines (bdiff %d "
                                                "rdiff %d with them, %d %d without)" % (kind, best[0], best[1], sc[0],
                                                                                         sc[1])]))
            cur, best, blog = trial, sc, last[0]
            continue
        # scratch lines one by one too (up to 2 * per_line): they interact through RegAssign's rotation cursor, and a
        # pick derived from a tied vote can knock later ones off (spore-decomp 0x007d4730: without `t311 eax` alone
        # bdiff 23 -> 21)
        if (kind in ("order", "slot", "colour", "swap") and 2 <= len(mine) <= per_line) or \
                (kind == "scratch" and 2 <= len(mine) <= 2 * per_line):
            if not out_of_time():
                score_many([(dict(cur, **{kind: [x for x in cur[kind] if x != d]}), "without %s" % text[kind](d))
                            for d in mine if not (d in idle and kind != "slot")])
            for d in mine:
                if d in idle and kind != "slot":    # (slot lines are one layout: one that did nothing still counts)
                    continue
                if budget("leaving out each derived %s line" % kind):
                    break
                trial = dict(cur, **{kind: [x for x in cur[kind] if x != d]})
                sc = score(trial, "without %s" % text[kind](d))
                if sc < best:
                    say("# WARNING: the derived line made the forced code worse (bdiff %d rdiff %d with it, %d %d "
                        "without): dropped %s" % (best[0], best[1], sc[0], sc[1], text[kind](d)))
                    dropped.append((text[kind](d), ["made the forced code worse (bdiff %d rdiff %d with it, %d %d "
                                                    "without)" % (best[0], best[1], sc[0], sc[1])]))
                    cur, best, blog = trial, sc, last[0]
        if kind == "reg":
            # a guess (reg_targets): every web of one name in the register it moves off, `VAR#1`, `VAR#2` ... Each is
            # tried alone, since a wrong one can make the code worse while the kind as a whole still helps
            # (spore-decomp 0x00de74c0: `pNode#1 edi` and `pNode#2 edi`; once the DLL counted #k right (audit B3),
            # #2 reached the second web and took the forced code from bdiff 0 to 6). Lines that did nothing are not
            # compiled again (the DLL before B3 never reached `#2`: nothing to try).
            groups = {}
            for d in mine:
                if "#" in d[1]:
                    groups.setdefault((d[0], d[1].split("#")[0]), []).append(d)
            guess = [d for g in groups.values() if 2 <= len(g) <= per_line for d in g if d not in idle]
            if guess and not out_of_time():
                score_many([(dict(cur, reg=[x for x in cur["reg"] if x != d]), "without %s" % text["reg"](d))
                            for d in guess])
            for d in guess:
                if d not in cur["reg"]:
                    continue
                if budget("leaving out each guessed reg line"):
                    break
                trial = dict(cur, reg=[x for x in cur["reg"] if x != d])
                sc = score(trial, "without %s" % text["reg"](d))
                if sc < best:
                    say("# WARNING: the guessed line made the forced code worse (bdiff %d rdiff %d with it, %d %d "
                        "without): dropped %s" % (best[0], best[1], sc[0], sc[1], text["reg"](d)))
                    dropped.append((text["reg"](d), ["a guess among the webs named %s, made the forced code worse "
                                                     "(bdiff %d rdiff %d with it, %d %d without)" % (
                                                         d[1].split("#")[0], best[0], best[1], sc[0], sc[1])]))
                    cur, best, blog = trial, sc, last[0]
    # the pair trials (--pairs): the derived lines of a kind left out above (with their kind, or one at a time) are
    # tried in pairs on top of what is kept: two lines that only help together lose to a third, wrong line in the
    # all-at-once trial and are dropped with it. For reg, first each kept derived line refused `interferes` together
    # with the move of the value that holds its register to the register the refused web kept (a swap). Upstream
    # kinds first; a pair kept takes its lines' `# dropped:` notes back.
    for kind in ("reg", "slot", "colour", "scratch", "order", "swap") if PAIRS[0] > 0 else ():
        out_ = [d for d in der.get(kind, []) if d not in cur[kind]]
        partners = reg_swaps(cur, blog, der.get("reg", []), func, fname) if kind == "reg" else []
        if len(out_) < 2 and not partners:
            continue
        if budget("the %s pair trials" % kind):
            break

        def trial(units, kind=kind):
            c = dict(cur, **{kind: cur[kind] + [u for u in units if u not in cur[kind]]})
            sc = score(c, "pairs: %s" % " + ".join(text[kind](u) for u in units))
            log, base = last[0], sum(len(c[k]) for k in KINDS[:KINDS.index(kind)])
            return sc, lambda u: did_apply(log, base + c[kind].index(u))
        kept, sc = pair_stage("the derived %s lines left out" % kind, out_, best, trial, say=say, partners=partners,
                              text=text[kind])
        if kept:
            cur = dict(cur, **{kind: cur[kind] + [u for u in kept if u not in cur[kind]]})
            best = sc
            score(cur, "the kept pairs")             # (a memo hit: blog for the next kind's partners)
            blog = last[0]
            back = {text[kind](u) for u in kept}
            dropped[:] = [x for x in dropped if x[0] not in back]
            der = dict(der, **{kind: list(der.get(kind, [])) + [u for u in kept if u not in der.get(kind, [])]})
    if stopped:
        skip_for_budget("checking the derived lines (%s)" % "; ".join(stopped))
    return cur["reg"], cur["slot"], cur["scratch"], cur["order"], cur["colour"], cur["swap"]


def reg_swaps(cur, log, mine, func, fname):
    """[(line, move)]: each derived reg line of cur (`mine`) refused `interferes` in the compile that logged `log`,
    with the move that frees its register: the value that holds it (holder: the earlier colouring that took it) to
    the register the refused web kept. Not for a holder a line of cur already names (its line is a choice of its
    own)."""
    rev, _ = force_log(log or "")
    fn = pick_func(rows_of(log, func), func) if log else None
    named_ = {d[1].partition("#")[0] for d in cur["reg"]}
    out = []
    for k, d in enumerate(cur["reg"]):
        if d not in mine:
            continue
        for e in rev.get(k, []):
            if e["what"] != "refused" or not (e["why"] or "").startswith("interferes") or e["had"] == e["want"]:
                continue
            m = re.match(r"(\S+) holds it", holder(fn, e))
            if not m or m.group(1) in named_:
                continue
            nms, _ = reg_targets(fn, m.group(1), e["want"])
            mv = (fname, nms[0], e["had"]) if nms else None
            if mv and (d, mv) not in out:
                out.append((d, mv))
    return out


def minimize(lines, ok, log=print):
    """`lines` without every directive the match does not need (dropped one at a time, greedily: ok(trial) is one
    forced compile), then every order chain shortened node by node the same way. The result still gives ok(). Past
    the --budget deadline no trial is started (what is kept so far still gives ok())."""
    n, memo = [0], {}

    def ok_(trial):
        if tuple(trial) in memo:                    # a later pass may try a set an earlier one tried
            return memo[tuple(trial)]
        if out_of_time():
            raise TimeoutError
        n[0] += 1
        progress("minimize: trial %d" % n[0])
        memo[tuple(trial)] = ok(trial)
        return memo[tuple(trial)]
    try:
        return _minimize(lines, ok_, log)
    except TimeoutError:
        skip_for_budget("the rest of --minimize (the lines kept so far all needed or not tried)")
        return MINIMIZED[0]


MINIMIZED = [None]      # minimize's lines so far (each state gives ok()): what a budget stop returns
MINIMIZE_PASSES = 4     # --minimize: the line pass and the chain pass repeated until a round of both changes nothing


def _minimize(lines, ok, log=print, passes=MINIMIZE_PASSES):
    """The line pass and the chain pass, repeated until neither changes anything (a fixed point: no single line or
    chain node can go), at most `passes` times (audit C5: one greedy pass can keep a line that a later removal made
    unneeded)."""
    MINIMIZED[0] = list(lines)
    for p in range(1, passes + 1):
        before = list(lines)
        lines = _minimize_chains(_minimize_lines(lines, ok, log), ok, log)
        if lines == before:
            log("#   minimize: %d pass(es), the last changed nothing (a fixed point)" % p)
            break
    else:
        log("#   minimize: stopped at the cap of %d passes; the last one still changed the set" % passes)
    return lines


def _minimize_lines(lines, ok, log=print):
    i = 0
    while i < len(lines):
        trial = lines[:i] + lines[i + 1:]
        if ok(trial):
            MINIMIZED[0] = list(trial)
            log("#   not needed: %s" % lines[i])
            lines = trial
        else:
            i += 1
    return lines


def _minimize_chains(lines, ok, log=print):
    for i, x in enumerate(lines):
        m = re.match(r"(order|hold) (\S+) (\d+) (.*)", x)
        if not m:
            continue
        nodes = [y.strip() for y in m.group(4).split("<")]
        j = 0
        while j < len(nodes) and len(nodes) > 2:
            cut = nodes[:j] + nodes[j + 1:]
            trial = lines[:i] + ["%s %s %s %s" % (m.group(1), m.group(2), m.group(3), " < ".join(cut))] + lines[i + 1:]
            if ok(trial):
                nodes, lines = cut, trial
                MINIMIZED[0] = list(trial)
            else:
                j += 1
        if lines[i] != x:
            log("#   shortened: %s -> %s" % (x, lines[i]))
    return lines


# {directive index: refused (A, B) pairs of an order chain, or None for another kind}: what the last report called
# PARTLY (applied in part). With a match, --write-directives trims or drops them (trim_partly).
PARTLY = {}
PARTGOT = {}     # {directive index: (its region's issued order, picks forced + nodes held)} of a PARTLY order chain


def chain_bad(ch, got):
    """The pairs of an order chain that do not hold in an issued order (a missing node counts as not holding)."""
    pos = {x: q for q, x in enumerate(got or ())}
    return [(a_, b_) for a_, b_ in zip(ch, ch[1:]) if a_ not in pos or b_ not in pos or pos[a_] > pos[b_]]


def chain_runs(ch, bad):
    """An order chain cut at its refused pairs: the runs of applied pairs, each of two nodes or more."""
    runs, cur = [], [ch[0]]
    for a_, b_ in zip(ch, ch[1:]):
        if (a_, b_) in bad:
            runs.append(cur)
            cur = [b_]
        else:
            cur.append(b_)
    runs.append(cur)
    return [x for x in runs if len(x) >= 2]


def order_lines(odirs):
    return ["%s %s %d %s" % ("hold" if isinstance(ch, Hold) else "order", f, r, " < ".join(map(str, ch)))
            for f, r, ch in odirs]


def order_log(log):
    """({directive index: [event]}, {(func, region): [issued lex in order]}) from the `# c2force` schedule lines."""
    ev, picks = collections.defaultdict(list), collections.defaultdict(list)
    for ln in log.splitlines():
        if not ln.startswith("# c2force "):
            continue
        m = PLINE.match(ln)
        if m:
            picks[(m.group(1), int(m.group(2)))].append(int(m.group(3)))
            continue
        m = OLINE.match(ln)
        if m:
            k, what, fn, r, a, b, why = m.groups()
            ev[int(k)].append(dict(what=what, func=fn, region=int(r), a=int(a), b=int(b), why=why))
            continue
        m = HLINE.match(ln)
        if m:
            k, what, fn, r, b, x, c, why = m.groups()
            ev[int(k)].append(dict(what=what, func=fn, region=int(r), a=int(x), b=int(b), c=int(c) if c else None,
                                   why=why))
    return ev, picks


def sched_regions(src, cl, keep, fname, asm_vs=None, asm_func=None, lines=()):
    """A traced compile with c2sched's hooks (and the final IL at Encode, which places each node in our listing),
    forced by `lines` (C2FORCE) when given. -> [(region, {lex: text}, traced lex order, wanted lex order or None,
    how)], schedwant's reading of the original's order per region (want_from_listing, else by instruction keys)."""
    import schedwant, c2sched, c2scratch
    os.makedirs(keep, exist_ok=True)
    old = os.environ.pop("C2FORCE", None)
    try:
        if lines:
            path = os.path.join(keep, "c2force.txt")
            with open(path, "w") as f:
                f.writelines(x + "\n" for x in lines)
            os.environ["C2FORCE"] = path
        enc = [h for h in c2scratch.HOOKS if h.startswith("@Encode@")]
        _, _, rc, out, log = c2trace.run_trace(src, c2sched.HOOKS + enc[:1], cl, keep=keep, quiet=True)
    finally:
        os.environ.pop("C2FORCE", None)
        if old is not None:
            os.environ["C2FORCE"] = old
    if rc:
        compile_failed(out, rc, keep)
    funcs = c2sched.parse(log, fname)
    if not funcs:
        return []
    asm = os.path.join(keep, os.path.splitext(os.path.basename(src))[0] + ".asm")
    ours = orig = amap = None
    offmap = {}
    if asm_vs:
        ours = tsweep.listing_instrs(asm, asm_func or fname)
        ours.cs = tsweep.cs_text(ours)
        orig = tsweep.orig_instrs(asm_vs)
        amap = schedwant.anchor_map(ours.cs, orig)
        offmap = schedwant.final_offsets(log, fname, len(c2sched.HOOKS)) if getattr(ours, "addrs", None) else {}
    name, pre, post, regions = funcs[0]
    txt = c2sched.instr_text(pre)
    out = []
    for k, r in enumerate(regions):
        reg = schedwant.Region(r, txt)
        if len(reg.N) < 2:
            continue
        lexo = [reg.N[t]["lex"] for t in reg.order]
        texts = {n["lex"]: c2sched.short(txt.get(t, "?")) for t, n in reg.N.items()}
        want, how = None, None
        if asm_vs:
            w = schedwant.want_from_listing(reg, offmap, ours, orig, amap) if offmap and amap else None
            how = "through our listing"
            if w is None:
                w = schedwant.want_from_orig(reg, orig, ours if amap else None, amap)
                how = "by instruction keys"
            if w is not None:
                want = [reg.N[t]["lex"] for t in w[0]]
        out.append((k, texts, lexo, want, how, (reg, w[0] if asm_vs and w is not None else None)))
    return out


def _chain_of(want, lexo):
    """The wanted order without its unchanged prefix and suffix (the nodes in place at either end need no
    constraint); one node of each kept as the chain's anchor."""
    i = 0
    while i < len(want) and i < len(lexo) and want[i] == lexo[i]:
        i += 1
    j = 0
    while j < len(want) - i and j < len(lexo) - i and want[-1 - j] == lexo[-1 - j]:
        j += 1
    return want[max(i - 1, 0):len(want) - max(j - 1, 0)]


def dag_preds(reg):
    """{lex: {predecessor lex}} of a schedwant Region: the edges that hold a node back (a breakable edge does not:
    the DLL's ready test is c2's, every predecessor issued or only breakable ones left). An x87 node (unit 2) also
    waits on every x87 node of lower lex: the DLL's x87-order rule (c2 issues x87 instructions in IL order)."""
    N, pred = reg.N, {}
    for a, b, lat, typ in reg.edges:
        if a in N and b in N and a != b and (a, b) not in reg.brk:
            pred.setdefault(N[b]["lex"], set()).add(N[a]["lex"])
    x87 = sorted(n["lex"] for n in N.values() if isinstance(n.get("unit"), int) and n["unit"] & 0xff == 2)
    for q, x in enumerate(x87):
        if q:
            pred.setdefault(x, set()).add(x87[q - 1])
    return pred


def chain_waits(ch, pred):
    """[(lex, [predecessor lex])]: each chain node with the predecessors (in our DAG, transitively) the chain puts
    after it, which it waits on: every pair from it to them is refused not-ready."""
    pos = {x: q for q, x in enumerate(ch)}
    out = []
    for q, x in enumerate(ch):
        seen, todo, late = set(), list(pred.get(x, ())), []
        while todo:
            p = todo.pop()
            if p in seen:
                continue
            seen.add(p)
            if pos.get(p, -1) > q:
                late.append(p)
            todo.extend(pred.get(p, ()))
        if late:
            out.append((x, sorted(late, key=lambda y: pos[y])))
    return out


def dag_close(want, pred):
    """The wanted order closed over our DAG: each node is preceded by every predecessor it waits on (pulled up from
    later in the order, recursively, in the order's own sequence), so every pair of the chain can hold. A
    mislocated node (schedwant placed an instruction before the ones it reads: M&B 0x49ebd0's x87 fld 11 before the
    OPPAREN 9 it waits on) moves its producers up with it instead of breaking the chain."""
    pos = {x: q for q, x in enumerate(want)}
    out, done = [], set()

    def put(x, stack):
        if x in done or x in stack:
            return
        stack.add(x)
        for p in sorted(pred.get(x, ()), key=lambda y: pos.get(y, 1 << 30)):
            put(p, stack)
        stack.discard(x)
        done.add(x)
        out.append(x)
    for x in want:
        put(x, set())
    return out


def derive_orders(regions, fname):
    """[(fname, region, chain, how, fix)] for every region whose wanted order differs from the traced one; the chain
    is the wanted order without its unchanged prefix and suffix (the nodes in place at either end need no
    constraint). `fix`, when the chain puts a node before a predecessor it waits on in our DAG (a pair that is always
    refused not-ready), is (the chain closed over those predecessors, [(lex, [waits on])]): tried before the chain
    is dropped (drop_worse)."""
    out = []
    for k, texts, lexo, want, how, dag in regions:
        if not want or want == lexo:
            continue
        ch = _chain_of(want, lexo)
        if len(ch) < 2:
            continue
        fix = None
        reg = dag[0] if dag else None
        if reg is not None:
            pred = dag_preds(reg)
            waits = chain_waits(ch, pred)
            if waits:
                fch = _chain_of(dag_close(want, pred), lexo)
                if len(fch) >= 2 and fch != ch:
                    fix = (fch, waits)
        out.append((fname, k, ch, how, fix))
    return out


def report_orders(odirs, base, ev, echo, picks, fname, dead=None, dags=None):
    """One line per order directive (index base + k) and its pairs; -> Counter of outcomes (`dead` as report_slots;
    a chain only some of whose pairs hold is kept). `dags` ({region: (schedwant Region, the original's order)}, from
    the derive's sched_regions compile): a chain with a pair refused not-ready also gets schedwant's --dagdiff of its
    region, the edges of ours that block the original's order (memory edges first) and whether cutting them gives it
    (M&B: about half the rows' order lines were refused not-ready, and the next step was always that run)."""
    dead = set() if dead is None else dead
    dags = dags or {}
    counts = collections.Counter()
    for k, (f, r, ch) in enumerate(odirs):
        head = "  %s r%-3d %-22s" % ("hold " if isinstance(ch, Hold) else "order", r, "<".join(map(str, ch)))
        if echo.get(base + k) in ("unsupported", "bad"):
            print(head + " BAD directive (the DLL could not read it)")
            counts["bad"] += 1
            dead.add(base + k)
            continue
        got = next((v for (fn, rr), v in picks.items() if rr == r and fn in (f, "_" + f)), None)
        if got is None:
            print(head + " not reached: %s" % ("no region %d was scheduled in %s (sched.md rule 1: /Od, SEH, EH under "
                                                "/EHa; or fewer regions)" % (r, f)))
            counts["not reached"] += 1
            dead.add(base + k)
            continue
        pos = {x: q for q, x in enumerate(got)}
        es = ev.get(base + k, [])
        nf = sum(1 for e in es if e["what"] == "applied")
        nh = sum(1 for e in es if e["what"] == "held")
        hn = "" if not nh else ", %d hold(s): %s" % (nh, " ".join("%d for %d (issued %d)" % (e["b"], e["a"], e["c"])
                                                                for e in es if e["what"] == "held"))
        bad = []
        for a_, b_ in zip(ch, ch[1:]):
            if a_ not in pos or b_ not in pos:
                bad.append("%d<%d: missing (no node of that lex issued in the region)" % (a_, b_))
            elif pos[a_] > pos[b_]:
                why = next((e["why"] for e in es if e["what"] == "refused" and e["a"] == a_ and e["b"] == b_), None) or \
                      next((e["why"] for e in es if e["what"] == "refused" and e["a"] == a_), None) or \
                      next(("not-ready (hold: %s)" % e["why"] for e in es if e["what"] == "hold" and e["a"] == a_),
                           None) or "another directive's pick or the chain's order in the DAG"
                bad.append("%d<%d: %s" % (a_, b_, why))
        if not bad:
            print(head + " applied  (%s%s; issued %s)" % ("%d pick(s) forced" % nf if nf else "the scheduler's own order",
                                                         hn, " ".join(map(str, got))))
            counts["applied"] += 1
        else:
            print(head + " %s  %d of %d pairs hold (%d pick(s) forced%s); issued %s" % (
                "REFUSED" if len(bad) == len(ch) - 1 else "PARTLY ", len(ch) - 1 - len(bad), len(ch) - 1, nf, hn,
                " ".join(map(str, got))))
            for x in bad:
                print("      refused %s" % x)
            ORDERWHY[base + k] = ["refused %s" % x for x in bad]
            if f == fname and any(": not-ready" in x for x in bad):
                d = dags.get(r)
                if d is None or d[1] is None:
                    print("      (dagdiff: region %d not placed in the original; `schedwant.py ... --dagdiff --region %d`)"
                          % (r, r))
                else:
                    import schedwant
                    print("      dagdiff of region %d (schedwant --dagdiff: our DAG against the original's order):" % r)
                    blk = schedwant.dagdiff(d[0], d[1], say=lambda x: print("     " + x)) or []
                    ORDERWHY[base + k] += ["BLOCKS cut:%d>%d %s" % (d[0].N[e[0]]["lex"], d[0].N[e[1]]["lex"],
                                                                     schedwant.etype(e[3])) for e in blk[:6]]
            counts["refused" if len(bad) == len(ch) - 1 else "partly"] += 1
            if len(bad) == len(ch) - 1:
                dead.add(base + k)
            else:
                PARTLY[base + k] = [tuple(map(int, x.split(":")[0].split("<"))) for x in bad]
                PARTGOT[base + k] = (list(got), nf + nh)
    return counts


# ---------------------------------------------------------------------------------- cross-block placement (flow)
# docs/c2/c2force.md "Flow": the late flow optimiser's choices after register allocation, per site (the jumps' source
# lines, relative to the function, as `c2trace.py merges` prints them): FgDoCommonTailMerge (tailmerge on|off),
# FgCodeMotion's copy of a small join (codemotion on|off) and block move (blockmove off), head merges (headmerge off),
# FgTryTailMerge (ftail off), FgCrossJumpRemove (crossjump off). The lines go to every compile of the run through
# C2FORCE_MORE (c2trace.force_file joins them to the run's directive file), after the other kinds.
FLOW_KINDS = ("tailmerge", "codemotion", "blockmove", "headmerge", "ftail", "crossjump", "copyprop", "cse")
FLOW_SITE = re.compile(r"L?\d+(?:,L?\d+)?(?:#\d+)?")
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
FLLINE = re.compile(r"^# c2force (\d+) (applied|same) (\S+) (%s) (\S+) (on|off): (.*)$" % "|".join(FLOW_KINDS))
FLSITE = re.compile(r"^# c2force flow (\S+) (%s) (\S+) (walk (\d+)|size (-?\d+) limit (\d+)|call ([0-9a-f]+))$" %
                    "|".join(FLOW_KINDS))
FLDIR = re.compile(r"^# c2force (\d+) directive ((?:%s|flowlog|frame) .*)$" % "|".join(FLOW_KINDS))
# frame alignment (`frame FUNC align on|off|pad`, 14.00 / 15.00; docs/c2/c2force.md "Frame alignment"): its events
FRLINE = re.compile(r"^# c2force (\d+) (applied|same|refused) (\S+) frame align (\S+) \((.*)\)$")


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


def parse_frame(text, fname):
    """--force frame:align=on|off|pad|pad+callee|pad-callee|pad+untrained -> `frame FUNC align MODE`."""
    m = re.fullmatch(r"frame:align=([\w+-]+)", text)
    if not m:
        sys.exit("c2force: --force %r: want frame:align=on|off|pad (17.00 x86: also pad+callee, pad-callee, and each "
                 "pad with +untrained)" % text)
    frame_line([fname, "align", m.group(1)], "--force %r" % text)
    return "frame %s align %s" % (fname, m.group(1))


def parse_flow(text, fname):
    """--force KIND:SITE=on|off -> the directive line `KIND FUNC SITE on|off`."""
    m = re.fullmatch(r"(%s):(\S+)=(on|off)" % "|".join(FLOW_KINDS), text)
    if m and m.group(3) == "on" and m.group(1) in FLOW_NO_ON:
        sys.exit("c2force: --force %r: refused: %s" % (text, FLOW_NO_ON[m.group(1)]))
    if not m or not FLOW_SITE.fullmatch(m.group(2)):
        sys.exit("c2force: --force %r: want KIND:SITE=on|off (KIND one of %s; SITE L<a>[,L<b>][#k])" % (
            text, ", ".join(FLOW_KINDS)))
    return "%s %s %s %s" % (m.group(1), fname, m.group(2), m.group(3))


def flow_sites(log, fname=None):
    """[(kind, site, info)] of the `# c2force flow` lines (every site c2 met in a function with flow lines or flowlog),
    in the order met; info: {walk: M} | {size: S, limit: L} | {ret: R} (a skippable call and its return value:
    nonzero when it merged, moved or removed something there)."""
    out = []
    for ln in log.splitlines():
        m = FLSITE.match(ln)
        if not m or (fname and m.group(1) not in (fname, "_" + fname)):
            continue
        info = {"walk": int(m.group(5))} if m.group(5) else \
            {"size": int(m.group(6)), "limit": int(m.group(7))} if m.group(6) else {"ret": int(m.group(8), 16)}
        out.append((m.group(2), m.group(3), info))
    return out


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


def listing_srclines(path, func):
    """(per instruction of listing_instrs(path, func), in its order: the source line of the `; N :` comment above it
    (None before the first); the function's base line: what a flow site's L<n> is relative to (the line before a
    `{` that stands alone on the first commented line, else that line))."""
    text = open(path, errors="replace").read()
    i, j = c2trace.listing_proc(text, func)
    out, cur, base = [], None, None
    for ln in text[i:j].splitlines():
        m = re.match(r"; (\d+)\s+:(.*)$", ln)
        if m:
            cur = int(m.group(1))
            if base is None:
                base = cur - 1 if m.group(2).strip() == "{" else cur
            continue
        m = re.match(r"(?:\s+([0-9a-f]{5}))?\t([0-9a-f]{2}(?: [0-9a-f]{2})*) *(?:\t+ (\w+)\s*(.*))?$", ln)
        if m and m.group(3):
            out.append(cur)
    return out, base or 0


def diff_keys(ours, orig):
    """(our bdiff key index per listing instruction (None: not a key), the sorted key indices of ours that bdiff's
    alignment leaves unmatched or pairs with a differing instruction, and where the original's unmatched
    instructions sit in ours): where our code differs from the original."""
    va0 = getattr(orig, "va0", None)
    rng = tsweep._addr_range(va0)
    dec = getattr(ours, "decoded", None) or [tuple(x) + (False, False) for x in ours]
    a, kidx = [], []
    for d in dec:
        if d[0] == "db":
            kidx.append(None)
            continue
        k = tsweep._bkey(d, rng)
        if not (k == ("npad",) and a and a[-1] == k):
            a.append(k)
        kidx.append(len(a) - 1)
    b = tsweep._bside(orig, va0)[0]
    sm = seqmatch.SequenceMatcher(None, [tsweep._bshape(x) for x in a], [tsweep._bshape(x) for x in b], autojunk=False)
    bad = set()
    for op, i1, i2, j1, j2 in sm.get_opcodes():
        if op == "equal":
            bad.update(i1 + q for q in range(i2 - i1) if a[i1 + q] != b[j1 + q])
        else:                                   # ours only, or the original's only: where it sits in ours
            bad.update(range(i1, i2) if i2 > i1 else [min(i1, len(a) - 1)])
    return kidx, sorted(x for x in bad if x >= 0)


def flow_rank(cands, asm, fname, orig):
    """The candidates nearest the code that differs first: per candidate the distance, in instructions of our listing,
    from its jump(s) (the source lines L<a>[,L<b>] past the function's base line; the nearest commented line when a
    line has no instruction of its own) to the nearest instruction bdiff's alignment leaves unmatched or differing.
    Stable for equal distances (flow_candidates' order: the cheap tail / copy flips first). -> [(c, why, dist)]."""
    try:
        L = tsweep.listing_instrs(asm, fname)
        lines, base = listing_srclines(asm, fname)
        kidx, bad = diff_keys(L, orig)
    except (OSError, ValueError, KeyError, IndexError):
        return [(c, w, None) for c, w in cands]
    if len(lines) != len(kidx) or not bad:
        return [(c, w, None) for c, w in cands]
    have = sorted({x for x in lines if x is not None})

    def dist(c):
        best = None
        for site in {x.split()[1] for x in c}:
            for n in re.findall(r"L?(\d+)", site.split("#")[0]):
                want = base + int(n)
                near = min(have, key=lambda x: abs(x - want)) if have else None
                at = [kidx[i] for i, x in enumerate(lines) if x == near and kidx[i] is not None]
                for k in at:
                    q = bisect.bisect_left(bad, k)
                    d = min(abs(bad[j] - k) for j in (q - 1, q) if 0 <= j < len(bad))
                    best = d if best is None else min(best, d)
        return best
    out = [(c, w, dist(c)) for c, w in cands]
    return sorted(out, key=lambda x: (x[2] is None, x[2] if x[2] is not None else 0))


def remap_orders(odirs, before, after, say=print):
    """Order / hold lines named against one compile's scheduling regions (`before`: sched_regions), renamed to the
    regions of another compile (`after`) whose flow lines differ: a flow flip adds or removes regions, so region R and
    its lex numbers can name other instructions there (M&B 0x494e40: `headmerge L19 off` moved r46). A region is found
    by its instructions (the multiset of the node texts; the nearest region number among equals), each chain node by
    its text and its rank among the region's nodes of that text. -> (the lines that still name their instructions,
    renamed; the ones that do not, dropped, so a derive of `order` gives their regions afresh)."""
    old = {x[0]: x[1] for x in before}
    new = [(x[0], x[1], collections.Counter(x[1].values())) for x in after]
    out, gone = [], []
    for f, r, ch in odirs:
        tx = old.get(r)
        if tx is None or any(q not in tx for q in ch):
            gone.append((f, r, ch, "not in the compile the lines were named on"))
            continue
        sig = collections.Counter(tx.values())
        hit = sorted((abs(k - r), k, t) for k, t, s in new if s == sig)
        if not hit:
            gone.append((f, r, ch, "no region of the flow lines' compile has its instructions"))
            continue
        k, t = hit[0][1], hit[0][2]

        def lex_of(q, tx=tx, t=t):
            same = sorted(x for x, y in tx.items() if y == tx[q])
            return sorted(x for x, y in t.items() if y == tx[q])[same.index(q)]
        ch2 = [lex_of(q) for q in ch]
        ch2 = Hold(ch2) if isinstance(ch, Hold) else ch2
        out.append((f, k, ch2))
        if (k, list(ch2)) != (r, list(ch)):
            say("#   %s %d %s -> %s %d %s   (the flow lines' regions)" % (
                "hold" if isinstance(ch, Hold) else "order", r, " < ".join(map(str, ch)),
                "hold" if isinstance(ch, Hold) else "order", k, " < ".join(map(str, ch2))))
    for f, r, ch, why in gone:
        say("#   %s %d %s dropped: %s" % ("hold" if isinstance(ch, Hold) else "order", r, " < ".join(map(str, ch)), why))
    return out, gone


def derive_flow(src, cl, keep, func, fname, asm_vs, ldirs, given, keep_root, cap=24, say=print, odirs=(),
                budget=None):
    """Flow lines that bring the forced code closer to the original: one compile with `flowlog FUNC` lists every site
    c2 met (and its own choice) and scores the lines given; the candidate flips (flow_candidates) are ranked by their
    distance from the code that differs (flow_rank) and tried one at a time on top of the lines kept so far, one forced
    compile each, until `cap` compiles or `budget` seconds (what is left is listed), and kept when bdiff + rdiff drops.
    `given`: the other kinds' lines; `odirs`: the order / hold chains, named against the regions of the compile with
    the flow lines kept so far: a kept flip that moves the regions renames them (remap_orders), so a later round, or
    the order derive after this one, reads its own chains. -> (the flow lines, the order chains)."""
    import time
    t0 = time.time()
    orig = tsweep.orig_instrs(asm_vs)
    cur = [x for x in ldirs if not x.startswith("flowlog ")]
    odirs = list(odirs)
    regs = [tuple(x.split()[1:4]) for x in given if x.startswith("reg ")]
    rest = [x for x in given if not x.startswith("reg ")]
    set_flow(cur + ["flowlog %s" % fname], keep_root)
    log, asm, _ = compile_one(src, cl, os.path.join(keep, "log"), func, regs, rest + order_lines(odirs) +
                              ["flowlog %s" % fname])
    sites = flow_sites(log, fname)
    have = {(x.split()[0], x.split()[2]) for x in cur}
    cands = [(c, w) for c, w in flow_candidates(sites) if (c[0].split()[0], c[0].split()[1]) not in have]
    ranked = flow_rank(cands, asm, fname, orig)
    say("# flow sites c2 met in %s: %d (%s); %d candidate flip(s), nearest the differing code first; at most %d "
        "compile(s)%s" % (fname, len(sites), ", ".join("%d %s" % (n, k) for k, n in sorted(collections.Counter(
            x[0] for x in sites).items())) or "none", len(cands), cap, ", %d s" % budget if budget else ""))
    n = [0]

    def score(lines, od, sub=None):
        n[0] += 1
        set_flow(lines, keep_root)
        lg, asm_, _ = compile_one(src, cl, os.path.join(keep, sub or "t%d" % n[0]), func, regs, rest + order_lines(od))
        L = tsweep.listing_instrs(asm_, fname)
        return pscore(L, orig), lg

    def regions(lines, sub):
        set_flow(lines, keep_root)
        return sched_regions(src, cl, os.path.join(keep, sub), fname, lines=given)

    def picks_of(lg):
        return {k: len(v) for k, v in order_log(lg)[1].items()}

    # the flowlog compile forces nothing more than the given lines: its listing is theirs
    L0 = tsweep.listing_instrs(asm, fname)
    best, blog = pscore(L0, orig), log
    say("#   with the given lines: bdiff %d rdiff %d" % best)
    tried, left, stop, before = 0, [], None, None
    for c, why, dist in ranked:
        lines = ["%s %s %s %s" % (x.split()[0], fname, x.split()[1], x.split()[2]) for x in c]
        lines = [x for x in lines if x not in cur]
        if not lines:
            continue
        if stop is None and tried >= cap:
            stop = "the cap of %d compiles" % cap
        if stop is None and budget and time.time() - t0 > budget:
            stop = "the time budget of %d s (%d s used)" % (budget, time.time() - t0)
        if stop:
            left.append((lines, why, dist))
            continue
        tried += 1
        sc, lg = score(cur + lines, odirs)
        at = "" if dist is None else ", %d from a difference" % dist
        od2, said = odirs, []
        # the chains name regions of the compile with `cur`: a flip that adds or removes regions moves them (a chain's
        # region issues another number of nodes), so the trial is scored again with the chains renamed
        if odirs and picks_of(lg) != picks_of(blog):
            if before is None:
                before = regions(cur, "rb%d" % n[0])
            od2, gone = remap_orders(odirs, before, regions(cur + lines, "ra%d" % n[0]), say=said.append)
            if od2 != odirs or gone:
                sc2, lg2 = score(cur + lines, od2, "t%dr" % n[0])
                say("#   (%s moves the order regions: scored again with the chains renamed: bdiff %d rdiff %d -> %d "
                    "%d)" % ("; ".join(lines), sc[0], sc[1], sc2[0], sc2[1]))
                sc, lg = sc2, lg2
        # closer: bdiff + rdiff down. A flow flip changes the code's shape, which rdiff measures (registers, slots
        # and order masked), while a frame or register difference left elsewhere keeps every esp offset in bdiff
        # (M&B 0x49b630: frame 0x38 against 0x24, 49 + 39 -> 50 + 24); a shared tail kept apart moves bdiff most
        # (0x4ef9f0: 942 + 440 -> 840 + 448)
        if sum(sc) < sum(best):
            say("#   %s   (%s%s: bdiff %d rdiff %d -> %d %d, kept)" % ("; ".join(lines), why, at, best[0], best[1],
                                                                       sc[0], sc[1]))
            for s in said:
                say(s)
            before = None                        # the regions of `cur` change with it
            cur, best, blog, odirs = cur + lines, sc, lg, od2
            if best[0] == 0:
                stop = "bdiff 0"
        else:
            say("#   tried %s (%s%s): bdiff %d rdiff %d, not kept" % ("; ".join(lines), why, at, sc[0], sc[1]))
    if left:
        say("# flow: %d candidate(s) not tried (stopped at %s; %d tried, %d s), nearest first: %s%s" % (
            len(left), stop, tried, time.time() - t0, "; ".join(
                "%s (%s)" % (" + ".join(" ".join(x.split()[:1] + x.split()[2:]) for x in ln),
                             "?" if d is None else "%d from a difference" % d) for ln, _, d in left[:8]),
            "; ..." if len(left) > 8 else ""))
    set_flow(cur, keep_root)
    return cur, odirs


def report_flow(ldirs, log, dead):
    """One line per flow directive (matched by its text to the DLL's echo); -> Counter. `dead` gets the indices (into
    ldirs) of lines that did nothing (refused / not reached), so --write-directives leaves them out."""
    counts = collections.Counter()
    num = {}                                    # DLL index -> the directive's text
    for ln in log.splitlines():
        m = FLDIR.match(ln)
        if m:
            num[int(m.group(1))] = " ".join(m.group(2).split())
    ev = collections.defaultdict(list)
    for ln in log.splitlines():
        m = FLLINE.match(ln)
        if m:
            ev[int(m.group(1))].append((m.group(2), m.group(5), m.group(7)))
    bad = sum(1 for ln in log.splitlines() if re.match(r"^# c2force \d+ bad$", ln))
    for k, line in enumerate(ldirs):
        f = line.split()
        head = "  %-10s %-14s %-3s" % (f[0], f[2] if len(f) > 2 else "", f[3] if len(f) > 3 else "")
        if f[0] == "flowlog":
            continue
        n = next((q for q, t in num.items() if t == " ".join(line.split())), None)
        if n is None:
            print(head + " BAD directive (the DLL could not read it%s)" % (": %d bad line(s)" % bad if bad else ""))
            counts["bad"] += 1
            dead.add(k)
            continue
        if f[0] == "frame":                     # one event: applied (bytes added), same (c2 pads it) or refused
            fe = [m for m in (FRLINE.match(x) for x in log.splitlines()) if m and int(m.group(1)) == n]
            kind = fe[-1].group(2) if fe else None
            if kind:
                print("  %-10s %-14s %-3s %-8s (%s)" % ("frame", "align", f[3], kind, fe[-1].group(5)))
                counts[kind] += 1
            else:
                print("  %-10s %-14s %-3s not reached (c2 never laid out %s's frame: no such function compiled)" % (
                    "frame", "align", f[3], f[1]))
                counts["not reached"] += 1
            if kind != "applied":
                dead.add(k)
            continue
        es = ev.get(n, [])
        ap = [e for e in es if e[0] == "applied"]
        if ap:
            print(head + " applied  %d site(s): %s" % (len(ap), "; ".join("%s %s" % (e[1], e[2]) for e in ap[:6])))
            counts["applied"] += 1
        elif es:
            print(head + " same     (the compiler's own choice: %s)" % "; ".join("%s %s" % (e[1], e[2]) for e in es[:4]))
            counts["same"] += 1
            dead.add(k)
        else:
            print(head + " not reached: no such site in %s (the sites c2 met: `--force flowlog:` or `--derive flow`)" %
                  f[1])
            counts["not reached"] += 1
            dead.add(k)
    return counts


def flow_candidates(sites):
    """The flips worth one trial each, from the sites c2 met (flow_sites), cheapest first: a tail pair that matched
    the other way (merged: off; refused by the size rule: on, and on together with codemotion off at both jumps,
    since FgCodeMotion copies a merged tail of 20 bytes or less back over the jump), a copy test the other way, then
    block move, head merge, fall-through tail and cross jump off where the call did something (returned nonzero).
    -> [([line, ..], why)] (`KIND SITE on|off`, the site
    without #k when its name is unique in the function)."""
    names = collections.Counter((k, s.split("#")[0]) for k, s in {(k, s) for k, s, _ in sites})
    seen, out, late = set(), [], []
    for k, site, info in sites:
        base = site.split("#")[0]
        nm = base if names[(k, base)] == 1 else site
        if (k, nm) in seen or (k == "tailmerge" and "walk" not in info):
            continue
        seen.add((k, nm))
        if k == "tailmerge":
            if info["walk"] <= 0:
                continue
            size = next((i for kk, ss, i in sites if kk == k and ss == site and "size" in i), None)
            if size and size["size"] <= size["limit"]:
                why = "size %d <= %d" % (size["size"], size["limit"])
                out.append((["tailmerge %s on" % nm], why))
                out.append((["tailmerge %s on" % nm] + ["codemotion L%s off" % x.lstrip("L") for x in base.split(",")],
                            why + "; no copy back"))
            else:
                out.append((["tailmerge %s off" % nm], "%d matched" % info["walk"]))
        elif k == "codemotion":
            out.append((["codemotion %s %s" % (nm, "off" if info["size"] <= info["limit"] else "on")],
                        "size %d, limit %d" % (info["size"], info["limit"])))
        elif k == "cse":                      # GoptCantCse said 0: the recomputation was deleted (T40)
            if any(i.get("ret") == 0 for kk, ss, i in sites if kk == k and ss == site):
                late.append((["cse %s off" % nm], "CSE'd: recomputed instead"))
        elif any(i.get("ret") for kk, ss, i in sites if kk == k and ss == site):
            late.append((["%s %s off" % (k, nm)], "it returned nonzero"))
    return out + late


# ---------------------------------------------------------------------------------- inline decisions
# docs/c2/c2force.md "Inline". `inline FUNC PATH yes|no`, PATH = CALLEE[#k] or A[#i]/../CALLEE[#k] (a site inside
# inlined copies), `inlinelog FUNC`: c2's inliner (inline.md) per call site, before Globopt, so these lines reach every
# compile of the run (C2FORCE_MORE, before the flow lines) and every other kind's names are read on the compile they
# give. `no` keeps a call (always legal); `yes` overrides only the cost model (InlCallGraphDecision): every legality
# test outside it still applies, and a site it stops is refused with the test (depth, il-path, later).
INSITE = re.compile(r"^# c2force inline-site (\S+) (\d+) (\S+) depth (\d+) limit (-?\d+) line (\d+) cost (\S+) sict (\d+) "
                    r"-> (inline|call)$")
INLINE_EV = re.compile(r"^# c2force (\d+) (applied|same|refused) (\S+) inline (\S+) (yes|no): (.*)$")
INDIRE = re.compile(r"^# c2force (\d+) directive (inline(?:log)? .*)$")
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


def inline_sites(log, fname=None):
    """The sites c2's inliner weighed (the `# c2force inline-site` lines of a compile with an inline or inlinelog line
    for the function), in the order it weighed them: [{func, seq, path, callee, depth, limit, line, cost (yes / no /
    None: decided before the cost model), sict (c2's own answer), inlined}]."""
    out = []
    for ln in log.splitlines():
        m = INSITE.match(ln)
        if m and (not fname or m.group(1) in (fname, "_" + fname)):
            out.append({"func": m.group(1), "seq": int(m.group(2)), "path": m.group(3),
                        "callee": m.group(3).split("/")[-1].split("#")[0], "depth": int(m.group(4)),
                        "limit": int(m.group(5)), "line": int(m.group(6)),
                        "cost": None if m.group(7) == "-" else m.group(7) == "yes", "sict": m.group(8) == "1",
                        "inlined": m.group(9) == "inline"})
    out.sort(key=lambda s: (s["func"], s["seq"]))
    return out


def print_sites(sites, head="# the sites c2's inliner weighed"):
    """The numbering users write lines with: one row per site, `PATH` as a line names it."""
    print("%s (%d; `inline FUNC PATH yes|no`, PATH as listed, a nested site after its enclosing one):" % (
        head, len(sites)))
    for s in sites:
        why = "the cost model said %s" % ("yes" if s["cost"] else "no") if s["cost"] is not None else \
            "decided before the cost model (__forceinline, the depth limit, or the IL-size path)"
        print("#   %-48s depth %d line %-4d %-6s (%s)" % (s["path"], s["depth"], s["line"],
                                                         "INLINE" if s["inlined"] else "call", why))


def report_inline(idirs, log, dead, asm=None, calls=None):
    """One line per inline directive (matched by its text to the DLL's echo); -> Counter. `dead` gets the indices (into
    idirs) of lines that did nothing (refused, not reached, or c2's own choice at every site it reached). Our calls
    (for `not a candidate`): read off the listing `asm`, or `calls(FUNC)` (x64: our object's call relocations)."""
    counts = collections.Counter()
    num = {}
    for ln in log.splitlines():
        m = INDIRE.match(ln)
        if m:
            num.setdefault(" ".join(m.group(2).split()), int(m.group(1)))
    ev = collections.defaultdict(list)
    for ln in log.splitlines():
        m = INLINE_EV.match(ln)
        if m:
            ev[int(m.group(1))].append((m.group(2), m.group(4), m.group(6)))
    sites = inline_sites(log)
    for k, line in enumerate(idirs):
        f = line.split()
        if f[0] == "inlinelog":
            continue
        head = "  inline %-36s %-3s" % (f[2], f[3])
        n = num.get(" ".join(f))
        if n is None:
            print(head + " BAD directive (the DLL could not read it)")
            counts["bad"] += 1
            dead.add(k)
            continue
        es = ev.get(n, [])
        ap = [e for e in es if e[0] == "applied"]
        if ap:
            print(head + " applied  %d site(s): %s" % (len(ap), "; ".join("%s (%s)" % (e[1], e[2]) for e in ap[:4])))
            counts["applied"] += 1
            for e in es:
                if e[0] != "applied":
                    print("      also %s at %s: %s" % (e[0], e[1], e[2]))
        elif [e for e in es if e[0] == "refused"]:
            rf = [e for e in es if e[0] == "refused"]
            print(head + " REFUSED  %s" % "; ".join("%s: %s" % (e[1], e[2]) for e in rf[:3]))
            counts["refused"] += 1
            dead.add(k)
        elif es:
            print(head + " same     (the compiler's own choice: %s)" % "; ".join("%s: %s" % (e[1], e[2]) for e in es[:3]))
            counts["same"] += 1
            dead.add(k)
        else:
            callee = f[2].split("/")[-1].split("#")[0]
            mine = [s for s in sites if s["func"] in (f[1], "_" + f[1])]
            of = [s["path"] for s in mine if s["callee"] in (callee, "_" + callee)]
            if of:
                why = "no site %s in %s; the sites of %s: %s" % (f[2], f[1], callee, ", ".join(of[:8]))
            else:
                why = ("c2 never weighed a call to %s in %s: not an inline candidate (InlCallTupleIsCandidate: a callee "
                       "with try / __try, varargs, __declspec(noinline), its address taken, self-recursive, returning a "
                       "class with a destructor by value, unwind state into a caller without EH state; or an indirect / "
                       "virtual call); `--force inlinelog:` lists the sites it weighs" % (callee, f[1]))
            try:
                ours_calls = calls(f[1]) if calls else listing_calls(asm, f[1]) if asm else []
            except KeyError:
                ours_calls = []
            called = callee in ours_calls or "_" + callee in ours_calls
            if f[3] == "yes" and called and not of:
                print(head + " REFUSED  not a candidate: " + why)
                counts["refused"] += 1
            else:
                print(head + " not reached: " + why)
                counts["not reached"] += 1
            dead.add(k)
    return counts


def listing_calls(asm, fname):
    """The call targets our listing names (`call _f`, `call ?f@@..`), in order."""
    return [ops.split()[-1] for mn, ops in tsweep.listing_instrs(asm, fname) if mn == "call" and ops]


def orig_call_lines(L, orig, srcl):
    """Where our code and the original's differ around calls, from the alignment of the instruction shapes (calls
    matched as calls whatever the target; registers and numbers masked) -> (near, mine, more, less): `near` [(our
    source line, n)] per call only the original makes, n how many more instructions ours has in that stretch (about
    the size of what ours inlined in its place); `mine` [(our index, target)] per call only ours makes; `more` / `less`
    [(our source line, n)] per stretch where ours has n >= 2 instructions more / fewer than the original (a call on
    both sides but ours inlined something before it: _Sort's _Pop_heap_0, whose own call to _Adjust_heap pairs with
    the original's call)."""
    a = [" ".join(x) for x in tsweep.cs_text(L)]
    b = [" ".join(x) for x in orig]
    return call_stretches(a, b, srcl, [(x[1].split()[-1] if x[1] else "") for x in L])


def call_stretches(a, b, srcl, targets, x64=False):
    """orig_call_lines on instruction texts: `a` ours, `b` the original's (`mnemonic operands`), `targets` our call
    targets per instruction (x64: the callee our relocation names)."""
    def sh(t):
        if t.startswith("call"):
            return "call"
        t = re.sub(r"\b(?:[re]?[abcd]x|[abcd][lh]|[re]?[sd]i|[sd]il|[re]?[sb]p|[sb]pl|r(?:[89]|1[0-5])[dwb]?|"
                   r"x?mm\d+)\b" if x64 else r"\b(?:e?[abcd]x|[abcd][lh]|e?[sd]i|[sd]il|e?[sb]p)\b", "R", t)
        return re.sub(r"\b(?:0x[0-9a-f]+|\d+)\b", "N", t)
    sm = seqmatch.SequenceMatcher(None, [sh(x) for x in a], [sh(x) for x in b], autojunk=False)
    near, mine, more, less = [], [], [], []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        q = min(i1, len(srcl) - 1) if srcl else None
        line = srcl[q] if q is not None and q >= 0 else None
        nb = sum(1 for x in b[j1:j2] if x.startswith("call"))
        na = [i for i in range(i1, i2) if a[i].startswith("call")]
        for _ in range(max(0, nb - len(na))):
            near.append((line, max(1, (i2 - i1) - (j2 - j1) + nb)))
        mine += [(i, targets[i]) for i in na[nb:]] if len(na) > nb else []
        d = (i2 - i1) - (j2 - j1)
        if d >= 2:
            more.append((line, d))
        elif d <= -2:
            less.append((line, -d))
    return near, mine, more, less


def inline_cands(fname, sites, size, fit, near, mine, more, less, net, seen):
    """One round's candidate lines of the inline derive (derive_inline, derive_inline64), best first: [(line, site
    or None for a plain line)], and (names, inlined sites, sites the cost model kept a call) for the message when
    there are none. `net`: how many instructions ours has more than the original."""
    names = {t for _i, t in mine}
    inl = [s for s in sites if s["inlined"]]
    kept = [s for s in sites if not s["inlined"] and s["cost"] is False]
    cands = []
    if near:                    # the original calls where ours has none: a `no` on a site ours inlined
        cands += [(s, "no") for s in sorted(inl, key=lambda s: (fit(s, near), s["depth"], s["seq"]))]
    if names:                   # ours calls where the original has no call: `yes` where the cost model said no
        cands += [(s, "yes") for s in kept if s["callee"] in names]
    # ours longer or shorter overall, without a call one side lacks (the calls pair up across an inlined copy:
    # 0x426a30's _Pop_heap_0 calls _Adjust_heap where the original calls _Pop_heap_0): the callees of a body size
    # (their out-of-line copy in our listing, 3 or more instructions), as a plain line nearest the length
    # difference first, and the inlined depth-1 sites, largest callee first
    plain = {}
    for s_ in (inl if net > 0 or more else kept if net < 0 or less else []):
        if (size.get(s_["callee"]) or 0) >= 3:
            plain.setdefault(s_["callee"], s_)
    yn = "no" if net > 0 or more else "yes"
    for c in sorted(plain, key=lambda c: (abs(size[c] - abs(net)), -size[c], plain[c]["seq"]))[:4]:
        cands.append((dict(plain[c], path=c), yn))
    if yn == "no":
        top = [s_ for s_ in inl if s_["depth"] == 1 and (size.get(s_["callee"]) or 0) >= 3]
        cands += [(s_, "no") for s_ in sorted(top, key=lambda s_: (-size[s_["callee"]], s_["seq"]))[:4]]
    lines, dup = [], set()
    for s, yn in cands:
        ln = inline_line(fname, s["path"], yn, "derived")
        if ln not in seen and ln not in dup and not avoided(ln):
            dup.add(ln)
            lines.append((ln, s))
    per = collections.Counter((s["callee"], ln.split()[-1]) for ln, s in lines)
    for (c, yn), n in per.items():
        ln = inline_line(fname, c, yn, "derived")
        if n > 1 and ln not in seen and ln not in dup and not avoided(ln):
            lines.append((ln, None))
    return lines, names, inl, kept


def derive_inline(src, cl, keep, func, fname, asm_vs, log0, asm0, given, cap=16, say=print):
    """The inline derive (docs/c2/c2force.md "Inline decisions"): runs first, on the stock compile (log0 / asm0, every
    site logged), before every other kind, as rounds of trial compiles. Candidates: from the alignment
    (orig_call_lines), a call only the original makes asks for `no` on a site ours inlined (nearest in body size, then
    by source line), a direct call only ours makes for `yes` on a site of that callee the cost model kept a call; when
    ours is longer, plain `no` lines for the inlined callees with a body (3 or more instructions in their out-of-line
    copy) nearest the length difference first, and the inlined depth-1 sites largest first; when shorter, plain `yes`
    lines for the kept calls the same way. A callee with several candidate sites also gets its plain line. Each round
    compiles at most 8; the best trial is kept when it lowers (rdiff, bdiff) without moving the call counts further
    apart, and the next round starts from it. At most `cap` trial compiles in all. -> (the derived lines, the last compile's
    (log, asm))."""
    orig = tsweep.orig_instrs(asm_vs)
    n_orig = shape_counts(orig)[1]
    cur, cur_log, cur_asm, out = list(given), log0, asm0, []
    seen = set(cur)

    def score(asm):
        """(how far the call counts are apart, rdiff, bdiff). A trial whose calls are further apart than now is out
        whatever the rest says (a `no` on a tiny accessor once lowered bdiff 92 -> 82 with two calls more); among the
        others the lower (rdiff, bdiff) wins, not the fewer calls apart (0x419e90: `??_Glod_mesh no` brings the calls
        to 19 / 19 by accident, rdiff 37; `??1mesh_list no`, 2 apart, rdiff 21: the source's other difference adds
        calls). rdiff first, register-blind, since the registers are derived after the inline lines (0x426a30's
        _Pop_heap_0 `no`: rdiff 26 -> 16, bdiff 92 -> 127 until then). Which calls pair up is not counted: an alignment
        of calls matched whatever the target pairs them arbitrarily (~resmgr's ~mesh_list call with a delete)."""
        L_ = tsweep.listing_instrs(asm, fname)
        return (abs(shape_counts(L_)[1] - n_orig), tsweep.rdiff(L_, orig), tsweep.bdiff(L_, orig)), L_

    best, L = score(cur_asm)
    say("# inline derive against %s: calls the original %d, ours %d (%d apart); rdiff %d bdiff %d" % (
        os.path.basename(asm_vs), n_orig, shape_counts(L)[1], best[0], best[1], best[2]))
    compiles, rnd = 0, 0
    while best[2] and compiles < cap and not out_of_time():
        rnd += 1
        sites = inline_sites(cur_log, fname)
        srcl, base = listing_srclines(cur_asm, fname)
        near, mine, more, less = orig_call_lines(L, orig, srcl)
        size = {}                   # a callee's own instructions (its out-of-line body in our listing), if it has one
        for s_ in sites:
            if s_["callee"] not in size:
                try:
                    size[s_["callee"]] = len(tsweep.listing_instrs(cur_asm, s_["callee"]))
                except (KeyError, ValueError):
                    size[s_["callee"]] = None

        def fit(s_, blocks):        # (size difference, line distance) to the nearest stretch
            n = size.get(s_["callee"])
            return min([(abs(n - u) if n else 999, abs(s_["line"] - (x - base)) if x is not None else 0)
                        for x, u in blocks] or [(999, 0)])
        lines, names, inl, kept = inline_cands(fname, sites, size, fit, near, mine, more, less, len(L) - len(orig),
                                               seen)
        lines = lines[:max(1, min(8, cap - compiles))]
        if not lines:
            say("#   no candidate site: %d call(s) only the original makes, %d only ours makes (%s), %d stretch(es) "
                "where ours is longer, %d shorter; %d site(s) weighed, %d inlined, %d kept a call by the cost model" % (
                    len(near), len(mine), ", ".join(sorted(names))[:200] or "none direct", len(more), len(less),
                    len(sites), len(inl), len(kept)))
            break
        say("#   round %d, %d trial(s): %s" % (rnd, len(lines), "; ".join(l.split(None, 2)[2] for l, _s in lines)))

        def trial(item):
            ln, _s = item
            d = os.path.join(keep, "r%d_%d" % (rnd, lines.index(item)))
            lg, asm, _o = compile_one(src, cl, d, func, [], cur + [ln, "inlinelog %s" % fname])
            return lg, asm
        res = pmap(trial, lines)
        compiles += len(lines)
        pick = None
        for (ln, s), (lg, asm) in zip(lines, res):
            seen.add(ln)
            sc, _L = score(asm)
            say("#     %-70s calls %d apart, rdiff %d bdiff %d" % (ln.split(None, 2)[2][:70], sc[0], sc[1], sc[2]))
            # calls further apart than now: out, whatever the rest (the guard); else the lower (rdiff, bdiff)
            if sc[0] <= best[0] and sc[1:] < best[1:] and (pick is None or sc[1:] < pick[0][1:]):
                pick = (sc, ln, lg, asm)
        if pick is None:
            say("#   no trial brought the code closer: stopped")
            break
        best, ln, cur_log, cur_asm = pick[0], pick[1], pick[2], pick[3]
        _sc, L = score(cur_asm)
        cur.append(ln)
        out.append(ln)
        say("#   kept: %s (calls %d apart, rdiff %d bdiff %d)" % (ln, best[0], best[1], best[2]))
    if compiles >= cap and best[1] + best[2]:
        say("#   the inline derive's %d trial compiles are spent (calls %d apart, rdiff %d)" % (
            cap, best[0], best[1]))
    return out, (cur_log, cur_asm)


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


# ---------------------------------------------------------------------------------- operand swaps (T35 M3a)
# docs/c2/c2force.md "Operand swaps". `swap FUNC K`: OptLeftWeightTree's K-th operand sort of FUNC (symkeys.py's `sort`
# events, every pass, 0-based) puts its first two operands the other way round (a commutative node: OPADD, OPMUL, OPAND,
# OPOR, OPXOR, OPEQ, OPNE; for x87 which operand is loaded and which is the memory operand, x87.md rule 2).
WLINE = re.compile(r"^# c2force (\d+) (applied|refused) (\S+) swap (\d+) op ([0-9a-f]+) n (\d+)(?: w ([0-9a-f]+) ([0-9a-f]+)"
                   r"( x87)?)?(?:: (.*))?$")


def parse_swap(text):
    """swap:K -> K."""
    m = re.fullmatch(r"swap:(\d+)", text)
    if not m:
        sys.exit("c2force: --force %r: want swap:K (K: the function's K-th operand sort, `symkeys.py sites`)" % text)
    return int(m.group(1))


# docs/c2/c2force.md "The two-address destination". `dest FUNC K N`: at FUNC's K-th commutative two-address instruction
# with two register sources and a temp result, source N of the tuple is the register it overwrites (cl 13.10.3052).
DSLINE = re.compile(r"^# c2force (\d+) (applied|same|refused) (\S+) dest (\d+) (\d)(?: act \S+ -> \S+( copy)?)?(?:: (.*))?$")
DCLINE = re.compile(r"^# c2force destcand (\S+) (\d+) op ([0-9a-f]+) line (\d+) act [0-9a-f]+ src (.*) temp ([01])([01]) dest (\d)$")
DESTOPS = {0x2d: "add", 0x2e: "and", 0x30: "or", 0x34: "xor", 0xc1: "imul"}     # 13.10's machine opcodes
DESTLIST = 99999                                    # `dest:list`: a K no function has, so the report lists the candidates


def parse_dest(text):
    """dest:K:N -> (K, "dest", N); dest:list -> a K that matches nothing."""
    if text == "dest:list":
        return DESTLIST, "dest", "1"
    m = re.fullmatch(r"dest:(\d+):([12])", text)
    if not m:
        sys.exit("c2force: --force %r: want dest:K:N (K: the function's K-th two-address candidate, N 1|2 the source "
                 "that becomes the destination; `--force dest:list` lists them)" % text)
    return int(m.group(1)), "dest", m.group(2)


def is_destline(x):
    return x.startswith("dest ")


def is_dest(d):
    return len(d) == 4 and d[2] == "dest"


def dest_log(log):
    """({directive index: [event]}, {function: [candidate]}) from the dest `# c2force` lines."""
    ev, cand = collections.defaultdict(list), collections.defaultdict(list)
    for ln in log.splitlines():
        m = DSLINE.match(ln)
        if m:
            ev[int(m.group(1))].append(dict(what=m.group(2), func=m.group(3), copy=bool(m.group(6)), why=m.group(7)))
            continue
        m = DCLINE.match(ln)
        if m:
            fn, k, op, line, src, t1, t2, cur = m.groups()
            cand[fn].append(dict(k=int(k), op=int(op, 16), line=int(line), dest=int(cur), temp=(t1 == "1", t2 == "1"),
                                 src=[re.sub(r":[0-9a-f]+$", "", x) for x in src.split()]))
    return ev, cand


def report_dest(k, d, base, dev, echo, dead, counts):
    ev, cand = dev
    f, kk, _d, n = d
    listing = kk == DESTLIST
    head = "  dest %-14s" % ("list" if listing else "%d source %s" % (kk, n))
    cs = cand.get(f) or cand.get("_" + f) or []
    by = {c["k"]: c for c in cs}
    name = lambda c, i: c["src"][i - 1] if i <= len(c["src"]) else "?"
    text = lambda c: "%s line %d: %s, %s" % (DESTOPS.get(c["op"], "op%x" % c["op"]), c["line"], name(c, 1), name(c, 2))
    if echo.get(base + k) in ("unsupported", "bad"):
        print(head + " BAD directive (the DLL could not read it)")
        counts["bad"] += 1
        dead.add(base + k)
        return
    es = ev.get(base + k, [])
    if not es:
        if not listing:
            counts["not reached"] += 1
        dead.add(base + k)
        print(head + (" %d candidate(s) in %s" % (len(cs), f) if listing else
                      " not reached: %s has %d candidate(s)" % (f, len(cs))) + (":" if cs else ""))
        for c in cs:
            print("    K %-3d %s; source %d (%s) is overwritten" % (c["k"], text(c), c["dest"], name(c, c["dest"])))
        return
    for e in es:
        c = by.get(kk)
        t = text(c) if c else ""
        if e["what"] == "applied":
            print(head + " applied  %s: %s is overwritten instead of %s%s" % (
                t, name(c, int(n)) if c else "?", name(c, 3 - int(n)) if c else "?",
                " (through a copy, as c2 does for a variable)" if e["copy"] else ""))
        elif e["what"] == "same":
            print(head + " same     %s: c2 overwrites that source already" % t)
        else:
            print(head + " REFUSED  %s: %s" % (t, e["why"]))
    if all(e["what"] == "refused" for e in es):
        counts["refused"] += 1
        dead.add(base + k)
    else:
        counts["applied" if any(e["what"] == "applied" for e in es) else "same"] += 1


def report_dests(lines, log, dead, offset=0):
    """report_dest for the run's `dest` lines (C2FORCE_MORE: found in the log by the DLL's echo of their text); `dead`
    gets offset + the index of each that did nothing. -> Counter."""
    counts, dev, echo = collections.Counter(), dest_log(log), force_log(log)[1]
    num = {}
    for m in re.finditer(r"^# c2force (\d+) directive (dest \S+ \d+ \d)\s*$", log, re.M):
        num.setdefault(m.group(2), int(m.group(1)))
    for k, x in enumerate(lines):
        f, gone = x.split(), set()
        n = num.get(x)
        report_dest(-1 if n is None else n, (f[1], int(f[2]), "dest", f[3]), 0, dev,
                    {-1: "bad"} if n is None else echo, gone, counts)
        if gone:
            dead.add(offset + k)
    return counts


def dest_cands(cand, asm, fname, orig, cap=12):
    """The candidates (dest_log's, of fname) worth a trial: a `op reg, reg` of ours with the candidate's opcode sits
    where our code differs from the original's (diff_keys); those on the candidate's own source line first. An inlined
    helper's line numbers are another file's, so a candidate without such a line is kept, behind the others."""
    L = tsweep.listing_instrs(asm, fname)
    lines, base = listing_srclines(asm, fname)
    kidx, bad = diff_keys(L, orig)
    bad = set(bad)
    seen = set()                                # {(mnemonic, source line past the function's base)} where code differs
    for i, (mn, ops) in enumerate(L):
        regs = [x.strip() for x in ops.split(",")]
        if kidx[i] in bad and len(regs) == 2 and all(re.fullmatch(r"e?[abcd]x|e?[sd]i|ebp|[abcd][lh]", x) for x in regs):
            seen.add((mn, lines[i] - base if i < len(lines) and lines[i] is not None else None))
    ops_ = {m for m, _l in seen}
    out = [c for c in cand if DESTOPS.get(c["op"]) in ops_]
    return sorted(out, key=lambda c: (DESTOPS[c["op"]], c["line"]) not in seen)[:cap]


def derive_dest(src, cl, keep, func, fname, asm_vs, given, fn0, prio=True, say=print, cap=12):
    """The two-address destination derive (docs/c2/c2force.md "The two-address destination"): after the inline lines
    and before every other kind, since a forced copy renumbers the temps they name. Each candidate where the code
    differs (dest_cands) is tried with its other source overwritten; kept when (rdiff, bdiff) falls: register-blind
    first, as derive_inline, because the registers are derived afterwards (M&B 0x524420: bdiff 4 -> 12, rdiff 2 -> 0).
    A copy adds references to the variable, which raises its priority in Color: when that alone moved it,
    `prio VAR <its unforced priority>` puts it back (tried with `prio`, kept when bdiff falls).
    -> (dest lines, [prio tuple], True when they give the original's code: bdiff 0)."""
    orig = tsweep.orig_instrs(asm_vs)

    def trial(name, ls):
        log, asm, _ = compile_one(src, cl, os.path.join(keep, name), func, [], ls)
        L = tsweep.listing_instrs(asm, fname)
        return (tsweep.rdiff(L, orig), tsweep.bdiff(L, orig)), log, asm

    best, log, asm = trial("list", ["dest %s %d 1" % (fname, DESTLIST)])
    if not best[1]:
        return [], [], False
    allc = dest_log(log)[1].get(fname) or []
    have = {int(x.split()[2]) for x in given}
    cs = [c for c in dest_cands(allc, asm, fname, orig, cap) if c["k"] not in have]
    say("# dest derive against %s: %d two-address candidate(s), %d where the code differs; rdiff %d bdiff %d" % (
        os.path.basename(asm_vs), len(allc), len(cs), best[0], best[1]))
    kept, klog, stop = [], None, []

    def ev(c):
        if out_of_time():
            stop.append(1)
            return None
        ln = "dest %s %d %d" % (fname, c["k"], 3 - c["dest"])
        return (ln,) + trial("k%d" % c["k"], kept + [ln])

    def take(c, r):
        nonlocal best, klog
        if r is None:
            return False
        ln, sc, lg, _asm = r
        ok = sc < best and any(e["what"] == "applied" for e in
                               dest_log(lg)[0].get(dll_order(kept + [ln]).index(ln), []))
        say("#   %-8s %s line %d: rdiff %d bdiff %d%s" % ("%d %d" % (c["k"], 3 - c["dest"]), DESTOPS[c["op"]], c["line"],
                                                         sc[0], sc[1], ", kept" if ok else ""))
        if ok:
            kept.append(ln)
            best, klog = sc, lg
        return ok
    spec_scan(cs, ev, take)
    if stop:
        skip_for_budget("the rest of the dest derive")
    pl = []
    if kept and best[1] and prio and c2trace.force_point("spill") and not out_of_time():
        fn1 = pick_func(rows_of(klog, func), func)
        for c in [c for c in cs if "dest %s %d %d" % (fname, c["k"], 3 - c["dest"]) in kept]:
            v = c["src"][2 - c["dest"]].lstrip("_")         # (the source now overwritten)
            r0, r1 = prio_rows(fn0, v), prio_rows(fn1, v)
            if len(r0) != 1 or len(r1) != 1 or r0[0]["prio"] == r1[0]["prio"]:
                continue
            d = (fname, v, "prio", str(r0[0]["prio"]))
            sc, _lg, _a = trial("prio%d" % c["k"], kept + swap_lines(pl + [d]))
            ok = (sc[1], sc[0]) < (best[1], best[0])
            say("#   prio %s %s (its priority without the copy; %d with it): rdiff %d bdiff %d%s" % (
                v, d[3], r1[0]["prio"], sc[0], sc[1], ", kept" if ok else ""))
            if ok:
                pl.append(d)
                best = sc
    return kept, pl, not best[1]


def swap_log(log):
    """{directive index: [event]} from the swap `# c2force` lines."""
    ev = collections.defaultdict(list)
    for ln in log.splitlines():
        m = WLINE.match(ln)
        if m:
            k, what, fn, kk, op, n, w1, w2, x87, why = m.groups()
            ev[int(k)].append(dict(what=what, func=fn, k=int(kk), op=int(op, 16), n=int(n), x87=bool(x87), why=why))
    return ev


def derive_swaps(src, cl, keep, fname, asm_vs, bundle=None):
    """[(fname, K, note)]: the pass-2 sorts whose operand order the original's code shows the other way round
    (tools/opsites.py: a value graph over both listings pairs each commutative instruction by its operand values,
    docs/c2/symkeys.md section 13), K their ordinal among the function's sorts; and the verdict counts."""
    import opsites, symkeys
    funcs, b = bundle or opsites.trace_bundle(src, cl, keep=keep, func=fname)     # (bundle: main's prefetch of the same trace)
    sel = [f for f in funcs if f.name and c2trace.func_match(fname, f.name)]
    exact = [f for f in sel if f.name in (fname, "_" + fname)]
    sel = exact or sel
    if len(sel) != 1:
        return [], collections.Counter({"no function": 1})
    f = sel[0]
    bf = b["funcs"].get(f.name)
    if not bf or not bf.get("listing"):
        return [], collections.Counter({"no listing": 1})
    recs = opsites.analyse(f, bf, tsweep.orig_instrs(asm_vs), symkeys)
    ordinal = symkeys.sort_ordinals(f)          # the K `symkeys.py sites` and opsites print
    out, cnt = [], collections.Counter(r["status"] for r in recs)
    for r in recs:
        if r["status"] != "swap":
            continue
        e = r["e"]
        if len(r["want"]) > 2 and (r["ours"]["kind"] == "x87" or r.get("loose") or
                                   r["want"] != [1, 0] + list(range(2, len(r["want"])))):
            # a sum of three or more in another order: `swap` trades the first two of an integer one only
            cnt["swap"] -= 1
            cnt["wrong sum of 3+ (symkeys levers)"] += 1
            continue
        ops = ", ".join(symkeys.opdesc(o).split("  ")[0] for o in e[4][:2]) if hasattr(symkeys, "opdesc") else ""
        ins = r["ours"]["ins"] if r.get("ours") and r["ours"].get("ins") else ""
        out.append((fname, ordinal[r["idx"]], "line %d %s: %s%s" % (e[3], e[2], ops, ("; ours " + ins) if ins else "")))
    return out, cnt


def parse_fpreg(text):
    """fpreg:VAR=st|mem -> (VAR, st|mem)."""
    m = re.fullmatch(r"fpreg:([^=\s]+)=(st|mem)", text)
    if not m:
        sys.exit("c2force: --force %r: want fpreg:VAR=st or fpreg:VAR=mem (VAR an x87 `regs` row name)" % text)
    return m.group(1), m.group(2)


# ---------------------------------------------------------------------------------- spill (keep a value in memory)
# docs/c2/c2force.md "Spill". `spill FUNC VAR`: every web named VAR (a `regs` row name; its split pieces too) gets a
# benefit below any load cost as SpillObvious looks at it, so Color's own path for a web not worth a register spills
# it (SpillObvious, or SpillOrDefer after one deferral; a multi-block web with enterloads is cut into one-block pieces
# first, which the same rule spills).
BLINE = re.compile(r"^# c2force (\d+) (spill|unspill) (\S+) (\S+) gr ([0-9a-f]+) web ([0-9a-f]+) nrefs (-?\d+) "
                   r"benefit (-?\d+) (?:-> (-?\d+)|kept)$")


def parse_spill(text, kw="spill"):
    """spill:VAR (unspill:VAR) -> VAR."""
    m = re.fullmatch(kw + r":([^=\s]+)", text)
    if not m:
        sys.exit("c2force: --force %r: want %s:VAR (VAR a `regs` row name, k<value> for a constant)" % (text, kw))
    return m.group(1)


def spill_log(log):
    ev = collections.defaultdict(list)
    for ln in log.splitlines():
        m = BLINE.match(ln)
        if m:
            ev[int(m.group(1))].append(dict(kind=m.group(2), web=int(m.group(6), 16), gr=int(m.group(5), 16),
                                            nrefs=int(m.group(7)), ben=int(m.group(8)), kept=m.group(9) is None))
    return ev


def _in_reg(out):
    return isinstance(out, str) and out not in ("spill/defer", "uncolourable", "?") and not out.startswith("split")


def _spill_fates(fn, var, grs=None):
    """The `-> reg` column of every row of var (its pieces in pop order), from a regs report. VAR#k: the k-th row
    only; with grs (the webs a forced compile's log names) the rows of those webs."""
    var, _, k = var.partition("#")
    rows = [r for r in (fn or {}).get("rows", []) if named(r, var) and r.get("cls") in (0, None)]
    if grs is not None:                       # (GLOBREG, web) pairs: later passes reuse a GLOBREG for other webs
        exact = [r for r in rows if (r.get("gr"), r.get("id")) in grs]
        rows = exact or [r for r in rows if r.get("gr") in {g for g, _ in grs}]
    elif k:
        rows = rows[int(k) - 1:int(k)]
    return [r.get("out") or "?" for r in rows]


STACKMEM = re.compile(r"^(?:\w+ ptr )?\[(?:esp|ebp)(?: [+-] (?:0x)?[0-9a-f]+)?\]$")


def spill_votes(src, func, asm_vs, asm_func, cl, keep):
    """{regs name: (memory votes, register votes)} over the aligned instructions (regmap's alignment): where we have
    the value's register as a whole operand and the original, in the same instruction and position, a stack slot
    (`mov ecx, edi` against `mov ecx, [esp+0x10]`), the original keeps it in memory there."""
    import regmap, c2scratch
    d = os.path.join(keep, "regmap")
    hooks = c2scratch.HOOKS + c2scratch._color_hooks() + [h for _, h in c2scratch.origin_hooks()]
    _, _, rc, out, log = c2trace.run_trace(src, hooks, cl, keep=d, quiet=True)
    _, final = regmap.sources(log, func, len(c2scratch.HOOKS))
    if not final:
        return {}
    asm = os.path.join(d, os.path.splitext(os.path.basename(src))[0] + ".asm")
    ops = regmap.final_ops(final)
    lst = tsweep.listing_cs_offsets(asm, asm_func)
    offs = sorted(lst)
    ours = [regmap.norm((lst[o].split()[0], lst[o].split(None, 1)[1] if " " in lst[o] else "")) for o in offs]
    orig = [regmap.norm(x) for x in tsweep.orig_instrs(asm_vs)]
    mem, reg = collections.Counter(), collections.Counter()
    base_ = re.compile(r"\[(e[a-d]x|e[sd]i|ebp)(?: [+-] |\])")

    def reloaded(seq, j, r):
        """seq loaded r from a stack slot within its 6 instructions before j (or copied it from such a register)"""
        for q in range(j - 1, max(j - 7, -1), -1):
            mn, ops = seq[q]
            dst = ops.split(",")[0].strip()
            if regmap.wide(dst) == r if regmap.REG.fullmatch(dst) else False:
                srcop = ops.split(",", 1)[1].strip() if "," in ops else ""
                if mn == "mov" and regmap.REG.fullmatch(srcop):      # a copy of a reloaded register
                    return reloaded(seq, q, regmap.wide(srcop))
                return mn == "mov" and STACKMEM.match(srcop) is not None
        return False
    for i, j in regmap.align(ours, orig):
        o = offs[i]
        if o not in ops or ours[i][0] != orig[j][0]:
            continue
        a = [x.strip() for x in ours[i][1].split(",")]
        b = [x.strip() for x in orig[j][1].split(",")]
        if len(a) != len(b):
            continue
        for k, x in enumerate(a):
            ma, mb = base_.search(x), base_.search(b[k])
            if ma and mb:                           # an address: our base register against the original's
                for r, var in ops[o]:
                    if r == ma.group(1) and regmap.rclass(r) == "int":
                        if reloaded(orig, j, mb.group(1)) and not reloaded(ours, i, r):
                            mem[regmap.regs_name(var)] += 1
                        else:
                            reg[regmap.regs_name(var)] += 1
                continue
            if not regmap.REG.fullmatch(x):
                continue
            for r, var in ops[o]:
                if r != regmap.wide(x) or regmap.rclass(r) != "int":
                    continue
                if STACKMEM.match(b[k]):
                    mem[regmap.regs_name(var)] += 1
                elif regmap.REG.fullmatch(b[k]):
                    # a register the original just reloaded from a stack slot (within 6 instructions, through
                    # copies) where ours has VAR's register: a use of VAR from memory, as for an address base above.
                    # M&B 0x41a6b0: `add eax, ebx` against `mov eax, [ebp-0x18]; add ecx, eax` (_Newvec); counted
                    # as a register vote, the search found no value. A destination that is only written (mov, lea)
                    # is a definition, not a use.
                    use = k > 0 or ours[i][0] not in ("mov", "lea", "movzx", "movsx", "pop", "setne", "sete")
                    if use and reloaded(orig, j, regmap.wide(b[k])) and not reloaded(ours, i, r):
                        mem[regmap.regs_name(var)] += 1
                    else:
                        reg[regmap.regs_name(var)] += 1
    return {v: (mem[v], reg[v]) for v in set(mem) | set(reg)}


def derive_spill(src, cl, keep, func, fname, asm_vs, asm_func, fn, given, say=print, cap=6):
    """[(fname, VAR, "spill")]: a greedy search over the values the original keeps in memory where we have a register
    (spill_votes: any memory vote; the values with more memory than register votes first, then by memory votes),
    at most `cap`, each tried on top of the lines kept so far (`given`: the other kinds), kept when the forced code
    comes closer (bdiff, then rdiff). A value the original keeps in a register for a stretch and in memory after it
    (a split; M&B 0x41a6b0 _Newvec: eax from the call to its store, reloaded from [ebp-0x18] after) has more register
    than memory votes, and a whole spill can still be the closer code: the compile decides."""
    v = spill_votes(src, func, asm_vs, asm_func, cl, keep)
    colour = {r["name"] for r in fn.get("rows", []) if _in_reg(r.get("out"))}
    cand = sorted((x for x in v if x in colour and v[x][0] > 0),
                  key=lambda x: (v[x][0] <= v[x][1], -v[x][0], v[x][1], x))
    orig = tsweep.orig_instrs(asm_vs)
    tried, kept, alone, cnt = [], [], [], [0]

    def score_log(lines):
        dirs = [tuple(x.split()[1:4]) for x in lines if x.startswith("reg ")]
        cnt[0] += 1
        log, asm, _ = compile_one(src, cl, os.path.join(keep, "s%d" % cnt[0]), func, dirs,
                                  [x for x in lines if not x.startswith("reg ")])
        L = tsweep.listing_instrs(asm, fname)
        return pscore(L, orig), log

    def score(lines):
        return score_log(lines)[0]
    if not cand:                                # nothing to try: no compile
        say("# spill search: no value the original keeps in memory where we have a register (memory/register votes: "
            "%s)" % (" ".join("%s:%d/%d" % (x, v[x][0], v[x][1]) for x in sorted(v)[:8]) or "-"))
        return []
    best = score(list(given))
    say("# spill search: %d value(s) the original keeps in memory where we have a register (memory/register votes: %s); with the other "
        "kinds bdiff %d rdiff %d" % (len(cand), " ".join("%s:%d/%d" % (x, v[x][0], v[x][1]) for x in cand[:cap]) or "-",
                                     best[0], best[1]))
    stop = []

    def ev_sp(x):
        if out_of_time():
            stop.append(1)
            return None
        return score(list(given) + ["spill %s %s" % (fname, y) for y in kept] + ["spill %s %s" % (fname, x)])

    def take_sp(x, sc):
        nonlocal best
        if sc is None:
            return False
        tried.append(x)
        if sc < best:
            kept.append(x)
            best = sc
            say("#   spill %s %s   (bdiff %d rdiff %d)" % (fname, x, sc[0], sc[1]))
            return True
        alone.append((sc, "spill %s %s" % (fname, x)))
        return False
    spec_scan(cand[:cap], ev_sp, take_sp)
    if stop:
        skip_for_budget("the rest of the spill search")
    more, best = search_pairs("spill search", [(x,) for _sc, x in sorted(alone, key=lambda t: t[0])],
                              lambda: list(given) + ["spill %s %s" % (fname, y) for y in kept], best, score_log, say=say)
    return [(fname, x, "spill") for x in kept + [m.split()[2] for m in more]]


IMMOP = re.compile(r"^-?(?:0x[0-9a-f]+|\d+)$")
NARROW = {"al": 8, "bl": 8, "cl": 8, "dl": 8, "ah": 8, "bh": 8, "ch": 8, "dh": 8, "ax": 16, "bx": 16, "cx": 16,
          "dx": 16, "si": 16, "di": 16, "bp": 16}


def unspill_votes(asm, asm_func, asm_vs):
    """{k<value>: Counter(the original's register)}: aligned instructions (same mnemonic, operands of the same kind
    where an immediate and a register both count as a value) where we have an immediate and the original, in the same
    position, an integer register: the original keeps that constant in a register there (`mov byte [esi+0x188], 0`
    against `mov byte [esi+0x188], bl`). The value is read at the register's width (`0xff` against `bl` is k-1).
    A relocated address reads 0 in our object; the search's compiles weed such a vote out."""
    import regmap
    lst = tsweep.listing_cs_offsets(asm, asm_func)
    offs = sorted(lst)
    ours = [regmap.norm((lst[o].split()[0], lst[o].split(None, 1)[1] if " " in lst[o] else "")) for o in offs]
    orig = [regmap.norm(x) for x in tsweep.orig_instrs(asm_vs)]

    def ops(x):
        return [o.strip() for o in x[1].split(",")] if x[1].strip() else []

    def key(x):
        return (x[0],) + tuple("M" if "[" in o else "V" for o in ops(x))
    a, b = [key(x) for x in ours], [key(x) for x in orig]
    sm = seqmatch.SequenceMatcher(None, a, b, autojunk=False)
    votes = collections.defaultdict(collections.Counter)
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag not in ("equal", "replace") or i2 - i1 != j2 - j1:
            continue
        for i, j in zip(range(i1, i2), range(j1, j2)):
            if a[i] != b[j]:
                continue
            for x, y in zip(ops(ours[i]), ops(orig[j])):
                if not (IMMOP.match(x) and regmap.REG.fullmatch(y) and regmap.rclass(regmap.wide(y)) == "int"):
                    continue
                v, w = int(x, 0), NARROW.get(y, 32)
                v &= (1 << w) - 1
                v = v - (1 << w) if v >= 1 << (w - 1) else v
                votes["k%d" % v][regmap.wide(y)] += 1
    return votes


def derive_unspill(src, cl, keep, func, fname, asm_vs, asm_func, fn, given, asm0, say=print, cap=3):
    """[(fname, k<value>, "unspill") and (fname, k<value>, REG) reg tuples]: a search over the constants the original
    keeps in a register where we have an immediate (unspill_votes, on the unforced listing asm0) and whose webs
    SpillObvious or SpillOrDefer left without one (regs rows spill/defer): `unspill FUNC kV` alone, then with `reg FUNC
    kV REG` (the register the votes want), each one forced compile on top of `given` and the lines kept so far, kept
    when the forced code comes closer (bdiff, then rdiff). At most `cap` constants, the most voted first."""
    orig = tsweep.orig_instrs(asm_vs)
    tried, kept, alone, cnt = [], [], [], [0]

    def score_log(lines):
        dirs = [tuple(x.split()[1:4]) for x in lines if x.startswith("reg ")]
        cnt[0] += 1
        log, asm, _ = compile_one(src, cl, os.path.join(keep, "u%d" % cnt[0]), func, dirs,
                                  [x for x in lines if not x.startswith("reg ")])
        L = tsweep.listing_instrs(asm, fname)
        return pscore(L, orig), log

    def score(lines):
        return score_log(lines)
    v = unspill_votes(asm0, asm_func, asm_vs)
    spilled = {c2regs.kname(r) for r in fn.get("rows", []) if r.get("out") == "spill/defer" and c2regs.kname(r)}
    cand = sorted((k for k in v if k in spilled), key=lambda k: (-sum(v[k].values()), k))
    if not cand:
        return []
    best, _ = score(list(given))
    say("# unspill search: %d constant(s) the original keeps in a register where we have an immediate, with a web "
        "spilled or deferred in ours (%s); with the other kinds bdiff %d rdiff %d" % (
            len(cand), " ".join("%s:%s" % (k, ",".join("%s:%d" % x for x in v[k].most_common())) for k in cand[:cap])
            or "-", best[0], best[1]))
    out = []
    for k in cand[:cap]:
        if out_of_time():
            skip_for_budget("the rest of the unspill search")
            break
        reg = v[k].most_common(1)[0][0]
        for extra in (["unspill %s %s" % (fname, k)], ["unspill %s %s" % (fname, k), "reg %s %s %s" % (fname, k, reg)]):
            tried.append(k)
            sc, _ = score(list(given) + kept + extra)
            if sc < best:
                best = sc
                kept += extra
                out.append((fname, k, "unspill"))
                if len(extra) > 1:
                    out.append((fname, k, reg))
                say("#   %s   (bdiff %d rdiff %d)" % ("; ".join(extra), sc[0], sc[1]))
                break
            alone.append((sc, tuple(extra)))
    # two constants kept in registers only together: pairs of the trials not kept (a unit: one constant's lines)
    more, best = search_pairs("unspill search", [u for _sc, u in sorted(alone, key=lambda t: t[0])],
                              lambda: list(given) + kept, best, score_log, say=say,
                              compat=lambda a_, b_: a_[0].split()[2] != b_[0].split()[2])
    for x in more:
        f = x.split()
        out.append((fname, f[2], "unspill") if f[0] == "unspill" else (fname, f[2], f[3]))
    return out


def report_spill(k, d, base, bev, echo, dead, fn0, fn1, counts):
    f, var, _ = d
    head = "  %s %-17s" % (d[2], var)
    if echo.get(base + k) in ("unsupported", "bad"):
        print(head + " BAD directive (the DLL could not read it)")
        counts["bad"] += 1
        dead.add(base + k)
        return
    es = bev.get(base + k, [])
    was = _spill_fates(fn0, var)
    now = _spill_fates(fn1, var, {(e["gr"], e["web"]) for e in es}) if "#" in var else _spill_fates(fn1, var)
    if not es:
        b, _, nth = var.partition("#")
        nr = len(_spill_fates(fn0, b))
        print(head + " not reached: " + (
            "%s has %d web(s) in the regs report, not #%s%s" % (b, nr, nth, _unrowed(b, nr))
            if nth and nr and int(nth) > nr else
            "web #%s of %s was not looked at by SpillObvious in the forced compile" % (nth, b) if nth and nr else
            "no web named %s went through SpillObvious (%s)" % (
                var, not_reached(fn0 if f == fn0.get("name") else None, var) if fn0 else "not register-allocated")))
        counts["not reached"] += 1
        dead.add(base + k)
        return
    pieces = ", ".join("web %x nrefs %d benefit %d" % (e["web"], e["nrefs"], e["ben"]) for e in es)
    inreg = [x for x in now if _in_reg(x)]
    if d[2] == "unspill":
        head = "  unspill %-15s" % var
        if all(e["kept"] for e in es):
            print(head + " applied  (%s): benefit already positive, not spilled unforced (the compiler's own "
                         "choice): %s" % (pieces, ", ".join(now) or "-"))
            counts["applied"] += 1
        elif now and len(inreg) == len(now):
            print(head + " applied  (%s; forced to benefit 1): in a register; unforced: %s; forced: %s" % (
                pieces, ", ".join(was) or "-", ", ".join(now)))
            counts["applied"] += 1
        elif inreg:
            print(head + " PARTLY   (%s; forced to benefit 1): %d of %d web(s) got a register; unforced: %s; forced: "
                         "%s" % (pieces, len(inreg), len(now), ", ".join(was) or "-", ", ".join(now)))
            counts["partly"] += 1
            PARTLY[base + k] = None
        else:
            print(head + " REFUSED  (%s; forced to benefit 1): no register: Color found none free over the web's range "
                         "(uncolourable, its pieces spilled); forced: %s" % (pieces, ", ".join(now) or "-"))
            counts["refused"] += 1
            dead.add(base + k)
        return
    if not any(_in_reg(x) for x in was):
        print(head + " applied  (%s): already in memory unforced (the compiler's own choice)" % pieces)
        counts["applied"] += 1
    elif not inreg:
        print(head + " applied  (%s): in memory; unforced: %s; forced: %s" % (
            pieces, ", ".join(was) or "-", ", ".join(now) or "spilled before the priority list"))
        counts["applied"] += 1
    else:
        print(head + " PARTLY   (%s): a piece kept a register (%s); unforced: %s; forced: %s" % (
            pieces, ", ".join(inreg), ", ".join(was) or "-", ", ".join(now)))
        counts["partly"] += 1
        PARTLY[base + k] = None


FLINE = re.compile(r"^# c2force (\d+) applied (\S+) fpreg (\S+) gr ([0-9a-f]+) web ([0-9a-f]+) prio (-?\d+) benefit (-?\d+) "
                   r"-> (st|mem)(?: #(\d+))?( color)?$")


def fpreg_log(log):
    ev = collections.defaultdict(list)
    for ln in log.splitlines():
        m = FLINE.match(ln)
        if m:
            ev[int(m.group(1))].append(dict(web=int(m.group(5), 16), gr=int(m.group(4), 16), prio=int(m.group(6)),
                                            ben=int(m.group(7)), color=bool(m.group(10))))
    return ev


def _fp_fates(fn, var, grs=None):
    """The `-> reg` column of every x87 row of var (its pieces in pop order), from a regs report. VAR may be an
    aggregate field's name, `t+4` (c2regs.field_name: its rows are local<key>). VAR#k: the k-th row only; with grs
    (the webs a forced compile's log names) the rows of those webs."""
    var, _, k = var.partition("#")
    rows = fp_rows(fn, var)
    if grs is not None:
        rows = [r for r in rows if r.get("gr") in grs]
    elif k:
        rows = rows[int(k) - 1:int(k)]
    return [(r.get("out") or "?") + (" (a piece of pass %d)" % _so_pass(fn, r) if (_so_pass(fn, r) or 1) > 1 else "")
            for r in rows]


def _so_pass(fn, r):
    """The Spillcosts pass that costed a regs row's web (its SpillObvious look: the `so` event of its GLOBREG and web
    number, the last one up to the row's pass); above 1 the web is a split piece (14.00 / 15.00 x87 rows: a value cut
    before its pop has no row of its own, only its pieces). None when no such event was logged (13.10's FPColor)."""
    ps = [d.get("npass") for d in (fn or {}).get("dec") or [] if d.get("t") == "so" and d.get("gr") == r.get("gr")
          and d.get("num") == r.get("id") and (d.get("npass") or 0) <= (r.get("npass") or 0)]
    return max(ps) if ps else None


def fp_on(out):
    """True when a regs row's outcome keeps the x87 value on the stack: 13.10 FPColor's `x87 stack`, 14.00 / 15.00
    Color's class-1 register (`GF0`..`GF7`, mapped to ST(i) after Color)."""
    out = str(out or "")
    return out.startswith("x87 stack") or re.match(r"GF[0-7]\b", out) is not None


def fp_row(fn, var):
    """The regs row name of an fpreg VAR: itself, or for a field name (`t+4`) the member's local<key>."""
    return next((k for k, v in ((fn or {}).get("_fields") or {}).items() if v == var), var)


def fp_rows(fn, var):
    """The x87 rows of VAR (a regs name or a field name), in the regs report's order (pop order, as `reg VAR#k`)."""
    var = fp_row(fn, var)
    return [r for r in (fn or {}).get("rows", []) if r["name"] == var and r.get("cls") == 1]


def fp_ordinals(fn):
    """{(regs name, k): j}: the k-th x87 row of a name (the regs report's order, the numbering `reg VAR#k` uses: pop
    order) is the j-th web of that name FPAddToPriorityList inserted, where the DLL's fpreg acts (it cannot know the
    pop order of a web it inserts). Read from FPColor's events in the regs report: each row's web is the latest insert
    of its GLOBREG before the pop, drop or split that made the row. The forced compile inserts the same webs in the
    same order up to the first web it changes, so the k-th row's j holds for one #k line of a name (with several, the
    later ones count on the forced order; the report names the web each one applied to). 14.00 / 15.00 (no FPColor
    events: x87 values are Color's class 1) the DLL acts at SpillObvious' look, so the numbers are spill_ordinals' for
    the class-1 rows."""
    if not (fn or {}).get("fp"):
        return spill_ordinals(fn, (1,))
    fp = (fn or {}).get("fp") or {}
    rows = [r for r in (fn or {}).get("rows", []) if r.get("cls") == 1]
    out, last, nins, seen = {}, {}, collections.Counter(), collections.Counter()
    i = 0
    for e in fp.get("ev", []):
        if e["t"] == "ins":
            nins[e["name"]] += 1
            last[e["gr"]] = (e["name"], nins[e["name"]])
        elif e["t"] in ("pop", "drop", "rm") and i < len(rows) and "%x" % rows[i]["gr"] == e["gr"]:
            nm, j = last.get(e["gr"], (rows[i]["name"], None))
            seen[rows[i]["name"]] += 1
            if j is not None:
                out[(rows[i]["name"], seen[rows[i]["name"]])] = j
            i += 1
    return out


FPK = {}            # fp_ordinals of the unforced compile (and "_fn": it): compile_one gives the DLL insert numbers
SPK = {}            # spill_ordinals of the unforced compile: the same for `spill VAR#k`


def spill_ordinals(fn, classes=(0, None)):
    """{(regs name, k): j}: the k-th row of a name in the regs report (pop order, `reg VAR#k`'s numbering) is the web
    SpillObvious looked at j-th among the webs of that name (its `so` events), where the DLL's spill acts. Each row's
    web is the last `so` event of its GLOBREG and web number. As for fpreg, exact for one #k line of a name."""
    out, seen = {}, collections.Counter()
    fn = fn or {}
    so = [d for d in fn.get("dec") or [] if d.get("t") == "so"]
    rows = [r for r in fn.get("rows", []) if r.get("cls") in classes]
    kn = {r.get("gr"): c2regs.kname(r) for r in rows if c2regs.kname(r)}   # a constant's k<value> (its GLOBREG's)
    immof = fn.get("immof", {})

    def kof(d):
        """The k<value> the DLL reads off this sighting's web (fgrkname), from that pass's Spillcosts terms. GLOBREGs
        are reused across passes (M&B 0x4b7460: pass 1's g_game web sat at the address of pass 2's zero), so the
        regs rows' GLOBREG -> name map is only the fallback, and only for a sighting of a constant."""
        im = immof.get((d.get("npass"), d["gr"]))
        if im:
            return c2regs.kname(im)
        return kn.get(d["gr"]) if str(d.get("name", "")).startswith("imm") else None

    nth, idx, kidx = collections.Counter(), {}, {}
    for d in so:
        nth[d.get("name")] += 1
        idx[(d.get("npass"), d["gr"], d["num"])] = idx[(d["gr"], d["num"])] = nth[d.get("name")]
        k = kof(d)
        if k:                                # the DLL counts a constant's sightings under k<value> too
            nth[k] += 1
            kidx[(d.get("npass"), d["gr"], d["num"])] = kidx[(d["gr"], d["num"])] = nth[k]
    for r in rows:
        seen[r["name"]] += 1
        key = (r.get("npass"), r.get("gr"), r.get("id"))
        j = idx.get(key, idx.get(key[1:]))
        if j is not None:
            out[(r["name"], seen[r["name"]])] = j
        k = c2regs.kname(r)
        if k:
            seen[k] += 1
            j = kidx.get(key, kidx.get(key[1:]))
            if j is not None:
                out[(k, seen[k])] = j
    for nm, c in nth.items():                 # how many webs of each name SpillObvious looked at (the report's
        out[("_seen", nm)] = c                # not-reached reason: a pass cut short has webs with no regs row)
    return out


def _unrowed(name, nrows):
    """The not-reached note for `spill NAME#k` past the regs rows, when SpillObvious looked at more webs of NAME than
    the report has rows: a web InsertSplitPoints cut before its pop (regalloc.md 3.6.5) has no row, its pieces are
    the next pass's webs (M&B 0x4b7460: pass 1's zero web, nrefs 15, benefit 4, marked at the split point and removed
    before its pop; pass 2's piece is k0#1), so no #k names it, but plain NAME reaches it."""
    n = SPK.get(("_seen", name), 0)
    if n <= nrows:
        return ""
    return ("; SpillObvious looked at %d web(s) of %s: %d of them have no regs row (no pop: a web cut "
            "into pieces before it, as InsertSplitPoints does), so no #k (`spill %s` without #k reaches them too)" % (n, name, n - nrows, name))


def dll_line(x):
    """A directive line as the DLL gets it: `fpreg FUNC VAR#k W`, k the k-th regs row (pop order, as `reg VAR#k`),
    becomes the insert number of that row's web (fp_ordinals); a k with no row becomes 9999 (never reached; the
    report says why)."""
    f = x.split()
    if len(f) == 4 and f[0] == "prio":
        return prio_dll_line(f)
    if len(f) == 3 and f[0] in ("spill", "unspill") and "#" in f[2]:
        v, _, k = f[2].partition("#")
        if k.isdigit():
            return "%s %s %s#%d" % (f[0], f[1], v, SPK.get((v, int(k)), 9999))
    if len(f) == 4 and f[0] == "fpreg" and "#" in f[2]:
        v, _, k = f[2].partition("#")
        if k.isdigit():
            j = FPK.get((fp_row(FPK.get("_fn"), v), int(k)), 9999)
            return "fpreg %s %s#%d %s" % (f[1], v, j, f[3])
    return x


def fp_candidates(fn):
    """[(VAR, st|mem, regs row)] for the fpreg search, in the regs report's order: `st` for each x87 web c2 left off
    the stack, `mem` for each it kept there (the original may drop that value to memory: M&B 0x48a420). VAR is the
    name the DLL takes: an aggregate field's `t+4` for its local<key> row (c2regs.field_name); the plain name for the
    first row of a name (it applies to its pieces too) and `VAR#k` for the k-th row after it (as `reg VAR#k`; M&B
    0x4b3ce0: three webs named c, the second and third the first's pieces). Constants
    and, for `st`, temps are left out (temps' split pieces). 14.00 / 15.00 (Color's class 1): a web cut before its pop
    has no row, only its pieces, which may all be on the stack (GF registers); such a piece (costed in a later pass,
    _so_pass) is tried as `st` too: popped first, the value may stay whole (tests/data/c2force/x87color.c rowk)."""
    fields = fn.get("_fields") or {}
    rows = [r for r in fn.get("rows", []) if r.get("cls") == 1 and not re.fullmatch(r"_?_real@\w+|k\d+_\d+", r["name"])]
    k = collections.Counter()
    out = []
    for r in rows:
        k[r["name"]] += 1
        nm = fields.get(r["name"], r["name"])
        nm = "%s#%d" % (nm, k[r["name"]]) if k[r["name"]] > 1 else nm     # the first web: the plain name (its pieces too)
        on = fp_on(r.get("out"))
        piece = on and str(r.get("out", "")).startswith("GF") and (_so_pass(fn, r) or 1) > 1
        if (not on or piece) and re.fullmatch(r"t\d+", r["name"]):
            continue
        out.append((nm, "mem" if on and not piece else "st", r))
    return out


def derive_fpreg(src, cl, keep, func, fname, asm_vs, fn, given, say=print, cap=12):
    """[(fname, VAR, st|mem)]: a greedy search, one forced compile per trial (the original's listing does not say
    which x87 value FPColor kept: the stack code has no names): every x87 web of fn that c2 did not keep on the stack
    is tried as `st`, then every one it kept as `mem` (fp_candidates), each on top of the lines kept so far (`given`:
    the other kinds' directive lines), at most `cap` of each, and kept when the forced code comes closer to the
    original (bdiff, then rdiff)."""
    cands = fp_candidates(fn)
    cand = [(v, w) for v, w, _ in cands if w == "st"][:cap] + [(v, w) for v, w, _ in cands if w == "mem"][:cap]
    orig = tsweep.orig_instrs(asm_vs)

    def score_log(lines):
        dirs = [tuple(x.split()[1:4]) for x in lines if x.startswith("reg ")]
        cnt[0] += 1
        log, asm, _ = compile_one(src, cl, os.path.join(keep, "t%d" % cnt[0]), func, dirs,
                                  [x for x in lines if not x.startswith("reg ")])
        L = tsweep.listing_instrs(asm, fname)
        return pscore(L, orig), log

    def score(lines):
        return score_log(lines)[0]
    tried, kept, alone, cnt = [], [], [], [0]
    nst = sum(1 for _, w, _ in cands if w == "st")
    if not cand:                                # nothing to try: no compile (the score would only be printed)
        say("# fpreg search: no x87 value to try (none c2 left off the stack or kept there)")
        return []
    best = score(list(given))
    say("# fpreg search: %d x87 value(s) c2 left off the stack or cut (st: %s), %d it kept there (mem: %s); with the other "
        "kinds bdiff %d rdiff %d" % (nst, " ".join(v for v, w in cand if w == "st") or "-", len(cands) - nst,
                                     " ".join(v for v, w in cand if w == "mem") or "-", best[0], best[1]))
    stop = []

    def ev_fp(c):
        v, w = c
        if any(x == v.partition("#")[0] for x, _ in kept):     # the plain name kept: it covers VAR#k already
            return None
        if out_of_time():
            stop.append(1)
            return None
        return score(list(given) + ["fpreg %s %s %s" % (fname, x, y) for x, y in kept] + ["fpreg %s %s %s" % (fname, v, w)])

    def take_fp(c, sc):
        nonlocal best
        v, w = c
        if sc is None:
            return False
        tried.append(v)
        if sc < best:
            kept.append((v, w))
            best = sc
            say("#   fpreg %s %s %s   (bdiff %d rdiff %d)" % (fname, v, w, sc[0], sc[1]))
            return True
        alone.append((sc, "fpreg %s %s %s" % (fname, v, w)))
        return False
    spec_scan(cand, ev_fp, take_fp)
    if stop:
        skip_for_budget("the rest of the fpreg search")
    # two values that only go on the stack (or into memory) together; one value's two lines never pair
    more, best = search_pairs("fpreg search", [(x,) for _sc, x in sorted(alone, key=lambda t: t[0])
                                               if not any(x.split()[2].partition("#")[0] == y.partition("#")[0]
                                                          for y, _w in kept)],
                              lambda: list(given) + ["fpreg %s %s %s" % (fname, x, y) for x, y in kept], best,
                              score_log, say=say, compat=lambda a_, b_: a_[0].split()[2] != b_[0].split()[2])
    return [(fname, v, w) for v, w in kept] + [tuple(m.split()[1:4]) for m in more]


def report_fpreg(k, d, base, fev, echo, dead, fn0, fn1, counts):
    f, var, w = d
    head = "  fpreg %-12s %-4s" % (var, w)
    if echo.get(base + k) in ("unsupported", "bad"):
        print(head + " BAD directive (the DLL could not read it)")
        counts["bad"] += 1
        dead.add(base + k)
        return
    es = fev.get(base + k, [])
    if not es:
        b, _, nth = var.partition("#")
        nr = len(fp_rows(fn0, b))
        if nth and nr and int(nth) > nr:
            why = "%s has %d x87 web(s) in the regs report, not #%s" % (b, nr, nth)
        elif nth and nr:
            why = "web #%s of %s (insert %s) was not inserted in the forced compile (an earlier forced choice changed " \
                  "the splits?)" % (nth, b, FPK.get((fp_row(fn0, b), int(nth)), "?"))
        else:
            miss = {m[0]: m for m in (c2regs.missing(fn0) or [])} if fn0 else {}
            why = "no x87 web named %s went through %s (%s)" % (
                b, "FPColor's list" if (FPK.get("_fn") or {}).get("fp") else "Color's class 1 (SpillObvious)",
                "%s has no web: %s" % (b, miss[fp_row(fn0, b)][2]) if fp_row(fn0, b) in miss else
                "not an x87 value of %s" % f)
        print(head + " not reached: " + why)
        counts["not reached"] += 1
        dead.add(base + k)
        return
    was = _fp_fates(fn0, var)
    now = _fp_fates(fn1, var.partition("#")[0], {e["gr"] for e in es}) if "#" in var else _fp_fates(fn1, var)
    on = any(fp_on(x) for x in now)
    ok = on if w == "st" else not on
    color = any(e.get("color") for e in es)      # 14.00 / 15.00: Color's class 1
    pieces = ", ".join("web %x prio %d benefit %d" % (e["web"], e["prio"], e["ben"]) for e in es)
    if ok and w == "st" and not all(fp_on(x) for x in now):
        print(head + " PARTLY   (%s): on the stack in part, split by c2 (%s); unforced: %s; forced: %s" % (
            pieces, "at a call that kills GF0..GF7: OrderGlobregs; where coloured values and temporaries reach K = 8: "
                    "InsertSplitPoints" if color else
                    "at a call: FPInitialRegPressure; where its lifetime does not nest with the webs coloured before "
                    "it: FPCheckColorability", ", ".join(was) or "-", ", ".join(now)))
        counts["partly"] += 1
        PARTLY[base + k] = None
    elif ok:
        print(head + " applied  (%s); unforced: %s; forced: %s" % (pieces, ", ".join(was) or "-", ", ".join(now) or "-"))
        counts["applied"] += 1
    else:
        print(head + " REFUSED  (%s): %s: forced %s" % (
            pieces, ("Color kept it off the stack (popped first, its GF set was empty or InsertSplitPoints cut it: a "
                     "killing call, or temporaries alone at K = 8; or SpillObvious dropped a one-reference web)"
                     if w == "st" else "a piece kept a GF register") if color else
            "FPCheckColorability kept it off the stack (its lifetime does not nest with the webs coloured before it, "
            "or the stack is 8 deep)", ", ".join(now) or "-"))
        counts["refused"] += 1
        dead.add(base + k)


# ---------------------------------------------------------------------------------- pop order (prio)
# docs/c2/c2force.md "Pop order". `prio FUNC VAR[#k] first|last|before:OTHER[#k]|after:OTHER[#k]|N`: the prio Color's
# list sorts by (InsertInList: prio descending, then defOrd), set as SpillObvious looks at the web (the spill point).
# The DLL takes first, last, same or a number; before / after are resolved here, on the unforced compile's pops.
PRIO_MODE = re.compile(r"first|last|same|(?:before|after):[^\s:#]+(?:#\d+)?|-?\d+")
PRLINE = re.compile(r"^# c2force (\d+) prio (\S+) (\S+) gr ([0-9a-f]+) web ([0-9a-f]+) nrefs (-?\d+) benefit (-?\d+) "
                    r"prio (-?\d+) -> (-?\d+) #(\d+)$")
PRK = {}            # spill_ordinals of the unforced compile over the classes prio reaches, and "_fn": that compile


def parse_prio(text):
    """prio:VAR=first|last|before:OTHER|after:OTHER|N -> (VAR, "prio", MODE)."""
    m = re.fullmatch(r"prio:([^=\s]+)=(\S+)", text)
    if not m or not PRIO_MODE.fullmatch(m.group(2)):
        sys.exit("c2force: --force %r: want prio:VAR=first, prio:VAR=last, prio:VAR=before:OTHER, prio:VAR=after:OTHER "
                 "or prio:VAR=N (VAR, OTHER: `regs` row names, #k for the k-th row of a name)" % text)
    name_limits("--force", "prio - %s %s" % m.groups())
    return m.group(1), "prio", m.group(2)


def prio_log(log):
    ev = collections.defaultdict(list)
    for ln in log.splitlines():
        m = PRLINE.match(ln)
        if m:
            ev[int(m.group(1))].append(dict(web=int(m.group(5), 16), gr=int(m.group(4), 16), nrefs=int(m.group(6)),
                                            ben=int(m.group(7)), was=int(m.group(8)), prio=int(m.group(9)),
                                            nth=int(m.group(10))))
    return ev


def prio_classes(fn):
    """The register classes whose webs go through Color's list (and so SpillObvious): every class of fn's rows, less
    the x87 class on 13.10 (FPColor's own list: `fpreg`)."""
    cls = {r.get("cls") for r in (fn or {}).get("rows", [])}
    return tuple(c for c in cls if not (c == 1 and (fn or {}).get("fp")))


def set_prio_base(fn0):
    PRK.clear()
    PRK.update(spill_ordinals(fn0, prio_classes(fn0)))
    PRK["_fn"] = fn0


def prio_rows(fn, var):
    """The rows of VAR (a regs name or k<value>; VAR#k the k-th) in the classes prio reaches, in pop order."""
    b, _, k = var.partition("#")
    cls = prio_classes(fn)
    rows = [r for r in (fn or {}).get("rows", []) if named(r, b) and r.get("cls") in cls]
    return rows[int(k) - 1:int(k)] if k else rows


def prio_resolve(fn, var, mode):
    """The DLL's form of a prio line's MODE on the unforced compile fn: (first | last | same | N, None), or (None, why)
    when no list order puts VAR there. before:OTHER is OTHER's prio + 1 (VAR then pops right ahead of OTHER: above it
    and every web between them), after:OTHER its prio - 1; `same` when the unforced order already has it (the DLL
    then only logs the web). Refused: a name with no pop (cut before it, or spilled by SpillObvious: no priority to
    compare), OTHER in another class (another list), or the two never in the list together (one popped before the
    split round that costed the other)."""
    if not mode.startswith(("before:", "after:")):
        return mode, None
    rel, other = mode.split(":", 1)
    vs, os_ = prio_rows(fn, var), prio_rows(fn, other)
    if not vs:
        return None, "%s has no pop in the unforced compile (no web, or SpillObvious spilled it, or a split cut it " \
                     "before its pop): `%s` needs its priority; `first` / `last` reach every web of the name" % (var, mode)
    if not os_:
        return None, "%s has no pop in the unforced compile, so there is no priority to put %s %s" % (other, var, rel)
    v, o = vs[0], os_[0]
    if v.get("cls") != o.get("cls"):
        return None, "%s is class %s and %s class %s: each class has its own list (Color colours the classes one " \
                     "after the other)" % (var, v.get("cls"), other, o.get("cls"))
    first, second = (v, o) if rel == "before" else (o, v)
    born = _so_pass(fn, first) or 1
    if (second.get("npass") or 0) < born:
        return None, "%s pops in pass %d, before %s exists (a piece of split round %d): no priority puts %s %s it" % (
            second["name"], second.get("npass") or 0, first["name"], born, var, rel)
    if (v["pop"] < o["pop"]) == (rel == "before"):
        return "same", None
    return str(o["prio"] + (1 if rel == "before" else -1)), None


def prio_dll_line(f):
    """`prio FUNC VAR[#k] MODE` as the DLL gets it: #k the k-th regs row becomes the k-th SpillObvious look of that
    name (spill_ordinals), before / after a number (prio_resolve on the unforced compile). A line that cannot be
    resolved names no web (`VAR#99999`): never reached; the report says why."""
    _, fn_, var, mode = f
    val, why = prio_resolve(PRK.get("_fn"), var, mode)
    if val is None:
        return "prio %s %s#99999 same" % (fn_, var.partition("#")[0])
    if "#" not in var and mode.startswith(("before:", "after:")) and val != "same":
        var += "#1"         # the number is the first pop's: only that web gets it (a web cut before its pop, costed
                            # in an earlier pass at another pressure, keeps its own prio)
    if "#" in var:
        v, _, k = var.partition("#")
        if k.isdigit():
            var = "%s#%d" % (v, PRK.get((v, int(k)), 9999))
    return "prio %s %s %s" % (fn_, var, val)


def _class_order(fn, cls):
    return [(r["name"], r.get("npass")) for r in (fn or {}).get("rows", []) if r.get("cls") == cls]


def report_prio(k, d, base, pev, echo, dead, fn0, fn1, counts):
    f, var, _, mode = d
    head = "  prio %-14s %-10s" % (var, mode)
    if echo.get(base + k) in ("unsupported", "bad"):
        print(head + " BAD directive (the DLL could not read it)")
        counts["bad"] += 1
        dead.add(base + k)
        return
    val, why = prio_resolve(fn0, var, mode)
    if val is None:
        print(head + " REFUSED  " + why)
        counts["refused"] += 1
        dead.add(base + k)
        return
    es = pev.get(base + k, [])
    if not es:
        b, _, nth = var.partition("#")
        nr = len(prio_rows(fn0, b))
        print(head + " not reached: " + (
            "%s has %d row(s) in the regs report, not #%s%s" % (b, nr, nth, _unrowed(b, nr))
            if nth and nr and int(nth) > nr else
            "web #%s of %s was not looked at by SpillObvious in the forced compile" % (nth, b) if nth and nr else
            "no web named %s went through SpillObvious (%s)" % (
                var, not_reached(fn0 if f == fn0.get("name") else None, var) if fn0 else "not register-allocated")))
        counts["not reached"] += 1
        dead.add(base + k)
        return
    rows0 = prio_rows(fn0, var)
    grs = {(e["gr"], e["web"]) for e in es}
    rows1 = [r for r in prio_rows(fn1, var.partition("#")[0]) if (r.get("gr"), r.get("id")) in grs] or \
        prio_rows(fn1, var)
    pieces = ", ".join("web %x prio %d -> %d" % (e["web"], e["was"], e["prio"]) for e in es)
    cls = (rows0 or rows1 or [{}])[0].get("cls")
    o0, o1 = _class_order(fn0, cls), _class_order(fn1, cls)
    p0 = "pop %d" % rows0[0]["pop"] if rows0 else "no pop"
    p1 = "pop %d" % rows1[0]["pop"] if rows1 else "no pop"
    regs0 = ", ".join(str(r.get("out") or "?") for r in rows0) or "-"
    regs1 = ", ".join(str(r.get("out") or "?") for r in rows1) or "-"
    if val == "same" or (o0 == o1 and all(e["was"] == e["prio"] for e in es)):
        print(head + " applied  (%s): the unforced order already has it (the compiler's own choice); %s" % (pieces, p0))
        counts["applied"] += 1
        return
    if mode.startswith(("before:", "after:")):
        other = mode.split(":", 1)[1]
        os1 = prio_rows(fn1, other)
        held = bool(rows1 and os1 and (rows1[0]["pop"] < os1[0]["pop"]) == mode.startswith("before:"))
    else:
        held = any(r.get("prio") == es[0]["prio"] for r in rows1)
    if held and rows1 and not any(_in_reg(r.get("out")) for r in rows1) and all(r.get("ben", 1) <= 0 for r in rows1):
        held = False            # popped where asked, but with no benefit the pop only sends it to SpillOrDefer
    if held:
        print(head + " applied  (%s): %s -> %s; registers %s -> %s" % (pieces, p0, p1, regs0, regs1))
        counts["applied"] += 1
        return
    if not rows1:
        why = "no pop in the forced compile: SpillObvious spilled it (fewer than 2 references) or a split cut it first"
    elif any(r.get("ben", 1) <= 0 for r in rows1):
        why = "its benefit is not positive: the pop sends it to SpillOrDefer (deferred, then spilled or cut; the " \
              "deferred tail is ordered by benefit, InsertByBenefit copies a neighbour's prio), whatever its place: " \
              "`unspill` gives it a benefit"
    else:
        why = "c2 re-queued it at another priority (BetterToDefer: a foldable def pops after its components, at " \
              "min(component prio) - 1), or RestrictToReg pinned it to the head"
    print(head + " REFUSED  (%s): set, but c2's own step overrides the order: %s; %s -> %s; registers %s -> %s" % (
        pieces, why, p0, p1, regs0, regs1))
    counts["refused"] += 1


def prio_candidates(fn, regs, fname):
    """[(reg line, prio line)]: for each derived reg line `reg FUNC V REG` whose web got another register unforced,
    the web that took REG first (holder: an earlier colouring that listed V as a neighbour) -> `prio FUNC V
    before:C`: V popped ahead of C picks REG itself if nothing else holds it (rasim's `need 'V>C'`). No candidate when
    no colouring took REG (it was free when V popped: ChoosePhysReg's weights chose, not the order)."""
    out = []
    for d in regs:
        f, v, reg = d
        b, _, k = v.partition("#")
        cols = colourings(fn, b)
        if not cols:
            continue
        r = cols[int(k) - 1] if k and int(k) <= len(cols) else cols[0]
        if r.get("out") == reg or r.get("cls") not in prio_classes(fn):
            continue
        rows = prio_rows(fn, b)
        vk = "%s#%d" % (b, rows.index(r) + 1) if len(rows) > 1 else b
        m = re.match(r"(\S+) holds it \(pop (\d+)", holder(fn, dict(gr=r["gr"], had=r.get("out"), want=reg, var=b)))
        if not m:                   # REG was free when V popped: ChoosePhysReg's weights chose, not the order
            continue
        crow = next((x for x in fn["rows"] if x["pop"] == int(m.group(2))), None)
        crows = prio_rows(fn, m.group(1))
        c = "%s#%d" % (m.group(1), crows.index(crow) + 1) if crow in crows and len(crows) > 1 else m.group(1)
        line = "prio %s %s before:%s" % (f, vk, c)
        if prio_resolve(fn, vk, line.split()[3])[0] not in (None, "same"):
            out.append((d, line))
    return out


def derive_prio(src, cl, keep, func, fname, asm_vs, fn, dirs, mine, other, say=print, cap=6):
    """Pop orders that explain derived register lines: each derived reg line (`mine`) whose register an earlier
    colouring took gets the trial `prio V before:C` in its place (prio_candidates), one forced compile each on top of
    every other line (`dirs` less that one, `other`: the other kinds' lines), at most `cap`; kept when the forced code
    is no further from the original (bdiff, then rdiff): one choice upstream of the register replaces the forced
    register. Then the candidates left out are tried in pairs (search_pairs, --pairs). -> (dirs, [prio tuples])."""
    cands = prio_candidates(fn, [d for d in dirs if d in mine], fname)[:cap]
    if not cands:
        say("# prio search: no derived register a pop order explains (no reg line whose register an earlier "
            "colouring took)")
        return dirs, []
    orig = tsweep.orig_instrs(asm_vs)
    cnt = [0]

    def score_log(lines):
        rl = [tuple(x.split()[1:4]) for x in lines if x.startswith("reg ")]
        cnt[0] += 1
        log, asm, _ = compile_one(src, cl, os.path.join(keep, "t%d" % cnt[0]), func, rl,
                                  [x for x in lines if not x.startswith("reg ")])
        L = tsweep.listing_instrs(asm, fname)
        return pscore(L, orig), log

    cur, kept, alone = list(dirs), [], []

    def lines(c, ps):
        return ["reg %s %s %s" % d for d in c] + list(other) + list(ps)
    best = score_log(lines(cur, []))[0]
    say("# prio search: %d register line(s) a pop order may explain (%s); with the other lines bdiff %d rdiff %d" % (
        len(cands), "; ".join(p.split(None, 2)[2] for _, p in cands), best[0], best[1]))
    stop = []

    def ev_pr(c):
        d, p = c
        if out_of_time():
            stop.append(1)
            return None
        trial = [x for x in cur if x != d]
        ls = lines(trial, kept + [p])
        sc, log = score_log(ls)
        return trial, ls, sc, log

    def take_pr(c, r):
        nonlocal cur, best
        if r is None:
            return False
        d, p = c
        trial, ls, sc, log = r
        held = did_apply(log, dll_order(ls).index(p))
        if held and sc <= best:
            say("#   %s   (in place of `reg %s %s %s`: bdiff %d rdiff %d)" % (p, d[0], d[1], d[2], sc[0], sc[1]))
            cur, best = trial, sc
            kept.append(p)
            ev, _ = force_log(log)              # derived reg lines the new order made c2's own choice: not needed
            same = [x for k, x in enumerate(cur) if x in mine and ev.get(k) and
                    all(e["what"] == "same" for e in ev[k])]
            if same:
                say("#     (now c2's own choice, left out: %s)" % "; ".join("reg %s %s %s" % x for x in same))
                cur = [x for x in cur if x not in same]
            return True
        alone.append((sc, p))
        return False
    spec_scan(cands, ev_pr, take_pr)
    if stop:
        skip_for_budget("the rest of the prio search")
    more, best = search_pairs("prio search", [(x,) for _sc, x in sorted(alone, key=lambda t: t[0])],
                              lambda: lines(cur, kept), best, score_log, say=say,
                              compat=lambda a_, b_: a_[0].split()[2] != b_[0].split()[2])
    out = [(fname, p.split()[2], "prio", p.split()[3]) for p in kept + more]
    return cur, out


# ---------------------------------------------------------------------------------- Riscify (13.10)
# docs/c2/c2force.md "Riscify". `riscify FUNC K REG|none`: the K-th GetReg call of FUNC (the R rows of `c2trace.py
# scratch`) returns REG, or nothing (the instruction is not split).
RGLINE = re.compile(r"^# c2force (\d+) (applied|same|refused) (\S+) riscify call (\d+) busy ([0-9a-f]+) byte (\d) "
                    r"cursor (-?\d+) got (\S+)(?: -> (\S+)| want (\S+): (.*))?$")


def parse_riscify(text):
    """riscify:K=REG|none -> (K, "riscify", REG)."""
    m = re.fullmatch(r"riscify:(\d+)=(\w+)", text)
    if not m or int(m.group(1)) < 1 or m.group(2) not in ("eax", "ecx", "edx", "ebx", "ebp", "esi", "edi", "none"):
        sys.exit("c2force: --force %r: want riscify:K=REG or riscify:K=none (K: the K-th GetReg call, the R rows of "
                 "`c2trace.py scratch`; REG one of eax ecx edx ebx ebp esi edi)" % text)
    return int(m.group(1)), "riscify", m.group(2)


def is_riscify(d):
    return len(d) == 4 and d[2] == "riscify"


def riscify_log(log):
    ev = collections.defaultdict(list)
    for ln in log.splitlines():
        m = RGLINE.match(ln)
        if m:
            ev[int(m.group(1))].append(dict(what=m.group(2), call=int(m.group(4)), busy=int(m.group(5), 16),
                                            byte=m.group(6) == "1", cur=int(m.group(7)), got=m.group(8),
                                            to=m.group(9), want=m.group(10), why=m.group(11)))
    return ev


def report_riscify(k, d, base, gev, echo, dead, counts):
    f, kk, _, reg = d
    head = "  riscify %-10s %-5s" % ("call %d" % kk, reg)
    if echo.get(base + k) in ("unsupported", "bad"):
        print(head + " BAD directive (the DLL could not read it)")
        counts["bad"] += 1
        dead.add(base + k)
        return
    es = gev.get(base + k, [])
    if not es:
        print(head + " not reached: %s has no GetReg call %d (Riscify asks GetReg once per candidate instruction: "
                     "`c2trace.py scratch --func ...` lists them as R rows; /O2 or /Ot only, cl 13.10)" % (f, kk))
        counts["not reached"] += 1
        dead.add(base + k)
        return
    e = es[0]
    busy = ",".join(n for r, n in sorted(c2scratch_rname().items()) if r and e["busy"] >> r & 1) or "-"
    if e["what"] == "same":
        print(head + " applied  (busy %s): already %s (the compiler's own choice)" % (busy, e["got"]))
        counts["applied"] += 1
    elif e["what"] == "applied":
        print(head + " applied  (busy %s, cursor entry %d): %s -> %s%s" % (
            busy, e["cur"], e["got"], e["to"], "; the instruction is not split" if e["to"] == "none" else
            "; the cursor moves to %s's entry, as GetReg sets it (later calls in the walk follow)" % e["to"]))
        counts["applied"] += 1
    else:
        print(head + " REFUSED  (busy %s): kept %s; %s" % (busy, e["got"], e["why"]))
        counts["refused"] += 1
        dead.add(base + k)


def c2scratch_rname():
    import c2scratch
    return c2scratch.RNAME


def riscify_wants(src, cl, keep, fname, asm_vs, lines=()):
    """Riscify's GetReg calls of fname's body (c2scratch.riscify_calls) on a compile forced by `lines`, each split
    kept in the final code with the original's register at the aligned instruction (c2scratch.orig_regs). ->
    [(call, the original's register or None, why)]."""
    import c2scratch
    os.makedirs(keep, exist_ok=True)
    path = None
    if lines:
        path = os.path.join(keep, "c2force.txt")
        with open(path, "w") as f:
            f.writelines(dll_line(x) + "\n" for x in lines)
    hooks, oh = c2scratch.HOOKS, c2scratch.origin_hooks()
    _, _, rc, out, log = c2trace.run_trace(src, hooks + c2scratch._color_hooks() + [h for _, h in oh], cl, keep=keep,
                                           quiet=True, force=path or False)
    if rc:
        compile_failed(out, rc, keep)
    segs, final = c2scratch.parse_segments(log, fname, cbase=len(hooks), obase=len(hooks) + len(c2scratch._color_hooks()),
                                           oroles=[r for r, _ in oh])
    segs = [s for s in segs if s["picks"]] or segs[:1]
    if not segs or not final:
        return []
    pos = c2scratch.offsets(final)
    body = max(range(len(segs)), key=lambda k: len(segs[k]["picks"]))
    calls = [c for c in c2scratch.riscify_calls(segs[body], pos, final) if c["reg"] and c["made"] and c["off"] is not None]
    if not calls:
        return []
    asm = os.path.join(keep, os.path.splitext(os.path.basename(src))[0] + ".asm")
    tups = [x["tup"] for x in (segs[body].get("origin") or {}).get("gr") or []]     # call n is the n-th GetReg event
    picks = [dict(n=c["n"], instr=tups[c["n"] - 1] if c["n"] <= len(tups) else None, reg=c["reg"]) for c in calls]
    got, _np, _no, _nr = c2scratch.orig_regs(picks, pos, asm, fname, asm_vs)
    return [(c,) + tuple(got.get(c["n"], (None, "?"))) for c in calls]


def derive_riscify(src, cl, keep, func, fname, asm_vs, given, say=print, cap=6):
    """[(fname, K, "riscify", REG)]: the GetReg calls whose split the final code keeps in another register than the
    original's at the aligned instruction (riscify_wants), each tried as `riscify FUNC K REG` on top of the lines
    kept so far (`given`), one forced compile each, at most `cap`, kept when the forced code comes closer to the
    original (bdiff, then rdiff); then the left-out ones in pairs (a later call's register depends on the cursor an
    earlier one in the walk leaves)."""
    wants = riscify_wants(src, cl, os.path.join(keep, "trace"), fname, asm_vs, given)
    cand = ["riscify %s %d %s" % (fname, c["n"], r) for c, r, _w in wants if r and r != c["reg"] and r in REGS[:8]
            and r != "esp"][:cap]
    if not cand:
        say("# riscify search: no GetReg call whose kept split has another register than the original's (%d split(s) "
            "kept in the final code)" % len(wants))
        return []
    orig = tsweep.orig_instrs(asm_vs)
    cnt = [0]

    def score_log(lines):
        rl = [tuple(x.split()[1:4]) for x in lines if x.startswith("reg ")]
        cnt[0] += 1
        log, asm, _ = compile_one(src, cl, os.path.join(keep, "t%d" % cnt[0]), func, rl,
                                  [x for x in lines if not x.startswith("reg ")])
        L = tsweep.listing_instrs(asm, fname)
        return pscore(L, orig), log
    best = score_log(list(given))[0]
    say("# riscify search: %d GetReg call(s) whose split has another register than the original's (%s); with the "
        "other lines bdiff %d rdiff %d" % (len(cand), "; ".join(x.split(None, 2)[2] for x in cand), best[0], best[1]))
    kept, alone = [], []
    stop = []

    def ev_ri(x):
        if out_of_time():
            stop.append(1)
            return None
        ls = list(given) + kept + [x]
        return score_log(ls) + (ls,)

    def take_ri(x, r):
        nonlocal best
        if r is None:
            return False
        sc, log, ls = r
        if sc < best and did_apply(log, dll_order(ls).index(x)):
            kept.append(x)
            best = sc
            say("#   %s   (bdiff %d rdiff %d)" % (x, sc[0], sc[1]))
            return True
        alone.append((sc, x))
        return False
    spec_scan(cand, ev_ri, take_ri)
    if stop:
        skip_for_budget("the rest of the riscify search")
    more, best = search_pairs("riscify search", [(x,) for _sc, x in sorted(alone, key=lambda t: t[0])],
                              lambda: list(given) + kept, best, score_log, say=say,
                              compat=lambda a_, b_: a_[0].split()[2] != b_[0].split()[2])
    return [(fname, int(x.split()[2]), "riscify", x.split()[3]) for x in kept + more]


def report_swaps(xdirs, base, ev, echo, dead=None, fev=None, fn0=None, fn1=None, bev=None, pev=None, gev=None, dev=None):
    """One line per swap / fpreg / spill / prio directive (index base + k); -> Counter of outcomes."""
    dead = set() if dead is None else dead
    counts = collections.Counter()
    for k, d in enumerate(xdirs):
        if is_prio(d):
            report_prio(k, d, base, pev or {}, echo, dead, fn0, fn1, counts)
            continue
        if is_riscify(d):
            report_riscify(k, d, base, gev or {}, echo, dead, counts)
            continue
        if is_dest(d):
            report_dest(k, d, base, dev or ({}, {}), echo, dead, counts)
            continue
        if is_spill(d):
            report_spill(k, d, base, bev or {}, echo, dead, fn0, fn1, counts)
            continue
        if len(d) == 3:
            report_fpreg(k, d, base, fev or {}, echo, dead, fn0, fn1, counts)
            continue
        f, kk = d
        head = "  swap %-14s" % ("sort %d" % kk)
        if echo.get(base + k) in ("unsupported", "bad"):
            print(head + " BAD directive (the DLL could not read it)")
            counts["bad"] += 1
            dead.add(base + k)
            continue
        es = ev.get(base + k, [])
        if not es:
            print(head + " not reached: %s has no operand sort %d (`symkeys.py sites` numbers them)" % (f, kk))
            counts["not reached"] += 1
            dead.add(base + k)
            continue
        for e in es:
            what = OPNAMES_SWAP.get(e["op"], "op%x" % e["op"])
            if e["what"] == "applied":
                print(head + " applied  %s (%d operands%s): the first two the other way round" % (
                    what, e["n"], ", x87" if e["x87"] else ""))
            else:
                print(head + " REFUSED  %s (%d operands): %s" % (what, e["n"], e["why"]))
        if all(e["what"] == "refused" for e in es):
            counts["refused"] += 1
            dead.add(base + k)
        else:
            counts["applied"] += 1
    return counts


OPNAMES_SWAP = {}


def _swap_opnames():
    """The build's opcode names (13.10 json `opnames`; elsewhere the 14.00 ones symkeys knows)."""
    try:
        import symkeys
        OPNAMES_SWAP.update({int(k, 16): v for k, v in symkeys.OPNAMES.items()})
    except Exception:          # noqa: BLE001 (names are cosmetic)
        pass


# ---------------------------------------------------------------------------------- scratch picks
# docs/c2/c2force.md "Scratch". `scratch FUNC tN[#k] REG [keep]`: RegAssign gives temp tN (its k-th pick) REG when its
# own preference test would take it; a pick of eax / ecx / edx also moves the cursor as a rotation pick of REG would.
CLINE = re.compile(r"^# c2force (\d+) (applied|refused) (\S+) t(\d+) #(\d+) cur (\S+) pref (\S+) "
                   r"(?:-> (\S+)( keep)?|want (\S+): (.*))$")


def parse_scratch(text):
    """scratch:tN[#k]=REG[:keep] -> (tN[#k], REG + [' keep'])."""
    m = re.fullmatch(r"scratch:(t\d+(?:#\d+)?)=(\w+)(:keep)?", text)
    if not m or m.group(2) not in REGS[:8]:
        sys.exit("c2force: --force %r: want scratch:tN[#k]=REG[:keep] (REG eax..edi)" % text)
    return m.group(1), m.group(2) + (" keep" if m.group(3) else "")


def scratch_log(log):
    ev = collections.defaultdict(list)
    for ln in log.splitlines():
        m = CLINE.match(ln) if ln.startswith("# c2force ") else None
        if m:
            k, what, fn, t, nth, cur, pref, to, keep, want, why = m.groups()
            ev[int(k)].append(dict(what=what, func=fn, tmp=int(t), nth=int(nth), cur=cur, pref=pref, to=to or want,
                                   keep=bool(keep), why=why))
    return ev


def scratch_picks(src, cl, keep, fname, asm_vs, lines=()):
    """The scratch picks of fname's body run (c2scratch) on a compile forced by `lines`, each with the original's
    register at the aligned instruction (c2scratch.orig_regs, regmap's alignment). -> [(pick, orig reg, why)]."""
    import c2scratch
    os.makedirs(keep, exist_ok=True)
    old = os.environ.pop("C2FORCE", None)
    try:
        if lines:
            path = os.path.join(keep, "c2force.txt")
            with open(path, "w") as f:
                f.writelines(x + "\n" for x in lines)
            os.environ["C2FORCE"] = path
        hooks = c2scratch.HOOKS + c2scratch._color_hooks()
        _, _, rc, out, log = c2trace.run_trace(src, hooks, cl, keep=keep, quiet=True)
    finally:
        os.environ.pop("C2FORCE", None)
        if old is not None:
            os.environ["C2FORCE"] = old
    if rc:
        compile_failed(out, rc, keep)
    segs, final = c2scratch.parse_segments(log, fname, cbase=len(c2scratch.HOOKS))
    segs = [s for s in segs if s["picks"]]
    if not segs or not final:
        return []
    picks = max(segs, key=lambda s: len(s["picks"]))["picks"]
    if not asm_vs:                  # (scratch_il_names: the picks alone)
        return [(p, None, "") for p in picks]
    asm = os.path.join(keep, os.path.splitext(os.path.basename(src))[0] + ".asm")
    got, _np, _no, _nr = c2scratch.orig_regs(picks, c2scratch.offsets(final), asm, fname, asm_vs, final)
    return [(p,) + tuple(got.get(p["n"], (None, "?"))) for p in picks]


def derive_scratch(picks, fname):
    """[(fname, tN[#k], REG)] for the picks whose register differs from the original's (integer, not esp)."""
    out, seen = [], collections.Counter()
    for p, r, why in picks:
        if p.get("tmp") is None:
            continue
        seen[p["tmp"]] += 1
        if r and r != p.get("reg") and r in REGS[:8] and r != "esp":
            n = sum(1 for q, _r, _w in picks if q.get("tmp") == p["tmp"])
            out.append((fname, "t%d%s" % (p["tmp"], "#%d" % seen[p["tmp"]] if n > 1 else ""), r,
                        "pick %d: ours %s%s" % (p["n"], p.get("reg"), " (%s)" % why if why else "")))
    return out


def pick_names(picks):
    """{pick number: tN[#k]} for scratch_picks' rows: the name a `scratch` line gives each pick (derive_scratch's: the
    final code's temp, `#k` when the temp has several picks). The same pick has the same name in another compile of
    the same IL (a forced pick moves registers, not temps)."""
    many = collections.Counter(p["tmp"] for p, _r, _w in picks if p.get("tmp") is not None)
    seen, out = collections.Counter(), {}
    for p, _r, _w in picks:
        if p.get("tmp") is None:
            continue
        seen[p["tmp"]] += 1
        out[p["n"]] = "t%d%s" % (p["tmp"], "#%d" % seen[p["tmp"]] if many[p["tmp"]] > 1 else "")
    return out


def scratch_il_names(picks):
    """{IL name: [tN[#k]]}: a pick's instruction can name another temp than the final code's (several IL names share
    one tmpreg: `c2trace.py scratch` prints `[temp t89 in the final code]` beside `t235: ...`). A `scratch` line names
    the final code's temp; this maps the IL name to it (scratch_resolve)."""
    import c2scratch
    names, out = pick_names(picks), {}
    for p, _r, _w in picks:
        m = re.match(r"\s*(t\d+):", c2scratch._instr(p)[2])
        if m and p["n"] in names and m.group(1) != names[p["n"]].partition("#")[0]:
            out.setdefault(m.group(1), []).append(names[p["n"]])
    return out


def scratch_resolve(cdirs, picks, say=print):
    """cdirs with each line that names a pick by its IL name (not a final-code temp with a pick) renamed to the final
    code's temp, when that IL name belongs to one pick (usability a: `scratch F t235 edx` was "not reached" where
    `t89` applies). The rest as given."""
    have = {nm.partition("#")[0] for nm in pick_names(picks).values()}
    il = scratch_il_names(picks)
    out = []
    for f, t, r in cdirs:
        base, _, k = t.partition("#")
        if base not in have and len(il.get(base, ())) == 1 and not k:
            say("# scratch %s %s: %s is the IL name at pick time; the final code's temp (what the DLL matches) is %s: "
                "`scratch %s %s %s` used" % (t, r, base, il[base][0], f, il[base][0], r))
            out.append((f, il[base][0], r))
        else:
            out.append((f, t, r))
    return out


CASCADE_ROUNDS = 6      # scratch_cascade: forced compiles at most (each re-pins the earliest pick that moved)


def scratch_cascade(src, cl, keep, fname, asm_vs, other, cdirs, picks0, say=print, rounds=None):
    """The rotation cascade (spore-decomp 0x0083f790, 0x007d4730): a forced scratch pick moves RegAssign's cursor
    (_NextIntPos) as a rotation pick of its register would, so a later pick that stock c2 already had equal to the
    original's can take another register once the earlier lines are forced. picks0: scratch_picks on the compile the
    lines were derived on (the stock picks); `other`: the other kinds' lines; cdirs: the scratch lines (given and
    derived). Each round compiles with the lines so far and re-pins the earliest such pick to its stock register (the
    original's), until none moved (a fixed point), `rounds` compiles (CASCADE_ROUNDS; the last round re-pins every
    pick that moved) or the --budget deadline. -> [(fname, tN[#k], REG)], the re-pins in order."""
    rounds = CASCADE_ROUNDS if rounds is None else rounds
    names0 = pick_names(picks0)
    good = {}                       # tN[#k] -> the register stock c2 gave it, which is the original's
    for p, r, _w in picks0:
        nm = names0.get(p["n"])
        if nm and r and p.get("reg") == r and r in REGS[:8] and r != "esp":
            good.setdefault(nm, r)
    added = []
    if not good or not cdirs:
        return added
    for k in range(rounds):
        if out_of_time():
            skip_for_budget("the scratch cascade check (round %d)" % (k + 1))
            break
        have = {d[1] for d in cdirs} | {d[1] for d in added}
        pk = scratch_picks(src, cl, os.path.join(keep, "cascade%d" % (k + 1)), fname, asm_vs,
                           list(other) + ["scratch %s %s %s" % d for d in list(cdirs) + added])
        names = pick_names(pk)
        moved = sorted(((p["n"], names[p["n"]], p.get("reg")) for p, _r, _w in pk if p["n"] in names and
                        names[p["n"]] in good and names[p["n"]] not in have and p.get("reg") != good[names[p["n"]]]))
        if not moved:
            if added:
                say("# scratch cascade: a fixed point after %d forced compile(s): no pick stock had right moved" % (k + 1))
            break
        take = moved if k == rounds - 1 else moved[:1]
        for n, nm, now in take:
            added.append((fname, nm, good[nm]))
            say("#   scratch %s %s %s   (re-pinned: pick %d, stock %s = the original's, %s once the lines before it "
                "are forced: they move the rotation cursor)" % (fname, nm, good[nm], n, good[nm], now))
    return added


def report_scratch(cdirs, base, ev, echo, fname, dead=None):
    dead = set() if dead is None else dead
    counts = collections.Counter()
    for k, (f, t, r) in enumerate(cdirs):
        head = "  scratch %-9s %-9s" % (t, r)
        if echo.get(base + k) in ("unsupported", "bad"):
            print(head + " BAD directive (the DLL could not read it)")
            counts["bad"] += 1
            dead.add(base + k)
            continue
        es = ev.get(base + k, [])
        if not es:
            print(head + " not reached: no RegAssign pick of %s%s in %s (not a scratch temp: a Color web, a temp "
                  "renamed or folded away; `c2trace.py scratch` lists the picks)" % (
                      t.split("#")[0], " #" + t.split("#")[1] if "#" in t else "", f))
            counts["not reached"] += 1
            dead.add(base + k)
            continue
        e = es[-1]
        if e["what"] == "applied":
            print(head + " applied  pick #%d of t%d (cursor at %s, preference %s): %s%s" % (
                e["nth"], e["tmp"], e["cur"], e["pref"], e["to"], "" if e["keep"] or e["to"] not in ("eax", "ecx", "edx")
                else ", cursor after it"))
        else:
            print(head + " REFUSED  pick #%d of t%d (cursor at %s): %s" % (e["nth"], e["tmp"], e["cur"], e["why"]))
        counts["refused" if e["what"] == "refused" else "applied"] += 1
        if e["what"] == "refused":
            dead.add(base + k)
    return counts


def fpreg_color_shape(fp, sp, at, md, img, base, lo, hi):
    """--hookchk for fpreg on 14.00 / 15.00 (Color's class 1 at the spill point): the point is the spill point; the
    function that holds it (SpillObvious) saves Color's ebx where `cls` reads it (a linear walk of its prologue to the
    point: every push, `push ebp; mov ebp, esp`, `sub esp`), and at every call of it Color's ebx is the class (clsbase
    0: an index `[ebx*4 + table]` within the 8 instructions before the call) or &table[class] (clsbase: the caller holds
    `lea ebx, [r*4 + clsbase]` and reads `[ebx]` within the 8 instructions before the call). -> problems."""
    import struct
    probs = []
    if not sp or int(sp["at"], 16) != at or sp.get("web") != fp.get("web"):
        return ["fpreg: %x is not the spill point (14.00 / 15.00: fpreg shares SpillObvious' look at one web)" % at]
    if not fp.get("fn") or "SpillObvious" not in fp["fn"][1]:
        return ["fpreg: %x is not in SpillObvious (the index names %s)" % (at, fp.get("fn") and fp["fn"][1])]
    entry = fp["fn"][0]
    esp, ebp, saved = 0, None, {}                     # esp relative to the entry (after the return address)
    for i in md.disasm(img[entry - base:at - base], entry):
        if i.address >= at:
            break
        if i.mnemonic == "push":
            esp -= 4
            saved[esp] = i.op_str
        elif i.mnemonic == "pop":
            saved.pop(esp, None)
            esp += 4
        elif i.mnemonic == "mov" and i.op_str == "ebp, esp":
            ebp = esp
        elif i.mnemonic == "sub" and i.op_str.startswith("esp, "):
            esp -= int(i.op_str[5:], 0)
    m = re.fullmatch(r"s(\d+)", fp["cls"])
    r = re.fullmatch(r"ebp([+-]\d+)", fp["cls"])
    if m:
        where = esp + 4 * int(m.group(1))
    elif r and ebp is not None:
        where = ebp + int(r.group(1), 16)
    else:
        return ["fpreg: cls %s: not an s<N> or ebp<off> location in %s's frame" % (fp["cls"], fp["fn"][1])]
    if saved.get(where) != "ebx":
        probs.append("fpreg: cls %s at %x holds %s, not the ebx SpillObvious saved (Color's class)" % (
            fp["cls"], at, saved.get(where, "nothing pushed")))
    calls = []
    for o in range(lo, hi - 5):
        if img[o] == 0xe8 and base + o + 5 + struct.unpack_from("<i", img, o + 1)[0] == entry:
            calls.append(base + o)
    if not calls:
        probs.append("fpreg: no call of SpillObvious (%x) found" % entry)
    cb = int(fp.get("clsbase", "0"), 16)
    for c in calls:
        back = next((x for st in range(c - 40, c - 8) for x in [list(md.disasm(img[st - base:c - base], st))]
                     if x and x[-1].address + x[-1].size == c), [])[-8:]
        if not cb and not any("ebx*4 + " in x.op_str for x in back):
            probs.append("fpreg: the call of SpillObvious at %x: no `[ebx*4 + ...]` in the 8 instructions before (ebx is "
                         "not Color's class there?)" % c)
        if cb and not any(x.mnemonic == "mov" and x.op_str.endswith("dword ptr [ebx]") for x in back):
            probs.append("fpreg: the call of SpillObvious at %x: no read of `[ebx]` (&_NewGlobregs[class]) in the 8 "
                         "instructions before" % c)
    if cb and calls:
        cs = next((x for x in md.disasm(img[c - 0x800 - base:c - base], c - 0x800)
                   if x.mnemonic == "lea" and re.fullmatch(r"ebx, \[e\w\w\*4 \+ 0x%x\]" % cb, x.op_str)), None)
        if not cs:
            probs.append("fpreg: no `lea ebx, [r*4 + %x]` (&_NewGlobregs[class]) in the 0x800 bytes before the call at %x"
                         % (cb, c))
    return probs


def hookchk_more(build):
    """The same offline check for the slot and schedule decision points (T32 M2, M4) a build's table has: >= 5 bytes
    of whole instructions at each `at`, no rel8 / rel32 branch or call anywhere in .text into the displaced bytes,
    and each point's own shape: slot, the function's exit (`ret 8` within 8 instructions); colour (13.10), the
    reset of the overlay list that starts the offset loop, after the colour sort; sched_pick, the
    ready-list unlink (`cmp [readyhead], edi` within 4); sched_region, SchSchedGraph's entry. -> problems."""
    import capstone, pefile, struct
    old = os.environ.get("C2_BUILD")
    os.environ["C2_BUILD"] = build
    try:
        if c2trace.c2build.get("arch") == "x64":       # 17.00: the slot point (StackPacking after CSE), the colour point
            sp = c2trace.force_point("slot") or {}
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
    text = next(x for x in pe.sections if x.Name.rstrip(b"\0") == b".text")
    lo, hi = text.VirtualAddress, text.VirtualAddress + text.Misc_VirtualSize
    probs, spans = [], []
    for kind, fp in pts.items():
        if not fp:
            continue
        at = int(fp["at"], 16)
        ins = list(md.disasm(img[at - base:at - base + 64], at))
        n, k = 0, 0
        while n < 5 and k < len(ins):
            n += ins[k].size
            k += 1
        if n < 5:
            probs.append("%s: fewer than 5 bytes decode at %x" % (kind, at))
        if kind == "slot64":
            before = list(md.disasm(img[at - 5 - base:at - base], at - 5))
            if not (before and before[0].mnemonic == "call" and before[0].op_str == "0x%x" % int(fp["csel"], 16)):
                probs.append("slot64: %x does not follow `call %s` (ColorStackElements)" % (at, fp["csel"]))
            k2, n2 = 0, 0
            while n2 < 5 and k2 < len(ins):
                if ins[k2].mnemonic in ("ret", "jmp", "call") or ins[k2].mnemonic.startswith("j"):
                    probs.append("slot64: a branch / return within the displaced bytes at %x" % ins[k2].address)
                n2 += ins[k2].size
                k2 += 1
        if kind == "colour64":
            # ColorStackElements' offset loop, once before its first colour: the overlay list's reset
            # (`mov [tls+tovl], esi` with esi = 0) within the 3 instructions before, and no branch in the displaced bytes
            rs = "dword ptr [ebx + 0x%x], esi" % int(fp["tovl"], 16)
            ok = False
            for b in range(6, 17):            # a decode from b bytes back that ends at `at` with the reset in it
                back = list(md.disasm(img[at - b - base:at - base], at - b))
                if back and back[-1].address + back[-1].size == at and \
                        any(i.mnemonic == "mov" and i.op_str == rs for i in back[-3:]):
                    ok = True
            if not ok:
                probs.append("colour64: %x does not follow the overlay list's reset (`mov [ebx+%s], esi`)" % (at, fp["tovl"]))
            k2, n2 = 0, 0
            while n2 < 5 and k2 < len(ins):
                if ins[k2].mnemonic in ("ret", "jmp", "call") or ins[k2].mnemonic.startswith("j"):
                    probs.append("colour64: a branch / return within the displaced bytes at %x" % ins[k2].address)
                n2 += ins[k2].size
                k2 += 1
        if kind in ("slot", "slot2") and not any(i.mnemonic == "ret" and i.op_str == fp.get("ret", "8") for i in ins[:8]):
            probs.append("%s: no `ret %s` within 8 instructions of %x (not ColorStackElements' exit?)" % (kind, fp.get("ret", "8"), at))
        if kind == "sched_pick" and not any(
                (i.mnemonic == "cmp" and i.op_str.endswith(", %s" % fp.get("pickloc", "edi"))) or
                (fp.get("pickloc", "edi") != "edi" and i.mnemonic == "test" and i.op_str == "%s, %s" % (fp["pickloc"], fp["pickloc"]))
                for i in ins[:4]):
            probs.append("sched_pick: no `cmp <ready head>, %s` / `test %s, %s` within 4 instructions of %x" % (fp.get("pickloc", "edi"), fp.get("pickloc", "edi"), fp.get("pickloc", "edi"), at))
        if kind == "scratch" and not (ins[0].mnemonic == "mov" and re.fullmatch(r"eax, dword ptr \[e\w\w \+ 0x%x\]" % int(fp.get("pref", "30"), 16), ins[0].op_str)):
            probs.append("scratch: %x is not RegAssign's `mov eax, [tmp+0x%s]` (the preference test)" % (at, fp.get("pref", "30")))
        if kind == "colour" and not any(i.mnemonic == "mov" and i.op_str.startswith("dword ptr [0x%x], " % int(fp["overlays"], 16))
                                        for i in ins[:4]):
            probs.append("colour: %x is not the offset loop's start (`mov [overlays], 0 / reg` within 4 instructions)" % at)
        if kind == "fpreg" and fp.get("cls"):         # 14.00 / 15.00: the spill point, Color's class read there
            probs += fpreg_color_shape(fp, pts.get("spill"), at, md, img, base, lo, hi)
            continue                                  # the spill point's bytes: spanned (and checked) as `spill`
        if kind == "fpreg" and not (len(ins) > 2 and ins[2].mnemonic == "mov" and
                                    ins[2].op_str == "edx, dword ptr [%s + 0xc]" % fp["web"]):
            probs.append("fpreg: %x is not FPAddToPriorityList's insertion (`mov edx, [web+0xc]`, the prio compare, "
                         "within 3 instructions)" % at)
        if kind == "riscify":                         # GetReg: the entry, the cursor read and write, the list, ret 8
            body = [(i.mnemonic, i.op_str) for i in md.disasm(img[at - base:at - base + max(fp.get("size") or 0, 0x120)], at)]
            want = [("mov", "dword ptr [0x%x], esi" % int(fp["cursor"], 16)),
                    ("mov", "ebx, dword ptr [0x%x]" % int(fp["count"], 16)), ("ret", "8")]
            if fp.get("sym") != "@GetReg@8":
                probs.append("riscify: %x is not @GetReg@8's entry (the index names %s)" % (at, fp.get("sym")))
            for w in want:
                if w not in body:
                    probs.append("riscify: no `%s %s` in GetReg (%x)" % (w[0], w[1], at))
            if not any(m == "mov" and o.endswith("dword ptr [0x%x]" % int(fp["cursor"], 16)) and o.startswith("e")
                       for m, o in body):
                probs.append("riscify: GetReg (%x) does not read the cursor %s" % (at, fp["cursor"]))
            if not any("*4 + 0x%x]" % int(fp["list"], 16) in o for _m, o in body):
                probs.append("riscify: GetReg (%x) does not index the register list %s" % (at, fp["list"]))
        if kind == "dest":                            # LoLegalizeTuple: LoLegalTuple's call, then the action word's read,
            sl = int(fp["act"][1:]) * 4               # its test, and the swap / copy / tie it leads to
            call = md.disasm(img[at - 5 - base:at - base], at - 5)
            if not (any(i.mnemonic == "call" for i in call) and len(ins) > 1 and ins[0].mnemonic == "mov" and
                    ins[0].op_str == "ebx, dword ptr [esp + 0x%x]" % sl and ins[1].mnemonic == "cmp" and
                    ins[1].op_str == "ebx, ebp"):
                probs.append("dest: %x is not LoLegalizeTuple's read of the action word (`call LoLegalTuple; mov ebx, "
                             "[esp+0x%x]; cmp ebx, ebp`)" % (at, sl))
        if kind == "spill" and fp.get("pre_insert"):
            if not any(i.mnemonic == "test" and re.fullmatch(r"byte ptr \[e\w\w \+ 5\], 0x80", i.op_str) for i in ins[:4]):
                probs.append("spill: %x is not the VC6 pre-InsertInList hook (`test byte ptr [gr+5], 0x80`)" % at)
        elif kind == "spill" and not (len(ins) > 1 and ins[0].mnemonic == "mov" and
                                    ins[0].op_str == "edx, dword ptr [%s + 0x24]" % fp["web"] and
                                    ins[1].mnemonic == "cmp" and ins[1].op_str == "edx, 2"):
            probs.append("spill: %x is not SpillObvious' nrefs test (`mov edx, [web+0x24]; cmp edx, 2`)" % at)
        if kind == "swap":                            # after `call MscMergeSort; mov [node+list], eax`
            loff = int(fp.get("list", "28"), 16)
            before = [i for st in range(at - 16, at - 7) for i in [list(md.disasm(img[st - base:at - base], st))]
                      if i and sum(x.size for x in i) == at - st]
            tail = before[0][-3:] if before else []
            st = [k for k, x in enumerate(tail) if x.mnemonic == "mov" and x.op_str == "dword ptr [%s + 0x%x], eax" % (fp["tup"], loff)]
            if fp.get("pre"):                         # 14.00 / 15.00 / 13.00.9466 / 12.00.8966: `at` is the join's `call OptHashNode`
                pre = int(fp["pre"], 16)
                pi = list(md.disasm(img[pre - base:pre - base + 24], pre))
                vc6_pre = (len(pi) >= 4 and pi[0].mnemonic == "mov" and pi[1].mnemonic == "mov" and
                           pi[2].mnemonic == "call" and pi[3].mnemonic == "mov" and
                           pi[3].op_str == "dword ptr [%s + 0x%x], eax" % (fp["tup"], loff))
                vc7_pre = (len(pi) >= 3 and pi[2].mnemonic == "mov" and
                           pi[2].op_str == "dword ptr [%s + 0x%x], eax" % (fp["tup"], loff))
                has_opt_call = any(x.mnemonic == "call" for x in ins[:2])
                st = [1] if (has_opt_call and (vc7_pre or vc6_pre)) else st
            if not (st and st[0] > 0 and (fp.get("pre") or tail[st[0] - 1].mnemonic == "call")):
                probs.append("swap: %x does not follow `call MscMergeSort; mov [%s+0x%x], eax` (OptLeftWeightTree's "
                             "sort)" % (at, fp["tup"], loff))
            if fp.get("pre"):
                pre = int(fp["pre"], 16)
                pi = list(md.disasm(img[pre - base:pre - base + 24], pre))
                vc7_ok = pi and pi[0].mnemonic == "push" and pi[1].mnemonic == "call" and pi[0].size == 5
                vc6_ok = (len(pi) >= 3 and pi[0].mnemonic == "mov" and pi[1].mnemonic == "mov" and
                          pi[2].mnemonic == "call" and pi[0].size + pi[1].size >= 5)
                if not (vc7_ok or vc6_ok):
                    probs.append("swap: pre %x is not `push comparator; call MscMergeSort` (or VC6 `mov ecx; mov edx; call`)" % pre)
                spans.append(("swap-pre", pre, pi[0].size + pi[1].size if vc6_ok else 5))
        if kind == "sched_pick" and q.get("bad"):        # T35 M3c: SchmdBadForFPSch and the busy table, before the pick
            back = next((i for st in range(at - 0x48, at - 0x30) for i in [list(md.disasm(img[st - base:at - base], st))]
                         if i and sum(x.size for x in i) == at - st and
                         any(x.mnemonic == "call" and x.op_str == "0x%x" % int(q["bad"], 16) for x in i)), [])
            if not any(i.mnemonic == "call" and i.op_str == "0x%x" % int(q["bad"], 16) for i in back):
                probs.append("sched_pick: no `call %s` (SchmdBadForFPSch) in the 0x40 bytes before %x" % (q["bad"], at))
            if not any("+ 0x%x]" % int(q["busy"], 16) in i.op_str for i in back):
                probs.append("sched_pick: the busy table %s is not read in the 0x40 bytes before %x" % (q["busy"], at))
        if kind == "elem":                            # colorElemental, after its first instructions: the colour loop
            fn_ = list(md.disasm(img[at - base:at - base + 0x30], at))   # reads the colour count and the colours below
            back = md.disasm(img[at - 5 - base:at - base], at - 5)      # 12.00.8966: the count is read just before `at`
            if not any("[0x%x]" % int(fp["ncolours"], 16) in i.op_str for i in list(back) + fn_[:8]):
                probs.append("elem: %x: the colour count %s is not read within 8 instructions (not colorElemental?)" % (
                    at, fp["ncolours"]))
            k2, n2 = 0, 0
            while n2 < 5 and k2 < len(ins):
                if ins[k2].mnemonic in ("ret", "jmp", "call") or ins[k2].mnemonic.startswith("j"):
                    probs.append("elem: a branch / return within the displaced bytes at %x" % ins[k2].address)
                n2 += ins[k2].size
                k2 += 1
        if kind.startswith("flow_"):
            probs += flow_shape(kind, fp["flow"], at, ins, md, img, base)
        if kind.startswith("inline_"):
            probs += inline_shape(kind, fp, at, md, img, base)
        if kind == "sched_region" and not (ins[0].mnemonic == "mov" and ins[0].op_str.startswith("dword ptr [0x")):
            probs.append("sched_region: %x is not a store of the region's entry node" % at)
        spans.append((kind, at, n))
    for o in range(lo, hi - 1):
        b = img[o]
        tg = None
        if b in (0xe8, 0xe9) and o + 5 <= hi:
            tg = base + o + 5 + struct.unpack_from("<i", img, o + 1)[0]
        elif b == 0x0f and 0x80 <= img[o + 1] <= 0x8f and o + 6 <= hi:
            tg = base + o + 6 + struct.unpack_from("<i", img, o + 2)[0]
        elif 0x70 <= b <= 0x7f or b == 0xeb:
            tg = base + o + 2 + struct.unpack_from("<b", img, o + 1)[0]
        for kind, at, n in spans:
            if tg is not None and at < tg < at + n and _insn_start(build, md, img, base, base + o):
                probs.append("%s: %x may branch into the displaced bytes %x..%x" % (kind, base + o, at, at + n))
    return probs


# cl 17.00 x86's frame layout, as c2trace.dll's `dal` defaults have it (FUNC: stack alignment, run-time-aligned byte,
# the hint word; SYM: the call-graph node; node: flags, padded bit, relies bit)
FRAME17 = dict(align=0x4c, rt=0x56, hintw=0xc0, node=0x5c, nflags=0x104, padded=0x400000, relies=0x200000)


def frame_shape(build, fr=None):
    """hookchk of every frame point (docs/c2/c2force.md "Frame alignment") of BUILD's table (or FR, a table to check
    instead): each point must be the instruction the hook expects, in the function it expects (when the index covers
    it), with the registers and field offsets the DLL reads there. 14.00 / 15.00 (a dict): points 3 to 7, and
    `on` / `off`'s 8 to 10; 17.00 x86 (a list): points 1 to 6. -> problems."""
    import capstone, pefile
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
    pe = pefile.PE(path, fast_load=True)
    base, img = pe.OPTIONAL_HEADER.ImageBase, pe.get_memory_mapped_image()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    probs = []

    def txt(i):
        return ("%s %s" % (i.mnemonic, i.op_str)).strip()

    def fwd(va, n=12):
        return [txt(i) for i in md.disasm(img[va - base:va - base + 16 * n], va)][:n]

    def before(va, want):
        """True when the instructions ending at va are WANT (last first; each a string or a compiled regex): every
        decode backwards is tried, as the bytes before an address decode more than one way."""
        if not want:
            return True
        ok = lambda t: want[0].fullmatch(t) if hasattr(want[0], "fullmatch") else t == want[0]
        for b in range(1, 16):
            i = next(md.disasm(img[va - b - base:va - base], va - b), None)
            if i is not None and i.size == b and ok(txt(i)) and before(va - b, want[1:]):
                return True
        return False

    def sweep(lo_, hi_):
        """Instructions from lo_ (a function's entry or a known boundary) up to hi_, by a linear decode."""
        return [i for i in md.disasm(img[lo_ - base:hi_ - base], lo_)]

    def where(nm, va, name, entry=False):
        """The index's function there must be NAME (its entry, with entry); no index row: not checked."""
        r = c2trace.containing(im, va) if rows else None
        if r and r.get("flags") in (None, "function", "") and name not in r["symbol"]:
            probs.append("%s: %x is in %s, not %s" % (nm, va, r["symbol"], name))
        elif r and entry and r["va"] != va:
            probs.append("%s: %x is not %s's entry (%x)" % (nm, va, name, r["va"]))
        elif entry and (rows and not r or fwd(va, 1)[0] in ("int3", "nop") or      # the end of the function or
                        not before(va, [re.compile(r"(ret|jmp|int3|nop)\b.*")])):   # padding before it
            probs.append("%s: %x is not a function entry (%s)" % (nm, va, "the index has no function there" if rows
                                                                    and not r else "no return, jump or padding before it"))

    def need(nm, va, cond, what):
        if not cond:
            probs.append("%s: %x is not %s" % (nm, va, what))

    h = lambda x: int(x, 16) if isinstance(x, str) else x
    if isinstance(fr, dict):                         # 14.00 / 15.00
        L = [h(x) for x in fr["layout"]]             # align size rt rtbit flags callbit node nflags padded relies
        (p3, r3), (p4, r4), (p5, r5), (p6, r6), (p7, r7) = [(h(a), r) for a, r in fr["points"]]
        fix, oo = h(fr["fix"]), fr.get("onoff") or {}
        join = h(oo["join"][0]) if oo else None
        where("frame_3", p3, "Lower@")
        need("frame_3", p3, before(p3, ["mov dword ptr [%s + 0x%x], 8" % (r3, L[0])]) and
             re.fullmatch(r"mov \w+, dword ptr \[\w+ \+ 0x%x\]" % L[6], fwd(p3)[0]),
             "Lower's join after its padded node's `mov [%s+0x%x], 8` (then a node read, +0x%x)" % (r3, L[0], L[6]))
        where("frame_4", p4, "StkSetStackAlignment")
        need("frame_4", p4, before(p4, ["mov dword ptr [%s + 0x%x], edi" % (r4, L[0]), "jmp 0x%x" % p4,
                                        "mov edi, dword ptr [%s + 0x%x]" % (r4, L[0])]) and
             fwd(p4)[0].startswith("test dword ptr [%s + 0x%x], " % (r4, L[4])),
             "StkSetStackAlignment's join after it stored the alignment (`mov [%s+0x%x], edi`; the padded path's "
             "`mov edi, [%s+0x%x]; jmp`), then the flags test" % (r4, L[0], r4, L[0]))
        where("frame_5", p5, "MdmInsertEntryExit")
        f5 = fwd(p5)
        need("frame_5", p5, f5[0].startswith("test byte ptr [%s + 0x%x], " % (r5, L[2])) and f5[1].startswith("jne ") and
             "test dword ptr [eax + 0x%x], 0x%x" % (L[7], L[8]) in f5 and "call 0x%x" % fix in f5 and
             (join is None or f5[1] == "jne 0x%x" % join),
             "MdmInsertEntryExit's run-time-aligned test (`test byte [%s+0x%x]; jne` past the padded node's call "
             "0x%x)" % (r5, L[2], fix))
        where("frame_6", p6, "MdmFixFrameAlignment")
        where("frame fix", fix, "MdmFixFrameAlignment", entry=True)
        f6 = fwd(p6)
        pre6 = [txt(i) for i in sweep(fix, p6)]
        need("frame_6", p6, before(p6, ["mov eax, dword ptr [eax + 0x%x]" % L[6], "mov eax, dword ptr [%s]" % r6]) and
             len(f6) > 2 and f6[0].startswith(("cmp eax, ", "test eax, eax")) and
             f6[2] == "test dword ptr [eax + 0x%x], 0x%x" % (L[7], L[9]) and
             any("[0x%x]" % h(fr["data"][1:]) in t for t in pre6) and
             any(t.startswith("test dword ptr [%s + 0x%x], 0x%x" % (r6, L[4], L[5])) for t in pre6),
             "MdmFixFrameAlignment's relies test (node from `[%s]`, then `test [eax+0x%x], 0x%x`; the 8-byte-data "
             "global %s and the has-a-call bit read before it)" % (r6, L[7], L[9], fr["data"]))
        where("frame_7", p7, "MdmDetermineDoubleAlignAndFpo")
        f7 = fwd(p7, 40)
        dd = fr.get("dda", "")
        slots = []
        for t in (dd.split("|")[0].split(",") if dd else []):
            m = re.fullmatch(r"([se])(-?)([0-9a-f]+)", t)
            if m:
                n = int(m.group(3), 16)                 # (capstone writes a displacement under 10 in decimal)
                slots.append("dword ptr [%s %s %s]" % ("esp" if m.group(1) == "s" else "ebp", m.group(2) or "+",
                                                       n if n < 10 else "0x%x" % n))
        g = dd.split("|")[1:] if dd else []
        need("frame_7", p7, re.fullmatch(r"mov \w+, dword ptr \[%s \+ 0x%x\]" % (r7, L[6]), f7[0]) and
             any("+ 0x%x]" % L[7] in t for t in f7[1:5]) and any(t.endswith(", 0x%x" % L[8]) for t in f7[1:6]) and
             all(any(x in t for t in f7) for x in slots) and
             all(any("0x%x" % int(y, 16) in t for t in f7) for x in g for y in re.findall(r"[0-9a-f]+", x)),
             "MdmDetermineDoubleAlignAndFpo's node read before the weighing (`mov ..., [%s+0x%x]`, its padded test, "
             "then the score slots %s and the globals %s)" % (r7, L[6], ", ".join(slots), "|".join(g)))
        if oo:
            ent = h(oo["entry"])
            where("frame_8", ent, "MdmDetermineDoubleAlignAndFpo", entry=True)
            body = [txt(i) for i in sweep(ent, p7)]
            ok8 = (p7 in {i.address for i in sweep(ent, p7 + 16)} and
                   any(re.fullmatch(r"mov (\w+), dword ptr \[e[sb]p \+ (?:0x)?[0-9a-f]+\]", t) for t in body[:12]) and
                   any(re.fullmatch(r"and dword ptr \[\w+ \+ 0x%x\], 0xffffffbf" % L[4], t) for t in body[:14]) and
                   any(re.fullmatch(r"and dword ptr \[\w+ \+ 0x%x\], 0x[0-9a-f]+" % h(oo["aflags"]), t) for t in body[:14])
                   and any("[0x%x]" % h(oo["oy"]) in t for t in body) and
                   all(any("[0x%x]" % h(x.lstrip("!")) in t for t in body) for x in oo["gates"]) and
                   any(t.startswith("test ") and t.endswith(", 0x%x" % h(oo["lalign"])) for t in body))
            need("frame_8", ent, ok8, "MdmDetermineDoubleAlignAndFpo's entry (the FUNC read from the stack, the FPO "
                 "bit and the +0x%s word cleared, the /Oy global %s, the gates %s and the over-aligned-locals test "
                 "0x%s before point 7)" % (oo["aflags"], oo["oy"], ",".join(oo["gates"]), oo["lalign"]))
            fa = [txt(i) for i in sweep(p7, p7 + 0x140)]
            need("frame_8", ent, any(re.fullmatch(r"or \w+, 0x%x" % (h(oo["abit"]) | 0x100), t) for t in fa) and
                 any("+ 0x%x], " % h(oo["aflags"]) in t and t.startswith("mov dword ptr") for t in fa),
                 "followed by the aligned path (`or ..., 0x%x` stored to +0x%s)" % (h(oo["abit"]) | 0x100, oo["aflags"]))
            where("frame_9", join, "MdmInsertEntryExit")
            need("frame_9", join, before(join, ["call 0x%x" % fix]) and fwd(join)[0].endswith("dword ptr [%s]" % oo["join"][1]),
                 "the join after MdmInsertEntryExit's `call 0x%x` (then a read of [%s])" % (fix, oo["join"][1]))
            un, rs, rn = h(oo["undo"][0]), oo["undo"][1], oo["undo"][2]
            where("frame_10", un, "MdmInsertEntryExit")
            fu = fwd(un, 8)
            need("frame_10", un, fu[0] == "test dword ptr [%s + 0x%x], 0x%x" % (rn, L[7], L[9] >> 1) and
                 before(un, [re.compile(r"je 0x[0-9a-f]+"), re.compile(r"cmp %s, \w+" % rn),
                             "mov %s, dword ptr [%s + 0x%x]" % (rn, rs, L[6])]) and
                 any(t == "and byte ptr [%s + 0x%x], 0x%x" % (r5, L[2], 0xff ^ L[3]) for t in fu) and
                 0 < p5 - un < 0x400,
                 "MdmInsertEntryExit's hint test before it takes a frameless function's alignment away (`mov %s, "
                 "[%s+0x%x]; cmp; je; test [%s+0x%x], 0x%x`, then `and byte [%s+0x%x]`)" % (rn, rs, L[6], rn, L[7],
                                                                                         L[9] >> 1, r5, L[2]))
        return probs
    F = FRAME17                                      # 17.00 x86: [entry, after MdmCanDoubleAlign, hint, 4 TLS words,
    v = [h(x) for x in fr]                           # global, Lower, StkSetStackAlignment, MdmInsertEntryExit, fix,
    ent, p2, hint = v[0], v[1], v[2]                 # its node test, TLS 8-byte data]
    where("frame_1", ent, "MdmDetermineDoubleAlignAndFpo", entry=True)
    f1 = fwd(ent, 30)
    need("frame_1", ent, "mov esi, ecx" in f1[:12] and "and dword ptr [edi + 0x%x], 0" % v[6] in f1[:12] and
         any(t.startswith("and dword ptr [esi + 0x%x], " % F["hintw"]) for t in f1[:14]) and
         any("[edi + 0x%x]" % v[3] in t for t in f1),
         "MdmDetermineDoubleAlignAndFpo's entry (FUNC in ecx, the TLS word +0x%x cleared, the hint word +0x%x "
         "cleared, the /Oy word +0x%x read)" % (v[6], F["hintw"], v[3]))
    where("frame_2", p2, "MdmDetermineDoubleAlignAndFpo")
    f2 = fwd(p2, 10)
    need("frame_2", p2, f2[0] == "test ebx, 0x%x" % hint and "mov eax, dword ptr [ebp - 4]" in f2 and
         "imul eax, eax, 3" in f2 and before(p2, [re.compile(r"je 0x[0-9a-f]+"), "test eax, eax",
                                                  re.compile(r"call 0x[0-9a-f]+")]) and ent < p2 < ent + 0x200,
         "the hint test after MdmCanDoubleAlign (`call; test eax, eax; je`, then `test ebx, 0x%x` and the weights "
         "at ebp-4..)" % hint)
    if len(v) >= 14:
        p3, p4, p5, fix, p6 = v[8], v[9], v[10], v[11], v[12]
        where("frame_3", p3, "Lower@")
        need("frame_3", p3, fwd(p3)[0] == "test dword ptr [edi + 0x%x], 0x%x" % (F["hintw"], hint) and
             before(p3, [re.compile(r"jne 0x[0-9a-f]+"), "test ecx, ecx", "mov ecx, dword ptr [eax + 0x%x]" % F["node"]]),
             "Lower's hint test after its node test (`mov ecx, [eax+0x%x]; test; jne`, then `test [edi+0x%x], 0x%x`)"
             % (F["node"], F["hintw"], hint))
        where("frame_4", p4, "StkSetStackAlignment")
        need("frame_4", p4, before(p4, ["mov dword ptr [esi + 0x%x], edi" % F["align"]]) and
             fwd(p4)[0] == "test byte ptr [esi + 0x%x], 8" % F["hintw"],
             "StkSetStackAlignment after it stored 4 (`mov [esi+0x%x], edi`, then `test byte [esi+0x%x], 8`)"
             % (F["align"], F["hintw"]))
        where("frame_5", p5, "MdmInsertEntryExit")
        f5 = fwd(p5, 6)
        tg = re.fullmatch(r"jne 0x([0-9a-f]+)", f5[3]) if len(f5) > 3 else None
        need("frame_5", p5, f5[:2] == ["mov eax, dword ptr [esi]", "mov eax, dword ptr [eax + 0x%x]" % F["node"]] and
             before(p5, [re.compile(r"jne 0x[0-9a-f]+"), "test byte ptr [esi + 0x%x], 1" % F["rt"]]) and tg and
             "test dword ptr [eax + 0x%x], 0x%x" % (F["nflags"], F["padded"]) in fwd(int(tg.group(1), 16), 6) and
             "call 0x%x" % fix in fwd(int(tg.group(1), 16), 6),
             "MdmInsertEntryExit's node read after its run-time-aligned test (the padded path calling 0x%x)" % fix)
        where("frame_6", p6, "MdmFixFrameAlignment")
        where("frame fix", fix, "MdmFixFrameAlignment", entry=True)
        f6 = fwd(p6, 4)
        need("frame_6", p6, before(p6, ["mov eax, dword ptr [eax + 0x%x]" % F["node"], "mov eax, dword ptr [edx]"]) and
             len(f6) > 2 and f6[0] == "test eax, eax" and
             f6[2] == "test dword ptr [eax + 0x%x], 0x%x" % (F["nflags"], F["relies"]) and
             any("+ 0x%x]" % v[13] in txt(i) for i in sweep(fix, p6)),
             "MdmFixFrameAlignment's relies test (node from `[edx]`, then `test [eax+0x%x], 0x%x`; the TLS word "
             "+0x%x read before it)" % (F["nflags"], F["relies"], v[13]))
    return probs


def shrink_shape(build, sw=None):
    """hookchk of the shrinkwrap points (docs/c2/c2force.md "Shrink-wrapping") of BUILD's table (or SW, a table to check
    instead): 1 is MdmGenProlog's entry (FUNC in ecx); 2 the instruction after its call of MdmCanShrinkWrap (FUNC in
    ebx, the answer in eax, the call's `mov ecx, ebx` before it); 3 the instruction after MscShrinkWrap's call of
    MscSWSaveRestoreLoc (FUNC in esi, the two list arrays' addresses passed to it from ebp+save and ebp+restore, the
    register loop's `xor edi, edi; ... inc edi` after it); MdmCanShrinkWrap reads the TLS and global words and the FUNC
    fields the DLL's own copy of its tests reads (c2trace.py swwhy), in that order. -> problems."""
    import capstone, pefile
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
    pe = pefile.PE(path, fast_load=True)
    base, img = pe.OPTIONAL_HEADER.ImageBase, pe.get_memory_mapped_image()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    probs = []
    h = lambda x: int(x, 16)
    pro, gate, locs, can, wrap = (h(sw[k]) for k in ("prolog", "gate", "locs", "can", "wrap"))
    opt, mod, gsw, used = (h(x) for x in sw["tls"])
    wvm, gsg, gsb = (h(x) for x in sw["glob"])
    save, rest = (int(x, 16) for x in sw["lists"])

    def txt(i):
        return ("%s %s" % (i.mnemonic, i.op_str)).strip()

    def code(lo, n):
        return [txt(i) for i in md.disasm(img[lo - base:lo - base + n], lo)]

    def disp(v):
        return "- 0x%x" % -v if v < 0 else "+ 0x%x" % v

    def where(nm, va, name):
        r = c2trace.containing(im, va) if rows else None
        if r and r.get("flags") in (None, "function", "") and name not in r["symbol"]:
            probs.append("%s: %x is in %s, not %s" % (nm, va, r["symbol"], name))
        return r

    def need(nm, va, cond, what):
        if not cond:
            probs.append("%s: %x is not %s" % (nm, va, what))

    r = where("shrinkwrap_prolog", pro, "MdmGenProlog")
    need("shrinkwrap_prolog", pro, (not r or r["va"] == pro) and code(pro, 16)[:3] == ["push ebp", "mov ebp, esp",
                                                                                      "and esp, 0xfffffff8"],
         "MdmGenProlog's entry (`push ebp; mov ebp, esp; and esp, -8`)")
    body = code(pro, gate - pro)
    need("shrinkwrap_prolog", pro, "mov ebx, ecx" in body[:12], "a function that keeps FUNC (ecx) in ebx")
    where("shrinkwrap_gate", gate, "MdmGenProlog")
    need("shrinkwrap_gate", gate, body[-2:] == ["mov ecx, ebx", "call 0x%x" % can] and
         code(gate, 16)[0] == "cmp dword ptr [esp + 0x1c], 0" and
         any(t == "call 0x%x" % wrap for t in code(gate, 0x300)),
         "the instruction after MdmGenProlog's `mov ecx, ebx; call MdmCanShrinkWrap` (0x%x; then MscShrinkWrap "
         "0x%x is called)" % (can, wrap))
    r = where("shrinkwrap can", can, "MdmCanShrinkWrap")
    cb = code(can, 0xb6)
    want = ["cmp dword ptr [edi + 0x%x], 0" % opt, "cmp dword ptr [0x%x], 0" % wvm, "cmp dword ptr [ecx + 0x4c], 0",
            "mov esi, dword ptr [ecx + 0xbc]", "test esi, 0x4000000", "mov edx, dword ptr [ecx + 0xc0]",
            "test edx, 0xc00000", "test esi, 0x801800", "test dword ptr [eax + 0x20], 0x400",
            "cmp dword ptr [0x%x], 0" % gsg, "mov eax, dword ptr [edi + 0x%x]" % mod,
            "test byte ptr [eax + 0x392], 1", "cmp dword ptr [edi + 0x%x], 0" % gsw, "test esi, 0x200000",
            "test dl, 8", "test byte ptr [ecx + 0x56], 1", "test edx, 0x100", "test byte ptr [0x%x], 1" % gsb]
    pos, ok = 0, True
    for w in want:                                  # in this order: the tests swwhy names, one by one
        if w not in cb[pos:]:
            ok = False
            break
        pos = cb.index(w, pos) + 1
    need("shrinkwrap can", can, (not r or r["va"] == can) and ok,
         "MdmCanShrinkWrap with the tests the DLL names, in its order (first missing: `%s`)" % w)
    where("shrinkwrap_locs", locs, "MscShrinkWrap")
    pre = code(locs - 0x20, 0x20)
    fl = code(locs, 16)
    need("shrinkwrap_locs", locs, any(t.startswith("call 0x") for t in pre[-1:]) and "mov ecx, esi" in pre[-3:] and
         "lea edx, [ebp %s]" % disp(save) in pre and "lea eax, [ebp %s]" % disp(rest) in pre and
         fl[:4] == ["xor ecx, ecx", "xor edi, edi", "mov dword ptr [ebp - 0x30], ecx", "inc edi"] and
         wrap < locs < wrap + 0x578,
         "the instruction after MscShrinkWrap's call of MscSWSaveRestoreLoc (FUNC in esi, the save lists at ebp%s and "
         "the restore lists at ebp%s passed to it; then the register loop `xor edi, edi; ...; inc edi`)" %
         (disp(save).replace(" ", ""), disp(rest).replace(" ", "")))
    need("shrinkwrap_locs", locs, "or dword ptr [ebx + 0x%x], eax" % used in code(wrap, 0xc0),
         "in a MscShrinkWrap that gathers the registers it places at TLS+0x%x" % used)
    return probs


INLINE_ENTRY = {"top": "Inline@", "sict": "ShouldInlineCallTuple", "icgd": "InlCallGraphDecision",
                "cc": "ConsiderCandidate", "nodeat": "ShouldInlineCallTuple"}


def _reach(md, img, base, at, limit=3000):
    """The instructions reachable from `at` (jumps and BBT chunks followed, calls not entered), by address."""
    seen, todo = {}, [at]
    while todo and len(seen) < limit:
        va = todo.pop()
        while va not in seen:
            i = next(md.disasm(img[va - base:va - base + 16], va), None)
            if i is None:
                break
            seen[va] = i
            if i.mnemonic in ("ret", "int3"):
                break
            if i.mnemonic.startswith("j"):
                try:
                    todo.append(int(i.op_str, 16))
                except ValueError:
                    break
                if i.mnemonic == "jmp":
                    break
            va += i.size
    return seen


def inline_shape(kind, fp, at, md, img, base):
    """hookchk of one inline point (docs/c2/c2force.md "Inline"): the entry is the index's function of that name; SICT
    reads the call tuple off the CANDIDATES in `cand` (`[cand + 4]`, directly or through a register it is moved to),
    then the callee leaf (`+ 0x28`; 17.00 `layout`: its own offsets) and its kind (`cmp byte ptr [.. + 8], 4`), the
    callee's node and flags (`+ node`, `+ nfl` when the table has one), and calls InlCallGraphDecision; ConsiderCandidate
    calls SICT. 17.00's nodeat: inside SICT, on `test NODE, NODE; je` (the IL-size path's branch), reached from SICT's
    entry, before its call of InlCallGraphDecision."""
    nm, probs, ip = kind[7:], [], fp["inline"]
    if not fp["sym"] or fp["want"] not in fp["sym"]:
        return ["%s: %x is not %s of %s (index: %s)" % (kind, at, "inside" if nm == "nodeat" else "the entry",
                                                        fp["want"], fp["sym"])]
    if nm == "nodeat":
        code = _reach(md, img, base, int(ip["sict"], 16))
        i = code.get(at)
        r = ip.get("nodeloc", "")
        nx = code.get(at + i.size) if i else None
        if not (i and i.mnemonic == "test" and i.op_str == "%s, %s" % (r, r) and nx and nx.mnemonic == "je"):
            probs.append("nodeat: %x is not `test %s, %s; je` reached from SICT's entry" % (at, r, r))
        elif not any(x.mnemonic == "call" and x.op_str == "0x%x" % int(ip["icgd"], 16) and x.address > at
                     for x in code.values()):
            probs.append("nodeat: no `call %s` (InlCallGraphDecision) after %x" % (ip["icgd"], at))
        return probs
    code = _reach(md, img, base, at)
    lay = ip.get("layout") or ["28", "8"]
    leaf, kd = int(lay[0], 16), int(lay[1], 16)
    if nm == "sict":
        first = list(md.disasm(img[at - base:at - base + 96], at))[:16]     # the entry's straight line (13.10 chunks)
        regs, ok = {ip["cand"]}, [False, False, False]
        for i in first:
            m = re.fullmatch(r"(e\w\w), (e\w\w)", i.op_str)
            if i.mnemonic == "mov" and m and m.group(2) in regs:
                regs.add(m.group(1))
            if i.mnemonic == "mov" and any(i.op_str.endswith("dword ptr [%s + 4]" % r) for r in regs):
                ok[0] = True
            if ok[0] and i.mnemonic == "mov" and i.op_str.endswith("+ 0x%x]" % leaf):
                ok[1] = True
            if ok[1] and i.mnemonic == "cmp" and re.fullmatch(r"byte ptr \[e\w\w \+ %s\], 4" % (
                    "0x%x" % kd if kd > 9 else kd), i.op_str):
                ok[2] = True
        if not all(ok):
            probs.append("sict: %x does not read [%s+4], then +0x%x and `cmp byte [..+0x%x], 4` within 16 instructions "
                         "(the call tuple, the callee leaf and its kind)" % (at, ip["cand"], leaf, kd))
        for off in ("node", "nfl"):
            if off in ip and not any("+ 0x%x]" % int(ip[off], 16) in i.op_str for i in code.values()):
                probs.append("sict: the callee's %s offset 0x%s is never read" % (off, ip[off]))
        if not any(i.mnemonic == "call" and i.op_str == "0x%x" % int(ip["icgd"], 16) for i in code.values()):
            probs.append("sict: no `call %s` (InlCallGraphDecision)" % ip["icgd"])
    if nm == "cc" and not any(i.mnemonic == "call" and i.op_str == "0x%x" % int(ip["sict"], 16) for i in code.values()):
        probs.append("cc: ConsiderCandidate %x does not call %s (ShouldInlineCallTuple)" % (at, ip["sict"]))
    return probs


FLOW_ENTRY = {"tail": "FgDoCommonTailMerge", "move": "FgCanMoveCode", "jcchead": "FgTryHeadMerge",
              "dohead": "FgDoCommonHeadMerge", "ftail": "FgTryTailMerge", "cross": "FgCrossJumpRemove",
              "cv": "GoptFindCopyValue", "cantcse": "GoptCantCse"}


def flow_shape(kind, v, at, ins, md, img, base):
    """hookchk of one flow point (docs/c2/c2force.md "Flow"): a function entry is the index's function of that name
    and (a skippable one) returns with `ret N` as the table says; the walk's end reads the match count within 4
    instructions; the size rule is `neg SPEED` before `cmp TOTAL, SPEED; jg`; the copy test `cmp SIZE, LIMIT; jg`."""
    nm, probs = kind[5:], []

    def mem(loc):
        m = re.fullmatch(r"s(\d+)", loc)
        if m:
            return "[esp + 0x%x]" % (4 * int(m.group(1))) if int(m.group(1)) else "[esp]"
        m = re.fullmatch(r"(e\w\w)([+-])(\w+)", loc)
        return "[%s %s 0x%x]" % (m.group(1), m.group(2), int(m.group(3), 16)) if m else None
    if nm in FLOW_ENTRY:
        sym, want = v[5], v[6]
        if not sym or want not in sym:
            probs.append("%s: %x is not the entry of %s (index: %s)" % (kind, at, want, sym))
        elif v[1] >= 0:
            seen, todo, rets = set(), [at], set()
            while todo and len(seen) < 3000:          # the reachable code (BBT chunks followed) and its ret N
                va = todo.pop()
                while va not in seen:
                    seen.add(va)
                    i = next(md.disasm(img[va - base:va - base + 16], va), None)
                    if i is None:
                        break
                    if i.mnemonic == "ret":
                        rets.add(int(i.op_str, 0) if i.op_str else 0)
                        break
                    if i.mnemonic.startswith("j"):
                        try:
                            todo.append(int(i.op_str, 16))
                        except ValueError:
                            break
                        if i.mnemonic == "jmp":
                            break
                    va += i.size
            if rets != {v[1]}:
                probs.append("%s: %s returns with ret %s, the table says %d" % (kind, want, sorted(rets), v[1]))
    elif nm == "walk":
        if not any(mem(v[2]) and mem(v[2]) in i.op_str for i in ins[:4]):
            probs.append("%s: the match count %s is not read within 4 instructions of %x" % (kind, v[2], at))
    elif nm == "size":
        cmp_ = [k for k, i in enumerate(ins[:7]) if i.mnemonic == "cmp" and i.op_str == "%s, %s" % (v[2], v[3])]
        if not (ins[0].mnemonic == "neg" and ins[0].op_str == v[3] and cmp_ and ins[cmp_[0] + 1].mnemonic == "jg"):
            probs.append("%s: %x is not `neg %s ... cmp %s, %s; jg` (the size rule)" % (kind, at, v[3], v[2], v[3]))
    elif nm == "copy":
        if not (ins[0].mnemonic == "cmp" and ins[0].op_str == "%s, %s" % (v[2], v[3]) and ins[1].mnemonic == "jg"):
            probs.append("%s: %x is not `cmp %s, %s; jg` (FgCodeMotion's copy test)" % (kind, at, v[2], v[3]))
    return probs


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
    import capstone, pefile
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
    pe = pefile.PE(path, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    img = pe.get_memory_mapped_image()
    at = int(fp["at"], 16)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    ins = list(md.disasm(img[at - base:at - base + 64], at))
    n, k, probs = 0, 0, []
    while n < 5 and k < len(ins):
        n += ins[k].size
        k += 1
    if n < 5:
        probs.append("fewer than 5 bytes decode at %x" % at)
    if not any(i.mnemonic == "mov" and re.fullmatch(r"dword ptr \[e\w\w \+ 0x10\], e\w\w", i.op_str) for i in ins[:12]):
        probs.append("no `mov [gr+0x10], reg` (gr.color) within 12 instructions of %x" % at)
    text = next(x for x in pe.sections if x.Name.rstrip(b"\0") == b".text")
    lo, hi = text.VirtualAddress, text.VirtualAddress + text.Misc_VirtualSize
    import struct
    for o in range(lo, hi - 1):
        b = img[o]
        tg = None
        if b in (0xe8, 0xe9) and o + 5 <= hi:
            tg = base + o + 5 + struct.unpack_from("<i", img, o + 1)[0]
        elif b == 0x0f and 0x80 <= img[o + 1] <= 0x8f and o + 6 <= hi:
            tg = base + o + 6 + struct.unpack_from("<i", img, o + 2)[0]
        elif 0x70 <= b <= 0x7f or b == 0xeb:
            tg = base + o + 2 + struct.unpack_from("<b", img, o + 1)[0]
        if tg is not None and at < tg < at + n:     # every such byte pattern counts, instruction or not
            probs.append("%x may branch into the displaced bytes %x..%x" % (base + o, at, at + n))
    return probs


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
LINE64 = re.compile(r"^# c2force (\d+) (applied|same|refused) (\S+) (\S+) web ([0-9a-f]+) gr ([0-9a-f]+) #(\d+) (\S+) "
                    r"(?:-> (\S+) |want (\S+) )?avail (\S+) tup ([0-9a-f]+) ([0-9a-f]+)(?:: (.*))?$")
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


def force_log64(log):
    """{directive index: [event]} from the x64 `# c2force` lines, and the directive echo."""
    ev, echo = collections.defaultdict(list), {}
    for ln in log.splitlines():
        if not ln.startswith("# c2force "):
            continue
        m = LINE64.match(ln)
        if m:
            k, what, fn, var, web, L, nth, had, to, want, av, t0, t1, why = m.groups()
            ev[int(k)].append(dict(what=what, func=fn, var=var, web=int(web, 16), nth=int(nth), had=had,
                                   want=to or want or had, avail=av.split(","), first=int(t0, 16), last=int(t1, 16),
                                   why=why))
            continue
        f = ln.split()
        if len(f) > 3 and f[3] in ("directive", "unsupported", "bad"):
            echo[int(f[2])] = f[3]
    return ev, echo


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
    orig.s form `VA mnemonic operands`), in x64check.listing's spelling: [rip ...] -> [rip], a direct call -> call <target>."""
    rows, base, absl = [], None, []
    for ln in open(path, errors="replace"):
        m = re.match(r"\s*(\+0x[0-9a-f]+)\s+(\S+)\s*(.*?)\s*$", ln)
        if not m:
            # the orig.s form (AGENTS.md): 'VA  mnemonic  operands' (absolute addresses, jump targets absolute):
            # offsets from the first VA, in-function targets as +0xOFF, others <target> (x64check.listing's spelling;
            # before, no row was read from such a file, the slot walk got an empty original and raised IndexError)
            m2 = re.match(r"\s*(?:0x)?([0-9a-fA-F]{6,}):?\s+([a-z][\w.]*)\s*(.*?)\s*$", ln)
            if m2:
                absl.append((int(m2.group(1), 16), m2.group(2), re.sub(r"\s+", " ", m2.group(3))))
            continue
        mn, ops = m.group(2), re.sub(r"\s+", " ", m.group(3))
        ops = re.sub(r"\[rip[^\]]*\]", "[rip]", ops)
        if mn == "call" and not re.search(r"\[|^r\w+$", ops):
            ops = "<target>"
        rows.append((m.group(1), (mn + " " + ops).strip()))
    if not rows and absl:
        base = absl[0][0]
        end = absl[-1][0] + 16
        for va, mn, ops in absl:
            ops = re.sub(r"\[rip[^\]]*\]", "[rip]", ops)
            if (mn == "call" or mn.startswith("j")) and re.fullmatch(r"0x[0-9a-f]+", ops):
                t = int(ops, 16)
                ops = "+0x%x" % (t - base) if base <= t < end else "<target>"
            elif mn == "call" and not re.search(r"\[|^r\w+$", ops):
                ops = "<target>"
            rows.append(("+0x%04x" % (va - base), (mn + " " + ops).strip()))
    return rows


def unwind64(coff, sym, extent):
    """The non-volatile registers the function's unwind data saves (every .pdata fragment that starts inside it:
    UWOP_PUSH_NONVOL, SAVE_NONVOL(_FAR), SAVE_XMM128(_FAR)), the frame register (SET_FPREG) and the fragment count."""
    import struct
    saved, frame, frags = set(), None, 0
    lo, hi = sym["value"], sym["value"] + extent
    for sec in coff.sections[1:]:
        if not sec["name"].startswith(".pdata"):
            continue
        rel = {off: ix for off, ix, kind in sec["relocs"]}
        d = sec["data"]
        for e in range(0, len(d) - 11, 12):
            b, u = coff.symbols.get(rel.get(e)), coff.symbols.get(rel.get(e + 8))
            if not b or not u or b["section"] != sym["section"]:
                continue
            if not lo <= b["value"] + struct.unpack_from("<I", d, e)[0] < hi:
                continue
            frags += 1
            x = coff.sections[u["section"]]["data"]
            p = u["value"] + struct.unpack_from("<I", d, e + 8)[0]
            n, fr = x[p + 2], x[p + 3]
            k = 0
            while k < n:
                op, info = x[p + 4 + 2 * k + 1] & 15, x[p + 4 + 2 * k + 1] >> 4
                if op == 0:
                    saved.add(GPR64[info])
                elif op in (4, 5):
                    saved.add(GPR64[info])
                elif op in (8, 9):
                    saved.add("xmm%d" % info)
                elif op == 3:
                    frame = GPR64[fr & 15]
                k += 1 + {1: 1 if info == 0 else 2, 4: 1, 5: 2, 8: 1, 9: 2}.get(op, 0)
    return saved, frame, frags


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


def derive64(rec, pairs, fname, have=None):
    """Directives from x64metrics' regpairs {our register: the original's}: every candidate region whose register's
    master maps to another register. have: {(VAR, k): REG} directives so far (kept unless re-derived)."""
    out = dict(have or {})
    for c in rec["cands"]:
        regs = [r["reg"] for r in c["regions"]]
        for k, r in enumerate(regs):
            m = master64(r)
            w = pairs.get(m)
            if not m or not w or w == m or (w in XMM64) != (m in XMM64):
                continue
            key = (c["name"], k + 1 if len(regs) > 1 else 0)
            out[key] = w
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
    """For an `interferes` refusal: the candidate allocated before whose region holds the register over the range."""
    if rec is None:
        return ""
    want = master64(e["want"])
    names = [c["name"] for c in rec["cands"]]
    me = names.index(e["var"]) if e["var"] in names else len(names)
    for c in rec["cands"][:me]:
        for r in c["regions"]:
            if master64(r["reg"]) == want and r["first"] <= e["last"] and e["first"] <= r["last"]:
                return "%s holds %s over %x..%x" % (c["name"], r["reg"], r["first"], r["last"])
    if want in ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11") or want in XMM64[:6]:
        return "no candidate holds it: a call's clobber, an argument / return register or a fixed operand in %x..%x" % (
            e["first"], e["last"])
    return "no candidate holds it: a fixed use of %s in %x..%x" % (want, e["first"], e["last"])


def not_reached64(rec, var):
    if rec is None:
        return "the function was not register-allocated (not compiled, inlined away, or another name)"
    base, _, nth = var.partition("#")
    cs = [c for c in rec["cands"] if c["name"] == base or ("$" not in base and re.sub(r"\$\d+$", "", c["name"]) == base)]
    if not cs:
        return "no NColor candidate named %s (candidates: %s)" % (base, " ".join(c["name"] for c in rec["cands"][:30]))
    n = sum(len(c["regions"]) for c in cs)
    if nth and int(nth) > n:
        return "%s has %d region(s), not %s" % (base, n, nth)
    return "not seen in the forced compile (an earlier forced choice changed the regions?)"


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
    [esp+0x20], the `nranges` loc) as &nRanges."""
    import capstone, pefile, struct
    pe = pefile.PE(path, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    img = pe.get_memory_mapped_image()
    at = int(fp["at"], 16)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    probs = []
    before = list(md.disasm(img[at - 24 - base:at - base], at - 24))
    if not any(i.mnemonic == "call" and i.op_str == "0x%x" % int(fp["dpa"], 16) and i.address + i.size + 16 > at
               for i in before):
        probs.append("no `call %s` (NColDeterminePhysregAvail) just before %x" % (fp["dpa"], at))
    ins = list(md.disasm(img[at - base:at - base + 32], at))
    n = k = 0
    while n < 5 and k < len(ins):
        n += ins[k].size
        k += 1
    if n < 5:
        probs.append("fewer than 5 bytes decode at %x" % at)
    for f in ("ffo", "covered") + (("best",) if fp.get("best") else ()):
        a = int(fp[f], 16) - base
        if img[a:a + 3] != b"\x55\x8b\xec":
            probs.append("%s %s does not begin `push ebp; mov ebp, esp`" % (f, fp[f]))
    if fp.get("best"):              # partial covers: DPA passes its &benefit (PCR's [esp+0x20]) as BestCoverage's
        dpa = int(fp["dpa"], 16)    # &nRanges, so `nranges` (s8) is where the count lands
        body = list(md.disasm(img[dpa - base:dpa - base + 0x600], dpa))
        ok = any(i.mnemonic == "call" and i.op_str == "0x%x" % int(fp["best"], 16) and
                 [x.op_str for x in body[max(0, k - 8):k] if x.mnemonic == "push"][:1] == ["dword ptr [ebp + 0x1c]"]
                 for k, i in enumerate(body))
        pcr = list(md.disasm(img[at - 0x30 - base:at - base], at - 0x30))
        if not ok:
            probs.append("best: DPA (%s) does not call %s with its &benefit ([ebp+0x1c]) as &nRanges" % (fp["dpa"],
                                                                                                    fp["best"]))
        if fp.get("nranges") != "s8" or not any(i.mnemonic == "lea" and i.op_str == "eax, [esp + 0x20]" for i in pcr):
            probs.append("best: PCR does not pass [esp+0x20] as DPA's &benefit before %x (nranges %s)" % (
                at, fp.get("nranges")))
    # inside the hooked function (fp["func"]: its first and end address) only instruction starts of the linear
    # decode count; elsewhere every byte pattern does (the conservative scan of hookchk)
    f0, f1 = (int(x, 16) for x in fp["func"])
    starts = {i.address for i in md.disasm(img[f0 - base:f1 - base], f0)}
    text = next(x for x in pe.sections if x.Name.rstrip(b"\0") == b".text")
    lo, hi = text.VirtualAddress, text.VirtualAddress + text.Misc_VirtualSize
    for o in range(lo, hi - 1):
        b = img[o]
        tg = None
        if b in (0xe8, 0xe9) and o + 5 <= hi:
            tg = base + o + 5 + struct.unpack_from("<i", img, o + 1)[0]
        elif b == 0x0f and 0x80 <= img[o + 1] <= 0x8f and o + 6 <= hi:
            tg = base + o + 6 + struct.unpack_from("<i", img, o + 2)[0]
        elif 0x70 <= b <= 0x7f or b == 0xeb:
            tg = base + o + 2 + struct.unpack_from("<b", img, o + 1)[0]
        if tg is not None and at < tg < at + n and not (f0 <= base + o < f1 and base + o not in starts):
            probs.append("%x may branch into the displaced bytes %x..%x" % (base + o, at, at + n))
    return probs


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


def frame_sig64(f):
    """The function's frame as its object describes it: per .pdata fragment that starts inside it, (begin, end
    relative to the function, the UNWIND_INFO bytes: version / flags, prolog size, code count, frame register and
    every unwind code: pushes, saves with their offsets, the allocation), and the listing's `sub rsp, N`."""
    import struct
    coff, sym, rows, extent = f
    lo, hi = sym["value"], sym["value"] + extent
    frags = []
    for sec in coff.sections[1:]:
        if not sec["name"].startswith(".pdata"):
            continue
        rel = {off: ix for off, ix, kind in sec["relocs"]}
        d = sec["data"]
        for e in range(0, len(d) - 11, 12):
            b, u = coff.symbols.get(rel.get(e)), coff.symbols.get(rel.get(e + 8))
            if not b or not u or b["section"] != sym["section"]:
                continue
            b0, b1 = (b["value"] + struct.unpack_from("<I", d, e + k)[0] for k in (0, 4))
            if not lo <= b0 < hi:
                continue
            x = coff.sections[u["section"]]["data"]
            q = u["value"] + struct.unpack_from("<I", d, e + 8)[0]
            frags.append((b0 - lo, b1 - lo, bytes(x[q:q + 4 + 2 * x[q + 2]])))
    subs = [k for _, k in rows if re.match(r"^sub rsp, ", k)]
    return sorted(frags), subs[:1]


def frame_desc64(sig):
    """frame_sig64 decoded: per fragment (allocation bytes, pushed registers in order, frame register) as the size
    part, and {register: offset} of the saves (SAVE_NONVOL / SAVE_XMM128, rsp-relative after the allocation)."""
    size, saves = [], []
    for b0, b1, x in sig[0]:
        n, alloc, push, sv, k = x[2], 0, [], {}, 0
        fp = GPR64[x[3] & 15] if x[3] & 15 else None
        while k < n:
            op, info = x[4 + 2 * k + 1] & 15, x[4 + 2 * k + 1] >> 4
            nxt = lambda j: x[4 + 2 * (k + j)] | x[4 + 2 * (k + j) + 1] << 8 if k + j < n else 0
            if op == 0:
                push.append(GPR64[info])
            elif op == 1:
                alloc += nxt(1) * 8 if info == 0 else nxt(1) | nxt(2) << 16
            elif op == 2:
                alloc += info * 8 + 8
            elif op == 4:
                sv[GPR64[info]] = nxt(1) * 8
            elif op == 5:
                sv[GPR64[info]] = nxt(1) | nxt(2) << 16
            elif op == 8:
                sv["xmm%d" % info] = nxt(1) * 16
            elif op == 9:
                sv["xmm%d" % info] = nxt(1) | nxt(2) << 16
            k += 1 + {1: 1 if info == 0 else 2, 4: 1, 5: 2, 8: 1, 9: 2}.get(op, 0)
        size.append((alloc, tuple(push), fp, tuple(sorted(sv))))
        saves.append(sv)
    return size, saves


def frame_cmp64(want, got):
    """None when the frames are the same; ("size", text) when the allocation, the pushes, the frame register or the
    set of saved registers differ (a slot move must not change them); ("rehomed", text) when only where a save is
    stored moved (c2 puts a shrink-wrapped save into the lowest home the packing left free: slots.md 6.3)."""
    if want == got:
        return None
    (ws, wv), (gs, gv) = frame_desc64(want), frame_desc64(got)
    show = lambda d: "; ".join("alloc %d push %s%s saves %s" % (a, ",".join(p) or "-", " fp " + f if f else "",
                                                                ",".join(r) or "-") for a, p, f, r in d)
    if ws != gs or want[1] != got[1]:
        return "size", "%s -> %s" % (show(ws), show(gs))
    moved = ["%s +%#x -> +%#x" % (r, a.get(r), b.get(r)) for a, b in zip(wv, gv) for r in sorted(a) if a.get(r) != b.get(r)]
    return "rehomed", ", ".join(moved) or "unwind bytes differ"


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
    cur, cm = [], m0
    while cm["edits"] or cm.get("errors"):
        rest = [x for x in moves if x not in cur]
        if not rest:
            break
        best = None
        for sl in [cur + rest] + [cur + [x] for x in rest]:
            r = trial(sl)
            if r is None and n[0] >= max_compiles:
                break
            if r is not None and (best is None or k(r) < k(best[1])):
                best = (sl, r)
            if r is not None and not r["edits"] and not r.get("errors"):
                break
        if best is None or k(best[1]) >= k(cm):
            break
        cur, cm = best
        say("# slot search: %s" % " ".join("%s=%s" % (v, o) for _, v, o in cur))
        say(cm)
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
        cur, cm = [], None
        while True:
            rest = [x for x in cand if x not in cur]
            if not rest:
                break
            step = None
            for kd in [cur + rest] + [cur + [x] for x in rest]:
                r = trial(kd, sl)
                if r is not None and (step is None or k(r) < k(step[1])):
                    step = (kd, r)
            if step is None or (cm is not None and k(step[1]) >= k(cm)):
                break
            cur, cm = step
            if not cm["edits"] and not cm.get("errors"):
                break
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
    final = {c["name"]: c for c in (rec1 or {}).get("cands", [])}
    for k, (f, v, r) in enumerate(dirs):
        es = ev.get(k, [])
        head = "  reg %-12s %-6s" % (v, r)
        if echo.get(k) in ("unsupported", "bad"):
            print(head + " BAD directive (the DLL could not read it)")
            counts["bad"] += 1
            dead.add(base + k)
            continue
        if not es:
            print(head + " not reached: " + not_reached64(rec0 if f == fname else None, v))
            counts["not reached"] += 1
            dead.add(base + k)
            continue
        for e in es:
            if e["what"] in ("applied", "same"):
                c = final.get(e["var"])
                fin = [x for x in (c or {}).get("final") or [] if x != "-"]
                undone = ""
                if fin and master64(e["want"]) not in {master64(x) for x in fin}:
                    undone = "; UNDONE later: final %s%s" % (",".join(fin), " (given back by NColPostspill)" if any(
                        master64(g) == master64(e["want"]) for g in (rec1 or {}).get("given", [])) else "")
                if e["what"] == "applied":
                    print(head + " applied  %s region #%d %x..%x: %s -> %s%s%s" % (
                        e["var"], e["nth"], e["first"], e["last"], e["had"], e["want"],
                        "; a partial cover, as NColBestCoverage takes one (%s)" % e["why"][len("partial ("):-1]
                        if (e.get("why") or "").startswith("partial (") else "", undone))
                else:
                    print(head + " applied  %s region #%d %x..%x: already %s (the compiler's own choice)%s" % (
                        e["var"], e["nth"], e["first"], e["last"], e["had"], undone))
            else:
                why = e["why"] or "?"
                if why.startswith("interferes"):
                    why = "interferes: " + holder64(rec1, e)
                print(head + " REFUSED  %s region #%d %x..%x: kept %s; %s; useable %s" % (
                    e["var"], e["nth"], e["first"], e["last"], e["had"], why, ",".join(e["avail"])))
        kinds = {e["what"] for e in es}
        counts["refused" if kinds == {"refused"} else "applied"] += 1
        if kinds == {"refused"}:
            dead.add(base + k)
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


def file_lines(path):
    """The directive lines of a C2FORCE file (directive_text), in order."""
    return [x for x in map(directive_text, file_text_lines(path)) if x]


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


def target_problems(text, target):
    """What a directive file's text breaks of a --target (TARGETS): a kind the target's replay does not read, more
    directive lines than its DLL reads, a line (a comment too) longer than it reads at once, a FUNC longer than it
    compares. [] = none."""
    t, out, n = TARGETS[target], [], 0
    for k, line in enumerate(text.splitlines(), 1):
        if len(line.encode()) > t["line_bytes"]:
            out.append("line %d: %d bytes (%s's DLL reads %d of a line and the rest as another line)" % (
                k, len(line.encode()), target, t["line_bytes"]))
        x = directive_text(line)
        if not x:
            continue
        n += 1
        p_ = x.split()
        if p_[0] not in t["kinds"]:
            out.append("line %d: kind %s (%s replays %s): %s" % (k, p_[0], target, ", ".join(t["kinds"]), x[:80]))
        if len(p_) > 1 and len(p_[1]) > t["func"]:
            out.append("line %d: FUNC of %d characters (%s's DLL compares %d, so the line never applies)" % (
                k, len(p_[1]), target, t["func"]))
    if n > t["lines"]:
        out.append("%d directive lines (%s's DLL reads %d)" % (n, target, t["lines"]))
    return out


def wrap_comments(text, width):
    """`text` with every comment line longer than `width` bytes split at blanks into `#   ` continuation lines (a
    --target's DLL would read the rest of a long line as another line, and that one is not a comment)."""
    out = []
    for line in text.splitlines():
        if len(line.encode()) <= width or directive_text(line):
            out.append(line)
            continue
        cur = ""
        for w in line.split(" "):
            nxt = (cur + " " + w) if cur else w
            if cur and len(nxt.encode()) > width:
                out.append(cur)
                cur = "#   " + w
            else:
                cur = nxt
        while len(cur.encode()) > width:            # one word longer than the line: cut it
            out.append(cur[:width - 8])
            cur = "#   " + cur[width - 8:]
        out.append(cur)
    return "\n".join(out) + ("\n" if text.endswith("\n") else "")


DROPPED_RE = re.compile(r"# (?:dropped(?: \([^)]*\))?|REFUSED|NOT REACHED|BAD|SAME|trimmed \([^)]*\)): (.+)$")


def dropped_lines(path):
    """[(line, [why])]: the lines a C2FORCE file names as left out (`# dropped: LINE`, the old `# dropped (...):
    LINE`, `# REFUSED:` / `# NOT REACHED:` / `# BAD:` / `# SAME:`, `# trimmed (...): LINE`), each with its `#   `
    lines and how the file left it out first. A derive given the file does not derive them again (audit C5, C6: a
    round re-derived the slot lines the previous round had refused)."""
    out, cur = [], None
    for ln in file_text_lines(path):
        m = DROPPED_RE.match(ln.rstrip("\n"))
        if m:
            how = ln[2:ln.index(": " + m.group(1))]
            cur = (directive_text(m.group(1)), ["%s in %s" % (how, os.path.basename(path))])
            out.append(cur)
        elif cur is not None and ln.startswith("#   "):
            cur[1].append(ln[4:].rstrip("\n"))
        else:
            cur = None
    return [(x, w) for x, w in out if x]


AVOID = {}      # {directive line: how a given file left it out}: lines a derive does not derive again (dropped_lines)
AVOIDED = []    # the derived lines this run skipped for it


def avoided(line):
    """True, and said, when a derived line is one the given file left out (AVOID)."""
    if directive_text(line) in AVOID:
        print("#   skip %s: %s" % (line, AVOID[directive_text(line)]))
        AVOIDED.append(directive_text(line))
        return True
    return False


def note_lines(notes):
    """The `# dropped: LINE` comment blocks of a written file, each followed by why (`#   ...` lines), for lines this
    run left out on purpose (`notes`: [(line, [why])]): a later run reads them and does not derive them again."""
    return [y for x, why in notes for y in ["# dropped: %s\n" % x] + ["#   %s\n" % w for w in why]]


# The kinds --derive takes (x86), and the default set; flow only when named.
# inline first: it decides the IL every other kind is named on ("Inline")
DERIVE_KINDS = ("inline", "dest", "swap", "reg", "prio", "slot", "colour", "unspill", "scratch", "riscify", "flow", "order",
                "fpreg", "spill")
# prio is in the default under its guard (run_prio_guard: a run whose prio lines end worse than the same run without
# prio takes the other; Spore 0x00d9d420 ended 116 against 110 without the guard). riscify is opt-in (--derive
# ...,riscify): no row closed by it yet (M&B F34, 2026-12-03; c2force.md "Riscify").
DERIVE_DEFAULT = ("inline", "dest", "swap", "reg", "prio", "slot", "colour", "unspill", "scratch", "order", "fpreg", "spill")


def derive_kinds(text):
    """The kinds a --derive value names, checked. An unknown name (a typo) stops the run: a kind left out without a
    word ends in a false verdict (`--derive scrach` on 0x007e5830, which two scratch lines match, printed "nothing
    derived (regmap: every value agrees ...)": audit C3). None (no --derive) -> the default kinds."""
    if text is None:                    # (dest: one build has its point; the others' runs do not mention it)
        return [k for k in DERIVE_DEFAULT if k != "dest" or c2trace.force_point("dest")]
    ks = [k.strip() for k in text.split(",") if k.strip()]
    bad = [k for k in ks if k not in DERIVE_KINDS]
    if bad or not ks:
        sys.exit("c2force: --derive %s: %s (the kinds: %s)" % (
            text, "unknown kind%s %s" % ("s" * (len(bad) > 1), ", ".join(bad)) if bad else "no kind",
            ",".join(DERIVE_KINDS)))
    return list(dict.fromkeys(ks))


def kinds_lacking(kinds):
    """{kind: why} for the kinds this c2 build has no decision point for: they are not derived, and the run says so."""
    pt = c2trace.force_point
    need = {"swap": pt("swap"), "slot": pt("slot"), "colour": (pt("slot") or {}).get("colour"), "unspill": pt("spill"),
            "spill": pt("spill"), "prio": pt("spill"), "riscify": pt("riscify"), "scratch": pt("scratch"), "flow": pt("flow"), "order": pt("sched"),
            "fpreg": pt("fpreg"), "inline": pt("inline"),
            "dest": pt("dest")}
    point = {"dest": "two-address destination (13.10.3052 only)", "unspill": "spill", "prio": "pop-order (spill point)", "riscify": "Riscify (13.10 only)", "order": "schedule", "fpreg": "x87 stack-or-memory", "inline": "inline"}
    return {k: "c2 %s has no %s decision point in its build table" % (c2trace.c2build.name(), point.get(k, k))
            for k in kinds if k in need and not need[k]}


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


def shape_counts(ins):
    """(instructions, calls, conditional branches, returns) of one side: a listing_instrs or orig_instrs result, or a
    plain [(mnemonic, operands)] list. Alignment pads, int3 padding and data are not counted, nor our listing's EH
    funclets after the function's own code (their offsets start again; the original's range has none)."""
    txt = tsweep.cs_text(ins)
    addrs = getattr(ins, "addrs", None) if getattr(ins, "listing", False) else None
    if addrs and len(addrs) == len(txt):
        txt = txt[:next((k for k in range(1, len(addrs)) if addrs[k] < addrs[k - 1]), len(txt))]
    n = calls = jcc = rets = 0
    for mn, ops in txt:
        mn = mn.lower()
        if mn in ("npad", "db", "int3") or tsweep._key((mn, ops)) == ("npad", ()):
            continue
        n += 1
        calls += mn == "call"
        jcc += mn.startswith("j") and mn != "jmp"
        rets += mn.startswith("ret")
    return n, calls, jcc, rets


def eligibility(ours, orig):
    """Whether forced choices can make our code the original's, read before deriving (audit C2): the same calls and
    conditional branches (the shape: no register, slot, scratch or order choice adds or removes one; cross-block
    placements, --derive flow, can) and the instruction counts. Only the shape decides: a count difference alone is a
    warning, because a forced register can add or drop a save or a copy (0x00f092b0: 88 -> 89 instructions with its
    reg lines; 0x00de74c0: 43 -> 42, retail's count, with one). -> dict for the report and --json."""
    a, b = shape_counts(ours), shape_counts(orig)
    return {"n_ours": a[0], "n_orig": b[0], "calls": [a[1], b[1]], "jcc": [a[2], b[2]], "rets": [a[3], b[3]],
            "shape_same": a[1:3] == b[1:3], "count_same": a[0] == b[0]}


def eligibility_line(e, orig_name):
    return ("# eligibility against %s (the original's / ours): %d / %d instructions, calls %d / %d, conditional "
            "branches %d / %d, returns %d / %d: %s" % (
                orig_name, e["n_orig"], e["n_ours"], e["calls"][1], e["calls"][0], e["jcc"][1], e["jcc"][0],
                e["rets"][1], e["rets"][0], "same shape" if e["shape_same"] else "the SHAPE DIFFERS") +
            ("" if not e["shape_same"] or e["count_same"] else ", the instruction counts differ by %d" % (
                abs(e["n_orig"] - e["n_ours"]))) + ("" if e["shape_same"] or not e["count_same"] else
                                                    ", the same instruction count"))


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
    with open(path + ".tmp", "w") as f:
        json.dump(rec, f, indent=1, sort_keys=True)
        f.write("\n")
    os.replace(path + ".tmp", path)


ROUNDS_MAX = 4          # --rounds: the audit's rows all stopped by round 3 (bdiff stops falling); none oscillated


def strip_options(tool, drop, ap):
    """`tool` (the tool's arguments) without the options named in `drop` and their values, written `--x V`, `--x=V`
    or as an abbreviation argparse accepts."""
    takes = {o: 0 if x.nargs == 0 else 1 for o, x in ap._option_string_actions.items()}
    out, k = [], 0
    while k < len(tool):
        t = tool[k]
        name, eq, _ = t.partition("=")
        if t.startswith("--") and name not in takes:
            m = [o for o in takes if o.startswith(name)]
            name = m[0] if len(m) == 1 else name
        n = 1 + (takes.get(name, 0) if t.startswith("-") and not eq else 0)
        if name not in drop:
            out += tool[k:k + n]
        k += n
    return out


def directive_set(path):
    """A written file's directive lines and `# dropped:` lines, sorted: two rounds with the same set give the same
    code (the rounds stop)."""
    with open(path) as f:
        text = f.read().splitlines()
    return tuple(sorted([x for x in map(directive_text, text) if x] +
                        [x.strip() for x in text if x.startswith("# dropped:")]))


def run_rounds(a, tool, cl, ap):
    """--rounds N (audit C1): the derive run up to N times, each round its own c2force process on the previous
    round's file (`--directives FILE --derive KINDS --revise`). Stops at bdiff 0, when bdiff does not fall below the
    best round's, when the directive set (with its `# dropped:` lines) repeats a round's, or at a round that ends in
    another status (not eligible, an error, a target problem: that round's verdict and status are the run's). The
    best round (bdiff, then rdiff, the earlier on a tie) is the result: its file is copied to --write-directives, and
    --json gets its record with one entry per round."""
    work = c2trace.keep_path(a.keep) if a.keep else tempfile.mkdtemp(prefix="c2force_rounds_")
    kinds = ",".join(derive_kinds(a.derive))
    base = strip_options(tool, {"--write-directives", "--json", "--keep", "--rounds", "--budget"}, ap)
    later = strip_options(base, {"--force", "--directives", "--derive", "--revise"}, ap)
    t0, recs, seen, stop = time.time(), [], {}, None
    for k in range(1, a.rounds + 1):
        d = os.path.join(work, "round%d" % k)
        os.makedirs(d, exist_ok=True)
        wf, jf = os.path.join(d, "derived.c2force"), os.path.join(d, "round.json")
        args = list(base) if k == 1 else later + ["--directives", recs[-1]["file"], "--derive", kinds, "--revise"]
        if a.budget is not None:
            left = a.budget - (time.time() - t0)
            if k > 1 and left < 1:
                stop = "the --budget deadline (%d s) before round %d" % (a.budget, k)
                break
            args += ["--budget", "%.1f" % max(0, left)]
        args += ["--write-directives", wf, "--json", jf, "--keep", os.path.join(d, "keep")]
        print("# round %d (of at most %d)%s" % (k, a.rounds, ": on round %d's file %s" % (k - 1, recs[-1]["file"])
                                                if k > 1 else ""))
        r = subprocess.run([sys.executable, os.path.abspath(__file__)] + args + ["--"] + cl)
        try:
            with open(jf) as f:
                rec = json.load(f)
        except (OSError, ValueError):
            rec = {"verdict": None}
        rec.update(round=k, exit=r.returncode, file=wf if os.path.exists(wf) else None)
        rec["ok"] = r.returncode in (EXIT["MATCH"], EXIT["STUCK"], EXIT["REVIEW"]) and rec.get("bdiff") is not None \
            and rec["file"] is not None
        recs.append(rec)
        if not rec["ok"]:
            stop = "round %d ended %s (exit %d)%s" % (k, rec.get("verdict") or "without a record", r.returncode,
                                                      ", no file written: nothing to force" if r.returncode in (
                                                          EXIT["MATCH"], EXIT["STUCK"], EXIT["REVIEW"]) and
                                                      not rec["file"] else "")
            break
        best = min((x for x in recs[:-1] if x["ok"]), key=lambda x: (x["bdiff"], x.get("rdiff") or 0), default=None)
        ds = directive_set(wf)
        if rec["bdiff"] == 0:
            stop = "bdiff 0 in round %d" % k
            break
        if ds in seen:
            stop = "round %d's directive set repeats round %d's" % (k, seen[ds])
            break
        seen[ds] = k
        if best and rec["bdiff"] >= best["bdiff"]:
            stop = "bdiff did not fall in round %d (%d; round %d: %d)" % (k, rec["bdiff"], best["round"], best["bdiff"])
            break
    else:
        stop = "the round cap (%d)" % a.rounds
    good = [x for x in recs if x["ok"]]
    best = min(good, key=lambda x: (x["bdiff"], x.get("rdiff") or 0, x["round"])) if good else None
    res = recs[-1] if recs and not recs[-1]["ok"] else best
    print("# rounds: %s; stopped: %s" % ("; ".join(
        "%d %s" % (x["round"], "bdiff %d rdiff %d (%d line(s), %s compile(s), %s cached, %s s)" % (
            x["bdiff"], x.get("rdiff") or 0, x.get("lines") or 0, x.get("compiles"), x.get("cached"), x.get("seconds"))
            if x["ok"] else "%s (exit %d)" % (x.get("verdict"), x["exit"])) for x in recs), stop))
    out = best["file"] if best else None
    if best and a.write_directives:
        with open(best["file"]) as f, open(a.write_directives, "w") as g:
            g.write(f.read())
        out = a.write_directives
    if best:
        print("# best: round %d (bdiff %d rdiff %d), its file %s" % (
            best["round"], best["bdiff"], best.get("rdiff") or 0, "written to %s" % out if a.write_directives else out))
    JSON.update({k: v for k, v in (res or {}).items() if k not in ("ok", "round", "exit", "rounds")})
    JSON.update(rounds=[{k: x.get(k) for k in ("round", "bdiff", "rdiff", "lines", "compiles", "cached", "seconds",
                                               "verdict", "exit", "file")} for x in recs],
                best_round=best["round"] if best else None, stop=stop, file=out, rounds_max=a.rounds,
                compiles=sum(x.get("compiles") or 0 for x in recs), cached=sum(x.get("cached") or 0 for x in recs),
                seconds=round(time.time() - t0, 1))
    verdict = (res or {}).get("verdict") or "ERROR"
    JSON["verdict"] = verdict
    code = res["exit"] if res else EXIT["ERROR"]
    print("# verdict: %s (exit %d)%s" % (verdict, code, ", round %d" % res["round"] if res else ""))
    return code


def prio_guarded(a, asked):
    """The prio guard applies: deriving from an original with prio among the kinds, x86 with a spill point, and not
    inside a guard's own run (C2FORCE_PRIO_GUARD=0)."""
    return bool(a.asm_vs and "prio" in asked and (not (a.force or a.directives) or a.derive) and
                os.environ.get("C2FORCE_PRIO_GUARD", "1") != "0" and c2trace.force_point("spill") and
                not (a.target and "prio" not in TARGETS[a.target]["kinds"]))


def _guard_rec(jf, wf):
    try:
        rec = json.load(open(jf))
    except (OSError, ValueError):
        rec = {}
    lines = file_lines(wf) if os.path.exists(wf) else []
    return rec, lines


def run_prio_guard(a, tool, cl, ap, asked):
    """The prio guard (docs/c2/c2force.md "Pop order"): a prio line is kept at its own stage when the code is no
    further from the original, but the kinds after it then search from another place, and can end worse than they
    would without it (Spore 0x00d9d420: prio 129 -> 121, the run's end 116 against 110 without prio). So the run is
    made as asked; when it ends short of bdiff 0 with a prio line in its file, it is made again without the prio kind,
    and the better end (bdiff, then rdiff; a tie keeps the prio run) is the result: its report, its file
    (--write-directives), its --json record (with `prio_guard`), its forced compile in KEEP/forced (the other's beside
    it: forced.prio or noprio/). A run with prio is never worse than one without."""
    keep = c2trace.keep_path(a.keep) if a.keep else tempfile.mkdtemp(prefix="c2force_")
    g = os.path.join(keep, "prio-guard")
    os.makedirs(g, exist_ok=True)
    base = strip_options(tool, {"--write-directives", "--json", "--keep", "--derive"}, ap)
    env = dict(os.environ, C2FORCE_PRIO_GUARD="0")
    me = [sys.executable, os.path.abspath(__file__)]
    t0 = time.time()
    jA = os.path.join(g, "prio.json")
    wA = os.path.abspath(a.write_directives) if a.write_directives else os.path.join(g, "prio.c2force")
    for f in (jA,) + (() if a.write_directives else (wA,)):
        if os.path.exists(f):
            os.remove(f)
    sys.stdout.flush()
    rA = subprocess.run(me + base + ["--derive", ",".join(asked), "--keep", keep, "--json", jA,
                                     "--write-directives", wA, "--"] + cl, env=env)
    recA, linesA = _guard_rec(jA, wA)
    pl = [x for x in linesA if x.startswith("prio ")]
    res = dict(rec=recA, file=wA, code=rA.returncode, which="prio")
    guard = dict(prio_lines=pl, twin=None)
    scA = (recA.get("bdiff"), recA.get("rdiff") or 0)
    if pl and recA.get("verdict") == "STUCK" and scA[0]:
        left = None if a.budget is None else a.budget - (time.time() - t0)
        if left is not None and left < 1:
            print("# prio guard: no run without prio (the --budget deadline); the prio run's result stands")
            guard["twin"] = "skipped: budget"
        else:
            kinds = [k for k in asked if k != "prio"]
            kB = os.path.join(keep, "noprio")
            jB, wB = os.path.join(g, "noprio.json"), os.path.join(g, "noprio.c2force")
            for f in (jB, wB):
                if os.path.exists(f):
                    os.remove(f)
            argsB = strip_options(base, {"--budget"}, ap) + (["--budget", "%.1f" % left] if left is not None else [])
            print("# prio guard: the run kept %d prio line(s) and ends at bdiff %d rdiff %d: the same run without "
                  "prio (--derive %s; report in %s)" % (len(pl), scA[0], scA[1], ",".join(kinds),
                                                         os.path.join(g, "noprio.txt")))
            jp = json_path(tool + ["--"])
            if jp:
                # the prio run's record stands in --json while the second run goes on, so a run killed by an outside
                # time limit (M&B's 20 minutes, F35) still leaves its result; twin "running" says it was cut short
                rec = dict(recA, exit=rA.returncode, prio_guard=dict(guard, twin="running", kept="prio"))
                if a.write_directives:
                    rec["file"] = a.write_directives
                write_json(jp, rec)
                print("# prio guard: the prio run's result is in %s until the no-prio run ends" % jp)
            sys.stdout.flush()
            with open(os.path.join(g, "noprio.txt"), "w") as out:
                rB = subprocess.run(me + argsB + ["--derive", ",".join(kinds), "--keep", kB, "--json", jB,
                                                  "--write-directives", wB, "--"] + cl,
                                    env=dict(env, C2FORCE_NO_FOLLOW="1"),     # (the prio run's follow-ups stand)
                                    stdout=out, stderr=subprocess.STDOUT)
            recB, _ = _guard_rec(jB, wB)
            scB = (recB.get("bdiff"), recB.get("rdiff") or 0)
            guard["twin"] = dict(bdiff=scB[0], rdiff=scB[1], verdict=recB.get("verdict"), exit=rB.returncode)
            if scB[0] is not None and rB.returncode in (EXIT["MATCH"], EXIT["STUCK"], EXIT["REVIEW"]) and scB < scA:
                print("# prio guard: without prio the run ends closer (bdiff %d rdiff %d against %d %d): its result "
                      "is the run's; its report:" % (scB[0], scB[1], scA[0], scA[1]))
                sys.stdout.write(open(os.path.join(g, "noprio.txt"), errors="replace").read())
                fa, fb = os.path.join(keep, "forced"), os.path.join(kB, "forced")
                if os.path.isdir(fa) and os.path.isdir(fb):
                    if os.path.isdir(fa + ".prio"):
                        shutil.rmtree(fa + ".prio", ignore_errors=True)
                    os.rename(fa, fa + ".prio")
                    shutil.copytree(fb, fa)
                res = dict(rec=recB, file=wB, code=rB.returncode, which="noprio")
            else:
                print("# prio guard: without prio bdiff %s rdiff %s (exit %d): the prio run's result stands" % (
                    scB[0], scB[1], rB.returncode))
    guard["kept"] = res["which"]
    if a.write_directives and res["which"] == "noprio" and os.path.exists(res["file"]):
        shutil.copy(res["file"], a.write_directives)
        print("# prio guard: the no-prio run's directives written to %s" % a.write_directives)
    JSON.clear()
    JSON.update(res["rec"])
    JSON["prio_guard"] = guard
    if a.write_directives:
        JSON["file"] = a.write_directives
    v = res["rec"].get("verdict")
    if guard["twin"] and v:
        print("# verdict: %s (exit %d)%s (prio guard: the %s run)" % (
            v, res["code"], ": bdiff %d" % res["rec"]["bdiff"] if v == "STUCK" else "",
            "prio" if res["which"] == "prio" else "no-prio"))
    return res["code"]


def main(argv):
    """_main, with the --json record written however the run ends: a verdict, a usage error, a failed compile; stdout
    names the build in every quoted command (HintBuild) while it runs."""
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


LEVER_CUT = {"true": "lex %(b)s stops computing from lex %(a)s's value (another operand)",
             "anti": "a register reuse between lex %(a)s and %(b)s goes away (another allocation, not a source edit as such)",
             "output": "a register reuse between lex %(a)s and %(b)s goes away (another allocation)",
             "control": "lex %(b)s stops being ordered after lex %(a)s by control (a branch or call boundary moves)",
             "volatile": "the volatile order between lex %(a)s and %(b)s goes away (a non-volatile access)",
             "mem": "lex %(a)s and %(b)s stop aliasing (one of them a local / parameter whose address is not taken, or "
                    "both through one base register at disjoint offsets)"}


def lever_meaning(label):
    """One line for a schedwant perturbation (`ns:1-1`, `cut:2>3(anti)`, `unalias:14`, `a + b`): the source change it
    stands for (schedwant's MEANING, shortened)."""
    out = []
    for p in label.split(" + "):
        m = re.fullmatch(r"ns:(\d+)([+-])1", p)
        if m:
            out.append("one %s use of lex %s's result inside the region%s" % (
                "more" if m.group(2) == "+" else "fewer", m.group(1), " (or it feeds a push)" if m.group(2) == "+" else ""))
            continue
        m = re.fullmatch(r"(un)?alias:(\d+)", p)
        if m:
            out.append("lex %s stops aliasing the region's other memory accesses (read a local or parameter whose address "
                       "is not taken, or a typed access instead of a cast one)" % m.group(2) if m.group(1) else
                       "lex %s becomes a store the scheduler cannot separate from the object's other stores" % m.group(2))
            continue
        m = re.fullmatch(r"cut:(\d+)>(\d+)\(([\w+-]+)\)", p)
        if m:
            t = m.group(3)
            k = "mem" if t.startswith("mem") else t.split("+")[0]
            out.append(LEVER_CUT.get(k, "the %s edge lex %%(a)s > %%(b)s goes away" % t) % dict(a=m.group(1), b=m.group(2)))
            continue
        m = re.fullmatch(r"lat0:(\d+)>(\d+)", p)
        if m:
            out.append("the reload lex %s of lex %s's store gets latency 0 (the stored variable also referenced through "
                       "its address)" % (m.group(2), m.group(1)))
            continue
        out.append(p)
    return "; and ".join(out)


def parse_levers(text):
    """{region: [WANTED label]} from schedwant's report (`-- region K ...` headers, `WANTED a + b` lines)."""
    out, reg = {}, None
    for ln in text.splitlines():
        m = re.match(r"-- region (\d+) ", ln)
        if m:
            reg = int(m.group(1))
            continue
        m = re.match(r"\s+WANTED (\S.*?)\s*$", ln)
        if m and reg is not None:
            out.setdefault(reg, []).append(m.group(1))
    return out


def source_levers(src, cl, func, asm_vs, asm_func=None, timeout=None, keep=None):
    """schedwant on the STOCK compile (no directive file, no inline / flow lines: its levers are edits to the stock
    source) against the original: {region: [WANTED label]}, or a string saying why there is none (a failure, the
    deadline). Same source, flags and c2 build as the derive (--c2 passed explicitly)."""
    cmd = [sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "schedwant.py"),
           "--c2", c2trace.c2build.cli_name(), src, "--func", func, "--asm-vs", asm_vs]
    if asm_func:
        cmd += ["--asm-func", asm_func]
    if keep:
        cmd += ["--keep", keep]
    env = {k: v for k, v in os.environ.items() if k not in ("C2FORCE", "C2FORCE_MORE")}
    try:
        r = subprocess.run(cmd + ["--"] + list(cl), capture_output=True, text=True, env=env, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "schedwant did not finish in %d s" % timeout
    if r.returncode:
        return "schedwant failed (exit %d): %s" % (r.returncode, (r.stderr or r.stdout).strip().splitlines()[-1:])
    return parse_levers(r.stdout)


def report_levers(levers, cap=4, regions=8):
    """The verdict block's lines for source_levers' result."""
    if isinstance(levers, str):
        print("# source levers for the issue order: not read (%s)" % levers)
        return
    if not levers:
        print("# source levers for the issue order: schedwant finds no single perturbation (or pair) of the stock "
              "compile's DAG that gives the original's order in any region (an operand sort or the statement order "
              "itself: `schedwant.py SRC --func F --asm-vs ORIG`)")
        return
    print("# source levers for the issue order (schedwant on the STOCK compile; region and lex numbers are the stock "
          "compile's, not those of the forced compile's order lines): each WANTED change, made in the source, gives the "
          "original's order there with stock cl")
    for r in sorted(levers)[:regions]:
        for lab in levers[r][:cap]:
            print("#   region %d: %-28s %s" % (r, lab, lever_meaning(lab)))
        if len(levers[r]) > cap:
            print("#   region %d: (%d more: `schedwant.py SRC --func F --asm-vs ORIG`)" % (r, len(levers[r]) - cap))
    if len(levers) > regions:
        print("#   (%d more region(s) with levers)" % (len(levers) - regions))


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


REGION_MIN = 500        # --score auto: regions from this many instructions of the original (tools/c2fregions.py)


def cheap_unit(a, src, cl, keep, inl_on, t_base, base_rows):
    """--cheap: choose a verified cheap unit for the derive's trial compiles (tools/c2fcheap.py) and route every
    compile of `src` through it. The base compile (full, just made) is what a unit must reproduce."""
    JSON["cheap"] = dict(mode=a.cheap, unit="full")
    c2fcheap_off()
    if a.cheap == "full" or a.run or not (a.asm_vs and (a.derive or not (a.directives or a.force))):
        return                  # (a replay of a file is one compile: nothing to save)
    if a.cheap not in ("auto", "pch", "trim", "pch+trim"):
        sys.exit("c2force: --cheap %s: auto, full, pch, trim or pch+trim" % a.cheap)
    import c2fcheap, fecache
    if a.cheap == "auto" and fecache.usable(cl):        # every trial after the first is c2 alone already; building and
        print("# unit: full (the front end runs once for all compiles, tools/fecache.py; --cheap pch+trim, pch or trim "
              "tries a cheaper unit)")                  # checking cheap units took a minute on a 200-header unit
        return
    fname = a.func
    base_asm = os.path.join(keep, "base", os.path.splitext(os.path.basename(src))[0] + ".asm")

    def compile_fn(path, extra, d):
        r = compile_one(path, cl + list(extra), d, a.func, [] if inl_on else None, ["inlinelog *"] if inl_on else ())
        return r[0], r[1]

    def rows_fn(log):
        f = pick_func(rows_of(log, a.func), a.func)
        return [r["name"] for r in (f or {}).get("rows", [])]
    progress("cheap unit (--cheap %s)" % a.cheap)
    chosen, rep = c2fcheap.choose(a.cheap, src, fname, cl, os.path.join(keep, "cheap"), base_asm, base_rows, compile_fn,
                                  rows_fn, full_secs=t_base, jobs=JOBS[0])
    for x in rep:
        print("# " + x)
    JSON["cheap"] = dict(mode=a.cheap, unit=chosen.unit.kind if chosen else "full", trials=rep,
                         delta=list(chosen.delta) if chosen else [0, 0],
                         secs=round(chosen.secs, 1) if chosen and chosen.secs else None,
                         full_secs=round(t_base, 1) if t_base else None)
    if chosen is not None:
        if t_base and chosen.secs and a.cheap == "auto" and chosen.secs >= 0.8 * t_base:
            print("# unit: full (the cheapest, %s at %.1f s a compile, is not clearly faster than the full unit's "
                  "%.1f s)" % (chosen.unit.kind, chosen.secs, t_base))
            JSON["cheap"]["unit"] = "full"
            return
        c2fcheap.install()
        c2fcheap.ACTIVE[0] = chosen


def score_mode(a, asm0, fname, deriving):
    """--score: whole (tsweep's bdiff / rdiff of the function) or regions (c2fregions: the original's basic blocks
    scored one by one, structural ones frozen). auto: regions for an original of REGION_MIN or more instructions
    when the base compile has both shape-equal and structural regions; whole otherwise (small functions, where the
    whole figure works)."""
    SCORER[0] = None
    JSON["score"] = dict(mode="whole", asked=a.score)
    if not (a.asm_vs and deriving) or a.score == "whole":
        return
    orig = tsweep.orig_instrs(a.asm_vs)
    if a.score == "auto" and len(orig) < REGION_MIN:
        print("# score: whole function (%d instructions in the original; --score regions scores its basic blocks one "
              "by one)" % len(orig))
        return
    import c2fregions
    R = c2fregions.Regions(tsweep.listing_instrs(asm0, fname), orig)
    nstruct = R.kind.count("structural")
    if a.score == "auto" and (not nstruct or nstruct == len(R.kind)):
        print("# score: whole function (%d of %d regions structural: nothing to separate)" % (nstruct, len(R.kind)))
        return
    SCORER[0] = R
    JSON["score"] = dict(mode="regions", asked=a.score, regions=len(R.kind), structural=nstruct,
                         base_score=list(R.score(tsweep.listing_instrs(asm0, fname))))
    print("# score: regions: the original's %d basic blocks, %d structural at the unforced compile (their score frozen), "
          "%d scored one by one; a search compares the region score (a block worse than unforced counts double)" % (
              len(R.kind), nstruct, len(R.kind) - nstruct))


def region_report(a, L0, L1, orig):
    """The per-region summary (tools/c2fregions.py): N of M regions shape-equal, K of those exact when forced, the
    structural regions with the original's address ranges. Printed for a function of REGION_MIN or more instructions
    (or whenever --score regions is on); -> the summary dict or None."""
    R = SCORER[0]
    if R is None:
        if a.score == "whole" or len(orig) < REGION_MIN:
            return None
        import c2fregions
        R = c2fregions.Regions(L0, orig)
    lines, sm = R.lines(L1)
    for x in lines:
        print(x)
    JSON["regions"] = dict(sm, scored_by_searches=bool(SCORER[0]))
    return sm


def written_in_full_names(path):
    """A run in a cheap unit worked in its `$T` numbers: the file it leaves is in the full unit's (c2fcheap.to_full)."""
    m = sys.modules.get("c2fcheap")
    if not (m and m.ACTIVE[0] is not None and any(m.ACTIVE[0].delta)):
        return
    with open(path) as f:
        text = f.read()
    new = m.to_full(text)
    if new != text:
        with open(path, "w") as f:
            f.write(new)
        print("# %s: the `$T` temporaries and scope numbers renumbered to the full unit's (the run's lines above carry "
              "the cheap unit's: $T %+d, scopes %+d)" % ((path,) + tuple(m.ACTIVE[0].delta)))


def c2fcheap_off():
    try:
        import c2fcheap
        c2fcheap.ACTIVE[0] = None
    except ImportError:
        pass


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
                    "others, else whole)" % REGION_MIN)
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
    ap.add_argument("--rounds", type=int, default=None, help="with --asm-vs: derive up to N rounds (1 to %d; default "
                    "1), each on the previous round's file with the same kinds and --revise; stop at bdiff 0, when "
                    "bdiff does not fall or the directive set repeats; the best round's file is written" % ROUNDS_MAX)
    ap.add_argument("--pairs", type=int, default=6, metavar="N", help="with --asm-vs: after each derive search (and "
                    "drop_worse's leave-out checks), try the top N moves it did not keep in pairs on top of what it "
                    "kept (default 6: at most 15 pairs, %d compiles a search), and a reg line refused `interferes` "
                    "with the move of the value holding its register; 0 = off" % PAIR_CAP)
    ap.add_argument("--revise", action="store_true", help="with --directives / --force and --derive (a later round): "
                    "the given lines are judged with the derived ones (left out when the code is closer without "
                    "them), and a given order chain whose region still differs is derived again without it and "
                    "replaced")
    tool, cl = c2trace.split_cl(argv)
    a = ap.parse_args(tool)
    if a.ltcg or a.ltcg_conv:
        if not all(os.path.exists(os.path.join(os.path.dirname(os.path.abspath(__file__)), f))
                   for f in ("c2fltcg.py", "ltcg.py")):
            sys.exit("c2force: --ltcg needs tools/c2fltcg.py and tools/ltcg.py (not in this release)")
        os.environ["C2TRACE_LTCG"] = "1"
        a.cheap = "full"
        if a.ltcg_conv:
            os.environ["C2TRACE_LTCG_CONV"] = os.path.abspath(a.ltcg_conv)
    SEARCH[0] = False
    import c2ffollow
    c2ffollow.reset()
    asked = derive_kinds(a.derive)                 # checked before any compile: a typo stops here
    if a.derive and not a.asm_vs:
        sys.exit("c2force: --derive needs --asm-vs (the original's listing to derive from)")
    JOBS[0] = max(1, a.jobs)
    set_pairs(a.pairs)
    T0[0] = time.time()
    DEADLINE[0] = T0[0] + a.budget if a.budget is not None else None
    del SKIPPED[:]
    if a.minimize and not (a.asm_vs and a.write_directives):
        sys.exit("c2force: --minimize needs --asm-vs (what to match) and --write-directives (where to write the rest)")
    if a.rounds is not None and not 1 <= a.rounds <= ROUNDS_MAX:
        sys.exit("c2force: --rounds %d: 1 to %d" % (a.rounds, ROUNDS_MAX))
    if a.revise and not ((a.directives or a.force) and a.derive):
        sys.exit("c2force: --revise needs --directives (or --force) and --derive: it judges the given lines with "
                 "the derived ones")
    if prio_guarded(a, asked):
        if (a.rounds or 1) > 1 and (a.directives or a.force) and not a.derive:
            sys.exit("c2force: --rounds with --directives / --force needs --derive (the kinds each round derives)")
        return run_prio_guard(a, tool, cl, ap, asked)
    if (a.rounds or 1) > 1:
        if not a.asm_vs:
            sys.exit("c2force: --rounds needs --asm-vs (each round derives from the original)")
        if (a.directives or a.force) and not a.derive:
            sys.exit("c2force: --rounds with --directives / --force needs --derive (the kinds each round derives)")
        return run_rounds(a, tool, cl, ap)
    if not c2trace.force_point("reg"):
        sys.exit("c2force: c2 %s has no register decision point in its build table (\"force\")" % c2trace.c2build.name())
    keep = c2trace.keep_path(a.keep) if a.keep else tempfile.mkdtemp(prefix="c2force_")
    set_slim(a.slim, keep)
    src = os.path.abspath(a.src)
    if re.fullmatch(r"@?0x[0-9a-fA-F]+", a.func):
        # --func 0xVA: the function the source marks with that address (`// @ 0xVA` before its definition)
        q = marker_func(src, int(a.func.lstrip("@"), 16))
        if not q:
            sys.exit("c2force: --func %s: no `// @ %s` marker (or a comment naming the function after the address) in "
                     "%s: give the function's name" % (a.func, a.func.lstrip("@"), src))
        print("# --func %s: %s (the source's marker)" % (a.func, q))
        a.func = q
        c2trace.ARGV_FUNC = q                       # the trace's function filter (read from sys.argv at import)

    # inline decisions ("Inline"): given lines, or the inline derive (first, before every other kind). The base
    # compile is then stock c2 with every site logged (`inlinelog *`), and a second base compile has the inline lines
    given_more = read_more(a.directives) if a.directives else {}
    inl_given = bool([x for x in a.force if x.startswith(("inline:", "inlinelog:"))] or given_more.get("inline") or
                     given_more.get("inlinelog"))
    inl_derive = bool("inline" in asked and a.asm_vs and (not (a.force or a.directives) or a.derive) and
                      c2trace.force_point("inline") and not (a.target and "inline" not in TARGETS[a.target]["kinds"]))
    if inl_given and not c2trace.force_point("inline"):
        sys.exit("c2force: c2 %s has no inline decision points in its build table (\"force\": \"inline\"; x86 13.10, "
                 "14.00, 15.00)" % c2trace.c2build.name())
    inl_on = inl_given or inl_derive
    INLINE_MORE[:], DEST_MORE[:] = [], []
    os.environ.pop("C2FORCE_MORE", None)
    progress("base compile (unforced, regs hooks%s)" % (", every inline site logged" if inl_on else ""))
    t_base, c_base = time.time(), c2trace.STATS["compiles"]
    log0, asm0, obj0 = compile_one(src, cl, os.path.join(keep, "base"), a.func, [] if inl_on else None,
                                   ["inlinelog *"] if inl_on else (), full=True)
    t_base = (time.time() - t_base) if c2trace.STATS["compiles"] > c_base else None   # (None: a cache hit)
    fn0 = pick_func(rows_of(log0, a.func), a.func, asm0, a.asm_vs)
    if fn0 is None:
        sys.exit("c2force: no function matching %r was register-allocated" % a.func)
    cheap_unit(a, src, cl, keep, inl_on, t_base, [r["name"] for r in fn0.get("rows", [])])
    a.force = [cheap_names(x) for x in a.force]            # (names in the cheap unit's `$T` numbers, when one is in use)
    SEARCH[0] = True                                # from here to the final forced compile: trials (trial_crash)
    del CRASHES[:]
    fname = fn0["name"]
    if len(fname) == 79 and (full_name(asm0, fname) or (len(a.func) > 79 and a.func.startswith(fname))):
        # a c2trace.dll before FNMAX logged names cut to 79 characters (its `$` strings), but the DLL compares a
        # directive's FUNC with c2's whole name: a cut name in the directives is never reached (M&B, long C++ names).
        # The full decorated --func restores it, and so does our listing's PROC line that starts with the cut name.
        # A log of today's DLL has the whole name (up to FUNC_MAX characters).
        if len(a.func) > len(fname) and a.func.startswith(fname):
            fname = a.func
        else:
            fname = full_name(asm0, fname)
    if len(fname) > FUNC_MAX:
        sys.exit("c2force: %s...: a decorated name of %d characters; c2trace.dll compares at most %d (FNMAX)" % (
            fname[:120], len(fname), FUNC_MAX))
    if fname != a.func and fname != "_" + a.func:
        a.func = fname                              # every later compile and directive names this one function
    FPK.clear()
    FPK.update(fp_ordinals(fn0))
    FPK["_fn"] = fn0
    SPK.clear()
    SPK.update(spill_ordinals(fn0))
    set_prio_base(fn0)
    asm_func = a.asm_func or fname

    explicit = bool(a.force or a.directives)
    # a second round (--derive with directives): each kind is derived on a compile that has the given ones forced
    derive = set(asked) if a.asm_vs and (not explicit or a.derive) else set()
    if a.target and derive - set(TARGETS[a.target]["kinds"]):
        print("# --target %s: not derived: %s (its replay reads %s)" % (
            a.target, ", ".join(k for k in asked if k in derive and k not in TARGETS[a.target]["kinds"]),
            ", ".join(TARGETS[a.target]["kinds"])))
        derive &= set(TARGETS[a.target]["kinds"])
    notes = []                                     # (line, [why]): the file's `# dropped:` blocks (note_lines)
    AVOID.clear()
    del AVOIDED[:]
    if a.directives:
        # what the given file left out (a previous round): carried into the file this run writes, and not derived
        # again; a line the file also gives as a directive is in use, not avoided
        live = set(file_lines(a.directives))
        for x, why in dropped_lines(a.directives):
            if x not in live and x not in AVOID:
                AVOID[x] = why[0]
                notes.append((x, why))
    lacks = kinds_lacking(sorted(derive))
    derive -= set(lacks)
    ran = []                                       # the kinds whose derive started (gate), in order
    deriving = bool(derive or lacks)
    if deriving:
        print("# derive: %s%s" % (", ".join(k for k in asked if k in derive) or "no kind",
                                  "".join("; not run: %s (%s)" % (k, w) for k, w in sorted(lacks.items()))))
    JSON.update(func=fname, src=src, c2=c2trace.c2build.name(), asm_vs=a.asm_vs, kinds_asked=asked if deriving else [],
                kinds_not_run=lacks, target=a.target)
    # inline decisions first (docs/c2/c2force.md "Inline"): the given lines and the derived ones go to every later
    # compile (C2FORCE_MORE); the base is compiled again with them, and every other kind is named on that compile
    idirs, stock, inl_changed = [], None, False

    def rebase(what):
        """The base compile again, with the inline / dest lines so far forced: what the other kinds are named on."""
        progress("base compile (the %s lines forced)" % what)
        lg, asm_, obj_ = compile_one(src, cl, os.path.join(keep, "base-" + what), a.func)
        fn = pick_func(rows_of(lg, a.func), a.func, asm_, a.asm_vs)
        if fn is None:
            sys.exit("c2force: no function matching %r was register-allocated with the %s lines forced" % (a.func, what))
        FPK.clear()
        FPK.update(fp_ordinals(fn))
        FPK["_fn"] = fn
        SPK.clear()
        SPK.update(spill_ordinals(fn))
        set_prio_base(fn)
        return lg, asm_, obj_, fn
    if inl_on:
        idirs = [parse_inline(x, fname) for x in a.force if x.startswith(("inline:", "inlinelog:"))]
        idirs += ["inline %s" % " ".join(f) for f in given_more.get("inline", [])]
        idirs += ["inlinelog %s" % f[0] for f in given_more.get("inlinelog", [])]
        stock = (log0, asm0, obj0)
        if [x for x in idirs if x.startswith("inlinelog")] or "inline" in derive:
            print_sites(inline_sites(log0, fname), "# the sites c2's inliner weighed in %s (stock c2)" % fname)
        if "inline" in derive:
            ran.append("inline")
            progress("derive inline")
            lg, asm_ = log0, asm0
            if [x for x in idirs if x.startswith("inline ")]:     # the given lines first (a later round)
                lg, asm_, _ = compile_one(src, cl, os.path.join(keep, "inline-given"), a.func, [],
                                          idirs + ["inlinelog %s" % fname])
            new, _last = derive_inline(src, cl, os.path.join(keep, "inline"), a.func, fname, a.asm_vs, lg, asm_, idirs)
            for x in new:
                print("#   inline %s" % x.split(None, 1)[1])
            idirs += new
            inl_changed = bool(new)
        derive.discard("inline")
        INLINE_MORE[:] = [x for x in idirs if x.startswith("inline ")]
        set_flow([], keep)
        if INLINE_MORE:
            log0, asm0, obj0, fn0 = rebase("inline")
            print("# the inline lines (%d) reach every compile of this run; the other kinds are read on that compile "
                  "(listing against stock c2: bdiff %d, %d -> %d instructions)" % (
                      len(INLINE_MORE), tsweep.bdiff(tsweep.listing_instrs(asm0, fname),
                                                     tsweep.listing_instrs(stock[1], fname)),
                      len(tsweep.listing_instrs(stock[1], fname)), len(tsweep.listing_instrs(asm0, fname))))
        elif not a.asm_vs and not derive and not [x for x in a.force if not x.startswith(("inline:", "inlinelog:"))] \
                and not (a.directives and [x for x in file_lines(a.directives) if not is_inline(x)]):
            progress("done")                        # only inlinelog: the sites are the answer
            return 0
    JSON["inline_lines"] = list(INLINE_MORE)
    if a.asm_vs:
        # eligibility (audit C2): the original's counts beside ours, before any derive; a shape no choice changes
        # stops a derive here (exit 4) unless --force-eligible, or flow is derived (block merges and copies)
        elig = eligibility(tsweep.listing_instrs(asm0, fname), tsweep.orig_instrs(a.asm_vs))
        print(eligibility_line(elig, os.path.basename(a.asm_vs)))
        JSON["eligibility"] = elig
        why = ("the calls or conditional branches differ (calls: the original %d, ours %d; conditional branches: the "
               "original %d, ours %d): no register, slot, scratch or order choice adds or removes one" % (
                   elig["calls"][1], elig["calls"][0], elig["jcc"][1], elig["jcc"][0])) \
            if not elig["shape_same"] else None
        elig["eligible"] = not why
        if why and derive and "flow" not in derive and not a.force_eligible and INLINE_MORE:
            # the inline lines are a result of their own: forced and reported (and written), the other kinds not derived
            print("# NOT ELIGIBLE for the other kinds, with the inline lines forced: %s. They are not derived; the "
                  "inline lines are forced and reported below (--force-eligible derives the rest anyway)" % why)
            JSON["why"] = why
            derive.clear()
        if why and derive and "flow" not in derive and not a.force_eligible:
            print("# NOT ELIGIBLE: %s. Change the source's structure first (`icount.py SRC --func F --asm-vs ORIG` "
                  "names the instructions on one side, `c2trace.py il --diff` the pass); a block merged or copied "
                  "after allocation: `--derive ...,flow`. --force-eligible derives anyway." % why)
            JSON.update(verdict="NOT_ELIGIBLE", why=why)
            progress("done")
            return EXIT["NOT_ELIGIBLE"]
        if why:
            print("# WARNING: not eligible (%s); deriving anyway (%s)" % (
                why, "--force-eligible" if a.force_eligible else "flow can merge or copy blocks"))
        elif not elig["count_same"] and derive:
            print("# WARNING: the instruction counts differ (the original %d, ours %d): deriving anyway, since a "
                  "forced register can add or drop a save or a copy; still stuck on the count, it is a source or "
                  "pre-allocation difference (`icount.py`, `realize.py`)" % (elig["n_orig"], elig["n_ours"]))
    score_mode(a, asm0, fname, deriving)
    wants = [parse_force(x) for x in a.force if not x.startswith(("slot:", "order:", "hold:", "scratch:", "corder:", "cwidth:",
                                                                  "swap:", "fpreg:", "spill:", "unspill:", "pad:", "sswap:", "prio:", "riscify:",
                                                                  "csplit:", "cjoin:", "flowlog:", "inline:", "inlinelog:",
                                                                  "dest:", "frame:") +
                                                                 tuple(k + ":" for k in FLOW_KINDS))]
    # cross-block placement (docs/c2/c2force.md "Flow"): whole lines, applied to every compile of the run (C2FORCE_MORE)
    ldirs = [parse_flow(x, fname) for x in a.force if x.split(":")[0] in FLOW_KINDS]
    ldirs += ["flowlog %s" % fname for x in a.force if x.startswith("flowlog:")]
    ldirs += [parse_frame(x, fname) for x in a.force if x.startswith("frame:")]   # frame alignment: as a flow line
    kdirs = [(fname,) + parse_colour(x) for x in a.force if x.startswith(("corder:", "cwidth:", "csplit:", "cjoin:"))]
    dirs = [(fname, v, r) for v, r in wants]
    sdirs = [(fname,) + parse_slot(x) for x in a.force if x.startswith("slot:")]      # T32 M2
    more = read_more(a.directives) if a.directives else {}
    odirs = [(fname,) + parse_order(x) for x in a.force if x.startswith(("order:", "hold:"))]   # T32 M4
    cdirs = [(fname,) + parse_scratch(x) for x in a.force if x.startswith("scratch:")]   # scratch picks
    xdirs = [(fname, parse_swap(x)) for x in a.force if x.startswith("swap:")]           # operand swaps (T35 M3a)
    xdirs += [(fname,) + parse_fpreg(x) for x in a.force if x.startswith("fpreg:")]      # x87 stack / memory (M3b)
    xdirs += [(fname, parse_spill(x), "spill") for x in a.force if x.startswith("spill:")]   # keep a value in memory
    xdirs += [(fname, parse_spill(x, "unspill"), "unspill") for x in a.force if x.startswith("unspill:")]   # register
    xdirs += [(fname,) + parse_prio(x) for x in a.force if x.startswith("prio:")]       # Color's pop order
    xdirs += [(fname,) + parse_riscify(x) for x in a.force if x.startswith("riscify:")]  # 13.10 GetReg
    xdirs += [(fname,) + parse_dest(x) for x in a.force if x.startswith("dest:")]        # two-address destination (M3c)
    pdirs = [(fname,) + parse_pad(x) + (None,) for x in a.force if x.startswith("pad:")]    # test only: a hole
    wdirs = [(fname,) + tuple(x[6:].split(",")) for x in a.force if x.startswith("sswap:")]  # two elements trade slots
    if any(len(w) != 3 for w in wdirs):
        sys.exit("c2force: --force sswap:A,B: two element names")
    if a.directives:
        dirs += read_directives(a.directives)
        if any(o.startswith("p") for _, _, o in more.get("slot", [])):
            sys.exit("c2force: %s: `slot FUNC VAR pI` (a parameter home) is the x64 form (--c2 17.00)" % a.directives)
        sdirs += [(f, v, int(o, 0)) for f, v, o in more.get("slot", [])]
        xdirs += [(f[0], int(f[1])) for f in more.get("swap", [])]
        xdirs += [(f[0], f[1], f[2]) for f in more.get("fpreg", [])]
        xdirs += [(f[0], f[1], "spill") for f in more.get("spill", [])]
        xdirs += [(f[0], f[1], "unspill") for f in more.get("unspill", [])]
        xdirs += [(f[0], f[1], "prio", f[2]) for f in more.get("prio", [])]
        xdirs += [(f[0], int(f[1]), "riscify", f[2]) for f in more.get("riscify", [])]
        pdirs += [(f[0], int(f[1], 0), int(f[2]), None) for f in more.get("pad", [])]
        wdirs += [tuple(f) for f in more.get("sswap", [])]
        xdirs += [(f[0], int(f[1]), "dest", f[2]) for f in more.get("dest", [])]
        ldirs += ["%s %s" % (k, " ".join(f)) for k in FLOW_KINDS + ("flowlog", "frame") for f in more.get(k, [])]
        kdirs += [(f[0], "corder", " < ".join(re.split(r" *< *", " ".join(f[1:])))) for f in more.get("corder", [])]
        kdirs += [(f[0], "cwidth", "%s %s" % (f[1], f[2])) for f in more.get("cwidth", [])]
        kdirs += [(f[0], "csplit", f[1]) for f in more.get("csplit", [])]
        kdirs += [(f[0], "cjoin", "%s %s" % (f[1], f[2])) for f in more.get("cjoin", [])]
        for f in more.get("order", []):
            m = re.fullmatch(r"(\S+) (\d+) (\d+(?: *< *\d+)+)", " ".join(f))
            if not m:
                sys.exit("c2force: %s: %r: want `order FUNC R L1 < L2 [< ..]`" % (a.directives, " ".join(["order"] + f)))
            odirs.append((m.group(1), int(m.group(2)), [int(x) for x in re.split(r" *< *", m.group(3))]))
        for f in more.get("hold", []):
            m = re.fullmatch(r"(\S+) (\d+) (\d+(?: *< *\d+)+)", " ".join(f))
            if not m:
                sys.exit("c2force: %s: %r: want `hold FUNC R L1 < L2 [< ..]`" % (a.directives, " ".join(["hold"] + f)))
            odirs.append((m.group(1), int(m.group(2)), Hold(int(x) for x in re.split(r" *< *", m.group(3)))))
        for f in more.get("scratch", []):
            if len(f) not in (3, 4) or (len(f) == 4 and f[3] != "keep") or not re.fullmatch(r"t\d+(#\d+)?", f[1]):
                sys.exit("c2force: %s: %r: want `scratch FUNC tN[#k] REG [keep]`" % (a.directives, " ".join(["scratch"] + f)))
            cdirs.append((f[0], f[1], " ".join(f[2:])))
    if inl_changed and (dirs or sdirs or odirs or cdirs or kdirs or xdirs or wdirs or pdirs or ldirs):
        # the given lines were named on a compile without the new inline lines: their names (temps, webs, lex
        # numbers, sites) belong to other IL. Dropped, and their kinds derived again on the compile with them
        print("# the inline derive changed the inline lines (now %d): the %d given line(s) of other kinds were named on "
              "the compile without them; dropped, and derived again (%s)" % (
                  len(INLINE_MORE),
                  len(dirs) + len(sdirs) + len(odirs) + len(cdirs) + len(kdirs) + len(xdirs) + len(wdirs) + len(pdirs) +
                  len(ldirs), ", ".join(k for k in asked if k != "inline" and k not in lacks) or "no kind"))
        dirs, sdirs, odirs, cdirs, kdirs, xdirs, wdirs, pdirs, ldirs = [], [], [], [], [], [], [], [], []
        derive |= {k for k in asked if k != "inline" and k not in lacks and
                   (not a.target or k in TARGETS[a.target]["kinds"])}
    # the two-address destinations ("The two-address destination"): given or derived, they go to every later compile
    # like the inline lines, and the base is compiled again with them
    asm_inl = asm0                                  # the compile with only the inline lines forced (the review's base)
    if any(is_dest(d) for d in xdirs) and not c2trace.force_point("dest"):
        sys.exit("c2force: c2 %s has no two-address destination point in its build table (\"force\": \"dest\": cl "
                 "13.10.3052 only)" % c2trace.c2build.name())
    DEST_MORE[:] = swap_lines([d for d in xdirs if is_dest(d)])
    xdirs = [d for d in xdirs if not is_dest(d)]
    set_flow(ldirs, keep)
    dprio, dest_done = [], False
    if "dest" in derive:
        derive.discard("dest")
        if dirs or sdirs or odirs or cdirs or kdirs or xdirs or wdirs or pdirs or ldirs:
            print("# dest: not derived: the given lines are named on the compile without another dest line")
        elif out_of_time():
            skip_for_budget("the dest derive")
        else:
            ran.append("dest")
            progress("derive dest")
            dn, dprio, done = derive_dest(src, cl, os.path.join(keep, "dest"), a.func, fname, a.asm_vs, list(DEST_MORE), fn0,
                                    prio="prio" in derive)
            if [x for x in dn if avoided(x)]:        # the given file left one out: the others were tried on top of it
                dn, dprio = [], []
            for x in dn + swap_lines(dprio if dn else []):
                print("#   %s" % x)
            DEST_MORE.extend(dn)
            xdirs += dprio if dn else []
            dest_done = bool(dn) and done
            set_flow(ldirs, keep)
    if DEST_MORE:
        stock = stock or (log0, asm0, obj0)
        log0, asm0, obj0, fn0 = rebase("dest")
        if derive and dest_done:
            print("# dest: the forced code is the original's: no other kind is derived")
            derive.clear()
        # a given line may name a pick by its IL name (`c2trace.py scratch` prints that first): mapped to the final
        # code's temp, which the DLL matches. One scratch trace, with the other given lines forced
        cdirs = scratch_resolve(cdirs, scratch_picks(
            src, cl, os.path.join(keep, "scratch-names"), fname, None,
            ["reg %s %s %s" % d for d in dirs] + ["slot %s %s %d" % d for d in sdirs] + order_lines(odirs) +
            colour_lines(kdirs) + swap_lines(xdirs)))
    der = {"reg": [], "slot": [], "colour": [], "scratch": [], "order": [], "swap": list(dprio)}   # derived this run (drop_worse)
    fixes = {}                                     # derived order chain -> the chain closed over our DAG (drop_worse)

    def gate(*kinds):
        """Start the derive of these kinds (a progress line), or, past the --budget deadline, leave them out."""
        on = [k for k in kinds if k in derive]
        if not on:
            return
        if out_of_time():
            for k in on:
                derive.discard(k)
            skip_for_budget("the %s derive" % "/".join(on))
            return
        ran.extend(k for k in on if k not in ran)
        progress("derive %s" % "/".join(on))
    # the derive's first traces are unforced and independent: the swap derive's trace (fname's sorts and IL),
    # regmap's, and the slots' when no line forces them yet. With --jobs > 1 they run at
    # once; each later call is then a ccache hit (or, for the swap trace, the bundle itself). Joined before any compile
    # that sets C2FORCE in the environment.
    pre = {}
    if JOBS[0] > 1 and derive and not out_of_time():
        import concurrent.futures as cf
        import ccache
        ex = cf.ThreadPoolExecutor(max_workers=JOBS[0])
        if "swap" in derive:
            import opsites
            pre["swap"] = ex.submit(opsites.trace_bundle, src, cl, keep=os.path.join(keep, "swap"), func=fname)
        if ccache.mode() == "1":
            if derive & {"reg", "unspill", "spill"}:
                import c2scratch
                pre["regmap"] = ex.submit(c2trace.run_trace, src, c2scratch.HOOKS + c2scratch._color_hooks() +
                                          [h for _, h in c2scratch.origin_hooks()], cl,
                                          keep=os.path.join(keep, "regmap-pre"), quiet=True, force=False)
            if derive & {"slot", "colour"} and not xdirs and "swap" in pre:
                # (c2slots.trace reads C2FORCE from the environment: nothing sets it until the join below)
                pre["slots"] = ex.submit(slots_snap, src, fname, cl, os.path.join(keep, "slots-pre"))
        ex.shutdown(wait=False)
        if pre:
            progress("started %s at once (--jobs %d)" % (", ".join(sorted(pre)), JOBS[0]))

    def join_pre():
        for k in list(pre):
            try:
                pre.pop(k).result()
            except (Exception, SystemExit):      # the later call compiles it again and reports the failure
                pass
    gate("swap")
    if "swap" in derive:                           # upstream of everything else: derived first, then forced below
        _swap_opnames()
        bundle = None
        if "swap" in pre:
            try:
                bundle = pre.pop("swap").result()
            except (Exception, SystemExit):
                bundle = None
        dw, wc = derive_swaps(src, cl, os.path.join(keep, "swap"), fname, a.asm_vs, bundle=bundle)
    join_pre()
    if "swap" in derive:
        have = {d[1] for d in xdirs if len(d) == 2}
        print("# swap directives derived from %s (opsites: the original's operand order per commutative sort; %s)" % (
            a.asm_vs, ", ".join("%d %s" % (n, k) for k, n in sorted(wc.items())) or "no sorts"))
        for f, k, note in dw:
            if k in have or avoided(swap_lines([(f, k)])[0]):
                continue
            xdirs.append((f, k))
            der["swap"].append(xdirs[-1])
            print("#   swap %s %d   (%s)" % (f, k, note))
    s0 = res0 = None
    gate("slot", "colour")
    if sdirs or kdirs or wdirs or derive & {"slot", "colour"}:   # the unforced packing: names, not-reached reasons, derivation
        s0, res0, sasm = slots_snap(src, fname, cl, os.path.join(keep, "slots"), swap_lines(xdirs))
    for f, x, y in wdirs:                          # sswap A B: the two slot lines, A at B's offset and B at A's
        sw = s0
        if kdirs:                                  # on the layout the colour lines give
            sw, _, _ = slots_snap(src, fname, cl, os.path.join(keep, "slots-sswap"), colour_lines(kdirs) + swap_lines(xdirs))
        pair = expand_sswap(sw, f, x, y)
        print("# sswap %s %s: %s" % (x, y, ", ".join("slot %s %d" % d[1:] for d in pair)))
        sdirs += pair
    if derive & {"slot", "colour"} and s0 is not None:
        dslots, oi = derive_slots(s0, res0, sasm, a.asm_vs)
        fo, fr_ = oi.get("frames", (None, None))
        print("# slots against %s: frame %s (ours %s), %d of our elements seen in its code, %d at our offset%s" % (
            a.asm_vs, fr_, fo, oi.get("seen", 0), oi.get("agree", 0),
            ": the frame is the original's, no slot directive derived" if not dslots and oi.get("seen") else ""))
        if "colour" in derive:
            have = {(k, r.split()[0]) for _, k, r in kdirs}
            dk = [d for d in derive_colours(s0, oi["om"], fname) if (d[1], d[2].split()[0]) not in have and
                  not any(k == d[1] == "corder" for _, k, _r in kdirs)]
            if dk:
                print("# colour directives derived from %s (the original's base per local colour, from its members)" %
                      a.asm_vs)
            for d in [d for d in dk if d[1] == "skip"]:
                print("#   skip %s" % d[2])
            dk = [d for d in dk if d[1] != "skip"]
            for f, k, rest, note in dk:
                if avoided(colour_lines([(f, k, rest)])[0]):
                    continue
                kdirs.append((f, k, rest))
                der["colour"].append(kdirs[-1])
                print("#   %s %s %s   (%s)" % (k, f, rest, note))
            mc = [x for x in derive_members(s0, oi["om"], fname) if (x[0], x[1]) not in
                  {(k, r) for _, k, r in kdirs}] if (c2trace.force_point("slot") or {}).get("elem") else []
            if mc:                                  # colour membership: a search, each candidate one forced compile
                for d in derive_member_search(src, cl, os.path.join(keep, "members"), a.func, fname, a.asm_vs, mc,
                                              ["reg %s %s %s" % d for d in dirs] + colour_lines(kdirs) +
                                              swap_lines(xdirs)):
                    kdirs.append(d)
                    der["colour"].append(d)
                    dk.append(d + ("",))
            if dk:                                  # the slots again, on the compile forced with the colours
                s1, res1, sasm1 = slots_snap(src, fname, cl, os.path.join(keep, "slots-colour"), colour_lines(kdirs) +
                                             swap_lines(xdirs))
                if s1 is not None:
                    dslots, oi = derive_slots(s1, res1, sasm1, a.asm_vs, model=False)
                    print("# slots against %s with the colour directives forced: %d of our elements seen, %d at our "
                          "offset" % (a.asm_vs, oi.get("seen", 0), oi.get("agree", 0)))
        if "slot" not in derive:
            dslots = []
        if dslots:
            print("# slot directives derived from %s (c2slots: the original's offset per element, frame shift %s; "
                  "our push depth where its votes are better)" % (a.asm_vs, oi.get("shift")))
        for nm, o, note in dslots:
            if any(d[1] == nm for d in sdirs):        # given already (a second round)
                continue
            if "not derived" in note:
                print("#   skip %s -> %d: %s" % (nm, o, note))
            elif not avoided("slot %s %s %d" % (fname, nm, o)):
                sdirs.append((fname, nm, o))
                der["slot"].append(sdirs[-1])
                print("#   slot %s %s %d   (%s)" % (fname, nm, o, note))
        if der["slot"]:                            # two elements that trade slots: complete the pair
            for d in pair_slots(src, cl, os.path.join(keep, "slotpair"), a.func, fname, sdirs,
                                colour_lines(kdirs) + swap_lines(xdirs)):
                sdirs.append(d)
                der["slot"].append(d)
    derived = []
    gate("reg")
    if "reg" in derive:
        derived, srcs = regmap_wants(src, a.func, a.asm_vs, asm_func, cl, keep)
        colour = {r["name"] for r in fn0["rows"]} | {c2regs.kname(r) for r in fn0["rows"]} - {None}
        print("# directives derived from %s (regmap: the original's register per value)" % a.asm_vs)
        import regmap
        INHERIT.clear()             # {Color web: Counter(register)}: what the temps that take its register want
        given = {d[1].partition("#")[0] for d in dirs}  # a second round keeps the given directive for a value
        ebp_orig = ebp_frame(tsweep.orig_instrs(a.asm_vs))
        for var, reg, note, fr in derived:
            m = re.fullmatch(r"k(\d+)", var)
            if m and var not in colour and "imm" + m.group(1) in colour:
                var = "imm" + m.group(1)               # a constant: the IL's k<N> is regs' (and the DLL's) imm<N>
            if var in given:
                continue
            if reg == "ebp" and ebp_orig:
                # the original's ebp is its frame pointer all through the function: no value of its is in ebp, so
                # the votes paired our register with its frame base (an ebp-relative address)
                print("#   skip %s -> ebp: the original uses ebp as its frame pointer (`mov ebp, esp` in its prologue), "
                      "so none of its values is in ebp: these votes pair %s's register with its frame base. A frame "
                      "difference%s, not a register choice: %s" % (
                          var, var, " (ours is an ESP frame)" if not ebp_frame(tsweep.cs_text(
                              tsweep.listing_instrs(asm0, fname))) else "", FRAME_WHY))
                continue
            if reg and var in colour:
                names, why = reg_targets(fn0, var, fr)
                if not names:
                    print("#   skip %s -> %s: %s" % (var, reg, why))
                for nm in [x for x in names if not avoided("reg %s %s %s" % (fname, x, reg))]:
                    dirs.append((fname, nm, reg))
                    der["reg"].append(dirs[-1])
                    print("#   reg %s %s %s%s" % (fname, nm, reg, ("   (" + "; ".join(x for x in (note, why) if x) + ")")
                                                   if note or why else ""))
            else:
                why = mixed_note(fn0, var, note) if not reg and note.startswith("mixed votes") else \
                    note if not reg else "not a Color web: %s" % (
                    srcs.get(var) or srcs.get("_" + var) or not_reached(fn0, var)).replace("%s", var)
                if reg and ("takes its source's register" in why or "RewriteAsReal, RegSimpleAssign" in why):
                    ch = inherits(FINAL, var, colour)
                    if ch:
                        why += "; it takes its register from %s, a Color web: a `reg` line for that one moves it" % (
                            " <- ".join(ch))
                        web = regmap.regs_name(ch[-1])
                        if web not in VOTED and web not in given:   # the web has no votes of its own: a trial
                            INHERIT.setdefault(web, collections.Counter())[reg] += 1
                print("#   skip %s%s: %s" % (var, " -> " + reg if reg else "", why))
        for var in [v for v, r, _n, _f in derived if r is None and v in KSEG and v not in given and v in colour]:
            for d in derive_kwebs(src, cl, os.path.join(keep, "kweb"), a.func, fname, a.asm_vs, fn0,
                                  ["reg %s %s %s" % d for d in dirs] + ["slot %s %s %d" % d for d in sdirs] +
                                  colour_lines(kdirs) + swap_lines(xdirs), var):
                dirs.append(d)
                der["reg"].append(d)
        # any other value with mixed votes (M&B 0x5284a0: t1211's four webs agree on eax except the first, which the
        # original has in esi; the whole name's vote is a minority, so nothing was derived): the same search over its
        # colourings, at most 3 values (one wanted register before several, then the most differing votes), 6
        # compiles each
        wv = sorted((v for v, r, _n, _f in derived if r is None and v in WSEG and v not in KSEG and v not in given and
                     colourings(fn0, v)), key=lambda v: (len(WSEG[v]) > 1, -sum(WSEG[v].values()), v))
        for var in wv[:3]:
            for d in derive_kwebs(src, cl, os.path.join(keep, "web_" + re.sub(r"\W", "_", var)), a.func, fname,
                                  a.asm_vs, fn0, ["reg %s %s %s" % d for d in dirs] + ["slot %s %s %d" % d for d in sdirs]
                                  + colour_lines(kdirs) + swap_lines(xdirs), var, cap=6, want=WSEG[var]):
                dirs.append(d)
                der["reg"].append(d)
        # a temp that takes its register from a Color web with no votes of its own (an XMM product `mulss xmm1=t322 <-
        # xmm1=_vdz ...`, spore-decomp 0x006c8d80): a `reg` line for the web, kept when the code comes closer; at
        # most 3 webs, one wanted register each
        for web in sorted(INHERIT, key=lambda w: (-sum(INHERIT[w].values()), w))[:3]:
            if web not in colour or any(d[1].partition("#")[0] == web for d in dirs):
                continue
            for d in derive_kwebs(src, cl, os.path.join(keep, "inh_" + re.sub(r"\W", "_", web)), a.func, fname,
                                  a.asm_vs, fn0, ["reg %s %s %s" % d for d in dirs] + ["slot %s %s %d" % d for d in sdirs]
                                  + colour_lines(kdirs) + swap_lines(xdirs), web, cap=2, want=INHERIT[web]):
                dirs.append(d)
                der["reg"].append(d)
        if der["reg"]:                             # values the derived lines move off the original's register
            nd, dr = reg_cascade(src, cl, keep, a.func, fname, a.asm_vs, fn0, asm0, dirs, der["reg"],
                                 ["slot %s %s %d" % d for d in sdirs] + colour_lines(kdirs) + swap_lines(xdirs))
            if nd != dirs:
                der["reg"] = [d for d in der["reg"] if d in nd] + [d for d in nd if d not in dirs]
                dirs = nd
                notes.extend(dr)
    gate("prio")
    if "prio" in derive and c2trace.force_point("spill") and der["reg"]:
        # pop orders that explain derived register lines (section "Pop order"): each in place of its reg line, kept
        # when the forced code is no further from the original
        nd, pl = derive_prio(src, cl, os.path.join(keep, "prio"), a.func, fname, a.asm_vs, fn0, dirs, der["reg"],
                             ["slot %s %s %d" % d for d in sdirs] + colour_lines(kdirs) + swap_lines(xdirs))
        dirs = nd               # (der["reg"] keeps the replaced lines: the pair stage may still bring one back)
        for d in pl:
            if not avoided(swap_lines([d])[0]):
                xdirs.append(d)
                der["swap"].append(d)
    elif "prio" in derive and c2trace.force_point("spill"):
        print("# prio search: no derived register line to explain%s" % (
            "" if "reg" in derive else " (the prio derive replaces reg lines: --derive reg,prio)"))
    gate("unspill")
    if "unspill" in derive and c2trace.force_point("spill"):   # after the registers: a kept web takes one
        have = {d[1] for d in xdirs if is_spill(d)}
        for d in derive_unspill(src, cl, os.path.join(keep, "unspill"), a.func, fname, a.asm_vs, asm_func, fn0,
                                ["reg %s %s %s" % d for d in dirs] + ["slot %s %s %d" % d for d in sdirs] +
                                colour_lines(kdirs) + swap_lines(xdirs), asm0):
            if d[2] == "unspill":
                if d[1] not in have:
                    xdirs.append(d)
                    der["swap"].append(d)
            else:
                dirs.append(d)
                der["reg"].append(d)
    gate("scratch")
    if "scratch" in derive:                       # on a compile with the registers and slots above forced
        if not c2trace.force_point("scratch"):
            sys.exit("c2force: c2 %s has no scratch decision point in its build table (\"force\": \"scratch\")" %
                     c2trace.c2build.name())
        pk = scratch_picks(src, cl, os.path.join(keep, "scratch"), fname, a.asm_vs,
                           ["reg %s %s %s" % d for d in dirs] + ["slot %s %s %d" % d for d in sdirs] +
                           ["scratch %s %s %s" % d for d in cdirs] + order_lines(odirs) + colour_lines(kdirs) +
                           swap_lines(xdirs))
        dc = derive_scratch(pk, fname)
        print("# scratch directives derived from %s (c2scratch: the original's register per pick; %d picks, %d "
              "differ)" % (a.asm_vs, len(pk), len(dc)))
        for f, t, r, note in dc:
            if avoided("scratch %s %s %s" % (f, t, r)):
                continue
            cdirs.append((f, t, r))
            der["scratch"].append(cdirs[-1])
            print("#   scratch %s %s %s   (%s)" % (f, t, r, note))
        if der["scratch"]:                         # the picks those lines knock off the original's (rotation cascade)
            for d in scratch_cascade(src, cl, os.path.join(keep, "scratch"), fname, a.asm_vs,
                                     ["reg %s %s %s" % d for d in dirs] + ["slot %s %s %d" % d for d in sdirs] +
                                     order_lines(odirs) + colour_lines(kdirs) + swap_lines(xdirs), cdirs, pk):
                if not avoided("scratch %s %s %s" % d):
                    cdirs.append(d)
                    der["scratch"].append(d)
    gate("riscify")
    if "riscify" in derive and c2trace.force_point("riscify"):   # 13.10: after RegSimpleAssign, as Riscify runs
        for d in derive_riscify(src, cl, os.path.join(keep, "riscify"), a.func, fname, a.asm_vs,
                                ["reg %s %s %s" % d for d in dirs] + ["slot %s %s %d" % d for d in sdirs] +
                                ["scratch %s %s %s" % d for d in cdirs] + order_lines(odirs) + colour_lines(kdirs) +
                                swap_lines(xdirs)):
            if not avoided(swap_lines([d])[0]):
                xdirs.append(d)
                der["swap"].append(d)
    gate("flow")
    if "flow" in derive:                          # after the allocation (registers, slots, scratch picks), before order
        if not c2trace.force_point("flow"):
            print("# flow: c2 %s has no flow points in its build table (\"force\": \"flow\")" % c2trace.c2build.name())
        else:
            ldirs, odirs = derive_flow(src, cl, os.path.join(keep, "flow"), a.func, fname, a.asm_vs, ldirs,
                                       ["reg %s %s %s" % d for d in dirs] + ["slot %s %s %d" % d for d in sdirs] +
                                       ["scratch %s %s %s" % d for d in cdirs] + colour_lines(kdirs) +
                                       swap_lines(xdirs), keep, cap=a.flow_cap, odirs=odirs,
                                       budget=min([x for x in (a.flow_time, DEADLINE[0] and max(1, int(
                                           DEADLINE[0] - time.time()))) if x] or [None]))
    dags = {}
    gate("order")
    if "order" in derive:                         # on a compile with the registers, slots, scratch picks forced
        if not c2trace.force_point("sched"):
            sys.exit("c2force: c2 %s has no schedule decision point in its build table (\"force\": \"sched\")" %
                     c2trace.c2build.name())
        regs_ = sched_regions(src, cl, os.path.join(keep, "sched"), fname, a.asm_vs, asm_func,
                              ["reg %s %s %s" % d for d in dirs] + ["slot %s %s %d" % d for d in sdirs] +
                              ["scratch %s %s %s" % d for d in cdirs] + order_lines(odirs) + colour_lines(kdirs) +
                              swap_lines(xdirs))
        dags = {x[0]: x[5] for x in regs_}           # for the report: dagdiff of a region refused not-ready
        dd = derive_orders(regs_, fname)
        nl = sum(1 for x in regs_ if x[3] is None)
        print("# order directives derived from %s (schedwant: the original's issue order per region; %d regions, %d "
              "differ, %d not located)" % (a.asm_vs, len(regs_), len(dd), nl))
        have = {(f, r) for f, r, _ in odirs}         # a second round keeps the given chain of a region
        stale = sorted({(x[0], x[1]) for x in dd if (x[0], x[1]) in have}) if a.revise else []
        if stale:
            # --revise (rounds 2..N, audit C1): a given chain whose region still differs from the original with it
            # forced (derived on another round's code: other registers, other scratch picks) is derived again on a
            # compile without it, and the new chain replaces it; the old one is a `# dropped:` block
            rest = [d for d in odirs if (d[0], d[1]) not in stale]
            regs2 = sched_regions(src, cl, os.path.join(keep, "sched-revise"), fname, a.asm_vs, asm_func,
                                  ["reg %s %s %s" % d for d in dirs] + ["slot %s %s %d" % d for d in sdirs] +
                                  ["scratch %s %s %s" % d for d in cdirs] + order_lines(rest) + colour_lines(kdirs) +
                                  swap_lines(xdirs))
            dd2 = {(x[0], x[1]): x for x in derive_orders(regs2, fname)}
            dags.update({x[0]: x[5] for x in regs2 if (fname, x[0]) in stale})
            for fr in stale:
                for d in [d for d in odirs if (d[0], d[1]) == fr]:
                    why = ("replaced (--revise): region %d still differs from the original with it forced; %s" % (
                        fr[1], "the chain derived without it is used" if fr in dd2 else
                        "without it c2's own order is the original's"))
                    print("#   %s: %s" % (order_lines([d])[0], why))
                    notes.append((order_lines([d])[0], [why]))
            odirs = rest
            der["order"] = [d for d in der["order"] if (d[0], d[1]) not in stale]
            have -= set(stale)
            dd = [x for x in dd if (x[0], x[1]) not in stale] + [dd2[fr] for fr in stale if fr in dd2]
        for f, r, ch, how, fix in dd:
            if (f, r) in have or avoided(order_lines([(f, r, ch)])[0]):
                continue
            odirs.append((f, r, ch))
            der["order"].append(odirs[-1])
            print("#   order %s %d %s   (%s)" % (f, r, " < ".join(map(str, ch)), how))
            if fix:
                fixes[(f, r, tuple(ch))] = (f, r, fix[0])
                print("#     not-ready in our DAG: %s; closed over them: order %s %d %s" % (
                    "; ".join("lex %d waits on %s (after it in the chain)" % (x, ", ".join(map(str, ps)))
                              for x, ps in fix[1]), f, r, " < ".join(map(str, fix[0]))))
    gate("fpreg")
    if "fpreg" in derive:                         # last: a search on top of every other kind (T35 M3b)
        have = {d[1] for d in xdirs if is_fpreg(d)}
        given = (["reg %s %s %s" % d for d in dirs] + ["slot %s %s %d" % d for d in sdirs] +
                 ["scratch %s %s %s" % d for d in cdirs] + order_lines(odirs) + colour_lines(kdirs) + swap_lines(xdirs))
        for d in derive_fpreg(src, cl, os.path.join(keep, "fpreg"), a.func, fname, a.asm_vs, fn0, given):
            if d[1] not in have and not avoided(swap_lines([d])[0]):
                xdirs.append(d)
                der["swap"].append(d)
    gate("spill")
    if "spill" in derive and c2trace.force_point("spill"):   # last: a search on top of every other kind
        have = {d[1] for d in xdirs if is_spill(d)}
        given = (["reg %s %s %s" % d for d in dirs] + ["slot %s %s %d" % d for d in sdirs] +
                 ["scratch %s %s %s" % d for d in cdirs] + order_lines(odirs) + colour_lines(kdirs) + swap_lines(xdirs))
        for d in derive_spill(src, cl, os.path.join(keep, "spill"), a.func, fname, a.asm_vs, asm_func, fn0, given):
            if d[1] not in have and not avoided(swap_lines([d])[0]):
                xdirs.append(d)
                der["swap"].append(d)
                dirs = [x for x in dirs if x[1] != d[1]]       # its reg line would never be reached
    if deriving:
        print("# kinds that ran: %s%s" % (", ".join(ran) or "none", "; not run: " + ", ".join(sorted(lacks))
                                          if lacks else ""))
    JSON.update(kinds_ran=list(ran), skipped=list(SKIPPED))
    fl_real = [x for x in ldirs if not x.startswith("flowlog ")]
    ireal = INLINE_MORE + DEST_MORE                 # the inline and dest lines (given and derived): C2FORCE_MORE, file first
    if not dirs and not sdirs and not odirs and not cdirs and not kdirs and not xdirs and not pdirs and not fl_real and \
            not ireal and \
            a.asm_vs:
        L0 = tsweep.listing_instrs(asm0, fname)
        orig = tsweep.orig_instrs(a.asm_vs)
        b0_, r0_ = tsweep.bdiff(L0, orig), tsweep.rdiff(L0, orig)
        print("# against %s: bdiff %d rdiff %d" % (a.asm_vs, b0_, r0_))
        # nothing to force: a match already (bdiff 0: the bytes can still differ where bdiff does not look), or stuck
        JSON.update(verdict="MATCH" if b0_ == 0 else "NOTHING_DERIVED", bdiff=b0_, rdiff=r0_, lines=0, file=None,
                    unforced={"bdiff": b0_, "rdiff": r0_}, n_stock=len(L0), n_forced=None,
                    residual=residual_class(L0, orig), skipped=list(SKIPPED))
        # only what ran is quoted: a kind that did not run says nothing about the function (audit C3)
        said = (["%d register value(s) skipped" % len(derived) if derived else "regmap: every value agrees"]
                if "reg" in ran else [])
        sk = {"order" if x.split()[0] == "hold" else x.split()[0] for x in AVOIDED}
        if [k for k in ran if k != "reg" and k not in sk]:
            said.append("%s: nothing differs as read" % ", ".join(k for k in ran if k != "reg" and k not in sk))
        if AVOIDED:
            said.append("%d derived line(s) skipped, the given file left them out: %s" % (
                len(AVOIDED), "; ".join(AVOIDED[:3]) + ("; ..." if len(AVOIDED) > 3 else "")))
        print("# oracle: nothing derived by the kinds that ran (%s%s%s): the difference is outside these choices%s. "
              "What differs, and the tool for each:" % (
                  ", ".join(ran) or "none", "; " + "; ".join(said) if said else "",
                  "; not run: " + ", ".join(sorted(lacks)) if lacks else "",
                  ", or in the skipped lines (a derive without the file derives them)" if AVOIDED else ""))
        for x in rest_kinds(L0, orig) or ["nothing the aligned scores break down (bdiff counts relocations, call "
                                          "targets or a range past the function's end): check the listing's range"]:
            print("#   - " + x)
        if SKIPPED:
            print("#   (the --budget deadline left out: %s)" % "; ".join(SKIPPED))
        if a.write_directives and SKIPPED:          # an empty set, with what the budget left out
            with open(a.write_directives, "w") as f:
                f.write("# c2force directives (docs/c2/c2force.md) for %s, c2 %s: nothing derived%s\n" % (
                    os.path.basename(src), c2trace.c2build.name(), "" if not SKIPPED else
                    "\n# budget: the derive stopped at the --budget deadline (%d s); not done: %s" % (
                        a.budget, "; ".join(SKIPPED))))
            print("# directives written to %s (none)" % a.write_directives)
            JSON["file"] = a.write_directives
        progress("done")
        print(NOTE)
        return EXIT[JSON["verdict"]]
    if cdirs and not c2trace.force_point("scratch"):
        sys.exit("c2force: c2 %s has no scratch decision point in its build table" % c2trace.c2build.name())
    if any(is_fpreg(d) for d in xdirs) and not c2trace.force_point("fpreg"):
        sys.exit("c2force: c2 %s has no x87 stack-or-memory decision point in its build table (\"force\": \"fpreg\": "
                 "13.10 FPColor's list, 14.00 / 15.00 Color's class 1 at SpillObvious)" % c2trace.c2build.name())
    if any(is_spill(d) for d in xdirs) and not c2trace.force_point("spill"):
        sys.exit("c2force: c2 %s has no spill decision point in its build table (\"force\": \"spill\")" %
                 c2trace.c2build.name())
    if any(is_riscify(d) for d in xdirs) and not c2trace.force_point("riscify"):
        sys.exit("c2force: c2 %s has no Riscify (riscify lines: cl 13.10 only; 14.00 and 15.00 have no such pass)" %
                 c2trace.c2build.name())
    if any(is_prio(d) for d in xdirs) and not c2trace.force_point("spill"):
        sys.exit("c2force: c2 %s has no pop-order decision point in its build table (prio acts at the spill point, "
                 "\"force\": \"spill\"; x86 13.10, 14.00, 15.00; x64 17.00's NColor has no Color list)" %
                 c2trace.c2build.name())
    if any(len(d) == 2 for d in xdirs) and not c2trace.force_point("swap"):
        sys.exit("c2force: c2 %s has no operand-sort decision point in its build table (\"force\": \"swap\")" %
                 c2trace.c2build.name())
    if not dirs and not sdirs and not odirs and not cdirs and not kdirs and not xdirs and not pdirs and not ldirs and \
            not ireal:
        sys.exit("c2force: nothing to force (give --force reg:VAR=REG / slot:VAR=OFF / order:R:A<B or --directives)")
    if odirs and not c2trace.force_point("sched"):
        sys.exit("c2force: c2 %s has no schedule decision point in its build table (\"force\": \"sched\")" % c2trace.c2build.name())
    if (kdirs or pdirs) and not (c2trace.force_point("slot") or {}).get("colour"):
        sys.exit("c2force: c2 %s has no colour decision point in its build table (\"force\": \"slot\": \"colour\"; "
                 "13.10 only)" % c2trace.c2build.name())
    if sdirs and not c2trace.force_point("slot"):
        sys.exit("c2force: c2 %s has no slot decision point in its build table (\"force\": \"slot\")" % c2trace.c2build.name())

    if a.revise:                                    # every line, given or derived, is judged (audit C1)
        der = {"reg": list(dirs), "slot": list(sdirs), "colour": list(kdirs), "scratch": list(cdirs),
               "order": list(odirs), "swap": list(xdirs)}
    if a.asm_vs and any(der.values()):
        dirs, sdirs, cdirs, odirs, kdirs, xdirs = drop_worse(src, cl, keep, a.func, fname, a.asm_vs, dirs, sdirs, cdirs,
                                                             odirs, der, kdirs, xdirs=xdirs, fixes=fixes,
                                                             dags=dags, dropped=notes,
                                                             hold=not a.target or "hold" in TARGETS[a.target]["kinds"])
    if pdirs:                                       # test only: each OFF resolved on the layout the other lines give
        sp, _, _ = slots_snap(src, fname, cl, os.path.join(keep, "slots-pad"), colour_lines(kdirs) + swap_lines(xdirs))
        pdirs = [(f, o, n, resolve_pad(sp, o, n)) for f, o, n, _ in pdirs]
    slines = ["slot %s %s %d" % d for d in sdirs]
    if a.write_directives:                          # the file to keep beside the source (CI: --directives FILE)
        with open(a.write_directives, "w") as f:
            f.write("# c2force directives (docs/c2/c2force.md) for %s, c2 %s: an oracle's input; a build forced with "
                    "them is never a match\n" % (os.path.basename(src), c2trace.c2build.name()))
            if SKIPPED:
                f.write("# budget: the derive stopped at the --budget deadline (%d s); not done: %s\n" % (
                    a.budget, "; ".join(SKIPPED)))
            f.writelines(x + "\n" for x in ireal)       # upstream of every other kind
            f.writelines("reg %s %s %s\n" % d for d in dirs)
            f.writelines(x + "\n" for x in slines + ["scratch %s %s %s" % d for d in cdirs] + order_lines(odirs) +
                         colour_lines(kdirs) + pad_lines(pdirs) + swap_lines(xdirs) +
                         [x for x in ldirs if not x.startswith("flowlog ")])
            f.writelines(note_lines(notes))
        print("# directives written to %s" % a.write_directives)
    clines = ["scratch %s %s %s" % d for d in cdirs]
    # the pad lines after the colours (the DLL's form: the resolved element; a refused OFF has no line, so the DLL
    # gets `pad FUNC @-1 N`, which it reports missing), then the swap lines (their index follows)
    plines = ["pad %s %s %d" % (f, (r[0] or "@-1"), n) for f, o, n, r in pdirs]
    klines = colour_lines(kdirs) + plines + swap_lines(xdirs)
    progress("forced compile")
    SEARCH[0] = False                               # the result's own compile: a crash here ends the run
    if CRASHES:
        print("# %d trial(s) crashed c2 and were scored as failed (their directive files above; --json "
              "trial_crashes)" % len(CRASHES))
    log1, asm1, obj1 = compile_one(src, cl, os.path.join(keep, "forced"), a.func, dirs,
                                   slines + clines + order_lines(odirs) + klines, full=True)
    if "# c2force point -1" in log1 or "# c2force point" not in log1:
        sys.exit("c2force: the traced c2trace.dll did not set up the decision point (old DLL? run `c2trace.py install`)")
    ev, echo = force_log(log1)
    fn1 = pick_func(rows_of(log1, a.func), a.func)

    print("%s  c2 %s  %d directive(s)" % (fname, c2trace.c2build.name(), len(dirs) + len(sdirs) + len(cdirs) + len(odirs) +
                                           len(kdirs) + len(pdirs) + len(xdirs) + len(fl_real) + len(ireal)))
    counts = collections.Counter()
    cap = Capture(sys.stdout)                   # the report's lines: each dead directive's reason, for the file
    sys.stdout = cap
    dead, base = Dead(cap), 0                   # directives that did nothing: left out of --write-directives
    PARTLY.clear()
    PARTGOT.clear()
    ORDERWHY.clear()
    for k, (f, v, r) in enumerate(dirs):
        es = ev.get(k, [])
        head = "  reg %-12s %-6s" % (v, r)
        if echo.get(k) in ("unsupported", "bad"):
            print(head + " BAD directive (the DLL could not read it)")
            counts["bad"] += 1
            dead.add(base + k)
            continue
        ebpw = ""
        if r == "ebp" and (not es or any(e["what"] == "refused" and (e["why"] or "").startswith("reserved")
                                         for e in es)):
            eo, ea = (ebp_frame(tsweep.orig_instrs(a.asm_vs)) if a.asm_vs else None,
                      ebp_frame(tsweep.cs_text(tsweep.listing_instrs(asm0, fname))))
            if ea:
                ebpw = ("      (ebp is this function's frame pointer in our compile (`mov ebp, esp`): _regAvail has no "
                        "ebp, so no web gets it%s; %s)" % (
                            "; the original's is an ESP frame, so the frame kind differs" if eo is False else
                            "; the original's ebp is its frame pointer too, so the value it wants is elsewhere: this "
                            "line's votes paired an ebp-relative address" if eo else "", FRAME_WHY))
            elif eo:
                ebpw = ("      (the original uses ebp as its frame pointer, ours does not: a frame difference, not a "
                        "register choice; %s)" % FRAME_WHY)
        if not es:
            print(head + " not reached: " + not_reached(fn0 if f == fname else None, v))
            if ebpw:
                print(ebpw)
            counts["not reached"] += 1
            dead.add(base + k)
            continue
        for e in es:
            if e["what"] == "applied":
                print(head + " applied  web %x (colouring #%d): %s -> %s" % (e["web"], e["nth"], e["had"], e["want"]))
            elif e["what"] == "same":
                print(head + " applied  web %x (colouring #%d): already %s (the compiler's own choice)" % (e["web"], e["nth"], e["had"]))
            else:
                why = e["why"]
                if why.startswith("interferes"):
                    why = "interferes: " + holder(fn1, e)
                print(head + " REFUSED  web %x (colouring #%d): kept %s; %s; avail %s" % (
                    e["web"], e["nth"], e["had"], why, ",".join(e["avail"])))
        if ebpw and es:
            print(ebpw)
        sd = spilled_webs(fn0 if f == fname else None, v)
        # M&B 0x4f66e0: "already ebx" was read as covering every k0 web (16 more were spilled or deferred)
        if sd and not any(d[2] == "unspill" and d[1] == v for d in xdirs if is_spill(d)):
            print("      (%s: %d more web(s) of that name %s spilled or deferred (benefit <= 0): no ChoosePhysReg call, "
                  "so this line does not reach %s; `unspill %s` gives such a web the least positive benefit)" % (
                      v, sd, "was" if sd == 1 else "were", "it" if sd == 1 else "them", v))
        kinds = {e["what"] for e in es}
        counts["refused" if kinds == {"refused"} else "applied"] += 1
        if kinds == {"refused"}:
            dead.add(base + k)
    if sdirs:                                       # T32 M2: slot directives follow the reg lines in the file
        if "# c2force slotpoint" not in log1 or "# c2force slotpoint -1" in log1:
            sys.exit("c2force: the traced c2trace.dll did not set up the slot point (old DLL? run `c2trace.py install`)")
        counts.update(report_slots(sdirs, len(dirs), slot_log(log1), echo, s0, fname, dead))
    if cdirs:                                       # scratch directives follow the slot lines
        counts.update(report_scratch(cdirs, len(dirs) + len(sdirs), scratch_log(log1), echo, fname, dead))
    if odirs:                                       # T32 M4: order directives follow the scratch lines
        if "# c2force schedpoint" not in log1 or "# c2force schedpoint -1" in log1:
            sys.exit("c2force: the traced c2trace.dll did not set up the schedule points (old DLL? `c2trace.py install`)")
        oev, picks = order_log(log1)
        counts.update(report_orders(odirs, len(dirs) + len(sdirs) + len(cdirs), oev, echo, picks, fname, dead, dags))
    if kdirs:                                       # colour order / width: after the order lines
        if "# c2force colourpoint" not in log1 or "# c2force colourpoint -1" in log1:
            sys.exit("c2force: the traced c2trace.dll did not set up the colour point (old DLL? `c2trace.py install`)")
        if any(k in ("csplit", "cjoin") for _, k, _r in kdirs) and (
                "# c2force elempoint" not in log1 or "# c2force elempoint -1" in log1):
            sys.exit("c2force: csplit / cjoin: the traced c2trace.dll did not set up the colour-membership point (c2 %s "
                     "has none in its build table, or an old DLL: `c2trace.py install`)" % c2trace.c2build.name())
        counts.update(report_colours(kdirs, len(dirs) + len(sdirs) + len(cdirs) + len(odirs), colour_log(log1), echo,
                                     fname, dead))
    padded = False
    if pdirs:                                       # test only: after the colour lines
        if "# c2force colourpoint" not in log1 or "# c2force colourpoint -1" in log1:
            sys.exit("c2force: the traced c2trace.dll did not set up the colour point (old DLL? `c2trace.py install`)")
        pb = len(dirs) + len(sdirs) + len(cdirs) + len(odirs) + len(kdirs)
        pc, padded = report_pads(pdirs, pb, colour_log(log1), echo, dead)
        counts.update(pc)
    if xdirs:                                       # operand swaps: after the colour lines
        if any(len(d) == 2 for d in xdirs) and ("# c2force swappoint" not in log1 or "# c2force swappoint -1" in log1):
            sys.exit("c2force: the traced c2trace.dll did not set up the swap point (old DLL? `c2trace.py install`)")
        if any(is_spill(d) or is_prio(d) for d in xdirs) and ("# c2force spillpoint" not in log1 or
                                                              "# c2force spillpoint -1" in log1):
            sys.exit("c2force: the traced c2trace.dll did not set up the spill point (old DLL? `c2trace.py install`)")
        _swap_opnames()
        counts.update(report_swaps(xdirs, len(dirs) + len(sdirs) + len(cdirs) + len(odirs) + len(kdirs) + len(pdirs), swap_log(log1),
                                   echo, dead, fpreg_log(log1), fn0, fn1, spill_log(log1), prio_log(log1),
                                   riscify_log(log1), dest_log(log1)))
    fdead = Dead(cap)
    if fl_real:                                     # cross-block placement: after every other kind
        if not c2trace.force_point("flow"):
            sys.exit("c2force: c2 %s has no flow points in its build table (\"force\": \"flow\"; x86 14.00, 15.00, 13.10)"
                     % c2trace.c2build.name())
        counts.update(report_flow(ldirs, log1, fdead))
    idead = Dead(cap)
    if DEST_MORE:
        counts.update(report_dests(DEST_MORE, log1, idead, len(INLINE_MORE)))
    if INLINE_MORE:                                 # inline decisions: upstream of everything, reported last
        if "# c2force inlinepoint 4" not in log1:
            sys.exit("c2force: the traced c2trace.dll did not set up the inline points (old DLL? `c2trace.py install`)")
        counts.update(report_inline(INLINE_MORE, log1, idead, asm1))
    sys.stdout = cap.out
    # a frame element name whose scope number an edit before the function shifted (`_pi2$135317` -> `_pi2$135287`):
    # the DLL took the one element with its stem; the file still names the old number
    for m in re.finditer(r"^# c2force \d+ renumbered \S+ (\S+) -> (\S+)", log1, re.M):
        print("# renumbered %s -> %s (an edit before the function shifted its scope number; the one element with its "
              "stem; update the file)" % (m.group(1), m.group(2)))
    print("# %s" % ", ".join("%d %s" % (n, k) for k, n in sorted(counts.items())))
    used = ["reg %s %s %s" % d for d in dirs] + slines + clines + order_lines(odirs) + klines   # as compiled
    flines = ["reg %s %s %s" % d for d in dirs] + slines + clines + order_lines(odirs) + colour_lines(kdirs) + \
        pad_lines(pdirs) + swap_lines(xdirs)                                                 # as the file has them
    fix, checked = {}, False
    L1_ = tsweep.listing_instrs(asm1, fname)
    if a.write_directives and [k for k in PARTLY if k not in dead]:
        # an order chain with refused pairs (an fpreg / spill that held in part): trimmed to the part that applied,
        # each trial re-verified to give the forced compile's code, so the file has no line a replay refuses
        if out_of_time():
            skip_for_budget("trimming the lines applied in part (kept as they are)")
        else:
            progress("trim the lines applied in part")
            fix, checked = trim_partly(src, cl, os.path.join(keep, "trim"), a.func, fname, used, flines, dead, L1_)
    final = [y for k, x in enumerate(used) if k not in dead for y in fix.get(k, [x])]   # the file's directives
    if a.write_directives and (dead or fix) and not checked:
        # the kept set (refused and unreached lines left out) compiled once more: it must give the forced code, so a
        # replay of the file reproduces the forced bytes
        if out_of_time():
            skip_for_budget("re-verifying the set without the refused lines")
        else:
            progress("verify the written set")
            lv, av, _ = compile_one(src, cl, os.path.join(keep, "verify"), a.func,
                                    [tuple(x.split()[1:4]) for x in final if x.startswith("reg ")],
                                    [x for x in final if not x.startswith("reg ")], full=True)   # (the forced compile's unit)
            Lv = tsweep.listing_instrs(av, fname)
            if list(Lv) != list(L1_) or tsweep.bdiff(Lv, L1_):
                print("# WARNING: without the refused / unreached lines the forced code differs (bdiff %d against the "
                      "forced compile): they are kept in %s (a replay reports them refused)" % (
                          tsweep.bdiff(Lv, L1_), a.write_directives))
                dead, fix = Dead(), {}
                final = list(used)
            else:
                print("# the written set (without the %d line(s) that did nothing) gives the forced code: re-verified "
                      "(one compile)" % (len(dead) + len(fix)))
    fl = [(k, x) for k, x in enumerate(ldirs) if not x.startswith("flowlog ")]
    if a.write_directives and (dead or fix or fdead or idead):   # the inline lines first, the flow lines last
        alldead, nI = Dead(), len(ireal)
        for k in idead:
            alldead.add(k)
            alldead.why[k] = idead.why.get(k, [])
        for k in dead:
            alldead.add(nI + k)
            alldead.why[nI + k] = dead.why.get(k, [])
        for q, (k, x) in enumerate(fl):
            if k in fdead:
                alldead.add(nI + len(flines) + q)
                alldead.why[nI + len(flines) + q] = fdead.why.get(k, [])
        rewrite_directives(a.write_directives, ireal + flines + [x for _, x in fl], alldead,
                           {nI + k: v for k, v in fix.items()}, extra=note_lines(notes))
    if sdirs or kdirs or pdirs:
        print("# slots that moved (listing, unforced -> forced): %s" % (" ".join(slot_moves(asm0, asm1, fname)) or "none"))

    if fn1 is not None and dirs:
        moved = []
        o = collections.Counter()
        b0 = collections.defaultdict(list)
        for r in fn0["rows"]:
            b0[r["name"]].append(r.get("out"))
        seen = collections.Counter()
        for r in fn1["rows"]:
            nm = r["name"]
            was = b0[nm][seen[nm]] if seen[nm] < len(b0[nm]) else None
            seen[nm] += 1
            if was != r.get("out"):
                moved.append("%s %s->%s" % (nm, was, r.get("out")))
        print("# registers that moved (regs, unforced -> forced): %s" % (" ".join(moved) or "none"))

    if ireal and stock:                             # "unforced" is stock c2: the inline (and dest) lines are forced choices too
        asm0, obj0 = stock[1], stock[2]
    L0, L1 = tsweep.listing_instrs(asm0, fname), tsweep.listing_instrs(asm1, fname)
    orig = tsweep.orig_instrs(a.asm_vs) if a.asm_vs else None
    print("# forced listing against the unforced one: bdiff %d (%d -> %d instructions)" % (
        tsweep.bdiff(L1, L0), len(L0), len(L1)))
    if a.asm_vs and "eligibility" in JSON:          # the original's count beside ours (audit C2), as eligibility counts
        print("# instructions (pads and EH funclets not counted): the original %d, ours %d unforced, %d forced" % (
            JSON["eligibility"]["n_orig"], JSON["eligibility"]["n_ours"], shape_counts(L1)[0]))
    if a.asm_vs:
        b0_, b1_ = tsweep.bdiff(L0, orig), tsweep.bdiff(L1, orig)
        r0_, r1_ = tsweep.rdiff(L0, orig), tsweep.rdiff(L1, orig)
        print("# against %s: unforced bdiff %d rdiff %d; forced bdiff %d rdiff %d" % (a.asm_vs, b0_, r0_, b1_, r1_))
        what = " and ".join(x for x, on in (("inline decisions", [x for k, x in enumerate(INLINE_MORE) if k not in idead]),
                                            ("two-address destinations", [x for k, x in enumerate(ireal) if
                                                                          is_destline(x) and k not in idead]),
                                            ("cross-block placements", [x for x in fl_real if not x.startswith("frame ")]),
                                            ("frame alignments", [x for x in fl_real if x.startswith("frame ")]),
                                            ("operand sorts", [d for d in xdirs if len(d) == 2]),
                                            ("x87 stack choices", [d for d in xdirs if is_fpreg(d)]),
                                            ("spills", [d for d in xdirs if is_spill(d)]),
                                            ("priorities", [d for d in xdirs if is_prio(d)]),
                                            ("Riscify registers", [d for d in xdirs if is_riscify(d)]),
                                            ("registers", dirs), ("slots", sdirs),
                                            ("colours", kdirs), ("scratch picks", cdirs), ("orders", odirs)) if on)
        if padded:
            print("# %s Forced bdiff %d against %s with the hole (%s)." % (PADNOTE, b1_, os.path.basename(a.asm_vs),
                  "the hole reading fits: every byte the original's" if b1_ == 0 else "still differs"))
            if b1_:
                show_diff(L1, orig)
        elif b1_ == 0:
            print("# oracle: with these %s forced the code is the original's (bdiff 0): %s choice is the only "
                  "difference. Next: find the source edit that makes stock c2 choose them (rasim need/want, slotwant)."
                  % (what, what.replace("registers", "register").replace("slots", "slot").replace("orders", "issue-order").replace("scratch picks", "scratch-pick").replace("colours", "colour").replace("operand sorts", "operand-sort").replace("x87 stack choices", "x87 stack").replace("spills", "spill").replace("priorities", "pop-order").replace("Riscify registers", "Riscify-register").replace("two-address destinations", "two-address destination").replace("cross-block placements", "cross-block placement").replace("frame alignments", "frame-alignment").replace("inline decisions", "inline-decision")))
            if [x for x in fl_real if not x.startswith("frame ")]:
                print("# the cross-block placements: `c2trace.py merges` says why each tail / head pair merged or not "
                      "(a register, a call target, the size rule), docs/c2/il_fg.md sections 7-8 the rules")
            if a.minimize:
                lines = list(final)
                short = minimize(lines, lambda ls: forced_holds(src, cl, os.path.join(keep, "min"), a.func, ls, orig,
                                                                fname) == (0, []))
                with open(a.write_directives, "w") as f:
                    f.write("# c2force directives (docs/c2/c2force.md) for %s, c2 %s, minimized (each one needed for "
                            "bdiff 0 against %s): an oracle's input; a build forced with them is never a match\n" % (
                                os.path.basename(src), c2trace.c2build.name(), os.path.basename(a.asm_vs)))
                    if SKIPPED:
                        f.write("# budget: the run stopped at the --budget deadline (%d s); not done: %s\n" % (
                            a.budget, "; ".join(SKIPPED)))
                    f.writelines(x + "\n" for k, x in enumerate(ireal) if k not in idead)   # (C2FORCE_MORE: kept)
                    f.writelines(x + "\n" for x in short)
                    # the flow lines apply to every compile of the run (C2FORCE_MORE), so minimize kept them all
                    f.writelines(x + "\n" for k, x in enumerate(ldirs) if k not in fdead and not x.startswith("flowlog "))
                    f.writelines(note_lines(notes))
                print("# minimized: %d -> %d directive(s), written to %s" % (len(lines), len(short), a.write_directives))
        else:
            pads, other = pad_diffs(L1, orig)
            for off, na, nb in pads:
                print("# pad/alignment difference at +0x%x: ours %s, the original %s" % (
                    off, "%d byte(s) of padding" % na if na else "no pad", "%d byte(s)" % nb if nb else "none"))
            if pads:      # T36: offset or loop-head flag, the flag's history, and a loop-spelling search
                print("# why (the head's offset or its loop-head flag): c2trace.py loopheads %s --func %s --orig %s "
                      "(C2FORCE=<directives> for the forced build; --search for loop spellings)" % (src, a.func, a.asm_vs))
            if pads and not other:
                print("# oracle: the forced code is the original's but for the padding above (bdiff %d counts it and "
                      "the offsets it moves): an alignment difference (a loop or label alignment; docs/c2/layout.md), "
                      "not one of these choices" % b1_)
            print("# oracle: still %d from the original with the %s forced: there is a difference besides "
                  "these choices (or a choice not forced / refused). What kind, and the tool for each:" % (b1_, what))
            for x in rest_kinds(L1, orig):
                print("#   - " + x)
            if SKIPPED:
                print("#   (the --budget deadline left out: %s; a run without --budget may derive more)" %
                      "; ".join(SKIPPED))
            print("# where the forced listing differs:")
            show_diff(L1, orig)
    reg_sum = None
    if a.asm_vs and not padded and b1_ and deriving:
        reg_sum = region_report(a, L0, L1, orig)
    if a.run:
        res = run_check(a.run, [obj0, obj1], keep, cl)
        same = res[0] == res[1]
        print("# run %s: unforced rc %d, forced rc %d, outputs %s (%d lines)" % (
            os.path.basename(a.run), res[0][0], res[1][0], "EQUAL" if same else "DIFFER", res[0][1].count("\n")))
        if not same:
            for x in difflib.unified_diff(res[0][1].splitlines(), res[1][1].splitlines(), "unforced", "forced", lineterm="", n=1):
                print("    " + x)
    if SKIPPED:
        print("# budget: stopped at the --budget deadline (%d s); not done: %s" % (a.budget, "; ".join(SKIPPED)))
        if a.write_directives and os.path.exists(a.write_directives):
            with open(a.write_directives) as f:
                text = [x for x in f if not x.startswith("# budget:")]
            text[1:1] = ["# budget: the run stopped at the --budget deadline (%d s); not done: %s\n" % (
                a.budget, "; ".join(SKIPPED))]
            with open(a.write_directives, "w") as f:
                f.writelines(text)
    verdict = "PAD" if padded else ("MATCH" if b1_ == 0 else "STUCK") if a.asm_vs else None
    # the return-value review (audit R1): a void function whose forced code and retail both leave a value in eax
    rr = return_check("x86", src, fname, cl, os.path.join(keep, "ret-il"), rows_x86(L1),
                      rows_x86(orig) if a.asm_vs else None,
                      # the review asks whether a forced *pick* left a value at the ret: with inline lines its base is
                      # the compile they give (an inlined body's temporary in edx is no pick: callbig's big)
                      rows_x86(tsweep.listing_instrs(asm_inl, fname) if ireal and stock else L0), final)
    JSON["return_review"] = rr
    # the register-argument review: ecx / edx left written at a call whose callee takes nothing there in our source
    cr = call_check("x86", src, fname, cl, os.path.join(keep, "call-il"), rows_x86(L1),
                    rows_x86(orig) if a.asm_vs else None,
                    rows_x86(tsweep.listing_instrs(asm_inl, fname) if ireal and stock else L0), final)
    JSON["call_review"] = cr
    if (rr["review"] or cr["review"]) and verdict == "MATCH":
        print("# not an equivalent: the bytes match, but %s (the REVIEW line above); verdict REVIEW" %
              review_what(rr, cr))
        verdict = "REVIEW"
    wd = a.write_directives if a.write_directives and os.path.exists(a.write_directives) else None
    if wd:
        review_comments(wd, rr["review"] + cr["review"])
        written_in_full_names(wd)
    if a.target:
        # the file as the target's replay reads it: long comment lines wrapped, then its limits checked (audit C4)
        if wd:
            with open(wd) as f:
                text = f.read()
            if wrap_comments(text, TARGETS[a.target]["line_bytes"]) != text:
                with open(wd, "w") as f:
                    f.write(wrap_comments(text, TARGETS[a.target]["line_bytes"]))
        tp = target_problems(open(wd).read() if wd else "\n".join(final + fl_real), a.target)
        JSON["target_problems"] = tp
        for x in tp:
            print("# TARGET %s: %s" % (a.target, x))
        print("# --target %s: %s" % (a.target, "the %s holds only what its replay reads, within its limits" % (
            "file" if wd else "directive set") if not tp else "%d problem(s) above" % len(tp)))
        if tp and verdict != "PAD":                # a file its replay misreads is no result, a match or not
            verdict = "TARGET"
    JSON.update(file=wd, lines=len(file_lines(wd)) if wd else len(final) + len(fl_real) + len(ireal), n_stock=len(L0),
                n_forced=len(L1), skipped=list(SKIPPED))
    if a.asm_vs:
        rc_ = residual_class(L1, orig)
        JSON.update(bdiff=b1_, rdiff=r1_, unforced={"bdiff": b0_, "rdiff": r0_}, residual=rc_)
        if verdict == "STUCK" and deriving and "order" in rc_["classes"]:
            # the order left over: schedwant's WANTED perturbations of the stock compile are source edits that give
            # the original's order with stock cl (spore-decomp: 41 of 109 STUCK-on-order rows had one; 0x0083f790's
            # `unalias:14` was the fix)
            if out_of_time():
                skip_for_budget("schedwant's source levers for the order left over")
                print("# source levers for the issue order: not read (the --budget deadline)")
                JSON["source_levers"] = None
            else:
                progress("source levers (schedwant on the stock compile)")
                lv = source_levers(src, cl, fname, a.asm_vs, a.asm_func, keep=os.path.join(keep, "schedwant"),
                                   timeout=max(30, int(DEADLINE[0] - time.time())) if DEADLINE[0] else 1800)
                report_levers(lv)
                JSON["source_levers"] = lv if isinstance(lv, str) else [
                    dict(region=r, lever=x, meaning=lever_meaning(x)) for r in sorted(lv) for x in lv[r]]
    if verdict == "STUCK" and deriving and a.follow != "off" and not a.revise and not os.environ.get("C2FORCE_NO_FOLLOW"):
        import c2ffollow
        if c2ffollow.WANTS or "icount" in rc_["classes"]:
            progress("follow-ups (slotwant on skipped slot moves, icount on the structure left)")
            JSON["follow"] = c2ffollow.follow(a, src, cl, fname, a.asm_vs, c2trace.c2build.cli_name(), keep,
                                              rc_["classes"], reg_sum, time.time())
    if verdict:
        print("# verdict: %s (exit %d)%s" % (verdict, EXIT[verdict], ": bdiff %d, left: %s%s" % (
            b1_, ", ".join(rc_["classes"]) or rc_["class"], "; forced-equal except structure: %d of %d regions exact "
            "(%d shape-equal, %d structural: %d of %d instructions in the scored regions)" % (
                reg_sum["exact"], reg_sum["scored"], reg_sum["scored"], reg_sum["structural"], reg_sum["instrs_scored"],
                reg_sum["instrs"]) if reg_sum else "") if verdict == "STUCK" else ""))
    JSON["verdict"] = verdict or "DONE"
    progress("done")
    print("# kept %s (base/, forced/: logs, listings, objects; forced/c2force.txt: the directives)" % keep)
    print(NOTE)
    if padded:
        print("# " + PADNOTE)
        return 3                                    # a wrapper that checks the status never takes it for an equivalent
    if verdict == "STUCK" and not a.derive:
        # a replay (--directives, no --derive) leaves the byte verdict to its caller, as before the audit's statuses:
        # its own rule (M&B c2force_chk: run_all's masked compare) can pass a row c2force's aligned score calls STUCK.
        # REVIEW still exits 7: a replayed row whose forcing hides a dropped return value (or a register argument
        # our callee does not take) must not pass.
        return 0
    return EXIT[verdict] if verdict else 0


if __name__ == "__main__":
    sys.exit(c2trace.pipe_safe(main, sys.argv[1:]))
