# c2force on big functions (docs/c2/c2force.md "Big functions"): cheap units for the trial compiles (tools/c2fcheap.py),
# the parallel pair trials and searches, region scoring (tools/c2fregions.py), the follow-ups (tools/c2ffollow.py).
# Offline: no compile.
import sys as _sys, os as _os, tempfile as _tf, threading as _th, time as _time


def c2force_big_offline_tests():
    _sys.path.insert(0, _os.path.join(HERE, "tools"))
    import c2force as C
    import c2fcheap, c2fregions, c2ffollow, tsweep
    saved = (list(C.PAIRS), dict(C.PAIRSTAT), C.DEADLINE[0], C.progress, list(C.JOBS))
    C.progress = lambda what: None
    try:
        # (1) spec_scan: the same result as the serial loop, whatever --jobs
        def run(jobs, gain):
            C.JOBS[0] = jobs
            kept, said, calls = [], [], []

            def ev(x):
                calls.append(x)
                _time.sleep(0.01)
                return 0 if kept else gain[x]

            def take(x, sc):
                if sc is None or sc <= 0:
                    return False
                kept.append(x)
                return True
            C.spec_scan(list("abcdefgh"), ev, take)
            return kept
        gain = dict(a=0, b=3, c=0, d=2, e=0, f=0, g=5, h=0)
        # (the score of an item is the gain while nothing is kept, 0 after: the first positive item is the only keep)
        check("c2force spec_scan: --jobs 1 and 4 keep the same moves (offline)", (run(1, gain), run(4, gain)),
              (["b"], ["b"]))

        def run2(jobs):
            C.JOBS[0] = jobs
            kept = []

            def ev(x):
                return {"a": 1, "b": 1, "c": 0, "d": 1}[x] - (1 if kept and x == "b" else 0)

            def take(x, sc):
                if sc > 0:
                    kept.append(x)
                    return True
                return False
            C.spec_scan(list("abcd"), ev, take)
            return kept
        check("c2force spec_scan: a move kept makes the batch's later results stale, they are evaluated again (offline)",
              (run2(1), run2(3)), (["a", "d"], ["a", "d"]))
        # (2) pair_stage with --jobs: the pairs kept and the trial count are the serial ones
        C.set_pairs(6)
        tab = {frozenset("A"): 12, frozenset("B"): 10, frozenset("C"): 11, frozenset("AB"): 0, frozenset("AC"): 14,
               frozenset("BC"): 13, frozenset("DE"): 0, frozenset("ABDE"): 0}
        res = []
        for jobs in (1, 4):
            C.JOBS[0] = jobs
            lock, n = _th.Lock(), [0]

            def trial(units):
                with lock:
                    n[0] += 1
                _time.sleep(0.01)
                return (tab.get(frozenset("".join(units)), 20), 0), lambda u: True
            C.set_pairs(6)
            kept, best = C.pair_stage("t", list("ABCDE"), (10, 0), trial, say=lambda x: None)
            res.append((kept, best, C.PAIRSTAT["tried"]))
        check("c2force pair_stage: --jobs 4 keeps what --jobs 1 keeps with the same number of trials counted (offline)",
              res[0] == res[1] and res[0][0][:2] == ["A", "B"], True)
        # (3) a trial's directory: each parallel worker has its own (pmap_trials), the serial call none
        C.JOBS[0] = 3
        seen = []
        C.pmap_trials(lambda x: seen.append(getattr(C.TLS, "sub", None)), [1, 2, 3])
        C.JOBS[0] = 1
        seen1 = []
        C.pmap_trials(lambda x: seen1.append(getattr(C.TLS, "sub", None)), [1, 2, 3])
        check("c2force pmap_trials: parallel workers have directories of their own, a serial run none (offline)",
              (len(set(seen)) == 3 and all(seen), seen1), (True, [None, None, None]))

        # (4) regions: a synthetic function of three blocks
        orig_txt = "\n".join([
            "00401000 mov eax, dword ptr [ecx + 4]", "00401003 cmp eax, 5", "00401006 jne 0x401010",
            "00401008 add eax, 1", "0040100b add eax, 2", "0040100e jmp 0x401018",
            "00401010 sub eax, 3", "00401013 sub eax, 4", "00401016 xor edx, edx",
            "00401018 mov dword ptr [ecx + 8], eax", "0040101b ret"]) + "\n"
        with _tf.TemporaryDirectory() as d:
            op = _os.path.join(d, "o.s")
            open(op, "w").write(orig_txt)
            orig = tsweep.orig_instrs(op)

            def ours(lines):
                x = tsweep.Instrs([tuple((l + " ").split(" ", 1)) for l in lines])
                x.listing = False
                return x
            base = ours(["mov eax, dword ptr [ecx + 4]", "cmp eax, 5", "jne 0x10", "add eax, 1", "add eax, 2", "jmp 0x18",
                         "sub eax, 3", "sub eax, 4", "mov edx, 0", "mov dword ptr [ecx + 8], eax", "ret"])
            R = c2fregions.Regions(base, orig)
            check("c2fregions: the blocks of the original and their classes (xor against mov: another mnemonic, so the "
                  "block is structural) (offline)",
                  (len(R.blocks), R.kind), (4, ["shape-equal", "shape-equal", "structural", "shape-equal"]))
            better = ours(["mov eax, dword ptr [ecx + 4]", "cmp eax, 5", "jne 0x10", "add eax, 1", "add eax, 2",
                           "jmp 0x18", "sub eax, 3", "sub eax, 4", "mov edx, 0", "mov dword ptr [ecx + 8], eax", "ret"])
            worse = ours(["mov ebx, dword ptr [ecx + 4]", "cmp ebx, 5", "jne 0x10", "add eax, 1", "add eax, 2",
                          "jmp 0x18", "sub eax, 3", "sub eax, 4", "mov edx, 0", "mov dword ptr [ecx + 8], eax", "ret"])
            sb, sw = R.score(better), R.score(worse)
            check("c2fregions: a register broken in a scored region raises the score; a structural region is frozen "
                  "(offline)", (sw[0] > sb[0], R.score(base) == sb), (True, True))
            lines, sm = R.lines(better)
            check("c2fregions: the report counts the regions and lists the structural span with the original's range "
                  "(offline)", (sm["regions"], sm["shape_equal"], sm["structural"], sm["spans"][0]["lo"],
                                sm["spans"][0]["hi"]), (4, 3, 1, 0x401010, 0x401016))

        # (5) cheap units: `$T` names differ by one constant -> the unit's delta; the directive text is translated
        full = ["_var$119076", "$T133296", "$T133297"]
        cheap = ["_var$119076", "$T135208", "$T135209"]
        check("c2fcheap name_delta: `$T` numbers shifted by one constant are the unit's delta (offline)",
              c2fcheap.name_delta(full, cheap), ((1912, 0), None))
        check("c2fcheap name_delta: scope numbers shifted by one constant are a delta of their own (offline)",
              c2fcheap.name_delta(["_m$118850", "_b$118900", "$T5"], ["_m$118852", "_b$118902", "$T9"]), ((4, 2), None))
        check("c2fcheap name_delta: scope numbers shifted by different amounts refuse the unit (offline)",
              c2fcheap.name_delta(["_m$118850", "_b$118900"], ["_m$118852", "_b$118903"])[0], None)
        check("c2fcheap name_delta: `$T` shifted by different amounts refuses the unit (offline)",
              c2fcheap.name_delta(full, ["_var$119076", "$T135208", "$T135300"])[0], None)

        class _U:
            kind = "pch"
            pch_at = 1
            pre = ""
            lo = hi = 0
            text = ""

            def make(self, t):
                return t

            def cl(self):
                return []

            def cl_extra(self):
                return []
        c2fcheap.ACTIVE[0] = c = c2fcheap.Cheap(_U(), __file__, "x", delta=(1912, 2))
        try:
            check("c2fcheap: directive text goes to the cheap unit's `$T` numbers and back (offline)",
                  (c2fcheap.to_cheap("corder _f $T133296 < _x$5"), c2fcheap.to_full("corder _f $T135208 < _x$7")),
                  ("corder _f $T135208 < _x$7", "corder _f $T133296 < _x$5"))
        finally:
            c2fcheap.ACTIVE[0] = None

        # (6) follow-ups: wants are collected once per pair, the icount runs sorted into the structural spans
        c2ffollow.reset()
        c2ffollow.note_conflict("_a$1", "_b$2", 8)
        c2ffollow.note_conflict("_b$2", "_a$1", 8)
        c2ffollow.note_conflict("_c$3", "_d$4", 12, ["frame=100"])
        check("c2ffollow: a skipped slot move is one want, either order of its pair; extra wants ride along (offline)",
              [w["wants"] for w in c2ffollow.WANTS], [["with:_a$1,_b$2"], ["with:_c$3,_d$4", "frame=100"]])
        c2ffollow.reset()
        spans = [dict(lo=0x401010, hi=0x401016, orig=3, ours=3, olo=0x10, ohi=0x16, first=2, last=2)]
        rep = dict(runs=[dict(kind="extra", off=0x12, items=[dict(ins="fld dword ptr [esp]", verdict="x87")],
                              verdict="x87:Schedule", line=7, src="x = y;"),
                         dict(kind="missing", va=0x401013, items=[dict(ins="mov edx, edi", verdict="lower")],
                              verdict="lower:AddrModes"),
                         dict(kind="missing", va=0x401000, items=[dict(ins="push ebx", verdict="regalloc")],
                              verdict="regalloc:callee-saved")], classes={"x87:Schedule": 1}, ours=1, orig=1)
        by, rest = c2ffollow.runs_in_spans(rep, spans)
        text = "\n".join(c2ffollow.icount_lines(rep, spans))
        check("c2ffollow: icount runs are sorted into the structural spans by original address (missing) and our offset "
              "(extra), the others reported apart (offline)",
              (sorted(by), len(rest), "structural 0x401010-0x401016" in text and "x87:Schedule" in text), ([0], 1, True))
        spans2 = [dict(lo=0x10, hi=0x1f, orig=3, ours=3), dict(lo=0x20, hi=0x2f, orig=80, ours=70),
                  dict(lo=0x30, hi=0x3f, orig=9, ours=12)]
        rep2 = dict(runs=[dict(kind="missing", va=v, items=[dict(ins="nop", verdict="v")], verdict="v")
                          for v in (0x11, 0x21, 0x31)], classes={})
        capped = c2ffollow.icount_lines(rep2, spans2, cap_spans=1)
        full = c2ffollow.icount_lines(rep2, spans2, cap_spans=None, cap_runs=None)
        heads = lambda ls: [l.split()[2] for l in ls if l.startswith("#   structural")]
        check("c2ffollow: structural spans are listed largest first; past the cap the rest are named and the full "
              "list (cap_spans=None) has every span (offline)",
              (heads(capped), "2 more structural span(s)" in capped[-1], heads(full)),
              (["0x20-0x2f"], True, ["0x20-0x2f", "0x30-0x3f", "0x10-0x1f"]))

    finally:
        C.PAIRS[:] = saved[0]
        C.PAIRSTAT.clear()
        C.PAIRSTAT.update(saved[1])
        C.DEADLINE[0] = saved[2]
        C.progress = saved[3]
        C.JOBS[:] = saved[4]


c2force_big_offline_tests()


def c2ffollow_suggest_tests():
    _sys.path.insert(0, _os.path.join(HERE, "tools"))
    import c2ffollow
    rep = {"suggest": {"runs": [{"run": 2, "line": 5, "verdict": "x87:Schedule", "candidates": [
        {"verdict": "yes", "what": "w", "name": "name2", "line": 5, "ours": 13, "bdiff": 0, "fixed_runs": [1, 2]},
        {"verdict": "no", "what": "w", "name": "swap:+", "line": 5, "ours": 12, "bdiff": 5, "fixed_runs": []}]}]}}
    got = c2ffollow.suggest_lines(rep)
    check("c2ffollow: icount --suggest edits that helped are listed, the ones that did not are not (offline)",
          (len(got), "YES name2 L5: insns 13, bdiff 0, runs fixed 2" in got[-1]), (2, True))
    check("c2ffollow: no suggest data, no lines (offline)", c2ffollow.suggest_lines({}), [])


c2ffollow_suggest_tests()
