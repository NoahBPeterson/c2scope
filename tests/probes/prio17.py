# The prio derive on cl 17.00 (tools/derive_prio.py; docs/c2/c2force.md "cl 17.00: the prio derive"). Offline: the
# order rule as NColPrioritizeCandidates / NColColPriorityCompare have it, against the traced priorities of
# tests/data/ncol. Live, both compilers: levers.cpp's swap1 against an original made by forcing s ahead of p
# (tests/data/prio17/swap1_x64.s, swap1_x86.s: `prio swap1 s 2` / `5`); p and s have equal priorities, so the
# lifetime index decides, and one prio line stands for both registers. Skipped when the traced 17.00 is not set up.
import glob as _glob, gzip as _gzip, json as _json, re as _re, subprocess as _sp, sys as _sys, tempfile as _tf
_sys.path.insert(0, os.path.join(HERE, "tools"))
import c2sched_x64 as _s17
import derive_prio as _dp


def prio17_offline_tests():
    n = same = 0
    for p in sorted(_glob.glob(os.path.join(HERE, "tests", "data", "ncol", "**", "*.json*"), recursive=True)):
        if {"il", "ilpre"} & set(os.path.normpath(p).split(os.sep)):
            continue
        d = _json.load(_gzip.open(p) if p.endswith(".gz") else open(p))
        for f in d["functions"]:
            for c in f["cands"] if f.get("state") else []:
                v = _dp.prio_src(c, f["state"]) if c.get("prio") is not None else None
                if v is not None:
                    n += 1
                    same += v == _dp.s32(c["prio"])
    check("prio17: NColPrioritizeCandidates' priority (one appearance cursor, 32-bit) = the traced L+0x48",
          (n, same), (3221, 3206))
    check("prio17: NColColPriorityCompare: higher priority first, ties by the lower lifetime index, a 32-bit difference",
          (_dp.compare((5, 3), (4, 1)) < 0, _dp.compare((4, 1), (4, 3)) < 0, _dp.compare((0x7fffffff, 0), (-2, 1)) > 0),
          (True, True, True))
    rec = dict(func="f", nf=0, cands=[dict(name="p", prio=10, regions=[dict(reg="rdi", first=1, last=9)]),
                                      dict(name="s", prio=10, regions=[dict(reg="rsi", first=2, last=9)])])
    props = _dp.proposals(rec, {"rdi": "rsi", "rsi": "rdi"})
    check("prio17: a swap of two registers is one proposal: s ahead of p", props[0][0] if props else None, "prio f s 0")


def prio17_live_tests():
    if not _s17.have_c2_1700():
        skip("prio17: the prio derive on swap1", "the 17.00 x64 traced toolchain is not set up here")
        return
    src = os.path.join(HERE, "tests", "data", "ncol_levers", "levers.cpp")
    for build, s, want in (("17.00", "x64", "prio ?swap1@@YAHPEAH0H@Z s$1 2"),
                           ("17.00-x86", "x86", "prio ?swap1@@YAHPAH0H@Z _s$1 5")):
        r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "derive_prio.py"), "--c2", build, src, "--func",
                     "swap1", "--asm-vs", os.path.join(HERE, "tests", "data", "prio17", "swap1_%s.s" % s),
                     "--keep", _tf.mkdtemp(), "--", "/O2", "/EHsc"], capture_output=True, text=True, cwd=HERE)
        lines = [ln for ln in r.stdout.splitlines() if ln.startswith("prio ")]
        m = _re.search(r"-> prio edits (\d+) mapcost (\d+)", r.stdout)
        check("prio17 %s: swap1 against s forced ahead of p: one prio line, edits 0 (rc 0)" % s,
              (lines, m.groups() if m else None, r.returncode), ([want], ("0", "0"), 0))
        check("prio17 %s: the line is read as the lifetime-index tie of NColColPriorityCompare" % s,
              "tied; the lifetime index decides" in r.stdout, True)


prio17_offline_tests()
prio17_live_tests()
