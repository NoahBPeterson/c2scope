#!/usr/bin/env python3
"""Targeted regression suite for VC6 SP5 Stock (C2.DLL 12.00.8966).

Covers synthetic fixtures only: il, regs + rasim --predict, slots (ESP /O2 /Oy
and EBP /O2 /Oy-) + slotwant, sched (/G5 and /G6, Rust & Python) + schedwant,
scratch + rasim scratch, and symkeys (keys + levers).
"""
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TOOLS = os.path.join(HERE, "tools")
EH = os.path.join(HERE, "tests", "data", "eh_helpers.cpp")
SLOTS = os.path.join(HERE, "tests", "data", "slots.c")
RASIM = os.path.join(HERE, "tools", "c2rs", "target", "release", "rasim" + (".exe" if os.name == "nt" else ""))

ENV = dict(os.environ, C2_BUILD="12.00.8966", C2TRACE_REMOTE="0")
ENV["PATH"] = os.path.join(HERE, "bin") + os.pathsep + ENV.get("PATH", "")
TMP_BASE = os.path.join(HERE, "work", "tmp")
os.makedirs(TMP_BASE, exist_ok=True)
ENV.setdefault("TMPDIR", TMP_BASE)

results = []


def run_tool(argv, extra_env=None):
    env = dict(ENV)
    if extra_env:
        env.update(extra_env)
    return subprocess.run(argv, capture_output=True, text=True, cwd=HERE, env=env)


def check(name, got, want):
    ok = got == want
    results.append(ok)
    status = "ok" if ok else "FAIL"
    print(f"  {name:<66} {status}")
    if not ok:
        print(f"    got : {got!r}")
        print(f"    want: {want!r}")


def main():
    if not os.path.isdir(os.path.join(HERE, "work", "toolchain", "c2-12.00.8966-trace")):
        print("skipped: the traced 12.00.8966 toolchain is not set up (tools/c2build.py setup --c2 12.00.8966 --from DIR)")
        return 0
    d = tempfile.mkdtemp(prefix="t8966_", dir=TMP_BASE)

    # 1. il
    r = run_tool([sys.executable, os.path.join(TOOLS, "c2trace.py"), "il", EH, "--func", "?eA@@",
                  "--at", "@GrgIdentifyCandidates@4", "--count", "OPCALL", "--", "/TP", "/MT", "/GX", "/O2"])
    m = re.search(r"@GrgIdentifyCandidates@4\s+(\d+)", r.stdout)
    check("il: ?eA@@ OPCALL count at @GrgIdentifyCandidates@4 == 7", (r.returncode, int(m.group(1)) if m else None), (0, 7))

    # 2. regs + rasim check --predict
    ea_snap = os.path.join(d, "ea_regs.json")
    r = run_tool([sys.executable, os.path.join(TOOLS, "c2regs.py"), EH, "--func", "?eA@@",
                  "--export", ea_snap, "--", "/TP", "/MT", "/GX", "/O2"])
    check("regs: ?eA@@ trace & export ok", (r.returncode, os.path.isfile(ea_snap)), (0, True))
    rp = run_tool([RASIM, "check", ea_snap, "--predict"])
    m = re.search(r"state: (\d+) places", rp.stdout)
    check("rasim check --predict (?eA@@): 0 state diffs", (rp.returncode, m.group(1) if m else None), (0, "0"))

    # 3. slots (ESP /O2 /Oy and EBP /O2 /Oy-) + slotwant
    for tag, flags in (("ESP /O2 /Oy", ["/O2", "/Oy"]), ("EBP /O2 /Oy-", ["/O2", "/Oy-"])):
        r = run_tool([sys.executable, os.path.join(TOOLS, "c2slots.py"), SLOTS, "--func", "_", "--all",
                      "--quiet", "--", *flags])
        rows = dict(re.findall(r"^# (_\w+): .*; model: (\S+)", r.stdout, re.M))
        check(f"slots ({tag}): 6/6 exact on slots.c", (r.returncode, len(rows), set(rows.values())), (0, 6, {"exact"}))

    sw = run_tool([sys.executable, os.path.join(TOOLS, "slotwant.py"), SLOTS, "--func", "_share",
                   "--want", "apart:_a,_b", "--max-compiles", "0", "--", "/O2", "/Oy"])
    check("slotwant (_share apart:_a,_b): finds conf+:_a,_b model edit",
          (sw.returncode, "model exact" in sw.stdout,
           bool(re.search(r"conf\+:#\d+,#\d+\s+\(_a\S*, _b\S*\)", sw.stdout))),
          (0, True, True))

    # 4. sched (/G5 and /G6, Rust & Python) + schedwant
    for cpu_tag, flags in (("G5", ["/TP", "/MT", "/GX", "/O2"]),
                           ("G6", ["/TP", "/MT", "/GX", "/O2", "/Oy", "/G6"])):
        rs = run_tool([sys.executable, os.path.join(TOOLS, "c2sched.py"), EH, "--func", "?eA@@", "--verify", "--", *flags])
        py = run_tool([sys.executable, os.path.join(TOOLS, "c2sched.py"), EH, "--func", "?eA@@", "--verify", "--", *flags],
                      extra_env={"C2SCOPE_PY": "1"})
        ok_44 = ("44 of 44 nodes match" in rs.stdout and "44 of 44 picks match" in rs.stdout)
        check(f"sched ({cpu_tag}): rule 5/6/7 44/44 and Rust == Python",
              (rs.returncode, py.returncode, ok_44, rs.stdout == py.stdout), (0, 0, True, True))

    for label, src, func, fl in (
        ("schedwant.cpp", os.path.join(HERE, "tests", "data", "schedwant.cpp"), "?kcopy@", ["/TP", "/O2"]),
        ("schedbreak.cpp", os.path.join(HERE, "tests", "data", "schedbreak.cpp"), "?take2@Table@", ["/TP", "/O2"]),
    ):
        sw = run_tool([sys.executable, os.path.join(TOOLS, "schedwant.py"), src, "--func", func,
                       "--region", "0", "--want-lex", "1", "--", *fl])
        check(f"schedwant ({label}): replayed (= traced)", (sw.returncode, "(= traced)" in sw.stdout), (0, True))

    # 5. scratch + rasim scratch
    sc_snap = os.path.join(d, "ea_scratch.json")
    r = run_tool([sys.executable, os.path.join(TOOLS, "c2scratch.py"), EH, "--func", "?eA@@",
                  "--why", "--export", sc_snap, "--", "/TP", "/MT", "/GX", "/O2"])
    rs = run_tool([RASIM, "scratch", sc_snap])
    m = re.search(r"scratch: (\d+) of (\d+) integer picks predicted .*cursor right at (\d+) of \d+; (\d+) not modelled", rs.stdout)
    check("scratch + rasim scratch (?eA@@): 7/7 picks & cursors predicted",
          (r.returncode, rs.returncode, m.groups() if m else None), (0, 0, ("7", "7", "7", "0")))

    # 6. symkeys (keys + levers)
    sk = run_tool([sys.executable, os.path.join(TOOLS, "symkeys.py"), "keys",
                   os.path.join(HERE, "tests", "data", "symkeys.cpp"), "--", "/TP", "/MT", "/GS", "/EHsc", "/Gy"])
    reps = re.findall(r"replay: (\d+)/(\d+) keys reproduced", sk.stdout)
    check("symkeys: 6/6 functions in symkeys.cpp replay 100%",
          (sk.returncode, len(reps), all(a == b for a, b in reps)), (0, 6, True))

    lev = run_tool([sys.executable, os.path.join(TOOLS, "symkeys.py"), "levers",
                    os.path.join(HERE, "tests", "data", "symkeys_lev.cpp"),
                    "--func", "?kh@", "--var", "_s@8", "--above", "6", "--classes", "frame", "--top", "5"])
    # one edit in the helper sq2's body reaches all three expansions, as on 13.00.9044
    check("symkeys levers (?kh@): finds frame edits, named by expansion",
          (lev.returncode, "sub:frame@_s@sq2#1:1|sub:frame@_s@sq2#2:1|sub:frame@_s@sq2#3:1" in lev.stdout), (0, True))

    passed = sum(results)
    total = len(results)
    print(f"\n{passed} of {total} passed")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
