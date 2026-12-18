# The oracle ladder on cl 17.00 x64 (docs/c2/c2force.md "x64: the oracle ladder"): force64.cpp's sum64 against an
# original made by forcing s into rbx (tests/data/ladder17/sum64_rbx.s): the one region is a register difference,
# exact on the register rung. Skipped when the x64 traced toolchain is not set up.
import subprocess as _sp, sys as _sys, tempfile as _tf
_sys.path.insert(0, os.path.join(HERE, "tools"))
import c2sched17 as _s17


def ladder17_tests():
    if not _s17.have_c2_1700():
        skip("ladder17: the oracle ladder's region classes", "the 17.00 x64 traced toolchain is not set up here")
        return
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "c2ladder17.py"),
                 os.path.join(HERE, "tests", "data", "c2force", "force64.cpp"), "--func", "sum64",
                 "--asm-vs", os.path.join(HERE, "tests", "data", "ladder17", "sum64_rbx.s"), "--keep", _tf.mkdtemp(),
                 "--", "/O2"], capture_output=True, text=True, cwd=HERE)
    rows = [ln.split() for ln in r.stdout.splitlines() if ln.startswith("R0 ")]
    check("ladder17: R0 differs on the stock rung, none left on the register rung, class register",
          (rows[0][2] != "0", rows[0][3], rows[0][-1]) if rows else None, (True, "0", "register"))


def levers17_tests():
    if not _s17.have_c2_1700():
        skip("levers17: realize's statement-shape levers on x64", "the 17.00 x64 traced toolchain is not set up here")
        return
    r = _sp.run([_sys.executable, os.path.join(HERE, "tools", "realize.py"), "--c2", "17.00", "edit",
                 os.path.join(HERE, "tests", "data", "levers17", "rel.cpp"), "--func", "Rel", "before:s:t", "+app:o:1",
                 "--constructs", "condsplit,ordercalls,scopeend,singleexit", "--list", "--keep", _tf.mkdtemp(),
                 "--", "/O2", "/GS-"], capture_output=True, text=True, cwd=HERE)
    fams = {ln.split()[0] for ln in r.stdout.splitlines() if ln.startswith("  ")}
    check("levers17: the four statement-shape levers are offered for before:s:t / +app:o:1",
          sorted(fams & {"condsplit", "ordercalls", "scopeend", "singleexit"}),
          ["condsplit", "ordercalls", "scopeend", "singleexit"])


ladder17_tests()
levers17_tests()
