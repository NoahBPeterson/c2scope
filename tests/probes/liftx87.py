# liftx87.py: x87 values that live across jumps and calls, lifted and run against the code (docs/c2/lift2il.md "x87 values
# across jumps and calls"). Needs a Python with unicorn and is skipped without one.
import os as _os, re as _re, subprocess as _sp, sys as _sys

import liftforms as _lf
import x87flow as _xf


def _lxrun(*a):
    r = _sp.run([_sys.executable, _os.path.join(HERE, "tools", "liftx87.py")] + list(a), capture_output=True, text=True, cwd=HERE)
    return r.returncode, r.stdout + r.stderr


# the depth of the stack: `fld; L: fadd; jne L; call f; fstp; ret` with f unknown: one value, on the stack at L; f leaves none
_eff = [("x", 0, 1), ("x", 1, 0), ("x", 0, 0), ("c", None), ("x", 1, -1), ("r",)]
_R = _xf.depths(_eff, [[1], [2], [1, 3], [4], [5], []], lambda k: (0, None))
check("x87flow: the depth before each instruction, a call that leaves nothing", (_R.d, _R.result), ([0, 1, 1, 1, 1, 0], {3: False}))
# the same without the fld before the call: the fstp after it takes f's result
_R = _xf.depths([("c", None), ("x", 1, -1), ("r",)], [[1], [2], []], lambda k: (0, None))
check("x87flow: a value taken after a call that nothing else put there is the call's", (_R.d, _R.result), ([0, 1, 0], {0: True}))
if _os.environ.get("C2_BUILD", "14.00").startswith("14.00.5") or _os.environ.get("C2_BUILD", "14.00") == "14.00":
    if _lf.check_python():
        _rc, _t = _lxrun("run", "--jobs", "3")
        _m = _re.search(r"(\d+) cases: (\d+) right", _t)
        check("liftx87 run: the IL of every shape does what the instructions do",
              (_rc, bool(_m) and _m[1] == _m[2], bool(_m) and int(_m[1]) >= 300), (0, True, True))
        # a slice of the whole way (IL -> C++ -> cl -> run): jumps back, a value popped on one edge, calls in calls' arguments
        _rc, _t = _lxrun("run", "--cpp", "--jobs", "3", "--only", r"^asm|^(loop, (newton|three rotated|entered)|calls nested|call, two results|pow|sqrt).*\[O[12]\]$")
        _m = _re.search(r"(\d+) cases through C\+\+ and back: (\d+) right", _t)
        check("liftx87 run --cpp: the recompiled C++ does what the instructions do",
              (_rc, bool(_m) and _m[1] == _m[2], bool(_m) and int(_m[1]) > 40), (0, True, True))
    else:
        skip("liftx87 run (2 checks)", "no Python with unicorn (uv sync --extra liftcheck, or LIFTCHECK_PYTHON)")
