# liftcalls.py: every way cl passes values between functions, both sides lifted and run together (docs/c2/lift2il.md "Every
# way of passing values"). Needs a Python with unicorn and is skipped without one.
import os as _os, re as _re, subprocess as _sp, sys as _sys

import liftforms as _lf


def _lcrun(*a):
    r = _sp.run([_sys.executable, _os.path.join(HERE, "tools", "liftcalls.py")] + list(a), capture_output=True, text=True, cwd=HERE)
    return r.returncode, r.stdout + r.stderr


if _os.environ.get("C2_BUILD", "14.00").startswith("14.00.5") or _os.environ.get("C2_BUILD", "14.00") == "14.00":
    if _os.path.exists(_os.path.join(HERE, "work", "toolchain", "vs2005", "VC", "Bin", "c2.dll")) and _lf.check_python():
        # (0: every pair is right but the ones the tool lists with a reason, and each of those still fails)
        _rc, _t = _lcrun("run", "--jobs", "3")
        _m = _re.search(r"(\d+) cases: (\d+) right(?:, (\d+) known)?$", _t.strip())
        check("liftcalls run: the caller's IL and its callee's do together what the code does",
              (_rc, bool(_m) and int(_m[1]) == int(_m[2]) + int(_m[3] or 0), bool(_m) and int(_m[1]) > 500, bool(_m) and int(_m[3] or 0) < 12),
              (0, True, True, True))
        # a slice of the whole way (IL -> C++ -> cl -> run): one of each convention, 64-bit and float results, a thunk
        _rc, _t = _lcrun("run", "--cpp", "--jobs", "3", "--only", r"^(cdecl|stdcall|fastcall|thiscall)\((i,i|i,d,b|s8)\)$|^result (edx:eax|st0)|^jmp f, .* 2$|^g\(f|^a 64-bit and|^push 100")
        _m = _re.search(r"(\d+) functions through C\+\+ and back: (\d+) right", _t)
        check("liftcalls run --cpp: the recompiled C++ of either side works with the original other side",
              (_rc, bool(_m) and _m[1] == _m[2], bool(_m) and int(_m[1]) > 30), (0, True, True))
    else:
        skip("liftcalls run (2 checks)", "no Python with unicorn (uv sync --extra liftcheck, or LIFTCHECK_PYTHON)")
