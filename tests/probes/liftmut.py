# liftmut.py: ILs with one line changed: the checker (ilcheck.py) must notice each (docs/c2/lift2il.md "What the checker
# compares"). Needs a Python with unicorn and is skipped without one.
import os as _os, re as _re, subprocess as _sp, sys as _sys

import liftforms as _lf

if _os.environ.get("C2_BUILD", "14.00").startswith("14.00.5") or _os.environ.get("C2_BUILD", "14.00") == "14.00":
    if _os.path.exists(_os.path.join(HERE, "work", "toolchain", "vs2005", "VC", "Bin", "c2.dll")) and _lf.check_python():
        # (a call, a copy constructor, a store, an argument left out; an offset, a constant, a local, a condition changed)
        _r = _sp.run([_sys.executable, _os.path.join(HERE, "tools", "liftmut.py"), "run"], capture_output=True, text=True, cwd=HERE)
        _m = _re.search(r"(\d+) changes of \d+ functions: (\d+) noticed", _r.stdout)
        check("liftmut run: the checker notices every change, and passes the ILs as they were",
              (_r.returncode, bool(_m) and _m[1] == _m[2], bool(_m) and int(_m[1]) > 40), (0, True, True))
    else:
        skip("liftmut run", "no Python with unicorn (uv sync --extra liftcheck, or LIFTCHECK_PYTHON)")
