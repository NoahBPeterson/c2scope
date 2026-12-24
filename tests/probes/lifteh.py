# lifteh.py: C++ exception handling and __try in every shape cl writes, lifted and run against the code with callees that throw
# (docs/c2/lift2il.md "Exception handling"). Needs a Python with unicorn and is skipped without one.
import os as _os, re as _re, subprocess as _sp, sys as _sys

import ehwrite as _ew
import liftforms as _lf


def _lerun(*a):
    r = _sp.run([_sys.executable, _os.path.join(HERE, "tools", "lifteh.py")] + list(a), capture_output=True, text=True, cwd=HERE)
    m = _re.search(r"(\d+) cases: (.*)$", r.stdout.strip())
    n = {k: int(c) for c, k in _re.findall(r"(\d+) (\w+)", m[2])} if m else {}
    return r.returncode, int(m[1]) if m else 0, n, r.stdout + r.stderr


_d = {}
check("ehwrite: the caught type of a type descriptor's name",
      [_ew.type_name(x, _d) for x in (".H", ".PAD", ".PAUB0@@", ".?AVexception@std@@", ".PBX")] + _ew.declare(_d, {".?AVexception@std@@": 12}),
      ["int", "char*", "::B0*", "::std::exception", "const void*", "struct B0 { char m[1]; };",
       "namespace std { class exception { public: char m[12]; }; }"])
if _os.environ.get("C2_BUILD", "14.00")[:5] in ("13.10", "14.00", "15.00"):
    if _lf.check_python():
        # (part: right, and an instruction in ten or more was in no run)
        _rc, _n, _r, _t = _lerun("run", "--jobs", "3")
        check("lifteh run: the IL finds the handler, destroys the objects and goes on as the code does",
              (_rc, _n > 80, _r.get("right", 0) + _r.get("part", 0) == _n, _r.get("part", 0) < 9), (0, True, True, True))
        _rc, _n, _r, _t = _lerun("run", "--cpp", "--jobs", "3")
        check("lifteh run --cpp: the recompiled C++ logs and returns what the original does, whatever is thrown",
              (_rc, _n > 80, _r.get("right", 0) + _r.get("known", 0) == _n, _r.get("known", 0) < 2), (0, True, True, True))
    else:
        skip("lifteh run (2 checks)", "no Python with unicorn (uv sync --extra liftcheck, or LIFTCHECK_PYTHON)")
