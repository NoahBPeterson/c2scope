# liftforms.py: every instruction form cl can write, lifted and run against the code (docs/c2/lift2il.md "Every
# instruction form"). The listing needs only c2.dll; the runs need a Python with unicorn and are skipped without one.
import os as _os, re as _re, subprocess as _sp, sys as _sys

import liftforms as _lf


def _lfrun(*a):
    r = _sp.run([_sys.executable, _os.path.join(HERE, "tools", "liftforms.py")] + list(a), capture_output=True, text=True, cwd=HERE)
    return r.returncode, r.stdout + r.stderr


_dll = _os.path.join(HERE, "work", "toolchain", "vs2005", "VC", "Bin", "c2.dll")
if _os.environ.get("C2_BUILD", "14.00").startswith("14.00.5") or _os.environ.get("C2_BUILD", "14.00") == "14.00":
    if _os.path.exists(_dll):
        _rc, _t = _lfrun("list")
        check("liftforms list: every name of c2's instruction table has a case or a reason (0 MISSING)",
              (_rc, bool(_re.search(r"(?m)^ *0  MISSING", _t))), (0, True))
    if _lf.check_python():
        _rc, _t = _lfrun("run", "--jobs", "3")
        _m = _re.search(r"(\d+) forms: (\d+) right(.*)", _t)
        check("liftforms run: the IL of every form does what the instructions do",
              (_rc, bool(_m) and _m[1] == _m[2], bool(_m) and int(_m[1]) > 5000), (0, True, True))
        # a slice of the whole way (IL -> C++ -> cl -> run): an unsigned shift in memory, float selects, NaN compares, a few
        # intrinsics
        _rc, _t = _lfrun("run", "--cpp", "--jobs", "3", "--only", r"^(shr|fcmov|minsd|maxsd|fchs|fistp|rcl|xorpd)[^/]*$|^ucomisd xmm,xmm / set|^cpuid|^rdmsr|^in r8|^pushfd|^lock bt|^cmpltss|^bsf r32,r32|^fcomip? sti / set")
        _m = _re.search(r"(\d+) forms through C\+\+ and back: (\d+) right", _t)
        check("liftforms run --cpp: the recompiled C++ does what the instructions do",
              (_rc, bool(_m) and _m[1] == _m[2], bool(_m) and int(_m[1]) > 30), (0, True, True))
    else:
        skip("liftforms run (2 checks)", "no Python with unicorn (uv sync --extra liftcheck, or LIFTCHECK_PYTHON)")
