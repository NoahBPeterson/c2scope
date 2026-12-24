# stubregs.py / calleebody.py: the body a callee gets in its caller's unit changes the registers the original's callee
# changes (cl keeps values in the others across the call); lift2il: a copy's count that depends on the path
sys.path.insert(0, os.path.join(HERE, "tools"))
import itertools as _it, os as _os, tempfile as _tmp
import calleebody as _cb, clbatch as _clb, stubregs as _sr
from coff import Object as _Ob

_H = 'extern "C" { extern int il2c_sink; extern void* il2c_kept; void il2c_ext(int); void other(int); }\n'
_sets = [frozenset(x) for n in range(4) for x in _it.combinations(("eax", "ecx", "edx"), n) if "eax" in x or not n]
_kinds = {"reads": ('extern "C" void __cdecl FUN_00402000(unsigned int);', ("func", 0, "void", "__cdecl", ["unsigned int"]), ([("yes", "no", False, False)], False, False, False, [], [], [])),
          "stores": ('extern "C" int __cdecl FUN_00402000(unsigned int, unsigned int);', ("func", 0, "int", "__cdecl", ["unsigned int"] * 2),
                     ([("no", "yes", False, False), ("yes", "no", True, False)], False, False, False, [], [], [])),
          "calls": ('extern "C" int __cdecl FUN_00402000(unsigned int);', ("func", 0, "int", "__cdecl", ["unsigned int"]), ([("no", "no", False, False)], True, False, False, [], [], []))}
with _tmp.TemporaryDirectory(dir=_os.environ.get("TMPDIR")) as _d:
    _jobs = []
    for (_k, (_decl, _dd, _sm)), _m, _f in _it.product(_kinds.items(), _sets, ("/O2 /Gy /TP", "/O1 /Gy /TP")):
        _b = _cb.body((_dd[0], _decl) + _dd[2:], "", _sm, _m)
        _p = "%s/%s_%s_%s.cpp" % (_d, _k, "".join(sorted(x[1] for x in _m)), _f[2])
        open(_p, "w").write(_H + _b[0] + "\n" + _b[1] + "\n")
        _jobs.append((_p, _f, "stubregs_" + _os.path.basename(_p)[:-4], _m))
    for (_p, _f, _t, _m), (_o, _log) in zip(_jobs, _clb.compile_many([j[:3] for j in _jobs])):
        check("a body made to change %s does: %s" % (",".join(sorted(_m)) or "nothing", _t[9:]),
              _sr.lost(_Ob(_o), {"00402000": _m}) if _o else _log[-300:], {})
    _p = _d + "/plain.cpp"
    open(_p, "w").write(_H + "__declspec(noinline) int __cdecl FUN_00402000(int* p) { return *p; }\n"
                        "__declspec(noinline) void __cdecl FUN_00403000(int p) { other(p); }\n"
                        "__declspec(noinline) int __cdecl FUN_00404000(int* p) { return FUN_00402000(p) + 1; }\n")
    _o = _Ob(_clb.compile_many([(_p, "/O2 /Gy /TP", "stubregs_plain")])[0][0])
    check("a body that leaves registers alone is named, one that calls what is not known changes all",
          _sr.lost(_o, {"00402000": {"eax", "edx"}, "00403000": {"eax", "ecx", "edx"}, "00404000": {"eax", "ecx", "edx"}}),
          {"00402000": ["edx"], "00404000": ["ecx", "edx"]})
