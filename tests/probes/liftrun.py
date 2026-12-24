# liftrun.py: the lifted C++, compiled, runs beside the original (docs/c2/lift2il.md "Does the C++ do the same?").
# Synthetic functions: one per kind of wrong C++ the tool found in il2c_lift and its passes, then ten seeded bugs.
# Needs a Python with unicorn; skipped without one.
import json as _json, os as _os, re as _re, subprocess as _sp, sys as _sys, tempfile as _tmp

import liftforms as _lf
import eh_scopes as _eh

_LR_SRC = r"""
extern "C" {
long _InterlockedExchange(long volatile*, long); char* strcpy(char*, const char*); char* strcat(char*, const char*);
}
#pragma intrinsic(_InterlockedExchange, strcpy, strcat)
extern "C" {
int _fltused = 0;
__declspec(dllexport) int g_n; __declspec(dllexport) float g_f;
struct V { virtual int a(int); virtual int b(int, int); virtual void c(void*); int x; };
struct P3 { float x, y, z; };
struct Box { float lo; int kind; float hi; };
__declspec(noinline) void h_box(Box* b) { g_n += b->kind; b->hi += b->lo; }
__declspec(noinline) int h_get(int k) { return g_n * k + 7; }
__declspec(noinline) void h_put(char* s, int n) { while (n--) g_n += s[n]; }
/* 0: a local object filled again for the second call, which alone reads that (a dead store to a plain local) */
void f0000(float a, float b) { Box k; k.lo = a; k.hi = b; k.kind = 1; h_box(&k); g_f = k.hi; k.lo = b; k.hi = a; k.kind = 2; h_box(&k); }
/* 1: the vtable read before the call made for the argument */
int f0001(V* p, V* q) { return p->b(q->a(3), h_get(5)); }
/* 2: the argument's call made first, by a statement of its own */
int f0002(V* p, V* q) { int t = q->a(3); g_n = 0; return p->a(t); }
/* 3: a buffer and the pointer to it, one object */
struct Str { int room[4]; int* p; int n; };
__declspec(noinline) void h_str(Str* s) { g_n += s->p[0] + s->n; }
void f0003(int c) { Str s; s.p = s.room; s.n = 0; s.room[0] = c; h_str(&s); h_str(&s); }
/* 4: an array indexed by a variable and by constants */
int f0004(int* v) { int n[2], i; for (i = 0; i < 2; i++) n[i] = h_get(v[i]); if (n[0] < n[1]) return n[0]; i = v[2] & 1; n[1 - i] -= n[i]; v[3] = n[1]; return n[i]; }
/* 5: a vector filled for each of three calls, the last a virtual one */
void f0005(V* p, P3* a, P3* b) { P3 t; t.x = a->x; t.y = b->y; t.z = a->z; p->c(&t); t.x = b->x; t.y = a->y; t.z = b->z; p->c(&t);
    t.x = -a->x; t.y = -a->y; t.z = -b->z; p->c(&t); }
/* 6..9: plain code for the seeded bugs */
int f0006(int* p, int n) { int s = 0, i; for (i = 0; i < n; i++) { if (p[i] < 10) s += p[i]; else p[i] = s; } return s; }
int f0007(V* p, int a, int b) { if (a == b) { p->x = a; return h_get(a); } p->x = b - a; return p->b(a, b); }
unsigned f0008(unsigned a, unsigned b) { g_n = a & 0xff; return (a >> 3) + (b & 15) * 5; }
float f0009(float* a, float b) { a[1] = a[0] * b; return a[2] - b; }
/* 10: a parameter read whole and by one of its halves */
int f0010(int a, int b) { int t; if (b == 5) g_n = a; t = *(int*)((char*)&b + 2) & 0x7ff8; if ((short)t == 0x7ff8) return 3; return (b & 0x7ffff) + a; }
/* 11: a vector a callee fills, changed here on some paths before it is read */
__declspec(noinline) void h_vec(P3* v, int k) { v->x = (float)k; v->y = v->x + 1; v->z = v->x + 2; }
void f0011(P3* o, int n, int c) { do { P3 t; h_vec(&t, n); if (c) { t.x *= 3; t.y *= 3; t.z *= 3; } o->x += t.x; o->y += t.y; o->z += t.z; } while (--n); }
/* 12: a buffer larger than the block copied into it */
void f0012(int c) { int r[16]; char* b = (char*)r; strcpy(b, "a text of twenty-odd bytes"); if (c) strcat(b, ", and another one behind it"); h_put(b, 50); }
/* 13: an array of structures that a pointer walks */
struct L3 { int prev, next, at; };
int f0013(int* v, int n) { L3 t[16]; int i, k = 0; for (i = 0; i < n; i++) { t[i].prev = -1; t[i].next = v[i]; t[i].at = i * 5; }
    for (i = 0; i < n; i++) k += t[v[i] & 7].at; t[k & 7].prev = k; return t[1].prev + t[0].next; }
/* 14: a member set with `xchg` between plain ones */
struct Ref { int id; long refs; int x; int y; };
__declspec(noinline) void h_ref(Ref* q) { g_n += q->id + q->refs + q->x * 3 + q->y; }
void f0014(int a) { Ref q; q.id = 9; q.y = 4; _InterlockedExchange(&q.refs, 0); q.x = a; h_ref(&q); }
}
"""
# (function, what to change in its lifted text, into what): each must be caught
_LR_BUGS = [
    ("a store left out", 7, r"(?m)^ +\*\(int\*\)\([^=\n]*\) = [^\n]*;\n", ""),
    ("a compare the wrong way", 7, r" == ", " != "),
    ("< for <=", 6, r"< \(int\)10\b", "<= (int)10"),
    ("a constant one off", 8, r"\(int\)15\b|\(unsigned int\)15\b|\b15\b", "14"),
    ("another shift", 8, r">> (\(\w+(?: \w+)?\))?3", r">> \g<1>4"),
    ("another virtual function", 7, r"( +virtual \w+ s0\(\);)", r"\1 virtual void s_();"),
    ("two arguments swapped", 0, r"= a4;", "= a8;"),
    ("another member", 9, r"\+ 8\)", "+ 12)"),
    ("the sign of a float", 9, r" - ", " + "),
    ("a call left out", 0, r"(?m)^ +(?:t\d+ = [^\n]*)?FUN_\w+\([^\n]*\);\n", ""),
]


def _lr(*a):
    r = _sp.run([_sys.executable, _os.path.join(HERE, "tools", "liftrun.py")] + list(a), capture_output=True, text=True, cwd=HERE)
    return r.returncode, r.stdout + r.stderr


# a slot filled before the object is declared, then used as the object's member: two variables (eh_scopes.two_places)
_T = """struct G4_00401000 {
    int v_l28[4];
    __forceinline ~G4_00401000() { }
};
int __cdecl FUN_00401000(int a4)
{
    int v_l28[4];
    (*(int*)&v_l28[3]) = (int)(a4);
    {
        G4_00401000 o4;
        FUN_00402000((int)&o4.v_l28);
    }
    return 0;
}
"""
check("eh_scopes: an object's slot filled outside its scope is seen", (_eh.two_places(_T), _eh.two_places(
    _T.replace("    (*(int*)&v_l28[3]) = (int)(a4);\n", "").replace("    int v_l28[4];\n    {", "    {"))), (True, False))

# `t1 = a8;` read back after a constructor's call: no statement where t1 is a8 all the time
class _S: pass
_s = _S(); _s.lines = ["    t1 = (int)((int)(a8));", "    t1 = (int)(t1 + (int)100);", "    *(int*)&(a8) = (int)(t1);"]
_same = [_eh.Scopes.same_var(_s, "t1", "a8")]
_s.lines = _s.lines[:2]
_same.append(_eh.Scopes.same_var(_s, "t1", "a8"))
check("eh_scopes: a variable that is the parameter all the time", _same, [True, False])

if _os.environ.get("C2_BUILD", "14.00").startswith("14.00") and _lf.check_python():
    with _tmp.TemporaryDirectory() as _d:
        _lf.source = lambda names: _LR_SRC
        _img, _corp = _lf.build(["f%d" % k for k in range(15)], _d)
        _t = open(_corp).read().replace('"c2": "15.00"', '"c2": "14.00"', 1)
        open(_corp, "w").write(_t)
        _vas = [x["va"] for x in map(_json.loads, _t.splitlines()[1:])]
        _rc, _o = _lr(_corp, "--va", ",".join(_vas), "--out", _d + "/a", "--jobs", "3")
        _v = {r["va"]: r for r in map(_json.loads, open(_d + "/a/out.jsonl"))} if _os.path.exists(_d + "/a/out.jsonl") else {}
        for _k, _n in enumerate(("members only a callee reads", "a vtable read before the argument's call", "the argument's call first",
                                 "a buffer and the pointer to it", "an array indexed by a variable", "an object filled for three calls",
                                 "a loop", "two ways out", "unsigned arithmetic", "floats",
                                 "a parameter read by halves", "a vector a callee fills", "a buffer and what follows the copy",
                                 "an array of structures", "a member set with xchg")):
            _r = _v.get(_vas[_k], {})
            check("liftrun: the lifted C++ does the same: " + _n, (_r.get("verdict"), _r.get("msg")), ("agrees", None))
        _texts, _names, _left = [], [], list(_LR_BUGS)
        while _left:                                    # one text a function and run
            _one, _rest = {}, []
            for _b in _left:
                _va = _vas[_b[1]]
                _src = open("%s/a/%s.0.cpp" % (_d, _va)).read()
                _at = _src.rindex("\n{\n")
                _new = _re.sub(_b[2], _b[3], _src, count=1) if "virtual" in _b[2] else _src[:_at] + _re.sub(_b[2], _b[3], _src[_at:], count=1)
                if _va in _one:
                    _rest.append(_b)
                elif _new == _src:
                    check("liftrun: seeded bug has its place in the text: " + _b[0], False, True)
                else:
                    _one[_va] = (_b[0], _new)
            _texts.append(_one)
            _left = _rest
        for _k, _one in enumerate(_texts):
            _json.dump({v: t for v, (_n, t) in _one.items()}, open(_d + "/t.json", "w"))
            _lr(_corp, "--va", ",".join(_one), "--out", "%s/b%d" % (_d, _k), "--texts", _d + "/t.json", "--jobs", "3")
            _v = {r["va"]: r for r in map(_json.loads, open("%s/b%d/out.jsonl" % (_d, _k)))}
            for _va, (_n, _x) in sorted(_one.items()):
                check("liftrun: caught: " + _n, _v.get(_va, {}).get("verdict"), "wrong")
else:
    skip("liftrun runs (25 checks)", "14.00 and a Python with unicorn (uv sync --extra liftcheck, or LIFTCHECK_PYTHON)")
