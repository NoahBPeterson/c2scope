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
/* 15: an object with a copy constructor built where the call's argument lies */
struct Own { int* p; int n; Own(const Own& o); };
__declspec(noinline) Own::Own(const Own& o) : p(o.p), n(o.n + 1) { g_n++; }
__declspec(noinline) int h_own(Own o, int k) { return o.n * k + (o.p != 0); }
int f0015(Own* a, int k) { int r = h_own(*a, k); return r + h_own(*a, g_n); }
/* 16: a sum kept on the x87 stack over a call, stored as a float at the end */
__declspec(noinline) void h_two(float* v) { g_f = v[0] + v[1]; }
float f0016(float* v, float b) { float s = v[0] * b + v[1] * v[2]; h_two(v); s = s * v[1] - b; v[3] = s; return s + v[0]; }
/* 17: 64-bit results compared, and the low half used alone */
__declspec(noinline) __int64 h_big(int k) { return (__int64)g_n * k + 1; }
int f0017(int* p, int k) { if (h_get(k) != 0 && h_big(k) >= *(__int64*)p) h_put((char*)p, 3); return (int)h_big(p[0]) + p[1]; }
/* 18: a call that never comes back on one path */
__declspec(noinline) __declspec(noreturn) void h_die(int k) { for (;;) g_n += k; }
int f0018(int* p, int k) { if (!p) h_die(k); return p[1] + k; }
/* 19: loops entered in the middle and left from inside: gotos */
int f0019(int* p, int n) { int s = 0, i = 0; if (n & 1) goto mid; top: s += p[i]; if (s > 90) goto out; mid: i++; if (p[i] & 2) { s ^= i; goto top; }
    if (i < n) goto mid; s = h_get(s); out: return s - i; }
/* 20: floats through a global function pointer (`...` would pass doubles) */
__declspec(dllexport) void (__cdecl* g_fp)(int, float, float, int);
void f0020(float* a, int k) { g_fp(k, a[0] * a[1], a[2], k + 1); g_f = a[1] * a[2]; }
/* 21: a double a callee fills through its address */
__declspec(noinline) int h_dbl(int k, double* d) { *d = k * 1.5; return k & 1; }
void f0021(float* o, int k) { double d; if (h_dbl(k, &d)) o[0] = (float)d; if (h_dbl(k + 1, &d)) o[1] = (float)d; }
/* 22: a list of arguments */
int f0022(int n, ...) { int s = 0; int* p = &n; while (n-- > 0) s = s * 3 + *++p; return s; }
/* 23: a block copied to a global object whose fields are read right after */
struct Big { int m[16]; }; __declspec(dllexport) Big g_big; __declspec(noinline) void h_sum(int a, int b) { g_n += a * b; }
void f0023(Big* a, int k) { Big b = *a; b.m[1] += k; g_big = b; h_sum(g_big.m[4] + g_big.m[5], g_big.m[9]); }
/* 24: a char a callee fills, next to an int; a vector whose last field nobody sets */
struct V4 { float x, y, z, w; }; __declspec(noinline) void h_chr(char* c, float* f) { *c = 7; *f = 2.0f; }
int f0024(V4* o, int k) { char c; float s; V4 v; h_chr(&c, &s); v.x = 0; v.y = s; v.z = 0.5f; *o = v; return c + k; }
/* 25: a register tested by its low byte first, then whole */
int f0025(int k) { int m = g_n; int r = 0; if (m & 16) r = k; if (m & 8) r |= 4; if (m & 0x80000) r |= 2; if ((m & 0x300) == 0x200) r += 0xc00; return r; }
/* 26: a byte put into a zeroed register, then spread over it */
int f0026(const unsigned char* p, int c, int n) { unsigned x = (unsigned char)c; while (n && ((int)p & 3)) { if (*p == (unsigned char)x) return n; p++; n--; } x |= x << 8; x |= x << 16; return n + (x ^ *(const unsigned*)p); }
/* 27: an index into a buffer that nothing bounds */
__declspec(noinline) void h_buf(char* s, int* n) { *n = 3; s[2] = '7'; }
int f0027(int k) { int b[16]; int n; char* s = (char*)b; h_buf(s, &n); return (s[(n << 16) + 65536] - '0') * k; }
/* 28: 64 bits by 32, the second division with the first one's rest in edx */
__declspec(naked) unsigned f0028(unsigned lo, unsigned hi, unsigned d) { __asm { mov ecx, [esp + 12] } __asm { or ecx, 1 } __asm { mov eax, [esp + 8] } __asm { xor edx, edx } __asm { div ecx } __asm { mov eax, [esp + 4] } __asm { div ecx } __asm { add eax, edx } __asm { ret } }
/* 29: a small constant pushed and popped into a register */
__declspec(naked) int f0029(int k) { __asm { push 9 } __asm { pop ecx } __asm { mov eax, [esp + 4] } __asm { imul eax, ecx } __asm { ret } }
/* 30: quotient and rest of one division, the quotient in the dividend's place */
int f0030(unsigned v, char* s) { int n = 0; do { unsigned r = v % 10; v /= 10; s[n++] = (char)(r > 9 ? r + 87 : r + 48); } while (v); s[n] = 0; return n; }
/* 31: an object made in the room for an argument, some of it never set */
struct Rm { int a, pad[9]; Rm(int k); };
__declspec(noinline) Rm::Rm(int k) { a = k; pad[8] = 1; }
__declspec(noinline) int h_rm(Rm r, int k) { return r.a * k; }
__declspec(noinline) void h_three(int a, int b, int c) { g_n += a * b + c; }
int f0031(int k) { h_three(k, k + 1, 7); h_three(7, k, k * 3); return h_rm(Rm(k), 5) + 1; }
/* 32: an 80-bit value read */
__declspec(naked) double f0032(const void* p) { __asm { mov eax, [esp + 4] } __asm { fld tbyte ptr [eax] } __asm { ret } }
// the word past `mov dx, [m]` keeps edx's upper half: nothing was given in edx
__declspec(naked) int f0033(const short* p) { __asm { mov ecx, [esp + 4] } __asm { mov dx, [ecx + 2] } __asm { test dx, dx } __asm { jbe L } __asm { movzx edx, dx } __asm { lea eax, [edx + 3] } __asm { ret } __asm { L: } __asm { xor eax, eax } __asm { ret } }
// a static callee that leaves eax as it was, and the caller knows (zlib's putShortMSB)
__declspec(naked) void h_msb() { __asm { mov edx, [eax] } __asm { mov [edx], cl } __asm { inc dword ptr [eax] } __asm { ret } }
__declspec(naked) int f0034(char** p, int a, int b) { __asm { mov eax, [esp + 4] } __asm { mov ecx, [esp + 8] } __asm { call h_msb } __asm { mov ecx, [esp + 12] } __asm { call h_msb } __asm { mov eax, 1 } __asm { ret } }
// room for an object right behind the frame's own room
struct Cc { int a, b, c, d; __declspec(noinline) Cc(const Cc& o) : a(o.a), b(o.b), c(o.c), d(o.d + 1) {} };
__declspec(noinline) int __cdecl h_cc(int k, Cc x) { return x.a + x.d * k; }
__declspec(naked) int f0035(int k, Cc* p) { __asm { push ebp } __asm { mov ebp, esp } __asm { sub esp, 0x4c } __asm { sub esp, 16 } __asm { mov ecx, esp } __asm { mov eax, [ebp + 12] } __asm { push eax } __asm { call Cc::Cc } __asm { mov ecx, [ebp + 8] } __asm { push ecx } __asm { call h_cc } __asm { add esp, 20 } __asm { mov esp, ebp } __asm { pop ebp } __asm { ret } }
// the control word kept in a word of the frame
__declspec(naked) int f0036(float x) { __asm { sub esp, 8 } __asm { fnstcw word ptr [esp] } __asm { movzx eax, word ptr [esp] } __asm { or eax, 0xc00 } __asm { mov [esp + 4], eax } __asm { fldcw word ptr [esp + 4] } __asm { fld dword ptr [esp + 12] } __asm { fistp dword ptr [esp + 4] } __asm { fldcw word ptr [esp] } __asm { mov eax, [esp + 4] } __asm { add esp, 8 } __asm { ret } }
// ecx set on two ways into a call whose callee reads it
__declspec(naked) int h_regs() { __asm { lea eax, [ecx + ecx * 2] } __asm { add eax, [esp + 4] } __asm { ret } }
__declspec(naked) int f0037(short a) { __asm { mov eax, [esp + 4] } __asm { movsx ecx, ax } __asm { test ax, ax } __asm { jl L } __asm { inc ecx } __asm { L: } __asm { push 1 } __asm { call h_regs } __asm { add esp, 4 } __asm { ret } }
// the arguments of the second call stand while the first is made: what is read through esp between them says so
__declspec(naked) int f0038(void** t) { __asm { push esi } __asm { sub esp, 4 } __asm { mov esi, [esp + 12] } __asm { mov [esp], esi } __asm { push 1 } __asm { push 2 } __asm { call dword ptr [esi] } __asm { push eax } __asm { mov edx, [esp + 12] } __asm { call dword ptr [edx + 4] } __asm { add esp, 4 } __asm { pop esi } __asm { ret 4 } }
// room for an argument made with `push ecx`, filled through a copy of esp
__declspec(noinline) int __cdecl h_one(int k) { static int n; n += k; return n * 3; }
__declspec(naked) int f0039(int k) { __asm { push ecx } __asm { mov ecx, [esp + 8] } __asm { mov eax, esp } __asm { mov [eax], ecx } __asm { call h_one } __asm { add esp, 4 } __asm { ret } }
// a float read before a store to the same place under another name, and stored after it
__declspec(naked) void f0040(float* p, int i, int v) { __asm { mov eax, [esp + 4] } __asm { mov ecx, [esp + 8] } __asm { shl ecx, 4 } __asm { fld dword ptr [ecx + eax] } __asm { lea edx, [ecx + eax] } __asm { mov ecx, [esp + 12] } __asm { mov [edx], ecx } __asm { fstp dword ptr [eax + 4] } __asm { ret } }
// a block read, changed where it lies, then the old one passed by value
struct Pr { int a, b; };
__declspec(noinline) int __cdecl h_pr(Pr x) { return x.a * 3 + x.b; }
__declspec(naked) int f0041(Pr* p) { __asm { mov eax, [esp + 4] } __asm { mov ecx, [eax] } __asm { mov edx, [eax + 4] } __asm { mov dword ptr [eax], 0 } __asm { mov dword ptr [eax + 4], 9 } __asm { sub esp, 8 } __asm { mov eax, esp } __asm { mov [eax], ecx } __asm { mov [eax + 4], edx } __asm { call h_pr } __asm { add esp, 8 } __asm { ret } }
// a function that takes the address of what may follow its two arguments, given none
__declspec(naked) int __cdecl h_dots(int a, int b, ...) { __asm { lea ecx, [esp + 12] } __asm { mov g_n, ecx } __asm { mov eax, [esp + 4] } __asm { sub eax, [esp + 8] } __asm { mov g_n, 0 } __asm { ret } }
__declspec(naked) int f0042(int a, int b) { __asm { push esi } __asm { mov esi, [esp + 8] } __asm { mov eax, [esp + 12] } __asm { push eax } __asm { push esi } __asm { call h_dots } __asm { add esp, 8 } __asm { add eax, esi } __asm { pop esi } __asm { ret } }
// floats a static function takes and gives back in xmm0
__declspec(naked) void h_xmm() { __asm { mulss xmm0, xmm0 } __asm { addss xmm0, [esp + 4] } __asm { ret } }
__declspec(naked) void f0043(float a, float b) { __asm { movss xmm0, [esp + 4] } __asm { push dword ptr [esp + 8] } __asm { call h_xmm } __asm { add esp, 4 } __asm { movss g_f, xmm0 } __asm { ret } }
__declspec(naked) void f0044() { __asm { mulss xmm0, xmm0 } __asm { movss g_f, xmm0 } __asm { ret } }
// an argument the callee never looks at, and one of which it reads the low byte
__declspec(naked) int __cdecl h_dead(int a, int tag) { __asm { mov eax, [esp + 4] } __asm { add eax, 3 } __asm { ret } }
__declspec(naked) int f0045(int a) { __asm { push 291 } __asm { push dword ptr [esp + 8] } __asm { call h_dead } __asm { add esp, 8 } __asm { ret } }
__declspec(naked) int __cdecl h_low(int a, int tag) { __asm { movzx eax, byte ptr [esp + 8] } __asm { add eax, [esp + 4] } __asm { ret } }
__declspec(naked) int f0046(int a) { __asm { push 291 } __asm { push dword ptr [esp + 8] } __asm { call h_low } __asm { add esp, 8 } __asm { ret } }
// a local whose own address is taken, behind one whose address is given away
__declspec(naked) int __cdecl h_near(int* p, int v) { __asm { mov ecx, [esp + 4] } __asm { mov eax, [ecx] } __asm { add eax, [esp + 8] } __asm { ret } }
__declspec(naked) int f0047(int a, int b) { __asm { sub esp, 12 } __asm { mov eax, [esp + 16] } __asm { mov [esp], eax } __asm { mov ecx, [esp + 20] } __asm { mov [esp + 8], ecx } __asm { lea edx, [esp + 8] } __asm { cmp eax, ecx } __asm { ja L1 } __asm { lea edx, [esp + 16] } __asm { L1: push dword ptr [edx] } __asm { lea eax, [esp + 4] } __asm { push eax } __asm { call h_near } __asm { add esp, 20 } __asm { ret } }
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
    ("a float passed as a double", 20, r"__cdecl\*\)\([^()]*\)", "__cdecl*)(...)"),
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

# the passes that made wrong C++ from right IL, each on the smallest text that showed it
import il2c_lift as _l2
_t = _l2.drop_dead("{\n    bool t1;\n    bool t2;\n    t1 = FUN_00402000();\n    t2 = t1;\n    return t2;\n}")
check("il2c_lift: `return t2;` is no declaration of t2", "return t2;" in _t and "t2 = t1;" in _t, True)

_t = _l2.block_locals("""void __cdecl FUN_00401000(int a4)
{
    int t1;
    int t2;
    int v_l8;
    if (a4 != 0) {
        t1 = (int)((int)&v_l8);
        v_l8 = (int)((int)0);
        t2 = (int)(t1);
    } else {
        t2 = (int)((int)g_00500000);
    }
    FUN_00402000((unsigned int)(t2));
}
""")
check("il2c_lift: a local lives as long as its address is used", bool(_re.search(r"(?m)^    int v_l8;$", _t)), True)

_t = """void __cdecl FUN_00401000(int a4)
{
    int t1;
    int t2;
    t1 = (int)((C_00402000*)(a4))->FUN_00402000();
    t2 = (int)(*(int*)((char*)(a4) + 8));
    FUN_00403000((unsigned int)(t2), (unsigned int)(t1));
}
"""
_t = _l2.nest_getters(_t, {0x402000})
_c = _t[_t.index("FUN_00403000("):]
check("il2c_lift: a load after a nested call stays after it", (
    "t2 = " in _t, 0 <= _c.find("+ 8") < _c.find("FUN_00402000()")), (False, True))

_il = """L 401000
I 401000 OPASSIGN 0 0 | t1:1004 <- _a4:1004
I 401004 OPCMP 0 0 | t9:9000 <- t1:1004 0:1004
I 401004 OPBRANCH 0 0 |  <- s0:0 t9:9000 -> ; cc=e s0=L401020
L 401008
I 401008 OPASSIGN 0 0 | t2:1004 <- [t1:1004]:1004
I 40100a OPASSIGN 0 0 | t3:1004 <- [t2:1004+52]:1004
I 40100e OPGOTO 0 0 |  <- s0:0 -> ; s0=L401030
L 401020
I 401020 OPASSIGN 0 0 | t4:1004 <- [t1:1004]:1004
I 401022 OPASSIGN 0 0 | t3:1004 <- [t4:1004+4]:1004
L 401030
I 401030 OPARG 0 0 | t5:1004 <- t1:1004
I 401030 OPCALL 0 0 |  <- t3:1004 t5:1004 ; thiscall=1
I 401032 OPRET 0 0 |  <- """.split("\n")
_o = _l2.split_calls(_il)
check("il2c_lift: two virtual calls with one end are two calls", (
    sum(" OPCALL " in l for l in _o), _l2._targets(_il) != {}, _l2._targets(_o)), (2, True, {}))
_o = _l2.split_calls([l.replace("+52]", "+4]") for l in _il])
check("il2c_lift: one slot, one call", sum(" OPCALL " in l for l in _o), 1)

_il = """L 401000
I 401000 OPASSIGN 0 0 | _l8:2001 <- _a4:2001
I 401004 OPASSIGN 0 0 | t1:1004 <- _l8:1004
I 401008 OPASSIGN 0 0 | _l8:5004 <- 1065353216:5004
I 40100c OPMUL 0 0 | t2:5004 <- _l8:5004 _l8:5004
I 401010 OPRET 0 0 |  <- """.split("\n")
_em = _l2.LiftEmitter(_il, ["a4"], "void", set(), {})
_em.od, _em.partial, _em.raw = False, False, _il
_em.slot_groups()
check("il2c_lift: a slot stored as a byte and read as a float is one int, read by its bits", (
    _em.decl.get("v_l8"), _em.var("_l8", "5004"), _em.var("_l8", "1004")), ("int", "(*(float*)&v_l8)", "v_l8"))


_il = """L 401000
I 401000 OPASSIGN 0 0 | t1:2001 <- _a4:2001
I 401004 OPASSIGN 0 0 | t1:1004 <- _a8:1004
I 401008 OPASSIGN 0 0 | [t1:1004+36]:1004 <- 1:1004
I 401010 OPRET 0 0 |  <- """.split("\n")
_em = _l2.LiftEmitter(_il, ["a4", "a8"], "void", set(), {})
_em.od, _em.partial, _em.raw = False, False, _il
_em.slot_groups()
check("il2c_lift: a register set as a byte and as a dword is an int", (_em.decl.get("t1"), _em.var("t1", "2001")), ("int", "(unsigned char)(t1)"))

import l2c_nest as _ln
_t = """void __cdecl FUN_00401000(int a4)
{
    int t1;
    int v_l8;
    float v_l4;
    *(int*)&v_l8 = (int)((int)1065353216);
    t1 = (int)((*(int*)&v_l8));
    (*(float*)&v_l8) = (float)(v_l4);
    *(int*)(a4) = (int)(t1);
}
"""
check("l2c_nest: a slot read in place stays above the next store to it", (
    _ln.nest(_t) is None, "= (int)(((int)((*(int*)&v_l8))));" in (_ln.nest(_t.replace("(*(float*)&v_l8) =", "v_l4 =")) or "")), (True, True))


class _FL:                                                    # (what frame_objects asks of a lift)
    eh, pro, ins, dead_slots, unset_slots = None, (), (), {}, set()

    def __init__(s, *agg): s.aggregates = set(agg)
    def frame_offsets(s): return [-40, -36, -32, -28, -24, -20, -16, -12, -8]


def _objects(slots, code, *agg):
    f = _FL(*agg)
    _l2.frame_objects("{\n" + "".join("    int v_l%d;\n" % n for n in slots) + code + "}", f)
    return sorted(f.aggregates)


check("il2c_lift: a structure copied word by word is one object", _objects((40, 36, 32, 28, 20), """    t1 = (int)(*(int*)((char*)(t9)));
    t2 = (int)(*(int*)((char*)(t9) + 4));
    t3 = (int)(*(int*)((char*)(t9) + 8));
    v_l40 = (int)(t1);
    v_l36 = (int)(t2);
    v_l32 = (int)(t3);
    v_l20 = (int)(t8);
    FUN_00402000((unsigned int)((int)&v_l40));
    FUN_00403000((unsigned int)(v_l36), (unsigned int)(v_l32), (unsigned int)(v_l20));
""")[:1], [(-40, 12)])
check("il2c_lift: a block passed by value that nothing here sets is part of the object below", _objects((40, 24, 20, 16, 12), """    t1 = (int)((int)&v_l40);
    FUN_00402000((unsigned int)(t1));
    t2 = (int)((int)&v_l24);
    FUN_00403000((*(il2c_bv16*)(t2)));
""", (-24, 16)), [(-40, 32)])

import ilshape as _sh, paramslots as _ps
check("ilshape: `t = a; if (c) { t = t + 1; }` has no two arms: the second reads the first", _sh.ifelse(
    "    t3 = (int)(t2);\n    if (t1 > (int)0) {\n        t3 = (int)(t3 + (int)1);\n    }\n"), None)
_x = _ps.slots("""int __stdcall FUN_00401000(int a4, int a8)
{
    if (a8 == (int)0) {
        return (int)((int)0);
    }
    if (a4 == (int)0 || (t1 = (int)((int)&a8), t2 = (int)(f((int)(t1))), !(t2 != (int)0 && *(int*)((char*)((int)(a8)) + 18) == (int)3))) {
        return (int)((int)1);
    }
    return (int)((int)0);
}""", 0x401000)
check("paramslots: a slot read behind the call that fills it, all in one condition, has one name", ("&x8" in _x, "(x8)" in _x, "y8" in _x), (True, True, False))
check("il2c_lift: a register that is an int here and half of 64 bits there is two variables", _l2.wide_temps([
    "I 1 OPCALL 0 0 | t5:1004 <- f:1004", "I 2 OPCALL 0 0 | t5:1008 <- g:1004", "I 3 OPCMP 0 0 | t6:9000 <- t5:1008 t7:1008"]), [
    "I 1 OPCALL 0 0 | t5:1004 <- f:1004", "I 1 OPASSIGN 0 0 | t58888:1008 <- t5:1004", "I 2 OPCALL 0 0 | t58888:1008 <- g:1004",
    "I 2 OPASSIGN 0 0 | t5:1004 <- t58888:1008", "I 3 OPCMP 0 0 | t6:9000 <- t58888:1008 t7:1008"])

check("il2c_lift: a byte tested of a callee declared int is a byte", _l2.byte_calls(
    "int __cdecl FUN_00401000(...);\nbool __cdecl FUN_00402000(...);\nt = (bool)FUN_00401000(1) || (bool)FUN_00402000(2);\n"),
    "int __cdecl FUN_00401000(...);\nbool __cdecl FUN_00402000(...);\nt = (unsigned char)FUN_00401000(1) || (bool)FUN_00402000(2);\n")
check("il2c_lift: a global and a byte of it under its own name are one object", _l2.overlaid(
    'extern "C" unsigned char g_00500000[];\nextern "C" unsigned char g_00500003[];\nextern "C" unsigned char g_00500004[];\n'
    "*(unsigned char*)g_00500003 = 0; *(int*)g_00500000 |= 9; *(int*)g_00500004 = 1;\n"),
    'extern "C" unsigned char g_00500000[];\nextern "C" unsigned char g_00500004[];\n'
    "*(unsigned char*)(g_00500000 + 3) = 0; *(int*)g_00500000 |= 9; *(int*)g_00500004 = 1;\n")
check("il2c_lift: a square of a difference keeps its parentheses", _l2.squares_in_place(
    "    float t1;\n    float t2;\n    t1 = *(float*)(p) - *(float*)(q);\n    t2 = *(float*)(p + 4);\n    return t1 * t1 + t2 * t2;"),
    "    return (*(float*)(p) - *(float*)(q)) * (*(float*)(p) - *(float*)(q)) + *(float*)(p + 4) * *(float*)(p + 4);")
check("il2c_lift: a C unit has no declaration in a for", _l2.c_loops("{ for (unsigned int il2c_n = (a); il2c_n; --il2c_n) x; }", "/O2 /TC"),
      "{ unsigned int il2c_n = (a); for (; il2c_n; --il2c_n) x; }")
check("il2c_lift: no initialised declaration stands between cases", _l2.case_decls(
    "  switch (a) {\n    case 0:\n    char* op1 = b;\n    if (x) {\n      char* op2 = b;\n    }\n    case 1:\n  }\n  char* op3 = c;"),
    "  switch (a) {\n    case 0:\n    char* op1;\n    op1 = b;\n    if (x) {\n      char* op2 = b;\n    }\n    case 1:\n  }\n  char* op3 = c;")
if _os.environ.get("C2_BUILD", "14.00").startswith("14.00") and _lf.check_python():
    with _tmp.TemporaryDirectory() as _d:
        _lf.source = lambda names: _LR_SRC
        _img, _corp = _lf.build(["f%d" % k for k in range(48)], _d)
        _t = open(_corp).read().replace('"c2": "15.00"', '"c2": "14.00"', 1)
        open(_corp, "w").write(_t)
        _vas = [x["va"] for x in map(_json.loads, _t.splitlines()[1:])]
        _rc, _o = _lr(_corp, "--va", ",".join(_vas), "--out", _d + "/a", "--jobs", "3")
        _v = {r["va"]: r for r in map(_json.loads, open(_d + "/a/out.jsonl"))} if _os.path.exists(_d + "/a/out.jsonl") else {}
        for _k, _n in enumerate(("members only a callee reads", "a vtable read before the argument's call", "the argument's call first",
                                 "a buffer and the pointer to it", "an array indexed by a variable", "an object filled for three calls",
                                 "a loop", "two ways out", "unsigned arithmetic", "floats",
                                 "a parameter read by halves", "a vector a callee fills", "a buffer and what follows the copy",
                                 "an array of structures", "a member set with xchg", "an object built as an argument", "x87 over a call",
                                 "64-bit results and halves", "a call that never returns", "a loop with two entries", "floats through a function pointer",
                                 "a double a callee fills", "a list of arguments", "a global block copied, then read", "what a callee fills has an end",
                                 "a register read as a byte first", "a byte spread over a dword", "an unbounded index",
                                 "64 bits divided by 32", "a push and a pop as a move", "quotient and rest", "an argument with parts nobody set",
                                 "an 80-bit value", "a short read into a register", "a callee that leaves eax", "room behind the frame's own",
                                 "the control word in the frame", "ecx set on two ways into a call", "arguments standing over a call",
                                 "room made with push ecx")):
            _r = _v.get(_vas[_k], {})
            check("liftrun: the lifted C++ does the same: " + _n, (_r.get("verdict"), _r.get("msg")), ("agrees", None))
        _rc, _o = _lr(_corp, "--va", ",".join(_vas), "--out", _d + "/g", "--jobs", "3", "--form", "general")
        _g = [r for r in map(_json.loads, open(_d + "/g/out.jsonl"))] if _os.path.exists(_d + "/g/out.jsonl") else []
        check("liftrun: the general form of each does the same", sorted((_vas.index(r["va"]), r["verdict"], r.get("form"), r.get("msg") or "") for r in _g),
              [(k, "agrees", "general", "") for k in range(48)])
        _texts, _names, _left = [], [], list(_LR_BUGS)
        _src = {k: open("%s/a/%s.0.cpp" % (_d, _vas[k])).read() for k in (45, 46)}
        for _k, _new, _want in ((45, "290", ("agrees", 1)), (46, "547", ("agrees", 1)), (46, "290", ("wrong", None))):
            _json.dump({_vas[_k]: _re.sub(r"\b291\b", _new, _src[_k])}, open(_d + "/t.json", "w"))
            _lr(_corp, "--va", _vas[_k], "--out", _d + "/u", "--texts", _d + "/t.json", "--jobs", "1")
            _r = _json.loads(open(_d + "/u/out.jsonl").readline())
            check("liftrun: 291 passed as %s to a function that reads %s of it" % (_new, "nothing" if _k == 45 else "a byte"),
                  (_r["verdict"], _r.get("unread") if _want[1] else None), _want)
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
    skip("liftrun runs (69 checks)", "14.00 and a Python with unicorn (uv sync --extra liftcheck, or LIFTCHECK_PYTHON)")
