#!/usr/bin/env python3
"""liftx87.py: x87 values that live across jumps and calls, lifted and run beside the original. (liftforms.py tests one
instruction at a time; this one the shapes cl makes of several.)

  liftx87.py run [--only REGEX] [--jobs N] [--all] [--keep DIR]     the IL of each case beside its code (ilcheck.py)
  liftx87.py run --cpp [..]                                         the C++ of each case, compiled, beside its code
  liftx87.py show NAME                                              one case: its instructions, its IL, the verdict
  liftx87.py list                                                   the cases

Two kinds of case. "asm: .." is a function written in assembly: a shape cl is known to make, written out so that it is
there whatever this cl does. The others are C++ compiled by cl itself, once per set of flags (the name ends in
" [flags]"); which instructions they become is cl's business. Every function is f(float *p, int a, int b) and leaves
its results at p[8] and up. A right case is right for the values tried: a test, not a proof.

Needs what liftforms.py needs.
"""
import argparse, collections, json, os, re, struct, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import liftforms as lf

SETS = (("O2", "/O2"), ("O1", "/O1"), ("fast", "/O2 /fp:fast"))
# What the cases call. h_* are assembly in another object: cl knows nothing of them. n_* stand in the same file and are
# not inlined (nor static, which would give them conventions of their own: liftcalls.py): cl sees that they leave the x87 stack alone and keeps its values there.
HELPERS = """
extern "C" {
__declspec(naked) double h_dbl(float *) { __asm { mov eax, [esp+4]
  fld dword ptr [eax+4]
  fadd dword ptr [eax]
  ret } }
__declspec(naked) float h_half(float) { __asm { fld dword ptr [esp+4]
  fmul dword ptr [esp+4]
  ret } }
__declspec(naked) float h_mix(float, double) { __asm { fld dword ptr [esp+4]
  fsub qword ptr [esp+8]
  ret } }
__declspec(naked) float __stdcall h_std(float, int) { __asm { fild dword ptr [esp+8]
  fadd dword ptr [esp+4]
  ret 8 } }
__declspec(naked) void h_put(float *, float, int) { __asm { mov eax, [esp+4]
  fld dword ptr [esp+8]
  fstp dword ptr [eax]
  mov ecx, [esp+12]
  mov [eax+4], ecx
  xor eax, eax
  ret } }
__declspec(naked) int h_int(int) { __asm { mov eax, [esp+4]
  add eax, 3
  ret } }
}
"""
DECL = """
#include <math.h>
#include <malloc.h>
extern "C" { double h_dbl(float *); float h_half(float); float h_mix(float, double); float __stdcall h_std(float, int);
void h_put(float *, float, int); int h_int(int); }
__declspec(noinline) int n_int(int *q, int v) { q[12] = v; return v * 5 + 1; }
__declspec(noinline) void n_void(int *q, int v) { q[13] += v; q[14] = v ^ 7; }
__declspec(noinline) float n_flt(float *q, int v) { q[9] = q[1]; return q[v & 3] + q[2]; }
"""
CASES = collections.OrderedDict()             # name -> (flags set or None, text)


def cl(name, body, sets=SETS):
    for tag, _ in sets:
        CASES["%s [%s]" % (name, tag)] = (tag, " ".join(body.split()))


def asm(name, body):
    CASES["asm: " + name] = (None, body)


def build_cases():
    # joins
    cl("if/else", "float x; if (a > 3) x = p[0] * p[1]; else x = p[2] - p[3]; p[8] = x * p[4];")
    cl("if/else, two values", "float x, y; if (a > 3) { x = p[0] * p[1]; y = p[5]; } else { x = p[2] - p[3]; y = x + p[1]; } "
       "p[8] = x * p[4]; p[9] = y / x;")
    cl("?: of a load", "p[8] = (a & 1 ? p[0] : p[1]) * p[4];")
    cl("?: nested", "p[8] = (a & 1 ? b & 1 ? p[0] : p[1] * p[2] : b & 2 ? p[3] : -p[2]) + p[4];")
    cl("max", "float x = p[0]; if (x < p[1]) x = p[1]; p[8] = x;")
    cl("clamp", "float x = p[0]; if (x < p[1]) x = p[1]; else if (x > p[2]) x = p[2]; p[8] = x;")
    cl("clamp of a sum", "float x = p[0] + p[3]; if (x < 0.0f) x = 0.0f; if (x > 1.0f) x = 1.0f; p[8] = x * p[4]; p[9] = x;")
    cl("abs by hand", "float x = p[0] - p[1]; if (x < 0) x = -x; p[8] = x; p[9] = x * x;")
    cl("max of three", "float x = p[0]; if (p[1] > x) x = p[1]; if (p[2] > x) x = p[2]; p[8] = x; p[9] = x - p[0];")
    cl("max and min", "float x = p[0], n = p[0]; for (int i = 1; i < 5; i++) { if (p[i] > x) x = p[i]; if (p[i] < n) n = p[i]; } "
       "p[8] = x; p[9] = n;")
    cl("the parameter clamped", "float t = p[0]; h_put(p + 10, t, a); if (t > p[1]) t = p[1]; h_put(p + 8, t, b);")
    cl("a store between", "float x = p[0]; if (a > 3) { p[0] = p[1]; ((int *)p)[9] = b; } p[8] = x + p[0];")
    cl("a store through ints between", "float x = p[0]; int *q = (int *)p; if (a > 3) { q[0] = q[1]; } p[8] = x + p[1];")
    # loops
    for n in (1, 2, 3, 4):
        cl("loop, %d live" % n, "float " + ", ".join("s%d = %d" % (q, q) for q in range(n)) + "; int n = (a & 7) + 1; "
           "for (int i = 0; i < n; i++) { " + " ".join("s%d %s= p[i %% 8] %s p[%d];" % (q, "+-*+"[q], "*+-*"[q], q + 1) for q in range(n)) +
           " } " + " ".join("p[%d] = s%d;" % (8 + q, q) for q in range(n)))
    cl("loop, a value unchanged", "float k = p[0] * p[1]; for (int i = 0; i < (a & 7); i++) p[8 + i] = p[i] * k;")
    cl("loop, two unchanged", "float k = p[0] * p[1], m = p[2] - p[3]; for (int i = 0; i < (a & 7); i++) p[8 + i] = p[i] * k + m;")
    cl("loop, a value rotated", "float x = p[0], y = p[1]; for (int i = 0; i < (a & 7) + 1; i++) { float t = x; x = y; y = t + p[2]; } "
       "p[8] = x; p[9] = y;")
    cl("loop, three rotated", "float x = p[0], y = p[1], z = p[2]; int n = (a & 7) + 1; do { float t = x; x = y; y = z; z = t * p[3]; } "
       "while (--n); p[8] = x; p[9] = y; p[10] = z;")
    cl("loop, fibonacci", "double x = 0, y = 1; for (int i = 0; i < (a & 15); i++) { double t = x + y; x = y; y = t; } p[8] = (float)x; "
       "p[9] = (float)y;")
    cl("loop, the test on the value", "float x = p[0] * p[0] + 1; do x *= 0.5f; while (x > 0.25f); p[8] = x;")
    cl("loop, newton", "float x = 1, v = p[0] * p[0] + 1; for (int i = 0; i < 5; i++) x = 0.5f * (x + v / x); p[8] = x;")
    cl("loop, early exit", "float s = 0; int i; for (i = 0; i < 6; i++) { s += p[i]; if (s > p[6]) break; } p[8] = s; ((int *)p)[9] = i;")
    cl("loop, early exit, the value before", "float s = 0; int i; for (i = 0; i < 6; i++) { float t = s + p[i]; if (t > p[6]) break; "
       "s = t; } p[8] = s; ((int *)p)[9] = i;")
    cl("loop, early return", "float s = 1; for (int i = 0; i < 6; i++) { if (p[i] < 0) { p[9] = s; return; } s *= p[i]; } p[8] = s;")
    cl("loop, while, tested at the top", "float s = p[0]; int n = a & 7; while (n && s < p[1]) { s += 1.5f; n--; } p[8] = s;")
    cl("loop, entered in the middle", "float s = p[0]; int n = (a & 7) + 1; goto in; do { s = s * p[1]; in: s += p[2]; } while (--n); p[8] = s;")
    cl("loop, entered in the middle, two live", "float s = p[0], t = p[3]; int n = (a & 7) + 1; if (b & 1) goto in; do { s = s * p[1]; t -= s; "
       "in: s += p[2]; } while (--n); p[8] = s; p[9] = t;")
    cl("loop, continue", "float s = 0, m = 0; for (int i = 0; i < 8; i++) { if (p[i] < 0) { m += p[i]; continue; } s += p[i]; } p[8] = s; p[9] = m;")
    cl("loops nested", "float s = 0; for (int i = 0; i < (a & 3) + 1; i++) { float r = 1; for (int j = 0; j < (b & 3) + 1; j++) r *= p[i + j]; "
       "s += r; } p[8] = s;")
    cl("loops nested, two live", "float s = 0, m = p[0]; for (int i = 0; i < 3; i++) { float r = p[i]; for (int j = 0; j < 3; j++) { r += p[j] * m; "
       "if (r > m) m = r; } s += r; } p[8] = s; p[9] = m;")
    cl("loops one after another", "float s = 0; int i; for (i = 0; i < 4; i++) s += p[i]; for (i = 0; i < (a & 3); i++) s *= p[4]; p[8] = s;")
    cl("loop, best so far", "float m = 1000; int k = -1; for (int i = 0; i < 6; i++) { float d = p[i] * p[i]; if (d < m) { m = d; k = i; } } "
       "p[8] = m; ((int *)p)[9] = k;")
    # switches
    cl("switch", "float x; switch (a & 7) { case 0: x = p[0]; break; case 1: x = p[1] * p[2]; break; case 2: x = 1; break; "
       "case 3: x = -p[3]; break; case 5: x = p[4] - p[5]; break; default: x = 0; } p[8] = x * p[6];")
    cl("switch, a value over it", "float s = p[0] * p[1]; switch (a & 3) { case 0: s += p[2]; break; case 1: s = p[2] - s; break; case 2: s = 2; break; "
       "case 3: s = p[3]; } p[8] = s; p[9] = s + p[4];")
    cl("switch in a loop", "float s = p[0]; for (int i = 0; i < 6; i++) switch (((int *)p)[4 + i] & 3) { case 0: s += p[1]; break; case 1: s -= p[2]; "
       "break; case 2: s *= p[3]; break; default: s = -s; } p[8] = s;")
    # compares
    cl("compare chain", "float x = p[0] * p[1]; int r; if (x < p[2]) r = 1; else if (x == p[3]) r = 2; else if (x > p[4]) r = 3; else r = 4; "
       "((int *)p)[8] = r; p[9] = x;")
    cl("range test", "float x = p[0] - p[1]; ((int *)p)[8] = x >= p[2] && x <= p[3] || x == p[4]; p[9] = x;")
    cl("ranges of two", "float x = p[0] * 2, y = p[1] * 3; if (x > 0 && y > 0 && x < p[2]) ((int *)p)[8] = a; else ((int *)p)[8] = b; "
       "p[9] = x; p[10] = y;")
    cl("sign", "float x = p[0] - p[1]; ((int *)p)[8] = x > 0 ? 1 : x < 0 ? -1 : 0;")
    cl("equal and not", "float x = p[0] + p[1]; int r = 0; if (x != p[2]) r |= 1; if (x == p[3]) r |= 2; if (!(x < p[4])) r |= 4; ((int *)p)[8] = r;")
    # calls
    cl("call, result used later", "float x = (float)h_dbl(p); int i = h_int(a); p[8] = x * i;")
    cl("call, result used at once", "p[8] = (float)(h_dbl(p) * p[2] + p[3]);")
    cl("call, a value before it", "float x = p[0] * p[1]; double y = h_dbl(p); p[8] = (float)(x - y);")
    cl("calls nested", "p[8] = h_mix(h_half(p[0]), h_dbl(p + 1));")
    cl("calls nested deep", "p[8] = h_std(h_mix(h_half(h_std(p[0], a & 7)), h_half(p[1])), h_int(b) & 15);")
    cl("call, two results", "p[8] = (float)(h_dbl(p) - h_half(p[3]));")
    cl("call, result dropped", "h_dbl(p); h_half(p[1]); ((int *)p)[8] = h_int(a);")
    cl("call, result dropped, a value kept", "float x = p[0] * p[1]; n_flt(p, a); p[8] = x;")
    cl("call in a condition", "if (h_half(p[0]) > p[1]) p[8] = p[2]; else p[8] = h_half(p[3]);")
    cl("call in both arms", "float x = a & 1 ? h_half(p[0]) : (float)h_dbl(p); p[8] = x + p[2];")
    cl("call in one arm", "float x = p[0]; if (a & 1) x = h_half(x); p[8] = x + p[2]; p[9] = x;")
    cl("call in a loop", "float s = 0; for (int i = 0; i < 4; i++) s += h_half(p[i]); p[8] = s;")
    cl("call that keeps the stack", "float x = p[0] * p[1]; int i = n_int((int *)p, a); p[8] = x * i;")
    cl("call that keeps the stack, void", "float x = p[0] * p[1]; n_void((int *)p, a); p[8] = x + p[2];")
    cl("calls that keep the stack, two values", "float x = p[0] * p[1], y = p[2] - p[3]; n_void((int *)p, a); int i = n_int((int *)p, b); "
       "p[8] = x + y; p[9] = x - i;")
    cl("call that keeps the stack, in a loop", "float s = 0; for (int i = 0; i < 4; i++) { s += p[i]; n_void((int *)p, i); } p[8] = s;")
    cl("call with a float result, a value kept", "float x = p[0] * p[1]; float y = n_flt(p, a); p[8] = x - y;")
    cl("call, float arguments", "h_put(p + 8, p[0] * p[1], a); h_put(p + 10, p[2], b);")
    cl("call, a double argument", "p[8] = h_mix(p[0] + p[1], p[2] * (double)p[3]);")
    cl("call, a value stored and passed", "float x = p[0] * p[1]; p[11] = x; h_put(p + 8, x, a);")
    cl("call, a value passed and used after", "float x = p[0] * p[1]; h_put(p + 8, x, a); p[10] = x + 1;")
    cl("call, argument chosen", "h_put(p + 8, a & 1 ? p[0] : p[1] * p[2], b);")
    cl("call, argument clamped", "float x = p[0] * p[1]; if (x > 1.0f) x = 1.0f; h_put(p + 8, x, b);")
    # conversions, the runtime's helpers
    cl("float to int", "((int *)p)[8] = (int)(p[0] * p[1]);")
    cl("float to int, a value under it", "float x = p[0] * p[1]; int i = (int)p[2]; p[8] = x + i; ((int *)p)[9] = i;")
    cl("float to int, twice", "float x = p[0] * p[1]; ((int *)p)[8] = (int)x + (int)(x * p[2]); p[9] = x - (int)x;")
    cl("float to int, in a loop", "int s = 0; for (int i = 0; i < 4; i++) s += (int)(p[i] * 3); ((int *)p)[8] = s;")
    cl("float to int, an argument", "h_put(p + 8, p[1], (int)(p[0] * 4));")
    cl("float to unsigned", "((unsigned *)p)[8] = (unsigned)fabs(p[0] * p[1]);")
    cl("float to __int64", "*(__int64 *)(p + 8) = (__int64)(p[0] * 100);")
    cl("sqrt", "p[8] = sqrtf(p[0] * p[0] + p[1] * p[1]);")
    cl("sqrt of a double", "p[8] = (float)sqrt((double)(p[0] * p[0]) + 1);")
    cl("pow", "p[8] = (float)pow(fabs((double)p[0]) + 1, (double)p[1]);")
    cl("pow, a value under it", "double x = p[2] * p[3]; p[8] = (float)(x - pow(fabs((double)p[0]) + 1, 2.5) * x);")
    cl("exp and log", "p[8] = (float)(exp((double)p[0] * 0.25) * log(fabs(p[1]) + 1.0));")
    cl("atan2, fmod", "p[8] = (float)atan2(p[0], p[1] + 20.0f); p[9] = (float)fmod((double)p[2], 1.5);")
    cl("sin, cos", "p[8] = sinf(p[0]) * cosf(p[0]) + p[1];")
    cl("float to int, out of an int's range", "((int *)p)[8] = (int)(p[0] * 1e8f); ((int *)p)[9] = (int)(p[1] * 1e10f);")
    cl("asin and acos", "float x = p[0] / (fabsf(p[0]) + 1); p[8] = (float)asin(x) - p[1]; p[9] = (float)acos((double)x);")
    cl("exp of a product, pow of the same two", "p[8] = (float)exp((double)p[0] * p[1] * 0.01); p[9] = (float)pow(fabs(p[0]) + 1.0, p[1] * 0.125);")
    # other helpers of the runtime library a function may call, and what it leaves in registers no C++ function does
    cl("unsigned __int64, quotient and remainder", "unsigned __int64 x = (unsigned __int64)(unsigned)a << 24 | (unsigned)b, "
       "y = ((unsigned *)p)[0] | 1; ((unsigned __int64 *)p)[4] = x / y; ((unsigned __int64 *)p)[5] = x % y;")
    cl("_alloca", "int *q = (int *)_alloca((a & 63) + 16); q[0] = b; q[1] = a; h_put(p + 8, p[0], h_int(q[0] ^ q[1])); ((int *)p)[10] = q[1] - q[0];")
    cl("_alloca, a block for floats", "float *q = (float *)_alloca(((a & 3) + 4) * 4); q[0] = p[0] * 2; q[1] = p[1]; q[(a & 3) + 2] = p[2]; "
       "p[8] = (float)h_dbl(q); p[9] = q[(a & 3) + 2] * p[3];")
    # assembly: p in edx, a in eax, b in ecx
    asm("popped on one edge", "fld dword ptr [edx]|fcom dword ptr [edx+4]|fnstsw ax|test ah, 41h|jne L|fstp dword ptr [edx+32]|ret|"
        "L:|fstp st(0)|mov dword ptr [edx+36], 1")
    asm("popped on one edge, one under it", "fld dword ptr [edx+8]|fld dword ptr [edx]|fcom dword ptr [edx+4]|fnstsw ax|test ah, 5|jp L|"
        "fstp dword ptr [edx+32]|jmp M|L:|fstp st(0)|M:|fstp dword ptr [edx+36]")
    asm("popped on one edge, another kept", "fld dword ptr [edx+8]|fld dword ptr [edx]|test eax, eax|jl L|fstp st(1)|jmp M|L:|fstp st(0)|M:|"
        "fstp dword ptr [edx+36]")
    asm("fxch before the jump", "fld dword ptr [edx]|fld dword ptr [edx+4]|cmp eax, ecx|jl L|fxch st(1)|L:|fstp dword ptr [edx+32]|"
        "fstp dword ptr [edx+36]")
    asm("fxch before the jump back", "fld dword ptr [edx]|fld dword ptr [edx+4]|and ecx, 7|inc ecx|T:|fadd dword ptr [edx+8]|fxch st(1)|"
        "dec ecx|jne T|fstp dword ptr [edx+32]|fstp dword ptr [edx+36]")
    asm("fxch of three before the jump back", "fld dword ptr [edx]|fld dword ptr [edx+4]|fld dword ptr [edx+12]|and ecx, 7|inc ecx|T:|"
        "fadd dword ptr [edx+8]|fxch st(2)|fxch st(1)|dec ecx|jne T|fstp dword ptr [edx+32]|fstp dword ptr [edx+36]|fstp dword ptr [edx+40]")
    asm("the compare reads what the jump back sets", "fld dword ptr [edx]|fmul st(0), st(0)|fld1|faddp st(1), st(0)|T:|fld st(0)|"
        "fmul dword ptr [K]|fxch st(1)|fcomp dword ptr [edx+4]|fnstsw ax|test ah, 5|jp X|fcom dword ptr [K2]|fnstsw ax|test ah, 41h|je T|X:|"
        "fstp dword ptr [edx+32]")
    asm("a loop's old value read after the jump back", "fldz|fld dword ptr [edx]|and ecx, 7|inc ecx|T:|fld st(0)|fadd dword ptr [edx+4]|"
        "fld st(0)|fstp st(3)|fxch st(1)|dec ecx|je X|fstp st(0)|jmp T|X:|fstp dword ptr [edx+32]|fstp dword ptr [edx+36]|"
        "fstp dword ptr [edx+40]")
    asm("a loop entered by a jump to its test", "fld dword ptr [edx]|fld dword ptr [edx+4]|and ecx, 7|jmp M|T:|fadd dword ptr [edx+8]|"
        "dec ecx|M:|test ecx, ecx|jne T|fstp dword ptr [edx+32]|fstp dword ptr [edx+36]")
    asm("a loop entered by a jump, a memory value", "fld dword ptr [edx]|and ecx, 3|jmp M|T:|fstp dword ptr [edx+ecx*4+32]|"
        "fld dword ptr [edx+ecx*4+4]|dec ecx|M:|test ecx, ecx|jne T|fstp dword ptr [edx+32]")
    asm("a block reached only by a jump back", "fld dword ptr [edx]|jmp M|B:|fmul dword ptr [edx+4]|fstp dword ptr [edx+32]|ret|M:|"
        "fadd dword ptr [edx+8]|test eax, eax|jl B|fstp dword ptr [edx+36]")
    asm("a block reached only by a jump back, two values", "fld dword ptr [edx]|fild dword ptr [edx+20]|jmp M|B:|fmul dword ptr [edx+4]|"
        "fstp dword ptr [edx+32]|fstp dword ptr [edx+40]|ret|M:|fadd qword ptr [edx+8]|test eax, eax|jl B|fstp dword ptr [edx+36]|fstp st(0)")
    asm("a shared tail before the code", "jmp M|R:|fstp dword ptr [edx+32]|ret|M:|fld dword ptr [edx]|test eax, eax|jl R|fstp st(0)|"
        "fld dword ptr [edx+4]|cmp ecx, 5|jl R|fadd dword ptr [edx+8]|jmp R")
    asm("the memory changes on one path", "fld dword ptr [edx]|test eax, eax|jl L|mov [edx], ecx|L:|fstp dword ptr [edx+32]")
    asm("the pointer steps in the loop", "push esi|lea esi, [edx+8]|fld dword ptr [edx]|and ecx, 3|inc ecx|T:|fadd dword ptr [esi]|"
        "add esi, 4|dec ecx|jne T|fld dword ptr [esi]|fxch st(1)|fstp dword ptr [edx+32]|fstp dword ptr [edx+36]|pop esi")
    asm("the pointer steps under a value", "push esi|lea esi, [edx+4]|fld dword ptr [edx]|and ecx, 3|inc ecx|T:|fstp dword ptr [edx+32]|"
        "fld dword ptr [esi]|add esi, 4|dec ecx|jne T|fstp dword ptr [edx+36]|pop esi")
    asm("sahf", "fld dword ptr [edx]|fcomp dword ptr [edx+4]|fnstsw ax|sahf|jbe L|mov dword ptr [edx+32], 1|L:|jb M|mov dword ptr [edx+36], 1|M:")
    asm("sahf, a value kept", "fld dword ptr [edx]|fcom dword ptr [edx+4]|fnstsw ax|sahf|jae L|fadd dword ptr [edx+8]|L:|fstp dword ptr [edx+32]")
    asm("fcomi, a value kept", "fld dword ptr [edx+4]|fld dword ptr [edx]|fcomi st(0), st(1)|ja L|fxch st(1)|L:|fstp dword ptr [edx+32]|"
        "fstp dword ptr [edx+36]")
    asm("fcomip, a value kept", "fld dword ptr [edx+4]|fld dword ptr [edx]|fcomip st(0), st(1)|ja L|fadd dword ptr [edx+8]|L:|"
        "fstp dword ptr [edx+32]")
    for mask in ("1", "4", "5", "40h", "41h", "44h", "45h"):
        for j in ("je", "jne", "jp", "jnp"):
            asm("test ah, %s; %s" % (mask, j), "fld dword ptr [edx]|fcomp dword ptr [edx+4]|fnstsw ax|test ah, %s|%s L|"
                "mov dword ptr [edx+32], 1|L:" % (mask, j))
    asm("a mask in a register", "push ebx|mov ebx, 1|fld dword ptr [edx]|fcomp dword ptr [edx+4]|fnstsw ax|test bl, ah|jne L|mov [edx+32], ebx|L:|"
        "fld dword ptr [edx+8]|fcomp dword ptr [edx+12]|fnstsw ax|test bl, ah|je M|mov [edx+36], ebx|M:|pop ebx")
    asm("a NaN from a NaN and a value", "fld dword ptr [edx]|fsub st(0), st(0)|fdiv st(0), st(0)|fld st(0)|fadd dword ptr [edx+4]|fcom st(1)|fnstsw ax|"
        "test ah, 44h|jp L|mov dword ptr [edx+36], 1|L:|fstp st(0)|fstp st(0)")
    asm("one status word, two tests", "fld dword ptr [edx]|fcomp dword ptr [edx+4]|fnstsw ax|test ah, 5|jp L|mov dword ptr [edx+32], 1|ret|L:|"
        "test ah, 41h|jne M|mov dword ptr [edx+32], 2|ret|M:|mov dword ptr [edx+32], 3")
    asm("two compares, their tests between", "fld dword ptr [edx]|fcom dword ptr [edx+4]|fnstsw ax|fcomp dword ptr [edx+8]|test ah, 41h|"
        "fnstsw ax|jne L|test ah, 41h|jne M|mov dword ptr [edx+32], 1|ret|M:|mov dword ptr [edx+32], 2|ret|L:|test ah, 5|jp N|"
        "mov dword ptr [edx+32], 3|ret|N:|mov dword ptr [edx+32], 4")
    asm("compares that share their fnstsw", "fld dword ptr [edx]|test eax, eax|jl L|fcomp dword ptr [edx+4]|jmp M|L:|fcomp dword ptr [edx+8]|"
        "M:|fnstsw ax|test ah, 41h|jne N|mov dword ptr [edx+32], 1|N:")
    asm("compares that share their test", "fld dword ptr [edx]|test eax, eax|jl L|fcomp dword ptr [edx+4]|fnstsw ax|jmp M|L:|fcomp dword ptr [edx+8]|"
        "fnstsw ax|M:|test ah, 5|jp N|mov dword ptr [edx+32], 1|N:")
    asm("a compare's memory changed before its test", "fld dword ptr [edx]|fcomp dword ptr [edx+4]|mov [edx+4], ecx|fnstsw ax|mov [edx], ecx|"
        "test ah, 41h|jne L|mov dword ptr [edx+32], 1|L:")
    asm("push ecx; fstp [esp]", "push eax|push ecx|fld dword ptr [edx]|fmul dword ptr [edx+4]|fstp dword ptr [esp]|add edx, 32|push edx|"
        "call h_put|add esp, 12")
    asm("sub esp, 8; fstp qword", "push edx|fld dword ptr [edx]|sub esp, 8|fmul dword ptr [edx+4]|fstp qword ptr [esp]|push dword ptr [edx+8]|"
        "call h_mix|add esp, 12|pop edx|fstp dword ptr [edx+32]")
    asm("fst [esp], the value kept", "push edx|fld dword ptr [edx]|fmul dword ptr [edx+4]|sub esp, 4|fst dword ptr [esp]|fstp dword ptr [edx+40]|"
        "call h_half|add esp, 4|pop edx|fstp dword ptr [edx+32]")
    asm("a result dropped", "push edx|push edx|call h_dbl|fstp st(0)|add esp, 4|pop edx|mov dword ptr [edx+32], 5")
    asm("a value over a call, one dropped", "push edx|fld dword ptr [edx+8]|push edx|call h_dbl|fstp st(0)|add esp, 4|pop edx|fstp dword ptr [edx+32]")
    asm("two values over a call", "push edx|fld dword ptr [edx+8]|fld dword ptr [edx]|push ecx|call h_int|add esp, 4|pop edx|mov [edx+40], eax|"
        "faddp st(1), st(0)|fstp dword ptr [edx+32]")
    asm("a value over the arm with a call", "push esi|mov esi, edx|fld dword ptr [esi]|test eax, eax|jl L|push ecx|call h_int|add esp, 4|"
        "mov [esi+40], eax|mov [esi], eax|L:|fstp dword ptr [esi+32]|pop esi")
    asm("results of calls in two arms", "push esi|mov esi, edx|push esi|test eax, eax|jl L|call h_dbl|jmp M|L:|mov eax, [esi+8]|mov [esp], eax|"
        "call h_half|M:|add esp, 4|fstp dword ptr [esi+32]|pop esi")
    # (of functions of the two games: 011155b0, 011211a0, 00457b40, 00ea3b50)
    asm("a value over a store through another pointer to it", "push esi|lea esi, [edx+4]|fld dword ptr [edx+4]|mov dword ptr [esi], eax|fstp dword ptr [edx+32]|"
        "fild dword ptr [edx+4]|fstp dword ptr [edx+36]|pop esi")
    asm("a value over an integer store through a computed address", "lea eax, [edx+ecx*0+8]|fld dword ptr [edx+8]|fld dword ptr [edx]|mov dword ptr [eax], 40400000h|faddp st(1), st(0)|"
        "fstp dword ptr [edx+32]")
    asm("a compare's lahf left in eax on one way out", "movss xmm0, dword ptr [edx]|test ecx, 1|je L|mov eax, [edx+8]|mov [edx+32], eax|ucomiss xmm0, dword ptr [edx+4]|lahf|"
        "test ah, 44h|jnp L|mov eax, [edx+12]|mov [edx+36], eax|L:")
    asm("a compare's operand, another test after the join", "push esi|test eax, eax|fld1|jl L|fstp st(0)|mov ecx, edx|fld dword ptr [ecx+4]|fcom dword ptr [edx]|fnstsw ax|test ah, 5|"
        "jp L|fstp st(0)|fldz|L:|fstp dword ptr [edx+32]|test byte ptr [edx+8], 16|mov esi, 3|mov [edx+36], esi|je M|mov dword ptr [edx+40], 7|M:|pop esi")
    asm("a store on one way out, the compare's word in eax on the other", "fld dword ptr [edx]|fcomp dword ptr [edx+4]|fnstsw ax|test ah, 41h|je L|mov eax, [edx+8]|mov [edx+32], eax|L:|"
        "mov dword ptr [edx+36], 1")


build_cases()


def texts():
    """each case's text as liftforms' lists: the instructions, or the C++"""
    return {n: [x.strip() for x in t.split("|")] if s is None else [t] for n, (s, t) in CASES.items()}


# ---- building -------------------------------------------------------------------------------------------------------
def build(names, d):
    """-> (image, corpus) of the cases, with what they call and the runtime library"""
    import corpus, msvc
    objs = []
    for tag, flags in ((None, "/O2"),) + SETS:
        mine = [n for n in names if CASES[n][0] == tag]
        if tag is not None and not mine:
            continue
        out = []
        for n in mine:
            head = "f%04d" % names.index(n)
            if tag is None:
                ins = ["mov edx, [esp+4]", "mov eax, [esp+8]", "mov ecx, [esp+12]"] + texts()[n]
                out.append('extern "C" __declspec(naked) void %s() { __asm {   // %s' % (head, n))
                out += ["    " + re.sub(r"\[K(2?)\]", lambda m: "[g_k%s]" % (m[1] or "1"), i) for i in ins] + ["    ret", "} }"]
            else:
                out.append('extern "C" void %s(float *p, int a, int b) { %s }   // %s' % (head, CASES[n][1], n))
        src, obj = (os.path.join(d, "x87%s%s" % (tag or "asm", e)) for e in (".cpp", ".obj"))
        with open(src, "w") as f:
            f.write((HELPERS + "extern \"C\" { extern const float g_k1 = 0.5f, g_k2 = 0.25f; }\n" if tag is None else
                     "".join("#define n_%s n_%s_%s\n" % (x, x, tag) for x in ("int", "void", "flt")) + DECL) + "\n".join(out) + "\n")
        rc, txt = msvc.run("cl", ["/nologo", "/c", "/TP", "/Gy", "/GS-", "/MT"] + flags.split() + ["/Fo" + obj, src], capture=True)
        if rc:
            sys.exit("liftx87: cl refuses the cases:\n" + "\n".join(l for l in txt.splitlines() if "error" in l)[:3000])
        objs.append(obj)
    img, mp = os.path.join(d, "x87.dll"), os.path.join(d, "x87.map")
    rc, txt = msvc.run("link", ["/nologo", "/DLL", "/NOENTRY", "/OPT:NOREF", "/OPT:NOICF", "/SAFESEH:NO", "/FORCE:UNRESOLVED", "/MAP:" + mp,
                                "/OUT:" + img] + objs, capture=True)
    if not os.path.exists(img):
        sys.exit("liftx87: link fails:\n" + txt[:2000])
    at, every = {}, set()
    for l in open(mp, errors="replace"):
        m = re.match(r"\s*0001:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s", l)
        if m:
            every.add(int(m[2], 16))
            q = re.match(r"_f(\d{4})$", m[1])
            if q:
                at[int(m[2], 16)] = int(q[1])
    im = corpus.Image(img)
    path = os.path.join(d, "x87.jsonl")
    with open(path, "w") as f:
        f.write(json.dumps({"corpus": "x87", "image": img, "arch": "x86", "c2": "15.00", "flags": "/O2 /TP"}) + "\n")
        for va in sorted(at):
            n = min(x for x in every if x > va) - va
            b = bytes(im.bytes_at(va, n)).rstrip(b"\x00\xcc\x90")
            size = code_size(im, va, b)
            f.write(json.dumps({"va": "%08x" % va, "size": size, "status": "matched", "mask": corpus.pack(im.mask(va, size)),
                                "fixups": [], "sym": names[at[va]]}) + "\n")
    return img, path


def code_size(im, va, b):
    """a function's bytes up to its switch tables"""
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    end = len(b)
    for i in md.disasm(b, va):
        if i.address - va >= end:
            break
        for t in re.findall(r"\[\w+(?:\*4)? \+ (0x[0-9a-f]+)\]|\[\w+ ?\* ?4 \+ (0x[0-9a-f]+)\]", i.op_str):
            t = int(t[0] or t[1], 16) - va
            if 0 < t < end:
                end = t
    return len(bytes(b[:end]).rstrip(b"\xcc\x90"))


def callees(d, objs, link):
    """More linker arguments: what the recompiled cases call (FUN_<address of the original>) is what the originals
    call, from the same object."""
    names = {}
    for l in open(os.path.join(d, "x87.map"), errors="replace"):
        m = re.match(r"\s*0001:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s", l)
        if m:
            names.setdefault(m[2], m[1])
    txt = link([])
    want = {}
    for m in re.finditer(r"unresolved external symbol (?:\"[^\"\n]*\" \()?((?:\?|_|@)FUN_([0-9a-f]{8})[^\s)]*)", txt):
        want[m[1]] = names.get(m[2])
    return [os.path.join(d, "x87asm.obj")] + [os.path.join(d, "x87%s.obj" % t) for t, _ in SETS] + [
        "/alternatename:%s=%s" % (w, n) for w, n in sorted(want.items()) if n]


def main():
    ap = argparse.ArgumentParser(usage=__doc__)
    ap.add_argument("cmd", choices=("run", "show", "list", "_run"))
    ap.add_argument("name", nargs="?")
    ap.add_argument("--cpp", action="store_true")
    ap.add_argument("--only")
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--keep")
    ap.add_argument("--image")
    ap.add_argument("--back")
    a = ap.parse_args()
    # C leaves open what an int of 1e30 is, and /fp:fast what a compare with a NaN gives: no such inputs there
    lf.PLAIN = re.compile(r"\[fast\]|float to int")
    lf.CASES.clear()
    lf.CASES.update(texts())
    if a.cmd == "_run":
        json.dump(lf.side_by_side(a.image, a.back, json.load(open(a.name))), open(a.keep, "w"))
        return 0
    if a.cmd == "list":
        print("\n".join("%-55s %s" % (n, " | ".join(t)) for n, t in texts().items()))
        return 0
    names = [n for n in CASES if (n == a.name if a.cmd == "show" else not a.only or re.search(a.only, n))]
    if not names:
        sys.exit("liftx87: no such case")
    lf.build = build
    with tempfile.TemporaryDirectory(prefix="liftx87-") as t:
        d = os.path.abspath(a.keep or t)
        os.makedirs(d, exist_ok=True)
        if a.cpp:
            # such an (int) is the CRT's _ftol in the original and cvttsd2si in the C++, which cl compiles with /arch:SSE2:
            # two answers, and the language gives none
            names = [k for k in names if "out of an int's range" not in k]
            R = lf.cpp(names, a.jobs, d, script=os.path.abspath(__file__), link=callees)
        else:
            os.environ.setdefault("ILCHECK_SEEDS", "60")
            full = lf.run(names, a.jobs, d)
            for r in full.values():                       # an alignment pad behind a jump runs in no build
                # sqrt(-1), log(0): the helper goes to the CRT's error handler, which has no process to run in here. Those runs
                # say nothing; the verdict still needs as many that do, and all the instructions
                if r["verdict"] == "agrees" and list(r.get("nj") or ()) == ["a runtime helper fails"]:
                    del r["nj"]
                t = r.get("ins", ())
                to = {i[3] for i in t}
                r["nins"] = r.get("nins", 0) - sum(x[2] == "jmp" and y[2] in ("lea", "mov", "nop") and y[0] not in to and
                                                   (y[0] + y[1]) % 16 == 0 for x, y in zip(t, t[1:]))
            R = {k: lf.why(full[k]) for k in names}
            R = {k: ("right", "") if v == "agrees" and not m else (v if v != "agrees" else "not all run", m) for k, (v, m) in R.items()}
    if a.cmd == "show":
        r = full[names[0]]
        print("\n".join("  %x %s" % (i[0], i[2]) for i in r.get("ins", ())), *(r.get("il") or []), "%s  %s" % R[names[0]], sep="\n")
        return 0
    for k in names:
        if a.all or R[k][0] != "right":
            print("%-11s %-52s %s" % (R[k][0], k, R[k][1][:120]))
    n = collections.Counter(v for v, _ in R.values())
    print("%d cases%s: %s" % (len(names), " through C++ and back" if a.cpp else "", ", ".join("%d %s" % (c, k) for k, c in n.most_common())))
    return 0 if n["right"] == len(names) else 1


if __name__ == "__main__":
    sys.exit(main())
