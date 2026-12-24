"""callcases_callee.py: more of liftcalls.py's cases compiled by cl (callcases.py): what the lifter reads from the code of a
function that is called, where a jump table, a store or another function lies in between."""
FLAGS = ("/O2", "/O1", "/O2 /fp:fast")


def fill(unit_):
    def unit(name, text, roles="ce"):
        for fl in FLAGS:
            unit_("compiled: read from the callee's code", "%s: %s" % (fl, name), text, roles, fl)
    I, P = 'extern "C" void C(int* p, int a, int b)', 'extern "C" void C(float* p, int a, int b)'
    sw = lambda *c: "{ switch (op) { %s } return 0; }" % " ".join("case %d: return %s;" % x for x in enumerate(c))
    two, three = sw("x + 1", "x * 3", "x ^ 85", "x - 9", "x << 2", "x | 7"), sw("x + y", "x * 3 - y", "x ^ y", "x - y * 5", "y << 2", "x | 7")
    # edx (or ecx) kept over a call of a function with a jump table, and arguments only its cases read
    for q in ("S int", "N int __fastcall", "N int"):
        unit("%s with a switch" % q, q + " E(int op, int x)" + two + I + "{ p[48] = E(p[0] & 7, p[1]); p[49] = E(a & 3, b); }")
    for q in ("S int", "N int __stdcall", "N int __fastcall"):
        unit("%s with a switch, 3 arguments" % q, q + " E(int op, int x, int y)" + three + I + "{ p[48] = E(p[0] & 7, p[1], p[2]); p[49] = E(a & 3, b, p[3]); }")
    unit("a static that calls one with a switch", "S int F(int op, int x)" + two + "S int E(int op, int x) { return F(op, x + 1) * 3; }" + I +
         "{ p[48] = E(p[0] & 7, p[1]); p[49] = E(a & 3, b); }", "cef")
    unit("a static with two switches", "S int E(int op, int x, int o) { int s = 1; switch (op) { case 0: s = x + 1; break; case 1: s = x * 3; break; case 2: s = x ^ 85; break;"
         " case 3: s = x - 9; break; case 4: s = o; break; } switch (o) { case 0: return s + 3; case 1: return s * 5; case 2: return s ^ x; case 3: return s - 1; case 4: return s + x; } return s; }" + I +
         "{ p[48] = E(p[0] & 7, p[1], a & 7); p[49] = E(a & 3, b, p[2] & 7); }")
    # 8 bytes in edx:eax: the function's own code says it, whoever calls it
    wide = sw("(__int64)x << 7", "x", "((__int64)x << 32) | 5", "-(__int64)x", "(__int64)x + 100000")
    unit("__int64 of a switch", "N __int64 E(int op, int x)" + wide + I + "{ *(__int64*)(p + 48) = E(p[0] & 7, p[1]); }")
    unit("__int64 called through a pointer only", "N __int64 E(int x, int y) { return (__int64)x * y; } __int64 (*volatile t_)(int, int) = E;" + I + "{ *(__int64*)(p + 48) = t_(p[0], p[1]); }")
    unit("unsigned __int64 called through a pointer only", "N unsigned __int64 E(unsigned x, unsigned y) { return (unsigned __int64)x * y; } unsigned __int64 (*volatile t_)(unsigned, unsigned) = E;" + I +
         "{ *(unsigned __int64*)(p + 48) = t_(p[0], p[1]); }")
    unit("__int64 of two loads, through a pointer only", "N __int64 E(int* q, int n) { if (n & 1) return *(__int64*)q; if (n & 2) return q[2]; return -1; } __int64 (*volatile t_)(int*, int) = E;" + I +
         "{ *(__int64*)(p + 48) = t_(p, a); }")
    unit("__int64 of a sum, through a pointer only", "N __int64 E(int* q, int n) { return *(__int64*)q + *(__int64*)(q + 2); } __int64 (*volatile t_)(int*, int) = E;" + I + "{ *(__int64*)(p + 48) = t_(p, a); }")
    unit("__int64 handed on over a store", "S __int64 F(int x, int y) { return (__int64)x * y; } S __int64 E(int x, int y, int* q) { __int64 r = F(x, y); q[50] = y; return r; }" + I +
         "{ *(__int64*)(p + 48) = E(p[0], p[1], p); }", "cef")
    unit("__int64 handed on by a tail call", "N __int64 E(int* q, int n) { if (n & 1) return *(__int64*)q; return q[2]; } N __int64 F(int* q, int n) { return E(q + 1, n + 1); }" + I + "{ *(__int64*)(p + 48) = F(p, a); }", "cef")
    unit("__int64 of one call or the other", "N __int64 E(int x, int y) { return (__int64)x * y; } N __int64 F(int x, int y) { return ((__int64)x << 32) | (unsigned)y; }"
         " N __int64 G(int x, int y, int n, int* q) { __int64 r = n & 1 ? E(x, y) : F(y, x); q[50] = n; return r; }" + I + "{ *(__int64*)(p + 48) = G(p[0], p[1], a, p); }", "cefg")
    unit("__int64 read behind a jump", "N __int64 E(int x, int y) { return (__int64)x * y; }" + I + "{ __int64 r = E(p[0], p[1]); if (a & 1) *(__int64*)(p + 48) = r; else p[50] = (int)(r >> 32); }")
    unit("an 8-byte struct, one field read", "struct V_ { int x, y; }; N V_ E(int x, int y) { V_ v; v.x = x + y; v.y = x - y; return v; }" + I + "{ p[49] = E(p[0], p[1]).y; }")
    # what leaves something in edx and returns 32 bits
    unit("a quotient, the remainder left in edx", "N int E(int x, int y) { return x / ((y & 7) + 1); } int (*volatile t_)(int, int) = E;" + I + "{ p[48] = t_(p[0], p[1]) * 3 + p[2]; }")
    unit("the high half of a product", "N int E(int x, int y) { return x / 7 + y % 5; } int (*volatile t_)(int, int) = E;" + I + "{ p[48] = t_(p[0], p[1]) + p[2]; }")
    # a float result, asked of the callee
    e, st = "N float E(float* p) { return p[0] * p[1]; } ", "((int*)p)[%d] = %s;"
    unit("a float result over an int store", e + "N float F(float* p) { float r = E(p); " + st % (40, 7) + " return r; }" + P + "{ p[32] = F(p + 16); }", "cef")
    unit("a float result over an int store, dropped by the caller", "N float E(float* p) { p[33] = p[1]; return p[0] * p[1]; } N float F(float* p) { float r = E(p); " + st % (25, 7) + " return r; }" + P +
         "{ F(p + 16); }", "cef")
    h = e + "N float F(float* p) { float r = E(p + 1); " + st % (40, 7) + " return r; } N float G(float* p) { float r = F(p + 1); " + st % (42, 7) + " return r; } N float H(float* p) { float r = G(p + 1); " + \
        st % (44, 7) + " return r; }"
    unit("a float result through four functions", h + P + "{ p[48] = H(p + 16); }", "cefgh")
    unit("a float result, then stores on two ways", "N float E(float* q) { q[30] = q[2]; return q[1] * q[2]; } N float F(float* p, int n) { float r = E(p); " + st % (31, "n") + " if (n & 1) " +
         st % (32, "n * 3") + " return r; }" + P + "{ p[48] = F(p + 16, a); }", "cef")
    unit("a float result plus one on one way", e + "N float F(float* p, int a) { float r = E(p); if (a & 1) { " + st % (40, 7) + " return r; } " + st % (41, 9) + " return r + 1; }" + P + "{ p[48] = F(p + 16, a); }", "cef")
    unit("a float of a switch", "N float E(float* p, int op) { switch (op) { case 0: return p[0] + 1; case 1: return p[1] * 3; case 2: return p[2] - p[0]; case 3: return p[3]; case 4: return p[4] * p[5]; } return 0; }"
         " N float F(float* p, int n) { float r = E(p, n & 7); " + st % (31, "n") + " return r; }" + P + "{ p[48] = F(p + 16, a); }", "cef")
    unit("a function that calls itself, float", "N float E(float* q, int n) { if (n <= 0) return q[0]; return E(q + 1, n - 1) * q[1] + 1; }" + P + "{ p[48] = E(p + 16, a & 3); }")
    # a struct of 12 bytes copied by movsd three times (/O1)
    unit("a struct of 12 bytes by value", "struct V_ { int x, y, z; }; N int E(V_ v, int k) { return v.x * 3 + v.y * k - v.z; }" + I + "{ V_ v; v.x = p[0]; v.y = p[1]; v.z = p[2]; p[48] = E(v, a); }")
    unit("a struct of 12 bytes returned", "struct V_ { int x, y, z; }; N V_ E(int x, int y) { V_ v; v.x = x + y; v.y = x - y; v.z = x; return v; }" + I + "{ V_ v = E(p[0], p[1]); p[48] = v.x; p[49] = v.y + v.z; }")
    # not 8 bytes, not a float: what is left in edx or on the x87 stack by the way
    unit("an unsigned from a call, widened, through a pointer only", "N unsigned F(unsigned x) { return x * 7; } N __int64 E(unsigned x) { return (__int64)F(x + 1); } __int64 (*volatile t_)(unsigned) = E;" + I +
         "{ *(__int64*)(p + 48) = t_(p[0]); }", "cef")
    unit("a 64-bit call before `return 5`", "N __int64 F(int x, int y) { return (__int64)x * y; } N int E(int* q) { *(__int64*)(q + 50) = F(q[1], q[2]); return 5; }" + I + "{ p[48] = E(p); }", "cef")
    unit("a bool after a sum of 64 bits", "N bool E(__int64* q, int n) { __int64 s = q[0] + n; if (n & 1) return false; q[25] = s; return true; }" + I + "{ p[48] = E((__int64*)p, a) ? 3 : 4; }")
    unit("an int member read by one way of a method", "struct T_ { int a, *b; N int G(int o) { if (!(o & 1)) return a; return b[1] + a; } }; N int F(int x, int y) { return x * 3 + y; } N int E(int* q, int o) { T_ t; t.a = q[1]; t.b = q + 2; return F(t.G(o), 5); }" + I +
         "{ p[48] = E(p, a); }", "cefg")
    # double or float: what the caller does with the result is exact only in the callee's own type
    d = "N double E(int x) { return 1.0 / (x * 2 + 3); }"
    unit("a double result used twice beside floats", d + P + "{ double d = E(a & 7); p[48] = (float)(d * p[17]); p[49] = (float)(d + p[18]); }")
    unit("a double result, a float subtracted", d + P + "{ p[48] = (float)(E(a & 7) - p[17]); }")
    unit("a double result near a float, compared with it", "N double E(int x) { return 1.0 / 3 + (x & 1) * 1e-12; }" + P + "{ p[17] = 1.0f / 3; ((int*)p)[48] = E(a) > p[17] ? 3 : 4; ((int*)p)[49] = E(a + 1) == p[17] ? 3 : 4; }")
    unit("a double result kept over a call", d + "N float F(float* q) { return q[1] * 0.5f; }" + P + "{ double d = E(a & 7); float f = F(p); p[48] = (float)(d * f); p[49] = (float)(d - p[18]); }", "cef")
    unit("a double result minus the float of it", d + P + "{ double d = E(a & 7); p[48] = (float)((d - (float)d) * p[17]); }")
    unit("a double result handed on", d + "N double F(int x) { return E(x & 7) * 3; }" + P + "{ p[48] = (float)(F(a) - p[17]); }", "cef")
    unit("a float result minus the double of it", "N float E(int x) { return 1.0f / (x * 2 + 3); }" + P + "{ p[48] = (float)((E(a & 7) - 1.0 / ((a & 7) * 2 + 3)) * p[17]); }")
