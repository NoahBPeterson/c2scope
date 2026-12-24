"""ehcases.py: C++ functions with every kind of exception handling cl writes, for lifteh.py. Each is `int T(int a, int b)`.

ENV declares what they use and ENV_CPP defines it (a unit of its own, so that cl knows nothing of it): `may(k)` writes k to a
log and then returns a number or throws, as a script the driver sets says; the classes write to the same log."""
import collections

ENV = r"""
struct B0 { int code; B0(int c); B0(const B0& o); virtual ~B0(); virtual int id(); };      // thrown by value; polymorphic
struct D0 : B0 { int more; D0(int c); D0(const D0& o); ~D0(); int id(); };
struct P0 { int x, y; };                                                                  // no constructor, no destructor
struct O { int v; O(int k); O(const O& o); ~O(); int get(int k); };                       // an object alive; its constructor may throw
struct O2 { int v, w; O2(int k); ~O2(); };
int may(int k);
void ev(int k);
void sink(int* p);
int num(const O& o);
O make(int k);
void take(O o, int k);
extern int g0, g1;
extern "C" int cnt(int k);
extern "C" unsigned long _exception_code(); extern "C" int _abnormal_termination();
"""

ENV_CPP = r"""
#include <new>
extern int env_log[4096]; extern int env_n; extern int env_script[64]; extern int env_at;
int env_log[4096]; int env_n; int env_script[64]; int env_at;
int g0, g1;
void ev(int k) { if (env_n < 4096) env_log[env_n++] = k; }
static int step(int k) {
    ev(k);
    int s = env_script[env_at++ & 63];
    switch (s) {
    case 1: throw (int)(100 + k);
    case 2: throw B0(200 + k);
    case 3: throw D0(300 + k);
    case 4: throw (const char*)"text";
    case 5: { P0 p; p.x = k; p.y = k * 3; throw p; }
    case 6: { static D0* d; d = new D0(400 + k); throw d; }
    case 7: throw 1.5 * k;
    case 8: throw (short)(k + 7);
    }
    return s + k;
}
int may(int k) { return step(k); }
extern "C" int cnt(int k) { ev(9000 + k); return k * 2 + 1; }
void sink(int* p) { ev(*p); *p += 5; step(77); }
int num(const O& o) { ev(o.v); return o.v + 1; }
O make(int k) { step(k); return O(k + 1); }
void take(O o, int k) { ev(o.v); step(k); }
B0::B0(int c) : code(c) { ev(1000 + c); }
B0::B0(const B0& o) : code(o.code + 1) { ev(1100); }
B0::~B0() { ev(1200 + code); }
int B0::id() { return 1; }
D0::D0(int c) : B0(c), more(c * 2) { ev(1300); }
D0::D0(const D0& o) : B0(o), more(o.more) { ev(1400); }
D0::~D0() { ev(1500); }
int D0::id() { return 2; }
O::O(int k) : v(k) { step(2000 + k); }
O::O(const O& o) : v(o.v) { ev(2100); }
O::~O() { ev(2200 + v); }
int O::get(int k) { step(2300 + k); return v + k; }
O2::O2(int k) : v(k), w(k + 1) { step(2400 + k); }
O2::~O2() { ev(2500 + v + w); }
"""

CASES = collections.OrderedDict()                    # name -> (group, text)


def case(group, name, text):
    assert name not in CASES, name
    CASES[name] = (group, text)


def fill():
    c = lambda n, t: case("one try", n, t)
    c("rethrow", "int T(int a, int b) { int* p = &g0; try { a = may(a); p[0] = may(b); } catch (...) { ev(5); g1 = a; throw; } return a; }")
    c("swallow", "int T(int a, int b) { int r = 1; try { r = may(a); r += may(b); } catch (...) { ev(r); } return r + a; }")
    c("return in catch", "int T(int a, int b) { int r = 1; try { r = may(a); } catch (...) { return b; } ev(3); return r; }")
    c("return in try", "int T(int a, int b) { try { if (may(a) > 3) return may(b); ev(4); } catch (...) { ev(6); } return a; }")
    c("return in both", "int T(int a, int b) { try { return may(a) + may(b); } catch (...) { ev(b); return a - 1; } }")
    c("void of a call", "int T(int a, int b) { try { ev(may(a)); } catch (...) { } g0 = b; return 0; }")
    c("int by value", "int T(int a, int b) { int r = b; try { r = may(a); } catch (int e) { r = e + a; } return r; }")
    c("int by value, unnamed", "int T(int a, int b) { int r = b; try { r = may(a); } catch (int) { r = a; } return r; }")
    c("int by reference", "int T(int a, int b) { int r = b; try { r = may(a); } catch (int& e) { r = e; e += 2; ev(e); } return r; }")
    c("const reference", "int T(int a, int b) { int r = b; try { r = may(a); } catch (const B0& e) { r = e.code; } return r; }")
    c("reference, virtual call", "int T(int a, int b) { int r = b; try { r = may(a); } catch (B0& e) { r = e.id() + e.code; } return r; }")
    c("class by value", "int T(int a, int b) { int r = b; try { r = may(a); } catch (B0 e) { r = e.code; ev(r); } return r; }")
    c("class by value, throws in the handler", "int T(int a, int b) { int r = b; try { r = may(a); } catch (B0 e) { r = e.code + may(b); } return r; }")
    c("plain struct by value", "int T(int a, int b) { int r = b; try { r = may(a); } catch (P0 e) { r = e.x * e.y; } return r; }")
    c("pointer", "int T(int a, int b) { int r = b; try { r = may(a); } catch (B0* e) { r = e->code; delete e; } return r; }")
    c("char pointer", "int T(int a, int b) { int r = b; try { r = may(a); } catch (const char* s) { r = s[1]; } return r; }")
    c("double", "int T(int a, int b) { int r = b; try { r = may(a); } catch (double d) { r = (int)(d + 0.5); } return r; }")
    c("short", "int T(int a, int b) { int r = b; try { r = may(a); } catch (short d) { r = d; } return r; }")
    c("volatile", "int T(int a, int b) { int r = b; try { r = may(a); } catch (volatile int& d) { r = d; } return r; }")
    c("a frame of more than a page", "int T(int a, int b) { O o(a); int big[2000]; big[b & 7] = may(a); ev(3); big[(b & 7) + 8] = may(b); return big[b & 7] + big[(b & 7) + 8] + o.get(1); }")
    c = lambda n, t: case("several handlers", n, t)
    c("int, class, all", "int T(int a, int b) { int r = b; try { r = may(a); r += may(b); } catch (int e) { r = e; } catch (B0& e) { r = e.code + 1; } "
      "catch (...) { r = -1; ev(8); } return r; }")
    c("derived, base", "int T(int a, int b) { int r = b; try { r = may(a); } catch (D0& e) { r = e.more; ev(1); } catch (B0& e) { r = e.code; ev(2); } return r; }")
    c("some return, one rethrows", "int T(int a, int b) { int r = b; try { r = may(a); } catch (int e) { return e; } catch (B0&) { ev(3); throw; } "
      "catch (const char*) { ev(4); } ev(r); return r; }")
    c("each resumes elsewhere", "int T(int a, int b) { int r = 0; for (int i = 0; i < 3; i++) { try { r += may(a + i); } catch (int e) { if (e & 1) continue; r += e; } "
      "catch (B0& e) { r += e.code; break; } catch (...) { return r; } ev(r); } return r + b; }")
    c = lambda n, t: case("loops and jumps", n, t)
    c("continue out of a handler", "int T(int a, int b) { int r = 0; for (int i = 0; i < 4; i++) { try { r += may(i); } catch (...) { ev(i); continue; } r++; } return r; }")
    c("break out of a handler", "int T(int a, int b) { int r = 0; for (int i = 0; i < 4; i++) { try { r += may(i); } catch (int e) { r = e; break; } } return r; }")
    c("break out of the try", "int T(int a, int b) { int r = 0; for (int i = 0; i < 4; i++) { try { if (may(i) == b) break; r += i; } catch (...) { r += 100; } } return r; }")
    c("goto out of a handler", "int T(int a, int b) { int r = 0; try { r = may(a); } catch (...) { if (a > b) goto out; r = 7; } ev(r); r *= 2; out: return r; }")
    c("the loop in the try", "int T(int a, int b) { int r = 0; try { for (int i = 0; i < 4; i++) r += may(i); } catch (int e) { r += e; } return r; }")
    c("retry", "int T(int a, int b) { int n = 0; again: try { n += may(a); } catch (...) { if (++n < 3) goto again; } return n; }")
    c("switch in the try", "int T(int a, int b) { int r = 0; try { switch (a) { case 0: r = may(1); break; case 1: r = may(2); case 2: r += may(3); break; case 3: return b; "
      "case 4: r = 9; break; default: ev(5); } r += 3; } catch (int e) { r = e; } return r; }")
    c("a branch in the handler", "int T(int a, int b) { int r = a; try { r = may(a); } catch (int e) { if (e > 101) { ev(1); r = e; } else { ev(2); r = b; } ev(r); } return r; }")
    c("a loop in the handler", "int T(int a, int b) { int r = a; try { r = may(a); } catch (int e) { for (int i = 0; i < (e & 3); i++) ev(i); r = e; } return r; }")
    c = lambda n, t: case("several tries", n, t)
    c("one after the other", "int T(int a, int b) { int r = 0; try { r = may(a); } catch (...) { r = 1; } try { r += may(b); } catch (int e) { r += e; } return r; }")
    c("three in a row", "int T(int a, int b) { int r = 0; try { r = may(1); } catch (...) { ev(1); } try { r += may(2); } catch (int e) { r += e; } "
      "try { r += may(3); } catch (B0& e) { r += e.code; } return r; }")
    c("nested", "int T(int a, int b) { int r = 0; try { r = may(1); try { r += may(2); } catch (int e) { r += e; } r += may(3); } catch (...) { ev(r); r = -1; } return r; }")
    c("nested, the inner rethrows", "int T(int a, int b) { int r = 0; try { try { r += may(2); } catch (...) { ev(6); throw; } r += may(3); } catch (int e) { r = e; } return r; }")
    c("nested, at the same place", "int T(int a, int b) { int r = 0; try { try { r += may(2); } catch (B0& e) { r = e.code; } } catch (...) { r = 3; } return r; }")
    c("a try in a handler", "int T(int a, int b) { int r = 0; try { r = may(1); } catch (int e) { try { r = may(e); } catch (...) { r = 4; } ev(r); } return r; }")
    c("a try in a handler, rethrown", "int T(int a, int b) { int r = 0; try { r = may(1); } catch (int e) { try { r = may(e); } catch (B0&) { ev(4); throw; } ev(r); } return r; }")
    c("throw in a handler", "int T(int a, int b) { int r = 0; try { try { r = may(1); } catch (int e) { throw (const char*)0; } } catch (const char* p) { r = p ? 1 : 2; } return r; }")
    c("the arms of an if", "int T(int a, int b) { int r = 0; if (a) { try { r = may(1); } catch (...) { ev(1); } } else { try { r = may(2); } catch (int) { ev(2); } } return r; }")
    c = lambda n, t: case("objects", n, t)
    c("outside the try", "int T(int a, int b) { O x(a); int r; try { r = may(b); } catch (...) { ev(5); r = x.v; } return r + x.get(1); }")
    c("inside the try", "int T(int a, int b) { int r = 0; try { O x(a); r = x.get(b); } catch (...) { ev(5); r = 2; } return r; }")
    c("two inside", "int T(int a, int b) { int r = 0; try { O x(a); O2 y(b); r = x.get(y.v); } catch (int e) { r = e; } return r; }")
    c("inside and outside", "int T(int a, int b) { O2 z(b); int r = 0; try { O x(a); r = x.get(b); } catch (B0& e) { r = e.code; } return r + z.w; }")
    c("in the handler", "int T(int a, int b) { int r = 0; try { r = may(a); } catch (int e) { O x(e); r = x.get(b); } return r; }")
    c("in one arm", "int T(int a, int b) { int r = 0; if (a > 2) { O x(a); r = x.get(b); } else { r = may(b); } ev(r); return r; }")
    c("in the arms of an if", "int T(int a, int b) { int r = 0; if (a > 2) { O x(a); r = x.get(b); } else { O2 y(b); r = may(y.v); } return r; }")
    c("in a loop", "int T(int a, int b) { int r = 0; for (int i = 0; i < 3; i++) { O x(i); if (x.get(1) == b) break; r += x.v; } return r; }")
    c("in a loop, in a try", "int T(int a, int b) { int r = 0; for (int i = 0; i < 3; i++) { try { O x(i); if (x.get(1) == b) continue; r += x.v; } catch (int e) { r += e; } } return r; }")
    c("one, early return", "int T(int a, int b) { O x(a); if (x.get(b) > 3) return 1; ev(3); return may(4); }")
    c("three, early returns", "int T(int a, int b) { O x(a); if (may(1) > 3) return 1; O y(b); if (may(2) > 4) return y.v; O2 z(5); ev(3); return may(4); }")
    c("temporary", "int T(int a, int b) { return num(O(a)) + may(b); }")
    c("temporary in one arm of ?:", "int T(int a, int b) { int r = a ? num(O(a)) : may(b); return r + may(3); }")
    c("temporaries in a condition", "int T(int a, int b) { if (num(O(a)) > 3 && num(O(b)) > 2) ev(3); return may(1); }")
    c("returned by value", "int T(int a, int b) { O x(make(a)); return x.get(b); }")
    c("argument by value", "int T(int a, int b) { O x(a); take(x, b); return x.v; }")
    c("argument by value, in a try", "int T(int a, int b) { O x(a); try { take(x, b); } catch (int e) { return e; } return x.v; }")
    c("new", "int T(int a, int b) { O* p = new O(a); int r = p->get(b); delete p; return r; }")
    c("new in a try", "int T(int a, int b) { O* p = 0; try { p = new O(a); p->get(b); } catch (...) { delete p; return 1; } delete p; return 2; }")
    c("array", "int T(int a, int b) { O2 v[3] = { O2(a), O2(b), O2(7) }; return v[1].v + may(1); }")
    c("static", "int T(int a, int b) { static O s(5); return s.v + may(a); }")
    c = lambda n, t: case("the frame", n, t)
    c("many values live across", "int T(int a, int b) { int c = cnt(a), d = cnt(b), e = c * d, f = c - d; try { c += may(e); d += may(f); } catch (...) { ev(c); ev(d); e = c ^ f; } return a + b * c + d * e + f; }")
    c("an array in the frame", "int T(int a, int b) { int v[8]; for (int i = 0; i < 8; i++) v[i] = i * a; try { sink(v + 2); v[3] = may(b); } catch (int e) { v[4] = e; } return v[2] + v[3] + v[4]; }")
    c("a double across", "int T(int a, int b) { double d = a * 0.5; try { d += may(b); } catch (...) { d = d * 2; } return (int)(d * 4); }")
    c("a large frame", "int T(int a, int b) { int v[300]; v[7] = a; try { sink(v + 7); } catch (int e) { v[9] = e; return v[9]; } return v[7]; }")
    c("throws itself", "int T(int a, int b) { int r = a; try { if (a > 2) throw a; if (b > 2) throw B0(b); r = may(1); } catch (int e) { r = e * 2; } catch (B0& e) { r = e.code; } return r; }")
    c("throws only", "int T(int a, int b) { if (a > b) throw P0(); ev(1); if (a == b) throw D0(3); return may(a); }")
    c("function try", "struct Q : O { O2 m; Q(int a, int b); }; Q::Q(int a, int b) try : O(a), m(b) { may(5); } catch (int e) { ev(e); } int T(int a, int b) { Q q(a, b); return q.v; }")
    c = lambda n, t: case("__try", n, t)
    c("__except", "int T(int a, int b) { int r = b; __try { r = may(a); r += may(b); } __except (1) { ev(r); r = a - 1; } return r + 1; }")
    c("__except, a filter's call", "int filter(int c) { ev(c & 255); return g0 > 5; } int T(int a, int b) { int r = b; __try { r = may(a); } __except (filter(_exception_code())) { r = a; } return r; }")
    c("__except, a filter of the frame", "int T(int a, int b) { int r = b; __try { r = may(a); } __except (a > 3) { r = 5; } return r; }")
    c("__except, returns", "int T(int a, int b) { __try { return may(a) + may(b); } __except (1) { return b; } }")
    c("__except, in a loop", "int T(int a, int b) { int r = 0; for (int i = 0; i < 3; i++) { __try { r += may(a + i); } __except (1) { r += b; if (b > 3) break; } } return r; }")
    c("__finally", "int T(int a, int b) { int r = b; __try { r = may(a); g0 = r; } __finally { ev(b); g1 = a; } return r; }")
    c("__finally, that calls", "int T(int a, int b) { int r = 1; ev(a); __try { r += may(a); if (r > 4) r += may(b); } __finally { ev(r); cnt(b); g1 += 2; } return r + a; }")
    c("__finally, that branches", "int T(int a, int b) { int r = b; __try { r = may(a); } __finally { if (g0 > a) cnt(b); } return r; }")
    c("__finally in __except", "int T(int a, int b) { int r = 0; __try { __try { r = may(a); } __finally { ev(8); } r += may(b); } __except (1) { r = 7; } return r; }")
    c("__except in __finally", "int T(int a, int b) { int r = 0; __try { __try { r = may(a); } __except (a < 4) { r = 3; } r += may(b); } __finally { g0 = r; ev(r); } return r; }")
    c("__except twice", "int T(int a, int b) { int r = 0; __try { r = may(a); } __except (1) { r = 3; } ev(r); __try { r += may(b); } __except (b > 2) { r += 4; } return r; }")
    c("__finally, _abnormal_termination", "int T(int a, int b) { int r = 0; __try { r = may(a); } __finally { ev(_abnormal_termination() ? 1 : 2); } return r + b; }")
    c("__finally, a return in the __try", "int T(int a, int b) { int r = 0; __try { if (may(a) > 3) return b; r = may(b); } __finally { ev(r); } return r; }")


fill()
