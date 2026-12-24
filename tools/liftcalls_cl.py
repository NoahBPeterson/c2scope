"""liftcalls_cl.py: the cases of `liftcalls.py run --cl`: callers and callees in C++, for cl itself to compile.

What cl makes of a call depends on both sides: a static function gets registers of its own, an argument no path reads stays
unread, a tail is shared. Naked pairs (liftcalls.py) say each form once; these say what cl really writes.

A case: (its name, its text). C is the caller, called as void C(int* p, int a, int b) or with a float* p, E, F, G,
H, T what it calls; these, and V, S, W, tE, tF (types, pointers), get a name of their own in the unit. NI is
__declspec(noinline). p points at 256 dwords: 0 .. 15 ints of any value, 16 .. 23 floats, 24 .. 31 four doubles; results go to
p[48] on."""

CASES = [
    ("fastcall callee, edx read in switch cases only", """
NI int __fastcall E(int op,int x){ switch(op){case 0:return x+1;case 1:return x*3;case 2:return x^0x55;case 3:return
x-9;case 4:return x<<2;case 5: return x|7;} return 0; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(p[0]&7,p[1]); p[49]=E(a&3,b);}
"""),
    ("static callee with a switch", """
static NI int E(int op,int x){ switch(op){case 0:return x+1;case 1:return x*3;case 2:return x^0x55;case 3:return x-9;case
4:return x<<2;case 5: return x|7;} return 0; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(p[0]&7,p[1]); p[49]=E(a&3,b);}
"""),
    ("static callee with a switch, 3 args", """
static NI int E(int op,int x,int y){ switch(op){case 0:return x+y;case 1:return x*3-y;case 2:return x^y;case 3:return
x-y*5;case 4:return y<<2;case 5: return x|7;} return 0; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(p[0]&7,p[1],p[2]); p[49]=E(a&3,b,p[3]);}
"""),
    ("stdcall callee with a switch", """
NI int __stdcall E(int op,int x,int y){ switch(op){case 0:return x+y;case 1:return x*3-y;case 2:return x^y;case 3:return
x-y*5;case 4:return y<<2;case 5: return x|7;} return 0; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(p[0]&7,p[1],p[2]); p[49]=E(a&3,b,p[3]);}
"""),
    ("__int64 result of a switch", """
NI __int64 E(int op,int x){ switch(op){case 0:return (__int64)x*x;case 1:return (__int64)x<<7;case 2:return x;case
3:return ((__int64)x<<32)|5;case 4:return -(__int64)x;} return 0; }
extern "C" void __cdecl C(int*p,int a,int b){ *(__int64*)(p+48)=E(p[0]&7,p[1]);}
"""),
    ("__int64 result, called through a pointer only", """
NI __int64 E(int x,int y){ return (__int64)x*y; } __int64 (*volatile tE)(int,int)=E;
extern "C" void __cdecl C(int*p,int a,int b){ *(__int64*)(p+48)=tE(p[0],p[1]);}
"""),
    ("__int64 result of a static, wrapped", """
static NI __int64 F(int x,int y){ return (__int64)x*y; } static NI __int64 E(int x,int y,int*q){ __int64 r=F(x,y);
q[50]=y; return r;}
extern "C" void __cdecl C(int*p,int a,int b){ *(__int64*)(p+48)=E(p[0],p[1],p);}
"""),
    ("float result kept over an int store", """
NI float E(float*p){ return p[0]*p[1]; } NI float F(float*p){ float r=E(p); ((int*)p)[40]=7; return r; }
extern "C" void __cdecl C(float*p,int a,int b){ p[32]=F(p+16);}
"""),
    ("float result kept over an int store, not read", """
NI float E(float*p){ p[33]=p[1]; return p[0]*p[1]; } NI float F(float*p){ float r=E(p); ((int*)p)[25]=7; return r; }
extern "C" void __cdecl C(float*p,int a,int b){ F(p+16);}
"""),
    ("float result through 5 wrappers", """
NI float E(float*p){ return p[0]*p[1]; } NI float F(float*p){ float r=E(p+1); ((int*)p)[40]=7; return r; } NI float
G(float*p){ float r=F(p+1); ((int*)p)[42]=7; return r; } NI float H(float*p){ float r=G(p+1); ((int*)p)[44]=7; return r; }
extern "C" void __cdecl C(float*p,int a,int b){ p[48]=H(p+16);}
"""),
    ("x returned, another float call's result stored", """
NI float E(float*p){ return p[0]*p[1]; } NI float F(float*p){ float r=E(p+1); ((int*)p)[40]=7; return r; } NI float
G(float*p){ float r=F(p+1); ((int*)p)[42]=7; return r; } NI float H(float*p,float x){ x=x*p[2]; p[34]=G(p); return x; }
extern "C" void __cdecl C(float*p,int a,int b){ p[48]=H(p+16,p[17]);}
"""),
    ("float result dropped on one path", """
NI float E(float*p){ return p[0]*p[1]; } NI float F(float*p,int a){ float r=E(p); if(a&1){ ((int*)p)[40]=7; return r;}
((int*)p)[41]=9; return r+1; }
extern "C" void __cdecl C(float*p,int a,int b){ p[48]=F(p+16,a);}
"""),
    ("fastcall through a pointer", """
NI int __fastcall E(int x,int y){ return x*3+y; } int (__fastcall*volatile tE)(int,int)=E;
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=tE(p[0],p[1]);}
"""),
    ("fastcall through a pointer, 3 args", """
NI int __fastcall E(int x,int y,int z){ return x*3+y-z*7; } int (__fastcall*volatile tE)(int,int,int)=E;
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=tE(p[0],p[1],p[2]);}
"""),
    ("fastcall unused edx", """
NI int __fastcall E(int x,int y,int z){ return x*3-z*7; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(p[0],p[1],p[2]);}
"""),
    ("fastcall unused ecx", """
NI int __fastcall E(int x,int y,int z){ return y*3-z*7; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(p[0],p[1],p[2]);}
"""),
    ("fastcall unused both", """
NI int __fastcall E(int x,int y,int z){ return z*7+1; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(p[0],p[1],p[2]);}
"""),
    ("fastcall recursion", """
NI int __fastcall E(int x,int y){ if(x<=0) return y; return E((x&15)-1,y*3+x)+1; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(p[0]&7,p[1]);}
"""),
    ("static recursion", """
static NI int E(int x,int y,int*q){ if(x<=0) return y; q[50]+=x; return E((x&15)-1,y*3+x,q)+q[50]; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(p[0]&7,p[1],p);}
"""),
    ("mutual recursion, statics", """
static int F(int x,int y); static NI int E(int x,int y){ if(x<=0) return y; return F((x&15)-1,y*3+x)+1; } static NI int
F(int x,int y){ if(x<=0) return y^5; return E((x&15)-1,y+x)*3; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(p[0]&7,p[1]);}
"""),
    ("static with a float and ints", """
static NI float E(float x,int n,float*q){ return x*q[n&3]+n; }
extern "C" void __cdecl C(float*p,int a,int b){ p[48]=E(p[16],a&3,p+16);}
"""),
    ("static struct by value", """
struct V{int a,b,c;}; static NI int E(V v,int k){ return v.a*3+v.b*k-v.c; }
extern "C" void __cdecl C(int*p,int a,int b){ V v; v.a=p[0]; v.b=p[1]; v.c=p[2]; p[48]=E(v,a);}
"""),
    ("struct of 8 bytes returned", """
struct V{int a,b;}; NI V E(int x,int y){ V v; v.a=x+y; v.b=x-y; return v; }
extern "C" void __cdecl C(int*p,int a,int b){ V v=E(p[0],p[1]); p[48]=v.a; p[49]=v.b;}
"""),
    ("struct of 8 bytes returned, one field used", """
struct V{int a,b;}; NI V E(int x,int y){ V v; v.a=x+y; v.b=x-y; return v; }
extern "C" void __cdecl C(int*p,int a,int b){ p[49]=E(p[0],p[1]).b;}
"""),
    ("struct of 8 bytes, loop in callee", """
struct V{int a,b;}; NI V E(int*q,int n){ V v; v.a=0; v.b=1; for(int i=0;i<n;i++){ v.a+=q[i]; v.b^=q[i]*3; } return v; }
extern "C" void __cdecl C(int*p,int a,int b){ V v=E(p,(a&7)); p[48]=v.a; p[49]=v.b;}
"""),
    ("struct returned on two paths", """
struct V{int a,b;}; NI V E(int*q,int n){ V v; v.a=n; v.b=q[1]; if(n>3){ v.a=q[2]; v.b=n*3; q[51]=1; } return v; }
extern "C" void __cdecl C(int*p,int a,int b){ V v=E(p,(a&7)); p[48]=v.a; p[49]=v.b;}
"""),
    ("struct of 12 returned", """
struct V{int a,b,c;}; NI V E(int x,int y){ V v; v.a=x+y; v.b=x-y; v.c=x; return v; }
extern "C" void __cdecl C(int*p,int a,int b){ V v=E(p[0],p[1]); p[48]=v.a; p[49]=v.b+v.c;}
"""),
    ("bool result kept, char args", """
NI bool E(char x,unsigned char y){ return x>y; }
extern "C" void __cdecl C(int*p,int a,int b){ bool q=E((char)p[0],(unsigned char)p[1]); p[48]=q; p[49]=q?a:b;}
"""),
    ("maybe used argument", """
static NI int E(int m,int x,int*q){ if(m&1) return q[2]; if(m&2) q[50]=3; return x*2; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(p[0],p[1],p);}
"""),
    ("callee passes its edx on", """
NI int __fastcall F(int x,int y){ return x*7+y; } NI int __fastcall E(int x,int y){ return F(x+1,y)*3; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(p[0],p[1]);}
"""),
    ("edx passed on through 6 fastcalls", """
NI int __fastcall G(int x,int y){ return x*7+y; } NI int __fastcall F(int x,int y){ return G(x+1,y)*3; } NI int __fastcall
E(int x,int y){ return F(x+1,y)*3; } NI int __fastcall H(int x,int y){ return E(x+1,y)*3; } NI int __fastcall T(int x,int
y){ return H(x+1,y)*3; } NI int __fastcall f_z(int x,int y){ return T(x+1,y)+1;} NI int __fastcall f_y(int x,int y){
return f_z(x+1,y)+1;}
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=f_y(p[0],p[1]);}
"""),
    ("two doubles over a static call", """
static NI void E(int*q){ q[50]++; }
extern "C" void __cdecl C(float*p,int a,int b){ double x=p[16]*p[17],y=p[18]+p[16]; E((int*)p); p[48]=(float)(x-y);
E((int*)p); p[49]=(float)(x*y);}
"""),
    ("memset idiom ebp", """
NI int E(int*q){ int s=0; int v[40]; for(int i=0;i<40;i++) v[i]=q[i&15]*i; for(int i=39;i>=0;i-=3) s=s*5+v[i]; return s; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(p); }
"""),
    ("g(q, x)", """
NI float E(float*q,float x){ return q[1]*x; }
extern "C" void __cdecl C(float*p,int a,int b){ p[48]=E(p+16,p[17]);}
"""),
    ("g(q, x) void", """
NI void E(float*q,float x){ q[21]=q[1]*x; }
extern "C" void __cdecl C(float*p,int a,int b){ E(p+16,p[17]);}
"""),
    ("g(q, x) then an int store", """
NI void E(float*q,float x){ q[21]=q[1]*x; }
extern "C" void __cdecl C(float*p,int a,int b){ E(p+16,p[17]); ((int*)p)[50]=a;}
"""),
    ("g(q, x, n)", """
NI void E(float*q,float x,int n){ q[21]=q[1]*x+n; }
extern "C" void __cdecl C(float*p,int a,int b){ E(p+16,p[17],a&7);}
"""),
    ("g(x, q)", """
NI void E(float x,float*q){ q[21]=q[1]*x; }
extern "C" void __cdecl C(float*p,int a,int b){ E(p[17],p+16);}
"""),
    ("g(q, x, y)", """
NI void E(float*q,float x,float y){ q[21]=q[1]*x+y; }
extern "C" void __cdecl C(float*p,int a,int b){ E(p+16,p[17],p[18]);}
"""),
    ("g(x) alone", """
NI void E(float x){ extern float tE; tE=x; } float tE;
extern "C" void __cdecl C(float*p,int a,int b){ E(p[17]);p[50]=tE;}
"""),
    ("stdcall g(q, x)", """
NI void __stdcall E(float*q,float x){ q[21]=q[1]*x; }
extern "C" void __cdecl C(float*p,int a,int b){ E(p+16,p[17]);}
"""),
    ("g(q, x) twice", """
NI void E(float*q,float x){ q[21]+=q[1]*x; }
extern "C" void __cdecl C(float*p,int a,int b){ E(p+16,p[17]); E(p+18,p[18]);}
"""),
    ("g(q, sum)", """
NI void E(float*q,float x){ q[21]=q[1]*x; }
extern "C" void __cdecl C(float*p,int a,int b){ E(p+16,p[17]+p[18]);}
"""),
    ("g(q, x) after a call", """
NI int F(float*q){ return ((int*)q)[-3]&3;} NI void E(float*q,float x){ q[21]=q[1]*x; }
extern "C" void __cdecl C(float*p,int a,int b){ int n=F(p+16); E(p+16+n,p[17]);}
"""),
    ("if g(q, x)", """
NI void E(float*q,float x){ q[21]=q[1]*x; }
extern "C" void __cdecl C(float*p,int a,int b){ if(a&1) E(p+16,p[17]);}
"""),
    ("tail g(q, x), result", """
NI float E(float*q,float x){ return q[1]*x; } NI float F(float*q,float x){ return E(q+1,x*q[2])*2; }
extern "C" void __cdecl C(float*p,int a,int b){ p[48]=F(p+16,p[17]);}
"""),
    ("local int, address taken", """
NI void E(int*q){ *q=*q*3+1; }NI int F(int a){ int x=a; E(&x); return x; }
extern "C" void __cdecl C(float*p,int a,int b){ ((int*)p)[48]=F(a);}
"""),
    ("local float, address taken", """
NI void E(float*q){ *q=*q*3+1; }NI float F(float*q){ float x=q[1]; E(&x); return x*q[2]; }
extern "C" void __cdecl C(float*p,int a,int b){ p[48]=F(p+16);}
"""),
    ("varargs, none given", """
#include <stdarg.h>
NI void E(int*q,int n,...){ va_list v; va_start(v,n); int s=q[1]; for(int i=0;i<n;i++) s=s*3+va_arg(v,int); q[40]=s;
va_end(v);}
extern "C" void __cdecl C(int*p,int a,int b){ E(p,0); p[41]=b; E(p+1,2,a,b);}
"""),
    ("varargs, address passed on", """
#include <stdarg.h>
NI int F(int*q,int n,char*v){ int s=n; for(int i=0;i<n;i++) s=s*3+((int*)v)[i]; q[40]=s; return s;} NI int E(int*q,int
n,...){ va_list v; va_start(v,n); int r=F(q,n,(char*)v); va_end(v); return r;}
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(p,0); p[49]=E(p+1,2,a,b);}
"""),
    ("void static, float kept over it", """
static NI void E(int*q,int v){ q[50]+=v; }
extern "C" void __cdecl C(float*p,int a,int b){ float x=p[16]*p[17]; E((int*)p,a); p[48]=x+p[18]; E((int*)p,b); }
"""),
    ("two floats kept over a static", """
static NI int E(int*q,int v){ q[50]+=v; return q[50]>>3; }
extern "C" void __cdecl C(float*p,int a,int b){ float x=p[16]*p[17],y=p[18]-p[19]; int k=E((int*)p,a); p[48]=x+y*k;
p[49]=x-y; }
"""),
    ("float loop with a static call", """
static NI void E(int*q,int v){ q[50]+=v; }
extern "C" void __cdecl C(float*p,int a,int b){ float s=0; for(int i=0;i<4;i++){ s+=p[16+i]*p[17+i]; E((int*)p,i);}
p[48]=s; }
"""),
    ("float static of two floats", """
static NI float E(float x,float y){ return x*y-1; }
extern "C" void __cdecl C(float*p,int a,int b){ p[48]=E(p[16],p[17]); p[49]=E(p[18],p[48]); }
"""),
    ("float static in a sum", """
static NI float E(float x,float y){ return x*y-1; }
extern "C" void __cdecl C(float*p,int a,int b){ p[48]=E(p[16],p[17])+E(p[18],p[19])*p[20]; }
"""),
    ("double callee in a sum", """
NI double E(double x,int n){ return x*n+0.5; }
extern "C" void __cdecl C(float*p,int a,int b){ p[48]=(float)(E(p[16],a&7)-E(p[17],3)); }
"""),
    ("float of float of float", """
NI float E(float x){ return x*x+1; }
extern "C" void __cdecl C(float*p,int a,int b){ p[48]=E(E(E(p[16]*0.125f)*0.25f)); }
"""),
    ("float in one arm from a call", """
NI float E(float*q){ return q[1]*q[2]; }
extern "C" void __cdecl C(float*p,int a,int b){ float x; if(a&1) x=E(p+16); else x=p[17]; p[48]=x*p[18]; }
"""),
    ("max over calls", """
NI float E(float*q,int i){ return q[i]*0.5f; }
extern "C" void __cdecl C(float*p,int a,int b){ float m=E(p+16,0); for(int i=1;i<5;i++){ float x=E(p+16,i); if(x>m) m=x;}
p[48]=m; }
"""),
    ("max over calls, result", """
NI float E(float*q,int i){ return q[i]*0.5f; } NI float F(float*q,int n){ float m=E(q,0); for(int i=1;i<n;i++){ float
x=E(q,i); if(x>m) m=x;} return m;}
extern "C" void __cdecl C(float*p,int a,int b){ p[48]=F(p+16,(a&3)+1); }
"""),
    ("compare of two results", """
NI float E(float*q){ return q[1]*q[2]; }
extern "C" void __cdecl C(int*p,int a,int b){ float*f=(float*)p+16; p[48]=E(f)<E(f+1)?a:b; p[49]=E(f)==E(f+2); }
"""),
    ("float returned on three ways", """
NI float E(float*q,int n){ if(n&1) return q[0]; if(n&2) return q[1]*q[2]; ((int*)q)[30]=n; return -1.0f; }
extern "C" void __cdecl C(float*p,int a,int b){ p[48]=E(p+16,a)+p[17]; }
"""),
    ("float or call returned", """
NI float E(float*q){ return q[1]*q[2]; } NI float F(float*q,int n){ if(n&1) return q[0]; if(n&2) return E(q+1);
((int*)q)[30]=n; return E(q)+1; }
extern "C" void __cdecl C(float*p,int a,int b){ p[48]=F(p+16,a)+p[17]; }
"""),
    ("recursive float", """
NI float E(float*q,int n){ if(n<=0) return q[0]; return E(q+1,n-1)*q[1]+1; }
extern "C" void __cdecl C(float*p,int a,int b){ p[48]=E(p+16,a&3); }
"""),
    ("float result ignored", """
NI float E(float*q){ q[30]=q[2]; return q[1]*q[2]; }
extern "C" void __cdecl C(float*p,int a,int b){ E(p+16); p[48]=p[17]; }
"""),
    ("float result, then int work", """
NI float E(float*q){ q[30]=q[2]; return q[1]*q[2]; } NI float F(float*q,int n){ float r=E(q); ((int*)q)[31]=n; if(n&1)
((int*)q)[32]=n*3; return r; }
extern "C" void __cdecl C(float*p,int a,int b){ p[48]=F(p+16,a); }
"""),
    ("method chain", """
struct V{int t; NI int m(int x){ return t*x; } NI V*n(int k){ t+=k; return this; } }; NI int E(V*v,int k){ return
v->n(k)->m(k+1)+v->m(3); }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E((V*)(p+5),a); }
"""),
    ("method static with floats", """
struct V{float t; NI float m(float x,int n){ return t*x+n; } }; NI float E(V*v,float k){ return v->m(k*2,3)+v->t; }
extern "C" void __cdecl C(float*p,int a,int b){ p[48]=E((V*)(p+16),p[18]); }
"""),
    ("static of 5 ints", """
static NI int E(int x,int y,int z,int u,int v){ return ((x*3+y)*3+z)*3+u-v; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(p[0],p[1],p[2],p[3],p[4]); p[49]=E(a,b,p[48],1,2); }
"""),
    ("static uses its arg in ebx style loop", """
static NI int E(int*q,int n,int k){ int s=0; for(int i=0;i<n;i++) s=s*k+q[i]; return s; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(p,a&7,b); p[49]=E(p+2,3,a); }
"""),
    ("static called with const in one place", """
static NI void E(int*q,int k,int v){ q[k&15]=v; } NI void F(int*q,int v){ E(q+40,3,v); }
extern "C" void __cdecl C(int*p,int a,int b){ E(p+44,a,b); F(p,a); }
"""),
    ("static returning in arms, tail", """
static NI int E(int x,int y){ return x*3^y; } NI int F(int x,int y){ if(x&1) return E(y,x); return E(x,y); }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=F(p[0],p[1]); }
"""),
    ("static 64-bit args", """
static NI int E(__int64 x,int y){ return (int)(x>>y); }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(*(__int64*)p,a&31); }
"""),
    ("__int64 add of results", """
NI __int64 E(int x,int y){ return ((__int64)x<<8)+y; }
extern "C" void __cdecl C(int*p,int a,int b){ *(__int64*)(p+48)=E(p[0],p[1])+E(p[2],p[3]); }
"""),
    ("__int64 compared", """
NI __int64 E(int x,int y){ return ((__int64)x<<8)+y; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(p[0],p[1])<E(p[2],p[3]); }
"""),
    ("unsigned __int64 result", """
NI unsigned __int64 E(unsigned x,unsigned y){ return (unsigned __int64)x*y; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=(int)(E(p[0],p[1])>>32); }
"""),
    ("__int64 result of arms, one int", """
NI __int64 E(int*q,int n){ if(n&1) return *(__int64*)q; if(n&2) return q[2]; return -1; }
extern "C" void __cdecl C(int*p,int a,int b){ *(__int64*)(p+48)=E(p,a); }
"""),
    ("__int64 passed on", """
NI __int64 E(int*q,int n){ if(n&1) return *(__int64*)q; return q[2]; } NI __int64 F(int*q,int n){ return E(q+1,n+1); }
extern "C" void __cdecl C(int*p,int a,int b){ *(__int64*)(p+48)=F(p,a); }
"""),
    ("divide result returned, remainder unused", """
NI int E(int x,int y){ return x/((y&7)+1); }
extern "C" void __cdecl C(int*p,int a,int b){ int r=E(p[0],p[1]); p[48]=r*3+p[2]; p[49]=r; }
"""),
    ("alloca-like big frame", """
NI int E(int*q){ int v[1500]; for(int i=0;i<1500;i+=31) v[i]=q[i&15]+i; int s=0; for(int j=0;j<1500;j+=31) s+=v[j]; return
s; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(p); }
"""),
    ("char and short args to a static", """
static NI int E(char x,short y,unsigned char z){ return x*3+y-z; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E((char)p[0],(short)p[1],(unsigned char)p[2]); }
"""),
    ("struct by value and this", """
struct V{int a,b,c;}; struct W{int t; NI int m(V v,int k){ return v.a*t+v.b*k-v.c; }};
extern "C" void __cdecl C(int*p,int a,int b){ V v={p[0],p[1],p[2]}; p[48]=((W*)(p+3))->m(v,a); } NI void E(){}
"""),
    ("callback with a context", """
typedef int(*tF)(void*,int); NI int E(void*c,int x){ return *(int*)c*x; } NI int F(tF f,void*c,int n){ int s=0; for(int
i=0;i<n;i++) s+=f(c,i+2); return s; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=F(E,p,a&7); }
"""),
    ("an argument only one path reads", """
NI int E(int n,int x,int y){ if(n&1) return x; return n*5; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(p[0],p[1],p[2]); p[49]=E(a,b,7); }
"""),
    ("the last argument is never read", """
NI int E(int x,int y,int z){ return x*3+y; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(p[0],p[1],p[2]); }
"""),
    ("the last argument is only passed on", """
NI int F(int x,int y,int z){ return x*3+y-z; } NI int E(int x,int y,int z){ return F(y,x,z)+1; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(p[0],p[1],p[2]); }
"""),
    ("a call's result as an argument", """
NI int F(int x){ return x*3; } NI int E(int x,int y){ return x-y*5; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(F(p[0]),F(p[1])); }
"""),
    ("arguments of two calls pushed together", """
NI int F(int*q,int x){ q[40]=x; return x+1; } NI int E(int*q,int x){ q[41]=x; return x*3; }
extern "C" void __cdecl C(int*p,int a,int b){ F(p,p[0]); E(p,p[1]); F(p+3,a); }
"""),
    ("one call, two ways to its argument", """
NI int E(int*q,int x,int y){ return q[x&7]-y; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(p,a&1?p[1]:p[2],b); }
"""),
    ("two calls of one tail", """
NI void E(int*q,int x,int y){ q[40]+=x-y; }
extern "C" void __cdecl C(int*p,int a,int b){ if(a&1) E(p,p[1],3); else if(a&2) E(p+1,p[2],3); else E(p,9,3); }
"""),
    ("a method of three arguments", """
struct V{int t; NI int m(int x,int y,int z){ return t*x+y-z*3; } }; NI int E(V*v,int k){ return v->m(k,3,v->t); }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E((V*)(p+5),a); }
"""),
    ("a method, called by another method", """
struct V{int t; NI int m(int x,int y){ return t*x+y; } NI int n(int x){ return m(x,t)+m(3,x); } }; NI int E(V*v,int k){
return v->n(k); }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E((V*)(p+5),a); }
"""),
    ("a pointer to a stdcall function", """
NI int __stdcall E(int x,int y){ return x*3-y; } int (__stdcall*volatile tE)(int,int)=E;
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=tE(p[0],p[1])+tE(a,b); }
"""),
    ("a pointer to a cdecl function of four", """
NI int E(int x,int y,int z,int w){ return ((x*3-y)*3+z)*3-w; } int (*volatile tE)(int,int,int,int)=E;
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=tE(p[0],p[1],p[2],p[3]); }
"""),
    ("a float beside ints, by a stdcall function", """
NI float __stdcall E(int n,float x,int m,float y){ return x*(n&15)-y*(m&7); }
extern "C" void __cdecl C(float*p,int a,int b){ p[48]=E(a,p[16],b,p[17]); }
"""),
    ("a double argument beside ints", """
NI double E(int n,double x,int m){ return x*(n&15)-(m&7); }
extern "C" void __cdecl C(float*p,int a,int b){ p[48]=(float)E(a,p[16],b); }
"""),
    ("a float argument moved as an int", """
struct S{int k; float x;}; NI float E(float x,int k){ return x*(k&7); }
extern "C" void __cdecl C(float*p,int a,int b){ S*s=(S*)(p+15); p[48]=E(s->x,s->k); }
"""),
    ("a local's address and a value in it", """
NI void E(int*q,int*o){ o[0]=q[0]*3; o[1]=q[1]-o[1]; }
extern "C" void __cdecl C(int*p,int a,int b){ int v[2]; v[0]=5; v[1]=a; E(p,v); p[48]=v[0]; p[49]=v[1]; }
"""),
    ("an array filled by one call, read by another", """
NI void F(int*o,int n){ for(int i=0;i<8;i++) o[i]=n*i; } NI int E(int*o,int k){ int s=0; for(int i=0;i<8;i++)
s=s*3+o[i]*k; return s; }
extern "C" void __cdecl C(int*p,int a,int b){ int v[8]; F(v,p[0]); p[48]=E(v,a); }
"""),
    ("a struct of 16 returned and passed on", """
struct V{int a,b,c,d;}; NI V F(int x,int y){ V v; v.a=x; v.b=y; v.c=x-y; v.d=x+y; return v; } NI int E(V v){ return
((v.a*3+v.b)*3+v.c)*3+v.d; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(F(p[0],p[1])); }
"""),
    ("stores beside a call that reads them", """
NI int E(int*q){ return q[40]*3-q[41]; }
extern "C" void __cdecl C(int*p,int a,int b){ p[40]=a; p[41]=p[1]; p[48]=E(p); p[41]=b; p[49]=E(p); }
"""),
    ("a loop over a call with four arguments", """
NI int E(int*q,int i,int k,int s){ return s*3+q[i]*k; }
extern "C" void __cdecl C(int*p,int a,int b){ int s=0; for(int i=0;i<7;i++) s=E(p,i,a,s); p[48]=s; }
"""),
    ("a static of two values, one constant everywhere", """
static NI int E(int x,int k){ return x*k+1; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(p[0],7); p[49]=E(p[1],7); }
"""),
    ("a static called from two functions", """
static NI int E(int x,int y,int z){ return (x*3+y)*3-z; } NI int F(int*q,int n){ return E(q[1],n,q[2])+1; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(p[0],a,b); p[49]=F(p,a); }
"""),
    ("a bool argument and a bool result", """
NI bool E(bool x,int y){ return x&&y>3; }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(p[0]>p[1],p[2]); }
"""),
    ("an unsigned char result used as an int", """
NI unsigned char E(int x){ return (unsigned char)(x*7); }
extern "C" void __cdecl C(int*p,int a,int b){ p[48]=E(p[0])+E(a); }
"""),
    ("a compare of a float result with zero", """
NI float E(float*q){ return q[1]-q[2]; }
extern "C" void __cdecl C(float*p,int a,int b){ if(E(p+16)>0) ((int*)p)[48]=a; else ((int*)p)[48]=b; }
"""),
]

_K = lambda why, m, *names: {n: (why, m) for n in names}
AT = r"wrong: store: at p\+(?:148|156|192|196): "
UNSET = "wrong: unset: .* is read and nothing sets it"
KNOWN = {              # lifter faults: name -> (why, what it fails with: as liftcalls.KNOWN). Some fail at some flags only.
    **_K("a register argument the callee reads in a switch's cases alone is not seen", AT + "|wrong: memory: ",
         "static callee with a switch", "static callee with a switch, 3 args", "fastcall callee, edx read in switch cases only"),
    **_K("the high half of an 8-byte result is lost: a switch, a pointer or a wrapper stands between the two sides", AT,
         "__int64 result of a switch", "__int64 result, called through a pointer only", "__int64 result of a static, wrapped",
         "__int64 passed on"),
    **_K("edx is not passed by a call through a pointer, nor by a function that calls itself", AT,
         "fastcall through a pointer", "fastcall through a pointer, 3 args", "fastcall recursion"),
    **_K("a float result left in st0 over later work is not followed through every caller",
         AT + "|wrong: result: the caller reads a result of type 1004", "x returned, another float call's result stored",
         "float result kept over an int store", "float result kept over an int store, not read", "float result through 5 wrappers",
         "float result, then int work"),
    **_K("a float stored over the dword `push ecx` made is not an argument of the call behind it", AT,
         "g(q, x)", "g(q, x) void", "g(q, x) then an int store", "stdcall g(q, x)", "g(q, x) twice", "g(q, sum)", "g(q, x) after a call",
         "tail g(q, x), result", "float of float of float", "method static with floats", "a float beside ints, by a stdcall function"),
    **_K("a float in xmm0, cl's own convention for a static function, is not modelled", UNSET,
         "static with a float and ints", "float static of two floats", "float static in a sum"),
    **_K("variable arguments passed on by their address: a call without any has none to point at", AT, "varargs, address passed on"),
    **_K("a tail call of a function without a result is given one", "wrong: c: the returned value", "void static, float kept over it"),
    **_K("/O1: `push esi; movsd` fills an argument with a string move", UNSET, "static struct by value", "struct of 12 returned",
         "struct by value and this", "a struct of 16 returned and passed on"),
    **_K("a register both arms push and one then changes: the call gets the changed value", AT, "static returning in arms, tail"),
}
ELSEWHERE = {          # .. these: not with the default (/O2 /arch:SSE2, cl 14.00)
    "fastcall callee, edx read in switch cases only", "float result kept over an int store", "float result kept over an int store, not read",
    "float result through 5 wrappers", "float result, then int work", "a float beside ints, by a stdcall function", "static struct by value",
    "struct of 12 returned", "struct by value and this", "a struct of 16 returned and passed on", "static returning in arms, tail"}
