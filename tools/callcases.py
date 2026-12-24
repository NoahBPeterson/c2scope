"""callcases.py: the cases of liftcalls.py that cl itself compiles from C++, so that the conventions are cl's own.

Each is a unit with C(p, a, b), what the test calls, and the functions it calls (E, F, G, H). liftcalls.py puts every
unit into a namespace of its own and compiles it with the case's flags. S is a static function cl may give registers of its
own choice to; N one it may not inline."""
O2, SSE, FAST, O1 = "/O2", "/O2 /arch:SSE2", "/O2 /fp:fast", "/O1"
F = 'extern "C" void __cdecl C(float*p,int a,int b)'
I = 'extern "C" void __cdecl C(int*p,int a,int b)'


def fill(unit):
    """unit(group, name, text, roles, flags): one case"""
    def every(g, flags, name, text, roles="ce"):
        for fl in flags:
            unit(g, "%s: %s" % (fl, name), text, roles, fl)

    g = "compiled: a float pushed over ecx"
    x = "N void E(float*q,float x){ q[21]=q[1]*x; }"
    for fl in (O2, SSE, O1):
        unit(g, fl + ": r = E(q, x)", "N float E(float*q,float x){ return q[1]*x; }" + F + "{ p[48]=E(p+16,p[17]);}", "ce", fl)
        unit(g, fl + ": E(q, x)", x + F + "{ E(p+16,p[17]);}", "ce", fl)
        unit(g, fl + ": E(q, x), then an int store", x + F + "{ E(p+16,p[17]); ((int*)p)[50]=a;}", "ce", fl)
        unit(g, fl + ": E(q, x, n)", "N void E(float*q,float x,int n){ q[21]=q[1]*x+n; }" + F + "{ E(p+16,p[17],a&7);}", "ce", fl)
        unit(g, fl + ": E(x, q)", "N void E(float x,float*q){ q[21]=q[1]*x; }" + F + "{ E(p[17],p+16);}", "ce", fl)
        unit(g, fl + ": E(q, x, y)", "N void E(float*q,float x,float y){ q[21]=q[1]*x+y; }" + F + "{ E(p+16,p[17],p[18]);}", "ce", fl)
        unit(g, fl + ": E(x)", "float t; N void E(float x){ t=x; }" + F + "{ E(p[17]);p[50]=t;}", "ce", fl)
        unit(g, fl + ": E(q, x) of a __stdcall", x.replace("void E", "void __stdcall E") + F + "{ E(p+16,p[17]);}", "ce", fl)
        unit(g, fl + ": E(q, x) twice", "N void E(float*q,float x){ q[21]+=q[1]*x; }" + F + "{ E(p+16,p[17]); E(p+18,p[18]);}", "ce", fl)
        unit(g, fl + ": E(q, x + y)", x + F + "{ E(p+16,p[17]+p[18]);}", "ce", fl)
        unit(g, fl + ": E(q, x) after a call", "N int F(float*q){ return ((int*)q)[-3]&3;}" + x + F + "{ int n=F(p+16); E(p+16+n,p[17]);}", "cef", fl)
        unit(g, fl + ": if (a) E(q, x)", x + F + "{ if(a&1) E(p+16,p[17]);}", "ce", fl)
        unit(g, fl + ": return E(q, x) * 2", "N float E(float*q,float x){ return q[1]*x; } N float F(float*q,float x){ return E(q+1,x*q[2])*2; }" + F + "{ p[48]=F(p+16,p[17]);}", "cef", fl)
        unit(g, fl + ": a local int's address", "N void E(int*q){ *q=*q*3+1; } N int F(int a){ int x=a; E(&x); return x; }" + F + "{ ((int*)p)[48]=F(a);}", "cef", fl)
        unit(g, fl + ": E(E(E(x)))", "N float E(float x){ return x*x+1; }" + F + "{ p[48]=E(E(E(p[16]*0.125f)*0.25f)); }", "ce", fl)
        unit(g, fl + ": E(E(x), E(y))", "N float E(float x,float y){ return x-y*3; }" + F + "{ p[48]=E(E(p[16],p[17]),E(p[18],p[19])); }", "ce", fl)
        unit(g, fl + ": F(E(x), E(y))", "N float E(float x){ return x*x+1; } N float F(float x,float y){ return x-y*3; }" + F + "{ p[48]=F(E(p[16]),E(p[17])); }", "cef", fl)
    g = "compiled: one signature per callee"
    every(g, (O2, O1), "a __fastcall that calls itself", "N int __fastcall E(int x,int y){ if(x<=0) return y; return E((x&15)-1,y*3+x)+1; }" + I + "{ p[48]=E(p[0]&7,p[1]);}")
    every(g, (O2, O1), "a __fastcall of 3 that calls itself", "N int __fastcall E(int x,int y,int z){ if(x<=0) return y+z; return E((x&15)-1,z,y*3+x)+1; }" + I + "{ p[48]=E(p[0]&7,p[1],a);}")
    every(g, (O2, O1), "a static that calls itself", "S int E(int x,int y,int*q){ if(x<=0) return y; q[50]+=x; return E((x&15)-1,y*3+x,q)+q[50]; }" + I + "{ p[48]=E(p[0]&7,p[1],p);}")
    every(g, (O2, O1), "two statics that call each other", "static int F(int x,int y); S int E(int x,int y){ if(x<=0) return y; return F((x&15)-1,y*3+x)+1; } S int F(int x,int y){ if(x<=0) return y^5; return E((x&15)-1,y+x)*3; }" + I + "{ p[48]=E(p[0]&7,p[1]);}", "cef")
    every(g, (O2, O1, FAST), "a static called, then jumped to", "S void E(int*q,int v){ q[50]+=v; }" + F + "{ float x=p[16]*p[17]; E((int*)p,a); p[48]=x+p[18]; E((int*)p,b); }")
    every(g, (O2, O1), "a static called with its arguments swapped", "S int E(int x,int y){ return x*3^y; } N int F(int x,int y){ if(x&1) return E(y,x); return E(x,y); }" + I + "{ p[48]=F(p[0],p[1]); }", "cef")
    every(g, (O2, O1), "a static of 5", "S int E(int x,int y,int z,int u,int v){ return ((x*3+y)*3+z)*3+u-v; }" + I + "{ p[48]=E(p[0],p[1],p[2],p[3],p[4]); p[49]=E(a,b,p[48],1,2); }")
    every(g, (O2, O1), "a static called from two functions", "S void E(int*q,int k,int v){ q[k&15]=v; } N void F(int*q,int v){ E(q+40,3,v); }" + I + "{ E(p+44,a,b); F(p,a); }", "cef")
    every(g, (O2, O1), "a static given a call's result", "N int F(int*q){ return q[1]*3; } S int E(int x,int y,int z){ return x*3+y-z*7; }" + I + "{ p[48]=E(F(p),p[2],p[3]); p[49]=E(p[4],p[5],p[6]); p[50]=E(p[7],F(p+3),a); }", "cef")
    g = "compiled: through a pointer"
    every(g, (O2, O1), "a __fastcall of 2", "N int __fastcall E(int x,int y){ return x*3+y; } int (__fastcall*volatile t)(int,int)=E;" + I + "{ p[48]=t(p[0],p[1]);}")
    every(g, (O2, O1), "a __fastcall of 3", "N int __fastcall E(int x,int y,int z){ return x*3+y-z*7; } int (__fastcall*volatile t)(int,int,int)=E;" + I + "{ p[48]=t(p[0],p[1],p[2]);}")
    every(g, (O2, O1), "a __fastcall given to a function", "N int __fastcall E(int x,int y){ return x*3+y; } N int F(int(__fastcall*f)(int,int),int*q){ int s=0; for(int i=0;i<4;i++) s+=f(q[i],i); return s; }" + I + "{ p[48]=F(E,p);}", "cef")
    every(g, (O2, O1), "a __fastcall jumped to", "N int __fastcall E(int x,int y){ return x*3+y; } int (__fastcall*volatile t)(int,int)=E; N int __fastcall F(int x,int y){ return t(y,x); }" + I + "{ p[48]=F(p[0],p[1]);}", "cef")
    every(g, (O2, O1), "a __cdecl beside values kept", "N int E(int x,int y){ return x*3+y; } int (*volatile t)(int,int)=E;" + I + "{ int u=p[2],v=p[3]; p[48]=t(p[0],p[1]); p[49]=u*v; }")
    every(g, (O2, O1), "a __cdecl jumped to", "N int E(int x,int y){ return x*3+y; } int (*volatile t)(int,int)=E; N int F(int x,int y){ return t(x,y); }" + I + "{ p[48]=F(p[0],p[1]);}", "cef")
    g = "compiled: variable arguments"
    va = "N int E(int*q,int n,...){ va_list v; va_start(v,n); int r=F(q,n,(char*)v); va_end(v); return r;}"
    every(g, (O2, O1), "their address passed on", "N int F(int*q,int n,char*v){ int s=n; for(int i=0;i<n;i++) s=s*3+((int*)v)[i]; q[40]=s; return s;}" + va + I + "{ p[48]=E(p,0); p[49]=E(p+1,2,a,b);}", "cef")
    every(g, (O2, O1), "none given", "N void E(int*q,int n,...){ va_list v; va_start(v,n); int s=q[1]; for(int i=0;i<n;i++) s=s*3+va_arg(v,int); q[40]=s; va_end(v);}" + I + "{ E(p,0); p[41]=b; E(p+1,2,a,b);}")
    g = "compiled: floats in xmm registers"
    every(g, (SSE,), "a float and ints", "S float E(float x,int n,float*q){ return x*q[n&3]+n; }" + F + "{ p[48]=E(p[16],a&3,p+16);}")
    every(g, (SSE,), "two floats", "S float E(float x,float y){ return x*y-1; }" + F + "{ p[48]=E(p[16],p[17]); p[49]=E(p[18],p[48]); }")
    every(g, (SSE,), "two floats, in a sum", "S float E(float x,float y){ return x*y-1; }" + F + "{ p[48]=E(p[16],p[17])+E(p[18],p[19])*p[20]; }")
    every(g, (SSE,), "a double", "S double E(double x,int n){ return x*n+0.5; }" + F + "{ p[48]=(float)(E(p[16],a&7)-E(p[17],3)); }")
    every(g, (SSE,), "five floats", "S float E(float x,float y,float z,float u,float v){ return (x*y-z)*u+v; }" + F + "{ p[48]=E(p[16],p[17],p[18],p[19],p[20]); }")
    every(g, (SSE,), "a float passed on", "S float E(float x,float y){ return x*y-1; } S float F(float x,float y){ return E(x,y+2)*3; }" + F + "{ p[48]=F(p[16],p[17]); p[49]=F(p[18],p[48]); }", "cef")
    every(g, (SSE,), "a float stored", "S void E(float*q,float x){ q[21]=q[1]*x; }" + F + "{ E(p+16,p[17]); E(p+17,p[18]); }")
    every(g, (SSE,), "a float compared", "S int E(float x,float y){ return x<y?3:9; }" + F + "{ ((int*)p)[48]=E(p[16],p[17]); ((int*)p)[49]=E(p[18],0.5f); }")
    every(g, (SSE,), "a float that calls itself", "S float E(float*q,float x,int n){ if(n<=0) return x; q[30]+=x; return E(q+1,x*q[1],n-1)+q[2]; }" + F + "{ p[48]=E(p+16,p[17],a&3); }")
