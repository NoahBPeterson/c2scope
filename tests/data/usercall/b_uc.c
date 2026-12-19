/* The callees of b.c with their LTCG conventions declared, compiled without LTCG by the patched compiler */
#define NI __declspec(noinline)
int ext(int);
int g;
NI int __usercall __ebx k_ebx(int n) { int i, s = 0; for (i = 0; i < n; i++) s += ext(i); return s; }
NI int __usercall __edi __esi k_ediesi(int *a, int n) { int i, s = 0; for (i = 0; i < n; i++) s += a[i] * (i + 1); return s; }
NI int __usercall __ebx __esi __edi k_ebxesiedi(int *a, int n, int m) { int i, s = 0; for (i = 0; i < n; i++) s += (a[i] & m) * (i + 1); return s; }
NI int __usercall __eax __spoils __eax __ecx k_eaxecx(int a) { return a << g; }
NI int __usercall __eax __ecx __spoils __eax k_eax(int a, int b) { return a << b; }
