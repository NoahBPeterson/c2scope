/* The same callers, compiled without LTCG by the patched compiler: the declarations state the convention and
   kill set that LTCG derives in a.c + b.c */
int __usercall __ebx k_ebx(int n);
int __usercall __edi __esi k_ediesi(int *a, int n);
int __usercall __ebx __esi __edi k_ebxesiedi(int *a, int n, int m);
int __usercall __eax __spoils __eax __ecx k_eaxecx(int a);
int __usercall __eax __ecx __spoils __eax k_eax(int a, int b);
#include "callers.h"
