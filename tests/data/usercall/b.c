/* Callees, LTCG ground truth (docs/c2/ltcg.md sections 2-3). Nothing outside the /GL set reaches them, so
   each gets the convention its own entry block implies (MdmFlexParams) and the kill set of its own code. */
#define NI __declspec(noinline)
int ext(int);                       /* no body: a call to it kills eax, ecx, edx */
int g;
/* n arrives in ebx; kills eax, ecx, edx */
NI int k_ebx(int n) { int i, s = 0; for (i = 0; i < n; i++) s += ext(i); return s; }
/* a arrives in edi, n in esi; kills eax, ecx, edx */
NI int k_ediesi(int *a, int n) { int i, s = 0; for (i = 0; i < n; i++) s += a[i] * (i + 1); return s; }
/* a in ebx, n in esi, m in edi; kills eax, ecx, edx */
NI int k_ebxesiedi(int *a, int n, int m) { int i, s = 0; for (i = 0; i < n; i++) s += (a[i] & m) * (i + 1); return s; }
/* a arrives in eax; writes eax and ecx (shift count) only */
NI int k_eaxecx(int a) { return a << g; }
/* a in eax, b in ecx; writes eax only (reads ecx) */
NI int k_eax(int a, int b) { return a << b; }
