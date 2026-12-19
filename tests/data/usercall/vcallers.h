/* a value computed before the call and stored after it; the callee writes ecx only, so eax and edx survive */
__declspec(dllexport) int c_ecx(int *p, int a, int b) { k_ecx(p); p[2] = a; p[3] = b; return a; }
