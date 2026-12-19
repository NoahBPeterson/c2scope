/* callee of the eax probe: p arrives in eax; writes ecx only */
__declspec(noinline) void k_ecx(int *p) { p[1] = p[0]; }
