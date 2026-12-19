/* callee of the x87 probe: a arrives in eax; writes eax and ecx only */
int g;
__declspec(noinline) int k_eaxecx(int a) { return a << g; }
