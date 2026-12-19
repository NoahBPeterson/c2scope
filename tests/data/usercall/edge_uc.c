/* Edge cases of not saving a register parameter (patched compiler, no ground truth): the saves that must stay */
int ext(int);
int g;
/* a in esi, then esi reused for another value across the call: must still save esi */
int __usercall __esi e_reuse(int a) { int x = ext(a); int y = ext(x); int z = ext(y); return x + y + z; }
/* inline asm writes esi: must save esi */
int __usercall __esi e_asm(int a) { __asm { mov esi, 1 } return a; }
/* ebp parameter */
__declspec(noinline) int __usercall __ebp e_ebp(int a, int b) { int i, s = 0; for (i = 0; i < b; i++) s += ext(a + i); return s; }
int c_ebp(int a, int b) { return e_ebp(a, b) + a; }
/* __usercall (caller pops) and __userpurge (callee pops) with stack arguments, register args in ebx */
int __usercall __ebx e_cdecl(int a, int b, int c) { return a * b + c; }
int __userpurge __ebx e_std(int a, int b, int c) { return a * b + c; }
int c_stack(int a, int b, int c) { return e_cdecl(a, b, c) + e_std(c, b, a); }
/* recursive: writes its ebx parameter (ebx kept), never writes esi (esi dropped) */
int __usercall __ebx __esi e_rec(int a, int b) { return a ? e_rec(a - 1, b) + b : 0; }
