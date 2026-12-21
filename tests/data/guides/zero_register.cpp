/* docs/guides/scarface.md example 4: when a zero gets a callee-saved register (cl 13.10, /O2).
 * The last block of two stores is one or two instructions long, so it is copied into both arms before registers are
 * given out and its zeros count twice; a third instruction of any kind stops the copy. */
struct T { int q, m0, m1, m2, m3; void two(int a); void two_plus(int a); void three(int a); void four(int a); };
void h(int);
void T::two(int a)      { if (a) h(a); m0 = 0; m1 = 0; }                    /* xor edi, edi */
void T::two_plus(int a) { if (a) h(a); m0 = 0; m1 = 0; m2 = 5; }            /* immediates */
void T::three(int a)    { if (a) h(a); m0 = 0; m1 = 0; m2 = 0; }            /* immediates */
void T::four(int a)     { if (a) h(a); m0 = 0; m1 = 0; m2 = 0; m3 = 0; }    /* xor edi, edi */
