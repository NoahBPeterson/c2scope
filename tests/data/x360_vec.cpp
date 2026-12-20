// Vector (VMX / VMX128) code for the Xbox 360 tests (x360_tests, x360_6251_tests in tests/run_tests.py): every
// listing row's word decodes as the listing spells it (tools/ppcvmx.py), the regs report has vector pops (class 5,
// vr0 .. vr127), rasim check predicts them (the wide build, rasim128), and c2sched --verify replays vector regions.
// v_hot keeps 40 vectors live (vr32 .. vr63 and the 128-bit forms); v_keep keeps 40 live across a call
// (vr64 .. vr127: c2 treats vr0 .. vr63 as call-clobbered). docs/c2/port-x360-6251.md 5.5.
#include <vectorintrinsics.h>
extern "C" {
__vector4 v_ext(__vector4);
void v_sink(__vector4*);
__vector4 v_add(__vector4 a, __vector4 b) { return __vaddfp(a, b); }
__vector4 v_madd(__vector4 a, __vector4 b, __vector4 c) { return __vmaddfp(a, b, c); }
__vector4 v_dot(__vector4 a, __vector4 b) { return __vmsum3fp(a, b); }
__vector4 v_dot4(__vector4 a, __vector4 b) { return __vmsum4fp(a, b); }
__vector4 v_mul(__vector4 a, __vector4 b) { return __vmulfp(a, b); }
__vector4 v_perm(__vector4 a, __vector4 b, __vector4 c) { return __vperm(a, b, c); }
__vector4 v_permwi(__vector4 a) { return __vpermwi(a, VPERMWI_CONST(3,2,1,0)); }
__vector4 v_splt(__vector4 a) { return __vspltw(a, 2); }
__vector4 v_rlimi(__vector4 a, __vector4 b) { return __vrlimi(a, b, 4, 1); }
__vector4 v_splti() { return __vspltisw(-3); }
__vector4 v_zero() { return __vzero(); }
__vector4 v_load(const float* p) { return __lvx(p, 32); }
void v_store(__vector4 v, float* p, int o) { __stvx(v, p, o); }
__vector4 v_unal(const float* p) { return __loadunalignedvector(p); }
void v_unst(__vector4 v, float* p) { __storeunalignedvector(v, p); }
__vector4 v_sel(__vector4 a, __vector4 b, __vector4 c) { return __vsel(a, b, c); }
__vector4 v_logic(__vector4 a, __vector4 b) { return __vxor(__vand(a, b), __vor(a, __vnor(a, b))); }
__vector4 v_misc(__vector4 a, __vector4 b) { return __vsubfp(__vmaxfp(a, b), __vminfp(a, __vrsqrtefp(b))); }
__vector4 v_cmp(__vector4 a, __vector4 b) { return __vcmpgefp(__vcmpeqfp(a, b), __vcmpgtfp(a, b)); }
__vector4 v_cvt(__vector4 a) { return __vcfsx(__vctsxs(__vrfin(a), 0), 0); }
__vector4 v_merge(__vector4 a, __vector4 b) { return __vmrghw(__vmrglw(a, b), __vsldoi(a, b, 4)); }
__vector4 v_nmsub(__vector4 a, __vector4 b, __vector4 c) { return __vnmsubfp(a, b, c); }
__vector4 v_refp(__vector4 a) { return __vexptefp(__vlogefp(__vrefp(a))); }
__vector4 v_pk(__vector4 a, __vector4 b) { return __vpkd3d(a, b, VPACK_D3DCOLOR, VPACK_32, 3); }
__vector4 v_upk(__vector4 a) { return __vupkd3d(a, VPACK_D3DCOLOR); }
__vector4 v_lvsl(const float* p) { return __vperm(__lvx(p,0), __lvx(p,16), __lvsl(p, 0)); }
void v_ste(__vector4 v, float* p) { __stvewx(v, p, 4); }
__vector4 v_int(__vector4 a, __vector4 b) { return __vadduwm(__vsubuwm(a, b), __vslw(a, b)); }
__vector4 v_many(const __vector4* m, __vector4 v) {
    __vector4 x = __vspltw(v, 0), y = __vspltw(v, 1), z = __vspltw(v, 2), w = __vspltw(v, 3);
    __vector4 r = __vmulfp(m[0], x);
    r = __vmaddfp(m[1], y, r);
    r = __vmaddfp(m[2], z, r);
    return __vmaddfp(m[3], w, r);
}
__vector4 v_call(__vector4 a, __vector4 b) {
    __vector4 c = v_ext(a);
    __vector4 d = v_ext(__vaddfp(c, b));
    return __vmaddfp(a, b, __vaddfp(c, d));
}
void v_loop(__vector4* p, int n, __vector4 k) {
    for (int i = 0; i < n; i++)
        p[i] = __vmaddfp(p[i], k, __vspltw(k, 3));
}
__vector4 v_pk2(__vector4 a, __vector4 b) {
    return __vor(__vpkd3d(a, b, VPACK_NORMSHORT2, VPACK_64LO, 2), __vpkd3d(b, a, VPACK_FLOAT16_4, VPACK_64HI, 1));
}
__vector4 v_upk2(__vector4 a) { return __vaddfp(__vupkd3d(a, VPACK_NORMSHORT2), __vupkd3d(a, VPACK_FLOAT16_4)); }
__vector4 v_lr(const float* p) { return __vor(__lvlx(p, 0), __lvrx(p, 16)); }
void v_slr(__vector4 v, float* p) { __stvlx(v, p, 0); __stvrx(v, p, 16); }
void v_hot(__vector4* p, __vector4* q, __vector4 k) {
    __vector4 x0 = p[0], x1 = p[1], x2 = p[2], x3 = p[3], x4 = p[4], x5 = p[5], x6 = p[6], x7 = p[7], x8 = p[8], x9 = p[9], x10 = p[10], x11 = p[11], x12 = p[12], x13 = p[13], x14 = p[14], x15 = p[15], x16 = p[16], x17 = p[17], x18 = p[18], x19 = p[19], x20 = p[20], x21 = p[21], x22 = p[22], x23 = p[23], x24 = p[24], x25 = p[25], x26 = p[26], x27 = p[27], x28 = p[28], x29 = p[29], x30 = p[30], x31 = p[31], x32 = p[32], x33 = p[33], x34 = p[34], x35 = p[35], x36 = p[36], x37 = p[37], x38 = p[38], x39 = p[39];
    q[0] = __vmaddfp(x0, k, x7);
    q[1] = __vmaddfp(x1, k, x8);
    q[2] = __vmaddfp(x2, k, x9);
    q[3] = __vmaddfp(x3, k, x10);
    q[4] = __vmaddfp(x4, k, x11);
    q[5] = __vmaddfp(x5, k, x12);
    q[6] = __vmaddfp(x6, k, x13);
    q[7] = __vmaddfp(x7, k, x14);
    q[8] = __vmaddfp(x8, k, x15);
    q[9] = __vmaddfp(x9, k, x16);
    q[10] = __vmaddfp(x10, k, x17);
    q[11] = __vmaddfp(x11, k, x18);
    q[12] = __vmaddfp(x12, k, x19);
    q[13] = __vmaddfp(x13, k, x20);
    q[14] = __vmaddfp(x14, k, x21);
    q[15] = __vmaddfp(x15, k, x22);
    q[16] = __vmaddfp(x16, k, x23);
    q[17] = __vmaddfp(x17, k, x24);
    q[18] = __vmaddfp(x18, k, x25);
    q[19] = __vmaddfp(x19, k, x26);
    q[20] = __vmaddfp(x20, k, x27);
    q[21] = __vmaddfp(x21, k, x28);
    q[22] = __vmaddfp(x22, k, x29);
    q[23] = __vmaddfp(x23, k, x30);
    q[24] = __vmaddfp(x24, k, x31);
    q[25] = __vmaddfp(x25, k, x32);
    q[26] = __vmaddfp(x26, k, x33);
    q[27] = __vmaddfp(x27, k, x34);
    q[28] = __vmaddfp(x28, k, x35);
    q[29] = __vmaddfp(x29, k, x36);
    q[30] = __vmaddfp(x30, k, x37);
    q[31] = __vmaddfp(x31, k, x38);
    q[32] = __vmaddfp(x32, k, x39);
    q[33] = __vmaddfp(x33, k, x0);
    q[34] = __vmaddfp(x34, k, x1);
    q[35] = __vmaddfp(x35, k, x2);
    q[36] = __vmaddfp(x36, k, x3);
    q[37] = __vmaddfp(x37, k, x4);
    q[38] = __vmaddfp(x38, k, x5);
    q[39] = __vmaddfp(x39, k, x6);
}
void v_keep(__vector4* p, __vector4* q) {
    __vector4 x0 = p[0], x1 = p[1], x2 = p[2], x3 = p[3], x4 = p[4], x5 = p[5], x6 = p[6], x7 = p[7], x8 = p[8], x9 = p[9], x10 = p[10], x11 = p[11], x12 = p[12], x13 = p[13], x14 = p[14], x15 = p[15], x16 = p[16], x17 = p[17], x18 = p[18], x19 = p[19], x20 = p[20], x21 = p[21], x22 = p[22], x23 = p[23], x24 = p[24], x25 = p[25], x26 = p[26], x27 = p[27], x28 = p[28], x29 = p[29], x30 = p[30], x31 = p[31], x32 = p[32], x33 = p[33], x34 = p[34], x35 = p[35], x36 = p[36], x37 = p[37], x38 = p[38], x39 = p[39];
    v_sink(q);
    q[0] = __vaddfp(x0, x3);
    q[1] = __vaddfp(x1, x4);
    q[2] = __vaddfp(x2, x5);
    q[3] = __vaddfp(x3, x6);
    q[4] = __vaddfp(x4, x7);
    q[5] = __vaddfp(x5, x8);
    q[6] = __vaddfp(x6, x9);
    q[7] = __vaddfp(x7, x10);
    q[8] = __vaddfp(x8, x11);
    q[9] = __vaddfp(x9, x12);
    q[10] = __vaddfp(x10, x13);
    q[11] = __vaddfp(x11, x14);
    q[12] = __vaddfp(x12, x15);
    q[13] = __vaddfp(x13, x16);
    q[14] = __vaddfp(x14, x17);
    q[15] = __vaddfp(x15, x18);
    q[16] = __vaddfp(x16, x19);
    q[17] = __vaddfp(x17, x20);
    q[18] = __vaddfp(x18, x21);
    q[19] = __vaddfp(x19, x22);
    q[20] = __vaddfp(x20, x23);
    q[21] = __vaddfp(x21, x24);
    q[22] = __vaddfp(x22, x25);
    q[23] = __vaddfp(x23, x26);
    q[24] = __vaddfp(x24, x27);
    q[25] = __vaddfp(x25, x28);
    q[26] = __vaddfp(x26, x29);
    q[27] = __vaddfp(x27, x30);
    q[28] = __vaddfp(x28, x31);
    q[29] = __vaddfp(x29, x32);
    q[30] = __vaddfp(x30, x33);
    q[31] = __vaddfp(x31, x34);
    q[32] = __vaddfp(x32, x35);
    q[33] = __vaddfp(x33, x36);
    q[34] = __vaddfp(x34, x37);
    q[35] = __vaddfp(x35, x38);
    q[36] = __vaddfp(x36, x39);
    q[37] = __vaddfp(x37, x0);
    q[38] = __vaddfp(x38, x1);
    q[39] = __vaddfp(x39, x2);
}
}
