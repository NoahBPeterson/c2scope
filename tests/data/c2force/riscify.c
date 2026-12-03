/* c2force `riscify FUNC K REG|none` (cl 13.10's Riscify, docs/c2/c2force.md "Riscify"; regalloc.md 6.6):
   tests/probes/c2force_riscify.py, riscifydrv.c runs them. `c2trace.py scratch riscify.c --func rsp --c2 13.10.3052`
   lists the GetReg calls (R rows): in rsp, call 2 splits `add eax, [q+8]` (edx) and call 5 `p[i] |= b` (edx; the
   scheduler puts the push between load and store, so both splits stay); call 1 is its block's first (the cursor at
   its reset). */
int ext(int);
int rsp(int *p, int *q, int i, int b) { int a = ext(i); p[i] |= b; ext(a); return a + q[1] + q[2]; }
