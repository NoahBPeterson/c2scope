/* c2force `prio FUNC VAR[#k] first|last|before:OTHER|after:OTHER|N`: Color's pop order (docs/c2/c2force.md "Pop
   order"). tests/probes/c2force_prio.py; priodrv.c runs them; prio_reach.c is a source whose stock compile is the
   forced f (the reached state).
   f: v and w live across calls (callee-saved registers); w (5 references) pops before v (6, in the join block, whose
      pressure is 2) and takes esi. `prio v before:w` pops v first: v esi, w edi, which prio_reach.c's stock compile
      gives (its v uses written in both arms raise v's priority; the late flow optimiser merges the two tails again,
      so the instructions are f's).
   fx (/arch:SSE2): two double values of the XMM class (6); local10 (w) pops first (xmm0), local8 (v) second. */
int __stdcall g(int); int __stdcall h(int);
int f(int a, int b, int c) { int v = g(a); int w = h(b); g(w); g(w); g(w);
  if (c) { g(c); } else { h(c); }
  g(v); g(v); g(v); g(v); return h(w) + v; }

double fx(double a, double b, int c, double *o) { double v = a * 3.0, w = b * 5.0;
  o[0] = w + 1.0; o[1] = w * 2.0;
  if (c) { o[3] = a; } else { o[4] = b; }
  o[5] = v * 2.0; o[6] = v + 1.0; return v + w; }

/* sp: n (the loop bound) is cut by InsertSplitPoints before its pop and coloured as a later pass's piece; popped first
   (`prio n first`) it is coloured whole in pass 1: the split follows from the pop order (c2force.md "Splits"). */
int sp(int *p, int *q, int n) { int a = p[0] * 3; int b = q[0] * 5; int s = 0, i;
  for (i = 0; i < n; i++) s += (p[i] ^ a) + (q[i] ^ b);
  return s; }
