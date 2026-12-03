/* prio.c's f with v's four uses written in both arms (tests/probes/c2force_prio.py): v's priority rises above w's
   (the arms' pressure counts v), so stock c2 pops v first; the late flow optimiser merges the identical tails, and the
   code is prio.c's f forced with `prio v before:w`, byte for byte (13.10.3052, 13.10.3077, 14.00, 15.00). */
int __stdcall g(int); int __stdcall h(int);
int f(int a, int b, int c) { int v = g(a); int w = h(b); g(w); g(w); g(w);
  if (c) { g(c); g(v); g(v); g(v); g(v); } else { h(c); g(v); g(v); g(v); g(v); }
  return h(w) + v; }
