// tests/tsweep_saved.py: variables that Color allocates, for the regs names of tsweep's metrics.
void ext(int);
int tf(int* p, int n, int k) { int s = 0; for (int i = 0; i < n; i++) { {{s += p[i] * k;<|>s += k * p[i];<|>ext(i); s += p[i] * k;}} ext(s); } return {{s<|>s + n<|>s + k}}; }
