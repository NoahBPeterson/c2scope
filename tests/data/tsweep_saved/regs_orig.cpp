// tests/tsweep_saved.py: the original of regs.cpp
void ext(int);
int tf(int* p, int n, int k) { int s = 0; for (int i = 0; i < n; i++) { ext(i); s += p[i] * k; ext(s); } return s + k; }
