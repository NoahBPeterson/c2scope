// what the other files here call: bodies of their own, so a call has a real target in the linked image
int g_ext, g_step, g_sink;
int ext(int a) { g_ext += a; return g_ext; }
int step(int a, int b) { g_step = a - b; return g_step; }
void sink(int a) { g_sink = a; }
