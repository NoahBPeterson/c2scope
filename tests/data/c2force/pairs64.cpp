/* c2force's pair trials on x64 (cl 17.00 NColor; tests/probes/c2force_pairs.py; docs/c2/c2force.md "Pair trials"):
 * the "original" is this file compiled with c$1 and z$1 forced. Its register map proposes one move, w$1 -> rdi,
 * which is refused alone (z$1 holds edi); nothing else is proposed, so the greedy search derives nothing. The pair
 * stage tries the refused move with the move of its register's holder (z$1 -> rsi, the register w$1 kept): z$1
 * alone is as close, and on that compile the map proposes c$1 -> rbp, which the next greedy step keeps. */
extern "C" {
int h64(int);

int trade64(int a, int b, int c)
{
    int x = h64(a);
    int y = h64(b);
    int w = h64(c);
    h64(x + 1);
    h64(y + 2);
    h64(w + 3);
    h64(x - y + w);
    int z = h64(x ^ y);
    int v = h64(w ^ z);
    h64(z + 4);
    h64(v - 5);
    return z + v;
}
}
