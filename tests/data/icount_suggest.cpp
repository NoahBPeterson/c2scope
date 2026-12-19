// probe for icount --suggest (docs/c2/icount.md section 7): the original names a subexpression, ours writes it twice.
// `name2` (naming the repeated `a->x - b->x`) is the edit that removes the difference.
struct V { float x, y, z; };
float sg_orig(V* a, V* b, float t, float* out) {
    float d = a->x - b->x;
    float r = d * t + a->y;
    *out = r * d;
    return r;
}
float sg_ours(V* a, V* b, float t, float* out) {
    float r = (a->x - b->x) * t + a->y;
    *out = r * (a->x - b->x);
    return r;
}
