// Loops with two ways out, choices between two locals and early returns (tests/probes/lift_flow.py): what c2 makes of
// them has to be read back as the source wrote it (tools/flowform.py, tools/joinret.py).
struct Fl { Fl* next; int key; int rank; };
extern int fl_make(int);
extern void fl_use(int);

// a heap's sift up: the loop ends at the top or at the first parent that is larger
void fl_sift(int* heap, int top, int at, int v)
{
    int up = (at - 1) >> 1;
    while (at > top && heap[up] < v) {
        heap[at] = heap[up];
        at = up;
        up = (at - 1) >> 1;
    }
    heap[at] = v;
}

// two tests, nothing done after the second
int fl_skip(Fl* p, int n)
{
    int k = 0;
    while (p && k < n) {
        fl_use(p->key);
        p = p->next;
        k++;
    }
    return k;
}

// the larger of two locals, by reference
inline const int& fl_max(const int& a, const int& b) { return a < b ? b : a; }
int fl_larger()
{
    int x = fl_make(3), y = fl_make(4);
    const int& m = fl_max(x, y);
    fl_use(m);
    return y;
}

// a return ahead of the work, its value the last one's
int fl_early(Fl* p, int k)
{
    if (!(p->key & 1))
        return 0;
    int r = fl_make(p->rank);
    if (r == k) {
        fl_use(r);
        p->rank = k;
        return 1;
    }
    return 0;
}
