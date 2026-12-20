// tests/data/addr17 (addrwhy.py, docs/c2/symkeys.md 14): a synthetic of a Fallout 4 (cl 17.00 x64) address shape
struct Alias { void* a; void* b; int fill; int pad; };
struct Form { virtual void v0(); virtual void v1(); virtual void v2(); virtual int* Kind(); unsigned flags[8]; };
struct Quest { char pad[0x70]; Form** forms; char p2[8]; unsigned count; char p3[0x34]; Alias* aliases; };
extern int g_kind;
bool Fill(Quest* q, void* x, Form* f, Alias* a, void* y, void* z, bool* out);
void f1(Quest* q, unsigned start, void* y, void* z)
{
    bool out = false;
    bool ok = true;
    unsigned n = q->count;
    for (unsigned i = start; i < n; ++i) {
        if (!ok) continue;
        Form* f = q->forms[i];
        ok = (f->flags[3] >> 1) & 1;
        if (!f) continue;
        if (*f->Kind() == g_kind) {
            if (q->aliases[i].fill == 0) {
                Fill(q, y, f, &q->aliases[i], z, y, &out);
                if (out) break;
            }
        }
    }
}
