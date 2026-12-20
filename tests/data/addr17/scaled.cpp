// tests/data/addr17 (addrwhy.py, docs/c2/symkeys.md 14): a synthetic of a Fallout 4 (cl 17.00 x64) address shape
struct Lock { void LockForRead(); void UnlockRead(); };
struct AutoRead {
    Lock* l;
    AutoRead(Lock* p) : l(p) { p->LockForRead(); }
    ~AutoRead() { if (l) l->UnlockRead(); }
};
struct Extra;
struct ExtraList {
    Extra** data;   // +0
    unsigned __int64 cap; // +8
    unsigned count; // +0x10
    unsigned pad;
    Lock lock;      // +0x18
    unsigned short Count() { AutoRead r(&lock); return count; }
    Extra* GetAt(unsigned short i) { AutoRead r(&lock); return data[i]; }
};
struct Obj { char pad[0x20]; ExtraList* extra; };
void Add(Obj* dst, Extra* e);
void f1(Obj* dst, Obj* src)
{
    for (unsigned short i = 0; src->extra && i < src->extra->Count(); ++i) {
        Extra* e = src->extra ? src->extra->GetAt(i) : 0;
        if (e) Add(dst, e);
    }
}
