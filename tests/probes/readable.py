# readable.py: the lifter's C++ with structs, fields and methods, and the same object code (tools/readable.py)
import readable as _R

_BUILD = {"13.10.3077": "13.10", "14.00.50727.762": "14.00", "15.00.30729.1": "15.00"}
_TEXT = """struct il2c_vc0 {
    virtual void s0();
    virtual int s1(int);
};
struct C_00401000 { int FUN_00401000(int); };

extern "C" int __fastcall FUN_00402000(char* self, int edx_unused, int a4)
{
    int t1;
    int t2;
    float t3;
    float t4;
    float t5;
    t1 = (int)((int)(self));
    t2 = (int)(*(int*)((char*)(t1) + 76));
    if (t2 != (int)0) {
        ((il2c_vc0*)(t2))->s1((int)((int)(a4)));
        ((C_00401000*)(t2))->FUN_00401000((int)((int)1));
    }
    t3 = *(float*)((char*)(t1) + 12);
    t4 = *(float*)((char*)(t1) + 16);
    t5 = *(float*)((char*)(t1) + 20);
    *(float*)((char*)(t1) + 24) = (t3 * t3 + t4 * t4 + (t5 * t5));
    return (int)((int)(t2));
}"""
with tempfile.TemporaryDirectory() as _d:
    _b = _R.Build(os.path.join(_d, "u"), "/O2 /TP /arch:SSE /fp:fast")
    _t, _did = _R.readable(_TEXT, _b.flags, _b.stem, _b)
    check("readable: compiles", _did.get("error"), None)
    check("readable: the same object", _b.same([_t]), [True])
    check("readable: fields and calls through structs, no cast but the returned pointer's",
          (len(re.findall(r"\((?:int|float|char)\*?\)[\w(*&]", _t)), "->s1(" in _t or "->v1(" in _t, "f_4c" in _t), (1, True, True))
    check("readable: an unchanged text is the same object, another one is not",
          _b.same([_TEXT + "\n// x", _TEXT.replace("+ 24)", "+ 28)")]), [True, False])
