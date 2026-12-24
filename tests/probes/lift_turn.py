# loops with several ways out (tools/loopturn.py) and searches that returned out of an inline function (tools/loopcall.py):
# their steps on texts alone (no compile)
sys.path.insert(0, os.path.join(HERE, "tools"))
import loopcall as _lc
import loopturn as _lt
_H = ('extern "C" int __cdecl FUN_00401000(int a4, int a8)\n{\n    int t1;\n    int t2;\n    int t3;\n%s}\n')
_TURN = '''    t1 = (int)(a4);
    if (t1 != a8) {
        do {
            if ((int)(*(int*)((char*)(t1))) == (int)7) {
                break;
            }
            t1 = (int)(t1 + (int)4);
            if (t1 == a8) {
                return 0;
            }
        } while (1);
        g(t1);
        return 1;
    }
    return %s;
'''
_COUNT = '''    t2 = (int)(*(int*)((char*)(a8)));
    t1 = (int)((int)0);
    t3 = (int)((int)-1);
    while (t1 %s t2) {
        if ((int)(*(int*)((char*)(a4) + t1*4)) == (int)7) {
            t3 = (int)(t1);
            break;
        }
        t1 = (int)(t1 + (int)1);
    }
    return t3;
'''
_POOL = '''    do {
        t2 = (int)(*(int*)((char*)(a4)));
        if (t2 != (int)0) {
            *(int*)((char*)(a4)) = (int)(*(int*)((char*)(t2)));
            t1 = (int)(t2);
            break;
        }
        t3 = (int)(refill(a4));
        if (t3 == (int)0) {
            t1 = (int)((int)0);
            break;
        }
    } while (1);
    h(t1);
    return %s;
'''
for _what, _f, _in, _want in (
        ("guard and bottom test with one end are the loop's head", _lt.first, _TURN % "0", ["while (t1 != a8) {", "return 1;"]),
        ("guard and bottom test with different ends stay", _lt.first, _TURN % "5", None),
        ("a count read ahead of the loop is read in its test", _lt.first, _COUNT % "<", ["while (t1 < ((int)(*(int*)((char*)(a8)))))"]),
        ("an end compared with != stays ahead", _lt.first, _COUNT % "!=", None),
        ("a loop whose ways out give one value is an inline function", _lc.calls, _POOL % "t1",
         ["static __forceinline int il2c_l1_00401000(int a4)", "return (int)(t2);", "t1 = il2c_l1_00401000(a4);"]),
        ("two values live behind the loop: no function", _lc.calls, _POOL % "t1 + t2", None)):
    _x = _f(_H % _in)
    check("lift: %s" % _what, _x if _want is None else [w for w in _want if w not in (_x or "")], None if _want is None else [])
