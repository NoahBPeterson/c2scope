# degoto's rewrites change how the control flow is spelled, never which statements run: every strategy over bodies of each shape,
# both sides run with made-up truth (tools/flowsame.py)
import degoto as _D
import flowsame as _F

_LOOP = """    t1 = f0();
    L1:;
    if (t1 != (int)0) {
        t2 = f1(t1);
        if (t2 < t1) {
            if (t2 != a4) {
                t3 = (int)(t3 + (int)1);
                goto L1;
            }
            if (t3 >= (int)0) goto L9;
        }
    }
    f5(t1);
    L9:;
    return (int)(t3);"""
_SWITCH = """    switch ((unsigned int)(a4)) { case 0: goto L1; case 1: case 3: goto L2; default: goto L3; }
    L1:;
    f1();
    if (a8 == (int)0) goto L4;
    f2();
    goto L4;
    L2:;
    f3();
    if (a8 > (int)2) goto L3;
    f4();
    L4:;
    f5();
    L3:;
    return;"""
_CROSS = """    if (a4 == (int)0) goto L1;
    f1();
    if (a8 == (int)0) goto L2;
    f2();
    goto L3;
    L1:;
    f3();
    if (a8 != (int)1) goto L3;
    L2:;
    f4();
    L3:;
    f5();
    return;"""
for _name, _b in (("a loop left in three ways", _LOOP), ("a switch whose cases share tails", _SWITCH), ("jumps across", _CROSS)):
    _n, _bad = 0, []
    for _s, _r, _o in _D.STRATEGIES + _D.JOINED:
        for _tidy in (False, True):
            try:
                _out = _D.run_strategy(_b.split("\n"), "return;" in _b, _r, dict(_o, tidy=_tidy))
            except _D.Fail:
                continue
            _n += 1
            _w = _F.differ(_b.split("\n"), _out)
            if _w:
                _bad.append((_s, _w))
    check("degoto: %s: every rewrite runs the same statements" % _name, (_bad, _n > 5), ([], True))
check("flowsame: sees a statement left out", _F.differ(_CROSS.split("\n"), _CROSS.replace("    f4();\n", "").split("\n")) is not None, True)
check("flowsame: sees a condition the wrong way round",
      _F.differ(_CROSS.split("\n"), _CROSS.replace("(a8 == (int)0)", "(a8 != (int)0)").split("\n")) is not None, True)
