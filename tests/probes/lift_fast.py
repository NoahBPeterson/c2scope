# What keeps the lifter fast without changing what it writes: textre.py (re's answers), textmemo.py (results per text,
# counted work instead of the clock), firstpick.wanted (when the first answer is known: il2c_lift.unit, FIRST)
import re as _re
sys.path.insert(0, os.path.join(HERE, "tools"))
import firstpick as _fp, textmemo as _tm, textre as _tr

_pats = [r"\bt1\b", r"(?m)^\s+t1 = (.*);$", r"&\(?t1\b", r"(?i)T1", r"t1|t2", r"(?:t1)?x", r"(?!t1)t\d", r"t1$", r"(a4 )+", r"[t]1",
         r"(?<!\.)t1", r"", r"\(int\)\((t\d+)\)"]
_txts = ["", "t1", "    t1 = (int)(t2);\n    t12 = t1;", "at1 t11 .t1 T1 &t1 &(t1)", "a4 a4 x\nt1\n", "\u00e9t1 t1\u00e9"]
_same = lambda a, b: (a and (a.span(), a.groups())) == (b and (b.span(), b.groups()))
_bad = [(p, s) for p in _pats for s in _txts for _twice in (0, 1) if not (
    _same(_re.search(p, s), _tr.search(p, s)) and _same(_re.match(p, s), _tr.match(p, s)) and
    _same(_re.fullmatch(p, s), _tr.fullmatch(p, s)) and _re.findall(p, s) == _tr.findall(p, s) and
    [m.span() for m in _re.finditer(p, s)] == [m.span() for m in _tr.finditer(p, s)] and
    _re.sub(p, "<>", s) == _tr.sub(p, "<>", s) and _re.subn(p, "<>", s, 1) == _tr.subn(p, "<>", s, 1))]
check("textre: search, match, fullmatch, findall, finditer, sub and subn answer as re does", _bad, [])
check("textre: the text a match must contain", [_tr.must_have(_re.compile(p)) for p in (r"\bt12\b", r"^\s+int t12;$", r"a|b", r"(?i)abc")],
      ["t12", "int t12;", "", ""])

_n = []


@_tm.memo
def _rule(text, k=0):
    _n.append(text)
    if text == "bad":
        raise ValueError("no")
    return text + str(k)


_tm.begin("a")
_w = _tm.WORK[0]
_got = [_rule("xy"), _rule("xy"), _rule("xy", k=1)]
for _i in range(2):
    try:
        _rule("bad")
    except ValueError as _e:
        _got.append(str(_e))
check("textmemo: a rule runs once per text, its exception is kept, each run counts its text's length",
      (_got, _n, _tm.WORK[0] - _w), (["xy0", "xy0", "xy1", "no", "no"], ["xy", "xy", "bad"], 7))
with _tm.apart():
    _tm.begin("b")
    _rule("other")
_rule("xy")
_apart = (len(_n), _tm.WORK[0] - _w)
_tm.begin("b")
_rule("xy")
check("textmemo: another function's lift inside this one's leaves its results and its count alone; the next function "
      "starts empty", (_apart, len(_n)), ((4, 7), 5))
check("firstpick: every rule that is on says what it waits for (else the first answer waits for every version)",
      [n for n, _f in _fp.O2_RULES if _fp._on(n) and n not in _fp._WANTS], [])
