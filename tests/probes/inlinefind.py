# tools/inlinefind.py (docs/c2/inlinefind.md): one predicate inlined twice in a function and compiled differently, a
# getter too generic to search, and the Rust engine against the Python one. `twice.cpp` compiled by cl 13.10.3052 is kept as
# bytes, so the first checks need no compile. (A probe module of run_tests.py: check, HERE, os, sys come from there.)
import contextlib as _cl, io as _io, json as _js, subprocess as _sp, tempfile as _tf
sys.path[:0] = [os.path.join(HERE, "tools"), os.path.join(HERE, "tests")]
import codeflow as _cf, inlinefind as _if, inlinefind_truth as _tr

_WET = bytes.fromhex("8b4c24048bc183e00f83f803720583f809720883f915740333c0c3b801000000c3")
_KIND = bytes.fromhex("8b4424048b4004c3")
_PAIR = bytes.fromhex(
    "55568b74240c33ed85f60f84a3000000538b5c2418578b7c24188d9b000000005356e8000000008b4e148bc183e00f83c40883f803720583f809720983f9"
    "15740433d2eb05ba010000008b4f148bc183e00f83f803720583f809720983f915740433c0eb05b80100000033c985c00f95c133c085d20f95c03bc1752a"
    "395e0474255557e80000000003e88b47148bcd6bc92581c1b104000083c4080d00240000894f188947148b761085f60f856fffffff5f5b5e8bc55dc3")
_touch = ("a", "sym", "?touch@@YAHPAUZone@@H@Z")
_fns = {n: (_cf.decode(b, 0, "x86", rel), len(b)) for n, b, rel in (
    ("?is_wet@@YAHI@Z", _WET, {}), ("?kind_of@@YAHPAUZone@@@Z", _KIND, {}), ("?pair_up@@YAHPAUZone@@0H@Z", _PAIR, {35: _touch, 132: _touch}))}
_an = {n: _cf.analyse(i, 0, "x86") for n, (i, _s) in _fns.items()}
_sl = {n: _cf.Slim(a, _fns[n][1]) for n, a in _an.items()}
_lib = _if.Lib("x86", {}, {n: dict(size=_fns[n][1], raw=_sl[n], whole=None, spliced=()) for n in _sl if "pair" not in n})
_ix = _tr.ObjStats(_sl, "x86")
_fd = _if.Finder(_ix, [_lib], 300, False)
_c = _if.Caller(_an["?pair_up@@YAHPAUZone@@0H@Z"], "?pair_up@@YAHPAUZone@@0H@Z", 0, len(_PAIR), _fns["?pair_up@@YAHPAUZone@@0H@Z"][0])
_rows = _if.describe(_fd, _c, _fd.find(_c.slim, None, _c.name, 0, None, _c), False, (_sl["?is_wet@@YAHI@Z"], [], ""))
check("inlinefind: is_wet found twice in pair_up, its argument and its result named",
      [(_if.undecorate(r["helper"]), ["%x..%x" % t for t in r["ranges"]], r["args"], r["result"]) for r in _rows],
      [("is_wet", ["2c..41"], ["arg 0 = [esi+0x14]"], "in edx from 4a on"), ("is_wet", ["4f..61"], ["arg 0 = [edi+0x14]"], "in eax from 6a on")])
# a helper that reads p->x and p->y, and a caller that reads both again behind it for something else (own code, 13.10.3052):
#   float Slope::at(const Pt& p) const { return oz - ((p.y - oy) * ny + (p.x - ox) * nx) / nz; }
#   void put(Slope* s, Pt* p, Pt* out) { out[0].z = s->at(*p); out[1].x = p->x; out[1].y = p->y; ... }
_AT, _PUT = (bytes.fromhex(x) for x in (
    "8b442404d94004d86108d84914d900d86104d84910dec1d87118d8690cc20400",
    "8b442408d940048b4c2404d86108d84914d900d86104d84910dec1d87118d8690c8b4c240cd959088b1089510c8b50048951108b50088951148b108951188b500489511c8b50048951248b00894128c3"))
_f2 = {n: (_cf.decode(b, 0, "x86", {}), len(b)) for n, b in (("?at@Slope@@QBEMABUPt@@@Z", _AT), ("?put@@YAXPAUSlope@@PAUPt@@1@Z", _PUT))}
_a2 = {n: _cf.analyse(i, 0, "x86") for n, (i, _s) in _f2.items()}
_s2 = {n: _cf.Slim(a, _f2[n][1]) for n, a in _a2.items()}
_x2 = _tr.ObjStats(_s2, "x86")
_F2 = _if.Finder(_x2, [_if.Lib("x86", {}, {n: dict(size=_f2[n][1], raw=_s2[n], whole=None, spliced=()) for n in _s2 if "Slope@@QBE" in n})], 300, False)
_c2 = _if.Caller(_a2["?put@@YAXPAUSlope@@PAUPt@@1@Z"], "?put@@YAXPAUSlope@@PAUPt@@1@Z", 0, len(_PUT), _f2["?put@@YAXPAUSlope@@PAUPt@@1@Z"][0])
_r2 = _if.describe(_F2, _c2, _F2.find(_c2.slim, None, _c2.name, 0, None, _c2), False)
_store = min((x for x, i in _f2["?put@@YAXPAUSlope@@PAUPt@@1@Z"][0].items() if i.mn.startswith("fst")), default=None)
check("inlinefind: a copy ends at its last instruction, not at a later read of the same place (Mount & Blade 0x4b2880)",
      [(len(r["ranges"]), r["ranges"][0][1] <= _store) for r in _r2], [(1, True)])
check("inlinefind: the getter is left out as too generic", (_fd.considered, _fd.generic), (2, 1))
check("inlinefind: a draft that has one of the two copies", [r["draft"] for r in _rows], ["the draft has 1 of the 2 copies"] * 2)
check("inlinefind: decorated names", [_if.undecorate(n) for n in ("?f@C@ns@@QAEHXZ", "??0C@ns@@QAE@XZ", "??1C@@QAE@XZ", "??YV2@@QAEXABU0@@Z", "_memcpy",
      "??$f@H@@YAXH@Z", "?push_back@?$vector@PAUmesh@rgl@@V?$allocator@PAUmesh@rgl@@@std@@@std@@QAEXABQAUmesh@rgl@@@Z",
      "?size@?$vector@HV?$allocator@H@std@@@std@@QBEIXZ", "?a@?$v@V?$l@H@@@@QAEXXZ", "?a@?$v@PEBUn@@@@QEAAXXZ")],
      ["ns::C::f", "ns::C::C", "C::~C", "V2::operator+=", "memcpy", "??$f@H@@YAXH@Z", "vector<rgl::mesh*>::push_back", "vector<int>::size", "v<..>::a", "v<const n*>::a"])
check("inlinefind: instances of one template are a family", [_if.family(n) for n in ("?push_back@?$vector@PAUa@@V?$x@H@@@std@@QAEXXZ", "??$copy@PAH@std@@YAXXZ",
      "??0?$vector@H@std@@QAE@XZ", "?f@C@@QAEXXZ")], ["?push_back@?$vector", "??$copy", "??0?$vector", None])

if _if.c2build.rust_bin(_if.RUST_BIN):      # the two engines on these functions, then on a generated program
    import inlinefind_find_diff as _fdiff

    def _same(work):
        with _cl.redirect_stdout(_io.StringIO()) as o:
            bad = work()
        return (bad, "" if not bad else o.getvalue()[:1500])

    def _fixed():
        path = os.path.join(_tf.mkdtemp(), "find.jsonl")
        with open(path, "w") as f:
            f.write(_js.dumps(_fdiff.head(_ix.count, {}, {}, None)) + "\n")
            for r in _fdiff.rows(_ix, [_lib]):
                f.write(_js.dumps(r) + "\n")
            f.write(_js.dumps(dict(name=_c.name, va=None, slim=_if.slim_json(_c.slim))) + "\n")
        return _fdiff.compare(_fdiff.cand_text(_fd) + _fdiff.hits_text(_fd, _c.name, _fd.find(_c.slim, None, _c.name)), path, "twice")
    check("inlinefind: the Rust search equals the Python one on them", _same(_fixed), (0, ""))
    import argparse as _ap
    if ARCH != "ppc":
        check("inlinefind: and on a generated program compiled by this build", _same(lambda: _fdiff.programs(_ap.Namespace(first=1, seeds=1))), (0, ""))

# what was left out is named, and the exit status says so
_d = _tf.mkdtemp()
_hit = lambda n, **k: dict(dict(helper=n, va=None, size=30, source="project", kind="first", ranges=[[16, 32]], args=[], result="", evidence=30.0, ratio=1.0,
                                confidence="high", twin=False, also=[], draft_inlined=0, draft_calls=0, draft="", source_has=False,
                                original_calls=0, shown=n), **k)
_row = lambda va, *hits, **k: dict(dict(va=va, name="f" + va, size=9, limited=None, cut_short=0, hits=list(hits)), **k)


def _scan(name, rows, **last):
    with open(os.path.join(_d, name), "w") as f:
        f.write("".join(_js.dumps(r) + "\n" for r in rows + [dict(dict(searched=1, generic=0, missing_units=[], not_compared=[]), **last)]))
    return os.path.join(_d, name)


_old = _scan("old", [_row("01", _hit("a"), _hit("b")), _row("02", _hit("c")), _row("03", _hit("e"))])
_new = _scan("new", [_row("01", _hit("a"), _hit("d")), _row("02", _hit("c"), not_compared="it did not compile"), _row("03", _hit("e", source_has=True, draft_inlined=1))],
             not_compared=[dict(va="02", unit="u.cpp", why="it did not compile")])
with _cl.redirect_stdout(_io.StringIO()):
    _rc = _if.leads_main([_new, "--against", _old, "--out", os.path.join(_d, "leads.md")])
_t = open(os.path.join(_d, "leads.md")).read()
_part = lambda h: [l for l in _t.split("\n## " + h)[1].split("\n## ")[0].split("\n")[1:] if l.startswith("- ")]
check("inlinefind leads: rows left out head the file, and the exit status is 3", (_rc, _t.split("\n")[2], _t.split("\n")[4]),
      (3, "**INCOMPLETE: 1 rows were not compared, 0 units are not in the library.**", "- 1 rows skipped: u.cpp: it did not compile (02)"))
check("inlinefind leads: gone by the rules, gone because the draft has it, and not compared are three lists",
      [_part(h) for h in ("Gone: compared again", "Gone: the draft has it", "NOT KNOWN")],
      [["- 01 f01: b (30 bits before): not reported"], ["- 03 f03: e (30 bits before): the draft's source calls it now"],
       ["- 02 f02: c (30 bits before): it did not compile"]])
_kind = lambda *hs: [x["has"] for x in _if.leads_of({"1": dict(hits=hs)}).values()]
check("inlinefind leads: the source calls it: nothing to report where its code is there, a lead where it is not or a call is left",
      [_kind(_hit("h")), _kind(_hit("h", draft_inlined=1)), _kind(_hit("h", source_has=True, draft_inlined=1)), _kind(_hit("h", source_has=True)),
       _kind(_hit("h", source_twin="t", draft_inlined=1)), _kind(_hit("h", source_has=True, draft_calls=2, original_calls=1))],
      [["nothing"], ["the same code"], [], ["in other instructions"], ["in other instructions"], ["calls it"]])
_text = """int C::f(int a);
int g(int a) { return C::f(near(a)); }   // old(1)
C::C(int a) : x(a), y(0) { clamp<int>(a); }
int C::f(int a) const
{ /* gone(a) */ if (a) { return near (a); } return "far(" ? a : other_near; }
"""
check("inlinefind leads --source: the functions a definition's own text calls",
      [_if.named_in(_if.source_body(_text, f), ["?near@@YAHH@Z", "?old@@YAHH@Z", "?gone@@YAHH@Z", "?far@@YAHH@Z", "?f@C@@QBEHH@Z", "?clamp@@YAHH@Z"])
       for f in ("C::f", "g", "C::C", "C::h")], [["near"], ["near", "C::f"], ["clamp"], []])
if ARCH != "ppc":
    _s = {n: os.path.join(_d, n) for n in ("ok.cpp", "bad.cpp")}
    open(_s["ok.cpp"], "w").write("inline int k(int a) { return (a * 37 + 11) ^ 0x51; } int f(int a) { return k(a) + k(a + 5); }\n")
    open(_s["bad.cpp"], "w").write("int f( { }\n")
    _run = lambda *a: _sp.run([sys.executable, os.path.join(HERE, "tools", "inlinefind.py"), "lib", *_s.values(), "--out", os.path.join(_d, "x.lib"), *a,
                               "--", "/O2", "/TP"], capture_output=True, text=True, cwd=HERE)
    _r = _run()
    check("inlinefind lib: a unit that does not compile is named, exit status 3; 0 with --allow-missing",
          (_r.returncode, "did not compile: " + _s["bad.cpp"] in _r.stderr, _run("--allow-missing").returncode), (3, True, 0))

if ARCH not in ("ppc", "x64"):           # the other way round: the original calls what the draft expands (Mount & Blade 0x4552c0)
    import inlinefind_rs_diff as _rd
    _src = os.path.join(_d, "exp.cpp")
    open(_src, "w").write("""int g(int); struct T { int a, b; int name() { return g(a) + g(b) * 3; } int id() { return a; } };
inline int wrap(T* t) { return t->name() + 5; }
int once(T* t) { return t->name() ^ 9; }
int through(T* t, int n) { return n ? wrap(t) : g(n); }
int plain(T* t) { return g(t->a); }
#pragma auto_inline(off)
int g(int x) { return x * 7; }
""")
    _obj = {}
    for _o in ("/O2", "/Ob0"):
        _obj[_o] = os.path.join(_d, "exp%s.obj" % _o[1:])
        _sp.run([sys.executable, os.path.join(HERE, "tools", "msvc.py"), "cl", "/nologo", "/c", "/O2", "/Gy", "/TP", _o, "/Fo" + _obj[_o], _src], capture_output=True, cwd=HERE)
    _exe, _lst = _rd.make_image(_obj["/Ob0"], os.path.join(_d, "expimg"))
    _im = {n: va for va, _s, n in _if.read_list(_lst)}
    with open(os.path.join(_d, "exp.jsonl"), "w") as f:
        for n, va in _im.items():
            if n.split("@")[0] in ("?once", "?through", "?plain"):
                f.write(_js.dumps(dict(va="%08x" % va, unit="exp.cpp", func=n, obj=_obj["/O2"], ob0=_obj["/Ob0"])) + "\n")
    with _cl.redirect_stdout(_io.StringIO()):
        _rc = _if.main(["expanded", "--image", _exe, "--functions", _lst, "--drafts", os.path.join(_d, "exp.jsonl"), "--out", os.path.join(_d, "exp.md")])
    _t = [[c.strip() for c in l.split("|")[1:-1]] for l in open(os.path.join(_d, "exp.md")) if l.startswith("| ") and "(0x" in l]
    check("inlinefind expanded: a helper the original calls and the draft expands, direct or through another; plain calls are not listed",
          (_rc, sorted((r[0].split(" (")[0], r[4], r[8]) for r in _t)), (0, [("T::name", "once", ""), ("wrap", "through", "")]))
