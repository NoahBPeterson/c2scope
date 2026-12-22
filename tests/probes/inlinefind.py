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
check("inlinefind: the getter is left out as too generic", (_fd.considered, _fd.generic), (2, 1))
check("inlinefind: a draft that has one of the two copies", [r["draft"] for r in _rows], ["the draft has 1 of the 2 copies"] * 2)
check("inlinefind: decorated names", [_if.undecorate(n) for n in ("?f@C@ns@@QAEHXZ", "??0C@ns@@QAE@XZ", "??1C@@QAE@XZ", "??YV2@@QAEXABU0@@Z", "_memcpy",
      "??$f@H@@YAXH@Z")], ["ns::C::f", "ns::C::C", "C::~C", "V2::operator+=", "memcpy", "??$f@H@@YAXH@Z"])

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
