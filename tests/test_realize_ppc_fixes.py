#!/usr/bin/env python3
"""Focused synthetic regression tests for tools/realize_ppc.py and tools/realize.py fixes.

Covers:
  - --want-regs override and fN -> fpN normalization in realize_ppc.ppc_answers
  - Line-scoped register targeting, unique temp web selection, commutative operand swaps,
    non-commutative register swaps, and float-only diff detection in analyze_image_diffs
  - g_eqif safety (self-uninit init-decl, undeclared/future decl, out-of-scope, uninitialized
    local, conditional init, for-init scope, static decl, safe param/straight-line init)
  - _calls_at / g_ordercalls broken member expressions and no_auto gating (preserving non-no_auto)
  - g_condsplit no_auto gating (preserving non-no_auto)
  - _cond_safe declaration guard (preventing headdup2 from moving decl below its if condition)
  - g_helperbind bitfield skip and g_rw non-const reference hs_id/hs_cp skip
  - Trial deduplication across measure_edit / measure (singleexit-style reuse)

No private data, no compiler invocation required.
"""
import io
import json
import os
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stdout
from unittest import mock

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ["C2_BUILD"] = "6251"
sys.path.insert(0, os.path.join(HERE, "tools"))

import realize  # noqa: E402
import realize_ppc  # noqa: E402
import rwsweep  # noqa: E402
import helpersweep  # noqa: E402


def make_ctx(src, func_name, no_auto=True, cls=None):
    fns = helpersweep.functions(src)
    fn = next(f for f in fns if f[0] == func_name)
    B = rwsweep.Body(src, fn, cls)
    realize._more_decls(B, rwsweep)
    c = types.SimpleNamespace(
        text=src,
        prelude="",
        fn=fn,
        cls=cls,
        B=B,
        rw=rwsweep,
        hs=helpersweep,
        no_auto=no_auto,
        line0=src.count("\n", 0, fn[4]),
        a=types.SimpleNamespace(constructs=None, limit=None, with_store=False, jobs=1, max_compiles=60),
    )
    c.lineoff = lambda tok: src.count("\n", 0, B.toks[tok][1]) - c.line0
    return c


class TestRealizePpcTargeting(unittest.TestCase):
    def _make_ppc_ctx(self, src, diffs, int_regs, pops, asm_text="", func="?F@@YAHXZ", wantregs=None):
        td = tempfile.mkdtemp(prefix="rzppc_t_")
        asm_path = os.path.join(td, "base.asm")
        if asm_text:
            with open(asm_path, "w") as stream:
                stream.write(asm_text)
        base = types.SimpleNamespace(
            name=func,
            regs=int_regs,
            snap={"pops": pops},
            asm_path=asm_path if asm_text else "",
            blocks=[],
        )
        c = types.SimpleNamespace(
            out=td,
            img=b"\x00" * 16,
            base=base,
            func=func,
            prelude="",
            text=src,
            wantregs=dict(wantregs or {}),
            diffs=lambda _f: diffs,
        )
        return c

    def test_want_regs_overrides_image_inference(self):
        src = "int F() { int a = 1; int b = 2; int c = 3; return a + b + c; }\n"
        diffs = [
            (0x10, "word", "lwz r10, 0(r3)", "lwz r11, 0(r3)"),
        ]
        regs = {"a": ["r10"], "b": ["r10"], "c": ["r10"]}
        pops = [{"name": "a", "reg": "r10", "cls": 0, "kind": "local"}]
        c = self._make_ppc_ctx(src, diffs, regs, pops, wantregs={"objF": "r11"})
        a = types.SimpleNamespace(want_regs="objF=r11", no_partial=True)
        seen_cmd = []

        def fake_run(cmd, **_kw):
            seen_cmd.extend(cmd)
            return types.SimpleNamespace(stdout="# ok\n")

        buf = io.StringIO()
        with mock.patch.object(realize_ppc.subprocess, "run", side_effect=fake_run), redirect_stdout(buf):
            realize_ppc.ppc_answers(c, a)
        self.assertEqual(c.wantregs, {"objF": "r11"})
        self.assertIn("reg:objF=r11", seen_cmd)
        self.assertFalse(any(x.startswith("reg:a=") or x.startswith("reg:b=") or x.startswith("reg:c=") for x in seen_cmd))
        self.assertIn("override", buf.getvalue())

    def test_want_regs_normalizes_float_and_exits_cleanly(self):
        src = "float F(float x) { return x; }\n"
        c = self._make_ppc_ctx(src, [], {}, [], wantregs={"h": "f11", "e": "fp11"})
        a = types.SimpleNamespace(want_regs="h=f11,e=fp11", no_partial=True)
        buf = io.StringIO()
        with redirect_stdout(buf), self.assertRaises(SystemExit) as cm:
            realize_ppc.ppc_answers(c, a)
        self.assertIn("no integer register to realise", str(cm.exception))
        out = buf.getvalue()
        self.assertIn("h=fp11", out)
        self.assertIn("--class 1", out)

    def test_want_regs_normalizes_vector_and_exits_cleanly(self):
        src = "float F(float x) { return x; }\n"
        c = self._make_ppc_ctx(src, [], {}, [], wantregs={"h": "v11", "e": "vr11"})
        a = types.SimpleNamespace(want_regs="h=v11,e=vr11", no_partial=True)
        buf = io.StringIO()
        with redirect_stdout(buf), self.assertRaises(SystemExit) as cm:
            realize_ppc.ppc_answers(c, a)
        self.assertIn("no integer register to realise", str(cm.exception))
        out = buf.getvalue()
        self.assertIn("h=vr11", out)
        self.assertIn("--class 5", out)

    def test_line_scoping_picks_only_variable_on_differing_line(self):
        src = "\n".join([
            "void F(int* p) {",
            "    int word = p[0];",
            "    int node = p[1];",
            "    int objF = p[2];",
            "    p[3] = objF;",
            "}",
        ]) + "\n"
        asm = "\n".join([
            "?F@@YAXPAH@Z PROC NEAR",
            "; 4 : int objF = p[2];",
            "  00010\t81430008\t lwz r10, 8(r3)",
            "?F@@YAXPAH@Z ENDP",
        ]) + "\n"
        diffs = [(0x10, "word", "lwz r10, 8(r3)", "lwz r11, 8(r3)")]
        regs = {"word": ["r10"], "node": ["r10"], "objF": ["r10"]}
        c = self._make_ppc_ctx(src, diffs, regs, [], asm_text=asm, func="?F@@YAXPAH@Z")
        info = realize_ppc.analyze_image_diffs(c)
        self.assertEqual(info["int_wants"], {"objF": "r11"})
        self.assertEqual(realize_ppc.wanted_from_image(c), {"objF": "r11"})

    def test_ambiguous_register_without_lines_is_skipped(self):
        src = "void F() { int a = 1; int b = 2; }\n"
        diffs = [(0x10, "word", "lwz r10, 8(r3)", "lwz r11, 8(r3)")]
        regs = {"a": ["r10"], "b": ["r10"]}
        c = self._make_ppc_ctx(src, diffs, regs, [], asm_text="")
        info = realize_ppc.analyze_image_diffs(c)
        self.assertEqual(info["int_wants"], {})
        self.assertTrue(info["int_notes"])

    def test_unique_temp_web_included_when_no_named_var(self):
        src = "void F() {}\n"
        diffs = [(0x10, "word", "mr r29, r3", "mr r30, r3")]
        regs = {"t330": ["r29"]}
        pops = [{"name": "t330", "reg": "r29", "cls": 0, "kind": "temp"}]
        c = self._make_ppc_ctx(src, diffs, regs, pops)
        info = realize_ppc.analyze_image_diffs(c)
        self.assertEqual(info["int_wants"], {"t330": "r30"})

    def test_multiple_temps_or_imm_not_selected(self):
        src = "void F() {}\n"
        diffs = [(0x10, "word", "mr r29, r3", "mr r30, r3")]
        pops = [
            {"name": "t1", "reg": "r29", "cls": 0, "kind": "temp"},
            {"name": "t2", "reg": "r29", "cls": 0, "kind": "temp"},
        ]
        c = self._make_ppc_ctx(src, diffs, {"t1": ["r29"], "t2": ["r29"]}, pops)
        self.assertEqual(realize_ppc.analyze_image_diffs(c)["int_wants"], {})

        c_imm = self._make_ppc_ctx(src, diffs, {"imm0": ["r29"]}, [{"name": "imm0", "reg": "r29", "cls": 0, "kind": "imm"}])
        self.assertEqual(realize_ppc.analyze_image_diffs(c_imm)["int_wants"], {})

    def test_commutative_operand_swap_vs_mr_swap(self):
        src = "void F() { int a = 1; int b = 2; }\n"
        # Commutative indexed load swap -> classified as swap, not register reassignment
        diffs_swap = [(0x10, "word", "lwzx r8, r9, r31", "lwzx r8, r31, r9")]
        c_sw = self._make_ppc_ctx(src, diffs_swap, {"a": ["r9"], "b": ["r31"]}, [])
        info_sw = realize_ppc.analyze_image_diffs(c_sw)
        self.assertEqual(info_sw["int_wants"], {})
        self.assertEqual(len(info_sw["swaps"]), 1)
        # Non-commutative `mr r29, r30` vs `mr r30, r29` -> MUST still be a register reassignment!
        diffs_mr = [(0x10, "word", "mr r29, r30", "mr r30, r29")]
        c_mr = self._make_ppc_ctx(src, diffs_mr, {"a": ["r29"], "b": ["r30"]}, [])
        info_mr = realize_ppc.analyze_image_diffs(c_mr)
        self.assertEqual(info_mr["int_wants"], {"a": "r30", "b": "r29"})
        self.assertEqual(info_mr["swaps"], [])

    def test_float_only_diff_reports_class_1(self):
        src = "void F() { float h = 1.0f; }\n"
        diffs = [(0x18, "word", "lfs f0, 0x1c(r4)", "lfs f11, 0x1c(r4)")]
        pops = [{"name": "h", "reg": "fp0", "cls": 1, "kind": "local"}]
        c = self._make_ppc_ctx(src, diffs, {}, pops)
        a = types.SimpleNamespace(want_regs=None, no_partial=True)
        buf = io.StringIO()
        with redirect_stdout(buf), self.assertRaises(SystemExit) as cm:
            realize_ppc.ppc_answers(c, a)
        self.assertIn("no integer register to realise", str(cm.exception))
        out = buf.getvalue()
        self.assertIn("h=fp11", out)
        self.assertIn("--class 1", out)


class TestGeneratorSafety(unittest.TestCase):
    def test_eqif_skips_uninit_self_and_undeclared_and_allows_safe(self):
        src = "\n".join([
            "int ext(int);",
            "int F(int p) {",
            "    int first = ext(p);",
            "    int uninit;",
            "    int condInit;",
            "    if (p) { condInit = 1; }",
            "    int late = 0;",
            "    int assigned;",
            "    assigned = p + 1;",
            "    int x = ext(assigned);",
            "    if (p) {",
            "        int inner = 3;",
            "    }",
            "    for (int fi = 0; fi < p; ++fi) {",
            "        x += fi;",
            "    }",
            "    static int st = ext(p);",
            "    x = ext(x);",
            "    return x + late + uninit + condInit + first + st;",
            "}",
        ]) + "\n"
        c = make_ctx(src, "F", no_auto=True)
        sts = list(c.B.starts)
        # 1. Self-uninit on `int first = ext(p);` -> MUST NOT emit `int first; if ((int)first & 1) ...`
        first_decl_st = next(s for s in sts if "first = ext" in c.B.text[c.B.toks[s][1]:c.B.toks[s][1] + 24])
        self.assertEqual(list(realize.g_eqif(c, "first", [first_decl_st])), [])
        # Also verify no generated eqif for `first` declares `int first;` uninitialized.
        for _fam, _desc, edits, _tail in realize.g_eqif(c, "first", sts):
            self.assertNotIn("int first;", edits[0][2])
        # 2. `late` used before declaration line `int late = 0;` -> only statements AFTER `int late = 0;` allowed
        late_decl_st = next(s for s in sts if "late = 0" in c.B.text[c.B.toks[s][1]:c.B.toks[s][1] + 20])
        late_eqifs = list(realize.g_eqif(c, "late", sts))
        for _fam, _desc, edits, _tail in late_eqifs:
            pos = edits[0][0]
            self.assertGreater(pos, c.B.toks[late_decl_st][1])
        # 3. `uninit` never initialized -> skipped everywhere
        self.assertEqual(list(realize.g_eqif(c, "uninit", sts)), [])
        # 4. `condInit` only initialized inside `if (p)` -> skipped everywhere
        self.assertEqual(list(realize.g_eqif(c, "condInit", sts)), [])
        # 5. `inner` out of scope at `x = ext(x);` -> skipped
        x_call_st = next(s for s in sts if c.B.text[c.B.toks[s][1]:c.B.toks[s][1] + 10].startswith("x = ext"))
        self.assertEqual(list(realize.g_eqif(c, "inner", [x_call_st])), [])
        # 6. `fi` declared in `for(...)` header -> skipped at statements after loop
        self.assertEqual(list(realize.g_eqif(c, "fi", [x_call_st])), [])
        # 7. `static int st = ...` -> never rewritten
        st_stmt = next(s for s in sts if c.B.text[c.B.toks[s][1]:c.B.toks[s][1] + 10].startswith("static int"))
        self.assertEqual(list(realize.g_eqif(c, "p", [st_stmt])), [])
        # 8. `p` (parameter) on `int x = ext(assigned);` -> SAFE and allowed
        x_decl_st = next(s for s in sts if c.B.text[c.B.toks[s][1]:c.B.toks[s][1] + 12].startswith("int x = ext"))
        self.assertTrue(list(realize.g_eqif(c, "p", [x_decl_st])))
        # 9. `assigned` (straight-line assigned before `x_decl_st`) -> SAFE and allowed
        self.assertTrue(list(realize.g_eqif(c, "assigned", [x_decl_st])))

    def test_ordercalls_and_condsplit_member_chains_and_no_auto(self):
        src = "\n".join([
            "int foo(int);",
            "int bar(int);",
            "struct Item { void Vf12(Item*); Item* Vf1(); };",
            "struct Cont { Item** GetItems(); };",
            "void F(Cont* cont, Item* other, int i) {",
            "    cont->GetItems()[i]->Vf12(other);",
            "    Item* p = other->Vf1()->Vf1();",
            "    int r = foo(i) + bar(i);",
            "    if (foo(i) == 0) { r = 1; }",
            "}",
        ]) + "\n"
        # On Xbox 6251 (no_auto=True): neither condsplit nor ordercalls emits C++11 auto.
        c_xbox = make_ctx(src, "F", no_auto=True)
        sts_x = list(c_xbox.B.starts)
        self.assertEqual(list(realize.g_ordercalls(c_xbox, sts_x)), [])
        self.assertEqual(list(realize.g_condsplit(c_xbox, sts_x)), [])

        # On other targets (no_auto=False): broken member chains are skipped, valid calls preserved!
        c_other = make_ctx(src, "F", no_auto=False)
        sts_o = list(c_other.B.starts)
        oc = list(realize.g_ordercalls(c_other, sts_o))
        for _fam, _desc, edits, _tail in oc:
            joined = " ".join(e[2] for e in edits)
            self.assertNotIn("Vf12", joined)
            self.assertNotIn("->rz_b", joined)
            self.assertNotIn("->rz_a", joined)
        self.assertTrue(any("foo(i)" in e[2] and "bar(i)" in e[2] for _f, _d, es, _t in oc for e in es))
        cs = list(realize.g_condsplit(c_other, sts_o))
        self.assertTrue(any("auto rz_r = foo(i);" in e[2] for _f, _d, es, _t in cs for e in es))

    def test_cond_safe_rejects_decl_used_in_condition(self):
        src = "\n".join([
            "void F(int* p) {",
            "    unsigned int code = *p;",
            "    if (code >= 0x100) { *p = 0; }",
            "}",
        ]) + "\n"
        c = make_ctx(src, "F", no_auto=True)
        self.assertEqual(list(realize.g_headdup2(c, None, set())), [])

    def test_helperbind_skips_bitfield_and_wrap_skips_nonconst_ref(self):
        src = "\n".join([
            "struct Bits { unsigned short d:4; int normal; };",
            "int F(Bits* b, float& dst) {",
            "    unsigned char need = (unsigned char)(b->d >= 2);",
            "    float& ref = dst;",
            "    return b->normal + need + (int)ref;",
            "}",
        ]) + "\n"
        c = make_ctx(src, "F", no_auto=True)
        hb = list(realize.g_helperbind(c))
        self.assertFalse(any("->d)" in d for _f, d, _e, _t in hb))
        wraps = list(realize.g_rw(c, "wrap", set()))
        for _f, d, es, _t in wraps:
            if d.startswith(("hs_id(", "hs_cp(")):
                for s_, _e_, _r in es:
                    before = c.B.text[max(0, s_ - 40):s_]
                    self.assertFalse(before.rstrip().endswith("ref ="))


class TestDeduplication(unittest.TestCase):
    def test_measure_edit_reuses_identical_candidates_without_rebuilding(self):
        src = "int F(int x) { return x; }\n"
        c = make_ctx(src, "F", no_auto=True)
        c.out = tempfile.mkdtemp(prefix="rz_dedup_")
        c.base = types.SimpleNamespace(
            blocks=[], code=[], regs={"x": ["r3"]}, lines_of=lambda _b: [],
        )
        c.regs_ok = lambda _f: False
        c.regdiff = lambda _f: 1
        c.bdiff = lambda _f: 1
        build_calls = []

        def fake_build(tag, edits, tail):
            build_calls.append((tag, edits, tail))
            f = types.SimpleNamespace(
                blocks=[], code=[], masked=[], bag=[], shape=[], regs={"x": ["r3"]},
                pops=[], snap={}, name="F",
            )
            return f, os.path.join(c.out, tag + ".cpp")

        c.build = fake_build
        # Both edits generate the exact same single candidate (simulating singleexit across answers).
        shared_cand = ("singleexit", "shared goto", [(10, 10, "/*se*/")], "")
        st = dict(ncomp=0, closest=None, done=set(), pool=[])
        w1 = dict(kind="ref", var="x", block=1, n=1, text="ref:x:1")
        w2 = dict(kind="ref", var="x", block=2, n=1, text="ref:x:2")
        fake_delta = types.SimpleNamespace(
            code=0, bag=0, ident=0, regs={}, empty=lambda: True, strings=lambda: [],
        )
        with mock.patch.object(realize, "generate", return_value=[shared_cand, shared_cand]), \
             mock.patch.object(realize, "Delta", return_value=fake_delta), \
             mock.patch.object(realize, "verdict", return_value=("no", [])), \
             mock.patch.object(realize, "show"), \
             redirect_stdout(io.StringIO()):
            realize.measure_edit(c, c.a, w1, "a1_", st)
            realize.measure_edit(c, c.a, w2, "a2_", st)
        self.assertEqual(len(build_calls), 1)
        self.assertEqual(st["ncomp"], 1)
        self.assertEqual(len(st["pool"]), 1)


if __name__ == "__main__":
    unittest.main()
