"""Tests for the synthetic PowerPC alignment regression suite.

Standard library only; no compiler, SDK, game image or private data.

  uv run --no-sync python -B -m unittest discover -s research/6251/regression -v
"""
from __future__ import annotations

import importlib.util
import io
import json
import os
import random
import subprocess
import sys
import tempfile
import unittest
import warnings
from collections import Counter
from contextlib import redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import fixtures          # noqa: E402
import harness           # noqa: E402
import run_regression    # noqa: E402
import scoring           # noqa: E402

BASELINE = HERE / "report.json"
RUNNER = HERE / "run_regression.py"

_CACHE = {}


def _load_named(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def helpers():
    """Load both aligners (configured with the synthetic 6251 table) and their scoring modules."""
    if _CACHE:
        return _CACHE
    research = harness.load_implementation("research")
    ppcalign = harness.load_implementation("ppcalign")       # sys.modules['ppcalign']
    align_dir = ROOT / "research" / "6251" / "alignment"
    sys.modules["aligner"] = research
    truth = _load_named("truth", align_dir / "truth.py")
    bench = _load_named("benchmark", align_dir / "benchmark.py")
    sys.path.insert(0, str(ROOT / "tools" / "x360"))
    pbench = _load_named("ppcalign_bench", ROOT / "tools" / "x360" / "ppcalign_bench.py")
    _CACHE.update(research=research, ppcalign=ppcalign, truth=truth, bench=bench, pbench=pbench)
    return _CACHE


def _node(module, lex, mn, body="", extra=""):
    return fixtures.text_node(lex, mn, body, extra).build(module)


def _ins(module, word, mn, ops=""):
    return module.Ins(0, word, mn, ops)


class FixtureCatalogTests(unittest.TestCase):
    def test_unique_ids_metadata_and_categories(self):
        ids = [c.id for c in fixtures.CASES]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreaterEqual(len(ids), 50)
        allowed = {"positive", "abstention", "edge", "negative_control", "variant", "known_limitation"}
        for c in fixtures.CASES:
            self.assertTrue(c.title.strip(), c.id)
            self.assertIn(c.category, allowed, c.id)
            self.assertTrue(c.port_hint.strip(), c.id)
            self.assertTrue(c.regions, c.id)
            for r in c.regions:
                self.assertTrue(r.nodes, c.id)
                self.assertIsNotNone(c.expect.get(r.index), (c.id, r.index))
                self.assertIsNotNone(c.expected_for("ppcalign").get(r.index), (c.id, r.index))
                self.assertIsNotNone(c.expected_for("research").get(r.index), (c.id, r.index))

    def test_powerpc_encodings_match_documented_examples(self):
        self.assertEqual(fixtures.ppc_add(3, 4, 5), 0x7C642A14)
        self.assertEqual(fixtures.ppc_xor(6, 7, 8), 0x7CE64278)
        self.assertEqual(fixtures.ppc_addi(3, 4, 1), 0x38640001)
        self.assertEqual(fixtures.ppc_addi(10, 1, -4), 0x3941FFFC)
        self.assertEqual(fixtures.ppc_lis(3, 0x1234), 0x3C601234)
        self.assertEqual(fixtures.ppc_lwz(3, 4, 8), 0x80640008)
        self.assertEqual(fixtures.ppc_stw(5, 6, 12), 0x90A6000C)
        self.assertEqual(fixtures.PPC_BLR, 0x4E800020)
        self.assertEqual(fixtures.PPC_BEQ & 0xFFFF0000, 0x41820000)
        self.assertEqual(fixtures.PPC_BNE & 0xFFFF0000, 0x40820000)
        self.assertEqual((fixtures.ppc_bl(4) >> 26), 18)

    def test_listing_text_parses_in_both_implementations(self):
        h = helpers()
        txt = fixtures.listing_text("demo", [fixtures.row(fixtures.ppc_add(3, 4, 5), "add", "r3,r4,r5"),
                                             fixtures.row(fixtures.ppc_xor(6, 7, 8), "xor", "r6,r7,r8")])
        for impl in ("research", "ppcalign"):
            code = h[impl].listing(txt, "demo")
            self.assertEqual([i.off for i in code], [0, 4])
            self.assertEqual([i.word for i in code], [0x7C642A14, 0x7CE64278])
            self.assertEqual([i.mn for i in code], ["add", "xor"])
            self.assertEqual(code[0].ops, "r3,r4,r5")

    def test_every_finding_is_covered(self):
        used = set()
        for c in fixtures.CASES:
            for f in c.findings:
                self.assertIn(f, fixtures.FINDINGS, c.id)
                used.add(f)
        self.assertEqual(used, set(fixtures.FINDINGS))

    def test_documented_implementation_overrides(self):
        over = {c.id: set(c.overrides) for c in fixtures.CASES if c.overrides}
        for cid in ("unmoved_reloc_other_target_research_same",
                    "variant_8153_vspltisw128_without_vr0",
                    "variant_8153_rlwimi_written_source_last",
                    "variant_8153_lwsync_ignores_constant",
                    "variant_8153_mftb_ignores_constant",
                    "variant_8153_symbol_in_s0_note"):
            self.assertEqual(over.get(cid), {"ppcalign"}, cid)


class ImplementationResultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = harness.build_report(probes=True)
        cls.by_id = {c["id"]: c for c in cls.report["cases"]}

    def test_both_implementations_pass(self):
        self.assertEqual(self.report["exit_code"], 0)
        self.assertEqual(self.report["regressions"], [])
        self.assertEqual(self.report["totals"]["cases"], len(fixtures.CASES))
        self.assertEqual(self.report["totals"]["implementations"], 2)
        for impl in ("research", "ppcalign"):
            s = self.report["summary"][impl]
            self.assertEqual(s["regressions"], 0, impl)
            self.assertEqual(s["passed"], len(fixtures.CASES), impl)
            self.assertEqual(s["placement"]["wrong_unexpected"], 0, impl)
            self.assertEqual(s["order"]["wrong"], 0, impl)
            self.assertEqual(s["cases"], len(fixtures.CASES), impl)

    def test_accounting_sums_match_region_records(self):
        for impl in ("research", "ppcalign"):
            s = self.report["summary"][impl]
            p = Counter()
            o = Counter()
            cat = Counter()
            for row in self.report["cases"]:
                res = row["results"][impl]
                cat[res["category"]] += 1
                for reg in res["regions"]:
                    p[reg["placement"]["outcome"]] += 1
                    o[reg["order"]["outcome"]] += 1
            self.assertEqual(s["placement"]["total"], sum(p.values()))
            for k in ("correct", "wrong", "abstain"):
                self.assertEqual(s["placement"][k], p[k], (impl, k))
            self.assertEqual(s["order"]["total"], sum(o.values()))
            for k in ("same_correct", "reordered_correct", "abstain", "wrong"):
                self.assertEqual(s["order"][k], o[k], (impl, k))
            for c, n in cat.items():
                self.assertEqual(s["by_category"][c]["cases"], n)

    def test_known_limitations_are_expected_wrong_not_regressions(self):
        for impl in ("research", "ppcalign"):
            p = self.report["summary"][impl]["placement"]
            self.assertEqual(p["wrong"], 2, impl)
            self.assertEqual(p["wrong_expected_known"], 2, impl)
            self.assertEqual(p["wrong_unexpected"], 0, impl)
        for cid in ("known_limit_damaged_trace_region_alone", "known_limit_foreign_region_alone"):
            row = self.by_id[cid]
            self.assertEqual(row["category"], "known_limitation")
            for impl in ("research", "ppcalign"):
                res = row["results"][impl]
                self.assertTrue(res["passed"], (cid, impl))
                reg = res["regions"][0]
                self.assertEqual(reg["placement"]["outcome"], "wrong")
                self.assertTrue(reg["placement"]["known_wrong_expected"])
                self.assertTrue(reg["placement"]["truth_lines"] != reg["placement"]["lines"])

    def test_variant_findings_behave_as_documented(self):
        row = self.by_id["unmoved_reloc_other_target_research_same"]
        self.assertEqual(row["results"]["research"]["regions"][0]["order"]["status"], "same")
        pv = row["results"]["ppcalign"]["regions"][0]["order"]
        self.assertEqual(pv["status"], "abstain")
        self.assertEqual(pv["reason_code"], "UNMOVED_RELOC_OTHER_TARGET")
        for cid in ("variant_8153_vspltisw128_without_vr0", "variant_8153_rlwimi_written_source_last",
                    "variant_8153_lwsync_ignores_constant", "variant_8153_mftb_ignores_constant",
                    "variant_8153_symbol_in_s0_note"):
            row = self.by_id[cid]
            self.assertEqual(row["results"]["research"]["regions"][0]["placement"]["outcome"], "abstain", cid)
            self.assertEqual(row["results"]["ppcalign"]["regions"][0]["placement"]["outcome"], "correct", cid)

    def test_reason_codes_and_stages_are_structured(self):
        seen_place = set()
        seen_order = set()
        for row in self.report["cases"]:
            for impl in ("research", "ppcalign"):
                res = row["results"][impl]
                self.assertTrue(res["reason"], (row["id"], impl))
                self.assertTrue(res["port_hint"], row["id"])
                for reg in res["regions"]:
                    p, o = reg["placement"], reg["order"]
                    for rec, seen in ((p, seen_place), (o, seen_order)):
                        self.assertTrue(rec["reason_code"], row["id"])
                        self.assertNotIn(" ", rec["reason_code"], row["id"])
                        self.assertTrue(rec["stage"], row["id"])
                        seen.add(rec["reason_code"])
                    if p["lines"] is None:
                        self.assertEqual(p["outcome"], "abstain")
                        self.assertIsNone(p["how"])
                    if p["outcome"] == "abstain" and "nearest_window" not in reg:
                        # codeless/unknown/issue-order prechecks have no nearest window by design
                        self.assertIn(p["reason_code"], {"UNKNOWN_NODE_KIND", "FEWER_THAN_TWO_INSTRUCTIONS",
                                                         "ISSUE_ORDER_NOT_NODE_LIST"})
        expected_place_codes = {
            "PLACED_UNIQUE", "PLACED_BY_TRACE_ORDER", "UNKNOWN_NODE_KIND", "FEWER_THAN_TWO_INSTRUCTIONS",
            "ISSUE_ORDER_NOT_NODE_LIST", "FITS_NOWHERE", "AMBIGUOUS_TWO_PLACES",
            "AMBIGUOUS_THREE_OR_MORE_PLACES", "MOST_TRACE_DOES_NOT_FIT", "TRACE_ORDER_CONFLICT",
            "WRONG_PLACEMENT",
        }
        self.assertTrue(expected_place_codes <= seen_place, expected_place_codes - seen_place)
        expected_order_codes = {
            "SAME_ORDER", "REORDERED", "WORD_COUNT_MISMATCH", "NOT_A_PERMUTATION", "REPEATED_WORD",
            "UNMOVED_RELOC_OTHER_TARGET", "MOVED_RELOC_UNCHECKABLE", "MOVED_RELOC_OTHER_TARGET",
            "DEPENDENCE_REVERSED",
        }
        self.assertTrue(expected_order_codes <= seen_order, expected_order_codes - seen_order)

    def test_nearest_window_diagnostics_explain_mismatch_fields(self):
        row = self.by_id["mismatch_displacement_fits_nowhere"]
        for impl in ("research", "ppcalign"):
            near = row["results"][impl]["regions"][0]["nearest_window"]
            self.assertIsNotNone(near)
            self.assertEqual(near["reasons"][0], "displacement")
        row = self.by_id["mismatch_immediate_fits_nowhere"]
        for impl in ("research", "ppcalign"):
            self.assertEqual(row["results"][impl]["regions"][0]["nearest_window"]["reasons"][0], "immediate")
        row = self.by_id["abstain_moved_bl_uncheckable_symbol"]
        self.assertEqual(row["results"]["ppcalign"]["regions"][0]["order"]["reason_code"],
                         "MOVED_RELOC_UNCHECKABLE")

    def test_build_table_probes(self):
        probes = {p["build"]: p for p in self.report["build_table_probes"]}
        self.assertEqual(set(probes), {"6251", "xbox360", "14.00"})
        for p in probes.values():
            self.assertTrue(p["passed"], p)
        self.assertEqual(probes["6251"]["actual"]["pseudo"], "0x293")
        self.assertEqual(probes["xbox360"]["actual"]["pseudo"], "0x295")
        self.assertEqual(probes["14.00"]["actual"]["count"], 0)
        # C2NAMES mapping: 6251 0x282 is loffs, 8153 0x282 is lea and 0x283 is loffs
        self.assertEqual(probes["6251"]["actual"]["spots"]["0x282"], "loffs")
        self.assertEqual(probes["xbox360"]["actual"]["spots"]["0x282"], "lea")
        self.assertEqual(probes["xbox360"]["actual"]["spots"]["0x283"], "loffs")

    def test_findings_report_all_covered(self):
        fs = self.report["findings"]
        self.assertEqual(set(fs), set(fixtures.FINDINGS))
        for fid, f in fs.items():
            self.assertTrue(f["covered"], fid)
            self.assertTrue(f["cases"], fid)

    def test_report_is_stably_ordered(self):
        for impl in ("research", "ppcalign"):
            s = self.report["summary"][impl]
            self.assertEqual(list(s["by_category"]), sorted(s["by_category"]))
            self.assertEqual(list(s["place_reason_codes"]), sorted(s["place_reason_codes"]))
            self.assertEqual(list(s["order_reason_codes"]), sorted(s["order_reason_codes"]))
        self.assertEqual([c["id"] for c in self.report["cases"]], [c.id for c in fixtures.CASES])


class ScoringTests(unittest.TestCase):
    def _classic(self, bench_name):
        h = helpers()
        impl = "research" if bench_name == "bench" else "ppcalign"
        module = h[impl]
        bench = h[bench_name]
        spec = fixtures.get_case("core_swap_around_codeless")
        case = harness.make_case(module, spec)
        spots = {0: {1: 0, 2: None, 3: 1}}
        rows = [(True, "add", "xor"), (True, "xor", "add")]
        return module, bench, case, spots, rows

    def test_score_place_correct_wrong_and_abstain(self):
        h = helpers()
        for bench_name in ("bench", "pbench"):
            module, bench, case, spots, rows = self._classic(bench_name)
            good = module.Place({1: 0, 3: 1}, "unique", None)
            wrong = module.Place({1: 0, 3: 0}, "unique", None)
            order = module.Place({1: 0, 3: 1}, "order", None)
            abstain = module.Place(None, None, "fits nowhere")
            self.assertEqual(bench.score_place(good, spots[0]), "correct, unique")
            self.assertEqual(bench.score_place(order, spots[0]), "correct, order")
            self.assertEqual(bench.score_place(wrong, spots[0]), "WRONG, unique")
            self.assertEqual(bench.score_place(abstain, spots[0]), "abstain: fits nowhere")

    def _reversed_pairs(self, bench_name):
        h = helpers()
        return (h["truth"] if bench_name == "bench" else h["pbench"]).reversed_pairs

    def test_score_order_correct_wrong_and_abstain(self):
        h = helpers()
        for bench_name in ("bench", "pbench"):
            module, bench, case, spots, rows = self._classic(bench_name)
            rev = self._reversed_pairs(bench_name)
            V = module.Verdict
            good = V("reordered", None, (0, 1), (3, 2, 1), ((1, 3),))
            wrong_pairs = V("reordered", None, (0, 1), (3, 2, 1), ((1, 2),))
            missed = V("same", None, (), (1, 2, 3), ())
            abstain = V("abstain", "the original order would break a data dependence", (0, 1), None, None)
            self.assertEqual(bench.score_order(good, spots[0], rows), "reordered: correct")
            self.assertEqual(bench.score_order(wrong_pairs, spots[0], rows), "reordered: WRONG reordered")
            self.assertEqual(bench.score_order(missed, spots[0], rows), "reordered: WRONG same")
            self.assertEqual(bench.score_order(abstain, spots[0], rows),
                             "reordered: abstain (the original order would break a data dependence)")
            # same-order truth
            same_rows = [(False, "add", "add"), (False, "xor", "xor")]
            same = V("same", None, (), (1, 2, 3), ())
            self.assertEqual(bench.score_order(same, spots[0], same_rows), "same order: correct")
            self.assertEqual(bench.score_order(good, spots[0], same_rows), "same order: WRONG reordered")
            self.assertEqual(bench.score_order(V("abstain", "not placed: fits nowhere", (), None, None),
                                               spots[0], same_rows), "same order: abstain (not placed: fits nowhere)")
            # original not a plain permutation here
            not_plain = [(True, "add", "xor"), (True, "add", "xor")]
            self.assertIsNone(rev(spots[0], not_plain))
            self.assertEqual(bench.score_order(same, spots[0], not_plain),
                             "original not a plain permutation here: WRONG same")
            self.assertEqual(bench.score_order(abstain, spots[0], not_plain),
                             "original not a plain permutation here: abstain"
                             + (" (the original order would break a data dependence)" if bench_name == "pbench" else ""))

    def test_reversed_pairs_plain_permutation(self):
        h = helpers()
        for bench_name in ("bench", "pbench"):
            rev = self._reversed_pairs(bench_name)
            spots = {1: 0, 2: None, 3: 1}
            rows = [(True, "add", "xor"), (True, "xor", "add")]
            self.assertEqual(rev(spots, rows), {(1, 3)})
            same_rows = [(False, "add", "add"), (False, "xor", "xor")]
            self.assertEqual(rev(spots, same_rows), set())
            # mismatched key sets
            bad = [(True, "add", "xor"), (True, "xor", "other")]
            self.assertIsNone(rev(spots, bad))
            # duplicate text on our side
            dup_ours = [(True, "add", "xor"), (True, "add", "xor")]
            self.assertIsNone(rev(spots, dup_ours))

    def test_evaluate_counts_correct_wrong_and_abstention(self):
        h = helpers()
        for bench_name in ("bench", "pbench"):
            module, bench, case, spots, rows = self._classic(bench_name)
            place, order, _res = bench.evaluate(case.regions, spots, rows, case)
            self.assertEqual(place, Counter({"correct, unique": 1}))
            self.assertEqual(order, Counter({"reordered: correct": 1}))
            # wrong placement is scored WRONG
            bad_spots = {0: {1: 0, 2: None, 3: 0}}
            place, order, _res = bench.evaluate(case.regions, bad_spots, rows, case)
            self.assertEqual(sum(place.values()), 1)
            self.assertTrue(any(k.startswith("WRONG") for k in place), place)
            self.assertEqual(sum(order.values()), 1)
            # unknown node kind: placement and order both abstain
            unknown = case.regions[0]._replace(nodes={**case.regions[0].nodes, 2: module.Node(2, None, None)})
            case_u = case._replace(regions=[unknown])
            place, order, _res = bench.evaluate([unknown], spots, rows, case_u)
            self.assertEqual(place, Counter({"abstain: a node of unknown kind": 1}))
            self.assertEqual(list(order), ["reordered: abstain (not placed: a node of unknown kind)"])

    def test_controls_and_swapped_helpers(self):
        h = helpers()
        for bench_name in ("bench", "pbench"):
            module, bench, case, spots, rows = self._classic(bench_name)
            counts = bench.controls(case, spots, random.Random(6251))
            self.assertFalse(any("WRONG" in k for k in counts), counts)
            self.assertGreaterEqual(counts.get("neighbours exchanged: correct", 0), 1)
            self.assertEqual(counts.get("original = ours: same", 0), 1)
            self.assertEqual(counts.get("code doubled: abstain", 0), 1)
            words = (0x11111111, 0x22222222, 0x33333333)
            self.assertEqual(bench.swapped(words, 0, 2), (0x22222222, 0x33333333, 0x11111111))
            self.assertEqual(bench.plain([module.Region(0, {1: module.Node(1, None, "add | r3 <- r4 ; s0=x")},
                                                        [1], [])])[0].nodes[1].text, "add | r3 <- r4")


class BenchScoringOracleTests(unittest.TestCase):
    """Synthetic positive/negative controls for ppcalign_bench's independent order oracle."""

    def test_scoring_controls_all_pass_and_are_in_report(self):
        controls = scoring.run_scoring_controls()
        self.assertEqual(controls["failed"], 0, controls["failed_ids"])
        self.assertEqual(controls["passed"], controls["total"])
        self.assertEqual(controls["total"], len(scoring.SCORING_CHECKS))
        ids = [c["id"] for c in controls["checks"]]
        self.assertEqual(len(ids), len(set(ids)))
        for c in controls["checks"]:
            self.assertTrue(c["description"], c["id"])
        report = harness.build_report(("research",), probes=False)
        self.assertIn("scoring_controls", report)
        self.assertEqual(report["scoring_controls"], controls)
        self.assertEqual(report["totals"]["scoring_controls"], controls["total"])
        self.assertEqual(report["regressions"], [])

    def test_reloc_swap_bug_fixed_and_legacy_rows_preserved(self):
        h = helpers()
        pp = h["ppcalign"]
        bench = h["pbench"]
        base = 0x82000100
        words = (0xD01E00C8, 0x816A0000)
        relocs = {1: (0x11, "?g_8200AE64@@3HA")}
        orig = (0x816AAE64, 0xD01E00C8)
        r = pp.Region(0, {1: pp.Node(1, None, ""), 2: pp.Node(2, None, "")}, [1, 2], [])
        spot = {1: 0, 2: 1}
        v = pp.compare(r, pp.Place({1: 0, 2: 1}, "unique", None), words, relocs, orig, base)
        self.assertEqual((v.status, v.pairs), ("reordered", [(1, 2)]))
        rows = bench.rows_of(pp.Case("S", [r], [], words, relocs, orig, base))
        self.assertIsInstance(rows, list)
        self.assertEqual(bench.reversed_pairs(spot, rows), {(1, 2)})
        self.assertEqual(bench.score_order(v, spot, rows), "reordered: correct")
        # Plain tuple rows from the original API still take the text-equality path.
        plain = [(True, "add", "xor"), (True, "xor", "add")]
        self.assertEqual(bench.reversed_pairs({1: 0, 2: None, 3: 1}, plain), {(1, 3)})

    def test_ambiguous_and_uncheckable_cases_are_never_successes(self):
        h = helpers()
        pp = h["ppcalign"]
        bench = h["pbench"]
        # Two original words both match the moved relocated word under its mask.
        words = (0x816A0000, 0xD01E00C8, 0x48000008)
        relocs = {0: (0x11, "?g_8200AE64@@3HA")}
        orig = (0xD01E00C8, 0x816AAE00, 0x816AAE64)
        r = pp.Region(0, {x: pp.Node(x, None, "") for x in (1, 2, 3)}, [1, 2, 3], [])
        spot = {1: 0, 2: 1, 3: 2}
        rows = bench.rows_of(pp.Case("A", [r], [], words, relocs, orig, 0x82000000))
        self.assertIsNone(bench.reversed_pairs(spot, rows))
        self.assertEqual(
            bench.score_order(pp.Verdict("abstain", "repeated word", [0, 1, 2], None, None), spot, rows),
            "original not a plain permutation here: abstain (repeated word)")
        for v in (pp.Verdict("same", None, [], [1, 2, 3], []),
                  pp.Verdict("reordered", None, [0], [1, 2, 3], [(1, 2)])):
            out = bench.score_order(v, spot, rows)
            self.assertTrue(out.startswith("original not a plain permutation here: WRONG "), out)
        # Unverifiable moved relocation target.
        base = 0x82000000
        add = fixtures.ppc_add(3, 4, 5)
        w2 = (add, fixtures.bl_to(0x82001000, base + 4))
        orig2 = (fixtures.bl_to(0x82002000, base), add)
        r2 = pp.Region(0, {1: pp.Node(1, None, ""), 2: pp.Node(2, None, "")}, [1, 2], [])
        spot2 = {1: 0, 2: 1}
        v2 = pp.compare(r2, pp.Place({1: 0, 2: 1}, "unique", None), w2, {1: (6, "foo_82001000")}, orig2, base)
        rows2 = bench.rows_of(pp.Case("B", [r2], [], w2, {1: (6, "foo_82001000")}, orig2, base))
        self.assertIsNone(bench.reversed_pairs(spot2, rows2))
        self.assertEqual(bench.score_order(v2, spot2, rows2),
                         "original not a plain permutation here: abstain (a moved word has another target)")

    def test_abstention_diagnostics_preserve_compare_why(self):
        h = helpers()
        pp = h["ppcalign"]
        bench = h["pbench"]
        add = fixtures.ppc_add(3, 4, 5)
        xor = fixtures.ppc_xor(6, 7, 8)
        r = pp.Region(0, {1: pp.Node(1, None, ""), 2: pp.Node(2, None, "")}, [1, 2], [])
        spot = {1: 0, 2: 1}
        cases = (
            ("different word counts", (add, xor), (add, fixtures.ppc_addi(9, 10, 1), xor), {}, 0),
            ("not placed: fits nowhere", (add ^ (1 << 21), xor), (add, xor), {}, 0),
            ("not a permutation inside the region", (add, xor), (add ^ (1 << 21), xor), {}, 0),
            ("repeated word", (add, xor, add), (add, add, xor), {}, 0),
            ("a relocated word has another target", (add, fixtures.bl_to(0x82001000, 0x82000004)),
             (add, fixtures.bl_to(0x82002000, 0x82000004)), {1: (6, "foo_82001000")}, 0x82000000),
        )
        for why, words, orig, relocs, base in cases:
            n = len(words)
            rr = pp.Region(0, {x: pp.Node(x, None, "") for x in range(1, n + 1)}, list(range(1, n + 1)), [])
            sp = {x: x - 1 for x in range(1, n + 1)}
            pl = pp.Place(None, None, "fits nowhere") if why.startswith("not placed") else pp.Place(sp, "unique", None)
            v = pp.compare(rr, pl, words, relocs, orig, base)
            self.assertEqual(v.why, why)
            rows = bench.rows_of(pp.Case("C", [rr], [], words, relocs, orig, base))
            out = bench.score_order(v, sp, rows)
            self.assertTrue(out.startswith("original not a plain permutation here: abstain (" + why + ")"), out)

    def test_scoring_control_failure_is_a_suite_regression(self):
        saved = scoring.SCORING_CHECKS

        def boom(pp, bench):
            raise AssertionError("boom")

        try:
            scoring.SCORING_CHECKS = (("forced_scoring_failure", boom),)
            rep = harness.build_report(("research",), probes=False)
            self.assertEqual(rep["exit_code"], 1)
            self.assertIn("forced_scoring_failure", rep["scoring_controls"]["failed_ids"])
            self.assertTrue(any(r["implementation"] == "ppcalign-bench" and r["case"] == "forced_scoring_failure"
                                for r in rep["regressions"]))
        finally:
            scoring.SCORING_CHECKS = saved


class HelperEdgeTests(unittest.TestCase):
    def test_mismatch_reason_categories_for_future_cpp_port(self):
        h = helpers()
        f = fixtures
        for impl in ("research", "ppcalign"):
            m = h[impl]
            add = _node(m, 1, "add", "r3:1004 <- r4:1004 r5:1004")
            addi = _node(m, 1, "addi", "r3:1004 <- r4:1004 7:0")
            lwz = _node(m, 1, "lwz", "r3:1004 <- [r4+8]:0 r4:1004")
            bl = _node(m, 1, "bl", "<- ", "s0=foo_82001000")
            lau = _node(m, 1, "lau", "r3:1004 <- foo:0")
            bc = _node(m, 1, "bc", "<- cr0:1004", "cc=e")
            self.assertIsNone(m.mismatch(add, _ins(m, f.ppc_add(3, 4, 5), "add", "r3,r4,r5")))
            self.assertEqual(m.mismatch(add, _ins(m, f.ppc_xor(6, 7, 8), "xor", "r6,r7,r8")), "opcode")
            self.assertEqual(m.mismatch(add, _ins(m, f.ppc_add(3, 4, 6), "add", "r3,r4,r6")), "registers")
            self.assertEqual(m.mismatch(addi, _ins(m, f.ppc_addi(3, 4, 8), "addi", "r3,r4,8")), "immediate")
            self.assertEqual(m.mismatch(lwz, _ins(m, f.ppc_lwz(3, 4, 12), "lwz", "r3,12(r4)")), "displacement")
            self.assertEqual(m.mismatch(bl, _ins(m, f.ppc_bl(4), "bl", "bar_82002000")), "symbol")
            self.assertEqual(m.mismatch(lau, _ins(m, f.ppc_lis(3, 0x1234), "lis", "r3,bar_82002000")), "symbol")
            self.assertEqual(m.mismatch(bc, _ins(m, f.PPC_BNE, "bne", "0x10")), "condition")
            bad_mem = _node(m, 1, "lwz", "r3:1004 <- [r4*4]:0 r4:1004")
            self.assertEqual(m.mismatch(bad_mem, _ins(m, f.ppc_lwz(3, 4, 8), "lwz", "r3,8(r4)")),
                             "memory operand not understood")
            bad_op = _node(m, 1, "add", "r3:1004 <- r4:1004 r5:1004 extra:0")
            self.assertEqual(m.mismatch(bad_op, _ins(m, f.ppc_add(3, 4, 5), "add", "r3,r4,r5")),
                             "operand not understood")

    def test_kind_boundary_and_frame_register(self):
        h = helpers()
        for impl in ("research", "ppcalign"):
            m = h[impl]
            self.assertEqual(m.kind(m.Node(1, 0x1, "add |")), "code")
            self.assertEqual(m.kind(m.Node(1, 0x293, None)), "codeless")
            self.assertEqual(m.kind(m.Node(1, 0x2F5, "op2f5 |")), "codeless")
            self.assertEqual(m.kind(m.Node(1, 0x284, "op284 |")), "unknown")
            self.assertEqual(m.kind(m.Node(1, 0x1, None)), "unknown")
            self.assertEqual(m.kind(m.Node(1, None, "add |")), "code")
            self.assertEqual(m.kind(m.Node(1, None, "op2f5 0 0 | P")), "codeless")
            self.assertEqual(m.kind(m.Node(1, None, None)), "unknown")
            r31_code = [m.Ins(0, fixtures.ppc_addi(31, 1, -16), "addi", "r31,r1,-16")]
            r1_code = [m.Ins(0, fixtures.ppc_addi(3, 1, -16), "addi", "r3,r1,-16")]
            self.assertEqual(m.frame_register(r31_code), "r31")
            self.assertEqual(m.frame_register(r1_code), "r1")
            self.assertEqual(m.reg("sp:1004"), "r1")
            self.assertEqual(m.reg("fp3:1004"), "fr3")
            self.assertEqual(m.reg("vr7:1004"), "vr7")
            self.assertEqual(m.reg("nonsense"), None)
            self.assertEqual(m.listed("beq"), "bc")
            self.assertEqual(m.listed("slwi."), "rlwinm.")
            self.assertEqual(m.traced_name(m.Node(1, None, "cmpwi |")), "cmpi")

    def test_mask_and_target_ok(self):
        h = helpers()
        for impl in ("research", "ppcalign"):
            m = h[impl]
            self.assertEqual(m.mask(None), 0xFFFFFFFF)
            self.assertEqual(m.mask((0x06, "x")), 0xFC000003)
            self.assertEqual(m.mask((0x07, "x")), 0xFFFF0003)
            self.assertEqual(m.mask((0x02, "x")), 0)
            self.assertEqual(m.mask((0x10, "x")), 0xFFFF0000)
            base = 0x82000000
            at = 2
            addr = 0x82001000
            w = fixtures.bl_to(addr, base + 4 * at)
            self.assertTrue(m.target_ok(w, at, (0x06, "foo_82001000"), base))
            self.assertFalse(m.target_ok(fixtures.bl_to(0x82002000, base + 4 * at), at,
                                         (0x06, "foo_82001000"), base))
            self.assertIsNone(m.target_ok(w, at, (0x06, "foo_bar"), base))
            self.assertIsNone(m.target_ok(w, at, (0x12, "foo_82001000"), base))
            self.assertIsNone(m.target_ok(w, at, (0x06, "foo_82001000"), base, addend=4))
            hi = fixtures.ppc_lis(3, ((addr + 0x8000) >> 16) & 0xFFFF)
            lo = fixtures.ppc_addi(3, 3, addr & 0xFFFF)
            self.assertTrue(m.target_ok(hi, at, (0x10, "foo_82001000"), base, 0))
            self.assertFalse(m.target_ok(fixtures.ppc_lis(3, 0x5555), at, (0x10, "foo_82001000"), base, 0))
            self.assertTrue(m.target_ok(lo, at, (0x11, "foo_82001000"), base, 0))
            self.assertFalse(m.target_ok(fixtures.ppc_addi(3, 3, 0x5555), at, (0x11, "foo_82001000"), base, 0))

    def test_listing_errors_are_errors_not_skips(self):
        h = helpers()
        good = fixtures.listing_text("demo", [fixtures.row(0x7C642A14, "add", "r3,r4,r5"),
                                              fixtures.row(0x7CE64278, "xor", "r6,r7,r8")])
        for impl in ("research", "ppcalign"):
            m = h[impl]
            with self.assertRaises(ValueError):
                m.listing(good.replace("00004", "00008"), "demo")
            with self.assertRaises(ValueError):
                m.listing(good.replace("  00004\t7ce64278\txor", "  00004\tnotaword\txor"), "demo")
            # other function rows are ignored
            other = "other PROC\n  00000\t00000000\tnop\nother ENDP\n" + good
            self.assertEqual([i.word for i in m.listing(other, "demo")], [0x7C642A14, 0x7CE64278])
            self.assertEqual(m.listing(other, "missing"), [])

    def test_ppcalign_orig_words_and_hooks(self):
        h = helpers()
        p = h["ppcalign"]
        words = (0x7C642A14, 0x7CE64278)
        self.assertEqual(p.extended("foo%"), "foo%+")
        self.assertEqual(p.extended("foo%+"), "foo%+")
        self.assertEqual(p.extended("foo"), "foo")
        with tempfile.TemporaryDirectory() as d, warnings.catch_warnings():
            warnings.simplefilter("ignore", ResourceWarning)
            rows = Path(d) / "orig.txt"
            rows.write_text("82000000 7c642a14\n82000004 7ce64278\n", encoding="ascii")
            got, base = p.orig_words(path=str(rows))
            self.assertEqual((got, base), (words, 0x82000000))
            bad = Path(d) / "bad.txt"
            bad.write_text("82000000 7c642a14\n82000008 7ce64278\n", encoding="ascii")
            with self.assertRaises(ValueError):
                p.orig_words(path=str(bad))
            lst = Path(d) / "demo.asm"
            lst.write_text(fixtures.listing_text("demo", [fixtures.row(w, "add" if i == 0 else "xor",
                                                                        "r3,r4,r5" if i == 0 else "r6,r7,r8")
                                                          for i, w in enumerate(words)]), encoding="ascii")
            got2, base2 = p.orig_words(path=str(lst), func="demo")
            self.assertEqual((got2, base2), (words, 0))

    def test_emission_stream_truth_both_copies(self):
        h = helpers()
        log = "E 0 0 6\nT I a add\nT P b marker\nT I c xor"
        for name in ("truth", "pbench"):
            m = h[name]
            self.assertEqual(m.emission(log)[0], ["a", "c"])
            counts = m.check_stream(log, (0x7C642A14, 0x7CE64278), {})
            self.assertEqual(counts["tuples"], 2)
            self.assertEqual(counts["words"], 2)
            self.assertEqual(counts["branches"], 0)
            self.assertEqual(counts["calls"], 0)
        log3 = "E 0 0 6\nT I a bl s0=foo_82001000"
        counts = h["pbench"].check_stream(log3, (0x48000001,), {0: (0x06, "foo_82001000")})
        self.assertEqual((counts["calls"], counts["calls ok"]), (1, 1))
        log4 = "E 0 0 6\nT I a bl s0=other_82002000"
        counts = h["pbench"].check_stream(log4, (0x48000001,), {0: (0x06, "foo_82001000")})
        self.assertEqual((counts["calls"], counts["calls ok"]), (1, 0))

    def test_text_regions_parser(self):
        h = helpers()
        report = """(Schedule run 1)
-- region 3 (block 1)
    1 0 0 ALU 1004 0 0  add r3:1004 <- r4:1004 r5:1004
    2 0 0 ALU 1004 0 0  op293
  cyc 0 * lex 1 add
  cyc 0 * lex 2 op293
-- region 4
    3 0 0 ALU 1004 0 0  xor r6:1004 <- r7:1004 r8:1004
  cyc 0 * lex 3 xor
"""
        for impl in ("research", "ppcalign"):
            m = h[impl]
            regs = m.text_regions(report)
            self.assertEqual([r.index for r in regs], [3, 4])
            self.assertEqual(regs[0].order, [1, 2])
            self.assertEqual(m.kind(regs[0].nodes[1]), "code")
            self.assertEqual(m.kind(regs[0].nodes[2]), "codeless")
            self.assertEqual(regs[1].nodes[3].text, "xor 0 0 | r6:1004 <- r7:1004 r8:1004")


class CliTests(unittest.TestCase):
    def _run(self, args, env=None, timeout=120):
        e = dict(os.environ)
        e["PYTHONDONTWRITEBYTECODE"] = "1"
        if env:
            e.update(env)
        return subprocess.run([sys.executable, "-B", str(RUNNER)] + args, cwd=str(ROOT), env=e,
                              capture_output=True, text=True, timeout=timeout)

    def test_cli_json_report_matches_baseline_and_is_deterministic(self):
        self.assertTrue(BASELINE.exists(), "run the suite with --json report.json once")
        baseline = BASELINE.read_text(encoding="utf-8")
        r1 = self._run(["--json", "-"], env={"PYTHONHASHSEED": "1"})
        r2 = self._run(["--json", "-"], env={"PYTHONHASHSEED": "987654"})
        self.assertEqual(r1.returncode, 0, r1.stderr)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertEqual(r1.stdout, r2.stdout)
        self.assertEqual(r1.stdout, baseline)
        report = json.loads(r1.stdout)
        self.assertEqual(report["exit_code"], 0)
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual([i["id"] for i in report["implementations"]], ["research", "ppcalign"])

    def test_cli_summary_and_filter(self):
        r = self._run(["--no-probes"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("RESULT: PASS (exit 0)", r.stdout)
        self.assertIn("research/6251/alignment/aligner.py", r.stdout)
        self.assertIn("tools/x360/ppcalign.py", r.stdout)
        r = self._run(["--impl", "research", "--case", "variant_8153_", "--json", "-", "--no-probes"])
        self.assertEqual(r.returncode, 0, r.stderr)
        rep = json.loads(r.stdout)
        self.assertEqual([i["id"] for i in rep["implementations"]], ["research"])
        self.assertTrue(rep["cases"])
        self.assertTrue(all("variant_8153_" in c["id"] for c in rep["cases"]))
        self.assertNotIn("ppcalign", rep["summary"])
        r = self._run(["--list"])
        self.assertEqual(r.returncode, 0)
        self.assertIn("core_swap_around_codeless", r.stdout)
        self.assertEqual(len(r.stdout.strip().splitlines()), len(fixtures.CASES))

    def test_cli_usage_error_is_nonzero(self):
        r = self._run(["--impl", "bogus"])
        self.assertEqual(r.returncode, 2)

    def test_regression_produces_nonzero_exit_and_report(self):
        good = fixtures.get_case("core_swap_around_codeless")
        # Deliberately wrong expectation: original is reversed, claim it is the same order.
        bad_expect = {0: fixtures.Expect({1: 0, 3: 1}, "unique", None, "same", None, (), (1, 2, 3), ())}
        bad = fixtures.CaseSpec("forced_regression", "deliberately wrong expectation", "negative_control",
                                good.rows, good.regions, bad_expect, orig=good.orig, findings=(),
                                func=good.func, port_hint="test fixture")
        saved = fixtures.CASES
        try:
            fixtures.CASES = [bad]
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = run_regression.main(["--impl", "research", "--json", "-", "--no-probes"])
            self.assertEqual(rc, 1)
            rep = json.loads(buf.getvalue())
            self.assertEqual(rep["exit_code"], 1)
            self.assertEqual(rep["regressions"][0]["case"], "forced_regression")
            self.assertIn("expectation mismatch", rep["regressions"][0]["reasons"][0])
            self.assertFalse(rep["cases"][0]["results"]["research"]["passed"])
        finally:
            fixtures.CASES = saved

    def test_improved_known_limitation_is_flagged_as_changed_baseline(self):
        # If a documented limitation stops reproducing, the baseline must be updated explicitly.
        good = fixtures.get_case("known_limit_foreign_region_alone")
        fixed_expect = {0: fixtures.Expect(None, None, "fits nowhere", "abstain", "not placed: fits nowhere",
                                           (), truth_lines={1: 0, 2: 1})}
        spec = fixtures.CaseSpec("known_limit_now_abstains", "limitation changed", "known_limitation",
                                 good.rows, good.regions, fixed_expect, orig=good.orig, findings=(),
                                 func=good.func, port_hint="test fixture")
        saved = fixtures.CASES
        try:
            fixtures.CASES = [spec]
            rep = harness.build_report(("research",), probes=False)
            # The aligner actually places it; expectation says abstain -> regression (baseline changed).
            self.assertEqual(rep["exit_code"], 1)
            self.assertEqual(rep["cases"][0]["results"]["research"]["regions"][0]["placement"]["outcome"],
                             "correct")
        finally:
            fixtures.CASES = saved


if __name__ == "__main__":
    unittest.main()
