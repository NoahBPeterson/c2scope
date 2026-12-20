"""Synthetic controls for ppcalign_bench's independent order-scoring oracle.

Standard library only, synthetic PowerPC words only (no compiler, image, trace or private data).
Every check is deterministic and included in the regression report/exit status.

The checks lock down:
* relocation masks come from the moved word at its source slot, never the destination slot;
* ambiguous / uncheckable / non-permutation cases return None instead of being scored as success;
* compare().why survives in "original not a plain permutation here: abstain (<why>)" diagnostics;
* plain tuple rows keep the original text-equality path.
"""
from __future__ import annotations

import importlib.util
import sys

import fixtures
import harness

ROOT = harness.ROOT
BENCH_PATH = ROOT / "tools" / "x360" / "ppcalign_bench.py"


def _load_modules():
    pp = harness.load_implementation("ppcalign")
    key = "ppcalign_bench_scoring"
    if key not in sys.modules:
        spec = importlib.util.spec_from_file_location(key, str(BENCH_PATH))
        bench = importlib.util.module_from_spec(spec)
        sys.modules[key] = bench
        spec.loader.exec_module(bench)
    return pp, sys.modules[key]


def _region(module, lexes, edges=()):
    nodes = {x: module.Node(x, None, "synthetic") for x in lexes}
    return module.Region(0, nodes, list(lexes), list(edges))


def _case(module, region, words, orig, relocs=None, base=0):
    return module.Case("synthetic", [region], [], tuple(words), dict(relocs or {}),
                       tuple(orig), base)


def _verdict(module, status, why=None, pairs=None, lines=()):
    return module.Verdict(status, why, list(lines), None if status == "abstain" else list(range(1, 3)),
                          pairs if status == "reordered" else ([] if status == "same" else None))


def check_reloc_swap_fixed(pp, bench):
    """relocated/unrelocated swap shape: an unrelocated store swaps with a relocated load."""
    base = 0x82000100
    words = (0xD01E00C8, 0x816A0000)
    relocs = {1: (0x11, "?g_8200AE64@@3HA")}
    orig = (0x816AAE64, 0xD01E00C8)
    r = _region(pp, [1, 2])
    spot = {1: 0, 2: 1}
    pl = pp.Place({1: 0, 2: 1}, "unique", None)
    v = pp.compare(r, pl, words, relocs, orig, base)
    assert v.status == "reordered" and v.pairs == [(1, 2)], v
    case = _case(pp, r, words, orig, relocs, base)
    rows = bench.rows_of(case)
    assert isinstance(rows, list) and len(rows) == 2 and all(len(x) == 3 for x in rows)
    assert rows.words == words and rows.orig == orig and rows.base == base
    assert bench.reversed_pairs(spot, rows) == {(1, 2)}, bench.reversed_pairs(spot, rows)
    got = bench.score_order(v, spot, rows)
    assert got == "reordered: correct", got
    return "rows_of/score_order score relocated/unrelocated swap as reordered: correct"


def check_reloc_swap_wrong_verdict(pp, bench):
    """The fixed oracle still catches a wrong verdict on the same case."""
    base = 0x82000100
    words = (0xD01E00C8, 0x816A0000)
    relocs = {1: (0x11, "?g_8200AE64@@3HA")}
    orig = (0x816AAE64, 0xD01E00C8)
    r = _region(pp, [1, 2])
    spot = {1: 0, 2: 1}
    case = _case(pp, r, words, orig, relocs, base)
    rows = bench.rows_of(case)
    got = bench.score_order(_verdict(pp, "same"), spot, rows)
    assert got == "reordered: WRONG same", got
    return "wrong same-order verdict on a relocated swap is WRONG, not a success"


def check_ambiguous_masked_match(pp, bench):
    """A relocated word whose mask matches two placed original words is ambiguous, not a success."""
    base = 0x82000000
    words = (0x816A0000, 0xD01E00C8, 0x48000008)
    relocs = {0: (0x11, "?g_8200AE64@@3HA")}
    orig = (0xD01E00C8, 0x816AAE00, 0x816AAE64)
    r = _region(pp, [1, 2, 3])
    spot = {1: 0, 2: 1, 3: 2}
    pl = pp.Place({1: 0, 2: 1, 3: 2}, "unique", None)
    v = pp.compare(r, pl, words, relocs, orig, base)
    assert v.status == "abstain" and v.why == "repeated word", v
    rows = bench.rows_of(_case(pp, r, words, orig, relocs, base))
    assert bench.reversed_pairs(spot, rows) is None
    got = bench.score_order(v, spot, rows)
    assert got == "original not a plain permutation here: abstain (repeated word)", got
    bad = bench.score_order(_verdict(pp, "reordered", pairs=[(1, 2)]), spot, rows)
    assert bad.startswith("original not a plain permutation here: WRONG "), bad
    return "two relocation-masked candidates return None and preserve 'repeated word'"


def check_moved_reloc_target_positive(pp, bench):
    """Moved relocated bl with a verified target is scored reordered: correct."""
    base = 0x82000000
    tgt = 0x82001000
    add = fixtures.ppc_add(3, 4, 5)
    words = (add, fixtures.bl_to(tgt, base + 4))
    relocs = {1: (0x06, "foo_82001000")}
    orig = (fixtures.bl_to(tgt, base), add)
    r = _region(pp, [1, 2])
    spot = {1: 0, 2: 1}
    pl = pp.Place({1: 0, 2: 1}, "unique", None)
    v = pp.compare(r, pl, words, relocs, orig, base)
    assert v.status == "reordered" and v.pairs == [(1, 2)], v
    rows = bench.rows_of(_case(pp, r, words, orig, relocs, base))
    assert bench.reversed_pairs(spot, rows) == {(1, 2)}
    got = bench.score_order(v, spot, rows)
    assert got == "reordered: correct", got
    return "verified moved relocated bl maps uniquely and scores correct"


def check_moved_reloc_target_negative(pp, bench):
    """Moved relocated bl resolving elsewhere is not a verified permutation; why is preserved."""
    base = 0x82000000
    tgt = 0x82001000
    add = fixtures.ppc_add(3, 4, 5)
    words = (add, fixtures.bl_to(tgt, base + 4))
    relocs = {1: (0x06, "foo_82001000")}
    orig = (fixtures.bl_to(0x82002000, base), add)
    r = _region(pp, [1, 2])
    spot = {1: 0, 2: 1}
    pl = pp.Place({1: 0, 2: 1}, "unique", None)
    v = pp.compare(r, pl, words, relocs, orig, base)
    assert v.status == "abstain" and v.why == "a moved word has another target", v
    rows = bench.rows_of(_case(pp, r, words, orig, relocs, base))
    assert bench.reversed_pairs(spot, rows) is None
    got = bench.score_order(v, spot, rows)
    assert got == "original not a plain permutation here: abstain (a moved word has another target)", got
    bad = bench.score_order(_verdict(pp, "reordered", pairs=[(1, 2)]), spot, rows)
    assert bad.startswith("original not a plain permutation here: WRONG "), bad
    return "wrong moved relocation target returns None and preserves compare().why"


def check_moved_reloc_uncheckable(pp, bench):
    """Moved relocated word whose symbol has no address is None; why is preserved."""
    base = 0x82000000
    tgt = 0x82001000
    add = fixtures.ppc_add(3, 4, 5)
    words = (add, fixtures.bl_to(tgt, base + 4))
    relocs = {1: (0x06, "foo_bar")}
    orig = (fixtures.bl_to(tgt, base), add)
    r = _region(pp, [1, 2])
    spot = {1: 0, 2: 1}
    pl = pp.Place({1: 0, 2: 1}, "unique", None)
    v = pp.compare(r, pl, words, relocs, orig, base)
    assert v.status == "abstain" and v.why == "a moved relocated word cannot be checked", v
    rows = bench.rows_of(_case(pp, r, words, orig, relocs, base))
    assert bench.reversed_pairs(spot, rows) is None
    got = bench.score_order(v, spot, rows)
    assert got == ("original not a plain permutation here: abstain "
                   "(a moved relocated word cannot be checked)"), got
    return "uncheckable moved relocation is never a success and keeps its reason"


def check_unmoved_reloc_target(pp, bench):
    """Unmoved relocated word resolving elsewhere is not 'same order'; why is preserved."""
    base = 0x82000000
    tgt = 0x82001000
    add = fixtures.ppc_add(3, 4, 5)
    words = (add, fixtures.bl_to(tgt, base + 4))
    relocs = {1: (0x06, "foo_82001000")}
    orig = (add, fixtures.bl_to(0x82002000, base + 4))
    r = _region(pp, [1, 2])
    spot = {1: 0, 2: 1}
    pl = pp.Place({1: 0, 2: 1}, "unique", None)
    v = pp.compare(r, pl, words, relocs, orig, base)
    assert v.status == "abstain" and v.why == "a relocated word has another target", v
    rows = bench.rows_of(_case(pp, r, words, orig, relocs, base))
    assert bench.reversed_pairs(spot, rows) is None
    got = bench.score_order(v, spot, rows)
    assert got == "original not a plain permutation here: abstain (a relocated word has another target)", got
    return "unmoved relocated target mismatch is None and preserves compare().why"


def check_word_count_why(pp, bench):
    """Different word counts return None and preserve the compare() reason."""
    add = fixtures.ppc_add(3, 4, 5)
    xor = fixtures.ppc_xor(6, 7, 8)
    words = (add, xor)
    orig = (add, fixtures.ppc_addi(9, 10, 1), xor)
    r = _region(pp, [1, 2])
    spot = {1: 0, 2: 1}
    pl = pp.Place({1: 0, 2: 1}, "unique", None)
    v = pp.compare(r, pl, words, {}, orig, 0)
    assert v.status == "abstain" and v.why == "different word counts", v
    rows = bench.rows_of(_case(pp, r, words, orig))
    assert bench.reversed_pairs(spot, rows) is None
    got = bench.score_order(v, spot, rows)
    assert got == "original not a plain permutation here: abstain (different word counts)", got
    bad = bench.score_order(_verdict(pp, "same"), spot, rows)
    assert bad.startswith("original not a plain permutation here: WRONG "), bad
    return "word-count mismatch returns None and preserves 'different word counts'"


def check_not_placed_why(pp, bench):
    """Unplaced/non-permutation region preserves compare's 'not placed: <why>' diagnostic."""
    add = fixtures.ppc_add(3, 4, 5)
    xor = fixtures.ppc_xor(6, 7, 8)
    words = (add ^ (1 << 21), xor)
    orig = (add, xor)
    r = _region(pp, [1, 2])
    spot = {1: 0, 2: 1}
    pl = pp.Place(None, None, "fits nowhere")
    v = pp.compare(r, pl, words, {}, orig, 0)
    assert v.status == "abstain" and v.why == "not placed: fits nowhere", v
    rows = bench.rows_of(_case(pp, r, words, orig))
    assert bench.reversed_pairs(spot, rows) is None
    got = bench.score_order(v, spot, rows)
    assert got == "original not a plain permutation here: abstain (not placed: fits nowhere)", got
    return "unplaced non-permutation preserves 'not placed: fits nowhere'"


def check_repeated_twin_ambiguous(pp, bench):
    """An unmoved identical twin is ambiguous (None), never a picked mapping/success."""
    add = fixtures.ppc_add(3, 4, 5)
    xor = fixtures.ppc_xor(6, 7, 8)
    words = (add, xor, add)
    orig = (add, add, xor)
    r = _region(pp, [1, 2, 3])
    spot = {1: 0, 2: 1, 3: 2}
    pl = pp.Place({1: 0, 2: 1, 3: 2}, "unique", None)
    v = pp.compare(r, pl, words, {}, orig, 0)
    assert v.status == "abstain" and v.why == "repeated word", v
    rows = bench.rows_of(_case(pp, r, words, orig))
    assert bench.reversed_pairs(spot, rows) is None
    got = bench.score_order(v, spot, rows)
    assert got == "original not a plain permutation here: abstain (repeated word)", got
    return "repeated unchanged twin is ambiguous and preserves 'repeated word'"


def check_plain_nonperm_why(pp, bench):
    """A register-changed word is not a permutation; compare's reason is preserved."""
    add = fixtures.ppc_add(3, 4, 5)
    xor = fixtures.ppc_xor(6, 7, 8)
    words = (add, xor)
    orig = (add ^ (1 << 21), xor)
    r = _region(pp, [1, 2])
    spot = {1: 0, 2: 1}
    pl = pp.Place({1: 0, 2: 1}, "unique", None)
    v = pp.compare(r, pl, words, {}, orig, 0)
    assert v.status == "abstain" and v.why == "not a permutation inside the region", v
    rows = bench.rows_of(_case(pp, r, words, orig))
    assert bench.reversed_pairs(spot, rows) is None
    got = bench.score_order(v, spot, rows)
    assert got == ("original not a plain permutation here: abstain "
                   "(not a permutation inside the region)"), got
    return "plain non-permutation returns None and preserves its compare().why"


def check_unrelocated_positive(pp, bench):
    """Ordinary unrelocated swap still maps and scores correct."""
    add = fixtures.ppc_add(3, 4, 5)
    xor = fixtures.ppc_xor(6, 7, 8)
    words = (add, xor)
    orig = (xor, add)
    r = _region(pp, [1, 2])
    spot = {1: 0, 2: 1}
    pl = pp.Place({1: 0, 2: 1}, "unique", None)
    v = pp.compare(r, pl, words, {}, orig, 0)
    assert v.status == "reordered" and v.pairs == [(1, 2)], v
    rows = bench.rows_of(_case(pp, r, words, orig))
    assert bench.reversed_pairs(spot, rows) == {(1, 2)}
    got = bench.score_order(v, spot, rows)
    assert got == "reordered: correct", got
    return "ordinary swap remains reordered: correct"


def check_legacy_rows_compat(pp, bench):
    """Plain tuple row lists keep the original text-equality behavior."""
    spots = {1: 0, 2: None, 3: 1}
    rows = [(True, "add", "xor"), (True, "xor", "add")]
    assert bench.reversed_pairs(spots, rows) == {(1, 3)}
    same_rows = [(False, "add", "add"), (False, "xor", "xor")]
    assert bench.reversed_pairs(spots, same_rows) == set()
    dup = [(True, "add", "xor"), (True, "add", "xor")]
    assert bench.reversed_pairs(spots, dup) is None
    v = _verdict(pp, "abstain", why="repeated word")
    got = bench.score_order(v, spots, dup)
    assert got == "original not a plain permutation here: abstain (repeated word)", got
    return "plain tuple rows keep legacy truth and now retain abstention reasons"


SCORING_CHECKS = (
    ("reloc_swap_unreloc_with_reloc_fixed", check_reloc_swap_fixed),
    ("reloc_swap_wrong_verdict_still_wrong", check_reloc_swap_wrong_verdict),
    ("ambiguous_masked_candidates_not_success", check_ambiguous_masked_match),
    ("moved_reloc_bl_target_ok_positive", check_moved_reloc_target_positive),
    ("moved_reloc_bl_other_target_why", check_moved_reloc_target_negative),
    ("moved_reloc_uncheckable_why", check_moved_reloc_uncheckable),
    ("unmoved_reloc_other_target_why", check_unmoved_reloc_target),
    ("word_count_mismatch_why", check_word_count_why),
    ("not_placed_why_preserved", check_not_placed_why),
    ("repeated_twin_ambiguous_not_success", check_repeated_twin_ambiguous),
    ("plain_nonperm_why_preserved", check_plain_nonperm_why),
    ("unrelocated_swap_positive", check_unrelocated_positive),
    ("legacy_tuple_rows_compat", check_legacy_rows_compat),
)


def run_scoring_controls():
    pp, bench = _load_modules()
    rows = []
    for cid, fn in SCORING_CHECKS:
        try:
            detail = fn(pp, bench)
            passed = True
        except Exception as exc:                   # a failed control is a suite regression, not a crash
            detail = "%s: %s" % (type(exc).__name__, exc)
            passed = False
        rows.append({"id": cid, "description": (fn.__doc__ or "").strip(),
                     "passed": passed, "detail": detail})
    failed = [r["id"] for r in rows if not r["passed"]]
    return {
        "total": len(rows),
        "passed": len(rows) - len(failed),
        "failed": len(failed),
        "failed_ids": failed,
        "checks": rows,
    }


__all__ = ["SCORING_CHECKS", "run_scoring_controls"]
