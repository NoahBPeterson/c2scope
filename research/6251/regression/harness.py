"""Run the synthetic regression catalog against both PowerPC aligners and build a deterministic report.

Implementations
  research : research/6251/alignment/aligner.py   (alliebyte's study aligner, 6251 opcode boundary)
  ppcalign : tools/x360/ppcalign.py               (c2scope adaptation used by schedwant --asm-vs/--image)

Both modules are loaded read-only.  Before running cases both are configured
with the same synthetic-6251 opcode table, read from the public build table
tools/c2builds/14.00.6251-xbox360.json (the same names ppcalign's _table()
derives).  A separate subprocess probe checks ppcalign's own build-table
loading for 6251, 8153 (xbox360) and the non-Xbox default.  No compiler, SDK,
game image or private data is touched.
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
ROOT = HERE.parents[2]            # .../publish
RESEARCH_PATH = ROOT / "research" / "6251" / "alignment" / "aligner.py"
PPCALIGN_PATH = ROOT / "tools" / "x360" / "ppcalign.py"
BUILD_6251 = ROOT / "tools" / "c2builds" / "14.00.6251-xbox360.json"

IMPL_IDS = ("research", "ppcalign")
IMPL_LABELS = {
    "research": "research/6251/alignment/aligner.py",
    "ppcalign": "tools/x360/ppcalign.py",
}

# c2scope's build-table names for the pseudo machine opcodes (ppcalign.C2NAMES).
C2NAMES = {
    "6251": {0x281: "lea", 0x282: "loffs", 0x285: "lau", 0x286: "lal", 0x28A: "lcarry"},
    "8153": {0x281: "lea", 0x282: "lea", 0x283: "loffs", 0x286: "lau", 0x287: "lal", 0x28C: "lcarry"},
}


def table_from_build(path, variant=None):
    """(boundary, {opcode: name}) as ppcalign._table() derives it from a build JSON."""
    data = json.loads(Path(path).read_text())
    x = data.get("sched_xenon")
    if not x:
        return 0x293, {}
    var = C2NAMES.get(variant or x.get("variant"), {})
    names = {int(k, 16): var.get(int(k, 16), v)
             for k, v in (data.get("opnames") or {}).items() if not v.endswith("?")}
    return int(x.get("rows", "293"), 16), names


def load_implementation(impl):
    key = {"research": "research_aligner", "ppcalign": "ppcalign"}[impl]
    path = RESEARCH_PATH if impl == "research" else PPCALIGN_PATH
    spec = importlib.util.spec_from_file_location(key, str(path))
    module = importlib.util.module_from_spec(spec)
    sys.modules[key] = module
    spec.loader.exec_module(module)
    pseudo, names = table_from_build(BUILD_6251, "6251")
    module.PSEUDO = pseudo
    module.NAMES = dict(names)
    return module


# --------------------------------------------------------------------------- reason codes
# Stable machine-readable names for every Place.why / Verdict.why string.
_REASON_CODES = {
    None: None,
    "a node of unknown kind": "UNKNOWN_NODE_KIND",
    "fewer than two instructions": "FEWER_THAN_TWO_INSTRUCTIONS",
    "issue order is not the node list": "ISSUE_ORDER_NOT_NODE_LIST",
    "fits nowhere": "FITS_NOWHERE",
    "fits at 2 places": "AMBIGUOUS_TWO_PLACES",
    "fits at 3 or more places": "AMBIGUOUS_THREE_OR_MORE_PLACES",
    "most of the trace does not fit this listing": "MOST_TRACE_DOES_NOT_FIT",
    "the regions do not fit in trace order": "TRACE_ORDER_CONFLICT",
    "different word counts": "WORD_COUNT_MISMATCH",
    "not a permutation inside the region": "NOT_A_PERMUTATION",
    "repeated word": "REPEATED_WORD",
    "a relocated word has another target": "UNMOVED_RELOC_OTHER_TARGET",
    "a moved relocated word cannot be checked": "MOVED_RELOC_UNCHECKABLE",
    "a moved word has another target": "MOVED_RELOC_OTHER_TARGET",
    "the original order would break a data dependence": "DEPENDENCE_REVERSED",
}

_STAGE_BY_CODE = {
    "UNKNOWN_NODE_KIND": "classify",
    "FEWER_THAN_TWO_INSTRUCTIONS": "classify",
    "ISSUE_ORDER_NOT_NODE_LIST": "place-precheck",
    "FITS_NOWHERE": "match",
    "AMBIGUOUS_TWO_PLACES": "place",
    "AMBIGUOUS_THREE_OR_MORE_PLACES": "place",
    "MOST_TRACE_DOES_NOT_FIT": "place",
    "TRACE_ORDER_CONFLICT": "place",
    "WORD_COUNT_MISMATCH": "compare-precheck",
    "NOT_A_PERMUTATION": "compare",
    "REPEATED_WORD": "compare",
    "UNMOVED_RELOC_OTHER_TARGET": "compare",
    "MOVED_RELOC_UNCHECKABLE": "compare",
    "MOVED_RELOC_OTHER_TARGET": "compare",
    "DEPENDENCE_REVERSED": "compare",
    "PLACED_UNIQUE": "place",
    "PLACED_BY_TRACE_ORDER": "place",
    "SAME_ORDER": "compare",
    "REORDERED": "compare",
}


def reason_code(why):
    if why in _REASON_CODES:
        return _REASON_CODES[why]
    if why is None:
        return None
    if why.startswith("not placed: "):
        return "NOT_PLACED__" + _slug(why[len("not placed: "):])
    return _slug(why)


def _slug(text):
    return re.sub(r"[^A-Za-z0-9]+", "_", text).strip("_").upper()


def _stage(code, fallback):
    if not code:
        return fallback
    if code.startswith("NOT_PLACED__"):
        inner = code[len("NOT_PLACED__"):]
        return _STAGE_BY_CODE.get(inner, "place")
    return _STAGE_BY_CODE.get(code, fallback)


# --------------------------------------------------------------------------- running a case


def _nearest_window(module, case_obj, region, place):
    """For an unplaced region, the least-different code window and each node's mismatch reason."""
    if place.lines is not None:
        return None
    try:
        kinds = {x: module.kind(n) for x, n in region.nodes.items()}
        if "unknown" in kinds.values() or set(region.order) != set(region.nodes):
            return None
        seq = [x for x in region.order if kinds[x] != "codeless"]
        if not seq:
            return None
        code = case_obj.code
        frame = module.frame_register(code)
        if len(seq) > len(code):
            return {"at": None, "reasons": ["sequence longer than code (%d > %d)" % (len(seq), len(code))]}
        best = None
        for s in range(len(code) - len(seq) + 1):
            reasons = [module.mismatch(region.nodes[x], code[s + k], frame) for k, x in enumerate(seq)]
            score = sum(r is not None for r in reasons)
            if best is None or score < best[0]:
                best = (score, s, reasons)
        return {"at": best[1], "reasons": best[2]}
    except Exception as exc:                           # diagnostics must never hide the verdict
        return {"error": "%s: %s" % (type(exc).__name__, exc)}


def _placement_record(module, p, exp, region):
    lines = None if p.lines is None else {str(k): v for k, v in sorted(p.lines.items())}
    if p.lines is None:
        outcome = "abstain"
        code = reason_code(p.why)
    elif p.lines == exp.truth_lines:
        outcome = "correct"
        code = "PLACED_UNIQUE" if p.how == "unique" else "PLACED_BY_TRACE_ORDER"
    else:
        outcome = "wrong"
        code = "WRONG_PLACEMENT"
    expected_lines = None if exp.place_lines is None else {
        str(k): v for k, v in sorted(exp.place_lines.items())}
    expected_how = exp.place_how
    expected_why = exp.place_why
    match = (lines == expected_lines and p.how == expected_how and p.why == expected_why)
    record = {
        "outcome": outcome,
        "reason_code": code,
        "stage": _stage(code, "place"),
        "lines": lines,
        "how": p.how,
        "why": p.why,
        "matches_expectation": match,
        "expected": {"lines": expected_lines, "how": expected_how, "why": expected_why},
    }
    if outcome == "wrong":
        record["truth_lines"] = {str(k): v for k, v in sorted(exp.truth_lines.items())}
        record["known_wrong_expected"] = exp.known_wrong
    return record


def _order_record(v, exp):
    wanted = None if v.wanted is None else list(v.wanted)
    pairs = None if v.pairs is None else [list(p) for p in v.pairs]
    exp_wanted = None if exp.order_wanted is None else list(exp.order_wanted)
    exp_pairs = None if exp.order_pairs is None else [list(p) for p in exp.order_pairs]
    fields_match = (v.status == exp.order_status and v.why == exp.order_why
                    and list(v.lines) == list(exp.order_lines)
                    and wanted == exp_wanted and pairs == exp_pairs)
    if v.status == "abstain":
        outcome = "abstain"
        code = reason_code(v.why)
    elif v.status == "same":
        outcome = "same_correct" if (v.status == exp.order_status and wanted == exp_wanted
                                     and pairs == exp_pairs) else "wrong"
        code = "SAME_ORDER" if outcome == "same_correct" else "WRONG_ORDER"
    elif v.status == "reordered":
        outcome = "reordered_correct" if (v.status == exp.order_status and wanted == exp_wanted
                                          and pairs == exp_pairs) else "wrong"
        code = "REORDERED" if outcome == "reordered_correct" else "WRONG_ORDER"
    else:
        outcome = "wrong"
        code = "WRONG_ORDER"
    return {
        "outcome": outcome,
        "reason_code": code,
        "stage": _stage(code, "compare"),
        "status": v.status,
        "why": v.why,
        "lines": list(v.lines),
        "wanted": wanted,
        "pairs": pairs,
        "matches_expectation": fields_match,
        "expected": {"status": exp.order_status, "why": exp.order_why,
                     "lines": list(exp.order_lines), "wanted": exp_wanted, "pairs": exp_pairs},
    }


def make_case(module, spec):
    """Build the module's Case namedtuple from a fixture."""
    import fixtures
    return module.Case(
        spec.func,
        [r.build(module) for r in spec.regions],
        module.listing(fixtures.listing_text(spec.func, spec.rows), spec.func),
        spec.words(),
        dict(spec.relocs),
        spec.orig if spec.orig is not None else spec.words(),
        spec.base,
    )


def run_case(module, impl, spec):
    """Run one fixture against a loaded module. -> case result dict (JSON-ready, deterministic)."""
    exp_map = spec.expected_for(impl)
    case_obj = make_case(module, spec)
    regions = case_obj.regions
    aligned = module.align(case_obj)
    places = {r.index: aligned[r.index][0] for r in regions}

    region_records = []
    mismatches = []
    known_wrong_expected = 0
    unexpected_wrong = 0
    for rspec in spec.regions:
        k = rspec.index
        exp = exp_map.get(k)
        if exp is None:
            raise KeyError("%s/%s: no expectation for region %d" % (spec.id, impl, k))
        r = next(x for x in regions if x.index == k)
        p, v = aligned[k]
        pr = _placement_record(module, p, exp, r)
        orr = _order_record(v, exp)
        reg = {"index": k, "placement": pr, "order": orr}
        nearest = _nearest_window(module, case_obj, r, p)
        if nearest is not None:
            reg["nearest_window"] = nearest
        reg["node_kinds"] = {str(x): module.kind(n) for x, n in sorted(r.nodes.items())}
        if not pr["matches_expectation"] or not orr["matches_expectation"]:
            mismatches.append(k)
        if pr["outcome"] == "wrong":
            if exp.known_wrong:
                known_wrong_expected += 1
            else:
                unexpected_wrong += 1
        if orr["outcome"] == "wrong":
            unexpected_wrong += 1
        region_records.append(reg)

    passed = not mismatches and unexpected_wrong == 0
    reasons = []
    if mismatches:
        reasons.append("expectation mismatch in region(s) %s" % ",".join(map(str, mismatches)))
    if unexpected_wrong:
        reasons.append("%d unexpected WRONG outcome(s)" % unexpected_wrong)
    if passed:
        # concise human reason: outcome names of every region, stable order
        summary_bits = []
        for rec in region_records:
            p, o = rec["placement"], rec["order"]
            bit = "r%s: place %s%s" % (rec["index"], p["outcome"],
                                       (" (" + p["why"] + ")") if p["why"] else "")
            bit += ", order %s%s" % (o["outcome"], (" (" + o["why"] + ")") if o["why"] else "")
            summary_bits.append(bit)
        reason = "; ".join(summary_bits)
    else:
        reason = "; ".join(reasons)

    return {
        "id": spec.id,
        "title": spec.title,
        "category": spec.category,
        "findings": list(spec.findings),
        "port_hint": spec.port_hint,
        "passed": passed,
        "regression": not passed,
        "regression_reasons": reasons,
        "reason": reason,
        "known_wrong_expected": known_wrong_expected,
        "unexpected_wrong": unexpected_wrong,
        "regions": region_records,
    }


# --------------------------------------------------------------------------- build-table probes

_PROBE_SCRIPT = r"""
import json, sys
sys.path.insert(0, "tools"); sys.path.insert(0, "tools/x360")
import ppcalign as A
spots = {hex(k): A.NAMES[k] for k in (0x1, 0xd6, 0xda, 0xe9, 0x131, 0x241, 0x281, 0x282, 0x283,
                                        0x284, 0x285, 0x286, 0x287, 0x28a, 0x28c, 0x28e, 0x290, 0x291, 0x293)
         if k in A.NAMES}
print(json.dumps({"pseudo": hex(A.PSEUDO), "count": len(A.NAMES), "spots": spots}, sort_keys=True))
"""

_PROBE_EXPECT = {
    "6251": {"pseudo": "0x293", "count": 251,
             "spots": {"0x1": "add", "0xda": "lwz", "0xe9": "mftb", "0x131": "rlwimi", "0x241": "vspltisw",
                       "0x281": "lea", "0x282": "loffs", "0x283": "blr", "0x285": "lau", "0x286": "lal",
                       "0x287": "bdnz", "0x28a": "lcarry", "0x28e": "lwsync", "0x290": "DCD", "0x291": "vmr"}},
    "xbox360": {"pseudo": "0x295", "count": 245,
                "spots": {"0x1": "add", "0xd6": "lwz", "0xda": "lvsl", "0xe9": "mftb", "0x131": "rlwimi", "0x241": "vspltisw",
                          "0x281": "lea", "0x282": "lea", "0x283": "loffs", "0x284": "blr", "0x286": "lau",
                          "0x287": "lal", "0x28c": "lcarry", "0x290": "lwsync", "0x293": "vmr"}},
    "14.00": {"pseudo": "0x293", "count": 0, "spots": {}},
}


def probe_build_tables():
    """Check ppcalign's own build-table loading in fresh subprocesses (no compiler/SDK needed)."""
    out = []
    for build in ("6251", "xbox360", "14.00"):
        env = dict(os.environ)
        env["C2_BUILD"] = build
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        try:
            r = subprocess.run([sys.executable, "-B", "-c", _PROBE_SCRIPT], cwd=str(ROOT), env=env,
                               capture_output=True, text=True, timeout=60)
            if r.returncode != 0:
                actual = {"error": (r.stderr or r.stdout).strip().splitlines()[-1] if (r.stderr or r.stdout).strip() else "rc=%d" % r.returncode}
            else:
                actual = json.loads(r.stdout)
        except Exception as exc:
            actual = {"error": "%s: %s" % (type(exc).__name__, exc)}
        expected = _PROBE_EXPECT[build]
        if "spots" in actual:
            actual["spots"] = {k: v for k, v in sorted(actual["spots"].items())}
        out.append({
            "build": build,
            "expected": expected,
            "actual": actual,
            "passed": actual == expected,
        })
    return out


# --------------------------------------------------------------------------- report


def _new_counts():
    return {
        "cases": 0, "passed": 0, "regressions": 0,
        "placement": {"total": 0, "correct": 0, "wrong": 0, "abstain": 0,
                      "wrong_expected_known": 0, "wrong_unexpected": 0},
        "order": {"total": 0, "same_correct": 0, "reordered_correct": 0, "abstain": 0, "wrong": 0},
        "by_category": {},
        "place_reason_codes": {},
        "order_reason_codes": {},
    }


def _inc(bucket, key):
    bucket[key] = bucket.get(key, 0) + 1


def _summarise_impl(impl, case_results):
    c = _new_counts()
    for res in case_results:
        c["cases"] += 1
        c["passed"] += int(res["passed"])
        c["regressions"] += int(res["regression"])
        cat = res["category"]
        bc = c["by_category"].setdefault(cat, {
            "cases": 0, "passed": 0,
            "placement": {"correct": 0, "wrong": 0, "abstain": 0},
            "order": {"same_correct": 0, "reordered_correct": 0, "abstain": 0, "wrong": 0},
        })
        bc["cases"] += 1
        bc["passed"] += int(res["passed"])
        for reg in res["regions"]:
            p, o = reg["placement"], reg["order"]
            c["placement"]["total"] += 1
            c["placement"][p["outcome"]] += 1
            bc["placement"][p["outcome"]] += 1
            _inc(c["place_reason_codes"], p["reason_code"] or "NONE")
            c["order"]["total"] += 1
            c["order"][o["outcome"]] += 1
            bc["order"][o["outcome"]] += 1
            _inc(c["order_reason_codes"], o["reason_code"] or "NONE")
        for reg in res["regions"]:
            if reg["placement"]["outcome"] == "wrong":
                if reg["placement"].get("known_wrong_expected"):
                    c["placement"]["wrong_expected_known"] += 1
                else:
                    c["placement"]["wrong_unexpected"] += 1
    # rates
    pt = c["placement"]["correct"] + c["placement"]["wrong"]
    ot = c["order"]["same_correct"] + c["order"]["reordered_correct"] + c["order"]["wrong"]
    c["placement"]["accuracy"] = round(c["placement"]["correct"] / pt, 6) if pt else None
    c["placement"]["abstention_rate"] = round(c["placement"]["abstain"] / c["placement"]["total"], 6) if c["placement"]["total"] else None
    c["order"]["accuracy"] = round((c["order"]["same_correct"] + c["order"]["reordered_correct"]) / ot, 6) if ot else None
    c["order"]["abstention_rate"] = round(c["order"]["abstain"] / c["order"]["total"], 6) if c["order"]["total"] else None
    c["place_reason_codes"] = dict(sorted(c["place_reason_codes"].items()))
    c["order_reason_codes"] = dict(sorted(c["order_reason_codes"].items()))
    c["by_category"] = dict(sorted(c["by_category"].items()))
    return c


def build_report(impl_ids=IMPL_IDS, case_filter=None, probes=True):
    import fixtures
    specs = list(fixtures.CASES)
    if case_filter:
        specs = [s for s in specs if case_filter in s.id]
    modules = {}
    table = table_from_build(BUILD_6251, "6251")
    for impl in impl_ids:
        modules[impl] = load_implementation(impl)
    case_rows = []
    for spec in specs:
        per_impl = {}
        for impl in impl_ids:
            per_impl[impl] = run_case(modules[impl], impl, spec)
        case_rows.append({
            "id": spec.id,
            "title": spec.title,
            "category": spec.category,
            "findings": list(spec.findings),
            "port_hint": spec.port_hint,
            "expected": {impl: {str(k): v.as_dict() for k, v in sorted(spec.expected_for(impl).items())}
                         for impl in impl_ids},
            "results": per_impl,
        })
    summaries = {}
    for impl in impl_ids:
        results = [row["results"][impl] for row in case_rows]
        summaries[impl] = _summarise_impl(impl, results)

    findings = {}
    for fid, desc in sorted(fixtures.FINDINGS.items()):
        # Coverage is a property of the whole catalog, even when --case filters the run.
        ids = sorted(s.id for s in fixtures.CASES if fid in s.findings)
        findings[fid] = {"description": desc, "cases": ids, "covered": bool(ids)}
    uncovered = sorted(fid for fid, f in findings.items() if not f["covered"])

    probe_rows = probe_build_tables() if probes else []
    import scoring
    scoring_controls = scoring.run_scoring_controls()
    regressions = []
    for impl in impl_ids:
        for row in case_rows:
            r = row["results"][impl]
            if not r["passed"] or r["unexpected_wrong"]:
                regressions.append({"implementation": impl, "case": row["id"],
                                    "reasons": r["regression_reasons"] or [r["reason"]]})
    for p in probe_rows:
        if not p["passed"]:
            regressions.append({"implementation": "ppcalign-build-table",
                                "case": "probe_" + p["build"],
                                "reasons": ["expected %r got %r" % (p["expected"], p["actual"])]})
    for check in scoring_controls["checks"]:
        if not check["passed"]:
            regressions.append({"implementation": "ppcalign-bench",
                                "case": check["id"], "reasons": [check["detail"]]})
    if uncovered:
        regressions.append({"implementation": "suite", "case": "findings",
                            "reasons": ["uncovered findings: " + ", ".join(uncovered)]})

    report = {
        "schema_version": 1,
        "suite": "research/6251/regression",
        "deterministic": True,
        "opcode_table": {
            "source": "tools/c2builds/14.00.6251-xbox360.json",
            "pseudo": hex(table[0]),
            "names": len(table[1]),
            "injected_into_both_implementations": True,
        },
        "implementations": [{"id": impl, "path": IMPL_LABELS[impl]} for impl in impl_ids],
        "summary": summaries,
        "totals": {
            "cases": len(case_rows),
            "implementations": len(impl_ids),
            "scoring_controls": scoring_controls["total"],
            "regressions": len(regressions),
        },
        "findings": findings,
        "build_table_probes": probe_rows,
        "scoring_controls": scoring_controls,
        "regressions": regressions,
        "exit_code": 0 if not regressions else 1,
        "cases": case_rows,
    }
    return report


def dump_report(report):
    """Canonical deterministic JSON text."""
    return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def format_summary(report):
    lines = []
    lines.append("PowerPC alignment synthetic regression suite (%s)" % report["suite"])
    lines.append("opcode table: %s (pseudo=%s, names=%d) injected into both implementations" % (
        report["opcode_table"]["source"], report["opcode_table"]["pseudo"], report["opcode_table"]["names"]))
    for impl in report["implementations"]:
        key = impl["id"]
        s = report["summary"][key]
        p, o = s["placement"], s["order"]
        lines.append("")
        lines.append("%s (%s)" % (key, impl["path"]))
        lines.append("  cases: %d passed, %d regressions of %d" % (s["passed"], s["regressions"], s["cases"]))
        lines.append("  placement: correct=%d wrong=%d (known=%d unexpected=%d) abstain=%d total=%d accuracy=%s abstention=%s" % (
            p["correct"], p["wrong"], p["wrong_expected_known"], p["wrong_unexpected"], p["abstain"], p["total"],
            "-" if p["accuracy"] is None else "%.4f" % p["accuracy"],
            "-" if p["abstention_rate"] is None else "%.4f" % p["abstention_rate"]))
        lines.append("  order: same_correct=%d reordered_correct=%d abstain=%d wrong=%d total=%d accuracy=%s abstention=%s" % (
            o["same_correct"], o["reordered_correct"], o["abstain"], o["wrong"], o["total"],
            "-" if o["accuracy"] is None else "%.4f" % o["accuracy"],
            "-" if o["abstention_rate"] is None else "%.4f" % o["abstention_rate"]))
        for cat, c in s["by_category"].items():
            lines.append("    %-18s cases=%d passed=%d place[c/w/a]=%d/%d/%d order[same/reord/abst/wrong]=%d/%d/%d/%d" % (
                cat, c["cases"], c["passed"],
                c["placement"]["correct"], c["placement"]["wrong"], c["placement"]["abstain"],
                c["order"]["same_correct"], c["order"]["reordered_correct"],
                c["order"]["abstain"], c["order"]["wrong"]))
    covered = sum(1 for f in report["findings"].values() if f["covered"])
    lines.append("")
    lines.append("findings covered: %d of %d" % (covered, len(report["findings"])))
    sc = report.get("scoring_controls")
    if sc:
        lines.append("scoring controls passed: %d of %d" % (sc["passed"], sc["total"]))
        if sc["failed_ids"]:
            lines.append("  failed: " + ", ".join(sc["failed_ids"]))
    for pr in report.get("build_table_probes", []):
        lines.append("build-table probe %-8s %s (pseudo=%s, names=%s)" % (
            pr["build"], "ok" if pr["passed"] else "FAILED",
            pr["actual"].get("pseudo"), pr["actual"].get("count")))
    if report["regressions"]:
        lines.append("")
        lines.append("REGRESSIONS (%d):" % len(report["regressions"]))
        for r in report["regressions"]:
            lines.append("  %s %s: %s" % (r["implementation"], r["case"], "; ".join(r["reasons"])))
        lines.append("RESULT: FAIL (exit 1)")
    else:
        lines.append("RESULT: PASS (exit 0)")
    return "\n".join(lines)


__all__ = ["IMPL_IDS", "IMPL_LABELS", "load_implementation", "make_case", "run_case", "build_report",
           "dump_report", "format_summary", "probe_build_tables", "reason_code", "table_from_build"]
