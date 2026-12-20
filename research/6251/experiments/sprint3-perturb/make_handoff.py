"""Build the recovery-agent handoff (pilot.json / extension handoff) from a perturb.py *_raw.json."""
import json, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from summarize import outcome, summarize

import os
REPO = str(Path(os.environ["LSC4_ROOT"]) / "repos/large-steal-car-4-cpp")
HERE = Path(__file__).resolve().parent


def metrics(r):
    d = r.get("diag_obj") or {}
    return {"verdict": "EXACT" if r.get("exact") else "NOT EXACT", "equal": r.get("equal"), "total": r.get("total"),
            "mine_len": r.get("mine"), "theirs_len": r.get("theirs"), "diff_rows": r.get("diff_rows"),
            "same_order_pct": r.get("same_order_pct"),
            "ppc_diagnostics_obj": {k: d.get(k) for k in ("category", "reason", "confidence", "caveats", "mixed_components")},
            "ppc_diagnostics_text": r.get("diag_text"), "match_log": r.get("log")}


def build(raw_path, out_path, title):
    raw = json.loads(Path(raw_path).read_text())
    cases, controls = [], []
    for c in raw["cases"]:
        for v in c["variants"]:
            o = outcome(v)
            if o == "mismatch":
                cases.append({
                    "case_id": "%s:%s" % (c["address"], v["variant_id"]),
                    "address": c["address"], "symbol": c["symbol"], "flags": c["flags"],
                    "perturbed_source": v["path"],
                    "baseline_copy": c["baseline_copy"], "canonical_source_readonly": c["canonical_src"],
                    "canonical_sha256": c["canonical_sha256"],
                    "operator": v["operator"], "operator_desc": v["operator_desc"], "line": v["line"],
                    "edit_applied": {"old_text": v["old_text"], "new_text": v["new_text"]},
                    "before": metrics(c["baseline"]), "after": metrics(v["result"]),
                    "inverse_edit": v["inverse_edit"], "inverse_hint": v["inverse_hint"],
                    "diff_examples": (v["result"].get("diag_obj") or {}).get("examples"),
                })
            else:
                controls.append({"case_id": "%s:%s" % (c["address"], v["variant_id"]), "operator": v["operator"],
                                 "outcome": o, "path": v["path"], "line": v["line"]})
    h = {
        "title": title,
        "generated_from": str(raw_path),
        "purpose": "Recovery targets: each case is an EXACT-matched function copied out of src/ with ONE behavior-preserving source edit "
                   "that made it NOT EXACT. A recovery agent should bring perturbed_source back to EXACT. inverse_edit is the answer key "
                   "(hide it to test blind recovery). Canonical sources are read-only.",
        "how_to_check": {
            "env": {"XBOX_CL": raw["compiler"]["path"], "INCLUDE": ";".join(raw["compiler"]["INCLUDE"]),
                    "GTA4_IMAGE": os.environ["GTA4_IMAGE"]},
            "command": r"cd %s && python tools/match.py <perturbed_source>   (file basename = ADDR.cpp, so symbol and flags come from matches.csv, read-only)" % REPO,
            "classify": r"python tools/match.py <perturbed_source> | python tools/ppc_diagnostics/cli.py - --json",
            "note": "Use the compiler COPY in XBOX_CL: match.py adds an asInvoker line to cl.exe.manifest of whatever XBOX_CL points to; "
                    "the copy already has it, so nothing outside sprint3-perturb is written. the local compiler directory/cl.exe.manifest has not been modified.",
        },
        "compiler": raw["compiler"],
        "checker": raw["checker"],
        "seed": raw["seed"], "cap_per_operator": raw["cap_per_operator"],
        "summary": summarize(raw),
        "cases": cases,
        "no_effect_variants": controls,
        "limitations": [
            "Behavior preservation is by construction of each operator (pure operands only, no side effects moved); not proven by execution.",
            "Text-mode classifier lacks relocations; the obj+image mode (tools/ppc_diagnostics --format obj) is the primary category.",
            "Sites are sampled (cap per operator per function) with a fixed seed; counts are per sampled site, not per function population.",
        ],
    }
    Path(out_path).write_text(json.dumps(h, indent=1), encoding="utf-8")
    print("wrote", out_path, "cases", len(cases), "no-effect", len(controls))


if __name__ == "__main__":
    build(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else "sprint3-perturb handoff")
