"""Summarise a *_raw.json from perturb.py: per-operator outcome counts, diagnostic categories, examples."""
import collections, json, sys
from pathlib import Path


def outcome(v):
    r = v["result"]
    if not r.get("compiled") or "equal" not in r:
        return "compile_error"
    if r["exact"]:
        return "exact_same_code" if r.get("same_code_as_baseline") else "exact_other_words"
    return "mismatch"


def summarize(raw):
    ops = collections.defaultdict(collections.Counter)
    cats = collections.defaultdict(collections.Counter)
    reasons = collections.Counter()
    text_vs_obj = collections.Counter()
    funcs_hit = collections.defaultdict(set)
    total = collections.Counter()
    for c in raw["cases"]:
        for v in c["variants"]:
            o = outcome(v)
            ops[v["operator"]][o] += 1
            total[o] += 1
            if o == "mismatch":
                d = v["result"].get("diag_obj") or {}
                cat = d.get("category", "?")
                if cat == "mixed":
                    cat = "mixed[" + "+".join(sorted(d.get("mixed_components") or [])) + "]"
                cats[v["operator"]][cat] += 1
                reasons[(d.get("category"), d.get("reason"))] += 1
                funcs_hit[v["operator"]].add(c["address"])
                t = (v["result"].get("diag_text") or {}).get("category")
                text_vs_obj[(t == d.get("category"))] += 1
    return {
        "functions": len(raw["cases"]),
        "variants": sum(total.values()),
        "outcomes": dict(total),
        "by_operator": {k: dict(v) for k, v in sorted(ops.items())},
        "mismatch_category_by_operator": {k: dict(v) for k, v in sorted(cats.items())},
        "mismatch_reasons": {"%s/%s" % k: n for k, n in reasons.most_common()},
        "functions_with_a_mismatch_by_operator": {k: len(v) for k, v in sorted(funcs_hit.items())},
        "text_mode_category_agrees_with_obj_mode": {str(k): n for k, n in text_vs_obj.items()},
    }


if __name__ == "__main__":
    raw = json.loads(Path(sys.argv[1]).read_text())
    print(json.dumps(summarize(raw), indent=1))
