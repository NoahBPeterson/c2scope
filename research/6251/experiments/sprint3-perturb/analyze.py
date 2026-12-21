"""Post-hoc signature analysis of mismatches in a *_raw.json (reads the stored match.log diff rows only).

Adds one signature ppc_diagnostics does not have: "cmp_operand_swap" = every differing row is a compare whose two
register operands are swapped, or a conditional branch whose condition is the mirror (lt<->gt, le<->ge; eq/ne unchanged).
Also measures relflip/commute exact rate by whether one operand is a literal, and the operand position of literals.

usage: python analyze.py results/ext_raw.json > results/ext_signatures.json
"""
import collections, json, re, sys
from pathlib import Path

MIRROR = {"lt": "gt", "gt": "lt", "le": "ge", "ge": "le", "eq": "eq", "ne": "ne"}
CMP = re.compile(r"^(cmpw|cmplw|cmpd|cmpld|fcmpu|fcmpo)\s+(cr\d),\s*(\w+),\s*(\w+)$")
BR = re.compile(r"^b(lt|gt|le|ge|eq|ne)(lr|ctr)?(\+|-)?\s+(cr\d)?")
LIT = re.compile(r"^\(?\s*-?(0x[0-9a-fA-F]+|\d+(\.\d*)?f?)[uUlL]*\s*\)?$")


def rows(log):
    out = []
    for l in Path(log).read_text().splitlines():
        if l.startswith("**") and "|" in l:
            a, b = l[2:].split("|", 1)
            a = re.sub(r"^\s*[0-9a-f]{8}\s+", "", a).strip()
            out.append((a, b.strip()))
    return out


def is_cmp_swap(rs):
    if not rs:
        return False
    for a, b in rs:
        ma, mb = CMP.match(a), CMP.match(b)
        if ma and mb:
            if ma.group(1) != mb.group(1) or ma.group(2) != mb.group(2) or (ma.group(3), ma.group(4)) != (mb.group(4), mb.group(3)):
                return False
            continue
        ba, bb = BR.match(a), BR.match(b)
        if ba and bb and MIRROR[ba.group(1)] == bb.group(1) and ba.group(2) == bb.group(2):
            continue
        return False
    return True


def main(p):
    raw = json.loads(Path(p).read_text())
    sig = collections.defaultdict(collections.Counter)
    sig_vs_diag = collections.Counter()
    lit = collections.defaultdict(collections.Counter)
    for c in raw["cases"]:
        for v in c["variants"]:
            r = v["result"]
            op = v["operator"]
            if op in ("relflip", "commute") and v["site_note"] in ("<", ">", "<=", ">=", "==", "!="):
                m = re.match(r"^\((.*)\) (\S+) \((.*)\)$", v["new_text"], re.S)
                has_lit = bool(m) and (LIT.match(m.group(1).strip()) or LIT.match(m.group(3).strip()))
                lit["%s %s" % (op, "literal-operand" if has_lit else "no-literal")]["exact" if r["exact"] else "mismatch"] += 1
            if r["exact"]:
                continue
            rs = rows(r["log"])
            s = "cmp_operand_swap" if r.get("mine") == r.get("theirs") and is_cmp_swap(rs) else "other"
            sig[op][s] += 1
            if s == "cmp_operand_swap":
                d = r.get("diag_obj") or {}
                sig_vs_diag["%s/%s" % (d.get("category"), d.get("reason"))] += 1
    out = {"cmp_operand_swap_by_operator": {k: dict(v) for k, v in sorted(sig.items())},
           "cmp_operand_swap_labelled_by_ppc_diagnostics_as": dict(sig_vs_diag.most_common()),
           "compare_sites_by_literal_operand": {k: dict(v) for k, v in sorted(lit.items())}}
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main(sys.argv[1])
