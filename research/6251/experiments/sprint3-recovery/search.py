#!/usr/bin/env python3
"""Budgeted greedy search over transforms.py's behaviour-preserving edits, scored by the stock Xbox 360 cl 6251
compile against the GTA IV TU8 image (s3common.evaluate: x360check's word compare), verified at the end with the
project's tools/match.py (s3common.match_py).

The search sees only the source text, the symbol, the flags and the original's words.  It never reads an answer
key (perturbation records, canonical sources).

Ranking of the edits in a round (cheapest guess first):
  1. distance in source lines from the edit to the nearest line whose code differs (from the /FAcs listing);
  2. family tier: for a function whose diffs include an opcode / structure change, the control-flow polarity
     families first (the sprint3-perturb pilot: only if/else inversion and relational mirrors changed code at
     6251; commute / parens / subscript / arrow never did); for register-only and order-only diffs the
     first-mention / statement-order families first (Sprint 2: 11 of 16 analysed cases were "tie lost on register
     order").
Every evaluation counts against the budget, cache hits too, so budgets compare with Sprint 2's --max-compiles.

Step rule: first strict improvement is taken; when a round has none, up to PLATEAU neutral variants (same diff
count, other code) are expanded once each (a two-edit move), then pairs of the PAIR_TOP best-ranked single edits
are compiled together, while budget lasts.  Every accepted text is a chain of catalogue edits, each generated (and
safety-checked) on the text it was applied to: a pair is kept only when the generator, run on the text after its
first edit, offers the second edit with the same result (pair_valid).
"""
import json
import time

import s3common as S
import transforms as T

STRUCT_TIERS = {"mirror": 0, "ifnorm": 0, "ifswap": 0, "negfold": 0, "andnest": 1, "ormerge": 1, "orsplit": 1,
                "guardswap": 1, "logswap": 1, "stmtswap": 2, "compound": 2, "hoist": 3, "splitinit": 3,
                "mention": 3, "comm": 4}
REG_TIERS = {"mention": 0, "stmtswap": 0, "hoist": 0, "splitinit": 1, "compound": 1, "mirror": 1, "ifswap": 2,
             "ifnorm": 2, "negfold": 2, "andnest": 2, "guardswap": 2, "logswap": 2, "ormerge": 3, "orsplit": 3,
             "comm": 3}
PLATEAU = 3
PAIR_TOP = 14


def _reps(e):
    return [(e.s, e.e, e.new)] + list(e.extra)


def apply_pair(text, a, b):
    """both edits applied to the same text, or None when their replaced ranges overlap (two insertions at one
    point are allowed: hoist declarations at the body start)."""
    ra, rb = _reps(a), _reps(b)
    for s1, e1, _n in ra:
        for s2, e2, _m in rb:
            if s1 < e2 and s2 < e1:
                return None
            if (s1 == s2 and (s1 != e1 or s2 != e2)) or (s1 < s2 < e1) or (s2 < s1 < e2):
                return None
    out = text
    for s, e, new in sorted(ra + rb, key=lambda r: r[0], reverse=True):
        out = out[:s] + new + out[e:]
    return out


def pair_valid(text, a, b, fn, joint):
    """sound re-check of a pair: after applying a, the generator (all its safety checks run on the new text) must
    offer an edit of b's family that gives exactly the joint text."""
    t1 = a.apply(text)
    try:
        es = T.Gen(t1, fn).edits()
    except Exception:
        return False
    return any(e.family == b.family and e.apply(t1) == joint for e in es)


def diff_kind(diff_list):
    """'structure' if any differing word has another mnemonic, else 'register'."""
    for d in diff_list or []:
        try:
            a, b = str(d[2]).split()[0], str(d[3]).split()[0]
        except (IndexError, TypeError):
            return "structure"
        if a != b:
            return "structure"
    return "register"


def diff_lines(ev, sym):
    lines = S.asm_offset_lines(ev.get("asm"), sym)
    out = set()
    for d in ev.get("diff_list") or []:
        off = d[0]
        best = None
        for o in sorted(lines):          # the listing line at or before this offset
            if o <= off:
                best = lines[o]
            else:
                break
        if best is not None:
            out.add(best)
    return out


def rank(edits, dlines, tiers):
    def key(e):
        dist = min((abs(e.line - l) for l in dlines), default=999)
        bucket = 0 if dist <= 2 else 1 if dist <= 8 else 2
        return (bucket, tiers.get(e.family, 5), dist, e.s)
    return sorted(edits, key=key)


def search(text, sym, va, size, flag, budget=60, time_s=240, includes=(), log=None):
    """-> dict(baseline, best, steps, compiles, elapsed, exact_x360, best_text, history)."""
    t0 = time.time()
    fn = T.func_name_of(sym)
    base = S.evaluate(text, flag, va, size, sym, listing=True, includes=includes)
    res = {"baseline_diffs": base["diffs"], "baseline_hash": base["hash"], "compiles": 1, "steps": [],
           "history": [], "budget": budget, "time_s": time_s, "error": base["error"]}
    if base["diffs"] is None:
        res.update(best_diffs=None, best_text=text, elapsed=time.time() - t0, stop="baseline_failed")
        return res
    kind = diff_kind(base["diff_list"])
    tiers = STRUCT_TIERS if kind == "structure" else REG_TIERS
    res["diff_kind"] = kind
    cur_text, cur = text, base
    seen = {base["hash"]}
    plateau = []          # (text, ev, edit) neutral variants of the current point
    stop = None
    while True:
        if cur["diffs"] == 0:
            stop = "exact_x360"
            break
        try:
            edits = T.Gen(cur_text, fn).edits()
        except Exception as exc:          # the generator could not parse an edited text
            stop = "parse_error: %s" % exc
            break
        dl = diff_lines(cur, sym)
        improved = None
        plateau = []
        for e in rank(edits, dl, tiers):
            if res["compiles"] >= budget or time.time() - t0 > time_s:
                stop = "budget"
                break
            nt = e.apply(cur_text)
            ev = S.evaluate(nt, flag, va, size, sym, listing=True, includes=includes)
            res["compiles"] += 1
            rec = {"family": e.family, "line": e.line, "note": e.note[:160], "diffs": ev["diffs"],
                   "compiled": ev["compiled"], "cached": ev.get("cached")}
            res["history"].append(rec)
            if log:
                log(rec)
            if ev["diffs"] is None or ev["hash"] in seen:
                continue
            seen.add(ev["hash"])
            if ev["diffs"] < cur["diffs"]:
                improved = (nt, ev, e)
                break
            if ev["diffs"] == cur["diffs"] and len(plateau) < PLATEAU:
                plateau.append((nt, ev, e))
        if improved:
            nt, ev, e = improved
            res["steps"].append({"family": e.family, "line": e.line, "note": e.note[:200],
                                 "from": cur["diffs"], "to": ev["diffs"]})
            cur_text, cur = nt, ev
            continue
        if stop == "budget":
            break
        # no single edit improves: one two-edit move through a neutral variant
        moved = False
        for pt, pev, pe in plateau:
            try:
                edits2 = T.Gen(pt, fn).edits()
            except Exception:
                continue
            for e2 in rank(edits2, diff_lines(pev, sym), tiers)[:12]:
                if res["compiles"] >= budget or time.time() - t0 > time_s:
                    stop = "budget"
                    break
                nt = e2.apply(pt)
                ev = S.evaluate(nt, flag, va, size, sym, listing=True, includes=includes)
                res["compiles"] += 1
                res["history"].append({"family": pe.family + "+" + e2.family, "line": e2.line,
                                       "note": e2.note[:160], "diffs": ev["diffs"], "compiled": ev["compiled"],
                                       "cached": ev.get("cached")})
                if ev["diffs"] is None or ev["hash"] in seen:
                    continue
                seen.add(ev["hash"])
                if ev["diffs"] < cur["diffs"]:
                    res["steps"].append({"family": pe.family, "line": pe.line, "note": pe.note[:200],
                                         "from": cur["diffs"], "to": pev["diffs"], "neutral": True})
                    res["steps"].append({"family": e2.family, "line": e2.line, "note": e2.note[:200],
                                         "from": pev["diffs"], "to": ev["diffs"]})
                    cur_text, cur = nt, ev
                    moved = True
                    break
            if moved or stop == "budget":
                break
        if moved:
            continue
        if stop == "budget":
            break
        # pairs of non-overlapping edits of the current point, best-ranked pairs first
        moved = False
        ranked = rank(edits, dl, tiers)[:PAIR_TOP]
        pairs = sorted(((i, j) for i in range(len(ranked)) for j in range(i + 1, len(ranked))),
                       key=lambda p: (p[0] + p[1], p[1]))
        for i, j in pairs:
            if res["compiles"] >= budget or time.time() - t0 > time_s:
                stop = "budget"
                break
            nt = apply_pair(cur_text, ranked[i], ranked[j])
            if nt is None or not pair_valid(cur_text, ranked[i], ranked[j], fn, nt):
                continue
            ev = S.evaluate(nt, flag, va, size, sym, listing=True, includes=includes)
            res["compiles"] += 1
            res["history"].append({"family": ranked[i].family + "&" + ranked[j].family,
                                   "line": ranked[i].line, "note": ranked[j].note[:160], "diffs": ev["diffs"],
                                   "compiled": ev["compiled"], "cached": ev.get("cached")})
            if ev["diffs"] is None or ev["hash"] in seen:
                continue
            seen.add(ev["hash"])
            if ev["diffs"] < cur["diffs"]:
                for e in (ranked[i], ranked[j]):
                    res["steps"].append({"family": e.family, "line": e.line, "note": e.note[:200],
                                         "from": cur["diffs"], "to": ev["diffs"], "pair": True})
                cur_text, cur = nt, ev
                moved = True
                break
        if moved:
            continue
        stop = stop or "no_improving_edit"
        break
    res.update(best_diffs=cur["diffs"], best_hash=cur["hash"], best_text=cur_text, stop=stop,
               elapsed=round(time.time() - t0, 2))
    return res


def verify(path, sym, va, flag):
    """match.py's verdict on a candidate file (the file's basename must be ADDR.cpp)."""
    return S.match_py(str(path), sym, va, flag)


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("src")
    ap.add_argument("--sym", required=True)
    ap.add_argument("--va", required=True)
    ap.add_argument("--size", type=int, required=True, help="bytes")
    ap.add_argument("--flag", default="/O2")
    ap.add_argument("--budget", type=int, default=60)
    a = ap.parse_args()
    r = search(open(a.src, encoding="utf-8", errors="replace").read(), a.sym, int(a.va, 16), a.size, a.flag,
               a.budget)
    r.pop("best_text")
    print(json.dumps(r, indent=1))
