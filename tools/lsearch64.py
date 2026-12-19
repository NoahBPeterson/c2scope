#!/usr/bin/env python3
"""lsearch64: search over source variants of one lifted function until it compiles to the original bytes.

A reference tool, not wired into anything: it compiles through laptop64 (the fn3-test-db session's harness for its
compare kit on a Windows host) and is kept for its mutation catalogue. Its scores are x64metrics' (same formulas).

    python3 tools/lsearch64.py VA [--rounds N] [--sample N] [--work DIR] [--flags /O2,/GS-,...]

Starts from lift2il64's text (line form: one statement per line, one variable per register web) and hill-climbs on
the laptop's compile-and-compare. A round makes single mutations of the current best:

  merge   a copy `tB = (T)(tA);` goes away and tB becomes tA (keeping either variable's type)
  fold    a variable set once and read once is replaced by its value at the read
  type    a variable's type flips signedness (int <-> unsigned int, ...) or width (int <-> __int64)
  order   two adjacent frame-local declarations swap (stack slot order)

and compiles a sample of them in one batch. All the improving ones are applied together and checked; if that
is worse than the best single one, the best single one is kept. Score: edit distance over the instructions plus
twice the register/offset-blind shape distance (laptop64's metrics); 0 is a match.

Everything goes to WORK/<va>/: best.cpp, log.jsonl (one line per round), and the batch results."""
import argparse
import json
import os
import random
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import ehinfo64 as E   # noqa: E402
import laptop64        # noqa: E402
import lift2il64 as L  # noqa: E402

VAR = r"(?:[tv]\d+|v_\w+)"
DECL = re.compile(r"^    ([\w ]+?\*?) (%s|lframe)(\[\d+\])?;$" % VAR)
COPY = re.compile(r"^(\s*)(%s) = \(([\w ]+)\)\(\(?(?:\([\w ]+\))?\(?(%s|a\d+)\)?\)?\);$" % (VAR, VAR))
ASSIGN = re.compile(r"^(\s*)(%s) = (.*);$" % VAR)
FLIP = {"int": ["unsigned int", "__int64"], "unsigned int": ["int", "unsigned __int64"],
        "__int64": ["unsigned __int64", "int"], "unsigned __int64": ["__int64"],
        "unsigned char": ["char", "unsigned int"], "char": ["unsigned char"],
        "unsigned short": ["short"], "short": ["unsigned short"]}


LOAD = re.compile(r"\*\((int|unsigned int|__int64|unsigned __int64|unsigned char|char|short|unsigned short)\*\)")
LOADW = {"int": ["__int64", "unsigned int", "unsigned char"], "unsigned int": ["int", "__int64"],
         "__int64": ["int", "unsigned int"], "unsigned __int64": ["__int64"], "unsigned char": ["int", "char"],
         "char": ["unsigned char"], "short": ["unsigned short", "int"], "unsigned short": ["short", "int"]}
OPND = r"(\b[\w.]+\b|\([^()]*(?:\([^()]*\))?[^()]*\))"
CMP = re.compile(OPND + r" (<=|>=|<|>|==|!=) " + OPND)
NEG = re.compile(r"!\(" + OPND + r" (<=|>=|<|>) " + OPND + r"\)")
MIRROR = {"<": ">", ">": "<", "<=": ">=", ">=": "<=", "==": "==", "!=": "!="}
OPPOSITE = {"<": ">=", ">": "<=", "<=": ">", ">=": "<"}


def split_args(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        depth += ch == "("
        depth -= ch == ")"
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def split(text, va):
    """(head lines, signature, decl lines, statement lines) of the lifted unit."""
    lines = text.rstrip("\n").split("\n")
    sig = next(k for k, ln in enumerate(lines) if re.match(r"^[\w ]+\*? FUN_%x\(" % va, ln))
    assert lines[sig + 1] == "{" and lines[-1] == "}"
    body = lines[sig + 2:-1]
    k = 0
    while k < len(body) and (DECL.match(body[k]) or body[k].startswith("    struct {")):
        k += 1
    return lines[:sig], lines[sig], body[:k], body[k:]


def join(head, sig, decls, stmts):
    return "\n".join(head + [sig, "{"] + decls + stmts + ["}"]) + "\n"


MARK = re.compile(r"\s*//@([0-9a-f]+)$")


def C(ln):
    """The statement without its //@address marker."""
    return MARK.sub("", ln)


def uses(stmts, name):
    rx = re.compile(r"\b%s\b" % re.escape(name))
    return [k for k, ln in enumerate(stmts) if rx.search(ln)]


def mutations(text, va, region=None):
    """[(label, new text)] single mutations of text; region: (lo, hi) original addresses: only statements whose
    //@marker (or the nearest marker above) falls inside, and variables they use."""
    head, sig, decls, stmts = split(text, va)
    if region:
        at, cur = [], None
        for ln in stmts:
            m = MARK.search(ln)
            cur = int(m.group(1), 16) if m else cur
            at.append(cur)
        lines = {k for k, a in enumerate(at) if a is not None and region[0] <= a <= region[1]}
        hotv = set()
        for k in lines:
            hotv.update(re.findall(r"\b(?:[tv]\d+|v_\w+)\b", C(stmts[k])))
    else:
        lines, hotv = None, None

    def keep(k):
        return lines is None or k in lines

    def hot(v):
        return hotv is None or v in hotv
    types = {}
    for d in decls:
        m = DECL.match(d)
        if m:
            types[m.group(2)] = m.group(1)
    out = []
    # merge copies
    for k, ln in enumerate(stmts):
        m = COPY.match(C(ln))
        if not m or not keep(k):
            continue
        dst, src = m.group(2), m.group(4)
        if dst == src or dst not in types:
            continue
        rx = re.compile(r"\b%s\b" % re.escape(dst))
        ns = [rx.sub(src, x) for j, x in enumerate(stmts) if j != k]
        nd = [d for d in decls if not (DECL.match(d) and DECL.match(d).group(2) == dst)]
        out.append(("merge %s->%s" % (dst, src), join(head, sig, nd, ns)))
        if src in types and types[src] != types[dst]:
            nd2 = [d.replace("    %s %s;" % (types[src], src), "    %s %s;" % (types[dst], src)) for d in nd]
            out.append(("merge %s->%s:%s" % (dst, src, types[dst]), join(head, sig, nd2, ns)))
    # fold single-use variables
    for name in types:
        u = uses(stmts, name)
        if len(u) != 2 or not (keep(u[0]) or keep(u[1])):
            continue
        m = ASSIGN.match(C(stmts[u[0]]))
        if not m or m.group(2) != name:
            continue
        val = m.group(3)
        if re.search(r"\b%s\b" % re.escape(name), val):
            continue
        if ("FUN_" in val or ")(" in val) and u[1] != u[0] + 1:
            continue
        use = stmts[u[1]]
        if ASSIGN.match(C(use)) and ASSIGN.match(C(use)).group(2) == name:
            continue
        ns = list(stmts)
        ns[u[1]] = re.sub(r"\b%s\b" % re.escape(name), lambda _: "(%s)(%s)" % (types[name], val), use)
        del ns[u[0]]
        nd = [d for d in decls if not (DECL.match(d) and DECL.match(d).group(2) == name)]
        out.append(("fold %s" % name, join(head, sig, nd, ns)))
    # type flips
    for j, d in enumerate(decls):
        m = DECL.match(d)
        if not m or m.group(3) or m.group(1) not in FLIP or not hot(m.group(2)):
            continue
        for t in FLIP[m.group(1)]:
            nd = list(decls)
            nd[j] = "    %s %s;" % (t, m.group(2))
            out.append(("type %s:%s" % (m.group(2), t), join(head, sig, nd, stmts)))
    # load widths: each *(T*) read takes another width
    for k, ln in enumerate(stmts):
        if not keep(k):
            continue
        for m in LOAD.finditer(ln):
            for t in LOADW.get(m.group(1), []):
                ns = list(stmts)
                ns[k] = ln[:m.start(1)] + t + ln[m.end(1):]
                out.append(("loadw %d@%d:%s" % (k, m.start(1), t), join(head, sig, decls, ns)))
    # comparisons: mirrored operands, and a negated comparison written as its opposite
    for k, ln in enumerate(stmts):
        if ("if (" not in ln and "while (" not in ln) or not keep(k):
            continue
        for m in CMP.finditer(ln):
            a, op, b = m.group(1), m.group(2), m.group(3)
            ns = list(stmts)
            ns[k] = ln[:m.start()] + "%s %s %s" % (b, MIRROR[op], a) + ln[m.end():]
            out.append(("mirror %d@%d" % (k, m.start()), join(head, sig, decls, ns)))
        for m in NEG.finditer(ln):
            a, op, b = m.group(1), m.group(2), m.group(3)
            ns = list(stmts)
            ns[k] = ln[:m.start()] + "%s %s %s" % (a, OPPOSITE[op], b) + ln[m.end():]
            out.append(("unneg %d@%d" % (k, m.start()), join(head, sig, decls, ns)))
    # two adjacent independent assignments swap (the order cl evaluates and allocates in)
    for k in range(len(stmts) - 1):
        m1, m2 = ASSIGN.match(C(stmts[k])), ASSIGN.match(C(stmts[k + 1]))
        if not m1 or not m2 or m1.group(1) != m2.group(1) or not (keep(k) or keep(k + 1)):
            continue
        if "FUN_" in stmts[k] and "FUN_" in stmts[k + 1]:
            continue
        v1 = set(re.findall(r"\b(?:[tv]\d+|v_\w+|a\d+)\b", stmts[k]))
        v2 = set(re.findall(r"\b(?:[tv]\d+|v_\w+|a\d+)\b", stmts[k + 1]))
        if m1.group(2) in v2 or m2.group(2) in v1:
            continue
        ns = list(stmts)
        ns[k], ns[k + 1] = ns[k + 1], ns[k]
        out.append(("swap %s,%s" % (m1.group(2), m2.group(2)), join(head, sig, decls, ns)))
    # a register variable's declaration moved to the front or the back (cl breaks allocation ties by symbol order)
    for j, d in enumerate(decls):
        m = DECL.match(d)
        if not m or m.group(2).startswith("v_") or m.group(2) == "lframe" or not hot(m.group(2)):
            continue
        for where, nd in (("front", [d] + decls[:j] + decls[j + 1:]), ("back", decls[:j] + decls[j + 1:] + [d])):
            if nd != decls:
                out.append(("decl %s:%s" % (m.group(2), where), join(head, sig, nd, stmts)))
    # every copy of one variable merged into it at once (the source used one name: `this`, a parameter)
    srcs = {}
    for k, ln in enumerate(stmts):
        m = COPY.match(C(ln))
        if m and m.group(2) != m.group(4) and m.group(2) in types:
            srcs.setdefault(m.group(4), []).append(k)
    for src, ks in srcs.items():
        if len(ks) < 2 or not (hot(src) or any(keep(k) for k in ks)):
            continue
        cur = (decls, stmts)
        for _ in range(40):
            d0, s0 = cur
            hit = None
            for k, ln in enumerate(s0):
                m = COPY.match(C(ln))
                if m and m.group(4) == src and m.group(2) != src:
                    hit = (k, m.group(2))
                    break
            if not hit:
                break
            k, dst = hit
            rx = re.compile(r"\b%s\b" % re.escape(dst))
            cur = ([d for d in d0 if not (DECL.match(d) and DECL.match(d).group(2) == dst)],
                   [rx.sub(src, x) for j, x in enumerate(s0) if j != k])
        out.append(("mergeall %s" % src, join(head, sig, cur[0], cur[1])))
    # frame-local declaration order
    fr = [j for j, d in enumerate(decls) if DECL.match(d) and (DECL.match(d).group(2).startswith("v_") or
                                                               DECL.match(d).group(2) == "lframe")]
    fr += [j for j, d in enumerate(decls) if d.startswith("    struct {")]
    fr.sort()
    for a, b in zip(fr, fr[1:]):
        nd = list(decls)
        nd[a], nd[b] = nd[b], nd[a]
        out.append(("order %d<->%d" % (a, b), join(head, sig, nd, stmts)))
    return out


def func_size(va):
    """The function's size from the open list or lift2il64's index (.pdata can split one body into fragments)."""
    for p in (os.path.join(os.path.dirname(HERE), "work", "open_fns_1127b.json"),):
        try:
            for a, sz in json.load(open(p)):
                if int(a, 16) == va:
                    return sz
        except Exception:
            pass
    e = L.index(L.Image()).get(va)
    if e:
        return e["size"]
    raise SystemExit("size of 0x%x unknown" % va)


def balanced(ms, n, rnd):
    """n mutations with every kind given an equal share (a kind with fewer than its share gives the rest away)."""
    by = {}
    for m in ms:
        by.setdefault(m[0].split()[0], []).append(m)
    for v in by.values():
        rnd.shuffle(v)
    out = []
    while len(out) < n and any(by.values()):
        for k in list(by):
            if by[k] and len(out) < n:
                out.append(by[k].pop())
    return out


def score(r):
    if r.get("status") == "match":
        return 0
    if r.get("edits") is None:
        return None
    if r.get("mapcost") is not None:             # shape first; register choice and slots as a mapping
        return 3 * r["edits_noreg"] + r["mapcost"]
    return r["edits"] + 2 * r["edits_noreg"]


class Search:
    def __init__(self, va, work, flags=None):
        self.img = L.Image()
        self.va = va
        self.size = func_size(va)
        self.dir = os.path.join(work, "%x" % va)
        os.makedirs(self.dir, exist_ok=True)
        self.flags = flags
        self.cache = {}

    def log(self, row):
        row["t"] = time.strftime("%H:%M:%S")
        open(os.path.join(self.dir, "log.jsonl"), "a").write(json.dumps(row) + "\n")
        print(json.dumps(row), flush=True)

    def run(self, texts):
        """{index: result} for texts (cached by text)."""
        todo = [(n, t) for n, t in enumerate(texts) if t not in self.cache]
        jobs = [{"key": "m%05d" % n, "addr": self.va, "size": self.size, "cands": [t],
                 "flagsets": [self.flags]} for n, t in todo]
        if jobs:
            res = laptop64.run_batch(jobs, chunk=240)
            for n, t in todo:
                r = res.get("m%05d" % n) or {"status": "error"}
                r.pop("diff", None)
                self.cache[t] = r
        return {n: self.cache[t] for n, t in enumerate(texts)}

    def start(self):
        L.MARKS = True
        best = None
        for o, t in L.variants(self.img, self.va, self.size):
            for fl in (L.flag_sets(self.va) if self.flags is None else [self.flags]):
                save = self.flags
                self.flags = fl
                r = self.run([t])[0]
                s = score(r)
                if s is not None and (best is None or s < best[0]):
                    best = (s, t, fl, r)
                self.flags = save
        if best is None:
            raise SystemExit("no variant compiled")
        self.flags = best[2]
        return best

    def region(self, r):
        """(lo, hi): the original addresses of the first cluster of differing instructions (the first 24 of them,
        with a little before), or None."""
        bad = sorted(int(x, 16) for x in (r.get("bad") or []))
        if not bad:
            return None
        lo, hi = bad[0], bad[min(23, len(bad) - 1)]
        return self.va + max(0, lo - 0x20), self.va + hi + 0x10

    def resume(self):
        """The saved best of an earlier run, scored again under its flags."""
        rows = [json.loads(x) for x in open(os.path.join(self.dir, "log.jsonl"))]
        self.flags = rows[0]["flags"].split()
        text = open(os.path.join(self.dir, "best.cpp")).read()
        r = self.run([text])[0]
        return score(r), text, self.flags, r

    def climb(self, rounds, sample, seed=1, resume=False, beam=3):
        rnd = random.Random(seed)
        if resume and os.path.exists(os.path.join(self.dir, "best.cpp")):
            s, text, fl, r = self.resume()
        else:
            s, text, fl, r = self.start()
        self.log(dict(round=0, score=s, edits=r.get("edits"), shape=r.get("edits_noreg"), n=r.get("n_orig"),
                      flags=" ".join(fl)))
        open(os.path.join(self.dir, "best.cpp"), "w").write(text)
        best = (s, text, r)
        pool = [best]                      # the beam: the best few texts, a sideways step can survive in it
        tried = {text}
        for rd in range(1, rounds + 1):
            if best[0] == 0:
                break
            new = []
            per = max(16, sample // len(pool))
            for ps, pt, pr in pool:
                region = self.region(pr)
                ms = [m for m in mutations(pt, self.va, region) if m[1] not in tried]
                if len(ms) < per // 2 and region:
                    region = (region[0], region[1] + 4 * (region[1] - region[0] + 64))
                    ms = [m for m in mutations(pt, self.va, region) if m[1] not in tried]
                ms = balanced(ms, per, rnd)
                tried.update(t for _, t in ms)
                res = self.run([t for _, t in ms])
                good = []
                for n, (lab, t) in enumerate(ms):
                    sc = score(res[n])
                    if sc is not None:
                        new.append((sc, t, res[n], lab))
                        if sc < ps:
                            good.append((sc, lab))
                if len(good) > 1:          # the improving ones together
                    combo, applied = pt, []
                    for sc, lab in sorted(good):
                        nxt = dict(mutations(combo, self.va)).get(lab)
                        if nxt:
                            combo, applied = nxt, applied + [lab]
                    if combo not in tried:
                        tried.add(combo)
                        rr = self.run([combo])[0]
                        if score(rr) is not None:
                            new.append((score(rr), combo, rr, "combo %d" % len(applied)))
            new.sort(key=lambda x: (x[0], x[2].get("edits_noreg") or 0))
            cand = sorted([(p[0], p[1], p[2], "kept") for p in pool] + new, key=lambda x: x[0])
            seen, npool = set(), []
            for sc, t, rr, lab in cand:
                key = (sc, rr.get("edits"), rr.get("edits_noreg"), tuple(rr.get("bad") or [])[:40])
                if t in seen or key in seen:     # same compiled result: one copy in the beam is enough
                    continue
                seen.update((t, key))
                npool.append((sc, t, rr))
                if len(npool) == beam:
                    break
            pool = npool
            top = new[0] if new else None
            if pool[0][0] < best[0]:
                best = pool[0]
                open(os.path.join(self.dir, "best.cpp"), "w").write(best[1])
            self.log(dict(round=rd, score=best[0], edits=best[2].get("edits"), shape=best[2].get("edits_noreg"),
                          mapcost=best[2].get("mapcost"), pool=[p[0] for p in pool], tried=len(new), top=top[3] if top else None,
                          top_score=top[0] if top else None))
        return best[0], best[1]

def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("va")
    ap.add_argument("--rounds", type=int, default=30)
    ap.add_argument("--sample", type=int, default=240)
    ap.add_argument("--flags")
    ap.add_argument("--resume", action="store_true", help="start from WORK/<va>/best.cpp")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--beam", type=int, default=3)
    ap.add_argument("--work", default=os.path.join(os.path.dirname(HERE), "work", "lsearch"))
    a = ap.parse_args(argv)
    S = Search(int(a.va, 16), a.work, a.flags.split(",") if a.flags else None)
    s, _ = S.climb(a.rounds, a.sample, a.seed, a.resume, a.beam)
    print("final score", s)


if __name__ == "__main__":
    main(sys.argv[1:])
