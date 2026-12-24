#!/usr/bin/env python3
"""Do two bodies of statements run the same way? degoto's rewrites change the control flow's spelling and nothing else, so
a body with gotos and the one written for it must pass the same statements in the same order whatever the conditions say.

    differ(before, after, tries=40)    None, or (seed, the first statements that differ)

Both are run with made-up truth: a comparison's value is drawn from the seed, its text (a != b is the opposite of a == b) and
the statements passed so far, so the same test in the same place says the same on both sides. A statement is its text. What a
rewrite may add is understood: assignments inside a condition (`(t = f(), t != 0)`), && || !, and int flags of its own (set to
a constant, tested later).

    uv run tools/flowsame.py CORPUS [--va VA,..] [--limit N]    every rewrite degoto makes while il2c_lift writes these
                                                                functions, checked; one line per rewrite that differs
"""
import argparse
import re
import sys
import zlib

import degoto as D

STEPS, TRACE = 4000, 150
_CMP = re.compile(r"==|!=|<=|>=|<|>")
_OPP = {"!=": "==", ">=": "<", "<=": ">"}
_ASSIGN = re.compile(r"^\*?[\w\[\]]+ = ")


class Long(Exception):
    pass


class Go(Exception):
    def __init__(s, lab):
        s.lab = lab


class Run:
    def __init__(s, body, seed, flags, values):
        s.values = values
        s.seed, s.flags, s.trace, s.h, s.n = seed, {}, [], 0, 0
        s.own = flags
        s.body = body

    def tick(s):
        s.n += 1
        if s.n > STEPS or len(s.trace) > TRACE:
            raise Long()

    def did(s, text):
        text = re.sub(r"\s+", " ", text.strip().rstrip(";").strip())
        m = re.match(r"^(\w+) = (-?\d+)$", text)
        if m and m.group(1) in s.own:
            s.flags[m.group(1)] = int(m.group(2))
            return
        if not text or D._DECLLINE.match(text + ";"):
            return
        s.trace.append(text)
        s.h = zlib.crc32(text.encode(), s.h)

    def draw(s, text):
        return zlib.crc32(("%d %d %s" % (s.seed, s.h, text)).encode()) >> 7

    def cond(s, c):
        """the truth of a condition; the assignments in it are statements"""
        s.tick()
        c = D._strip(c)
        ops = D._top_ops(c)
        for op in (",", "||", "&&"):
            at = [i for i, o in ops if o == op]
            if at:
                parts = [c[a:b] for a, b in zip([0] + [i + len(op) for i in at], at + [len(c)])]
                if op == ",":
                    for p in parts[:-1]:
                        s.did(D._strip(p))
                    return s.cond(parts[-1])
                for p in parts:
                    if s.cond(p) == (op == "||"):
                        return op == "||"
                return op == "&&"
        if c.startswith("!"):
            return not s.cond(c[1:])
        if re.match(r"^-?\d+$", c):
            return int(c) != 0
        if c in s.flags:
            return s.flags[c] != 0
        if _ASSIGN.match(c) and not any(o in _OPP or o in ("==", "<", ">") for _i, o in ops):
            s.did(c)
            return bool(s.draw(c.split(" = ")[0]) & 1)
        cmps = [(i, o) for i, o in ops if o in _OPP or o in ("==", "<", ">")]
        if len(cmps) == 1:
            i, o = cmps[0]
            a, b = D._strip(c[:i]), D._strip(c[i + len(o):])
            if a in s.flags and re.match(r"^-?\d+$", b):
                return {"==": s.flags[a] == int(b), "!=": s.flags[a] != int(b)}.get(o, False)
            v = bool(s.draw("%s %s %s" % (a, _OPP.get(o, o), b)) & 1)
            return not v if o in _OPP else v
        return bool(s.draw(c) & 1)

    def go(s):
        """-> the trace, with how it ended"""
        try:
            lab = None
            while True:
                try:
                    r = s.block(s.body, lab)
                    if lab is not None and r == "lost":
                        return s.trace + ["no label " + lab]
                    break
                except Go as g:
                    lab = g.lab
            return s.trace + ([] if isinstance(r, str) and r.startswith("return") else ["return;"])
        except Long:
            return s.trace + [None]

    @staticmethod
    def holds(n, lab):
        """does the place `lab` (a label's name, or `case 3:` of the switch around n) stand in n"""
        if lab.startswith(("case ", "default")):
            return n.kind == "case" and n.text == lab or n.kind != "switch" and any(
                Run.holds(x, lab) for b in [n.then, n.els, n.body] + [b for _h, b in n.parts or ()] for x in b or ())
        return any(x.kind == "label" and x.lab == lab for _l, _i, x, _p in D.walk_nodes([n]))

    def block(s, lst, lab=None):
        """lab: enter at that place (which stands somewhere in lst)"""
        k = 0
        if lab is not None:
            k = next((k for k, n in enumerate(lst) if s.holds(n, lab)), None)
            if k is None:
                return "lost"
        for n in lst[k:]:
            r = s.one(n, lab)
            lab = None
            if r is not None:
                return r
        return None

    def loop(s, n, lab):
        first = lab is not None or n.kind == "do"
        while True:
            s.tick()
            if not first and n.kind == "while" and not s.cond(n.cond):
                return None
            if not first and n.kind == "for":
                c = n.text.split(";")
                if len(c) == 3 and c[1].strip() and not s.cond(c[1]):
                    return None
            r = s.block(n.body, lab)
            lab, first = None, False
            if r == "break":
                return None
            if r not in (None, "continue"):
                return r
            if n.kind == "do":
                if not s.cond(n.cond):
                    return None
                first = True

    def one(s, n, lab):
        s.tick()
        k = n.kind
        if k == "label" or k == "case":
            return None
        if k == "stmt":
            s.did(n.text)
        elif k == "ret":
            t = re.sub(r"\s+", " ", n.text)
            s.trace.append(t)
            return "return " + t
        elif k in ("break", "continue"):
            return k
        elif k == "goto":
            raise Go(n.lab)
        elif k == "if":
            if lab is not None:
                in_then = any(s.holds(x, lab) for x in n.then)
                return s.block(n.then if in_then else n.els, lab)
            return s.block(n.then if s.cond(n.cond) else n.els or [])
        elif k in ("do", "while", "for"):
            if k == "for" and lab is None and n.text.split(";")[0].strip():
                s.did(n.text.split(";")[0])
            return s.loop(n, lab)
        elif k in ("switch", "swgoto"):
            if lab is not None:
                r = s.block(n.body, lab)
            else:
                vs = s.values.get(D._strip(n.cond), ())            # (the values either side names; none of them: any other)
                d = {v: s.draw("switch %s %s" % (D._strip(n.cond), v)) % (len(vs) + 1) == 0 for v in sorted(vs, key=int)}
                v = next((v for v, on in d.items() if on), None)
                if k == "swgoto":
                    raise Go(next((L for c, L in n.cases if v in c), n.dflt))
                cs = [x.text for _l, _i, x, p in D.walk_nodes(n.body) if x.kind == "case" and not any(q[0].kind == "switch" for q in p)]
                case = next((c for c in cs if v is not None and _VALUE.match(c) and _VALUE.match(c).group(1) == v), "default:")
                r = s.block(n.body, case) if case in cs else None
            return None if r == "break" else r
        elif k == "blk":
            for _h, b in n.parts:
                if lab is None or any(s.holds(x, lab) for x in b):
                    return s.block(b, lab)
        return None


_VALUE = re.compile(r"case \(?(?:\(int\))?(-?\d+)\)?:")
_FLAG = re.compile(r"^\s*int (\w+);$")


def differ(before, after, tries=40):
    a, b = (D.parse([re.sub(r"^(\s*(?:case [^;]*|default):);$", r"\1", l) for l in x]) for x in (before, after))
    decl = {m.group(1) for l in after for m in [_FLAG.match(l)] if m} - {m.group(1) for l in before for m in [_FLAG.match(l)] if m}
    values = {}
    for _l, _i, n, _p in list(D.walk_nodes(a)) + list(D.walk_nodes(b)):
        if n.kind == "swgoto":
            values.setdefault(D._strip(n.cond), set()).update(v for c in n.cases for v in c[0])
        elif n.kind == "case" and _VALUE.match(n.text):
            sw = [q[0] for q in _p if q[0].kind == "switch"][-1:]
            for w in sw:
                values.setdefault(D._strip(w.cond), set()).add(_VALUE.match(n.text).group(1))
    for seed in range(tries):
        x, y = Run(a, seed, decl, values).go(), Run(b, seed, decl, values).go()
        long = x[-1] is None or y[-1] is None
        x, y = [z for z in x if z is not None], [z for z in y if z is not None]
        n = min(len(x), len(y))
        if x[:n] != y[:n] or not long and len(x) != len(y):
            k = next((k for k in range(n) if x[k] != y[k]), n)
            return seed, k, x[max(0, k - 1):k + 2], y[max(0, k - 1):k + 2]
    return None


def main():
    import json
    import multiprocessing
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("corpus")
    ap.add_argument("--va")
    ap.add_argument("--limit", type=int)
    ap.add_argument("--jobs", type=int, default=2)
    args = ap.parse_args()
    want = {v.strip() for v in args.va.split(",")} if args.va else None
    with open(args.corpus) as f:
        head = json.loads(f.readline())
        rows = [json.loads(l) for l in f if want is None or json.loads(l[:l.index(",")] + "}").get("va") in want]
    rows = [r for r in rows if want is None or r["va"] in want][:args.limit]
    n = bad = 0
    with multiprocessing.Pool(args.jobs, _start, (head,)) as pool:
        for va, seen, wrong in pool.imap_unordered(_one, rows):
            n += seen
            bad += len(wrong)
            for name, w in wrong[:1]:
                print("%s %-28s seed %d, statement %d\n    %s\n    %s" % (va, name, w[0], w[1], str(w[2])[:220], str(w[3])[:220]), flush=True)
    print("%d rewrites of %d functions, %d differ" % (n, len(rows), bad))
    return bool(bad)


def _start(head):
    import os
    os.environ.setdefault("C2_BUILD", head["c2"])
    global HEAD, IMG
    from w8_emit import Image
    HEAD, IMG = head, Image(head["image"])


def _one(r):
    import corpus
    import il2c_lift
    seen, wrong, was = [0], {}, D.run_strategy

    def spy(body, void, rules, opts, limit=400):
        out = was(body, void, rules, opts, limit)
        seen[0] += 1
        w = differ(body, out)
        if w:
            wrong.setdefault(" ".join(sorted(k for k, v in opts.items() if v is True)) + " " + rules[-1], w)
        return out
    D.run_strategy = spy
    try:
        il2c_lift.runnable(IMG, int(r["va"], 16), r["size"], corpus.unpack(r["mask"]), r.get("flags") or HEAD.get("flags"), form="source")
    except Exception:
        pass
    finally:
        D.run_strategy = was
    return r["va"], seen[0], list(wrong.items())


if __name__ == "__main__":
    sys.exit(main())
