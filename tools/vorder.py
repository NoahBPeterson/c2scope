#!/usr/bin/env python3
"""vorder.py: which of a function's versions to compile next, and when to stop.

usage: vorder.py learn OUT.json RUN...      count which rewrites matched, from runs with L2C_MATRIX=1 (RUN/matrix/*.json.gz) or
                                            files of JSON lines {"v": [[name, .., matched], ..]} with every version of a function

The lifter writes some 400 versions of a function: a reading of its control flow with one or more rewrites on top, named
`src-swapped+vsize+fold`. They compile to about 40 different codes, and 7 of 10 functions match with none. What a version is
worth trying is judged by the parts of its name (the rewrites):

  - how often a version with that rewrite matched on other functions (vorder.json, made by `learn`);
  - what it did on this function so far: a rewrite whose versions gave no code that was not there already is left for last,
    one whose versions came closer to the original than the others goes first.

Order.items() yields the versions in that order and takes the results so far into account every time it is asked for more
(clbatch.Texts.ahead asks in groups); tell() hands it a result. It ends when nothing left is worth STOP;
the rest down to LAST comes after the rewrites of the closest versions (lbench._second). L2C_ORDER=0 turns it off
(the lifter's own order, all of them); L2C_ORDER_STOP=0 keeps the order and tries all.
"""
import collections, glob, gzip, json, os, re, sys

STOP = 0.03
LAST = 0.002                                # .. and where the search goes back to the rest, once its other means are used up
STEPS = (8, 12, 16, 24, 32)                 # versions between two looks at the results
_TABLE = [None]


def on():
    return os.environ.get("L2C_ORDER", "1") == "1"


def tags(name):
    return [x for x in re.split(r"[+>]", name) if x] or ["plain"]


def table():
    """({name or part of a name: functions it matched}, {..: functions it was tried on})"""
    if _TABLE[0] is None:
        try:
            with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "vorder.json")) as f:
                t = json.load(f)
        except (OSError, ValueError):
            t = {}
        _TABLE[0] = (collections.Counter({k: v[0] for k, v in t.items()}), collections.Counter({k: v[1] for k, v in t.items()}))
    return _TABLE[0]


class Order:
    def __init__(self, items, name=lambda x: x[0], stop=None, steps=STEPS):
        """items: the versions; name(item): its name."""
        self.items_, self.stop, self.steps = list(items), stop, steps
        if stop is None:
            self.stop = float(os.environ.get("L2C_ORDER_STOP", STOP))
        win, had = table()
        self.tags = [tags(name(x)) for x in self.items_]
        self.names = [name(x) for x in self.items_]
        self.prior = [(3.0 * win[n] / (had[n] + 3) + sum((win[k] + .02) / (had[k] + 2) for k in t) / len(t)) ** .7
                      for n, t in zip(self.names, self.tags)]
        self.tried, self.new = collections.Counter(), collections.Counter()
        self.codes, self.close, self.best, self.out = set(), {}, None, set()

    def tell(self, name, code, cost):
        """The version `name` gave this code (anything hashable; None: it did not compile), so far off (None: unknown)."""
        fresh = code is not None and code not in self.codes
        self.codes.add(code)
        for k in set(tags(name)):
            self.tried[k] += 1
            self.new[k] += fresh
            if cost is not None:
                self.close[k] = min(self.close.get(k, cost), cost)
        if cost is not None:
            self.best = cost if self.best is None else min(self.best, cost)

    def worth(self, i):
        t, q = self.tags[i], 1.0
        for k in t[1:]:
            if self.tried[k]:
                q = min(q, (self.new[k] + .3) / (self.tried[k] + .3))
        if self.tried[t[0]]:
            q *= ((self.new[t[0]] + 1.0) / (self.tried[t[0]] + 1)) ** .5
        if self.best is not None:
            near = [self.close[k] for k in t if k in self.close]
            if near:
                q *= (self.best + 4.0) / (min(near) + 4)
        return self.prior[i] * q

    def items(self, stop=None):
        """The versions not handed out yet, best first, until none is worth `stop` (default: the order's own)."""
        stop, step, first = self.stop if stop is None else stop, 0, not self.out
        while True:
            left = [i for i in range(len(self.items_)) if i not in self.out]
            if not left:
                return
            rank = sorted((-self.worth(i), i) for i in left)
            n = self.steps[min(step, len(self.steps) - 1)]
            step += 1
            take = [i for w, i in rank[:n] if -w >= stop or first]
            first = False
            if not take:
                return
            for i in take:
                self.out.add(i)
                yield self.items_[i]


def learn(runs):
    win, had = collections.Counter(), collections.Counter()
    n = 0

    def add(vs):
        """vs: [(name, matched)] of one function"""
        won = {k for name, ok in vs if ok for k in tags(name) + [name]}
        for k in {k for name, _ok in vs for k in tags(name) + [name]}:
            had[k] += 1
            win[k] += k in won
    for r in runs:
        if os.path.isdir(r):
            for f in glob.glob(os.path.join(r, "matrix", "*.json.gz")):
                with gzip.open(f, "rt") as g:
                    vs = json.load(g)
                add([(v[0], (vs[v[2]] if v[1] == "=" else v)[1] == "MATCH") for v in vs if v[1] != "LATE"])
                n += 1
        else:
            for l in open(r):
                add([(v[0], bool(v[-1])) for v in json.loads(l)["v"]])
                n += 1
    return {k: [win[k], had[k]] for k in sorted(had) if win[k] > 1 or had[k] >= 3 and tags(k) == [k]}, n


def main(argv):
    if len(argv) < 3 or argv[0] != "learn":
        sys.exit(__doc__)
    t, n = learn(argv[2:])
    with open(argv[1], "w") as f:
        f.write("{\n" + ",\n".join("%s: %s" % (json.dumps(k), json.dumps(v)) for k, v in t.items()) + "\n}\n")
    print("%d functions, %d names, %d of them matched something" % (n, len(t), sum(1 for v in t.values() if v[0])))


if __name__ == "__main__":
    main(sys.argv[1:])
