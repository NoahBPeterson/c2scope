"""The `{{a<|>b}}` spots of a template (tsweep.py, sweep.py).

A spot ends at its first `}}`. When more `}` follow directly, some may belong to the last alternative (`{{x<|>{ y; }}}`)
and some to the code around the spot (`{ {{x;<|>y;}}}`): the last alternative takes as many as give it the brace balance
of the first one, and all of them when no number does.
"""
import re

SPOT = re.compile(r"\{\{(.*?)\}\}(\}*)", re.S)


class Spot:
    def __init__(self, m):
        self._start, self._text, run = m.start(), m.group(1), len(m.group(2))
        take = run
        if "<|>" in self._text and run:
            alts = self._text.split("<|>")
            bal = lambda s: s.count("{") - s.count("}")
            k = bal(alts[-1]) - bal(alts[0])
            take = k if 0 <= k <= run else run
        self._text += "}" * take
        self._end = m.end() - run + take

    def start(self):
        return self._start

    def end(self):
        return self._end

    def group(self, k=0):
        return self._text if k else "{{" + self._text + "}}"


def finditer(text):
    p = 0
    while True:
        m = SPOT.search(text, p)
        if not m:
            return
        s = Spot(m)
        yield s
        p = s.end()


def sub(fn, text):
    out, p = [], 0
    for s in finditer(text):
        out += [text[p:s.start()], fn(s)]
        p = s.end()
    return "".join(out) + text[p:]
