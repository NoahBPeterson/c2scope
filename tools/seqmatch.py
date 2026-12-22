"""difflib.SequenceMatcher(None, a, b, autojunk=False), in Rust when tools/c2rs is built: the same blocks, opcodes and
ratio, 10 to 50 times faster on listings of thousands of instructions, where difflib's time grows with the square of the
length. The items need only be hashable, as for difflib. Not built, or C2SCOPE_PY=1: difflib itself. Anything beyond
get_opcodes / get_matching_blocks / ratio goes to difflib. Test: tests/test_seqmatch.py."""
import difflib

import x64metrics


class SequenceMatcher:
    def __init__(self, isjunk=None, a="", b="", autojunk=True):
        self.a, self.b = a, b
        self._real = None
        self._ops = None
        self._rs = x64metrics._RS if isjunk is None and not autojunk else None
        if self._rs is None:
            self._real = difflib.SequenceMatcher(isjunk, a, b, autojunk=autojunk)

    def get_opcodes(self):
        if self._rs is None:
            return self._real.get_opcodes()
        if self._ops is None:
            ids = {}
            x, y = ([str(ids.setdefault(k, len(ids))) for k in s] for s in (self.a, self.b))
            self._ops = self._rs.opcodes(x, y)
        return list(self._ops)

    def get_matching_blocks(self):
        if self._rs is None:
            return self._real.get_matching_blocks()
        return [difflib.Match(i1, j1, i2 - i1) for t, i1, i2, j1, _j2 in self.get_opcodes() if t == "equal"] + [
            difflib.Match(len(self.a), len(self.b), 0)]

    def ratio(self):
        if self._rs is None:
            return self._real.ratio()
        n = len(self.a) + len(self.b)
        return 2.0 * sum(m.size for m in self.get_matching_blocks()) / n if n else 1.0

    def __getattr__(self, name):                # find_longest_match, quick_ratio, set_seq1, ..: difflib's from here on
        if name.startswith("_"):
            raise AttributeError(name)
        if self._real is None:
            self._real = difflib.SequenceMatcher(None, self.a, self.b, autojunk=False)
        self._rs = None
        return getattr(self._real, name)
