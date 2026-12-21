"""Compare two saved outputs of tests/run_tests.py check by check: usage: suite_compare.py OLD.txt NEW.txt
Prints every check whose name or verdict is in only one of them; exit 1 if there is any."""
import collections, re, sys


def verdicts(path):
    """Counter of (check name, verdict). A name may be printed twice (two flag sets): the count is compared too."""
    return collections.Counter(m.groups() for m in re.finditer(
        r"^  (\S.*?) +(ok$|FAIL  \(|skipped \()", open(path, errors="replace").read(), re.M))


a, b = verdicts(sys.argv[1]), verdicts(sys.argv[2])
for tag, d in (("only old", a - b), ("only new", b - a)):
    for (name, v), n in sorted(d.items()):
        print("%s x%d  %-7s %s" % (tag, n, v.split()[0], name[:200]))
print("%d and %d lines, %s" % (sum(a.values()), sum(b.values()), "the same" if a == b else "different"))
sys.exit(a != b)
