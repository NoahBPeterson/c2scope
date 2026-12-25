"""Probe checks of tools/regback.py; run by tests/run_tests.py in its namespace."""


def regback_tests():
    """tools/regback.py (docs/c2/regback.md): the inverse of ChoosePhysReg against every small state, the forward step on
    traced states, and one function whose draft keeps a variable the original did not have."""
    import itertools, regback as B
    A = os.path.join(HERE, "tests", "data", "regback.cpp")
    bad = 0
    for n in (1, 2, 3):
        for av in itertools.combinations(B.ORDER, n):
            for ws in itertools.product((-1, 0, 1), repeat=n):
                w = dict(zip(av, ws)); got = B.choose(set(av), w)
                for r in av:
                    bad += (got == r) != all(s >= 0 for _, s in B.condition(set(av), w, r))
    check("regback: chosen if and only if the condition holds (every set of 1-3 registers, weights -1..1)", bad, 0)
    if os.environ.get("C2_BUILD", "").startswith("17"):
        return skip("regback: a draft with a variable too many", "cl 17.00 has NColor, not Color and ChoosePhysReg")
    d = tempfile.mkdtemp()
    tool("regs", A, "--func", "f", "--keep", d, "--", "/O2", "/DAGAIN")
    orig = orig_from_listing(os.path.join(d, "regback.asm"), "?f@@YAHPAUObj@@0@Z", os.path.join(d, "f.s"))
    out = script("regback.py", A, "--func", "f", "--asm-vs", orig, "--keep", os.path.join(d, "k"), "--", "/O2")
    webs = B.webs_of(json.load(open(os.path.join(d, "k", "regs.json"))))
    check("regback: choose gives c2's register for every value of the draft",
          (len(webs) > 0, [w.name for w in webs if B.choose(w.avail, w.weights()) != w.ours]), (True, []))
    check("regback: the variable the original did not have is named",
          re.findall(r"^  (\w+): .*FITS: read the memory again", out, re.M), ["a"])


regback_tests()
