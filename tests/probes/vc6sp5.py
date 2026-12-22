# cl 12.00.8966 (VC6 SP5) and 13.00.9044: what the port got wrong and the suite's other sources do not show
# (docs/c2/port-1200-8966.md section 7).
import re as _re


def vc6_tests():
    if BUILD not in ("12.00.8966", "13.00.9044"):
        return
    # the extended IL dump: condition codes, branch targets, callee names, cases, FCONST values (a pointer there), and
    # OPRET / OPENTRY / OPEXIT (0x16c was named OPINLINEARGS)
    src = os.path.join(HERE, "tests", "data", "c2force", "regarg.c")
    out = tool("il", src, "--func", "two_r", "--at", "@Lower@4")
    ops = [l.split()[2] for l in out.splitlines() if l.startswith(("  I ", "  P "))]
    check("vc6 il: conditions and branch targets, the callee's name, points-at sets, OPENTRY first and OPEXIT last",
          (bool(_re.search(r"OPBRANCH .*; cc=\w+ s0=L[0-9a-f]+$", out, _re.M)),
           bool(_re.search(r"OPCALL .* pas\d+:6000 <- .*; s0=@hf2@8$", out, _re.M)), ops[:1], ops[-1:]),
          (True, True, ["OPENTRY"], ["OPEXIT"]))
    out = tool("il", os.path.join(HERE, "tests", "data", "vc6", "slots8.c"), "--func", "mixed", "--at", "@Lower@4")
    check("vc6 il: a function that returns a value ends with OPRET", "OPRET" in out, True)
    if BUILD != "12.00.8966":
        return
    sl = os.path.join(HERE, "tests", "data", "vc6", "slots8.c")
    exact = "model: reproduces the trace exactly"
    check("vc6 slots: an EBP frame's temporaries (their offsets are in the SYM) and a stack aligned to 8 (a double's slot "
          "aligned to 8): the model reproduces the trace",
          [exact in tool("slots", sl, "--func", f, "--", *fl) for f, fl in
           (("mixed", ["/O2"]), ("mixed", ["/O2", "/Oy-"]), ("dbl8", ["/O2"]), ("dbl8", ["/O2", "/Oy-"]))], [True] * 4)
    # a frame pointer is never given away, whatever the web
    out = script("c2force.py", os.path.join(HERE, "tests", "data", "c2force", "force.c"), "--func", "across", "--force",
                 "reg:x=ebp", "--", "/Oy-")
    check("vc6 c2force: ebp refused reserved in an EBP frame (OrderGlobregs' own flag)",
          bool(_re.search(r"^  reg x +ebp +REFUSED .*reserved", out, _re.M)), True)


vc6_tests()
