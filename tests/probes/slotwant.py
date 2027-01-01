# slotwant.py (docs/c2/slotwant.md): the frame-colouring inverse. Run by run_tests.py's probe_modules() in its namespace
# (check, orig_from_listing, HERE, VERBOSE). Offline: the source model and the levers' text on fixtures; compiled:
# our own compile of a variant is "the original" and the tool must name the edit that undoes the perturbation.
import os, re, shutil, subprocess, sys, tempfile


def slotwant_offline_tests():
    """The source model, the levers' text on tests/data/slotwant, element naming, the derived wants and the packer
    model: the unit tests of crates/slots."""
    if not shutil.which("cargo"):
        skip("slots: the crate's unit tests", "cargo not on PATH")
        return
    r = subprocess.run(["cargo", "test", "--release", "--manifest-path", os.path.join(HERE, "tools", "c2rs", "Cargo.toml"),
                        "-p", "slots"], capture_output=True, text=True, cwd=HERE)
    m = re.search(r"^test result: (\w+)\. (\d+) passed; (\d+) failed", r.stdout, re.M)
    if VERBOSE or not m or r.returncode:
        print(r.stdout[-3000:], r.stderr[-3000:])
    check("slots: the crate's unit tests (source model and levers, listing names, derived wants, packer rules)",
          (r.returncode, m.group(1), int(m.group(2)) >= 10, m.group(3)) if m else None, (0, "ok", True, "0"))


slotwant_offline_tests()


def slotwant_compile_tests():
    """Perturbation round trips (13.10 and 14.00 alike): the original is our compile of X_orig, ours the perturbed
    source; the top verified lever must give the original's packing (verdict WANT)."""
    D = os.path.join(HERE, "tests", "data", "slotwant")
    d = tempfile.mkdtemp()
    sw = [sys.executable, os.path.join(HERE, "tools", "slotwant.py")]
    for ours, orig, func, lever in (("scope.cpp", "scope_orig.cpp", "f", "narrow:a@L7"),
                                    ("size.cpp", "size64.cpp", "f", "size:h@L12=64")):
        kd = os.path.join(d, orig)
        # the original's listing: a plain traced compile of the variant (slotwant's base compile keeps it)
        subprocess.run(sw + [os.path.join(D, orig), "--func", func, "--diag", "--keep", kd,
                             "--", "/O2"], capture_output=True, text=True, cwd=HERE)
        asm = os.path.join(kd, "base", os.path.splitext(orig)[0] + ".asm")
        if not os.path.exists(asm):
            check("slotwant %s: the original's compile" % ours, False, True)
            continue
        o = orig_from_listing(asm, func, os.path.join(d, orig + ".s"))
        r = subprocess.run(sw + [os.path.join(D, ours), "--func", func, "--asm-vs", o, "--keep", os.path.join(d, ours),
                                 "--jobs", "4", "--", "/O2"], capture_output=True, text=True, cwd=HERE)
        pr = re.findall(r"^slotwant: \[[\d.]+ s\] (base compile|original|wants|model search|levers)", r.stderr, re.M)
        check("slotwant %s: a progress line on stderr per phase (base compile, original, wants, model search, levers), "
              "none on stdout" % ours, (sorted(set(pr)), "slotwant: [" in r.stdout),
              (["base compile", "levers", "model search", "original", "wants"], False))
        r = r.stdout
        if VERBOSE:
            print(r[-4000:])
        top = re.findall(r"^  \[\d+\] (\S+)\s+(WANT|better|no|worse)", r, re.M)
        check("slotwant %s: the original's frame wanted; top verified lever %s, every want met" % (ours, lever),
              (top[0] if top else None), (lever, "WANT"))
        nrow = len(re.findall(r"^  \[\d+\] \S+\s+(?:WANT|better|no|worse)", r, re.M))
        check("slotwant %s: the levers section says its lines are predictions the table below compiles; each "
              "verified row says what the compile did to the frame" % ours,
              ("candidates: the model's predictions" in r and "None is compiled at this point" in r,
               nrow > 0 and len(re.findall(r"\[compiled: (?:the frame is unchanged, \d+|frame \d+ -> \d+)\]", r)) == nrow),
              (True, True))


slotwant_compile_tests()


def slotwant_init_tests():
    """init.cpp / init_orig.cpp (/O2 /EHsc, a class with a destructor): `V v; .. v = mk(V(..));` against
    `V v = mk(V(..));`. The original keeps the two calls' argument temporaries apart; the lever init: gives that."""
    D = os.path.join(HERE, "tests", "data", "slotwant")
    d = tempfile.mkdtemp()
    sw = [sys.executable, os.path.join(HERE, "tools", "slotwant.py")]
    kd = os.path.join(d, "o")
    subprocess.run(sw + [os.path.join(D, "init_orig.cpp"), "--func", "f", "--diag", "--keep", kd, "--", "/O2", "/EHsc"],
                   capture_output=True, text=True, cwd=HERE)
    asm = os.path.join(kd, "base", "init_orig.asm")
    if not os.path.exists(asm):
        check("slotwant init.cpp: the original's compile", False, True)
        return
    o = orig_from_listing(asm, "?f@@YAXH@Z", os.path.join(d, "orig.s"))
    r = subprocess.run(sw + [os.path.join(D, "init.cpp"), "--func", "f", "--orig", o, "--keep", os.path.join(d, "k"),
                             "--jobs", "2", "--", "/O2", "/EHsc"], capture_output=True, text=True, cwd=HERE).stdout
    if VERBOSE:
        print(r[-3000:])
    top = re.findall(r"^  \[\d+\] (\S+)\s+(WANT|better|no|worse)", r, re.M)
    check("slotwant init.cpp: the want `apart:` of two argument temporaries is derived; the lever init:v (declaration "
          "and assignment as one statement) is compiled and gives the original's packing",
          (bool(re.search(r"from apart:\$T\d+,\$T\d+", r)), top[0] if top else None,
           "-> V v = mk(V(src(n + 2), u.y, u.z, 3));" in r), (True, ("init:v@L10", "WANT"), True))


slotwant_init_tests()
