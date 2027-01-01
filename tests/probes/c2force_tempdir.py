# c2force without --keep leaves no directory in the temporary folder when the command ends: one run, the prio guard's
# and --rounds' runs of runs (x86), and a run that stops on an error; with --keep the directory stays.
import os, shutil, subprocess, sys, tempfile


def c2force_tempdir_tests():
    what = "c2force: no directory left in the temporary folder without --keep, the --keep one stays"
    if ARCH not in (None, "x86"):
        skip(what, "x86 builds")
        return
    d = tempfile.mkdtemp(prefix="c2ftemp_")
    try:
        t = os.path.join(d, "t")
        os.mkdir(t)
        env = dict(os.environ, TEMP=t, TMP=t, TMPDIR=t)

        def run(*args):
            r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "c2force.py"),
                                os.path.join(HERE, "tests", "data", "c2force", "sched.c")] + list(args) + ["--", "/O2"],
                               capture_output=True, text=True, cwd=HERE, env=env)
            return r.returncode, sorted(x for x in os.listdir(t) if os.path.isdir(os.path.join(t, x))), \
                "# kept " in r.stdout

        k = os.path.join(d, "k")
        got = [run("--func", "args", "--force", "reg:zork=esi", "--keep", k)[1:] + (os.path.isdir(os.path.join(k, "forced")),),
               run("--func", "args", "--force", "reg:zork=esi")[1:], run("--func", "nosuch", "--force", "reg:zork=esi")[1:]]
        want = [([], True, True), ([], False), ([], False)]
        if not ARCH:                                # (cl 17.00 x86 has c2force17's options: no --derive, its own report)
            asm = [os.path.join(k, "base", "sched.asm"), "--asm-func", "args"]
            got += [run("--func", "args", "--asm-vs", *asm)[1:], run("--func", "args", "--asm-vs", *asm, "--rounds", "2")[1:]]
            want += [([], False)] * 2
        else:
            got[0] = (got[0][0], True, got[0][2])
        check(what, got, want)
    finally:
        shutil.rmtree(d, ignore_errors=True)


c2force_tempdir_tests()
