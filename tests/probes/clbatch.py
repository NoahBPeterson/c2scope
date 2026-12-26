"""tools/clbatch.py: many sources in one cl process give what each source's own compile gives."""


def clbatch_probe():
    import tempfile, shutil, time
    from coff import parse_coff
    import ccache, clbatch, msvc, w8_score
    from c2build import name as c2build_name
    if msvc.remote_on():
        print("  skip clbatch: cl compiles go to the compile server here")
        return
    check("clbatch: flags that name an output or shared state are compiled alone",
          [clbatch.can_share(f.split()) for f in ("/O2 /TP /Z7", "/O2 /I dir /D X=1", "/O2 /Yustd.h", "/O2 /Zi", "/O2 /ZI",
                                                  "/O2 /Fdx.pdb", "/O2 /FAsc", "/O2 /GL", "/O2 other.cpp", "@x.rsp")],
          [True, True] + [False] * 8)
    t = "a.cpp\r\nb.cpp\r\nZ:\\d\\b.cpp(3) : error C2065: 'x' : undeclared identifier\r\n        see y\r\nc.cpp\r\n" \
        "Generating Code...\r\nz:\\d\\c.cpp(9) : warning C4700: uninitialized\r\nCompiling...\r\nd.cpp\r\n"
    check("clbatch: cl's output is split by file", clbatch.split_output(t, ["a.cpp", "b.cpp", "c.cpp", "d.cpp"]),
          {"a.cpp": "a.cpp\r\n", "b.cpp": "b.cpp\r\nZ:\\d\\b.cpp(3) : error C2065: 'x' : undeclared identifier\r\n        see y\r\n",
           "c.cpp": "c.cpp\r\nz:\\d\\c.cpp(9) : warning C4700: uninitialized\r\n", "d.cpp": "d.cpp\r\n"})
    d = tempfile.mkdtemp(prefix="clb_")
    old = os.environ.get("CCACHE")
    try:
        def src(n, text):
            p = os.path.join(d, n + ".cpp")
            with open(p, "w") as f:
                f.write(text)
            return p
        fn = lambda k: ("#include <string.h>\nextern int g%d; int h(int); static int s%d(int a) { return h(a) * %d; }\n"
                        "const char* n%d() { return \"text %d\"; }\n"
                        "int f%d(int a, int* p)\n{\n    int t%s;\n    for (int i = 0; i < a; i++) { p[i] += s%d(i) ^ g%d; }\n"
                        "    switch (a) { case 1: return 5; case 2: return h(1); case 3: return 9; case 4: return h(7); }\n"
                        "    char b[%d]; memset(b, 0, sizeof b); h((int)b);\n    return t + a / %d;\n}\n" % (
                            k, k, k + 3, k, k, k, " = a" if k % 5 else "", k, k, 8 + k, k + 2))
        good = [src("u%d" % k, fn(k)) for k in range(50)]
        r = subprocess.run([sys.executable, os.path.join(HERE, "tools", "clbatch.py"), "check"] + good +
                           ["--", "/O2", "/Gy", "/TP", "/Z7", "/EHsc"], capture_output=True, text=True, cwd=HERE)
        check("clbatch: 50 objects of one run are the single compiles' byte for byte (time stamp aside)",
              re.sub(r";.*", "", r.stdout.strip() + r.stderr[-300:]), "50 files, 50 objects, 0 differ")
        # (13.10's cl never ends on a missing #include under wine: there the file has another error)
        e2 = "#include \"nowhere.h\"\n" if not c2build_name().startswith("13.10") else "#error no\n"
        bad = [src("e1", "int f() { return x; }\n"), src("e2", e2 + "int f() { return 1; }\n"),
               src("e3", "int f( {\n" + "".join("int a%d = y%d;\n" % (k, k) for k in range(150)))]
        src_h = os.path.join(d, "p.h")
        with open(src_h, "w") as f:
            f.write("struct P { int a, b; };\n")
        pch, pobj = os.path.join(d, "p.pch"), os.path.join(d, "p.obj")
        msvc.run("cl", ["/nologo", "/c", "/O2", "/TP", "/Ycp.h", "/Fp" + pch, "/Fo" + pobj, src("p", '#include "p.h"\n')],
                 capture=True)
        us = [src("y%d" % k, '#include "p.h"\nint f(P* p) { return p->b + %d; }\n' % k) for k in range(2)]
        A, B = "/O2 /Gy /TP /Z7", "/Od /TP"
        tasks = [(p, A if k % 3 else B, "clb%d_%d" % (os.getpid(), k)) for k, p in enumerate(good[:24] + bad + good[24:30])] + \
                [(p, "/O2 /TP /Yup.h /Fp" + (msvc.winpath(pch)), "clby%d_%d" % (os.getpid(), k)) for k, p in enumerate(us)] + \
                [(good[0], "/O2 /TP /Zi /Fd" + msvc.winpath(os.path.join(d, "z.pdb")), "clbz%d" % os.getpid())]

        def seen(res):
            out = []
            for obj, log in res:
                if obj:
                    secs, syms, _ = parse_coff(obj, sizes=True)
                    secs = [(s["data"], s["relocs"]) for s in secs if not s["name"].startswith(".debug")]
                    out.append((secs, syms, log))
                    os.remove(obj)
                else:
                    out.append((None, None, log))
            return out
        os.environ["CCACHE"] = "0"
        one = seen([w8_score.compile_one(x) for x in tasks])
        os.environ["CCACHE"] = "refresh"
        many = seen(clbatch.compile_many(tasks))
        os.environ["CCACHE"] = "1"
        cached = [w8_score.lookup(x)[3] is not None for x in tasks]
        hits = seen(clbatch.compile_many(tasks))
        check("clbatch: objects and messages of a mixed list (two flag sets, three that fail, /Yu, /Zi) are the single ones",
              [k for k, (x, y) in enumerate(zip(one, many)) if x != y], [])
        check("clbatch: .. what fails, fails", [k for k, x in enumerate(many) if x[0] is None], [24, 25, 26])
        check("clbatch: .. every object is in the compile cache under its own key",
              (cached, [k for k, (x, y) in enumerate(zip(one, hits)) if x != y]), ([k not in (24, 25, 26) for k in range(len(tasks))], []))
        os.environ["CCACHE"] = "0"
        if not msvc.NATIVE:
            tmp = os.path.join(d, "slow.sh")
            with open(tmp, "w") as f:
                f.write("#!/bin/sh\nsleep 987 &\necho $! > %s\nwait\n" % os.path.join(d, "pid"))
            os.chmod(tmp, 0o755)
            try:
                msvc.run_tree([tmp], dict(os.environ), subprocess.DEVNULL, 1)
                ended = None
            except subprocess.TimeoutExpired:
                time.sleep(.2)
                ended = subprocess.run(["ps", "-o", "stat=", "-p", open(os.path.join(d, "pid")).read().strip()],
                                       capture_output=True, text=True).stdout.strip()[:1] in ("", "Z")
            check("clbatch: a compile over its time limit ends with everything below it", ended, True)
        check("clbatch: nothing starts after the deadline", clbatch.compile_many(tasks[:3], time.time() - 1), [None] * 3)
        texts = ["int FUN_%d(int a) { return a * %d; }" % (k, k) for k in range(40)]
        v = clbatch.Texts(os.path.join(d, "v"), A, lambda t: "clbt%d_%s" % (os.getpid(), t[8:10].strip("(")))
        got = []
        chunk_s, clbatch.CHUNK_S = clbatch.CHUNK_S, 1e6     # (a loaded machine makes smaller groups: not what is tested)
        for name, t in v.ahead((("n", t) for t in texts), None, {texts[3]}):
            if t != texts[3]:
                got.append(bool(v.has(t) and w8_score.parse_coff(v.build(t)[0])))
            if len(got) == 10:
                break
        clbatch.CHUNK_S = chunk_s
        left = [o for o, _l in v.got.values()]
        v.close()
        check("clbatch: Texts compiles 8, then 20 ahead, skips what the search has seen, and leaves no object behind",
              (got, v.compiled, v.runs, any(os.path.exists(o) for o in left)), ([True] * 10, 27, 2, False))
    finally:
        os.environ.pop("CCACHE", None) if old is None else os.environ.__setitem__("CCACHE", old)
        shutil.rmtree(d, ignore_errors=True)


clbatch_probe()
