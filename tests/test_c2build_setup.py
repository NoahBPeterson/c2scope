"""c2build.py setup: everything missing is listed at once, and files missing from an existing toolchain are added, never
replaced. Folders of empty stand-in files; no compiler is run."""
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
import c2build


def put(root, *files):
    for f in files:
        name, _, text = f.partition("=")
        p = os.path.join(root, *name.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as h:
            h.write(text)


def read(*p):
    with open(os.path.join(*p)) as h:
        return h.read()


def main():
    bad = 0

    def check(name, ok):
        nonlocal bad
        bad += not ok
        print("%s %s" % ("ok  " if ok else "FAIL", name))

    with tempfile.TemporaryDirectory() as t:
        d = lambda *p: os.path.join(t, *p)
        put(t, "a/bin/cl.exe", "a/bin/c2.dll", "sdk/Include/specstrings.h=#include <sal.h>\n", "sdk/Lib/x.lib", "sal/sal.h=new",
            "full/include/stdio.h", "full/lib/libc.lib", "link/LINK.EXE=new", "link/mspdb71.dll=new", "link/other.exe")
        stop, notes = c2build.setup_missing(d("a", "bin"), d("a", "include"), d("a", "lib"), None, d("sdk"), d("none"))
        check("only bin/: the headers stop it", len(stop) == 1 and "--include" in stop[0])
        check("only bin/: link.exe, libraries and sal.h are notes",
              [any(o in n for n in notes) for o in ("--link", "--lib", "--sal", "--sdk")] == [True, True, True, False])
        stop, notes = c2build.setup_missing(d("a", "bin"), d("a", "include"), d("a", "lib"), None, d("sdk"), d("none"), True)
        check("the same when the build compiles c2trace.dll itself: all four stop it", len(stop) == 4 and not notes)
        check("everything given: nothing missing", c2build.setup_missing(
            d("a", "bin"), d("full", "include"), d("full", "lib"), d("link"), d("sdk"), d("sal")) == ([], []))
        stop, notes = c2build.setup_missing(d("x"), d("x"), d("x"), None, d("x"), d("x"))
        check("nothing there: all of it in one go", len(stop) == 2 and len(notes) == 4)
        put(t, "tc/VC/Bin/mspdb71.dll=old", "tc/VC/INCLUDE/stdio.h", "tr/VC/Bin/cl.exe")
        for p in ("tc/VC/LIB", "tc/SDK/Include", "tc/SDK/Lib"):
            os.makedirs(d(*p.split("/")))
        for _ in range(2):                     # the second time there is nothing left to add
            c2build.add_missing(d("tc"), d("tr"), d("full", "lib"), d("link"), d("sdk"), d("sal"))
        check("link.exe added to both toolchains", read(t, "tc/VC/Bin/LINK.EXE") == read(t, "tr/VC/Bin/LINK.EXE") == "new")
        check("a file that is there is kept", read(t, "tc/VC/Bin/mspdb71.dll") == "old")
        check("other programs are not copied", not os.path.exists(d("tc", "VC", "Bin", "other.exe")))
        check("sal.h, the libraries and the SDK added", read(t, "tc/VC/INCLUDE/sal.h") == "new" and all(
            os.path.isfile(d("tc", *p.split("/"))) for p in ("VC/LIB/libc.lib", "SDK/Include/specstrings.h", "SDK/Lib/x.lib")))
        check("the SDK itself is untouched", os.path.isfile(d("sdk", "Lib", "x.lib")))
    print("c2build setup: %s" % ("all checks ok" if not bad else "%d FAILED" % bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
