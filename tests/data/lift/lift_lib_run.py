"""lift_lib_run.py FLAGS [CLASS]: lift_lib.cpp compiled and linked, its members lifted from the image's bytes alone and the
first C++ of each compiled: {"Class::member": "MATCH" or the numbers of instructions that differ} as JSON (tests/probes/lift_lib.py)."""
import json, os, re, sys, tempfile
sys.path.insert(0, "tools")
import corpus, il2c_lift, msvc, w8_diff, w8_emit

flags, only = sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else ""
keep = os.environ.get("KEEP")


def main(d):
    objs = []
    for name, more in (("near", []), ("far", ["/DFAR"])):
        objs.append(os.path.join(d, name + ".obj"))
        rc, txt = msvc.run("cl", ["/nologo", "/c"] + flags.split() + more + ["/Fo" + objs[-1], os.path.abspath("tests/data/lift/lift_lib.cpp")], capture=True)
        if rc:
            sys.exit(txt[-1500:])
    dll, mp = os.path.join(d, "lib.dll"), os.path.join(d, "lib.map")
    txt = msvc.run("link", ["/nologo", "/DLL", "/NOENTRY", "/NODEFAULTLIB", "/FORCE:UNRESOLVED", "/OPT:NOREF", "/OPT:NOICF", "/SAFESEH:NO", "/MAP:" + mp,
                            "/OUT:" + dll] + objs, capture=True)[1]
    if not os.path.exists(dll):
        sys.exit(txt[-1500:])
    at = {}
    for l in open(mp, errors="replace"):
        m = re.match(r"\s*0001:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s", l)
        if m:
            at.setdefault(int(m.group(2), 16), m.group(1))
    img, im, vas, out = w8_emit.Image(dll), corpus.Image(dll), sorted(at), {}
    for va, nx in zip(vas, vas[1:]):
        m = re.match(r"\?(one|many|range|put)@(\w+)_(?:array|table)@@", at[va])
        if not m or only not in m.group(2):
            continue
        b = bytes(im.bytes_at(va, nx - va)).rstrip(b"\xcc")
        name = "%s::%s" % (m.group(2), m.group(1))
        try:
            text, _lf = il2c_lift.unit(img, va, len(b), im.mask(va, len(b)), flags=flags)
        except Exception as ex:
            out[name] = "%s %s" % (type(ex).__name__, ex)
            continue
        src = os.path.join(d, "%08x.cpp" % va)
        open(src, "w").write(text)
        rc, txt = msvc.run("cl", ["/nologo", "/c"] + flags.split() + ["/Fo" + src[:-4] + ".obj", src], capture=True)
        if rc:
            out[name] = txt[-300:]
            continue
        mine, rels = w8_diff.ours_bytes(src[:-4] + ".obj", va)[:2]
        mine = bytes(mine).rstrip(b"\xcc")
        a, b = (bytes(0 if any(r <= k < r + 4 for r in rels) else c for k, c in enumerate(x)) for x in (mine, b))
        out[name] = "MATCH" if a == b else "%d bytes, %d in the original, %d differ" % (len(a), len(b), sum(x != y for x, y in zip(a, b)))
    print(json.dumps(out))


if keep:
    os.makedirs(keep, exist_ok=True)
    main(keep)
else:
    with tempfile.TemporaryDirectory() as d:
        main(d)
