"""framesplit.py: a frame written as one structure (l2c_nest.frame_struct's `il2c_fr0 fr0;`) cut into the objects it may be.

One structure for all locals has their places right, but c2 then takes a store to one member as something a call or a load
through another member's address may touch: loads wait for stores, stores are kept that the original dropped. The original had
several objects. variants(text) yields (tag, text), one per way to cut the members into runs of neighbours: a run of one
member is a local of its own, a longer one a structure. All cuts up to MOST, those with cuts at an address-taken member first.
Unused bytes stay with the member below them (the object is larger than what the function touches), or go (`-pad`).
The places are c2's again after a cut, so the caller compiles and compares.
"""
import itertools, re

MOST = 64
STRUCT = re.compile(r"(?m)^struct il2c_fr0 \{\n((?:    [^\n]*;\n)+)\};\n")
MEMBER = re.compile(r"    ([\w ]+?) (\w+)(?:\[(\d+)\])?;$")


def members(text):
    """[(type, name, count or None, unused bytes above it)] of the frame's structure, or None"""
    m = STRUCT.search(text)
    if not m or len(re.findall(r"(?m)^    il2c_fr0 fr0;$", text)) != 1 or "il2c_fr1" in text:
        return None
    if len(re.findall(r"\bfr0\b", text)) != len(re.findall(r"\bfr0\.\w+", text)) + 1:
        return None                                            # the structure used as a whole
    out = []
    for l in m.group(1).rstrip("\n").split("\n"):
        q = MEMBER.match(l)
        if not q:
            return None
        ty, name, n = q.group(1), q.group(2), q.group(3)
        if name.startswith("pad"):
            if out:
                out[-1][3] += int(n)
            continue
        out.append([ty, name, int(n) if n else None, 0])
    return out if len(out) > 1 else None


def cut(text, mem, cuts, pad=True):
    """The text with the members cut before each index in cuts"""
    at = [0] + sorted(cuts) + [len(mem)]
    decl, loc, ren = [], [], {}
    for k, (a, b) in enumerate(zip(at, at[1:])):
        run = mem[a:b]
        lone = len(run) == 1 and not (pad and run[0][3])
        if lone:
            ty, name, n, _p = run[0]
            loc.append("    %s %s%s;" % (ty, name, "[%d]" % n if n else ""))
            ren[name] = name
            continue
        body = []
        for i, (ty, name, n, p) in enumerate(run):
            body.append("    %s %s%s;" % (ty, name, "[%d]" % n if n else ""))
            if p and (pad or i < len(run) - 1):
                body.append("    char pad%d[%d];" % (i, p))
            ren[name] = "fr%d.%s" % (k, name)
        decl.append("struct il2c_fr%d {\n%s\n};\n" % (k, "\n".join(body)))
        loc.append("    il2c_fr%d fr%d;" % (k, k))
    t = STRUCT.sub(lambda _: "".join(decl), text, count=1)
    t = re.sub(r"(?m)^    il2c_fr0 fr0;$", lambda _: "\n".join(loc), t, count=1)
    return re.sub(r"\bfr0\.(\w+)", lambda m: ren.get(m.group(1), m.group(0)), t)


def variants(text, most=MOST):
    mem = members(text)
    if not mem:
        return
    taken = {i for i, x in enumerate(mem) if re.search(r"&fr0\.%s\b" % x[1], text)}
    n, seen, k = len(mem), {text}, 0
    # cuts in front of an address-taken member are likely, others are not: by how many differ from that guess
    like = [i for i in range(1, n) if i in taken]
    order = (set(like) ^ set(f) for r in range(n) for f in itertools.combinations(range(1, n), r))
    for cuts in order:
        if not cuts:
            continue
        for pad in ((True, False) if any(x[3] for x in mem) else (True,)):
            t = cut(text, mem, cuts, pad)
            if t in seen:
                continue
            seen.add(t)
            yield "cut:%s%s" % (",".join(mem[i][1] for i in sorted(cuts)), "" if pad else "-pad"), t
            k += 1
            if k >= most:
                return
