#!/usr/bin/env python3
"""ehlocal64: lift an x64 function whose C++ EH states destroy a local object in its own frame.

    python3 tools/ehlocal64.py VA [--size N] [--laptop]      writes the variants to work/ehlocal/<va>/v*.cpp

The function's FuncInfo (ehinfo64) names the local ([rsp + off] of the parent frame) and the cleanup funclet's
destructor D (an out-of-line copy of the class's inline destructor). The lift's address-taken frame region
(`lframe`, Lifter.find_frame_region) becomes an object of a class whose inline destructor is D's own lifting:

    inline __int64 ehdtor_D(__int64 a0) { ...D lifted... }
    struct LFrame { __int64 q[N]; ~LFrame() { ehdtor_D((__int64)this); } };

cl then writes the cleanup funclet and the state table itself (calling its own copy of the destructor, which the
checker takes for the original's: 0x1425bd5a0, 0x141d344e0). The inlined copy of D on the normal path (at each
point where ip2state leaves the object's state) is found by matching D's instructions there and its statements
are dropped (lift2il64.MARKS gives each statement its instruction's address). Variants: the object at function
scope, or in a block ending where its state ends (a block-scope local or a temporary, whose destruction comes
before the code after it).

Only one frame local per function, at the region's start, and no try / catch: other functions return nothing."""
import argparse
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ehinfo64 as E   # noqa: E402
import lift2il64 as L  # noqa: E402

PROLOGUE = ("push", "sub", "mov")


def frame_local(img, va):
    """(info, off, D) for a function whose states destroy exactly one parent-frame local, else None."""
    info = E.eh_info(img, va)
    if not info or info["tries"]:
        return None
    locs = set()
    for st in info["states"]:
        calls = (st.get("cleanup") or {}).get("calls", [])
        for c in calls:
            r = c["rcx"]
            if not r or r[0] != "frame":
                return None
            locs.add((r[1], c["target"]))
    if len(locs) != 1:
        return None
    off, d = locs.pop()
    return info, off, d


def dtor_core(img, d):
    """D's instructions without its prologue / epilogue (the part cl inlines)."""
    ins = img.insns(d, 0x100)
    body = []
    for i in ins:
        body.append(i)
        if i.mnemonic in ("ret", "jmp") and not (i.mnemonic == "jmp" and i.operands[0].type == 2 and
                                                d <= i.operands[0].imm < d + 0x100):
            break
    k = 0
    while k < len(body) and (body[k].mnemonic == "push" or body[k].mnemonic == "sub" and
                             body[k].op_str.startswith("rsp") or
                             body[k].mnemonic == "mov" and re.match(r"^r\w+, rcx$", body[k].op_str)):
        k += 1
    core = body[k:]
    while core and (core[-1].mnemonic in ("ret", "pop") or core[-1].mnemonic == "add" and
                    core[-1].op_str.startswith("rsp")):
        core.pop()
    return core


def _key(i):
    """Instructions that survive inlining as themselves: compares, branches, calls, stores, arithmetic. Register
    moves, loads and lea change with the caller's registers and are not compared."""
    if i.mnemonic in ("mov", "lea", "movzx", "movsxd", "movsx", "nop") and not (i.operands and i.operands[0].type == 3):
        return None
    return i.mnemonic if not i.mnemonic.startswith("j") else "j"


def inline_range(img, va, size, at, core):
    """[at, end): the instructions from `at` that follow D's core, compared by _key in order. End at the first
    mismatch: the inlined copy drops D's dead stores at the end."""
    ins = [i for i in img.insns(va, size) if i.address >= at]
    ck = [k for k in (_key(i) for i in core) if k]
    j, end = 0, at
    for i in ins:
        if j >= len(ck):
            break
        k = _key(i)
        if k is None:
            continue
        if k == ck[j]:
            j += 1
            end = i.address + i.size
        else:
            break
    return (at, end) if j else None


def dtor_helper(img, d):
    """D lifted, renamed ehdtor_D and inline: (header lines, definition)."""
    pd = E.pdata(img)
    if d in pd:
        dsize = pd[d][0] - d
    else:                                        # a leaf without .pdata: up to its first ret
        ins = img.insns(d, 0x80)
        k = next((n for n, i in enumerate(ins) if i.mnemonic in ("ret", "repz ret")), len(ins) - 1)
        dsize = ins[k].address + ins[k].size - d
    text, _ = L.unit(img, d, dsize)
    i = text.index("FUN_%x(" % d)
    i = text.rindex("\n", 0, i) + 1
    head = [x for x in text[:i].split("\n") if x.strip()]
    body = text[i:].replace("FUN_%x(" % d, "ehdtor_%x(" % d, 1)
    return head, "inline " + body


def exits(info, state):
    """Addresses where ip2state goes from `state` to another state."""
    out = []
    ip = info["ip2state"]
    for (a, s), (b, t) in zip(ip, ip[1:]):
        if s == state and t != state:
            out.append(b)
    return out


def variants(img, va, size, opts=None):
    got = frame_local(img, va)
    if not got:
        return []
    info, off, d = got
    total = info["frame"]["total"]
    fo = off - total
    states = [st["state"] for st in info["states"] if (st.get("cleanup") or {}).get("calls")]
    head_d, def_d = dtor_helper(img, d)
    core = dtor_core(img, d)
    ranges = [r for s in states for a in exits(info, s) for r in [inline_range(img, va, size, a, core)] if r]
    ends = [a for s in states for a in exits(info, s)]
    out = []
    old = L.MARKS
    L.MARKS = True
    try:
        for o in [dict(opts or {})] + [x for x, _ in L.variants(img, va, size)[1:2]]:
            o = {k: v for k, v in o.items() if k != "eh"}
            try:
                text, lf = L.unit(img, va, size, o)
            except Exception:
                continue
            if not lf.frame_region or lf.frame_region[0] != fo:
                continue
            m = re.search(r"^    struct \{ __int64 q\[(\d+)\]; \} lframe;$", text, re.M)
            if not m:
                continue
            n = int(m.group(1))
            lines = text.split("\n")
            keep = []
            for ln in lines:
                a = re.search(r"//@([0-9a-f]+)\s*$", ln)
                if a and any(lo <= int(a.group(1), 16) < hi for lo, hi in ranges):
                    continue
                keep.append(ln)
            body = "\n".join(keep)
            body = re.sub(r"^(\s*)if \([^\n]*\) \{\n\1\}\n", "", body, flags=re.M)     # emptied ifs
            body = body.replace(m.group(0), "    LFrame lframe;")
            i = body.index("FUN_%x(" % va)
            i = body.rindex("\n", 0, i) + 1
            hl = [x for x in body[:i].split("\n") if x.strip()]
            for x in head_d:
                if x not in hl:
                    hl.append(x)
            for q in object_sizes(img, va, size, info, off, n):
                cls = "struct LFrame { __int64 q[%d]; ~LFrame() { ehdtor_%x((__int64)this); } };" % (q, d)
                full = "\n".join(hl) + "\n\n" + def_d.strip() + "\n" + cls + "\n\n" + body[i:]
                full = re.sub(r"\s*//@[0-9a-f]+", "", full)
                blk = block_scope(full, va, body, ends)
                if blk:
                    out.append((dict(o, ehlocal="block", qwords=q), blk))
                out.append((dict(o, ehlocal="function", qwords=q), full))
    finally:
        L.MARKS = old
    return out


def object_sizes(img, va, size, info, off, n):
    """Qword counts to try for the object at [rsp + off]: what the function touches (n), and the gap up to the
    next slot the body uses above it or the frame's end (cl pads the frame to 16: also 8 and 16 bytes less)."""
    alloc = info["frame"]["alloc"]
    used = set()
    for i in img.insns(va, size):
        for o in i.operands:
            if o.type == 3 and o.mem.base and L.Image and i.reg_name(o.mem.base) == "rsp" and not o.mem.index:
                x = o.mem.disp
                if off + 8 * n <= x < alloc:
                    used.add(x)
    nxt = min(used) if used else alloc
    gap = (nxt - off) // 8
    return sorted({q for q in (n, gap, gap - 1, gap - 2) if q >= n}, reverse=True)[:3] or [n]


def block_scope(full, va, marked, ends):
    """The object in a block from its first use to the last top-level statement before its state ends."""
    if not ends:
        return None
    end = min(ends)
    lines = full.split("\n")
    mk = marked.split("\n")
    f0 = next(n for n, x in enumerate(lines) if x.startswith("%s" % "") and "FUN_%x(" % va in x and "(" in x
              and not x.endswith(";"))
    decl = next((n for n in range(f0, len(lines)) if lines[n] == "    LFrame lframe;"), None)
    if decl is None:
        return None
    use = next((n for n in range(decl + 1, len(lines)) if "lframe" in lines[n]), None)
    if use is None or not lines[use].startswith("    ") or lines[use].startswith("     "):
        return None
    # the last top-level statement whose instruction is before the state's end (from the marked text)
    addr = {}
    for x in mk:
        a = re.search(r"//@([0-9a-f]+)\s*$", x)
        if a:
            addr[re.sub(r"\s*//@[0-9a-f]+\s*$", "", x)] = int(a.group(1), 16)
    last = None
    depth = 0
    for n in range(use, len(lines)):
        x = lines[n]
        if depth == 0 and x.startswith("    ") and not x.startswith("     "):
            a = addr.get(x)
            if a is not None and a < end:
                last = n
            elif a is not None and a >= end:
                break
        depth += x.count("{") - x.count("}")
        if depth < 0:
            break
    if last is None or last < use:
        return None
    if sum(x.count("{") - x.count("}") for x in lines[use:last + 1]) != 0:
        return None
    inner = ["    " + x for x in lines[use:last + 1]]
    return "\n".join(lines[:decl] + lines[decl + 1:use] + ["    {", "        LFrame lframe;"] + inner + ["    }"] +
                     lines[last + 1:])


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("va")
    ap.add_argument("--size", type=int)
    ap.add_argument("--laptop", action="store_true")
    a = ap.parse_args(argv)
    va = int(a.va, 16)
    img = L.Image()
    size = a.size or (E.pdata(img)[va][0] - va)
    vs = variants(img, va, size)
    d = os.path.join(os.path.dirname(HERE), "work", "ehlocal", "%x" % va)
    os.makedirs(d, exist_ok=True)
    for n, (o, t) in enumerate(vs):
        open(os.path.join(d, "v%d.cpp" % n), "w").write(t)
        print("v%d %s" % (n, o))
    if a.laptop and vs:
        import laptop64
        fl = [f + ["/EHsc"] for f in L.flag_sets(va, {"size": size})[:2]]
        r = laptop64.run_batch([{"key": "v%d" % n, "addr": va, "size": size, "cands": [t], "flagsets": fl}
                                for n, (o, t) in enumerate(vs)])
        for n in range(len(vs)):
            x = r.get("v%d" % n) or {}
            print("v%d %s edits %s shape %s" % (n, x.get("status"), x.get("edits"), x.get("edits_noreg")))
    return 0 if vs else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
