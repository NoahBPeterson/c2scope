#!/usr/bin/env python3
"""Call census by dispatch form, original against draft: is a byte gap a missing block?
Doc: docs/c2/callform.md  (the triage `docs/c2/icount.py` cannot do without a compile)

usage: callform.py FIRST.s SECOND.s [--targets] [--syms FILE] [--ptr-size 4|8]
       callform.py ONE.s [--ptr-size 4|8]       (census only, no diff)

Both listings are one instruction per line, `VA mnemonic operands` (what orig.s / my_va.s are;
an offset-keyed `+0xN` form is accepted too). Every call is grouped by its dispatch form, the register
names and the callee spelling normalised away, because those are the two things the allocator and
the symbol resolution change while the call's *kind* stays:

  call [reg] (slot N)     memory-indirect through a register: the vtable slot (displacement / ptr_size)
  call [reg+d] (other)    displacement that is not a vtable slot (base+index, not ptr_size-aligned)
  call [rip] (thunk)      rip-relative indirect: IAT thunks (__imp_) and function-pointer globals
  direct                  a direct call (named ?sym / X@@... or an unresolved FUN_<addr>)
  call reg                register-indirect
  other                   anything else (far call, segment forms)

The census is the fast discriminator the instruction-alignment view hides (`docs/c2/ncolor.md` 13
measured the same case): a missing whole basic block almost always changes one form's multiset --
an element-teardown tail of virtual destructors is two `call [reg]` slot-0 calls that vanish --
while pure register-allocation or scheduling divergence leaves every form equal. A devirtualised
call shows the same way, in the other direction: a direct `??1Class@@UEAA@XZ` where the other
side dispatches through the vtable.

Verdict: any nonzero form delta is a structural lead (missing/extra block, devirtualisation,
wrong vtable slot); a census equal on every form means the byte gap is *not* a missing block --
take it to the allocator (`tools/ncolspill.py`) and the alignment (`icount.py`).

--targets diffs the callees of every form as well (the direct/rip rows' detail). It cannot match
unresolved placeholders across listings: the original's image often shows `FUN_<addr>` where the
draft listing has the mangled name, and the draft may show `[rip]` where the original resolves the
IAT name, so identical counts with different spellings there are a listing artifact, not a finding.
--syms FILE loads a registry (a pack.json's callee_names/data_names, or a `{"name": "0xVA"}` map)
and resolves `FUN_<addr>` through it: the row shows the resolved name in parentheses, a pair whose
sides resolve to one callee prints "(resolves to ...: the same callee)" instead of the artifact
note, and a mangled destructor (`??1...`) is never an artifact -- it is a finding.
"""
import argparse, collections, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import jumptables, updatecheck
updatecheck.at_start()

LINE = re.compile(r"^\s*(?:[0-9a-f]{8,16}|\+?0x[0-9a-f]+):?\s+([a-z][a-z0-9]*)\s*(.*)$", re.I)
REG = r"(?:[re](?:ax|bx|cx|dx|si|di|bp|sp)|r(?:[0-9]|1[0-5])[dwb]?)"
MEMREG = re.compile(r"^\[\s*(%s)\s*((?:[+-]\s*0x[0-9a-f]+)?)\s*\]$" % REG, re.I)
RIP = re.compile(r"^\[\s*rip(?:\s*->\s*([^\]]*))?\s*\]$", re.I)
DTOR = re.compile(r"^\?\?1")          # ?E~T@@  MSVC mangled destructor: ??1...@@UEAA@XZ
PLACEHOLDER = re.compile(r"^(?:FUN_|sub_|DAT_|off_)([0-9a-f]{6,16})$", re.I)


class Registry(dict):
    """Address -> the mangled name(s) a symbol file binds there (a pack's callee_names/data_names, or a
    `{"name": "0xVA"}` registry). FUN_<addr> placeholders resolve through it in --targets."""

    @classmethod
    def load(cls, path):
        r = cls()
        if path.endswith("pack.json") or os.path.basename(path) == "pack.json":
            d = json.load(open(path))
            for k in ("callee_names", "data_names"):
                for name, what in (d.get(k) or {}).items():
                    m = PLACEHOLDER.match(name)
                    if m:
                        r.setdefault(int(m.group(1), 16), []).append(what)
            return r
        d = json.load(open(path))
        for name, v in (d.get("symbols") if isinstance(d, dict) and isinstance(d.get("symbols"), dict)
                        else d).items():
            try:
                r.setdefault(int(str(v), 16), []).append(name)
            except ValueError:
                pass
        return r

    def resolve(self, target):
        """A direct-call target as (spelling, resolved name or None): FUN_<addr> through the registry."""
        m = PLACEHOLDER.match(target)
        if not m:
            return target, None
        names = self.get(int(m.group(1), 16))
        return target, names[0] if names else None


def form_of(ops, ptr_size=None):
    """A call's operands -> (form, slot, target). Slot = vtable entry index (disp/ptr_size) or None.

    When ptr_size is None, infer 4 from `dword ptr` and 8 from `qword ptr`, defaulting to 8."""
    o = ops.strip()
    o_low = o.lower()
    inferred = None
    if o_low.startswith(("qword ptr", "dword ptr", "word ptr", "byte ptr")):
        if o_low.startswith("dword ptr"):
            inferred = 4
        elif o_low.startswith("qword ptr"):
            inferred = 8
        o = o[o_low.index("ptr") + 3:].strip()
    step = ptr_size if ptr_size is not None else (inferred if inferred is not None else 8)
    m = RIP.match(o)
    if m:
        t = (m.group(1) or "").strip()
        return "call [rip] (thunk)", None, t
    m = MEMREG.match(o)
    if m:
        disp = m.group(2).replace(" ", "").replace("+", "")
        d = int(disp, 16) if disp else 0
        if d >= 0 and d % step == 0:
            return "call [reg] (slot %d)" % (d // step), d // step, m.group(1)
        return "call [reg+d] (other)", None, disp if disp.startswith("-") else "+%s" % disp
    if re.match(r"^%s$" % REG, o):
        return "call reg", None, o
    if o.startswith(("?", "FUN_", "DAT_", "off_", "0x")) or re.match(r"^0x[0-9a-f]+$", o, re.I) \
            or re.match(r"^@\S+@\S+", o) or re.match(r"^\?\?\S+", o):
        return "direct", None, o
    return "other", None, o


def code_lines(lines):
    """The listing without the bytes of a jump table read as instructions, or another function's code behind one
    (jumptables.strip, as tsweep's readers do); a listing with `#table` lines or in the `+0xN` form as it is."""
    rows, idx = [], []
    for k, line in enumerate(lines):
        if line.startswith(("#table", "#btable")):
            return lines
        p = line.split(None, 2)
        if len(p) >= 2 and re.fullmatch(r"(?:0x)?[0-9a-f]+:?", p[0], re.I):
            rows.append((int(p[0].rstrip(":"), 16), p[1], p[2].strip() if len(p) > 2 else ""))
            idx.append(k)
    x64 = any(re.search(r"\br(?:[abcd]x|sp)\b", r[2]) for r in rows[:200])
    us = jumptables.uses(rows, x64)
    if not us:
        return lines
    keep = {idx[k] for k in jumptables.strip(rows, jumptables.ranges(us)).keep}
    return [line for k, line in enumerate(lines) if k in keep]


def census(path, ptr_size=None):
    """{form: {target: n}}, plus total calls; misses no-call lines (push/jmp/lea do not call)."""
    out = collections.OrderedDict()
    total = 0
    with open(path) as f:
        lines = list(f)
    for line in code_lines(lines):
        m = LINE.match(line.rstrip())
        if not m or m.group(1).lower() != "call":
            continue
        f, _, t = form_of(m.group(2), ptr_size=ptr_size)
        total += 1
        out.setdefault(f, collections.Counter())[t] += 1
    return out, total


def note(rows, forms, names):
    """One hint per nonzero delta row (rules only, read as leads, not answers). Delta = second - first:
    d < 0 = only the first side has them; d > 0 = the second side added them."""
    out = []
    for f, x, y, d in rows:
        if d == 0:
            continue
        if f.startswith("call [reg] (slot"):
            slot = f.rsplit(" ", 1)[1][:-1]
            hint = ("a block the second side does not emit (teardown/devirtualisation)" if d < 0
                    else "calls the second side makes that the first does not")
            if slot == "0":
                hint = ("vtable slot 0: a missing virtual-dtor element teardown (look for the destroy "
                        "loops near the function's end)" if d < 0 else
                        "extra slot-0 calls on the second side (a dtor the first side devirtualises?)")
            elif d < 0 and slot == "3":
                hint += " (slot 3 is often deleteThis/removeReference)"
        elif f == "direct":
            dt = [t for t, c in (names[f][0] if d < 0 else names[f][1]).items() if DTOR.match(t)]
            hint = "devirtualised destructor(s): %s" % ", ".join(sorted(dt)) if dt else \
                   ("a direct-calling block the second side lacks" if d < 0 else
                    "direct calls the second side adds (devirtualisation, or an extra block)")
        elif f == "call [rip] (thunk)":
            hint = "different thunk/global-call set -- see --targets (unresolved [rip] hides the name)"
        else:
            hint = "different %s set" % f
        out.append("%-38s %5d %5d %+5d   %s" % (f, x, y, d, hint))
    return out


def main(argv):
    ap = argparse.ArgumentParser(prog="callform.py", usage=__doc__)
    ap.add_argument("listings", nargs="+", help="listings: FIRST.s SECOND.s (census only with one)")
    ap.add_argument("--targets", action="store_true", help="diff the callees of every form too")
    ap.add_argument("--syms", metavar="FILE", help="a symbol registry to resolve FUN_<addr> callees in "
                    "--targets: a pack.json (callee_names/data_names) or a {'name': '0xVA'} map")
    ap.add_argument("--ptr-size", type=int, choices=(4, 8), default=None,
                    help="vtable slot stride in bytes (4 for x86, 8 for x64; default: infer from "
                         "dword/qword ptr, falling back to 8)")
    a = ap.parse_args(argv)
    reg = Registry.load(a.syms) if a.syms else None
    for p in a.listings:
        if not os.path.exists(p):
            sys.exit("callform: no such listing %s" % p)
    cs, ts = [], []
    for p in a.listings:
        c, total = census(p, ptr_size=a.ptr_size)
        forms = collections.OrderedDict((f, sum(t.values())) for f, t in c.items())
        cs.append((c, forms, total))
        ts.append(p)
        print("## %s: %d calls, %d forms" % (os.path.basename(p), total, len(forms)))
        for f in forms:
            print("  %-24s %5d" % (f, forms[f]))
        print()
    if len(cs) != 2:
        return 0
    (c1, f1, t1), (c2, f2, t2) = cs
    rows = []
    for f in sorted(set(f1) | set(f2), key=lambda f: (-abs(f1.get(f, 0) - f2.get(f, 0)),
                                                     -(f1.get(f, 0) + f2.get(f, 0)), f)):
        rows.append((f, f1.get(f, 0), f2.get(f, 0), f2.get(f, 0) - f1.get(f, 0)))
    print("## form census (%s vs %s)" % (os.path.basename(ts[0]), os.path.basename(ts[1])))
    names = dict((f, (collections.Counter(c1.get(f) or {}), collections.Counter(c2.get(f) or {})))
                 for f, _, _, _ in rows)
    for line in note(rows, cs, names):
        print("  " + line)
    if not any(r[3] for r in rows):
        print("  (every form equal)")
    bad = [r for r in rows if r[3]]
    if not bad:
        print("## verdict: the call census is identical in every dispatch form -- the byte gap is NOT a "
              "missing block; take it to the allocator (tools/ncolspill.py) and the alignment (icount.py)")
    else:
        print("## verdict: %d form(s) differ -> structural lead (missing/extra block, devirtualisation, "
              "wrong vtable slot). See the flagged rows above; then the block should be found by "
              "address (the first side's calls that have no second-side counterpart)." % len(bad))
    if a.targets:
        for f, _, _, _ in rows:
            tgt1, tgt2 = c1.get(f) or {}, c2.get(f) or {}
            if not tgt1 and not tgt2:
                continue
            tot1, tot2 = sum(tgt1.values()), sum(tgt2.values())
            spelling = f.startswith("call [reg") or f == "call reg"   # targets are registers
            if tot1 == tot2:
                if spelling and set(tgt1) != set(tgt2):
                    print("\n## targets of %s (%d vs %d): the same calls through different registers "
                          "(allocator spelling, not a finding)" % (f, tot1, tot2))
                continue
            print("\n## targets of %s (%d vs %d)" % (f, tot1, tot2))
            all_t = sorted(set(tgt1) | set(tgt2),
                           key=lambda t: (-abs(tgt1.get(t, 0) - tgt2.get(t, 0)),
                                          -(tgt1.get(t, 0) + tgt2.get(t, 0)), t))
            only1 = [s for s in tgt1 if s not in tgt2]
            only2 = [s for s in tgt2 if s not in tgt1]
            partner, kind, used = {}, {}, set()

            def pairable(s):                   # only placeholder-vs-name spellings are resolution artifacts;
                return bool((PLACEHOLDER.match(s) or s == "") and not DTOR.match(s))
                # (a mangled destructor is a finding, never an artifact partner)

            if reg is not None:                    # a resolved name binds the pair: confirmation, not a guess
                for s in list(only1):
                    rs = reg.resolve(s)[1]
                    if rs and rs in tgt2 and rs not in tgt1 and s not in partner and tgt1[s] == tgt2[rs]:
                        partner[s], partner[rs] = rs, s
                        kind[s] = kind[rs] = "resolved"
            for s in sorted((s for s in only1 if s not in partner), key=lambda s: (-tgt1[s], s)):
                for u in sorted((u for u in only2 if u not in partner), key=lambda u: (-tgt2[u], u)):
                    if u not in used and tgt2[u] == tgt1[s] and (pairable(s) or pairable(u)) \
                            and not DTOR.match(s or "") and not DTOR.match(u or ""):
                        partner[s] = u
                        partner[u] = s
                        kind[s] = kind[u] = "count"
                        used.add(u)
                        break
            for t in all_t:
                x, y = tgt1.get(t, 0), tgt2.get(t, 0)
                if x == y:
                    continue
                if spelling:
                    pair = "   (registers are allocator spelling; the delta is the call count)"
                elif t in partner and kind[t] == "resolved":
                    pair = "   (resolves to %s: the same callee)" % partner[t]
                elif t in partner:
                    pair = ("   (pairs with %s by count: symbol-resolution artifact, not a finding)"
                            % partner[t])
                else:
                    pair = ""
                r1 = (reg.resolve(t)[1] if reg and t in tgt1 else None)
                r2 = (reg.resolve(t)[1] if reg and t in tgt2 else None)
                if r1 and r2 and r1 == r2 and t != r1:
                    print("  %-64s %5d %5d %+5d   (both sides resolve to %s)" % (t or "(unresolved)", x, y, y - x, r1))
                    continue
                shown = t or "(unresolved)"
                if r1 or r2:
                    shown = "%s (%s)" % (shown, r1 or r2)
                print("  %-64s %5d %5d %+5d%s" % (shown, x, y, y - x, pair))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
