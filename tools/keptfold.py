"""Single-use values that c2 cannot fold, written at their use (il2c_lift.first_form, `L2C_KEPTFOLD`).

The lifter names a value it computes once and reads once (`t = E; .. use(t)`). c2 folds such a local into its use by
itself (GoptSingleUseCopyProp, docs/c2/crit1500-copies.md section 3), so in most places the name costs nothing: on the
1,198 solved functions' first versions, folding each such name alone left the bytes as they were in 90% of the tries.
Where c2 cannot fold it, the local stays a variable (a Color candidate with a register of its own) where the
original's `use(E)` is a scratch temporary, and the bytes differ. The machine code cannot show which was written (both
compute E just before the use), so this follows c2's own reasons for keeping a local, where the source almost always
had the expression:

  eh     a function with C++ EH states: an EH state change reachable after the definition (an object's birth or
         death, a `try`) takes every pending definition out of c2's walk (W4), except a plain copy. So every named
         single-use value in an EH function survives. All of them are folded (foldtmp's checks for the order of
         reads and writes).
  store  a load used once, as (part of) the address of the store that follows (`t = p->a; t[i] += v;`): the store
         may write what the load read, so c2's legality test refuses (L4). The source wrote `p->a[i] += v`.

Measured 2026-12-20 on the 1,198 solved functions' first versions (dev set, each rule alone): eh changed 24 texts, 1
more match, none lost, 10 closer, 2 further; store changed 30, 1 more, none lost, 5 closer, 0 further. But on the 248
EH functions of the 5,000-row benchmark, eh gained 2 and lost 2 (75 closer, 59 further), and each single fold alone
there made the code further far more often than closer (load into a store: 4 closer, 156 further; load into a store's
address: 0 and 41). So c2 keeping every name in an EH function is real, but the originals named many of those values
too: eh is left off (fold(text, eh=True) to try it), and store is used only outside EH functions. Rules of the
same kind that were measured and left out: a call or intrinsic result used once in an `if` (named by the source as
often as not: `long n = InterlockedDecrement(&r); if (n == 0)`), a load or an address used once as an argument
(11 and 19 matches lost of 213 and 82 tried).
"""
import textre as re

import foldtmp

EH = re.compile(r"__forceinline ~|\btry \{|\bcatch \(")
_DEF = re.compile(r"^(\s+)(t\d+) = (.+);$")
_STORE = re.compile(r"^\s+(\*\(.*?\)) (?:[-+*/|&^]|<<|>>)?= (?!=)")


def store_bases(text):
    """The temporaries assigned a load once and read once, in the address of a store in the next statement."""
    ls = text.split("\n")
    count = {}
    for l in ls:
        for t in re.findall(r"\bt\d+\b", l):
            count[t] = count.get(t, 0) + 1
    out = set()
    for k, l in enumerate(ls[:-1]):
        m = _DEF.match(l)
        if not m or count.get(m.group(2)) != 3:      # declaration, definition, one use
            continue
        t, e = m.group(2), m.group(3)
        if foldtmp.calls(e) or not foldtmp.reads_mem(e) or "volatile" in e:
            continue
        s = _STORE.match(ls[k + 1])
        if s and ls[k + 1].startswith(m.group(1)) and re.search(r"\b%s\b" % t, s.group(1)) and \
                not re.search(r"\b%s\b" % t, ls[k + 1][s.end():]):
            out.add(t)
    return out


_AND1 = re.compile(r"^(\s+)(t\d+) = \(int\)\((.+ & \(int\)1)\);\n\1return \(bool\)\(\2\);$", re.M)


def and1_returns(text):
    """`t = (int)(x & 1); return (bool)(t);` in a bool function: `return (bool)(x & 1);`. Named, the 0 / 1 is narrowed
    to the bool's byte (`and al, 1`); in the return statement cl keeps `and eax, 1` (Spore 00edcf30). None if none."""
    out = text
    for m in list(_AND1.finditer(text)):
        if len(re.findall(r"\b%s\b" % m.group(2), text)) == 3:
            out = out.replace(m.group(0), "%sreturn (bool)(%s);" % (m.group(1), m.group(3)))
            out = re.sub(r"(?m)^\s+int %s;\n" % m.group(2), "", out, count=1)
    return out if out != text else None


def fold(text, eh=False):
    """The unit with those values folded, or None. eh: also every single-use value of an EH function (off: see the
    module's note)."""
    if EH.search(text):
        if not eh:
            return None
        x = foldtmp.fold(text, "all")
    else:
        ts = frozenset(store_bases(text))
        x = foldtmp.fold(text, "all", ts) if ts else text
    return x if x != text else None
