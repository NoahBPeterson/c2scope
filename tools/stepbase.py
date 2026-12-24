"""stepbase.py: a member's address made by stepping its object's own pointer, after the member's first load.

`mov edi, [ebx + 8]; add ebx, 4; cmp edi, ebx` is a container that is a member at 4: its first load goes through the
object, and only then does the object's register become the member's. The lift, which sees one value plus 4 with two
uses, names the member first (`m = p + 4; x = *(m + 4)`), or takes the code for a member function called on it; cl
then makes the member's address first, in a register of its own. Here the load is written through the object, with
the member's address after it, where the code has this order."""
import os

import textre as re

ON = os.environ.get("L2C_STEPBASE", "1") == "1"
_MEM = ("dword ptr [", "xmmword ptr [", "byte ptr [", "word ptr [", "qword ptr [")


def evidence(lf):
    """[(offset of the load from the object, K)]: loads off a register that `add reg, K` steps right after them"""
    out, ins = [], lf.ins
    for k, i in enumerate(ins):
        m = i.mnemonic == "add" and re.match(r"(e\w\w), (0x[0-9a-f]+|\d+)$", i.op_str)
        if not m or m.group(1) == "esp":
            continue
        r, K = m.group(1), int(m.group(2), 0)
        for j in range(k - 1, max(k - 7, -1), -1):
            q = ins[j]
            if q.mnemonic[0] == "j" or q.mnemonic in ("call", "ret"):
                break
            g = re.search(r"\[%s(?: \+ (\d\w*))?\]" % r, q.op_str)
            if g and q.mnemonic != "lea" and (q.mnemonic in ("cmp", "test", "fld") or not q.op_str.startswith(_MEM)):
                out.append((int(g.group(1) or "0", 0), K))
                break
            if q.op_str.startswith(r + ", ") or q.mnemonic == "pop" and q.op_str == r:
                break
    return out


def _unmethod(text, K):
    """The one member function called once, on `P + K`: its body at the call, its object in a temporary. -> text or None"""
    for m in re.finditer(r"(?m)^( +)(?:(t\w+) = (?:\((?:unsigned )?\w+\))?)?\(\((il2c_m\d+_[0-9a-f]{8})\*\)"
                         r"\(+int\)\((\w+|\(int\)\(self\)) \+ \(int\)%d\)+->f\((.*)\);$" % K, text):
        ind, res, name, P, args = m.groups()
        a = text.find("struct %s {\n    __forceinline " % name)
        e = text.find("\n    }\n};\n", a)
        if a < 0 or e < 0 or len(re.findall(r"\b%s\b" % name, text)) != 2:
            continue
        head, body = text[a:e].split("\n", 2)[1:]
        s = re.match(r"    __forceinline [\w ]+ f\((.*)\) \{$", head)
        if not s:
            continue
        ps = [re.sub(r".*?(\w+)\)?(?:\[\d+\])*$", r"\1", p.strip()) for p in s.group(1).split(",")] if s.group(1) else []
        if ps != [x.strip() for x in args.split(",") if x.strip()]:
            continue
        body = body.split("\n")
        rets = [l for l in body if re.search(r"\breturn\b", l)]
        last = re.match(r"^ {8}return (t\w+);$", body[-1])
        if len(rets) > (1 if last and res else 0) or (res and not last):
            continue
        new = "il2c_b%d" % K
        isdecl = re.compile(r"^ {8}(?!return)(?:unsigned )?\w+ t\w+;$")
        decl = [l[8:] for l in body if isdecl.match(l)]
        rest = [ind + l[8:] for l in body if not isdecl.match(l)]
        if last:
            rest.pop()
            if res != last.group(1):
                rest.append(ind + "%s = %s;" % (res, last.group(1)))
        rest = [re.sub(r"\(int\)this\b|\bthis\b", new, l) for l in rest]
        b = text[e + len("\n    }\n};\n"):].lstrip("\n")
        off = len(text) - len(b)
        b = b[:m.start() - off] + "%s%s = (int)(%s + (int)%d);\n" % (ind, new, P, K) + "\n".join(rest) + b[m.end() - off:]
        i = b.rfind('extern "C"')
        h = b.find("\n{\n", i) + 3
        if i < 0 or h < 3:
            continue
        have = set(re.findall(r"(?m)^    ((?:unsigned )?\w+ t\w+;)$", b[h:]))
        return text[:a] + b[:h] + "    int %s;\n" % new + "".join("    %s\n" % d for d in decl if d not in have) + b[h:]
    return None


def _late(text, off, K):
    """`m = P + K; ..; x = *(m + d);` -> `..; x = *(P + K + d); m = P + K;`"""
    d = off - K
    ls = text.split("\n")
    for k, l in enumerate(ls):
        m = re.match(r"^( +)(\w+) = \(int\)\(+(\w+|\(int\)\(self\)) \+ \(int\)%d\)+;$" % K, l)
        if not m:
            continue
        ind, a, P = m.groups()
        at = re.compile(r"\(\(char\*\)\(%s\)%s\)" % (a, r" \+ %d" % d if d > 0 else r" - %d" % -d if d < 0 else ""))
        for j in range(k + 1, min(k + 8, len(ls))):
            x = ls[j]
            if len(x) - len(x.lstrip(" ")) != len(ind) or P[0] != "(" and re.search(r"\b%s = " % P, x):
                break
            n = len(re.findall(r"\b%s\b" % a, x))
            if not n:
                if re.search(r"\b(?:goto|return|break|continue|case)\b|[{}:]", x):
                    break
                continue
            if len(at.findall(x)) != 1 or n != 1 or not re.match(r"^ +(?:t|il2c_)\w+ = [^{}]*;$", x) or "FUN_" in x or "->" in x:
                break
            nx = next((y for y in ls[j + 1:] if re.search(r"\b%s\b" % a, y)), "")
            if not re.match(r"^ *(?:if|for|while) \(.*\b%s (?:!=|==) %s\b" % (x.split()[0], a), nx):
                break                                      # (begin() == end(), the anchor itself: a list's, a tree's)
            ls[j] = at.sub(lambda _m: "((char*)(%s)%s)" % (P, " + %d" % off if off else ""), x)
            ls.insert(j + 1, l)
            del ls[k]
            return "\n".join(ls)
    return None


_TWICE = re.compile(r"(?m)^( +)(t\w+|a\d+) = \(int\)\((\w+|\(int\)\(self\)) \+ \(int\)(\d+)\);\n((?:\1(?!\2 = )[^\n{}]*;\n){0,6}?)"
                    r"(\1[^\n]*)\(\((il2c_m\w+|C_\w+)\*\)\(\(int\)\(\3 \+ \(int\)\4\)\)\)->")


def _named(text, lf):
    """`m = P + K; n = ((M*)(P + K))->f();` with m used after: the call is on m too, where the code steps P's register
    to it (`add edi, 4`). A container's size() before a loop over it."""
    K = {int(i.op_str.split(", ")[1], 0) for i in lf.ins if i.mnemonic == "add" and
         re.match(r"e(?!sp)\w\w, (?:0x[0-9a-f]+|\d+)$", i.op_str)}

    def f(m):
        ind, a, P, k, mid, pre, T = m.groups()
        if int(k) not in K or re.search(r"(?m)^ +%s = " % re.escape(P), mid):
            return m.group(0)
        return "%s%s = (int)(%s + (int)%s);\n%s%s((%s*)(%s))->" % (ind, a, P, k, mid, pre, T, a)
    return _TWICE.sub(f, text)


def steps(text, lf):
    if not ON:
        return None
    new = _named(text, lf)
    for off, K in dict.fromkeys(evidence(lf)):
        x = _late(new, off, K)
        if not x:
            x = _unmethod(new, K)
            x = x and _late(x, off, K)
        new = x or new
    return new if new != text else None
