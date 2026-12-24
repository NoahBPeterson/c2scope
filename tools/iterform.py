"""iterform.py: a container's iterator, stepped the way the containers' inline functions step it.

The lift writes what the instructions do, in their order: the load of the next element, then the step its address
took (the scheduler folds `add p, 4` into the load above it). c2 numbers and colours the values in the source's
order, so the registers of the whole loop hang on it:

- `*it++`: the old value is kept, the iterator stepped, then the element read;
- a segmented array's iterator (EASTL's and others' deque): the next segment's pointer is read into a value of its
  own, the segment's end comes from that, and the element pointer last;
- a hash table's: the bucket pointer is stepped, then its chain read;
- a hash table's `begin()`: a copy of the bucket array's pointer, stepped while the buckets are empty;
- a key passed by value and handed on by address: an object, copied into one of its own (cl gives a plain int's
  copy the parameter's own slot)."""
import os

import textre as re

ON = os.environ.get("L2C_ITERFORM", "1") == "1"
_ADD = r"%s = \(int\)\(%s \+ \(int\)%s\);\n"
_STEP = re.compile(r"(?m)^( +)(t\w+) = \(int\)\((t\w+)\);\n((?:\1t\w+ = [^\n]*\(\2\)[^\n]*;\n){1,2})(\1\3 = \(int\)\(\3 \+ \(int\)\d+\);\n)")
_SEG = re.compile(r"(?m)^( +)(t\w+) = \(int\)\(\*\(int\*\)\(\(char\*\)\((t\w+)\) \+ 4\)\);\n\1\3 = \(int\)\(\3 \+ \(int\)4\);\n"
                  r"((?:\1[^\n]*;\n){0,2}?)\1(t\w+) = \(int\)\(\2 \+ \(int\)(\d+)\);\n")
_BUCKET = re.compile(r"(?m)^( +)do \{\n +(t\w+) = \(int\)\(\*\(int\*\)\(\(char\*\)\((t\w+)\) \+ 4\)\);\n"
                     r" +\3 = \(int\)\(\3 \+ \(int\)4\);\n +\} while \(\2 == \(int\)0\);\n")


def post_increment(text):
    """`old = p; x = *old; p = p + K;` -> `old = p; p = p + K; x = *old;`"""
    def f(m):
        ind, old, p, loads, step = m.groups()
        if re.search(r"\b%s\b" % p, loads) or "FUN_" in loads or "->" in loads:
            return m.group(0)
        return "%s%s = (int)(%s);\n%s%s" % (ind, old, p, step, loads)
    return _STEP.sub(f, text) if "+ (int)" in text else None


def next_segment(text):
    """`cur = seg[1]; seg = seg + 4; end = cur + N;` -> `seg += 4; b = *seg; end = b + N; cur = b;`"""
    n = [0]

    def f(m):
        ind, cur, seg, mid, end, size = m.groups()
        if re.search(r"\b(?:%s|%s)\b" % (end, seg), mid) or "FUN_" in mid or "->" in mid:
            return m.group(0)
        n[0] += 1
        b = "il2c_sb%d" % n[0]
        ls = ["%s = (int)(%s + (int)4);" % (seg, seg), "int %s = (int)(*(int*)((char*)(%s)));" % (b, seg)]
        ls += [l.strip() for l in re.sub(r"\b%s\b" % cur, b, mid).split("\n") if l.strip()]
        ls += ["%s = (int)(%s + (int)%s);" % (end, b, size), "%s = (int)(%s);" % (cur, b)]
        return ind + "{\n" + "".join("%s    %s\n" % (ind, l) for l in ls) + ind + "}\n"
    return _SEG.sub(f, text)


def next_bucket(text):
    """`do { n = b[1]; b = b + 4; } while (n == 0);` -> `do { b = b + 4; n = *b; } while (n == 0);`"""
    if len(_BUCKET.findall(text)) != 1:                  # (two loops: their registers hang on more than this)
        return None
    return _BUCKET.sub(lambda m: "%sdo {\n%s    %s = (int)(%s + (int)4);\n%s    %s = (int)(*(int*)((char*)(%s)));\n"
                       "%s} while (%s == (int)0);\n" % (m.group(1), m.group(1), m.group(3), m.group(3), m.group(1),
                                                       m.group(2), m.group(3), m.group(1), m.group(2)), text)


_BEGIN = re.compile(r"(?m)^( +)(t\w+) = \(int\)\((.*)\);\n((?:\1[^\n{}]*;\n){0,2}?)\1(t\w+) = \(int\)\(\*\(int\*\)\(\(char\*\)\(\2\)\)\);\n"
                    r"((?:\1[^\n{}]*;\n){0,2}?)\1(t\w+) = \(int\)\((.*)\);\n\1if \(\5 == \(int\)0\) \{\n"
                    r"( +)\7 = \(int\)\((.*) \+ \(int\)4\);\n(?= +(?:if|for|while) \((?:; )?\(int\)\*\(int\*\)\(\(char\*\)\(\7\)\) == )")


def first_bucket(text, lf):
    """begin()'s bucket pointer, the array's own a second time: `cmp [eax + 4], esi; lea edi, [eax + 4]` steps it from
    the array's pointer, `add edi, 4; cmp [edi], esi` from itself (a copy read again, which c2 cannot tell is one)"""
    m = _BEGIN.search(text)
    if not m or lf is None:
        return None
    ind, arr, src, m1, node, m2, cur, own, ind2, step = m.groups()
    if own not in (arr, src) or step.strip("()") not in (arr, cur) and step.replace("(int)", "").strip("()") != src.replace("(int)", "").strip("()"):
        return None
    lea = add = False
    for a, b in zip(lf.ins, lf.ins[1:]):
        x = re.match(r"dword ptr \[(e\w\w) \+ 4\], e\w\w$", a.op_str) if a.mnemonic == "cmp" else None
        if x and b.mnemonic == "lea" and b.op_str.endswith("[%s + 4]" % x.group(1)):
            lea = True
        if a.mnemonic == "add" and b.mnemonic == "cmp" and a.op_str.endswith(", 4") and b.op_str.startswith("dword ptr [%s], e" % a.op_str[:3]):
            add = True
    if lea == add:
        return None
    new = "%s%s = (int)(%s);\n%s%s%s = (int)(*(int*)((char*)(%s)));\n%s%s%s = (int)(%s);\n%sif (%s == (int)0) {\n%s%s = (int)(%s + (int)4);\n" % (
        ind, arr, src, m1, ind, node, arr, m2, ind, cur, own if lea else src, ind, node, ind2, cur, arr if lea else cur)
    return text[:m.start()] + new + text[m.end():]


def key_object(text):
    """`int k; k = a4; f(&k);` with a4 used nowhere else -> a4 and k of a class of one int"""
    i = text.rfind('extern "C"')
    j = text.find("\n{\n", i)
    if i < 0 or j < 0 or "&v_l" not in text:
        return None
    sig, body, hit = text[i:j], text[j:], False
    for m in list(re.finditer(r"(?m)^ +(v_l\d+) = \(int\)\(+(?:int\)\()?(a\d+|t\d+)\)+;$", body)):
        v, a = m.groups()
        if a[0] == "t":
            q = re.findall(r"(?m)^ +%s = (.*);$" % a, body)
            g = len(q) == 1 and re.match(r"\(int\)\(\(int\)\((a\d+)\)\)$", q[0])
            if not g or len(re.findall(r"\b%s\b" % a, body)) != 3:
                continue
            a = g.group(1)
        if not re.search(r"\bint %s\b" % a, sig) or not re.search(r"(?m)^ +int %s;$" % v, body) or \
                len(re.findall(r"\b%s\b" % a, body)) != 1 or not re.search(r"&%s\b" % v, body):
            continue
        sig = re.sub(r"\bint %s\b" % a, "il2c_key %s" % a, sig)
        body = re.sub(r"\b%s\b" % a, "%s.v" % a, body)
        body = re.sub(r"(?m)^( +)int %s;$" % v, r"\1il2c_key %s;" % v, body)
        body = re.sub(r"(?<!il2c_key )(?<!&)\b%s\b" % v, "%s.v" % v, body)
        hit = True
    return text[:i] + "struct il2c_key { int v; };\n" + sig + body if hit else None


_TESTED = re.compile(r"(?m)^( +)(t\w+) = \(int\)\((\*\(int\*\)\(\(char\*\)\([^\n]*?\)(?: \+ (\d+))?\))\);\n\1if \(\2 != \(int\)0\) \{\n"
                     r"((?:\1    [^\n]*\n){1,3})")


def tested_value(text, lf):
    """`x = p->m; if (x != 0) p->m->f();` -> `x->f()`, where the code tests a register: a member written twice is
    tested in memory (`cmp [esi + 12], 0`), which this code never does"""
    if lf is None:
        return None

    def f(m):
        ind, v, x, k, body = m.groups()
        again = "(int)(%s)" % x
        k = int(k or 0)
        if body.count(again) != 1:
            return m.group(0)
        at = re.compile(r"dword ptr \[e\w\w%s\], 0$" % (r" \+ (?:%s|%d)" % (hex(k), k) if k else ""))
        if any(i.mnemonic == "cmp" and at.match(i.op_str) for i in lf.ins):
            return m.group(0)
        pre = body[:body.index(again)]
        if re.search(r"->|FUN_", pre.rpartition("\n")[0]) or ") = " in pre:
            return m.group(0)                            # (something written before the member is read again)
        return "%s%s = (int)(%s);\n%sif (%s != (int)0) {\n%s" % (ind, v, x, ind, v, body.replace(again, v))
    return _TESTED.sub(f, text)


RULES = [post_increment, next_segment, next_bucket, key_object]


def forms(text, lf=None, only=None):
    if not ON:
        return None
    first = only is None and first_bucket(text, lf)
    new = first or text
    for fn in RULES if only is None else only:
        if first and fn is next_bucket:                  # (that copy counts for the bucket pointer already)
            continue
        new = fn(new) or new
    if only is None:
        new = tested_value(new, lf) or new
    return new if new != text else None
