# PowerPC aligner by alliebyte (LSC4), adapted from alliebyte/c2scope research/6251/alignment (aligner.py, commit
# 0f6be228, MIT: the same license as this repository). The placing, matching and comparing code (steps 1-5 below) is
# theirs; the few changes inside it are marked `c2scope:` (8153's listing forms, an unmoved relocated word that
# reaches another target). Around it: the code-less opcode boundary and the opcode names come from the selected
# build table (sched_xenon.rows, opnames) instead of a constant and an opnames.json; our object is read through
# x360check.Obj; from_c2sched() takes the regions tools/c2sched.py parsed (without 8153's superseded repeats);
# orig_words() reads the original's words from a game image or a listing; extended() / emit_hook() give the hook
# specs. tools/schedwant.py --asm-vs / --image uses it on the Xbox 360 builds
# (docs/c2/port-x360-6251.md 5.4: their measurements, and ours on both Xbox builds).
"""Place the scheduling regions of an Xbox 360 c2 trace (14.00.6251, 15.00.8153) in the emitted code, and compare
their issue order with the original's bytes. Standard library only (the build table through tools/c2build.py), reads
only. Anything that is not certain is an abstention with a reason.

  Use align(Case(...)) or place(regions, code).

Steps, each of which can abstain:
  1. listing   c2's PowerPC /FAsc listing: offset, code word, mnemonic, operands
  2. nodes     a node whose opcode is past the machine opcodes (>= the build table's sched_xenon.rows: 0x293 on 6251,
               0x295 on 8153) emits nothing. It keeps its issue slot and is never matched to an instruction
  3. match     opcode name, every register in its place, immediates, displacement, symbol
  4. place     the region's whole issue sequence at one place only ('unique'), or at one place once the regions are kept
               in trace order without overlap ('order')
  5. compare   the differing words inside the region must be one permutation, with no repeated word, checkable
               relocated fields, and no data dependence turned round
"""
import os, re, struct, sys
from collections import namedtuple
from itertools import combinations

TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)

# c2's own names of the machine opcodes c2scope's tables name after their mnemonic and number (the address forms:
# lea = a frame slot's address, loffs / lau / lal = a global's offset / high / low half, lcarry), per build variant
C2NAMES = {"6251": {0x281: "lea", 0x282: "loffs", 0x285: "lau", 0x286: "lal", 0x28a: "lcarry"},
           "8153": {0x281: "lea", 0x282: "lea", 0x283: "loffs", 0x286: "lau", 0x287: "lal", 0x28c: "lcarry"}}
# (8153's 0x282: a frame slot's address plus a constant, `addi r10,r1,local$-4`; one number more than 6251 from there)


def _table():
    """(first code-less opcode, {opcode: c2's name}) of the selected Xbox 360 build (C2_BUILD / --c2)."""
    try:
        import c2build
    except ImportError:
        return 0x293, {}
    x = c2build.get("sched_xenon")
    if not x:                                                    # not an Xbox 360 build: 6251's boundary, no names
        return 0x293, {}
    var = C2NAMES.get(x.get("variant"), {})
    names = {int(k, 16): var.get(int(k, 16), v) for k, v in (c2build.get("opnames") or {}).items()
             if not v.endswith("?")}                             # `op276?`: a number the table could not name
    return int(x.get("rows", "293"), 16), names


PSEUDO, NAMES = _table()        # first opcode past the scheduler's table (`sched_xenon.rows`): emits no word

# ---------------------------------------------------------------- 1. our code: c2's listing and object
Ins = namedtuple('Ins', 'off word mn ops')
ROW = re.compile(r'^\s+([0-9a-f]{5})\t([0-9a-f]{8})\t\s*(\S+)\s*(.*)$')


def listing(text, func):
    """[Ins] of one function of a /FAsc listing. A code row that cannot be read is an error, never skipped."""
    out, on = [], False
    for ln in text.splitlines():
        if m := re.match(r'^(\S+)\s+PROC\b', ln):
            on = m[1] == func or m[1].startswith('?%s@' % func)
        elif re.match(r'^\S+\s+ENDP\b', ln):
            on = False
        elif on and (m := ROW.match(ln)):
            out.append(Ins(int(m[1], 16), int(m[2], 16), m[3], m[4].split('\t')[0].strip()))
        elif on and re.match(r'^\s+[0-9a-f]{5}\b', ln):
            raise ValueError('unread listing row: %r' % ln)
    if [i.off for i in out] != list(range(0, 4 * len(out), 4)):
        raise ValueError('listing rows are not consecutive words')
    return out


def coff(path, func):
    """(words, {word index: (relocation type, symbol)}) of a function in a COFF object (x360check.Obj)."""
    import x360check
    _nm, code, rel = x360check.Obj(path).function(name=func)
    words = struct.unpack_from('>%dI' % (len(code) // 4), code)
    return words, {o // 4: (t & 0xFF, sym) for o, (t, sym, _ro) in rel.items()}


def mask(reloc):
    """The bits of a word that are not filled in by the linker."""
    if not reloc:
        return 0xFFFFFFFF
    return {0x06: 0xFC000003, 0x07: 0xFFFF0003, 0x02: 0}.get(reloc[0], 0xFFFF0000)


# ---------------------------------------------------------------- 2. the trace: regions of the last Schedule run
Node = namedtuple('Node', 'lex op text')            # op: number, or None for a text-only trace; text: None without IL
Region = namedtuple('Region', 'index nodes order edges')        # nodes {lex: Node}, order [lex], edges [(lex, lex, type)]


def regions(log):
    """[Region] (two or more nodes) of the last Schedule run in a c2trace log with c2sched's hooks."""
    txt, regs, cur, edges, il = {}, [], None, [], False
    for ln in log.splitlines():
        if ln.startswith('T '):
            if il and ln.startswith('T I '):
                p = ln.split(None, 3)
                txt[p[2]] = p[3]
            continue
        head, _, rest = ln.partition('|')
        head = head.split()
        if len(head) < 4 or head[0] not in 'EX':
            continue
        ev, hook, v = head[0], int(head[3]), rest.split()
        il = ev == 'E' and hook == 0
        if il:
            txt, regs, cur, edges = {}, [], None, []
        elif ev == 'E' and hook == 5:
            edges.append((v[0], v[1], int(v[3], 16)))
        elif ev == 'E' and hook == 1:
            cur = ({}, [], edges)
            regs.append(cur)
            edges = []
        elif ev == 'E' and hook == 2 and cur and v[8] != '?' and v[0] != '0':
            cur[0][v[0]] = (int(v[3], 16) & 0xFFFF, int(v[8], 16))
        elif ev == 'X' and hook == 3 and cur:
            cur[1].extend(v[1:1 + int(v[0], 16)])
    out = []
    for k, (nodes, issue, edges) in enumerate(regs):
        if len(nodes) > 1:
            lex = {t: n[0] for t, n in nodes.items()}
            out.append(Region(k, {n[0]: Node(n[0], n[1], txt.get(t)) for t, n in nodes.items()},
                              [lex[t] for t in issue if t in lex], [(lex[a], lex[b], y) for a, b, y in edges if a in lex and b in lex]))
    return out


TEXT_NODE = re.compile(r'^ +(\d+) +\d+ +\d+ +\S+ +[0-9a-f]+ +\d+ +\d+  (\S+) *(.*)$')


def text_regions(report):
    """[Region] of the last Schedule run in stored c2sched output. It has no opcode numbers, edges or symbols."""
    out = []
    for block in re.split(r'^-- region ', report.split('(Schedule run ')[-1], flags=re.M)[1:]:
        nodes = {int(m[1]): Node(int(m[1]), None, None if m[2][0] == '?' else '%s 0 0 | %s' % (m[2], m[3]))
                 for m in map(TEXT_NODE.match, block.splitlines()) if m}
        out.append(Region(int(block.split()[0]), nodes, [int(x) for x in re.findall(r'^ +cyc +\d+ [* ] lex +(\d+) ', block, re.M)], []))
    return out


def kind(node):
    """'code', 'codeless', or 'unknown' when the trace does not say."""
    if node.op is not None:
        return 'codeless' if node.op >= PSEUDO else 'code' if node.text and node.op in NAMES else 'unknown'
    if node.text is None:
        return 'unknown'                                        # text-only trace: "?" may or may not be an instruction
    m = re.match(r'op([0-9a-f]{2,3})\b', node.text)
    return 'codeless' if m and int(m[1], 16) >= PSEUDO else 'code'


# ---------------------------------------------------------------- 3. one node against one instruction
SAME = {'lea': 'addi', 'loffs': 'li', 'lau': 'lis', 'lal': 'addi', 'lcarry': 'subfe', 'ret': 'blr', 'vmr': 'vor', 'bdnz': 'bdnz'}
LISTED = {**{x: 'rlwinm' for x in 'slwi srwi clrlwi clrrwi rotlwi rotrwi extlwi extrwi clrlslwi'.split()},
          **{x: 'cmpi' for x in ('cmpwi', 'cmpdi')}, **{x: 'cmpli' for x in ('cmplwi', 'cmpldi')},
          **{x: 'cmp' for x in ('cmpw', 'cmpd')}, **{x: 'cmpl' for x in ('cmplw', 'cmpld')},
          **{x: 'mtspr' for x in ('mtctr', 'mtlr')}, **{x: 'mfspr' for x in ('mfctr', 'mflr')},
          **{'b' + c: 'bc' for c in 'eq ne lt le gt ge so ns un nu'.split()}}
CC = {'e': 'beq', 'ne': 'bne', 'l': 'blt', 'le': 'ble', 'g': 'bgt', 'ge': 'bge'}


def listed(mn):
    """The base name of a listing mnemonic: slwi. -> rlwinm., beq -> bc, vspltw128 -> vspltw."""
    dot = '.' if mn.endswith('.') else ''
    mn = mn.rstrip('.')
    if mn[:2] == 'tw' and mn != 'tw':
        return 'twi' if mn.endswith('i') else 'tw'
    return vmx_base(re.sub(r'^(v.*|[sl]tv.*|lv.*|stv.*)128$', r'\1', LISTED.get(mn, mn))) + dot


# c2scope: one c2 opcode is emitted as the AltiVec form or the VMX128 one by its registers, and four VMX128 forms have
# names of their own (vcsxwfp128 is vcfsx with vr32 and up): the AltiVec name for both
VMX128_NAMES = {'vcsxwfp': 'vcfsx', 'vcuxwfp': 'vcfux', 'vcfpsxws': 'vctsxs', 'vcfpuxws': 'vctuxs'}


def vmx_base(mn):
    return VMX128_NAMES.get(mn, mn)


TEXT_NAMES = {'cmpw': 'cmp', 'cmpwi': 'cmpi', 'cmplw': 'cmpl', 'cmplwi': 'cmpli', 'mflr': 'mfspr', 'tw': 'twi',
              'addi_281': 'lea', 'lis_285': 'lau', 'addi_286': 'lal', 'subfe_28a': 'lcarry', 'op282': 'loffs'}


def traced_name(node):
    """c2's own name of a node's opcode. A text-only trace has c2scope's name, or opNNN where it has none."""
    if node.op in NAMES:
        return TEXT_NAMES.get(NAMES[node.op], NAMES[node.op])     # c2scope's table names some as the listing does
    if node.text is None:                                       # an opcode the build table does not name: no listing
        return 'op%x' % node.op                                 # mnemonic is equal to it (kind() says 'unknown')
    mn = node.text.split()[0]
    if mn in TEXT_NAMES:
        return TEXT_NAMES[mn]
    return NAMES.get(int(mn[2:], 16), mn) if re.fullmatch(r'op[0-9a-f]{1,3}', mn) else mn


REG = re.compile(r'(?:(r|fp|vr|cr)(\d+)|(sp|ctr|lr))(?:=[^\s:]*)?:[0-9a-f]+$')


def reg(tok):
    m = REG.match(tok)
    if not m:
        return None
    return 'r1' if m[3] == 'sp' else m[3] or {'fp': 'fr'}.get(m[1], m[1]) + m[2]


Ops = namedtuple('Ops', 'dst src mem const name extra')


def operands(text):
    """The trace text of a node, split: registers written and read, [memory operand], constants, a plain name
    (frame slot, variable or global), and the '; s0=... cc=...' suffix."""
    body, _, tail = text.partition('|')[2].partition(' ; ')
    left, _, right = (' ' + body + ' ').partition(' <- ')
    res = dict(mem=None, const=[], name=None)
    sides = []
    for side in (left, right):
        regs = []
        for tok in re.findall(r'\[[^]]*\]:[0-9a-f]+|\S+', side):
            if tok[0] == '[':
                res['mem'] = tok[1:tok.index(']')]
            elif r := reg(tok):
                regs.append(r)
            elif m := re.fullmatch(r'(-?\d+):[0-9a-f]+', tok):
                res['const'].append(int(m[1]))
            elif not re.match(r'(pas\d+|regset|ca(=\S*)?):|s0:0$|->$', tok):
                res['name'] = tok.rsplit(':', 1)[0]
        sides.append(regs)
    return Ops(*sides, res['mem'], res['const'], res['name'], dict(re.findall(r'(\w+)=(\S+)', tail)))


def numbers(i):
    """The immediate fields of an instruction, from its word; from its text for the forms not decoded here."""
    w, p = i.word, i.word >> 26
    if p in (20, 21):
        return [w >> 11 & 31, w >> 6 & 31, w >> 1 & 31]
    if p == 3:
        return [w >> 21 & 31, w & 0xFFFF]
    if p in (58, 62):
        return [w & 0xFFFC]
    if p == 30:
        return [w >> 11 & 31 | (w & 2) << 4, w >> 6 & 31 | w & 32]
    if p in (7, 8, 10, 11, 12, 13, 14, 15) or 24 <= p <= 29 or 32 <= p <= 55:
        return [w & 0xFFFF]
    return [int(x[:-1], 16) if x.endswith('h') else int(x) for x in re.findall(r'(?:^|,)(-?\d[0-9A-F]*h|-?\d+)(?=,|$)', i.ops)]


def symbol_in(i):
    """The symbol an operand of the listing names, without its offset."""
    m = re.search(r'(?:^|,)\|?([?$_A-Za-z][^,|(+]*)', re.sub(r'(?:^|(?<=,))(?:r|fr|vr|cr)\d+(?=,|$)', '', i.ops))
    return m[1] if m else None


X_FORM = re.compile(r'(l|st).*x$|l?v?(lvlx|lvrx|stvlx|stvrx|lvx|stvx|lvxl|stvxl|lvsl|lvsr)$')


def same_symbol(traced, printed):
    """The trace cuts a name at 79 characters."""
    return traced == printed or (traced and printed and len(traced) == 79 and printed.startswith(traced))


def frame_register(code):
    """The register frame slots are addressed from. Some functions set r31 to the new frame just before stwu moves r1."""
    return 'r31' if any(i.mn == 'addi' and re.match(r'r31,r1,-\d+$', i.ops) for i in code) else 'r1'


def mismatch(node, i, frame='r1'):
    """None when the instruction can be this node, else what differs. frame: the register of frame_register()."""
    name = traced_name(node)
    if SAME.get(name, vmx_base(re.sub(r'^(v.*|lv.*|stv.*)128$', r'\1', name))) != listed(i.mn):
        return 'opcode'
    if name in ('blr', 'ret', 'bctr', 'bctrl'):
        return None
    o = operands(node.text)
    sym = symbol_in(i)
    if name in ('b', 'bl'):
        want = o.extra.get('s0')                                # absent in stored traces; labels have other names there
        return 'symbol' if name == 'bl' and want and not same_symbol(want, sym) else None
    if name == 'bdnz':
        return None
    have = re.findall(r'\b(?:r|fr|vr|cr)\d+\b', i.ops)
    dst = [r for r in o.dst if r not in ('ctr', 'lr')]
    if name.endswith('.'):
        dst = [r for r in dst if not r.startswith('cr')]        # the record forms' implicit cr0 / cr6
    if name == 'bc':
        want = [r for r in o.src if r.startswith('cr')]
        if have != want and not (want == ['cr0'] and not have):
            return 'registers'
        cc = CC.get(o.extra.get('cc'))
        return 'condition' if cc and cc != i.mn else None
    if name in ('mtspr', 'mfspr'):
        spr = (o.dst if name == 'mtspr' else o.src)[:1]
        return None if spr == [i.mn[2:]] and have == (o.src if name == 'mtspr' else dst) else 'registers'
    const, disp = o.const, None
    if o.mem is not None or (o.name and re.match(r'(l|st)', name) and name not in ('lea', 'loffs', 'lau', 'lal', 'li', 'lis')):
        store = name.startswith('st')
        value, rest = (o.src[:1], o.src[1:]) if store else (dst[:1], o.src)
        if o.mem is None:
            want = value + [frame]                              # a frame slot: the base is implied, its offset is not in the trace
            if rest:
                return 'registers'
        else:
            want = value + rest
            if X_FORM.match(re.sub(r'128$', '', name)):
                want = value + ['r0'] * (len(rest) == 1) + rest
            elif m := re.fullmatch(r'(?:([^\[]*?)\+)?(?:sp|r\d+)[^+]*\+(-?\d+)', o.mem):
                disp = int(m[2])
                if m[1]:
                    if not same_symbol(m[1], sym):
                        return 'symbol'
                elif sym and not sym.endswith('$'):
                    return 'symbol'
            else:
                return 'memory operand not understood'
    elif name == 'lea':
        want = dst + [frame]
        if o.src:
            return 'registers'
        const = []                                              # c2scope: added to the slot's offset (8153's 0x282)
    elif name in ('lau', 'lal', 'loffs'):
        want = dst + o.src
        # c2scope: a function's address (8153) names its symbol in the s0= / s1= note, the operand is `s0`
        note = next((v for k, v in o.extra.items() if re.fullmatch(r's\d', k)), o.name)
        if not same_symbol(note if re.fullmatch(r's\d', o.name or '') else o.name, sym):
            return 'symbol'
    elif name in ('lcarry', 'vmr', 'vmr128'):
        want = dst + o.src * 2
    elif name in ('rlwimi', 'rldimi', 'vrlimi128'):
        if o.src[-1:] == dst[:1] and o.src[:1] != dst[:1]:      # c2scope: 8153 lists the written source last
            want = dst[:1] + o.src[:-1]
        elif o.src[:1] != dst[:1]:                              # the source is sometimes listed as written as well
            return 'registers'
        else:
            want = dst[:1] + o.src[1:]
    elif re.match(r'v(n?m)(add|sub)c?fp', name) and len(o.src) == 3:
        want = dst + [o.src[0], o.src[2], o.src[1]]             # the listing has the encoding's order: d, a, c, b
    elif name in ('vspltisw', 'vspltisw128'):
        # the listing prints an unused vr0 (c2scope: 8153's does not, `vr63,0`)
        want = dst + ['vr0'] * (i.mn.endswith('128') and have[1:] == ['vr0'])
    elif name in ('mfocrf', 'mfcr'):
        want = dst
    elif name in ('lwsync', 'mftb'):                            # c2scope: a constant the listing does not print
        want, const = dst, []                                   # (a barrier's kind, the time base's register number)
    else:
        want = dst + o.src
        if o.name:
            return 'operand not understood'
    if have != want:
        return 'registers'
    if disp is not None:
        if (numbers(i)[-1] ^ disp) & 0xFFFC:
            return 'displacement'
        return 'displacement' if i.word >> 26 not in (58, 62) and (numbers(i)[-1] ^ disp) & 3 else None
    if const and [c & 0xFFFF for c in const] != [c & 0xFFFF for c in numbers(i)]:
        return 'immediate'
    return None


# ---------------------------------------------------------------- 4. the region in our code
Place = namedtuple('Place', 'lines how why')        # lines {lex: 0-based word} or None; how 'unique' / 'order'; why: abstention


def place(regs, code):
    """{region index: Place}. Regions in trace order, code = [Ins]."""
    out, found, frame = {}, [], frame_register(code)
    for r in regs:
        if set(r.order) != set(r.nodes) or len(r.order) != len(r.nodes):
            out[r.index] = Place(None, None, 'issue order is not the node list')
            continue
        kinds = {x: kind(n) for x, n in r.nodes.items()}
        seq = [x for x in r.order if kinds[x] != 'codeless']
        if 'unknown' in kinds.values():
            out[r.index] = Place(None, None, 'a node of unknown kind')
        elif len(seq) < 2:
            out[r.index] = Place(None, None, 'fewer than two instructions')
        else:
            at = [s for s in range(len(code) - len(seq) + 1) if all(mismatch(r.nodes[x], code[s + k], frame) is None for k, x in enumerate(seq))]
            if at:
                found.append([r.index, seq, at, len(at)])
            else:
                out[r.index] = Place(None, None, 'fits nowhere')
    nowhere = [k for k, p in out.items() if p.why == 'fits nowhere']
    if len(nowhere) > len(found):                               # a trace of other code can still fit in a common sequence
        return {**out, **{f[0]: Place(None, None, 'most of the trace does not fit this listing') for f in found}}
    # the scheduler walks the function front to back: a place that leaves no room for an earlier or later region is out
    for step in (1, -1):
        edge = None
        for f in found[::step]:
            n = len(f[1])
            f[2] = [s for s in f[2] if edge is None or (s >= edge if step > 0 else s + n <= edge)]
            if not f[2]:
                return {**out, **{g[0]: Place(None, None, 'the regions do not fit in trace order') for g in found}}
            edge = f[2][0] + n if step > 0 else f[2][-1]
    for k, seq, at, total in found:
        if len(at) == 1:
            out[k] = Place({x: at[0] + j for j, x in enumerate(seq)}, 'unique' if total == 1 else 'order', None)
        else:
            out[k] = Place(None, None, 'fits at %s places' % ('2' if len(at) == 2 else '3 or more'))
    return out


# ---------------------------------------------------------------- 5. the original's order
Verdict = namedtuple('Verdict', 'status why lines wanted pairs')    # 'same', 'reordered' or 'abstain'


def target_ok(word, at, reloc, base, addend=0):
    """Does the original's relocated word at word `at` go where our symbol says? None when the name has no address."""
    typ, sym = reloc
    m = re.match(r'\??(?:[A-Za-z]\w*?)_([0-9A-F]{8})(?:@|$)', sym)
    if not m or addend:
        return None
    addr = int(m[1], 16)
    if typ == 0x06:
        li = (word & 0x3FFFFFC) - (0x4000000 if word & 0x2000000 else 0)
        return base + 4 * at + li == addr
    if typ in (0x10, 0x11):
        return word & 0xFFFF == ((addr + 0x8000) >> 16 if typ == 0x10 else addr) & 0xFFFF
    return None


def changed_words(words, relocs, orig):
    return [i for i, (a, b) in enumerate(zip(words, orig)) if (a ^ b) & mask(relocs.get(i))]


def compare(r, p, words, relocs, orig, base):
    """The order in which the original has this region's instructions."""
    no = lambda why, lines=(): Verdict('abstain', why, sorted(lines), None, None)
    if len(words) != len(orig):
        return no('different word counts')
    if p.lines is None:
        return no('not placed: ' + p.why)
    at = {i: x for x, i in p.lines.items()}
    bad = [i for i in changed_words(words, relocs, orig) if i in at]
    # c2scope: a relocated word whose unmasked bits agree can still be another call (two `bl`s swapped differ only in
    # the displacement the mask hides): where the original's word resolves, it must reach our symbol
    for i in sorted(at):
        if i in relocs and i not in bad and words[i] != orig[i] and target_ok(
                orig[i], i, relocs[i], base, 0 if relocs[i][0] == 6 else words[i] & 0xFFFF) is False:
            return no('a relocated word has another target', [i])
    if not bad:
        return Verdict('same', None, [], list(r.order), [])
    dest = {}
    for i in bad:
        to = [j for j in bad if not (words[i] ^ orig[j]) & mask(relocs.get(i))]
        if len(to) != 1:
            return no('repeated word' if to else 'not a permutation inside the region', bad)
        dest[i] = to[0]
    if len(set(dest.values())) != len(bad):
        return no('repeated word', bad)
    if any(words[i] == words[j] and relocs.get(i) == relocs.get(j) for i in bad for j in at if i != j):
        return no('repeated word', bad)                         # its twin stayed put: which of the two moved is unknown
    for i in bad:
        if i in relocs:
            ok = target_ok(orig[dest[i]], dest[i], relocs[i], base, 0 if relocs[i][0] == 6 else words[i] & 0xFFFF)
            if not ok:
                return no('a moved relocated word cannot be checked' if ok is None else 'a moved word has another target', bad)
    new = iter(sorted(p.lines, key=lambda x: dest.get(p.lines[x], p.lines[x])))
    wanted = [next(new) if x in p.lines else x for x in r.order]        # a codeless node keeps its traced slot
    pos = {x: k for k, x in enumerate(wanted)}
    pairs = [(a, b) for a, b in combinations([x for x in r.order if x in p.lines], 2) if pos[a] > pos[b]]
    if any(y & 1 and (a, b) in pairs for a, b, y in r.edges):
        return no('the original order would break a data dependence', bad)
    return Verdict('reordered', None, bad, wanted, pairs)


# ---------------------------------------------------------------- artifacts
Case = namedtuple('Case', 'addr regions code words relocs orig base')


def align(case):
    """{region index: (Place, Verdict)}"""
    places = place(case.regions, case.code)
    return {r.index: (places[r.index], compare(r, places[r.index], case.words, case.relocs, case.orig, case.base)) for r in case.regions}


# ---------------------------------------------------------------- c2scope's data (not in the original aligner)
def extended(spec):
    """A hook spec whose IL dump is c2trace's extended one (`%+`: notes after ` ; `, s0= the call target or label,
    cc= the branch condition, and the P lines of code-less tuples), which step 3 checks symbols and conditions with."""
    return spec[:-1] + '%+' if spec.endswith('%') else spec


def emit_hook():
    """EncEmitFunc's extended IL: one I line per emitted word (labels L, code-less P), the stream ppcalign_bench reads."""
    import c2build
    cf = (c2build.get("dll") or {}).get("curfunc")
    return "@EncEmitFunc@4=g{0}>0>0>4$,g{0}>0>8>0>0x1c%+".format(cf)


def from_c2sched(regions, txt):
    """[Region] (two or more nodes) from tools/c2sched.py's parse: one Schedule run's regions and its instr_text().
    The region index is the run's region number, as c2sched and schedwant print it."""
    out = []
    for k, r in enumerate(regions):
        nodes = {t: n for t, n in r["nodes"].items() if t}
        if len(nodes) < 2:
            continue
        if k + 1 < len(regions) and set(nodes) == {t for t in regions[k + 1]["nodes"] if t}:
            continue            # 8153 schedules some regions again in the same run: the same tuples, the last emitted
        lex = {t: n["lex"] for t, n in nodes.items()}
        out.append(Region(k, {n["lex"]: Node(n["lex"], n.get("op"), txt.get(t)) for t, n in nodes.items()},
                          [lex[t] for _c, ts in r["issue"] for t in ts if t in lex],
                          [(lex[e[0]], lex[e[1]], e[3]) for e in r["edges"] if e[0] in lex and e[1] in lex]))
    return out


DUMP = re.compile(r'^\s*(?:0x)?([0-9a-fA-F]{8})\s*:?\s+([0-9a-fA-F]{8})\b')


def orig_words(path=None, func=None, image=None, va=None, size=None):
    """(words, base) of the original: `size` bytes at `va` of a game image (x360img.py pe; read flat, x360check.image),
    or a file: a /FAsc listing of `func` (base 0: a relocated word that moved cannot be checked), else rows
    `ADDRESS WORD ...` (hex; the first row's address is the base)."""
    if image:
        import x360check
        b, mem = x360check.image(image)
        data = bytes(mem[va - b: va - b + size])
        if len(data) != size or size % 4:
            raise ValueError('%#x + %d is not inside the image or not whole words' % (va, size))
        return struct.unpack('>%dI' % (size // 4), data), va
    text = open(path, errors='replace').read()
    if re.search(r'^\S+\s+PROC\b', text, re.M):
        code = listing(text, func)
        if code:
            return tuple(i.word for i in code), va or 0
    rows = [(int(m[1], 16), int(m[2], 16)) for m in map(DUMP.match, text.splitlines()) if m]
    if not rows or [a for a, _w in rows] != list(range(rows[0][0], rows[0][0] + 4 * len(rows), 4)):
        raise ValueError('%s: no listing of %s and no consecutive ADDRESS WORD rows' % (path, func))
    return tuple(w for _a, w in rows), rows[0][0]
