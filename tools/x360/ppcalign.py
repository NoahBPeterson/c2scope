#!/usr/bin/env python3
# PowerPC aligner by alliebyte (LSC4), adapted from alliebyte/c2scope research/6251/alignment (aligner.py, commit
# 0f6be228, MIT: the same license as this repository). The placing, matching and comparing rules are theirs; c2scope's
# changes are marked `c2scope:` in tools/c2rs/crates/sched/src/ppc.rs, which holds the code.
"""Place the scheduling regions of an Xbox 360 c2 trace (14.00.6251, 15.00.8153) in the emitted code, and compare
their issue order with the original's bytes. Anything that is not certain is an abstention with a reason.

The aligner is Rust (crates/sched/src/ppc.rs; schedwant.py --image uses it). This module gives its functions to the
Python tools that import it (ppcalign_bench.py, ppcorders.py, addrwhy.py). The build is C2_BUILD's (--c2).
"""
import os
import sys
from collections import namedtuple

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import c2sched  # noqa: E402

Ins = namedtuple('Ins', 'off word mn ops')
Node = namedtuple('Node', 'lex op text')            # op: number, or None for a text-only trace; text: None without IL
Region = namedtuple('Region', 'index nodes order edges')        # nodes {lex: Node}, order [lex], edges [(lex, lex, type)]
Place = namedtuple('Place', 'lines how why')        # lines {lex: 0-based word} or None; how 'unique' / 'order'; why: abstention
Verdict = namedtuple('Verdict', 'status why lines wanted pairs')    # 'same', 'reordered' or 'abstain'
Case = namedtuple('Case', 'addr regions code words relocs orig base')

_call = c2sched.call


def _node(n):
    return n._asdict()


def _region(r):
    return dict(index=r.index, nodes={x: _node(n) for x, n in r.nodes.items()}, order=list(r.order),
                edges=[list(e) for e in r.edges])


def _code(code):
    return [i._asdict() for i in code]


def _place(p):
    return Place(None if p['lines'] is None else {int(x): i for x, i in p['lines'].items()}, p['how'], p['why'])


def _verdict(v):
    return Verdict(v['status'], v['why'], v['lines'], v['wanted'],
                   None if v['pairs'] is None else [tuple(x) for x in v['pairs']])


def _words(words, relocs, orig, base):
    return dict(words=list(words), relocs={k: list(v) for k, v in relocs.items()}, orig=list(orig), base=base)


def listing(text, func):
    """The instructions of one function of a /FAsc listing; ValueError on a row that cannot be read."""
    return [Ins(**i) for i in _call('ppc_listing', text=text, func=func)]


def coff(path, func):
    """(words, {word index: (relocation type, symbol)}) of the function in a PowerPC object."""
    words, rel = _call('ppc_coff', path=os.path.abspath(path), func=func)
    return words, {int(k): tuple(v) for k, v in rel.items()}


def orig_words(path=None, func=None, image=None, va=None, size=None):
    """(words, base) of the original: `size` bytes at `va` of a game image, or a listing / `ADDRESS WORD` file."""
    words, base = _call('ppc_orig_words', path=path and os.path.abspath(path), func=func,
                        image=image and os.path.abspath(image), va=va, size=size)
    return words, base


def mask(reloc):
    """The bits of a word that are not filled in by the linker."""
    return _call('ppc_mask', reloc=reloc and list(reloc))


def target_ok(word, at, reloc, base, addend=0):
    return _call('ppc_target_ok', word=word, at=at, reloc=list(reloc), base=base, addend=addend)


def frame_register(code):
    return _call('ppc_frame_register', code=_code(code))


def kind(node):
    """'code', 'codeless' or 'unknown'."""
    return _call('ppc_kind', node=_node(node))


def mismatch(node, i, frame='r1'):
    """None when the instruction can be this node, else what differs."""
    return _call('ppc_mismatch', node=_node(node), ins=i._asdict(), frame=frame)


def place(regs, code):
    """{region index: Place}. Regions in trace order."""
    got = _call('ppc_place', regions=[_region(r) for r in regs], code=_code(code))
    return {int(k): _place(p) for k, p in got.items()}


def compare(r, p, words, relocs, orig, base):
    """The order in which the original has this region's instructions."""
    return _verdict(_call('ppc_compare', region=_region(r), place=p._asdict(),
                          words=_words(words, relocs, orig, base)))


def align(case):
    """{region index: (Place, Verdict)}"""
    got = _call('ppc_align', case=dict(regions=[_region(r) for r in case.regions], code=_code(case.code)),
                words=_words(case.words, case.relocs, case.orig, case.base))
    return {int(k): (_place(p), _verdict(v)) for k, (p, v) in got.items()}


def from_c2sched(regions, txt):
    """The regions of one Schedule run of c2sched.parse (with its instr_text), two or more nodes each."""
    got = _call('ppc_regions', regions=[r['raw'] for r in regions], txt=txt)
    return [Region(r['index'], {int(x): Node(**n) for x, n in r['nodes'].items()}, r['order'],
                   [tuple(e) for e in r['edges']]) for r in got]


def extended(spec):
    """A hook spec whose IL dump is c2trace's extended one (`%+`)."""
    return _call('ppc_extended', spec=spec)


def emit_hook():
    """The EncEmitFunc hook: the emitted tuple stream (ppcalign_bench.py)."""
    return _call('ppc_emit_hook')
