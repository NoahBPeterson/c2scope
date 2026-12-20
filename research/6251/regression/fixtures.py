"""Synthetic PowerPC fixtures for the 6251 alignment regression suite.

Everything here is synthetic: instruction words are encoded by the small
helpers below, listings are formatted from those words, and trace regions are
plain text in the format ``aligner.py`` / ``tools/x360/ppcalign.py`` understand.
No compiler, SDK, game image or private corpus is used.

The fixture catalog is data only.  ``harness.py`` loads an implementation,
runs every case, and compares the result with the expectations recorded here.
Expectations record the exact ``Place`` and ``Verdict`` fields, not just a
score, so a reason change is a regression too.
"""
from __future__ import annotations

from collections import namedtuple

# --------------------------------------------------------------------------- PowerPC encoders


def ppc_add(rd, ra, rb):
    """add rD,rA,rB (opcode 31, XO 266)."""
    return (31 << 26) | (rd << 21) | (ra << 16) | (rb << 11) | (266 << 1)


def ppc_xor(ra, rs, rb):
    """xor rA,rS,rB (opcode 31, XO 316)."""
    return (31 << 26) | (rs << 21) | (ra << 16) | (rb << 11) | (316 << 1)


def ppc_addi(rd, ra, imm):
    """addi rD,rA,SIMM (opcode 14)."""
    return (14 << 26) | (rd << 21) | (ra << 16) | (imm & 0xFFFF)


def ppc_li(rd, imm):
    """li rD,SIMM: addi rD,0,SIMM."""
    return ppc_addi(rd, 0, imm)


def ppc_lis(rd, imm):
    """lis rD,SIMM (opcode 15)."""
    return (15 << 26) | (rd << 21) | (imm & 0xFFFF)


def ppc_ori(ra, rs, imm):
    """ori rA,rS,UIMM (opcode 24)."""
    return (24 << 26) | (rs << 21) | (ra << 16) | (imm & 0xFFFF)


def ppc_andi(ra, rs, imm):
    """andi. rA,rS,UIMM (opcode 28)."""
    return (28 << 26) | (rs << 21) | (ra << 16) | (imm & 0xFFFF)


def ppc_lwz(rd, ra, disp):
    """lwz rD,d(rA) (opcode 32)."""
    return (32 << 26) | (rd << 21) | (ra << 16) | (disp & 0xFFFF)


def ppc_stw(rs, ra, disp):
    """stw rS,d(rA) (opcode 36)."""
    return (36 << 26) | (rs << 21) | (ra << 16) | (disp & 0xFFFF)


def ppc_rlwinm(ra, rs, sh, mb, me):
    """rlwinm rA,rS,SH,MB,ME (opcode 21)."""
    return (21 << 26) | (rs << 21) | (ra << 16) | (sh << 11) | (mb << 6) | (me << 1)


def ppc_rlwimi(ra, rs, sh, mb, me):
    """rlwimi rA,rS,SH,MB,ME (opcode 20)."""
    return (20 << 26) | (rs << 21) | (ra << 16) | (sh << 11) | (mb << 6) | (me << 1)


def ppc_cmpwi(ra, imm):
    """cmpwi cr0,rA,SIMM (opcode 11, crfD=0, L=0)."""
    return (11 << 26) | (ra << 16) | (imm & 0xFFFF)


def ppc_bc(bo, bi, bd=4):
    """bc BO,BI,BD (opcode 16)."""
    return (16 << 26) | (bo << 21) | (bi << 16) | (bd & 0xFFFC)


PPC_BEQ = ppc_bc(12, 2)
PPC_BNE = ppc_bc(4, 2)
PPC_BLT = ppc_bc(12, 0)
PPC_BGE = ppc_bc(4, 0)
PPC_BGT = ppc_bc(12, 1)
PPC_BLE = ppc_bc(4, 1)
PPC_BLR = 0x4E800020
PPC_LWSYNC = 0x7C2004AC
PPC_MFTB = 0x7C6C42E6
PPC_VSPLTISW = 0x10210C00      # opcode 4: immediates are read from the listing text


def ppc_bl(disp_bytes, lk=True):
    """b/bl: opcode 18, relative displacement in bytes (multiple of 4)."""
    return (18 << 26) | (disp_bytes & 0x03FFFFFC) | (1 if lk else 0)


def bl_to(addr, pc, lk=True):
    """A branch-and-link word at ``pc`` that reaches ``addr``."""
    return ppc_bl(addr - pc, lk)


# --------------------------------------------------------------------------- listing and trace builders

InsRow = namedtuple("InsRow", "word mn ops")


def row(word, mn, ops=""):
    return InsRow(word, mn, ops)


def listing_text(func, rows):
    """A minimal /FAsc-style listing (5-digit offset, 8-digit word, mnemonic, operands)."""
    out = [func + " PROC"]
    for i, r in enumerate(rows):
        line = "  %05x\t%08x\t%s" % (4 * i, r.word, r.mn)
        if r.ops:
            line += " " + r.ops
        out.append(line)
    out.append(func + " ENDP")
    return "\n".join(out) + "\n"


class NodeSpec:
    """One trace node.  op=None makes a text-only node; op>=0x293 is code-less."""

    __slots__ = ("spec",)

    def __init__(self, lex, op, text):
        self.spec = (lex, op, text)

    def build(self, module):
        lex, op, text = self.spec
        return module.Node(lex, op, text)


def text_node(lex, mn, body="", extra=""):
    """A text-only node (op=None): the form stored schedules and the public example use."""
    text = "%s |%s" % (mn, (" " + body) if body else "")
    if extra:
        text += " ; " + extra
    return NodeSpec(lex, None, text)


def numeric_node(lex, op, mn, body="", extra=""):
    """A numeric-opcode node, as c2trace regions() produces."""
    text = "%s |%s" % (mn, (" " + body) if body else "")
    if extra:
        text += " ; " + extra
    return NodeSpec(lex, op, text)


def codeless_marker(lex, op=0x293, text=None):
    """A code-less node: keeps its issue slot, is never matched to a word."""
    return NodeSpec(lex, op, text)


class RegionSpec:
    __slots__ = ("index", "nodes", "order", "edges")

    def __init__(self, index, nodes, order=None, edges=()):
        self.index = index
        self.nodes = list(nodes)
        self.order = list(order) if order is not None else [n.spec[0] for n in nodes]
        self.edges = list(edges)

    def build(self, module):
        nodes = {}
        for n in self.nodes:
            node = n.build(module)
            nodes[node.lex] = node
        return module.Region(self.index, nodes, list(self.order), list(self.edges))

    def lexes(self):
        return [n.spec[0] for n in self.nodes]


class Expect:
    """Expected output for one region of one implementation.

    place_lines: {lex: 0-based word} or None.
    place_how:   'unique' / 'order' when placed, else None.
    place_why:   exact abstention reason when not placed, else None.
    order_*:     exact Verdict fields.  wanted/pairs are None on abstention.
    order_lines: Verdict.lines (sorted differing word indices the implementation reports).
    truth_lines: the real placement for correct/wrong/abstain accounting.
    known_wrong: True only for a documented false-placement limitation; such
                 an expectation passes when the limitation still reproduces,
                 but it is counted separately as wrong_expected_known.
    """

    __slots__ = ("place_lines", "place_how", "place_why", "order_status", "order_why",
                 "order_lines", "order_wanted", "order_pairs", "truth_lines", "known_wrong")

    def __init__(self, place_lines, place_how, place_why,
                 order_status, order_why=None, order_lines=(), order_wanted=None,
                 order_pairs=None, truth_lines=None, known_wrong=False):
        self.place_lines = None if place_lines is None else dict(place_lines)
        self.place_how = place_how
        self.place_why = place_why
        self.order_status = order_status
        self.order_why = order_why
        self.order_lines = tuple(order_lines or ())
        self.order_wanted = None if order_wanted is None else tuple(order_wanted)
        self.order_pairs = None if order_pairs is None else tuple(tuple(p) for p in order_pairs)
        self.truth_lines = (dict(self.place_lines) if self.place_lines is not None else {}) \
            if truth_lines is None else dict(truth_lines)
        self.known_wrong = bool(known_wrong)

    def as_dict(self):
        return {
            "place": {"lines": None if self.place_lines is None else
                      {str(k): v for k, v in sorted(self.place_lines.items())},
                      "how": self.place_how, "why": self.place_why},
            "order": {"status": self.order_status, "why": self.order_why,
                      "lines": list(self.order_lines),
                      "wanted": None if self.order_wanted is None else list(self.order_wanted),
                      "pairs": None if self.order_pairs is None else [list(p) for p in self.order_pairs]},
            "truth_lines": {str(k): v for k, v in sorted(self.truth_lines.items())},
            "known_wrong": self.known_wrong,
        }


class CaseSpec:
    __slots__ = ("id", "title", "category", "findings", "port_hint", "func", "rows",
                 "regions", "orig", "relocs", "base", "expect", "overrides")

    def __init__(self, id, title, category, rows, regions, expect,
                 overrides=None, orig=None, relocs=None, base=0,
                 findings=(), port_hint="", func="demo"):
        self.id = id
        self.title = title
        self.category = category
        self.findings = tuple(findings)
        self.port_hint = port_hint
        self.func = func
        self.rows = list(rows)
        self.regions = list(regions)
        self.orig = None if orig is None else tuple(orig)
        self.relocs = dict(relocs or {})
        self.base = base
        self.expect = dict(expect)
        self.overrides = dict(overrides or {})

    def words(self):
        return tuple(r.word for r in self.rows)

    def expected_for(self, impl):
        return self.overrides.get(impl, self.expect)


# --------------------------------------------------------------------------- findings catalog
# Short identifiers let the report say which documented finding each case
# covers.  These are the findings reported in research/6251/alignment/*.txt
# and docs/c2/port-x360-6251.md section 5.4.

FINDINGS = {
    "F01-codeless-slot": "A code-less node emits no word, keeps its issue slot, and is never matched.",
    "F02-unique-or-order": "A region is placed only uniquely, or once regions are kept in trace order without overlap.",
    "F03-permutation-only": "Only a plain permutation inside the placed region is a reorder; otherwise abstain.",
    "F04-relocations": "Relocated fields are masked; moved relocated words must resolve to the traced target.",
    "F05-unmoved-reloc-target": "c2scope: an unmoved relocated word that resolves to another target abstains.",
    "F06-dependence": "A reversal that turns round a data-dependence edge (type & 1) abstains.",
    "F07-repeated-words": "Repeated words, including a twin that stayed put, abstain as ambiguous.",
    "F08-word-count": "A different word count abstains before comparison.",
    "F09-region-alone-limit": "Known limitation: a damaged/foreign trace placed alone can falsely fit; with its function it abstains.",
    "F10-code-doubled": "Doubling the code makes every region ambiguous and abstains.",
    "F11-most-trace": "When more regions fit nowhere than fit, a fitting region is also abstained as most-of-trace.",
    "F12-trace-order-conflict": "Regions that fit only in the opposite trace order abstain as a trace-order conflict.",
    "F13-build-boundary": "The code-less boundary and opcode names come from the selected build table (0x293 on 6251, 0x295 on 8153).",
    "F14-8153-listing-forms": "c2scope: 8153 listing forms (vspltisw128, rlwimi order, lwsync/mftb constants, s0 symbol notes).",
    "F15-symbol-truncation": "The trace cuts symbols at 79 characters; a printed symbol that starts with the 79-char trace name matches.",
    "F16-mismatch-reasons": "Node/instruction mismatches name opcode, registers, immediate, displacement, symbol or condition.",
    "F17-scoring-accounting": "Scoring counts correct, wrong and abstention separately; original not a plain permutation abstains.",
    "F18-scoring-controls": "Synthetic controls: neighbours exchanged found, one moved further found, no WRONG on plain controls.",
}

# --------------------------------------------------------------------------- expectations helpers


def placed(lines, how="unique", status="same", why=None, wanted=None, pairs=None, lines_bad=()):
    """Expectation for a placed region."""
    return Expect(lines, how, None, status, why, lines_bad, wanted, pairs)


def abstained(place_why, order_why=None, truth=None, place_lines=None, order_lines=()):
    """Expectation for an unplaced region (place_lines None) or a placed region whose compare abstains."""
    if order_why is None:
        order_why = "not placed: " + place_why
    return Expect(place_lines, None if place_lines is None else "unique", place_why,
                  "abstain", order_why, order_lines, None, None, truth_lines=truth)


def make_cases():
    cases = []

    # ================================================================ A. core positive cases
    # Classic public example: add, code-less marker, xor; original reversed.
    rows = [row(ppc_add(3, 4, 5), "add", "r3,r4,r5"),
            row(ppc_xor(6, 7, 8), "xor", "r6,r7,r8")]
    nodes = {1: text_node(1, "add", "r3:1004 <- r4:1004 r5:1004"),
             2: codeless_marker(2, 0x293, None),
             3: text_node(3, "xor", "r6:1004 <- r7:1004 r8:1004")}
    region = RegionSpec(0, list(nodes.values()), [1, 2, 3], [])
    words = tuple(r.word for r in rows)
    exp = {0: Expect({1: 0, 3: 1}, "unique", None, "reordered", None, (0, 1),
                     (3, 2, 1), ((1, 3),), {1: 0, 3: 1})}
    cases.append(CaseSpec(
        "core_swap_around_codeless", "two words reversed around a code-less marker", "positive",
        rows, [region], exp, orig=words[::-1], findings=("F01-codeless-slot", "F03-permutation-only"),
        port_hint="place() skips kind=='codeless'; compare() remaps only placed lexes and leaves marker 2 in slot 1.",
    ))
    cases.append(CaseSpec(
        "core_same_order", "original equals our words: same order", "positive",
        rows, [region],
        {0: Expect({1: 0, 3: 1}, "unique", None, "same", None, (), (1, 2, 3), ())},
        orig=words, findings=("F01-codeless-slot",),
        port_hint="compare() returns same with wanted=issue order and no differing lines before pairing.",
    ))
    cases.append(CaseSpec(
        "core_text_only_trace", "text-only nodes (no opcode numbers) place and reorder", "positive",
        rows, [region], exp, orig=words[::-1],
        overrides={"ppcalign": exp}, findings=("F01-codeless-slot",),
        port_hint="Text-only Node(op=None,text=...) uses traced_name() from mnemonic; op is not needed for code nodes.",
    ))

    # Two plain code words reversed (no marker).
    rows2 = [row(ppc_add(3, 4, 5), "add", "r3,r4,r5"),
             row(ppc_xor(6, 7, 8), "xor", "r6,r7,r8")]
    r2 = RegionSpec(0, [text_node(1, "add", "r3:1004 <- r4:1004 r5:1004"),
                        text_node(2, "xor", "r6:1004 <- r7:1004 r8:1004")], [1, 2], [])
    cases.append(CaseSpec(
        "core_two_words_reversed", "two-instruction region, original reversed", "positive",
        rows2, [r2],
        {0: Expect({1: 0, 2: 1}, "unique", None, "reordered", None, (0, 1), (2, 1), ((1, 2),))},
        orig=tuple(r.word for r in rows2)[::-1], findings=("F03-permutation-only",),
        port_hint="All differing words inside the region must map bijectively to original words.",
    ))

    # One instruction moved two places: pairs cover all crossed lexes.
    rows4 = [row(ppc_add(3, 4, 5), "add", "r3,r4,r5"),
             row(ppc_xor(6, 7, 8), "xor", "r6,r7,r8"),
             row(ppc_andi(9, 10, 0x1F), "andi.", "r9,r10,31"),
             row(ppc_ori(11, 12, 18), "ori", "r11,r12,18")]
    nodes4 = [text_node(1, "add", "r3:1004 <- r4:1004 r5:1004"),
              text_node(2, "xor", "r6:1004 <- r7:1004 r8:1004"),
              text_node(3, "andi.", "r9:1004 <- r10:1004 31:0"),
              text_node(4, "ori", "r11:1004 <- r12:1004 18:0")]
    r4 = RegionSpec(0, nodes4, [1, 2, 3, 4], [])
    w4 = tuple(r.word for r in rows4)
    # move word 0 to index 2: [B, C, A, D]
    moved = (w4[1], w4[2], w4[0], w4[3])
    cases.append(CaseSpec(
        "core_one_moved_further", "one instruction moved two places: all crossed pairs reported", "positive",
        rows4, [r4],
        {0: Expect({1: 0, 2: 1, 3: 2, 4: 3}, "unique", None, "reordered", None, (0, 1, 2),
                   (2, 3, 1, 4), ((1, 2), (1, 3)))},
        orig=moved, findings=("F03-permutation-only", "F18-scoring-controls"),
        port_hint="pairs is every pair of placed lexes whose order reversed, not only adjacent transpositions.",
    ))

    # Placement by trace order: each region alone fits twice, together once.
    # Code is A B X X A B.  Both regions trace the same two words (A,B): each alone fits at 0 and 4.
    # Trace order keeps region 0 on the earliest copy and region 1 on the latest one.
    rows_ord = [row(ppc_add(3, 4, 5), "add", "r3,r4,r5"),          # A
                row(ppc_xor(6, 7, 8), "xor", "r6,r7,r8"),          # B
                row(ppc_addi(11, 12, 7), "addi", "r11,r12,7"),     # X
                row(ppc_addi(11, 12, 7), "addi", "r11,r12,7"),     # X
                row(ppc_add(3, 4, 5), "add", "r3,r4,r5"),          # A
                row(ppc_xor(6, 7, 8), "xor", "r6,r7,r8")]          # B
    nodes_ord0 = [text_node(1, "add", "r3:1004 <- r4:1004 r5:1004"),
                  text_node(2, "xor", "r6:1004 <- r7:1004 r8:1004")]
    nodes_ord1 = [text_node(3, "add", "r3:1004 <- r4:1004 r5:1004"),
                  text_node(4, "xor", "r6:1004 <- r7:1004 r8:1004")]
    r_ord0 = RegionSpec(0, nodes_ord0, [1, 2], [])
    r_ord1 = RegionSpec(1, nodes_ord1, [3, 4], [])
    w_ord = tuple(r.word for r in rows_ord)
    exp_ord = {0: Expect({1: 0, 2: 1}, "order", None, "same", None, (), (1, 2), ()),
               1: Expect({3: 4, 4: 5}, "order", None, "same", None, (), (3, 4), ())}
    cases.append(CaseSpec(
        "placement_by_trace_order", "two individually ambiguous regions placed uniquely in trace order", "edge",
        rows_ord, [r_ord0, r_ord1], exp_ord, orig=w_ord,
        findings=("F02-unique-or-order",),
        port_hint="place() forward filter uses earliest candidate; backward filter uses latest; how becomes 'order' when total>1.",
    ))
    cases.append(CaseSpec(
        "placement_ambiguous_two_places", "single region fitting at two places abstains", "abstention",
        rows_ord, [r_ord0],
        {0: abstained("fits at 2 places", truth={1: 0, 2: 1})},
        orig=w_ord, findings=("F02-unique-or-order", "F07-repeated-words"),
        port_hint="Return why='fits at 2 places' (mapped to reason_code AMBIGUOUS_TWO_PLACES); no lines.",
    ))

    # Three copies -> 'fits at 3 or more places'
    rows_amp = [row(ppc_add(3, 4, 5), "add", "r3,r4,r5"),
                row(ppc_xor(6, 7, 8), "xor", "r6,r7,r8")] * 3
    r_amp = RegionSpec(0, [text_node(1, "add", "r3:1004 <- r4:1004 r5:1004"),
                           text_node(2, "xor", "r6:1004 <- r7:1004 r8:1004")], [1, 2], [])
    cases.append(CaseSpec(
        "placement_ambiguous_three_or_more", "single region fitting at three places abstains", "abstention",
        rows_amp, [r_amp],
        {0: abstained("fits at 3 or more places", truth={1: 0, 2: 1})},
        orig=tuple(r.word for r in rows_amp), findings=("F02-unique-or-order",),
        port_hint="Ambiguity counts collapse to 'fits at 2 places' / 'fits at 3 or more places'.",
    ))
    cases.append(CaseSpec(
        "code_doubled_abstains", "code doubled: nothing can be told apart", "negative_control",
        rows2 + rows2, [r2],
        {0: abstained("fits at 2 places", truth={1: 0, 2: 1})},
        orig=tuple(r.word for r in rows2) * 2, findings=("F10-code-doubled",),
        port_hint="place([r], code+code) must not choose the first copy.",
    ))

    # Frame register r31 detection.
    rows_r31 = [row(ppc_addi(31, 1, -16), "addi", "r31,r1,-16"),
                row(ppc_lwz(3, 31, -8), "lwz", "r3,-8(r31)"),
                row(ppc_add(3, 3, 4), "add", "r3,r3,r4")]
    r_r31 = RegionSpec(0, [text_node(1, "lwz", "r3:1004 <- local:0"),
                           text_node(2, "add", "r3:1004 <- r3:1004 r4:1004")], [1, 2], [])
    cases.append(CaseSpec(
        "match_frame_register_r31", "frame slots addressed from r31 when addi r31,r1,-N sets a frame", "positive",
        rows_r31, [r_r31],
        {0: Expect({1: 1, 2: 2}, "unique", None, "same", None, (), (1, 2), ())},
        orig=tuple(r.word for r in rows_r31), findings=("F16-mismatch-reasons",),
        port_hint="frame_register(code) picks r31 if any 'addi r31,r1,-N' row; frame-slot loads are compared without displacement.",
    ))
    rows_r1 = [row(ppc_lwz(3, 1, 8), "lwz", "r3,8(r1)"),
               row(ppc_add(3, 3, 4), "add", "r3,r3,r4")]
    cases.append(CaseSpec(
        "match_frame_register_r1", "frame slots addressed from r1 by default", "positive",
        rows_r1, [r_r31],
        {0: Expect({1: 0, 2: 1}, "unique", None, "same", None, (), (1, 2), ())},
        orig=tuple(r.word for r in rows_r1), findings=("F16-mismatch-reasons",),
        port_hint="Default frame register is r1.",
    ))

    # Memory operand displacement match.
    rows_mem = [row(ppc_lwz(3, 4, 8), "lwz", "r3,8(r4)"),
                row(ppc_stw(5, 6, 12), "stw", "r5,12(r6)")]
    r_mem = RegionSpec(0, [text_node(1, "lwz", "r3:1004 <- [r4+8]:0 r4:1004"),
                           text_node(2, "stw", "<- [r6+12]:0 r5:1004 r6:1004")], [1, 2], [])
    cases.append(CaseSpec(
        "match_memory_displacement", "memory operands compare displacement from the word", "positive",
        rows_mem, [r_mem],
        {0: Expect({1: 0, 2: 1}, "unique", None, "same", None, (), (1, 2), ())},
        orig=tuple(r.word for r in rows_mem), findings=("F16-mismatch-reasons",),
        port_hint="[base+disp] parses disp; numbers(word) last field compared with disp (0xFFFC mask, then low 2 bits).",
    ))
    # Wrong displacement -> fits nowhere (mismatch reason 'displacement').
    rows_membad = [row(ppc_lwz(3, 4, 12), "lwz", "r3,12(r4)"),
                   row(ppc_stw(5, 6, 12), "stw", "r5,12(r6)")]
    cases.append(CaseSpec(
        "mismatch_displacement_fits_nowhere", "changed displacement does not match the trace", "abstention",
        rows_membad, [r_mem],
        {0: abstained("fits nowhere", truth={1: 0, 2: 1})},
        orig=tuple(r.word for r in rows_membad), findings=("F16-mismatch-reasons",),
        port_hint="mismatch() returns 'displacement' when (word_disp ^ traced_disp) & 0xFFFC != 0.",
    ))

    # Immediate match and mismatch.
    rows_imm = [row(ppc_addi(3, 4, 7), "addi", "r3,r4,7"),
                row(ppc_ori(5, 6, 18), "ori", "r5,r6,18")]
    r_imm = RegionSpec(0, [text_node(1, "addi", "r3:1004 <- r4:1004 7:0"),
                           text_node(2, "ori", "r5:1004 <- r6:1004 18:0")], [1, 2], [])
    cases.append(CaseSpec(
        "match_immediates", "immediate fields compared against the trace constants", "positive",
        rows_imm, [r_imm],
        {0: Expect({1: 0, 2: 1}, "unique", None, "same", None, (), (1, 2), ())},
        orig=tuple(r.word for r in rows_imm), findings=("F16-mismatch-reasons",),
        port_hint="const values compare modulo 0xFFFF against numbers(word); addi/opcode3 includes register+imm.",
    ))
    rows_immbad = [row(ppc_addi(3, 4, 8), "addi", "r3,r4,8"),
                   row(ppc_ori(5, 6, 18), "ori", "r5,r6,18")]
    cases.append(CaseSpec(
        "mismatch_immediate_fits_nowhere", "changed immediate does not match the trace", "abstention",
        rows_immbad, [r_imm],
        {0: abstained("fits nowhere", truth={1: 0, 2: 1})},
        orig=tuple(r.word for r in rows_immbad), findings=("F16-mismatch-reasons",),
        port_hint="mismatch() returns 'immediate' on const mismatch; placement reports only 'fits nowhere'.",
    ))

    # Branch condition match and mismatch.
    rows_cond = [row(PPC_BEQ, "beq", "0x10"),
                 row(ppc_addi(3, 4, 1), "addi", "r3,r4,1")]
    r_cond = RegionSpec(0, [text_node(1, "bc", "<- cr0:1004", "cc=e"),
                            text_node(2, "addi", "r3:1004 <- r4:1004 1:0")], [1, 2], [])
    cases.append(CaseSpec(
        "match_branch_condition", "branch condition compares the cc note with the listing mnemonic", "positive",
        rows_cond, [r_cond],
        {0: Expect({1: 0, 2: 1}, "unique", None, "same", None, (), (1, 2), ())},
        orig=tuple(r.word for r in rows_cond), findings=("F16-mismatch-reasons",),
        port_hint="bc: src must contain the crN from operands (cr0 may be omitted in listing); CC[cc] must equal listed mnemonic.",
    ))
    rows_condbad = [row(PPC_BNE, "bne", "0x10"),
                    row(ppc_addi(3, 4, 1), "addi", "r3,r4,1")]
    cases.append(CaseSpec(
        "mismatch_branch_condition", "wrong branch condition does not match the trace", "abstention",
        rows_condbad, [r_cond],
        {0: abstained("fits nowhere", truth={1: 0, 2: 1})},
        orig=tuple(r.word for r in rows_condbad), findings=("F16-mismatch-reasons",),
        port_hint="mismatch() returns 'condition' when cc maps to a different listed branch mnemonic.",
    ))

    # Branch symbol check on bl / b? mismatch checks symbol only for name=='bl'.
    rows_blsym = [row(bl_to(0x82001000, 0x82000000), "bl", "foo_82001000"),
                  row(ppc_add(3, 4, 5), "add", "r3,r4,r5")]
    r_blsym = RegionSpec(0, [text_node(1, "bl", "<- ", "s0=foo_82001000"),
                             text_node(2, "add", "r3:1004 <- r4:1004 r5:1004")], [1, 2], [])
    cases.append(CaseSpec(
        "match_bl_symbol_note", "bl compares its s0 note symbol with the listing symbol", "positive",
        rows_blsym, [r_blsym],
        {0: Expect({1: 0, 2: 1}, "unique", None, "same", None, (), (1, 2), ())},
        orig=tuple(r.word for r in rows_blsym), findings=("F16-mismatch-reasons",),
        port_hint="For b/bl mismatch checks s0 only on bl; symbol_in strips register operands first.",
    ))
    rows_blsymbad = [row(bl_to(0x82001000, 0x82000000), "bl", "other_82002000"),
                     row(ppc_add(3, 4, 5), "add", "r3,r4,r5")]
    cases.append(CaseSpec(
        "mismatch_bl_symbol", "wrong call symbol does not match the trace", "abstention",
        rows_blsymbad, [r_blsym],
        {0: abstained("fits nowhere", truth={1: 0, 2: 1})},
        orig=tuple(r.word for r in rows_blsymbad), findings=("F16-mismatch-reasons",),
        port_hint="mismatch() returns 'symbol' when traced s0 differs from listing symbol.",
    ))

    # Symbol truncated at 79 chars.
    sym79 = "s" * 79
    sym90 = sym79 + "EXTRA11111"
    rows_sym = [row(ppc_lis(3, 0x1234), "lis", "r3," + sym90),
                row(ppc_add(3, 3, 4), "add", "r3,r3,r4")]
    r_sym = RegionSpec(0, [text_node(1, "lau", "r3:1004 <- " + sym79 + ":0"),
                           text_node(2, "add", "r3:1004 <- r3:1004 r4:1004")], [1, 2], [])
    cases.append(CaseSpec(
        "symbol_truncated_at_79", "79-character trace symbol matches a longer printed symbol", "edge",
        rows_sym, [r_sym],
        {0: Expect({1: 0, 2: 1}, "unique", None, "same", None, (), (1, 2), ())},
        orig=tuple(r.word for r in rows_sym), findings=("F15-symbol-truncation",),
        port_hint="same_symbol(traced, printed) accepts traced==printed or len(traced)==79 and printed.startswith(traced).",
    ))

    # ================================================================ B. core abstentions
    rows3 = [row(ppc_add(3, 4, 5), "add", "r3,r4,r5"),
             row(ppc_xor(6, 7, 8), "xor", "r6,r7,r8"),
             row(ppc_addi(9, 10, 1), "addi", "r9,r10,1")]
    w3 = tuple(r.word for r in rows3)
    n3 = [text_node(1, "add", "r3:1004 <- r4:1004 r5:1004"),
          codeless_marker(2, 0x293, None),
          text_node(3, "xor", "r6:1004 <- r7:1004 r8:1004")]
    r3 = RegionSpec(0, n3, [1, 2, 3], [])
    cases.append(CaseSpec(
        "abstain_unknown_node_kind_numeric", "numeric opcode above machine range and unknown to the table: unknown kind", "abstention",
        rows3, [RegionSpec(0, [n3[0], codeless_marker(2, 0x284, "op284 0 0 | ?"), n3[2]], [1, 2, 3], [])],
        {0: abstained("a node of unknown kind", truth={1: 0, 3: 1})},
        orig=w3, findings=("F13-build-boundary",),
        port_hint="kind(): op < PSEUDO but missing from NAMES (or text None) => 'unknown'; region abstains before matching.",
    ))
    cases.append(CaseSpec(
        "abstain_unknown_node_kind_text", "text-only node with no text cannot be classified", "abstention",
        rows3, [RegionSpec(0, [n3[0], NodeSpec(2, None, None), n3[2]], [1, 2, 3], [])],
        {0: abstained("a node of unknown kind", truth={1: 0, 3: 1})},
        orig=w3, findings=("F13-build-boundary",),
        port_hint="Text-only '?'/None node is unknown: do not guess whether it emits a word.",
    ))
    cases.append(CaseSpec(
        "abstain_fewer_than_two", "one code node plus a code-less marker is fewer than two instructions", "abstention",
        rows3, [RegionSpec(0, [n3[0], codeless_marker(2, 0x293, None)], [1, 2], [])],
        {0: abstained("fewer than two instructions", truth={1: 0})},
        orig=w3, findings=("F01-codeless-slot",),
        port_hint="Code-less nodes are dropped from seq before the len(seq)<2 check.",
    ))
    for tag, order in (("missing", [1, 2]), ("extra", [1, 2, 4]), ("repeated", [1, 1, 3])):
        cases.append(CaseSpec(
            "abstain_issue_order_" + tag, "issue order is not the node list (%s)" % tag, "abstention",
            rows3, [RegionSpec(0, n3, order, [])],
            {0: abstained("issue order is not the node list", truth={1: 0, 3: 1})},
            orig=w3, findings=("F02-unique-or-order",),
            port_hint="Guard: set(order)==set(nodes) and len(order)==len(nodes); otherwise abstain without matching.",
        ))
    cases.append(CaseSpec(
        "abstain_fits_nowhere", "node matches no listing window", "abstention",
        rows3, [RegionSpec(0, [text_node(1, "add", "r11:1004 <- r4:1004 r5:1004"), n3[2]], [1, 3], [])],
        {0: abstained("fits nowhere", truth={1: 0, 3: 1})},
        orig=w3, findings=("F16-mismatch-reasons",),
        port_hint="'fits nowhere' aggregates mismatch() reasons; details are not surfaced by Place.",
    ))
    cases.append(CaseSpec(
        "abstain_issue_order_single_marker", "after removing code-less nodes only one instruction remains", "abstention",
        rows3, [RegionSpec(0, [n3[0], codeless_marker(2, 0x293, None), codeless_marker(3, 0x2F5, "op2f5 0 0 | P")],
                          [1, 2, 3], [])],
        {0: abstained("fewer than two instructions", truth={1: 0})},
        orig=w3, findings=("F01-codeless-slot", "F13-build-boundary"),
        port_hint="op 0x2f5 (OPUSERLABEL / pseudo) is past the boundary and emits nothing.",
    ))

    # Traces of other code: more regions fit nowhere than fit -> fitting region abstains most-of-trace.
    r_good = RegionSpec(0, [text_node(1, "add", "r3:1004 <- r4:1004 r5:1004"),
                            text_node(2, "xor", "r6:1004 <- r7:1004 r8:1004")], [1, 2], [])
    r_bad1 = RegionSpec(1, [text_node(3, "addi", "r11:1004 <- r12:1004 99:0"),
                            text_node(4, "addi", "r13:1004 <- r14:1004 98:0")], [3, 4], [])
    r_bad2 = RegionSpec(2, [text_node(5, "ori", "r15:1004 <- r16:1004 97:0"),
                            text_node(6, "ori", "r17:1004 <- r18:1004 96:0")], [5, 6], [])
    cases.append(CaseSpec(
        "abstain_most_of_trace_does_not_fit", "more regions fit nowhere than fit: the fitting region also abstains", "abstention",
        rows3, [r_good, r_bad1, r_bad2],
        {0: abstained("most of the trace does not fit this listing", truth={1: 0, 2: 2}),
         1: abstained("fits nowhere", truth={}),
         2: abstained("fits nowhere", truth={})},
        orig=w3, findings=("F11-most-trace", "F09-region-alone-limit"),
        port_hint="After scanning, if len(nowhere) > len(found), overwrite every found region with this reason.",
    ))

    # Regions fit only in the opposite trace order.
    r_lo = RegionSpec(0, [text_node(1, "xor", "r6:1004 <- r7:1004 r8:1004"),
                          text_node(2, "addi", "r9:1004 <- r10:1004 1:0")], [1, 2], [])
    r_hi = RegionSpec(1, [text_node(3, "add", "r3:1004 <- r4:1004 r5:1004"),
                          text_node(4, "ori", "r9:1004 <- r10:1004 1:0")], [3, 4], [])
    # Build code with words [add, xor, addi, ori] so r_lo fits at 1..2 and r_hi at 0..1? overlap; use cleaner code.
    rows_tc = [row(ppc_add(3, 4, 5), "add", "r3,r4,r5"),
               row(ppc_xor(6, 7, 8), "xor", "r6,r7,r8"),
               row(ppc_addi(9, 10, 1), "addi", "r9,r10,1"),
               row(ppc_ori(9, 10, 1), "ori", "r9,r10,1")]
    w_tc = tuple(r.word for r in rows_tc)
    # r_tc0 matches words 2..3 (addi, ori); r_tc1 matches words 0..1 (add, xor). Trace lists r_tc0 first.
    r_tc0 = RegionSpec(0, [text_node(1, "addi", "r9:1004 <- r10:1004 1:0"),
                           text_node(2, "ori", "r9:1004 <- r10:1004 1:0")], [1, 2], [])
    r_tc1 = RegionSpec(1, [text_node(3, "add", "r3:1004 <- r4:1004 r5:1004"),
                           text_node(4, "xor", "r6:1004 <- r7:1004 r8:1004")], [3, 4], [])
    cases.append(CaseSpec(
        "abstain_trace_order_conflict", "regions fit only in the opposite trace order: conflict", "abstention",
        rows_tc, [r_tc0, r_tc1],
        {0: abstained("the regions do not fit in trace order", truth={1: 2, 2: 3}),
         1: abstained("the regions do not fit in trace order", truth={3: 0, 4: 1})},
        orig=w_tc, findings=("F12-trace-order-conflict", "F02-unique-or-order"),
        port_hint="Forward sweep requires next region start >= previous end; failure abstains every found region.",
    ))

    # Word count mismatch (placement still succeeds, compare abstains).
    cases.append(CaseSpec(
        "abstain_word_count_short", "original has fewer words: different word counts", "abstention",
        rows3, [r3],
        {0: abstained(None, "different word counts", truth={1: 0, 3: 1}, place_lines={1: 0, 3: 1})},
        orig=w3[:-1], findings=("F08-word-count",),
        port_hint="compare(): check len(words)==len(orig) first; placement is reported separately and stays valid.",
    ))
    cases.append(CaseSpec(
        "abstain_word_count_long", "original has more words: different word counts", "abstention",
        rows3, [r3],
        {0: abstained(None, "different word counts", truth={1: 0, 3: 1}, place_lines={1: 0, 3: 1})},
        orig=w3 + (ppc_addi(1, 2, 3),), findings=("F08-word-count",),
        port_hint="Word-count check precedes the placed check? No: compare checks counts before p.lines.",
    ))

    # Different trace order -> fits nowhere? (word mismatch). Already covered.
    # ================================================================ C. comparison/relocation/dependence cases
    # register changed, not moved -> not a permutation inside region
    changed = list(w3)
    changed[1] ^= 1 << 21
    cases.append(CaseSpec(
        "abstain_one_register_changed", "one word changed, not moved: not a permutation inside the region", "negative_control",
        rows3, [r3],
        {0: abstained(None, "not a permutation inside the region",
                      truth={1: 0, 3: 1}, place_lines={1: 0, 3: 1}, order_lines=(1,))},
        orig=tuple(changed), findings=("F03-permutation-only", "F18-scoring-controls"),
        port_hint="Changed word with no matching original word in the region => compare abstains with bad word indices.",
    ))
    # dependence turned round (edge type 1 / bit 0)
    rd = RegionSpec(0, n3, [1, 2, 3], [(1, 3, 1)])
    cases.append(CaseSpec(
        "abstain_dependence_reversed", "original reversal would break a data-dependence edge", "negative_control",
        rows3, [rd],
        {0: abstained(None, "the original order would break a data dependence",
                      truth={1: 0, 3: 1}, place_lines={1: 0, 3: 1}, order_lines=(0, 1))},
        orig=(w3[1], w3[0], w3[2]), findings=("F06-dependence", "F18-scoring-controls"),
        port_hint="Edges carry type; only y & 1 (true dependence) blocks a reversal. bad word indices are still returned.",
    ))
    rd2 = RegionSpec(0, n3, [1, 2, 3], [(1, 3, 2), (1, 3, 4), (1, 3, 0x20)])
    cases.append(CaseSpec(
        "edge_dependence_non_true_types_allowed", "anti/output/memory bits in an edge type do not block reversal", "edge",
        rows3, [rd2],
        {0: Expect({1: 0, 3: 1}, "unique", None, "reordered", None, (0, 1), (3, 2, 1), ((1, 3),))},
        orig=(w3[1], w3[0], w3[2]), findings=("F06-dependence",),
        port_hint="Condition is (y & 1) and reversed pair; types 2,4,0x20 are not treated as ordering constraints here.",
    ))
    # repeated word: changed set has duplicate our words / non-permutation
    rows_dup = [row(ppc_add(3, 4, 5), "add", "r3,r4,r5"),
                row(ppc_add(3, 4, 5), "add", "r3,r4,r5"),
                row(ppc_xor(6, 7, 8), "xor", "r6,r7,r8")]
    r_dup = RegionSpec(0, [text_node(1, "add", "r3:1004 <- r4:1004 r5:1004"),
                           text_node(2, "add", "r3:1004 <- r4:1004 r5:1004"),
                           text_node(3, "xor", "r6:1004 <- r7:1004 r8:1004")], [1, 2, 3], [])
    w_dup = tuple(r.word for r in rows_dup)
    orig_dup = (w_dup[2], w_dup[2], w_dup[0])   # [xor, xor, add]
    cases.append(CaseSpec(
        "abstain_repeated_word_destination", "two candidate destinations for a changed word: repeated word", "negative_control",
        rows_dup, [r_dup],
        {0: abstained(None, "repeated word", truth={1: 0, 2: 1, 3: 2},
                      place_lines={1: 0, 2: 1, 3: 2}, order_lines=(0, 1, 2))},
        orig=orig_dup, findings=("F07-repeated-words", "F03-permutation-only", "F17-scoring-accounting"),
        port_hint="Each bad word must map to exactly one original word; len(to)!=1 yields 'repeated word' or not-a-permutation.",
    ))
    # twin stayed put: our words [add, xor, add], original [add, add, xor]
    rows_twin = [row(ppc_add(3, 4, 5), "add", "r3,r4,r5"),
                 row(ppc_xor(6, 7, 8), "xor", "r6,r7,r8"),
                 row(ppc_add(3, 4, 5), "add", "r3,r4,r5")]
    r_twin = RegionSpec(0, [text_node(1, "add", "r3:1004 <- r4:1004 r5:1004"),
                            text_node(2, "xor", "r6:1004 <- r7:1004 r8:1004"),
                            text_node(3, "add", "r3:1004 <- r4:1004 r5:1004")], [1, 2, 3], [])
    w_twin = tuple(r.word for r in rows_twin)
    orig_twin = (w_twin[0], w_twin[0], w_twin[1])
    cases.append(CaseSpec(
        "abstain_repeated_word_twin_stayed", "an identical twin outside changed words: ambiguous, repeated word", "negative_control",
        rows_twin, [r_twin],
        {0: abstained(None, "repeated word", truth={1: 0, 2: 1, 3: 2},
                      place_lines={1: 0, 2: 1, 3: 2}, order_lines=(1, 2))},
        orig=orig_twin, findings=("F07-repeated-words",),
        port_hint="Also abstain when a changed word equals another placed word with equal relocation (which copy moved?).",
    ))
    # relocated moved word accepted
    base = 0x82000000
    tgt = 0x82001000
    rows_rel = [row(ppc_add(3, 4, 5), "add", "r3,r4,r5"),
                row(bl_to(tgt, base + 4), "bl", "foo_82001000")]
    w_rel = tuple(r.word for r in rows_rel)
    orig_rel_ok = (bl_to(tgt, base), w_rel[0])    # bl moved to index 0, resolves to tgt from pc base
    r_rel = RegionSpec(0, [text_node(1, "add", "r3:1004 <- r4:1004 r5:1004"),
                           text_node(2, "bl", "<- ", "s0=foo_82001000")], [1, 2], [])
    relocs_rel = {1: (0x06, "foo_82001000")}
    e_rel = {0: Expect({1: 0, 2: 1}, "unique", None, "reordered", None, (0, 1), (2, 1), ((1, 2),))}
    cases.append(CaseSpec(
        "reloc_moved_bl_target_ok", "moved relocated bl target resolves to the traced symbol", "positive",
        rows_rel, [r_rel], e_rel, orig=orig_rel_ok, relocs=relocs_rel, base=base,
        findings=("F04-relocations",),
        port_hint="target_ok typ 6: base+4*at+sign_extend(LI)==symbol address; displacement bits are masked in changed_words.",
    ))
    # moved relocated bl target wrong
    orig_rel_bad = (bl_to(0x82002000, base), w_rel[0])   # resolves to other address
    cases.append(CaseSpec(
        "abstain_moved_bl_other_target", "moved relocated bl resolves to another target", "negative_control",
        rows_rel, [r_rel],
        {0: abstained(None, "a moved word has another target",
                      truth={1: 0, 2: 1}, place_lines={1: 0, 2: 1}, order_lines=(0, 1))},
        orig=orig_rel_bad, relocs=relocs_rel, base=base, findings=("F04-relocations", "F18-scoring-controls"),
        port_hint="After finding dest, target_ok(orig[dest], dest, reloc, base) False => abstain with all bad words.",
    ))
    # moved relocated word cannot be checked (symbol has no address)
    relocs_unknown = {1: (0x06, "foo_bar")}
    cases.append(CaseSpec(
        "abstain_moved_bl_uncheckable_symbol", "moved relocated bl symbol has no address: cannot be checked", "abstention",
        rows_rel, [r_rel],
        {0: abstained(None, "a moved relocated word cannot be checked",
                      truth={1: 0, 2: 1}, place_lines={1: 0, 2: 1}, order_lines=(0, 1))},
        orig=orig_rel_ok, relocs=relocs_unknown, base=base, findings=("F04-relocations",),
        port_hint="target_ok returns None when symbol lacks ?name_XXXXXXXX[ @] or relocation type is not 6/0x10/0x11.",
    ))
    # unmoved relocated word whose masked bits agree but target differs: research same, ppcalign abstains
    rows_um = [row(ppc_add(3, 4, 5), "add", "r3,r4,r5"),
               row(bl_to(tgt, base + 4), "bl", "foo_82001000")]
    w_um = tuple(r.word for r in rows_um)
    orig_um = (w_um[0], bl_to(0x82002000, base + 4))   # same opcode/regs, different call target at same slot
    r_um = RegionSpec(0, [text_node(1, "add", "r3:1004 <- r4:1004 r5:1004"),
                          text_node(2, "bl", "<- ", "s0=foo_82001000")], [1, 2], [])
    relocs_um = {1: (0x06, "foo_82001000")}
    cases.append(CaseSpec(
        "unmoved_reloc_other_target_research_same", "unmoved relocated word differs only in masked call target", "variant",
        rows_um, [r_um],
        {0: Expect({1: 0, 2: 1}, "unique", None, "same", None, (), (1, 2), ())},
        overrides={"ppcalign": {0: Expect({1: 0, 2: 1}, "unique", None, "abstain",
                                           "a relocated word has another target", (1,), None, None)}},
        orig=orig_um, relocs=relocs_um, base=base,
        findings=("F05-unmoved-reloc-target", "F04-relocations"),
        port_hint="c2scope-only guard: for every placed reloc word not in bad, if words[i]!=orig[i], target_ok(orig[i],i,...) is False => abstain [i].",
    ))
    # REFHI/REFLO moved relocation accepted and wrong target
    rows_hi = [row(ppc_add(3, 4, 5), "add", "r3,r4,r5"),
               row(ppc_lis(3, 0), "lis", "r3,foo_82001000")]
    w_hi = tuple(r.word for r in rows_hi)
    symaddr = 0x82001000
    hi_ok = ppc_lis(3, ((symaddr + 0x8000) >> 16) & 0xFFFF)
    orig_hi_ok = (hi_ok, w_hi[0])   # lis moved to index 0; our word low16 is 0 placeholder
    r_hi = RegionSpec(0, [text_node(1, "add", "r3:1004 <- r4:1004 r5:1004"),
                          text_node(2, "lau", "r3:1004 <- foo_82001000:0")], [1, 2], [])
    relocs_hi = {1: (0x10, "foo_82001000")}
    cases.append(CaseSpec(
        "reloc_moved_refhi_target_ok", "moved REFHI (0x10) relocation with zero placeholder addend resolves", "positive",
        rows_hi, [r_hi],
        {0: Expect({1: 0, 2: 1}, "unique", None, "reordered", None, (0, 1), (2, 1), ((1, 2),))},
        orig=orig_hi_ok, relocs=relocs_hi, base=base, findings=("F04-relocations",),
        port_hint="For non-typ-6 relocs target_ok gets addend=words[i]&0xFFFF; object placeholder must be 0 for checkability.",
    ))
    hi_bad = ppc_lis(3, 0x5555)
    orig_hi_bad = (hi_bad, w_hi[0])
    cases.append(CaseSpec(
        "abstain_moved_refhi_other_target", "moved REFHI relocation whose original half resolves elsewhere", "negative_control",
        rows_hi, [r_hi],
        {0: abstained(None, "a moved word has another target",
                      truth={1: 0, 2: 1}, place_lines={1: 0, 2: 1}, order_lines=(0, 1))},
        orig=orig_hi_bad, relocs=relocs_hi, base=base, findings=("F04-relocations",),
        port_hint="REFHI check compares word&0xFFFF with ((addr+0x8000)>>16)&0xFFFF.",
    ))
    # REFLO (0x11) moved relocation accepted.
    rows_lo = [row(ppc_add(3, 4, 5), "add", "r3,r4,r5"),
               row(ppc_addi(3, 3, 0), "addi", "r3,r3,foo_82001000")]
    w_lo = tuple(r.word for r in rows_lo)
    lo_ok = ppc_addi(3, 3, symaddr & 0xFFFF)
    orig_lo_ok = (lo_ok, w_lo[0])
    r_lo = RegionSpec(0, [text_node(1, "add", "r3:1004 <- r4:1004 r5:1004"),
                          text_node(2, "lal", "r3:1004 <- r3:1004 foo_82001000:0")], [1, 2], [])
    cases.append(CaseSpec(
        "reloc_moved_reflo_target_ok", "moved REFLO (0x11) relocation with zero placeholder resolves", "positive",
        rows_lo, [r_lo],
        {0: Expect({1: 0, 2: 1}, "unique", None, "reordered", None, (0, 1), (2, 1), ((1, 2),))},
        orig=orig_lo_ok, relocs={1: (0x11, "foo_82001000")}, base=base, findings=("F04-relocations",),
        port_hint="REFLO compares word&0xFFFF with addr&0xFFFF; the addend passed is ours&0xFFFF (must be 0 for a check).",
    ))
    # Non-zero placeholder addend: target_ok returns None -> cannot be checked.
    rows_hi_addend = [row(ppc_add(3, 4, 5), "add", "r3,r4,r5"),
                      row(ppc_lis(3, 0x1234), "lis", "r3,foo_82001000")]
    w_hi_addend = tuple(r.word for r in rows_hi_addend)
    orig_hi_addend = (hi_ok, w_hi_addend[0])   # lis moved to index 0
    cases.append(CaseSpec(
        "abstain_moved_refhi_nonzero_addend", "moved REFHI with non-zero placeholder addend cannot be checked", "abstention",
        rows_hi_addend, [r_hi],
        {0: abstained(None, "a moved relocated word cannot be checked",
                      truth={1: 0, 2: 1}, place_lines={1: 0, 2: 1}, order_lines=(0, 1))},
        orig=orig_hi_addend, relocs={1: (0x10, "foo_82001000")}, base=base, findings=("F04-relocations",),
        port_hint="target_ok returns None whenever addend != 0; only zero-placeholder reloc words are checkable when moved.",
    ))
    # Unknown relocation type: target_ok returns None -> moved word cannot be checked.
    rows_unk = [row(ppc_add(3, 4, 5), "add", "r3,r4,r5"),
                row(ppc_lis(3, 0), "lis", "r3,foo_82001000")]
    w_unk = tuple(r.word for r in rows_unk)
    cases.append(CaseSpec(
        "abstain_moved_unknown_reloc_type", "moved word with relocation type outside 6/0x10/0x11 cannot be checked", "abstention",
        rows_unk, [r_hi],
        {0: abstained(None, "a moved relocated word cannot be checked",
                      truth={1: 0, 2: 1}, place_lines={1: 0, 2: 1}, order_lines=(0, 1))},
        orig=(hi_ok, w_unk[0]), relocs={1: (0x12, "foo_82001000")}, base=base, findings=("F04-relocations",),
        port_hint="mask() defaults unknown types to 0xFFFF0000 so matching can bind them, but target_ok returns None.",
    ))

    # exchanged across region end: two adjacent regions; swap last word of region 0 with first of region 1.
    rows_b = [row(ppc_add(3, 4, 5), "add", "r3,r4,r5"),
              row(ppc_xor(6, 7, 8), "xor", "r6,r7,r8"),
              row(ppc_addi(9, 10, 1), "addi", "r9,r10,1"),
              row(ppc_ori(11, 12, 2), "ori", "r11,r12,2")]
    w_b = tuple(r.word for r in rows_b)
    rb0 = RegionSpec(0, [text_node(1, "add", "r3:1004 <- r4:1004 r5:1004"),
                         text_node(2, "xor", "r6:1004 <- r7:1004 r8:1004")], [1, 2], [])
    rb1 = RegionSpec(1, [text_node(3, "addi", "r9:1004 <- r10:1004 1:0"),
                         text_node(4, "ori", "r11:1004 <- r12:1004 2:0")], [3, 4], [])
    w_cross = (w_b[0], w_b[2], w_b[1], w_b[3])   # swap words 1 and 2
    cases.append(CaseSpec(
        "abstain_exchanged_across_region_end", "word exchanged across a region boundary abstains for the affected region", "negative_control",
        rows_b, [rb0, rb1],
        {0: abstained(None, "not a permutation inside the region",
                      truth={1: 0, 2: 1}, place_lines={1: 0, 2: 1}, order_lines=(1,)),
         1: abstained(None, "not a permutation inside the region",
                      truth={3: 2, 4: 3}, place_lines={3: 2, 4: 3}, order_lines=(2,))},
        orig=w_cross, findings=("F03-permutation-only", "F18-scoring-controls"),
        port_hint="changed_words looks at the whole function, but compare only accepts destinations inside the region.",
    ))

    # ================================================================ D. region-alone limitations and foreign code
    # Function code [A B C D B A] where R0=(A B) truly at 0..1, R1=(C D) at 2..3; damaged R0 trace order (B A)
    # fits words 4..5 alone (false placement); with R1 in trace order the regions conflict -> abstain.
    rows_dmg = [row(ppc_add(3, 4, 5), "add", "r3,r4,r5"),           # A
                row(ppc_xor(6, 7, 8), "xor", "r6,r7,r8"),           # B
                row(ppc_addi(9, 10, 1), "addi", "r9,r10,1"),        # C
                row(ppc_ori(11, 12, 2), "ori", "r11,r12,2"),        # D
                row(ppc_xor(6, 7, 8), "xor", "r6,r7,r8"),           # B
                row(ppc_add(3, 4, 5), "add", "r3,r4,r5")]           # A
    w_dmg = tuple(r.word for r in rows_dmg)
    nA = text_node(1, "add", "r3:1004 <- r4:1004 r5:1004")
    nB = text_node(2, "xor", "r6:1004 <- r7:1004 r8:1004")
    nC = text_node(3, "addi", "r9:1004 <- r10:1004 1:0")
    nD = text_node(4, "ori", "r11:1004 <- r12:1004 2:0")
    r_dmg_bad = RegionSpec(0, [nA, nB], [2, 1], [])
    r_dmg_ok = RegionSpec(1, [nC, nD], [3, 4], [])
    cases.append(CaseSpec(
        "known_limit_damaged_trace_region_alone", "damaged trace region placed alone falsely fits another window", "known_limitation",
        rows_dmg, [r_dmg_bad],
        {0: Expect({2: 4, 1: 5}, "unique", None, "reordered", None, (4, 5), None, None,
                   truth_lines={1: 0, 2: 1}, known_wrong=True)},
        orig=w_dmg, findings=("F09-region-alone-limit",),
        port_hint="Documented limitation (2/731 dev, 1/991 heldout, 3/1722 upstream): region alone lacks neighbours; still abstain in function.",
        # The genuine expected Verdict here is difficult to state without knowing exact wanted/pairs; fill below via override.
    ))
    # Replace expectation for this known-limitation case with exact values determined from the algorithm (verified in tests).
    # Compute: our p.lines maps 2->4,1->5; bad lines where orig differs inside region: word4 ours xor vs orig B=xor same; word5 ours add vs orig A=add same -> no changed words in placed region (!)
    # Actually damaged trace matches words 4..5 exactly, so compare sees same order -> Verdict('same',wanted=[2,1]).
    cases[-1].expect = {0: Expect({2: 4, 1: 5}, "unique", None, "same", None, (), (2, 1), (),
                                 truth_lines={1: 0, 2: 1}, known_wrong=True)}
    # Same fixture with the damaged region in its function: trace order conflict abstains.
    cases.append(CaseSpec(
        "known_limit_damaged_trace_in_function_abstains", "damaged trace region with its other region abstains", "negative_control",
        rows_dmg, [r_dmg_bad, r_dmg_ok],
        {0: abstained("the regions do not fit in trace order", truth={1: 0, 2: 1}),
         1: abstained("the regions do not fit in trace order", truth={3: 2, 4: 3})},
        orig=w_dmg, findings=("F09-region-alone-limit", "F12-trace-order-conflict"),
        port_hint="Function-context placement (all regions together) prevents the region-alone false fit.",
    ))
    # Foreign code: region alone matches a window in another function's code (false placement),
    # three regions against that code: two fit nowhere > one fits => most-of-trace abstention.
    rows_for = [row(ppc_add(3, 4, 5), "add", "r3,r4,r5"),
                row(ppc_xor(6, 7, 8), "xor", "r6,r7,r8"),
                row(ppc_addi(9, 10, 3), "addi", "r9,r10,3"),
                row(ppc_ori(11, 12, 4), "ori", "r11,r12,4")]
    w_for = tuple(r.word for r in rows_for)
    r_for_a = RegionSpec(0, [nA, nB], [1, 2], [])   # matches foreign words 0..1
    fr_other1 = RegionSpec(1, [text_node(5, "addi", "r21:1004 <- r22:1004 55:0"),
                               text_node(6, "addi", "r23:1004 <- r24:1004 56:0")], [5, 6], [])
    fr_other2 = RegionSpec(2, [text_node(7, "ori", "r25:1004 <- r26:1004 57:0"),
                               text_node(8, "ori", "r27:1004 <- r28:1004 58:0")], [7, 8], [])
    cases.append(CaseSpec(
        "known_limit_foreign_region_alone", "another function's region alone coincidentally fits foreign code", "known_limitation",
        rows_for, [r_for_a],
        {0: Expect({1: 0, 2: 1}, "unique", None, "same", None, (), (1, 2), (), truth_lines={}, known_wrong=True)},
        orig=w_for, findings=("F09-region-alone-limit",),
        port_hint="Documented foreign-control limitation: one region alone can match another function's words (2/731, 6/991); empty truth means any placement is false.",
    ))
    cases.append(CaseSpec(
        "foreign_function_regions_abstain", "all regions of a foreign trace against this code abstain", "negative_control",
        rows_for, [r_for_a, fr_other1, fr_other2],
        {0: abstained("most of the trace does not fit this listing", truth={}),
         1: abstained("fits nowhere", truth={}),
         2: abstained("fits nowhere", truth={})},
        orig=w_for, findings=("F09-region-alone-limit", "F11-most-trace"),
        port_hint="With all function regions present, the majority-nowhere test abstains the coincidental match.",
    ))

    # ================================================================ E. 8153/c2scope listing-form variants
    # vspltisw128: 8153 listing omits vr0; research expects vr0.
    rows_vs = [row(PPC_VSPLTISW, "vspltisw128", "vr1,0"),
               row(ppc_add(3, 4, 5), "add", "r3,r4,r5")]
    r_vs = RegionSpec(0, [numeric_node(1, 0x241, "vspltisw", "vr1:1004 <- 0:0"),
                          text_node(2, "add", "r3:1004 <- r4:1004 r5:1004")], [1, 2], [])
    cases.append(CaseSpec(
        "variant_8153_vspltisw128_without_vr0", "8153 lists vspltisw128 without the unused vr0", "variant",
        rows_vs, [r_vs],
        {0: abstained("fits nowhere", truth={1: 0, 2: 1})},
        overrides={"ppcalign": {0: Expect({1: 0, 2: 1}, "unique", None, "same", None, (), (1, 2), ())}},
        orig=tuple(r.word for r in rows_vs), findings=("F14-8153-listing-forms",),
        port_hint="ppcalign: want=dst + ['vr0'] * (mn.endswith('128') and have[1:]==['vr0']); research always adds vr0 for 128.",
    ))
    # rlwimi: 8153 lists the written source last.
    wim = ppc_rlwimi(10, 11, 0, 1, 31)
    rows_im = [row(wim, "rlwimi", "r10,r11,0,1,31"),
               row(ppc_add(3, 4, 5), "add", "r3,r4,r5")]
    r_im = RegionSpec(0, [numeric_node(1, 0x131, "rlwimi", "r10:1004 <- r11:1004 r10:1004 0:0 1:0 31:0"),
                          text_node(2, "add", "r3:1004 <- r4:1004 r5:1004")], [1, 2], [])
    cases.append(CaseSpec(
        "variant_8153_rlwimi_written_source_last", "8153 rlwimi trace lists the written source last", "variant",
        rows_im, [r_im],
        {0: abstained("fits nowhere", truth={1: 0, 2: 1})},
        overrides={"ppcalign": {0: Expect({1: 0, 2: 1}, "unique", None, "same", None, (), (1, 2), ())}},
        orig=tuple(r.word for r in rows_im), findings=("F14-8153-listing-forms",),
        port_hint="ppcalign: if src[-1]==dst and src[0]!=dst, want=dst+src[:-1]; research rejects src[0]!=dst as 'registers'.",
    ))
    # canonical two-address rlwimi (src starts with dst): both accept.
    r_im2 = RegionSpec(0, [numeric_node(1, 0x131, "rlwimi", "r10:1004 <- r10:1004 r11:1004 0:0 1:0 31:0"),
                           text_node(2, "add", "r3:1004 <- r4:1004 r5:1004")], [1, 2], [])
    cases.append(CaseSpec(
        "variant_rlwimi_canonical_order", "canonical rlwimi trace (written reg first) matches both", "variant",
        rows_im, [r_im2],
        {0: Expect({1: 0, 2: 1}, "unique", None, "same", None, (), (1, 2), ())},
        orig=tuple(r.word for r in rows_im), findings=("F14-8153-listing-forms",),
        port_hint="Shared path: src[0]==dst => want=dst+src[1:].",
    ))
    # lwsync drops its constant.
    rows_lw = [row(PPC_LWSYNC, "lwsync", ""),
               row(ppc_add(3, 4, 5), "add", "r3,r4,r5")]
    r_lw = RegionSpec(0, [numeric_node(1, 0x28E, "lwsync", "0:0"),
                          text_node(2, "add", "r3:1004 <- r4:1004 r5:1004")], [1, 2], [])
    cases.append(CaseSpec(
        "variant_8153_lwsync_ignores_constant", "lwsync's extra trace constant is not in the listing", "variant",
        rows_lw, [r_lw],
        {0: abstained("fits nowhere", truth={1: 0, 2: 1})},
        overrides={"ppcalign": {0: Expect({1: 0, 2: 1}, "unique", None, "same", None, (), (1, 2), ())}},
        orig=tuple(r.word for r in rows_lw), findings=("F14-8153-listing-forms",),
        port_hint="ppcalign special-cases lwsync/mftb: want=dst, const=[] (barrier kind / time-base number not printed).",
    ))
    # mftb drops its constant.
    rows_mt = [row(PPC_MFTB, "mftb", "r3"),
               row(ppc_add(3, 4, 5), "add", "r3,r4,r5")]
    r_mt = RegionSpec(0, [numeric_node(1, 0xE9, "mftb", "r3:1004 <- 268:0"),
                          text_node(2, "add", "r3:1004 <- r4:1004 r5:1004")], [1, 2], [])
    cases.append(CaseSpec(
        "variant_8153_mftb_ignores_constant", "mftb's time-base number is not printed in the listing", "variant",
        rows_mt, [r_mt],
        {0: abstained("fits nowhere", truth={1: 0, 2: 1})},
        overrides={"ppcalign": {0: Expect({1: 0, 2: 1}, "unique", None, "same", None, (), (1, 2), ())}},
        orig=tuple(r.word for r in rows_mt), findings=("F14-8153-listing-forms",),
        port_hint="Same lwsync/mftb special case; dst register is still compared.",
    ))
    # s0 note carries the symbol (8153 function address).
    rows_s0 = [row(ppc_lis(3, 0x1234), "lis", "r3,foo_82001000"),
               row(ppc_add(3, 3, 4), "add", "r3,r3,r4")]
    r_s0 = RegionSpec(0, [numeric_node(1, 0x285, "lau", "r3:1004 <- s0:4000", "s0=foo_82001000"),
                          text_node(2, "add", "r3:1004 <- r3:1004 r4:1004")], [1, 2], [])
    cases.append(CaseSpec(
        "variant_8153_symbol_in_s0_note", "8153 names the symbol in the s0 note while operand is s0", "variant",
        rows_s0, [r_s0],
        {0: abstained("fits nowhere", truth={1: 0, 2: 1})},
        overrides={"ppcalign": {0: Expect({1: 0, 2: 1}, "unique", None, "same", None, (), (1, 2), ())}},
        orig=tuple(r.word for r in rows_s0), findings=("F14-8153-listing-forms",),
        port_hint="ppcalign lau/lal/loffs: when operand name is sN, compare the extra sN= value (same_symbol) to listing symbol.",
    ))
    # lea 0x282 frame slot + constant (8153) accepted by both (const matches word).
    rows_lea = [row(ppc_addi(10, 1, -4), "addi", "r10,r1,local$-4"),
                row(ppc_add(10, 10, 3), "add", "r10,r10,r3")]
    r_lea = RegionSpec(0, [text_node(1, "lea", "r10:1004 <- -4:0"),
                           text_node(2, "add", "r10:1004 <- r10:1004 r3:1004")], [1, 2], [])
    cases.append(CaseSpec(
        "variant_8153_lea_frame_slot_constant", "8153 0x282 lea adds a constant to a frame slot address", "variant",
        rows_lea, [r_lea],
        {0: Expect({1: 0, 2: 1}, "unique", None, "same", None, (), (1, 2), ())},
        orig=tuple(r.word for r in rows_lea), findings=("F14-8153-listing-forms",),
        port_hint="lea: want=dst+[frame], no source regs; ppcalign clears const (c2scope added slot offset), research compares it.",
    ))

    # ================================================================ F. text-only edge cases
    # text-only edge cases: codeless marker past boundary; unknown op below boundary; known numeric op without text
    rows_tm = [row(ppc_add(3, 4, 5), "add", "r3,r4,r5"),
               row(ppc_xor(6, 7, 8), "xor", "r6,r7,r8")]
    r_tm = RegionSpec(0, [text_node(1, "add", "r3:1004 <- r4:1004 r5:1004"),
                          text_node(2, "op2f5", "<- "),
                          text_node(3, "xor", "r6:1004 <- r7:1004 r8:1004")], [1, 2, 3], [])
    w_tm = tuple(r.word for r in rows_tm)
    cases.append(CaseSpec(
        "edge_text_only_codeless_marker", "text-only opNNN past boundary is codeless and keeps its slot", "edge",
        rows_tm, [r_tm],
        {0: Expect({1: 0, 3: 1}, "unique", None, "reordered", None, (0, 1), (3, 2, 1), ((1, 3),))},
        orig=w_tm[::-1], findings=("F01-codeless-slot", "F13-build-boundary"),
        port_hint="kind(text-only): text starting opNNN >= PSEUDO is codeless; other text is code (no table lookup).",
    ))
    r_txtunknown = RegionSpec(0, [text_node(1, "add", "r3:1004 <- r4:1004 r5:1004"),
                                  text_node(2, "op27f", "<- "),
                                  text_node(3, "xor", "r6:1004 <- r7:1004 r8:1004")], [1, 2, 3], [])
    cases.append(CaseSpec(
        "edge_text_only_unknown_opcode", "text-only opNNN below boundary with no table name is treated as code and cannot match", "abstention",
        rows_tm, [r_txtunknown],
        {0: abstained("fits nowhere", truth={1: 0, 3: 1})},
        orig=w_tm, findings=("F13-build-boundary", "F16-mismatch-reasons"),
        port_hint="Text-only op27f below boundary is kind='code'; traced_name maps through NAMES.get or keeps op27f -> opcode mismatch.",
    ))
    # numeric op known but node text missing -> unknown
    cases.append(CaseSpec(
        "edge_numeric_known_op_without_text", "numeric opcode in table but missing text is unknown", "abstention",
        rows3, [RegionSpec(0, [n3[0], NodeSpec(2, 0x01, None), n3[2]], [1, 2, 3], [])],
        {0: abstained("a node of unknown kind", truth={1: 0, 3: 1})},
        orig=w3, findings=("F13-build-boundary",),
        port_hint="kind(): op in NAMES still needs non-empty node.text (op in NAMES and node.text).",
    ))

    return [c for c in cases if c is not None]


# The registry is built once; harness.py and tests share it.
CASES = make_cases()
CASE_IDS = [c.id for c in CASES]


def get_case(case_id):
    for c in CASES:
        if c.id == case_id:
            return c
    raise KeyError(case_id)
