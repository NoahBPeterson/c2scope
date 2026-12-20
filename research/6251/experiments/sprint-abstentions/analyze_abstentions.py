#!/usr/bin/env python3
"""Offline analysis of non-permutation order abstentions for XDK 14.00.6251 (publish df9a955).

Reads ONLY from:
  - c2-research/publish/tools/x360/{ppcalign,ppcalign_bench}.py
  - c2-research/ppc-alignment/{traces,heldout,opnames.json}
  - c2-research/{inventory.json,*.log}
  - repos/c2scope/work/sample/tools/vmx128dis.py (read-only VMX128 decoder)
  - game-files/image.bin

Writes outputs ONLY into c2-research/sprint-abstentions/ (when --out is passed).
No compiler invocations, no network, no edits outside sprint-abstentions.
"""
from __future__ import annotations

import argparse
import gzip
import importlib.util
import json
import os
import re
import struct
import sys
from collections import Counter
from pathlib import Path

from capstone import CS_ARCH_PPC, CS_MODE_64, CS_MODE_BIG_ENDIAN, Cs

os.environ["C2_BUILD"] = "6251"
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

ROOT = Path(os.environ["LSC4_ROOT"]).resolve()
RESEARCH = ROOT / "c2-research"
PUBLISH = RESEARCH / "publish"
PPC_ALIGN = RESEARCH / "ppc-alignment"
IMAGE_PATH = ROOT / "game-files/image.bin"
VMX128_PATH = ROOT / "repos/c2scope/work/sample/tools/vmx128dis.py"
IMAGE_BASE = 0x82000000

sys.path.insert(0, str(PUBLISH / "tools"))
sys.path.insert(0, str(PUBLISH / "tools/x360"))
import ppcalign as P  # noqa: E402
import ppcalign_bench as PB  # noqa: E402

MD = Cs(CS_ARCH_PPC, CS_MODE_64 | CS_MODE_BIG_ENDIAN)


def _load_vmx128():
    spec = importlib.util.spec_from_file_location("vmx128dis", str(VMX128_PATH))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.decode


VMX128 = _load_vmx128()

REG_RE = re.compile(r"\b(?:r|f|fr|v|vr|cr)\d+\b")
SP_OFF_RE = re.compile(r"-?(?:0x[\da-fA-F]+|\d+)\((r1|r31)\)")
IMM_RE = re.compile(r"-?(?:0x[\da-fA-F]+|\d+)")
COMMUTATIVE_OPS = {
    "add", "add.", "addo", "addo.", "and", "and.", "or", "or.", "xor", "xor.",
    "nand", "nand.", "nor", "nor.", "eqv", "eqv.", "mullw", "mullw.",
    "fadd", "fadd.", "fadds", "fadds.", "fmul", "fmul.", "fmuls", "fmuls.",
    "cmpw", "cmplw", "cmpd", "cmpld", "fcmpu", "fcmpo",
    "vaddfp", "vaddfp128", "vmulfp", "vmulfp128", "vminfp", "vminfp128",
    "vmaxfp", "vmaxfp128", "vand", "vand128", "vor", "vor128", "vxor", "vxor128",
    "vcmpeqfp", "vcmpeqfp128", "vcmpeqfp.", "vcmpeqfp128.",
}
# X-form indexed loads/stores where EA = (rA) + (rB) is commutative whenever rA != r0 and rB != r0
COMMUTATIVE_XFORM_OPS = {
    "lbzx", "lhzx", "lhax", "lwzx", "lwax", "ldx", "lfsx", "lfdx",
    "stbx", "sthx", "stwx", "stdx", "stfsx", "stfdx",
    "lvx", "lvx128", "lvxl", "lvxl128", "stvx", "stvx128", "stvxl", "stvxl128",
}
# Fused multiply-add/sub where PPC syntax `op d, a, c, b` computes a*c +/- b (a and c commute)
COMMUTATIVE_FMA_OPS = {
    "fmadd", "fmadd.", "fmadds", "fmadds.",
    "fmsub", "fmsub.", "fmsubs", "fmsubs.",
    "fnmadd", "fnmadd.", "fnmadds", "fnmadds.",
    "fnmsub", "fnmsub.", "fnmsubs", "fnmsubs.",
    "vmaddfp", "vmaddfp128", "vmaddcfp128", "vnmsubfp", "vnmsubfp128",
}


def fmt_ins(word: int, va: int = 0) -> str:
    v = VMX128(word)
    if v:
        return v.strip()
    ins = list(MD.disasm(struct.pack(">I", word), va))
    if not ins:
        return f".long 0x{word:08x}"
    return f"{ins[0].mnemonic} {ins[0].op_str}".strip()


def mnemonic_of(word: int, va: int = 0) -> str:
    return fmt_ins(word, va).split()[0]


def erase_regs(text: str) -> str:
    return REG_RE.sub("@", text)


def erase_regs_and_imms(text: str) -> str:
    return IMM_RE.sub("#", REG_RE.sub("@", text))


def is_commutative_swap(a: str, b: str) -> bool:
    pa = a.split(None, 1)
    pb = b.split(None, 1)
    if len(pa) != 2 or len(pb) != 2 or pa[0] != pb[0]:
        return False
    mn = pa[0]
    oa = [x.strip() for x in pa[1].split(",")]
    ob = [x.strip() for x in pb[1].split(",")]
    if mn in COMMUTATIVE_OPS:
        if len(oa) == 3 and len(ob) == 3:
            return oa[0] == ob[0] and oa[1] == ob[2] and oa[2] == ob[1] and oa[1] != oa[2]
        if len(oa) == 2 and len(ob) == 2:
            return oa[0] == ob[1] and oa[1] == ob[0] and oa[0] != oa[1]
        return False
    if mn in COMMUTATIVE_XFORM_OPS and len(oa) == 3 and len(ob) == 3:
        return (
            oa[0] == ob[0]
            and oa[1] == ob[2]
            and oa[2] == ob[1]
            and oa[1] != oa[2]
            and oa[1] != "r0"
            and oa[2] != "r0"
        )
    if mn in COMMUTATIVE_FMA_OPS and len(oa) == 4 and len(ob) == 4:
        return (
            oa[0] == ob[0]
            and oa[3] == ob[3]
            and oa[1] == ob[2]
            and oa[2] == ob[1]
            and oa[1] != oa[2]
        )
    return False


def has_bipartite_reloc_perm(words, relocs, orig, idxs) -> bool:
    """True iff there exists a bijection pi: idxs -> idxs such that
    (words[i] ^ orig[pi(i)]) & mask(relocs.get(i)) == 0 for all i in idxs."""
    n = len(idxs)
    if n == 0:
        return True
    adj = []
    for i in idxs:
        m = P.mask(relocs.get(i))
        adj.append([k for k, j in enumerate(idxs) if not ((words[i] ^ orig[j]) & m)])
        if not adj[-1]:
            return False
    # Augmenting path max bipartite matching
    match_r = [-1] * n

    def dfs(u, seen):
        for v in adj[u]:
            if not seen[v]:
                seen[v] = True
                if match_r[v] == -1 or dfs(match_r[v], seen):
                    match_r[v] = u
                    return True
        return False

    matched = 0
    for u in range(n):
        if dfs(u, [False] * n):
            matched += 1
    return matched == n


def reloc_aware_bad(words, relocs, orig, region_idxs) -> list[int]:
    """Words in region_idxs that differ either in unmasked bits OR in relocated target_ok==False."""
    bad = []
    for i in region_idxs:
        if i >= len(orig):
            bad.append(i)
            continue
        m = P.mask(relocs.get(i))
        if (words[i] ^ orig[i]) & m:
            bad.append(i)
    return bad


def load_case(folder: str, addr: str, inv_row: dict, img_bytes: bytes):
    fd = PPC_ALIGN / folder / addr
    func = inv_row["symbol"].split("@")[0].lstrip("?")
    with gzip.open(fd / "trace.log.gz", "rt") as f:
        log = f.read()
    regs = P.regions(log)
    code = P.listing((fd / f"{addr}.asm").read_text(errors="replace"), func)
    words, relocs = P.coff(str(fd / f"{addr}.obj"), func)
    obj_len = len(words)
    words = words[: len(code)]
    base = int(addr, 16)
    orig_len = inv_row["original"]
    orig = struct.unpack_from(f">{orig_len}I", img_bytes, base - IMAGE_BASE)
    case = P.Case(addr, regs, code, words, relocs, orig, base)
    spots = PB.placement(log)
    rows = PB.rows_of(case)
    return case, log, spots, rows, obj_len


def classify_nonperm_region(case, r, pl, v, spot, rows, inv_row) -> dict:
    so = PB.score_order(v, spot, rows)
    at = {i: x for x, i in spot.items() if i is not None}
    frame_reg = P.frame_register(case.code)
    region_idxs = sorted(at)
    bad = [i for i in region_idxs if rows[i][0]]
    n_ours = len(case.words)
    n_orig = len(case.orig)

    # Disassemble raw AND relocation-masked forms (masking both sides by relocs[i] when i in relocs)
    our_dis_raw = [fmt_ins(case.words[i], case.base + 4 * i) for i in bad]
    orig_dis_raw = [
        fmt_ins(case.orig[i], case.base + 4 * i) if i < n_orig else "<EOF>"
        for i in bad
    ]
    our_dis_cmp = []
    orig_dis_cmp = []
    for i in bad:
        if i >= n_orig:
            our_dis_cmp.append(fmt_ins(case.words[i], case.base + 4 * i))
            orig_dis_cmp.append("<EOF>")
        elif i in case.relocs:
            m = P.mask(case.relocs[i])
            our_dis_cmp.append(fmt_ins(case.words[i] & m, 0))
            orig_dis_cmp.append(fmt_ins(case.orig[i] & m, 0))
        else:
            our_dis_cmp.append(fmt_ins(case.words[i], case.base + 4 * i))
            orig_dis_cmp.append(fmt_ins(case.orig[i], case.base + 4 * i))

    our_mns = [s.split()[0] for s in our_dis_cmp]
    orig_mns = [s.split()[0] for s in orig_dis_cmp]

    # Check true relocation-aware permutation inside `bad` AND inside extended `bad + target_bad`
    target_bad = []
    if n_ours == n_orig:
        for i in region_idxs:
            if (
                i in case.relocs
                and i not in bad
                and case.words[i] != case.orig[i]
                and P.target_ok(
                    case.orig[i],
                    i,
                    case.relocs[i],
                    case.base,
                    0 if case.relocs[i][0] == 6 else case.words[i] & 0xFFFF,
                )
                is False
            ):
                target_bad.append(i)

    perm_inside_bad = n_ours == n_orig and has_bipartite_reloc_perm(
        case.words, case.relocs, case.orig, bad
    )
    perm_with_target_bad = (
        bool(target_bad)
        and n_ours == n_orig
        and has_bipartite_reloc_perm(
            case.words, case.relocs, case.orig, sorted(set(bad) | set(target_bad))
        )
    )

    # Check whole-function permutation (true order-only corpus or exact whole-function multiset)
    whole_bad = [i for i, row in enumerate(rows) if row[0]]
    whole_multiset_eq = (
        n_ours == n_orig
        and Counter(rows[i][1] for i in whole_bad) == Counter(rows[i][2] for i in whole_bad)
    )

    # Check unmoved twin & duplicate moved word inside region (relocation-aware)
    has_unmoved_twin = any(
        case.words[i] == case.words[j] and case.relocs.get(i) == case.relocs.get(j)
        for i in bad
        for j in at
        if i != j
    )
    has_dup_in_bad = len({(case.words[i], case.relocs.get(i)) for i in bad}) < len(bad)

    # Check if this is a branch-displacement shift on a moved internal branch (e.g. 8222B5C8 r13)
    # where moving bc/b by +/-4 bytes keeps the same target VA!
    def norm_internal_branch(word: int, va: int) -> str:
        op = word >> 26
        if op == 16 and not (word & 2):  # bc relative
            bd = (word & 0xFFFC) - (0x10000 if word & 0x8000 else 0)
            target = va + bd
            bo_bi = (word >> 16) & 0x3FF
            lk = word & 1
            return f"bc_{bo_bi}_{lk}@{target:08x}"
        if op == 18 and not (word & 2):  # b/bl relative
            li = (word & 0x3FFFFFC) - (0x4000000 if word & 0x2000000 else 0)
            target = va + li
            lk = word & 1
            return f"b_{lk}@{target:08x}"
        return f"w_{word:08x}"

    branch_norm_perm = (
        n_ours == n_orig
        and not perm_inside_bad
        and Counter(norm_internal_branch(case.words[i], case.base + 4 * i) for i in bad)
        == Counter(norm_internal_branch(case.orig[i], case.base + 4 * i) for i in bad)
    )

    # Check if region's unmatched differing words actually move to/from an adjacent region or outside
    # (strict: require different opcodes at the differing site OR whole_multiset_eq so pure reg swaps don't collide!)
    outside_bad = [i for i in whole_bad if i not in at]
    outside_orig_set = {rows[i][2] for i in outside_bad}
    outside_our_set = {rows[i][1] for i in outside_bad}
    unmatched_ours = Counter(rows[i][1] for i in bad) - Counter(rows[i][2] for i in bad)
    unmatched_orig = Counter(rows[i][2] for i in bad) - Counter(rows[i][1] for i in bad)
    strict_cross_region = whole_multiset_eq or (
        n_ours == n_orig
        and bool(unmatched_ours)
        and bool(unmatched_orig)
        and all(w in outside_orig_set for w in unmatched_ours)
        and all(w in outside_our_set for w in unmatched_orig)
        and any(a != b for a, b in zip(our_mns, orig_mns))
    )

    # Check internal branch target displacement shift only (same position, same branch, different target offset due to earlier/later code size shift)
    only_branch_target_diff = (
        n_ours == n_orig
        and bool(bad)
        and all(
            (case.words[i] >> 26) == (case.orig[i] >> 26)
            and (case.words[i] >> 26) in (16, 18)
            and (case.words[i] & 0xFFFF0003) == (case.orig[i] & 0xFFFF0003)
            for i in bad
        )
    )

    # Layer 1 & Layer 2 classification
    if v.status == "reordered":
        layer1 = "scorer_reloc_mask_bug"
        category = "scorer_bug_reloc_mask_asymmetry"
        confidence = "high"
    elif v.why == "different word counts":
        layer1 = "masked_by_scorer:different_word_counts"
        category = "length_mismatch_function"
        confidence = "high"
    elif v.why and v.why.startswith("not placed:"):
        layer1 = f"masked_by_scorer:{v.why}"
        category = "placement_failure_masked_as_nonperm"
        confidence = "high"
    elif v.why == "a relocated word has another target":
        layer1 = "masked_by_scorer:relocated_target_mismatch"
        if perm_with_target_bad:
            category = "relocated_perm_hidden_by_mask"
        else:
            category = "relocated_target_mismatch_plus_diff"
        confidence = "high"
    elif v.why == "repeated word":
        layer1 = "compare:repeated_word"
        if perm_inside_bad and has_unmoved_twin and not has_dup_in_bad:
            category = "repeated_word_unmoved_twin"
        elif perm_inside_bad and has_dup_in_bad:
            category = "repeated_word_duplicate_moved"
        elif whole_multiset_eq and not perm_inside_bad:
            category = "cross_region_perm_with_repeated_word"
        else:
            category = "repeated_word_nonperm_region"
        confidence = "high"
    elif v.why == "not a permutation inside the region":
        layer1 = "compare:not_a_permutation"
        if strict_cross_region:
            category = "cross_region_permutation"
            confidence = "high"
        elif branch_norm_perm:
            category = "branch_moved_across_instruction"
            confidence = "high"
        elif only_branch_target_diff:
            category = "branch_target_displacement_diff"
            confidence = "high"
        elif bad and all(is_commutative_swap(a, b) for a, b in zip(our_dis_cmp, orig_dis_cmp)):
            category = "commutative_operand_swap"
            confidence = "high"
        elif bad and all(erase_regs(a) == erase_regs(b) for a, b in zip(our_dis_cmp, orig_dis_cmp)):
            category = "register_only_diff"
            confidence = "high"
        elif bad and Counter(erase_regs(a) for a in our_dis_cmp) == Counter(
            erase_regs(b) for b in orig_dis_cmp
        ):
            category = "order_plus_register_diff"
            confidence = "high"
        elif bad and all(
            re.sub(rf"-?(?:0x[\da-fA-F]+|\d+)\({re.escape(frame_reg)}\)", f"({frame_reg})", a)
            == re.sub(rf"-?(?:0x[\da-fA-F]+|\d+)\({re.escape(frame_reg)}\)", f"({frame_reg})", b)
            for a, b in zip(our_dis_cmp, orig_dis_cmp)
        ) and all(f"({frame_reg})" in a for a in our_dis_cmp):
            category = "stack_or_frame_offset_diff"
            confidence = "high"
        elif our_mns == orig_mns:
            if all(
                erase_regs_and_imms(a) == erase_regs_and_imms(b)
                for a, b in zip(our_dis_cmp, orig_dis_cmp)
            ):
                # Distinguish pure immediate/struct-offset diff vs mixed register+offset/imm diff
                if all(
                    re.findall(REG_RE, a) == re.findall(REG_RE, b)
                    for a, b in zip(our_dis_cmp, orig_dis_cmp)
                ):
                    category = "immediate_or_struct_offset_diff"
                else:
                    category = "same_opcodes_mixed_reg_and_operand"
                confidence = "high"
            else:
                category = "same_opcodes_mixed_reg_and_operand"
                confidence = "high"
        elif Counter(our_mns) == Counter(orig_mns):
            category = "same_opcode_multiset_reordered_plus_operands"
            confidence = "high"
        else:
            category = "different_opcodes_or_isel_structure"
            confidence = "high"
    else:
        layer1 = f"other:{v.status}:{v.why}"
        category = "other"
        confidence = "low"

    return {
        "addr": case.addr,
        "func_category": inv_row["category"],
        "func_score": inv_row["score"],
        "func_mine": n_ours,
        "func_orig": n_orig,
        "region": r.index,
        "region_len": len(region_idxs),
        "region_span": [region_idxs[0], region_idxs[-1]] if region_idxs else [],
        "bad_count": len(bad),
        "bad_idxs": bad,
        "target_bad_idxs": target_bad,
        "score_order": so,
        "compare_status": v.status,
        "compare_why": v.why,
        "place_how": pl.how,
        "place_why": pl.why,
        "layer1": layer1,
        "category": category,
        "confidence": confidence,
        "perm_inside_bad": perm_inside_bad,
        "perm_with_target_bad": perm_with_target_bad,
        "whole_multiset_eq": whole_multiset_eq,
        "has_unmoved_twin": has_unmoved_twin,
        "has_dup_in_bad": has_dup_in_bad,
        "branch_norm_perm": branch_norm_perm,
        "diffs": [
            {
                "idx": i,
                "lex": at[i],
                "our_word": f"{case.words[i]:08x}",
                "orig_word": f"{case.orig[i]:08x}" if i < n_orig else None,
                "our_asm": our_dis_raw[k],
                "orig_asm": orig_dis_raw[k],
                "our_cmp": our_dis_cmp[k],
                "orig_cmp": orig_dis_cmp[k],
                "reloc": list(case.relocs[i]) if i in case.relocs else None,
            }
            for k, i in enumerate(bad)
        ],
    }


def analyze_corpus(folder: str, inv: dict, img_bytes: bytes) -> dict:
    d = PPC_ALIGN / folder
    addrs = sorted(p.name for p in d.iterdir() if p.is_dir())
    place_c = Counter()
    bench_order_c = Counter()
    raw_verdict_c = Counter()
    cross_c = Counter()
    nonperm_records = []
    other_abstentions = []
    reordered_records = []
    total_words = 0
    total_regions = 0

    for addr in addrs:
        inv_row = inv[addr]
        case, log, spots, rows, _ = load_case(folder, addr, inv_row, img_bytes)
        total_words += len(case.words)
        total_regions += len(case.regions)
        pc, oc, res = PB.evaluate(case.regions, spots, rows, case)
        place_c += pc
        bench_order_c += oc
        for r in case.regions:
            pl, v = res[r.index]
            so = PB.score_order(v, spots[r.index], rows)
            raw_verdict_c[f"{v.status} | {v.why}"] += 1
            cross_c[f"{so}  <==  ({v.status}, {v.why})"] += 1
            if so.startswith("original not a plain permutation here:"):
                rec = classify_nonperm_region(case, r, pl, v, spots[r.index], rows, inv_row)
                nonperm_records.append(rec)
            elif v.status == "abstain":
                other_abstentions.append({
                    "addr": addr,
                    "func_category": inv_row["category"],
                    "region": r.index,
                    "score_order": so,
                    "compare_why": v.why,
                    "place_why": pl.why,
                })
            elif v.status == "reordered":
                reordered_records.append({
                    "addr": addr,
                    "func_category": inv_row["category"],
                    "region": r.index,
                    "pairs": v.pairs,
                })

    return {
        "folder": folder,
        "functions": len(addrs),
        "words": total_words,
        "regions": total_regions,
        "func_categories": dict(Counter(inv[a]["category"] for a in addrs)),
        "place_counts": dict(place_c),
        "bench_order_counts": dict(bench_order_c),
        "raw_verdict_counts": dict(raw_verdict_c),
        "cross_counts": dict(cross_c),
        "nonperm_total": len(nonperm_records),
        "nonperm_abstained_only": sum(
            1 for r in nonperm_records if r["score_order"].endswith(": abstain")
        ),
        "nonperm_wrong_count": sum(
            1 for r in nonperm_records if "WRONG" in r["score_order"]
        ),
        "nonperm_by_layer1": dict(Counter(r["layer1"] for r in nonperm_records)),
        "nonperm_by_category": dict(Counter(r["category"] for r in nonperm_records)),
        "nonperm_by_func_category": dict(Counter(r["func_category"] for r in nonperm_records)),
        "nonperm_records": nonperm_records,
        "other_abstentions": other_abstentions,
        "reordered_records": reordered_records,
    }


def check_local_vs_publish_opnames() -> dict:
    op_local = {
        int(k, 16): v
        for k, v in json.loads((PPC_ALIGN / "opnames.json").read_text()).items()
    }
    unknown_nodes = []
    for folder in ("traces", "heldout"):
        d = PPC_ALIGN / folder
        for p in sorted(d.iterdir()):
            addr = p.name
            with gzip.open(p / "trace.log.gz", "rt") as f:
                log = f.read()
            for r in P.regions(log):
                for lex, node in r.nodes.items():
                    if P.kind(node) == "unknown":
                        unknown_nodes.append({
                            "folder": folder,
                            "addr": addr,
                            "region": r.index,
                            "lex": lex,
                            "op": hex(node.op) if node.op is not None else None,
                            "local_name": op_local.get(node.op),
                            "text": node.text,
                        })
    return {
        "publish_opnames_count": len(P.NAMES),
        "local_opnames_count": len(op_local),
        "publish_unknown_nodes": unknown_nodes,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", help="Write full JSON output to this path")
    args = ap.parse_args()

    img_bytes = IMAGE_PATH.read_bytes()
    inv_raw = json.loads((RESEARCH / "inventory.json").read_text())
    inv = {r["address"]: r for r in inv_raw["results"]}

    traces_res = analyze_corpus("traces", inv, img_bytes)
    heldout_res = analyze_corpus("heldout", inv, img_bytes)
    opname_diff = check_local_vs_publish_opnames()

    inv_cats = dict(Counter(r["category"] for r in inv_raw["results"]))
    inv_len_mismatch = sum(
        1
        for r in inv_raw["results"]
        if r.get("mine") is not None
        and r.get("original") is not None
        and r["mine"] != r["original"]
    )

    summary = {
        "publish_commit": "df9a955",
        "inventory_snapshot": inv_raw["snapshot"],
        "inventory_total": len(inv_raw["results"]),
        "inventory_categories": inv_cats,
        "inventory_len_mismatch": inv_len_mismatch,
        "upstream_benchmark_doc": {
            "source": "docs/c2/port-x360-6251.md section 5.4",
            "functions": 74,
            "words": 16729,
            "regions": 1787,
            "placed_unique": 1568,
            "placed_order": 215,
            "placed_wrong": 0,
            "placed_abstain_fits_nowhere": 4,
            "order_same_right": 1393,
            "order_reordered_right": 8,
            "order_wrong": 0,
            "order_abstained_total": 386,
            "order_abstained_breakdown": {
                "not_one_permutation": 344,
                "word_counts": 30,
                "another_call_target": 9,
                "not_placed": 2,
                "dependence_turned_round": 1,
            },
            "per_function_logs_present_locally": False,
        },
        "samples": {
            "traces_40_order_only": traces_res,
            "heldout_40_general_nearmiss": heldout_res,
        },
        "publish_vs_local_opnames": opname_diff,
    }

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    for label, res in (
        ("SAMPLE 1: ppc-alignment/traces (40 order-only)", traces_res),
        ("SAMPLE 2: ppc-alignment/heldout (40 general near-misses)", heldout_res),
    ):
        print(f"\n=== {label} ===")
        print(
            f"  functions={res['functions']}, words={res['words']}, regions={res['regions']}, "
            f"nonperm_abstained={res['nonperm_abstained_only']}, nonperm_wrong={res['nonperm_wrong_count']}"
        )
        print("  Layer 1 (scorer vs compare):")
        for k, n in sorted(res["nonperm_by_layer1"].items(), key=lambda kv: -kv[1]):
            print(f"    {n:4d}  {k}")
        print("  Layer 2 (root cause category):")
        for k, n in sorted(res["nonperm_by_category"].items(), key=lambda kv: -kv[1]):
            print(f"    {n:4d}  {k}")


if __name__ == "__main__":
    main()
