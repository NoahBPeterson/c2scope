#!/usr/bin/env python3
"""Black-box IL-boundary NColor simulator & parity benchmark (17.00 / 19.16 / 19.29 / 19.38 x64).

Traces `@NColor@4` (pre-RA IL) and `@dop2_CodegenUpdate@4` (post-RA IL) with raw tuple/leaf/SYM words
(`C2TRACE_ILRAW=15`, `C2TRACE_ILSYMW=11`), normalizes 19.16 / 19.29 SYM and AVX-512 register-table
differences to `ncolsim.py`'s native IL model, runs `ncolsim.il_model_state` + `ncolsim.simulate(WALK_FULL)`,
and compares each predicted physical register against the post-RA ground truth.

Because `ncolor.obj`'s 35 internal candidate-loop helpers have internal linkage in 19.16 / 19.29 public PDBs,
this boundary path evaluates `ncolsim.py`'s full IL-only allocator model without internal `NCol*` hooks.

usage: tools/ncolsim.py ilbench SRC [--c2 BUILD] [--func F] [--show N] [-- <cl args>]
   or: tools/ncolil.py SRC [--c2 BUILD] [--func F] [--show N] [-- <cl args>]
"""
import collections
import contextlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2build
import ncolsim

# Live-verified OPREG leaf opcodes (sequential block: OPREG, OPSYMBOL, OPCONST, OPBASED, OPBASEINDEX,
# OPLOCALSCALED, OPSCALED) relative to 17.00's 0x4fb.
OPREG_BY_BUILD = {
    "17.00.61030-x64": 0x4FB,
    "17.00.50727-x64": 0x4FB,
    "19.16.27054-x64": 0x6AA,
    "19.29.30159-x64": 0x70A,
    "19.38.33145-x64": 0x7AA,
}

# Copy opcodes including 19.16/19.29 scalar double (`movsd`) and AVX2 (`vmov*`).
MODERN_COPY_OPS = ncolsim.COPY_OPS + (
    "movsd",
    "vmovss",
    "vmovsd",
    "vmovaps",
    "vmovapd",
    "vmovups",
    "vmovupd",
    "vmovdqa",
    "vmovdqu",
)

ILBENCH_USE = (
    "apps", "ranges", "live", "depth", "blk",
    "tied", "prefs", "useable", "anti", "order", "avail", "index",
    "xavail", "prefread", "fpflag", "antiread", "rbpread",
    "partlive", "defsplit", "tieread", "foldcost", "foldorder", "foldaddr", "pwlist", "prefregion",
    "subsume", "deadfirst", "ftc",
    "foldsim", "zoneswitch", "swlive",
)

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_XMM_NAME_RE = re.compile(r"^(?:[dif]?xmm|[yz]mm)(\d+)[hls]?$")
_NON_ALLOC_REGS = re.compile(r"^(?:k[0-7]|mm[0-7]|bnd[0-3]|tmm[0-7]|cr\d|dr\d|tr\d|[cdefgs]s|ssp[d]?)$")
_WIN64_XMM_VOL = frozenset("xmm%d" % k for k in range(6))
_WIN64_XMM_ALL = frozenset("xmm%d" % k for k in range(16))
_ALL_XMM_BANKS = tuple(sorted(set(ncolsim._BANK.values())))
_PSEUDO_DEF_OPS = frozenset(("enter", "OPENTER", "OPENTERLOAD", "prolog", "entry", "epilog", "ret", "OPRET", "OPNOP", "nop"))


def canonical_reg_alias(regnames):
    """Build {register_name: canonical_full_reg} extending ncolsim.ALIAS with AVX-512 xmm/ymm/zmm/fxmm names."""
    alias = dict(ncolsim.ALIAS)
    for name in regnames:
        if name in alias:
            continue
        m = _XMM_NAME_RE.match(name)
        if m:
            idx = int(m.group(1))
            if idx < 16:
                alias[name] = "xmm%d" % idx
    return alias


def reg_matches_type(reg_name, ty):
    """Guard bare operand names against register-name collisions (e.g. float local `ax:5004` vs 16-bit GPR `ax`)."""
    if not ty:
        return True
    try:
        sz = int(ty, 16) & 0xFFF
    except ValueError:
        sz = 8
    xmm = len(ty) == 4 and ty[0].lower() in ("5", "a", "b", "c", "d", "e")
    if reg_name.startswith(("xmm", "ymm", "zmm", "fxmm", "dxmm", "ixmm")):
        return xmm or sz in (4, 8, 16, 32, 64)
    if reg_name.startswith(("cc", "fcc", "mxcsr")):
        return ty in ("9000", "0")
    if _NON_ALLOC_REGS.match(reg_name):
        return False
    if xmm:
        return False
    if re.fullmatch(r"[abcd][lh]|[sd]il|[sb]pl|r(?:[89]|1[0-5])b", reg_name):
        return sz == 1
    if re.fullmatch(r"[abcd]x|[sd]i|[sb]p|r(?:[89]|1[0-5])w", reg_name):
        return sz == 2
    if re.fullmatch(r"e[abcd]x|e[sd]i|e[sb]p|r(?:[89]|1[0-5])d", reg_name):
        return sz == 4
    if re.fullmatch(r"r[abcd]x|r[sd]i|r[sb]p|r(?:[89]|1[0-5])", reg_name):
        return sz == 8
    return True


def normalize_raw_il(lines, build_ver):
    """A modern build's raw `R` / `S` IL dump lines in 17.00's leaf and SYM word layout (crates/ncol/src/il.rs)."""
    import c2ncol
    return c2ncol.normalize_raw_il(lines, build_ver)


def normalize_phys_regs(lines, reg_alias=None):
    """The `I` lines with AVX-512's `zmmN[h]` as 17.00's `ymmN[h]`; the bank names (`fxmmNs`, ..) and the upper halves a
    call clobbers stay as they are (crates/ncol/src/il.rs)."""
    import c2ncol
    return c2ncol.normalize_phys_regs(lines)


def split_disjoint_webs(pre_lines, pre_tups):
    """Split disjoint whole-symbol def-use webs prior to subsumption (modeling `NColCanon` web renaming).

    Uses forward reaching-definitions dataflow over `il_blocks(pre_tups)` and union-find over `(def, use)`
    edges for multi-definition roots without sub-symbol views, partial defs, non-REG refs, or tied physregs.
    Two-address read-modify-write instructions (`op r <- r ...`) union their reaching def(s) with the new
    definition so only true killing definitions can start an independent web. Rewrites only the exact
    `(tuple_n, leaf_idx)` `S` lines for separated webs (`web >= 1`) to fresh synthetic root IDs.
    """
    blocks = ncolsim.il_blocks(pre_tups)
    if not blocks:
        return pre_lines

    root_defs = collections.defaultdict(list)
    skip_roots = set()
    all_roots = set()
    for bi, b in enumerate(blocks):
        for t in b["tups"]:
            if t["kind"] != "I":
                continue
            ls = t.get("leafsym") or []
            for s in ls:
                if s and len(s) > 4:
                    r = s[4] or s[0]
                    if r:
                        all_roots.add(r)
                        if s[4] and s[4] != s[0]:
                            skip_roots.add(r)
            ks = list(t["dstk"]) + list(t["srck"])
            for k, s in zip(ks, ls):
                if k != 1 and s and len(s) > 4:
                    r = s[4] or s[0]
                    if r:
                        skip_roots.add(r)
            for i, (k, r) in enumerate(zip(t["dstk"], t.get("dstr") or [])):
                if k == 1 and r:
                    dv = t.get("dstv") or []
                    if i < len(dv) and not dv[i][0]:
                        skip_roots.add(r)
                    _c, ph = ncolsim._regleaf(t["dst"][i])
                    if ph is not None:
                        skip_roots.add(r)
                    root_defs[r].append((bi, t["n"]))
            for i, (k, r) in enumerate(zip(t["srck"], t.get("srcr") or [])):
                if k == 1 and r:
                    _c, ph = ncolsim._regleaf(t["src"][i])
                    if ph is not None:
                        skip_roots.add(r)

    multi_roots = {r for r, ds in root_defs.items() if len(ds) >= 2 and r not in skip_roots}
    if not multi_roots:
        return pre_lines

    nb = len(blocks)
    preds = [[] for _ in range(nb)]
    for bi, b in enumerate(blocks):
        for s in b["succ"]:
            if 0 <= s < nb:
                preds[s].append(bi)

    leaf_rewrite = {}
    next_synth = 0x70000001

    for r in sorted(multi_roots):
        b_events = [[] for _ in range(nb)]
        for bi, b in enumerate(blocks):
            for t in b["tups"]:
                if t["kind"] != "I":
                    continue
                tn = t["n"]
                nd = len(t["dst"])
                src_idxs = [nd + i for i, (k, sr) in enumerate(zip(t["srck"], t.get("srcr") or [])) if k == 1 and sr == r]
                dst_idxs = [i for i, (k, dr) in enumerate(zip(t["dstk"], t.get("dstr") or [])) if k == 1 and dr == r]
                if src_idxs or dst_idxs:
                    b_events[bi].append((tn, src_idxs, dst_idxs))

        gen = [None] * nb
        kill = [False] * nb
        all_def_ns = []
        for bi in range(nb):
            for tn, _src_idxs, dst_idxs in b_events[bi]:
                if dst_idxs:
                    gen[bi] = tn
                    kill[bi] = True
                    all_def_ns.append(tn)

        reach_in = [set() for _ in range(nb)]
        reach_out = [set() for _ in range(nb)]
        changed = True
        while changed:
            changed = False
            for bi in range(nb):
                rin = set()
                for p in preds[bi]:
                    rin |= reach_out[p]
                if bi == 0:
                    rin.add(0)
                rout = {gen[bi]} if kill[bi] else set(rin)
                if rin != reach_in[bi] or rout != reach_out[bi]:
                    reach_in[bi] = rin
                    reach_out[bi] = rout
                    changed = True

        parent = {d: d for d in all_def_ns}
        parent[0] = 0

        def _uf_find(x):
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        def _uf_union(a, b):
            ra, rb = _uf_find(a), _uf_find(b)
            if ra != rb:
                if ra < rb:
                    parent[rb] = ra
                else:
                    parent[ra] = rb

        use_events = []
        def_events = []
        for bi in range(nb):
            cur = set(reach_in[bi])
            for tn, src_idxs, dst_idxs in b_events[bi]:
                if src_idxs:
                    use_events.append((tn, src_idxs, set(cur)))
                    if len(cur) >= 2:
                        it = iter(cur)
                        fd = next(it)
                        for od in it:
                            _uf_union(fd, od)
                if dst_idxs:
                    if src_idxs and cur:
                        for prev_d in cur:
                            _uf_union(prev_d, tn)
                    def_events.append((tn, dst_idxs))
                    cur = {tn}

        webs = collections.defaultdict(list)
        for d in all_def_ns:
            webs[_uf_find(d)].append(d)
        if len(webs) <= 1:
            continue

        web_order = sorted(webs.keys(), key=lambda w: min(webs[w]))
        web_root_map = {}
        for wi, wk in enumerate(web_order):
            if wi == 0:
                web_root_map[wk] = r
            else:
                while next_synth in all_roots:
                    next_synth += 1
                web_root_map[wk] = next_synth
                all_roots.add(next_synth)

        for tn, dst_idxs in def_events:
            nr = web_root_map[_uf_find(tn)]
            if nr != r:
                for li in dst_idxs:
                    leaf_rewrite[(tn, li)] = nr
        for tn, src_idxs, rds in use_events:
            if not rds:
                continue
            wk = _uf_find(next(iter(rds)))
            nr = web_root_map.get(wk, r)
            if nr != r:
                for li in src_idxs:
                    leaf_rewrite[(tn, li)] = nr

    if not leaf_rewrite:
        return pre_lines

    out = []
    tn = 0
    in_leaf = False
    leaf_idx = -1
    for ln in pre_lines:
        k = ln[:1]
        if k in "BLKI":
            tn += 1
            in_leaf = False
            leaf_idx = -1
            out.append(ln)
        elif k == "R":
            if not in_leaf:
                in_leaf = True
            else:
                leaf_idx += 1
            out.append(ln)
        elif k == "S":
            nr = leaf_rewrite.get((tn, leaf_idx))
            if nr is not None:
                parts = ln.split()
                w = [int(x, 16) for x in parts[1:]]
                if len(w) > 4:
                    orig_r = w[4] or w[0]
                    if w[0] == orig_r:
                        w[0] = nr
                    w[4] = nr
                    out.append("S " + " ".join("%x" % x for x in w))
                    continue
            out.append(ln)
        else:
            out.append(ln)
    return out


def synthesize_subsumed_il(pre_lines, pre_tups, smap, lives):
    """Apply `ncolsim.il_subsume` merges to `pre_lines` to build the post-subsumption `il` stream."""
    dead_roots = {k for k, v in smap.items() if k != v}
    if not dead_roots:
        return list(pre_lines)
    deleted_ns = set()
    for t in pre_tups:
        if ncolsim._is_copy(t):
            dr = (t.get("dstr") or [None])[0]
            sr = (t.get("srcr") or [None])[0]
            if dr in smap and sr in smap and dr != sr and smap[dr] == smap[sr]:
                surv = smap[dr]
                if t["n"] not in lives.get(surv, {}).get("apps", ()):
                    deleted_ns.add(t["n"])

    out = []
    tn = 0
    skip_rs = False
    for ln in pre_lines:
        k = ln[:1]
        if k in "BLKI":
            tn += 1
            if tn in deleted_ns:
                addr = ln.split()[1]
                out.append("I %s op577 0 0 | <-" % addr)
                skip_rs = True
            else:
                skip_rs = False
                out.append(ln)
        elif k == "R":
            if skip_rs:
                if out and out[-1].startswith("I "):
                    out.append(ln)
                continue
            out.append(ln)
        elif k == "S":
            if skip_rs:
                continue
            parts = ln.split()
            w = [int(x, 16) for x in parts[1:]]
            if len(w) > 4:
                root = w[4] or w[0]
                if root in dead_roots:
                    surv = smap[root]
                    if w[0] == root:
                        w[0] = surv
                    w[4] = surv
                    out.append("S " + " ".join("%x" % x for x in w))
                    continue
            out.append(ln)
        else:
            out.append(ln)
    return out


@contextlib.contextmanager
def _ncolsim_build_ctx(build_ver):
    """Temporarily configure ncolsim's register/copy helpers for `build_ver` without altering 17.00 globals.

    Keeps `ncolsim.REGNAMES` at 17.00's canonical register numbering so `ncolsim._upper_half()` (128..143,
    196..243), `il_prefs_of` bank checks (320/336), and hoisted-constant symbol `k0` (which otherwise collides
    with AVX-512 op-mask `k0` at index 104 in 19.16/19.29) stay consistent across all x64 builds.
    """
    regnames_17 = ncolsim._regnames("17.00.61030-x64")
    regnames_ver = ncolsim._regnames(build_ver)
    reg_alias = canonical_reg_alias(regnames_ver)
    old_regnames = ncolsim.REGNAMES
    old_alias = dict(ncolsim.ALIAS)
    old_regleaf = ncolsim._regleaf
    old_copy_ops = ncolsim.COPY_OPS
    old_copy_op = ncolsim._copy_op
    old_il_lists = ncolsim.il_lists

    def _safe_regleaf(text):
        body, _, ty = text.rpartition(":")
        if not body:
            body, ty = text, ""
        a, eq, _b = body.partition("=")
        regs = ncolsim._regnames()
        if eq and a in regs:
            return None, a
        if body in regs and reg_matches_type(body, ty):
            return None, body
        return body, None

    def _modern_copy_op(t):
        if t["kind"] != "I" or t["op"] not in MODERN_COPY_OPS:
            return False
        if t["op"] in ("movsdx", "movsd", "movss", "vmovsd", "vmovss"):
            w = t.get("words") or []
            return len(w) > 4 and (w[4] & 0x1F000) == 0x5000
        return True

    def _ftc_aware_il_lists(f, tups=None):
        """Promote candidates whose post-`il_fold_too_cheap` lifetime spans multiple blocks from local to global."""
        out = old_il_lists(f, tups)
        blk = (f.get("state") or {}).get("blk") or []
        for c in f["cands"]:
            if not c.get("ranges"):
                continue
            fi, la = c["first"], c["last"]
            if fi < len(blk) and la < len(blk) and blk[fi] != blk[la]:
                nm = c["name"]
                if nm in out and out[nm] in (0, 2, 4):
                    out[nm] += 1
        return out

    ncolsim.REGNAMES = regnames_17
    ncolsim.ALIAS.update(reg_alias)
    ncolsim._regleaf = _safe_regleaf
    ncolsim.il_lists = _ftc_aware_il_lists
    if not build_ver.startswith("17.00"):
        ncolsim.COPY_OPS = MODERN_COPY_OPS
        ncolsim._copy_op = _modern_copy_op
    try:
        yield regnames_17, reg_alias
    finally:
        ncolsim.REGNAMES = old_regnames
        ncolsim.ALIAS.clear()
        ncolsim.ALIAS.update(old_alias)
        ncolsim._regleaf = old_regleaf
        ncolsim.COPY_OPS = old_copy_ops
        ncolsim._copy_op = old_copy_op
        ncolsim.il_lists = old_il_lists


def _raw_call_targets(raw_lines, build_ver):
    """Extract {tuple_addr_hex: (sym_ptr, src0_name, is_direct, is_internal_linkage)} from raw IL lines.

    Must run BEFORE `normalize_raw_il` so build-specific SYM linkage flag words are intact:
    - 17.00 / 19.16: SYM word[9] bit 0x2000 marks external linkage (`0x20` internal vs `0x2020` external).
    - 19.29: SYM word[14] bit 0x20000000 marks external linkage (`0x200000` internal vs `0x20200000` external).
    """
    out = {}
    n = len(raw_lines)
    i = 0
    while i < n:
        ln = raw_lines[i]
        if ln.startswith("I "):
            parts = ln.split()
            if len(parts) >= 3 and parts[2] in ("call", "OPCALL"):
                addr = parts[1]
                _, _, ops = ln.partition(" | ")
                d_s, _, s_s = ops.partition("<-")
                nd = len(ncolsim._ops(d_s))
                src_toks = ncolsim._ops(s_s)
                src0 = src_toks[0].rsplit(":", 1)[0] if src_toks else ""
                if src0.startswith("&"):
                    src0 = src0[1:]
                j = i + 1
                if j < n and raw_lines[j].startswith("R "):
                    j += 1
                lidx = 0
                sptr = 0
                is_dir = False
                is_internal = False
                while j < n and raw_lines[j][:1] in "RS":
                    if raw_lines[j].startswith("R "):
                        if lidx == nd:
                            rw = [int(x, 16) for x in raw_lines[j].split()[2:]]
                            kind = (rw[3] & 0xFF) if len(rw) > 3 else 0
                            is_dir = (kind == 4)
                            if is_dir and j + 1 < n and raw_lines[j + 1].startswith("S "):
                                sw = [int(x, 16) for x in raw_lines[j + 1].split()[1:]]
                                if sw:
                                    sptr = sw[0]
                                if build_ver.startswith("19.29"):
                                    if len(sw) > 14:
                                        is_internal = (sw[14] & 0x20000000) == 0
                                else:
                                    if len(sw) > 9:
                                        is_internal = (sw[9] & 0x2000) == 0
                            break
                        lidx += 1
                    j += 1
                out[addr] = (sptr, src0, is_dir, is_internal)
        i += 1
    return out


def _resolve_same_tu_callee(sptr, src0, sym_to_fn, fn_names):
    """Resolve a direct call target to a traced same-TU function name by SYM pointer or name/prefix."""
    if sptr and sptr in sym_to_fn:
        return sym_to_fn[sptr]
    if src0 in fn_names:
        return src0
    if len(src0) >= 40:
        matches = [f for f in fn_names if f.startswith(src0)]
        if len(matches) == 1:
            return matches[0]
    return None


def _is_exported_name(fn, exp):
    if not exp:
        return False
    if fn in exp:
        return True
    bare = fn.lstrip("?").split("@")[0]
    return bare in exp or ("_" + bare) in exp or (bare.lstrip("_") in exp)


def _callee_post_summary(post_raw, build_ver, reg_alias, sym_to_fn, fn_names, ltcg=False, exported_syms=None):
    """Infer a traced callee's locally written physical master registers and internal direct callees
    from its post-RA `@dop2_CodegenUpdate@4` IL."""
    exp = exported_syms or set()
    post_lines = normalize_phys_regs(normalize_raw_il(post_raw, build_ver), reg_alias)
    post_tups = ncolsim.il_parse(post_lines)
    call_tgts = _raw_call_targets(post_raw, build_ver)
    written = set()
    direct_callees = set()
    has_unknown_call = False
    for t in post_tups:
        if t["kind"] != "I":
            continue
        op = t["op"]
        if op in _PSEUDO_DEF_OPS:
            continue
        if op in ("call", "OPCALL"):
            addr = t["text"].split()[1]
            sptr, src0, is_dir, is_int = call_tgts.get(addr, (0, "", False, False))
            allow_link = is_int or ltcg
            callee = _resolve_same_tu_callee(sptr, src0, sym_to_fn, fn_names) if (is_dir and allow_link) else None
            if callee and _is_exported_name(callee, exp):
                callee = None
            if callee:
                direct_callees.add(callee)
            else:
                has_unknown_call = True
            for k, tok in zip(t["dstk"], t["dst"]):
                if k != 1:
                    continue
                _, ph = ncolsim._regleaf(tok)
                if ph and not ph.startswith("cc") and not ncolsim._phys_upper(ph):
                    al = reg_alias.get(ph)
                    if al and al != "rsp":
                        written.add(al)
            continue
        for k, tok in zip(t["dstk"], t["dst"]):
            if k != 1:
                continue
            _, ph = ncolsim._regleaf(tok)
            if ph and not ph.startswith("cc") and not ncolsim._phys_upper(ph):
                al = reg_alias.get(ph)
                if al and al != "rsp":
                    written.add(al)
    return written, direct_callees, has_unknown_call


def infer_callee_clobbers(pairs, build_ver, ltcg=False, exported_syms=None):
    """Build interprocedural per-caller call `REGSET` maps from traced same-TU post-RA IL.

    Accepts `pairs` as `[(fn, pre_raw, post_raw)]` or `[(fn, pre_raw, post_raw, sym_ptr)]` in TU
    compilation order. Under non-LTCG (`ltcg=False`, default), only direct calls to internal-linkage
    (`static` / anonymous-namespace) same-TU callees are tightened. Under `ltcg=True`, any traced
    direct callee in the same link unit NOT in `exported_syms` may propagate transitive Win64
    volatile register clobbers (exported, indirect, untraced, cyclic, or unknown callees keep full
    Win64 ABI clobbers).

    Returns `{caller_fn_name: {call_tuple_addr: set_of_clobbered_master_regs}}` (entries omitted
    when a caller has no tightened direct calls).
    """
    exp = set(exported_syms or ())

    def _is_exported(fn):
        if not exp:
            return False
        if fn in exp:
            return True
        bare = fn.lstrip("?").split("@")[0]
        return bare in exp or ("_" + bare) in exp or (bare.lstrip("_") in exp)
    norm_items = []
    for item in pairs:
        if len(item) >= 4:
            norm_items.append((item[0], item[1], item[2], item[3]))
        else:
            norm_items.append((item[0], item[1], item[2], 0))
    if len(norm_items) < 2:
        return {}

    fn_order = [x[0] for x in norm_items]
    sym_to_fn = {x[3]: x[0] for x in norm_items if x[3]}
    win64_vol = set(ncolsim.CALL_CLOBBER) | _WIN64_XMM_VOL

    with _ncolsim_build_ctx(build_ver) as (_regnames, reg_alias):
        local_info = {
            fn: _callee_post_summary(post_raw, build_ver, reg_alias, sym_to_fn, fn_order,
                                       ltcg=ltcg, exported_syms=exp)
            for fn, _pre_raw, post_raw, _sp in norm_items
        }

        def _transitive_clobbers(fn, allowed, visiting=None):
            if visiting is None:
                visiting = set()
            if fn not in allowed or _is_exported_name(fn, exp) or fn in visiting:
                return None
            w, dcs, unk = local_info[fn]
            if unk:
                return None
            vis = visiting | {fn}
            res = set(w)
            for dc in dcs:
                sub = _transitive_clobbers(dc, allowed, vis)
                if sub is None:
                    return None
                res |= sub
            return res & win64_vol

        out = {}
        all_fns = set(fn_order)
        for fn, pre_raw, _post_raw, _sp in norm_items:
            call_tgts = _raw_call_targets(pre_raw, build_ver)
            if call_tgts:
                pre_lines = normalize_phys_regs(normalize_raw_il(pre_raw, build_ver), reg_alias)
                pre_tups = ncolsim.il_parse(pre_lines)
                uses_fp = ncolsim.il_uses_float(pre_tups)
                has_xmm_any = any(
                    len(tok.rsplit(":", 1)[-1]) == 4 and tok.rsplit(":", 1)[-1][0].lower() in ("5", "a", "b", "c", "d", "e")
                    for t in pre_tups if t["kind"] == "I" for tok in t["dst"] + t["src"] if ":" in tok
                )
                xvol = _WIN64_XMM_VOL if (uses_fp or has_xmm_any) else _WIN64_XMM_ALL
                fallback = set(ncolsim.CALL_CLOBBER) | xvol
                rsets = {}
                any_tight = False
                for addr, (sptr, src0, is_dir, is_int) in call_tgts.items():
                    allow_link = is_int or ltcg
                    callee = _resolve_same_tu_callee(sptr, src0, sym_to_fn, fn_order) if (is_dir and allow_link) else None
                    clob = _transitive_clobbers(callee, all_fns, {fn}) if callee else None
                    if clob is not None:
                        rsets[addr] = clob
                        any_tight = True
                    else:
                        rsets[addr] = set(fallback)
                if any_tight:
                    out[fn] = rsets
        return out


def eval_function(fn_name, pre_raw, post_raw, build_ver, regsets=None):
    """Run full IL-only `ncolsim` on pre-RA IL and score against post-RA physical registers.

    Returns dict(func, int_ok, int_tot, xmm_ok, xmm_tot, misses=[(cand, cls, pred, gt)]).
    """
    with _ncolsim_build_ctx(build_ver) as (_regnames, reg_alias):
        pre_lines = normalize_phys_regs(normalize_raw_il(pre_raw, build_ver), reg_alias)
        post_lines = normalize_phys_regs(normalize_raw_il(post_raw, build_ver), reg_alias)
        pre_tups = ncolsim.il_parse(pre_lines)
        post_tups = ncolsim.il_parse(post_lines)
        if not pre_tups:
            return dict(func=fn_name, int_ok=0, int_tot=0, xmm_ok=0, xmm_tot=0, misses=[])
        split_lines = split_disjoint_webs(pre_lines, pre_tups)
        if split_lines is not pre_lines:
            pre_lines = split_lines
            pre_tups = ncolsim.il_parse(pre_lines)

        # Ground truth from post-RA IL: root SYM -> assigned physical register(s)
        post_sym_regs = collections.defaultdict(set)
        for t in post_tups:
            if t["kind"] != "I":
                continue
            for ops, ks, rs in ((t["dst"], t["dstk"], t["dstr"]), (t["src"], t["srck"], t["srcr"])):
                for tok, k, r in zip(ops, ks, rs):
                    if k != 1 or not r:
                        continue
                    body = tok.rsplit(":", 1)[0]
                    if "=" in body:
                        p, _nm = body.split("=", 1)
                        if p in reg_alias:
                            post_sym_regs[r].add(reg_alias[p])

        # Map pre-RA root SYMs to post-RA root SYMs via invariant in-memory Tuple* hex addresses
        post_by_addr = {t["text"].split()[1]: t for t in post_tups if t["kind"] == "I"}
        pre_to_post_root = collections.defaultdict(collections.Counter)
        for t in pre_tups:
            if t["kind"] != "I":
                continue
            pt = post_by_addr.get(t["text"].split()[1])
            if not pt:
                continue
            for side, kside, rside in (("dst", "dstk", "dstr"), ("src", "srck", "srcr")):
                for _ta, ka, ra, _tb, kb, rb in zip(t[side], t[kside], t[rside], pt[side], pt[kside], pt[rside]):
                    if ka == 1 and ra and kb == 1 and rb and rb in post_sym_regs:
                        pre_to_post_root[ra][rb] += 1

        f0 = {
            "func": fn_name, "il": pre_lines, "il_pre": pre_lines,
            "partlive": True, "defgap": 0, "zoneswitch": True, "swlive": True,
        }
        xpre = ncolsim.il_inputs(f0, "il_pre", partial_live=True, def_gap=0)
        uses_fp = ncolsim.il_uses_float(pre_tups)
        has_xmm_any = any(
            len(tok.rsplit(":", 1)[-1]) == 4 and tok.rsplit(":", 1)[-1][0].lower() in ("5", "a", "b", "c", "d", "e")
            for t in pre_tups if t["kind"] == "I" for tok in t["dst"] + t["src"] if ":" in tok
        )
        smap, lives = ncolsim.il_subsume(pre_tups, xpre, adjacent="dead-first")
        sub_lines = synthesize_subsumed_il(pre_lines, pre_tups, smap, lives)
        ftc = ncolsim.il_fold_too_cheap(pre_tups, xpre, 0 if uses_fp else 1)
        lives_ftc = ncolsim.il_apply_fold_too_cheap(lives, smap, ftc)

        ty = ncolsim.il_types(pre_tups)
        ix = ncolsim.il_index(pre_tups)
        nb = len(xpre["blocks"])
        info_arr = [0] * (nb * 13)
        for bi in range(nb):
            info_arr[bi * 13 + 11] = xpre["depth"][bi]

        anti_table = {
            0: [0, 1 << ncolsim.NUM["r12"], 0, 0],
            1: [0, (1 << ncolsim.NUM["rbp"]) | (1 << ncolsim.NUM["r13"]), 0, 0],
            2: [0, (1 << ncolsim.NUM["r12"]) | (1 << ncolsim.NUM["rbp"]) | (1 << ncolsim.NUM["r13"]), 0, 0],
        }

        cands = []
        gt_by_name = {}
        used_names = collections.Counter()
        for r in sorted(lives_ftc, key=lambda k: ix.get(k, 1 << 30)):
            v = lives_ftc[r]
            if not v["ranges"] or not v["apps"]:
                continue
            t_val = ty.get(r, 0x1008)
            is_x = not ncolsim.type_is_int(t_val)
            members = [m for m, dst in smap.items() if dst == r]
            if r not in members:
                members.append(r)
            gt_reg = None
            if r in post_sym_regs and len(post_sym_regs[r]) == 1:
                gt_reg = next(iter(post_sym_regs[r]))
            else:
                cnt = collections.Counter()
                for m in members:
                    for pr, c0 in pre_to_post_root.get(m, {}).items():
                        cnt[pr] += c0
                if cnt:
                    best_pr = cnt.most_common(1)[0][0]
                    if len(post_sym_regs[best_pr]) == 1:
                        gt_reg = next(iter(post_sym_regs[best_pr]))
            nm0 = xpre["cands"].get(r, {}).get("name") or ("s%x" % r)
            used_names[nm0] += 1
            cname = nm0 if used_names[nm0] == 1 else "%s$%d" % (nm0, used_names[nm0])
            if is_x:
                cl, sz = (t_val >> 12) & 0x1F, t_val & 0xFFF
                bank = ncolsim._BANK.get((cl, sz), 336 if sz == 4 else 320)
                useable = [[bank, 0xFFFF, 0, 0]]
            else:
                useable = [[0, 0x1FFDE, 0, 0]]
            cands.append({
                "name": cname,
                "sym": r,
                "index": ix.get(r, 0),
                "apps": list(v["apps"]),
                "ranges": [tuple(q) for q in v["ranges"]],
                "first": v["ranges"][0][0],
                "last": v["ranges"][-1][1],
                "useable": useable,
                "anti_r": [0],
                "tied": None,
                "prefwin": None,
                "prefs": [[]],
                "regions": [{"first": v["ranges"][0][0], "last": v["ranges"][-1][1], "reg": gt_reg}] if gt_reg else [],
                "prio": 0,
            })
            if gt_reg and (is_x == gt_reg.startswith("xmm")):
                gt_by_name[cname] = gt_reg

        st = {
            "ntup": xpre["ntup"],
            "blk": xpre["blk"],
            "info": info_arr,
            "live": xpre["live"],
            "maxlive": xpre["maxlive"],
            "avail": {},
            "prefwin": {},
            "anti": anti_table,
            "speed": 1,
        }
        f_rec = {
            "func": fn_name,
            "il": sub_lines,
            "il_pre": pre_lines,
            "cands": cands,
            "state": st,
            "given": [],
            "walk": ncolsim.WALK_FULL,
        }
        g = ncolsim.il_model_state(f_rec, ILBENCH_USE)
        xav = g["state"]["avail"]
        if regsets is not None:
            g["state"]["avail"].update(ncolsim.il_avail(pre_tups, g["state"]["ntup"], regsets=regsets))
            xav = ncolsim.il_xavail(pre_tups, g["state"]["ntup"], regsets=regsets)
            g["state"]["avail"].update(xav)
        elif has_xmm_any and not uses_fp:
            # Win64 ABI: calls in pure SIMD (__m128 / __m128i) functions clobber xmm0..5, not xmm0..15.
            xregsets = {}
            xvol = set(_WIN64_XMM_VOL)
            for t in pre_tups:
                if t["kind"] == "I" and t["op"] in ("call", "OPCALL"):
                    xregsets[t["text"].split()[1]] = set(ncolsim.CALL_CLOBBER) | xvol
            xav = ncolsim.il_xavail(pre_tups, g["state"]["ntup"], xregsets)
            g["state"]["avail"].update(xav)
        for bank in _ALL_XMM_BANKS:
            if bank in (320, 336):
                continue
            for k in range(16):
                if (320 + k) in xav:
                    g["state"]["avail"][bank + k] = xav[320 + k]
        g["walk"] = ncolsim.WALK_FULL
        got = ncolsim.simulate(
            g,
            prio_of=g.get("prio_of"),
            lists=g.get("lists"),
            prefs_of=ncolsim.il_prefs_of(g, g["prefs_src"]) if g.get("prefs_src") else None,
        )

        int_ok = int_tot = xmm_ok = xmm_tot = 0
        misses = []
        for c in g["cands"]:
            gt = gt_by_name.get(c["name"])
            if not gt:
                continue
            pred = got.get(c["name"])
            if gt.startswith("xmm"):
                xmm_tot += 1
                if pred == gt:
                    xmm_ok += 1
                else:
                    misses.append((c["name"], "xmm", pred, gt))
            else:
                int_tot += 1
                if pred == gt:
                    int_ok += 1
                else:
                    misses.append((c["name"], "int", pred, gt))
        return dict(func=fn_name, int_ok=int_ok, int_tot=int_tot, xmm_ok=xmm_ok, xmm_tot=xmm_tot, misses=misses)


def parse_trace_pairs(text, with_sym=False):
    """Extract [(func_name, pre_lines, post_lines)] (or 4-tuples with `sym_ptr` when `with_sym=True`)
    from raw c2trace output for hook 0 (@NColor@4) and hook 1 (@dop2_CodegenUpdate@4)."""
    import c2trace
    th = 0
    cur = {}
    pending = {}
    pairs = []
    for ln in text.splitlines():
        if ln.startswith("# thread "):
            th = int(ln.split()[2])
            continue
        if ln.startswith("T ") and th in cur:
            cur[th][3].append(ln[2:])
            continue
        if ln.startswith("E ") and "|" in ln:
            if th in cur:
                hk, fn, sp, ls = cur.pop(th)
                if hk == 0:
                    pending[(th, fn)] = (sp, ls)
                elif hk == 1 and (th, fn) in pending:
                    sp0, pre_ls = pending.pop((th, fn))
                    pairs.append((fn, pre_ls, ls, sp0 or sp) if with_sym else (fn, pre_ls, ls))
            head, _, rest = ln.partition("|")
            hk = int(head.split()[3])
            parts = c2trace._split(rest)
            fn = parts[0].strip('"') if parts else ("fn_%d" % len(pairs))
            sp = 0
            if len(parts) >= 2:
                try:
                    sp = int(parts[1], 16)
                except ValueError:
                    sp = 0
            cur[th] = [hk, fn, sp, []]
    for th, (hk, fn, sp, ls) in list(cur.items()):
        if hk == 0:
            pending[(th, fn)] = (sp, ls)
        elif hk == 1 and (th, fn) in pending:
            sp0, pre_ls = pending.pop((th, fn))
            pairs.append((fn, pre_ls, ls, sp0 or sp) if with_sym else (fn, pre_ls, ls))
    return pairs


def _il_spec_with_func_sym(il_spec):
    """Insert `FUNC->sym` pointer expression into `il_spec` so `parse_trace_pairs(..., with_sym=True)`
    can match direct call target `SYM*` pointers across 17.00, 19.16, and 19.29."""
    body = il_spec[1:] if il_spec.startswith("=") else il_spec
    parts = body.split(",")
    if not parts or ">" not in parts[0]:
        return il_spec
    sym_expr = parts[0].rsplit(">", 1)[0]
    return "=" + parts[0] + "," + sym_expr + ("," + ",".join(parts[1:]) if len(parts) > 1 else "")


def trace_ncolor_pairs(src, cl_args=None, func=None, build_ver=None, with_sym=False):
    """Run c2trace on `src` hooking @NColor@4 and @dop2_CodegenUpdate@4 with raw R/S IL words."""
    import c2trace
    ver = build_ver or c2build.name()
    if ver not in OPREG_BY_BUILD:
        sys.exit("ncolsim ilbench: supported on x64 NColor builds (17.00, 19.16, 19.29, 19.38); got %s" % ver)
    il_spec = c2build.hooks("il_spec", None)
    if not il_spec:
        sys.exit("ncolsim ilbench: build %s has no il_spec hook" % ver)
    spec = _il_spec_with_func_sym(il_spec)
    old_raw = os.environ.get("C2TRACE_ILRAW")
    old_sym = os.environ.get("C2TRACE_ILSYMW")
    os.environ["C2TRACE_ILRAW"] = "15"
    os.environ["C2TRACE_ILSYMW"] = "16"
    try:
        hooks = ["@NColor@4" + spec, "@dop2_CodegenUpdate@4" + spec]
        _, _, rc, out, text = c2trace.run_trace(src, hooks, cl_args or ["/O2"], quiet=True, func=func)
    finally:
        if old_raw is None:
            os.environ.pop("C2TRACE_ILRAW", None)
        else:
            os.environ["C2TRACE_ILRAW"] = old_raw
        if old_sym is None:
            os.environ.pop("C2TRACE_ILSYMW", None)
        else:
            os.environ["C2TRACE_ILSYMW"] = old_sym
    if rc != 0:
        sys.exit("ncolsim ilbench: cl failed (rc=%d):\n%s" % (rc, out[-400:]))
    return parse_trace_pairs(text, with_sym=with_sym)


def trace_ltcg_ncolor_pairs(main_src, with_srcs, build_ver=None, cl_args=None, exports=(), workdir=None, with_sym=True):
    """Build `/GL` objects and run a traced `link /LTCG` hooking `@NColor@4` and `@dop2_CodegenUpdate@4`."""
    import c2ltcg
    import c2trace
    import tempfile
    ver = build_ver or c2build.name()
    if ver not in OPREG_BY_BUILD:
        sys.exit("ncolsim eval_ltcg: supported on x64 NColor builds (17.00, 19.16, 19.29); got %s" % ver)
    il_spec = c2build.hooks("il_spec", None)
    if not il_spec:
        sys.exit("ncolsim eval_ltcg: build %s has no il_spec hook" % ver)
    spec = _il_spec_with_func_sym(il_spec)
    old_raw = os.environ.get("C2TRACE_ILRAW")
    old_sym = os.environ.get("C2TRACE_ILSYMW")
    old_rem = os.environ.get("C2TRACE_REMOTE")
    old_cc = os.environ.get("CCACHE")
    old_rt = c2trace.run_tool
    os.environ["C2TRACE_ILRAW"] = "15"
    os.environ["C2TRACE_ILSYMW"] = "16"
    os.environ["C2TRACE_REMOTE"] = "0"
    os.environ["CCACHE"] = "0"
    d = workdir or tempfile.mkdtemp(prefix="ncol_ltcg_")
    os.makedirs(d, exist_ok=True)
    more = [os.path.abspath(s) for s in with_srcs]
    exp_list = list(exports)
    built = {}

    def _ltcg_tool(args, trace=True, extra_env=None):
        src = args[-1]
        obj = next(a[3:] for a in args if a.startswith("/Fo"))
        asm = next((a[3:] for a in args if a.startswith("/Fa")), None)
        cl = [a for a in args[:-1] if not a.startswith(("/FA", "/Fa", "/Fo"))]
        rc, out, dll = c2ltcg.build([src] + more, cl, d if obj else os.path.dirname(obj),
                                    exp_list, old_rt, trace=trace, extra_env=extra_env, asm=asm, gl=True)
        built["dll"] = dll
        return rc, out

    c2trace.run_tool = _ltcg_tool
    try:
        hooks = ["@NColor@4" + spec, "@dop2_CodegenUpdate@4" + spec]
        _, _, rc, out, text = c2trace.run_trace(os.path.abspath(main_src), hooks, list(cl_args or ["/O2"]), quiet=True)
    finally:
        c2trace.run_tool = old_rt
        for k, prev in (("C2TRACE_ILRAW", old_raw), ("C2TRACE_ILSYMW", old_sym),
                        ("C2TRACE_REMOTE", old_rem), ("CCACHE", old_cc)):
            if prev is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = prev
    if rc != 0 or not built.get("dll"):
        raise RuntimeError("ncolil trace_ltcg_ncolor_pairs failed (rc=%d):\n%s" % (rc, out[-500:]))
    return parse_trace_pairs(text, with_sym=with_sym), built["dll"]


def eval_ltcg(main_src, with_srcs, build_ver, cl_args=None, exports=(), workdir=None, ltcg_ipra=True):
    """Run `ncolsim` across a `/GL` + `link /LTCG` build and score predicted physical registers."""
    pairs, dll = trace_ltcg_ncolor_pairs(
        main_src, with_srcs, build_ver=build_ver, cl_args=cl_args, exports=exports, workdir=workdir, with_sym=True
    )
    regsets = infer_callee_clobbers(pairs, build_ver, ltcg=ltcg_ipra, exported_syms=exports)
    rows = []
    tot_ok = tot_all = 0
    for fn, pre, post, _sp in pairs:
        res = eval_function(fn, pre, post, build_ver, regsets=regsets.get(fn))
        rows.append(res)
        tot_ok += res["int_ok"] + res["xmm_ok"]
        tot_all += res["int_tot"] + res["xmm_tot"]
    return {"dll": dll, "pairs": len(pairs), "ok": tot_ok, "total": tot_all, "rows": rows, "regsets_tight": sorted(regsets)}


def cmd_ilbench(argv):
    """CLI handler for `ncolsim.py ilbench SRC [--c2 BUILD] [--func F] [--show N] [-- <cl args>]`."""
    cl_args = []
    if "--" in argv:
        i = argv.index("--")
        cl_args = argv[i + 1:]
        argv = argv[:i]
    func = None
    show = 10
    pos = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--c2" and i + 1 < len(argv):
            os.environ["C2_BUILD"] = argv[i + 1]
            i += 2
        elif a.startswith("--c2="):
            os.environ["C2_BUILD"] = a.split("=", 1)[1]
            i += 1
        elif a == "--allow-local":
            os.environ["EFFECTMINE_ALLOW_LOCAL"] = "1"
            i += 1
        elif a == "--func" and i + 1 < len(argv):
            func = argv[i + 1]
            i += 2
        elif a.startswith("--func="):
            func = a.split("=", 1)[1]
            i += 1
        elif a == "--show" and i + 1 < len(argv):
            show = int(argv[i + 1])
            i += 2
        elif a.startswith("--show="):
            show = int(a.split("=", 1)[1])
            i += 1
        else:
            pos.append(a)
            i += 1
    if not pos:
        sys.exit(__doc__)
    src = pos[0]
    ver = c2build.name()
    pairs = trace_ncolor_pairs(src, cl_args=cl_args or ["/O2"], func=func, build_ver=ver, with_sym=True)
    if not pairs:
        sys.exit("ncolsim ilbench: no NColor/CodegenUpdate function pairs traced for %s (build %s)" % (src, ver))
    tu_regsets = infer_callee_clobbers(pairs, ver)
    ti_ok = ti_tot = tx_ok = tx_tot = 0
    all_misses = []
    for fn, pre, post, _sp in pairs:
        res = eval_function(fn, pre, post, ver, regsets=tu_regsets.get(fn))
        ti_ok += res["int_ok"]
        ti_tot += res["int_tot"]
        tx_ok += res["xmm_ok"]
        tx_tot += res["xmm_tot"]
        tot = res["int_tot"] + res["xmm_tot"]
        ok = res["int_ok"] + res["xmm_ok"]
        pct = 100.0 * ok / tot if tot else 100.0
        print("  %-44s int=%2d/%2d  xmm=%2d/%2d  tot=%2d/%2d (%5.1f%%)" % (
            fn[:44], res["int_ok"], res["int_tot"], res["xmm_ok"], res["xmm_tot"], ok, tot, pct))
        for cname, cls, pred, gt in res["misses"]:
            all_misses.append((fn, cname, cls, pred, gt))
    tot_ok = ti_ok + tx_ok
    tot = ti_tot + tx_tot
    print("ilbench (%s, %d funcs): int %d/%d (%.1f%%)  xmm %d/%d (%.1f%%)  total %d/%d (%.1f%%)" % (
        ver, len(pairs),
        ti_ok, ti_tot, 100.0 * ti_ok / max(ti_tot, 1),
        tx_ok, tx_tot, 100.0 * tx_ok / max(tx_tot, 1),
        tot_ok, tot, 100.0 * tot_ok / max(tot, 1),
    ))
    if show and all_misses:
        print("  mismatches (first %d of %d):" % (min(show, len(all_misses)), len(all_misses)))
        for fn, cname, cls, pred, gt in all_misses[:show]:
            print("    %-32s %-18s [%s] pred=%-5s gt=%s" % (fn[:32], cname[:18], cls, str(pred), gt))
    return 0


if __name__ == "__main__":
    sys.exit(cmd_ilbench(sys.argv[1:]))
