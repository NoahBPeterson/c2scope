#!/usr/bin/env python3
"""Stack-slot packing: what c2's packer did, a replay model, what-if edits, and the original's slot map.
Doc: docs/c2/slots.md

usage: c2trace.py slots <src> --func F [--export SNAP.json] [--keep DIR] [--all] [--tried N]
                        [--what EDIT ...] [--orig ORIG.s | --image EXE --va VA] [--search] [--top K]
                        [--ebpadj trace|model] [-- <cl args>]
       c2slots.py what SNAP.json EDIT [EDIT ...]          what-if on an exported snapshot (no compile)
       c2slots.py search SNAP.json --asm OUR.asm (--orig ORIG.s | --image EXE --va VA) [--top K] [--limit N]
                                                          (OUR.asm: DIR/<stem>.asm of the snapshot's compile with --keep DIR)
       c2slots.py orig (--orig ORIG.s | --image EXE --va VA)   the original's frame slots alone (push depth removed)
       c2slots.py ebpadj [--ebpadj trace|model] SNAP.json ...   the EBP adjustment: traced against the model's
                                                          (TryEbpAdjust, frame.md 4.9), and the listing's final offsets

The traced compile hooks ColorStackElements, colorElemental and the offset loop (hooks key `slots` in the build
table; 14.00 below). Per colour (slot) the report gives its creation number, sorted position, offset, size, summed
uses, key = 1000*uses/size and the members (listing name, first source line). Per element, in the order the packer
visits them (size ascending, uses descending, first to reach the count), it gives size, uses as the packer counted
them next to the listing's reference count, every colour tried with the reason it was refused (`size` = more than
twice the colour's size; `conf X` = conflicts with member X; `gs` = a /GS rule kept it out of a parameter home) and
where it ended. The model (Model below) then replays the colouring from the recorded elements and conflict sets
(LiveOnDef) and must reproduce the trace exactly; `model:` says whether it did.

The EBP adjustment (`lea ebp, [esp-N]`, x86 EBP frames with T > 128) is computed by ebp_adjust from the model's
colours and TryEbpAdjust's inputs (14.00 and 15.00: extra fields of the `sorted` and `elem` hooks, ADJ_HOOKS) and
compared with the traced value; `--ebpadj model` makes the final offsets ([ebp+N] after FixOffsetsForEbpAdj, checked
against the listing) use the model's value instead of the traced one.

EDIT (what-if; NAME = a listing name such as _i$123 / $T456 / tv89, an element name stem, or #IDX):
  uses:NAME=N[^]   N uses; the element moves to the end of its new (size, uses) run (with ^: the front)
  size:NAME=N      N bytes (re-sorted the same way)
  pos:NAME=P       visit it at position P of the visiting order
  conf+:A,B        add a conflict between A and B        conf-:A,B   remove it (both directions)
  add:NAME,SIZE,USES[,POS][,conf=A;B;...]   a new element (conflicting with A, B, ...)
Each prints the new offset of every element that moved.

--orig ORIG.s ('VA mnemonic operands' lines) or --image EXE --va VA: the original function's frame operands, with
push depth removed (esp operands) or from ebp, are aligned with our listing (regmap's alignment) and give each of
our elements the original's offset (side by side). --search then tries single edits (uses +-1..3, visiting position
within the size run, removing a conflict that refused a join, adding one that splits a colour) and ranks them by how
many elements end at the original's offset. x64 (cl 17.00): rsp depth and frame registers instead of push depth,
offsets back in the packer's coordinates without a fitted shift (orig_slots64; docs/c2/slots.md 6.2).
"""
import argparse, bisect, collections, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

ROLES = ["start", "pnew", "pnew_lod", "ptry", "pjoin", "pjoin_lod", "elem", "ctry", "cjoin", "cjoin_lod",
         "cnew_lod", "gs_join", "gs_new", "done", "redo", "sorted", "col", "mem"]
ROLES_EXTRA = ["frame", "fend", "col2", "mem2"]   # optional: the frame decision (name, argument area A, F, pushed bytes, B, ..),
                                  # F at encoding (name, FUNC+0x70: 0 once TryRemoveArgumentAreaFromStackFrame ran),
                                  # and a second offset-loop hook pair (col2/mem2) for builds with split EBP/ESP loops (12.00.8966)
# {SYM:x}: sym, index, size, uses, kind|fl5|fl6|fl7, key, name, alignCode, ty, SSR+0x28 ($T number)     {LOD:x}: 12 nodes of the SBV at x
SYM9 = "{x},{x}>0x3c,{x}>0x20,{x}>0x38,{x}>4,{x}>0x1c,{x}>0>4$,{x}>0x2c,{x}>0x10,{x}>0>0x28"
# 14.00.50727.762 (addresses: docs/c2/slots.md section 2; frame.md section 4)
HOOKS = [
    "@ColorStackElements@12=g10d123ac>0>0>4$,s1,g10d0faac>0,g10d0faa8>0,s2",
    "10beaf5a={SYM:eax},eax>0>0x1c,eax>0>0x18",       # param colour: SYM in eax
    "10beb009={LOD:eax}",                              # its LiveOnDef (SbvCopy source)
    "10beb143=ebx,edi,esi>4",                          # param colour tried: colour, element index, colour size
    "10beb1d8=ebx,{SYM:ebp}",                          # local joins a param home
    "10beb222={LOD:eax}",
    "@colorElemental@12={SYM:s1},g10d0fa98>0,g10d0faa8>0",
    "10beb791=ebp,edi>4",                              # colour tried (newest first): colour, its size
    "10beb81b=ebp",                                    # joined
    "10beb865={LOD:eax}",
    "10beb992={LOD:eax}",                              # new colour
    "@StkGSBufferLevel@4/xa0",                         # GS level of a joining buffer (exit eax)
    "10bebb02=eax",                                    # GS level of a new colour (al)
    "10beb25e=s5,s6,s7,s9",                            # colouring done: T, param colours offered, bEbp, param-home joins
    "10beb2d7=s5",                                     # undo: T >= 112 with a param home in an ESP frame
    "10beb36e=g10d0fa98>0,s5,s7,g10d0faa8>0,s16>0x5c,s16>0xac,g10d0fa94>0,g10d195cc>0>0x44c,g10d0d728>0,s16>0x48",
    "10beb584=s5,s8,eax",                              # offset loop: colour, base, members
    "10beb618=esi,esi>0x3c,ecx",                       # member: SYM, index, offset
]
SBV_14 = {"bits": 64, "next": 0xc, "words": 4}       # node: base, bits lo, bits hi, next
BUILD = {"14.00": dict(sbv=SBV_14, gs3=True, cap_note="FUNC+0x48")}


# the packer's rules that differ per build (table key `slots`; defaults = the x86 packer of section 1 of the doc):
# tround  T counts each colour rounded to this (x86 4, x64 16)      undo     the T >= 112 param-home undo exists
# up      offsets ascend from Alloc_local in colour order, every member at the colour's base (x64)
# palign  a param home also needs (home - 8) % alignment == 0 (x64)  capdef   alignment cap when FUNC's is 0
# argarea the final frame offset is packed + the outgoing-argument area (role `frame`, x64)
# sym     the SYM field template (SYM9)   sorted  field names of the `sorted` role   gsbit  /GS bit in its gsopt
# gs_join_probe  the gs_join hook is a probe whose first spec is the level (x86: StkGSBufferLevel's exit eax)
RULES = dict(tround=4, undo=True, up=False, palign=False, capdef=4, argarea=False, malign_def=False)


# TryEbpAdjust's inputs (frame.md 4.9; ebp_adjust below), appended to the `sorted` hook (after TryEbpAdjust, before
# the offset loop) as fields 10.. in ADJ_FIELDS order, and the member flag `SYM+0x37 & 0x40000` that
# StkColorWeightForEBPAdj skips, appended to the `elem` hook (field 12). Per build: FUNC, the globals, &RegSym[ebp].
ADJ_FIELDS = ("E", "eflags", "e60", "f52", "f60", "f64", "f4c", "cookie", "canon", "canonsz", "canonoff", "mdpad",
              "alignpad", "pogo", "fpo", "asmebp", "globopt", "wvmsafe", "speed", "stackcheck", "threshold", "ebpsym")
ADJ_HOOKS = {
    "14.00": dict(F="s16", ebpsym=0x10d0a1b0, elem="s1", g=dict(
        canon="10d0d730", mdpad="10d0f8ec", alignpad="10d0fa90", pogo="10d0ffdc", fpo="10d0d70c", asmebp="10d0f8e8",
        globopt="10d0d708", wvmsafe="10d07a24", speed="10d0d71c", stackcheck="10d0d724", threshold="10d08cc4")),
    "15.00.30729.1": dict(F="ebp>8", ebpsym=0x51250880, elem="s1", g=dict(
        canon="51253d24", mdpad="51255938", alignpad="51255adc", pogo="51256028", fpo="51253d00", asmebp="51255934",
        globopt="51253cfc", wvmsafe="5124e034", speed="51253d10", stackcheck="51253d18", threshold="512470c4")),
}


def adj_hook_fields(name):
    a = ADJ_HOOKS.get(name)
    if a is None:
        return None, None
    F, g = a["F"], a["g"]
    f = ["%s>0>0x44" % F, "%s>0>0x20" % F, "%s>0>0x60" % F, "%s>0x52" % F, "%s>0x60" % F, "%s>0x64" % F,
         "%s>0x4c" % F, "%s>0x5c>0x1c" % F, "g%s>0" % g["canon"], "g%s>0>0x1c" % g["canon"], "g%s>0>0x18" % g["canon"]]
    f += ["g%s>0" % g[k] for k in ADJ_FIELDS[11:-1]] + ["g%x" % a["ebpsym"]]     # &RegSym[ebp], relocated
    return ",".join(f), "%s>0>0x37" % a["elem"]


def _add_adj_hooks(name, hooks, roles):
    sf, ef = adj_hook_fields(name)
    if sf is None:
        return hooks
    out = []
    for h, r in zip(hooks, roles):
        out.append(h + "," + sf if r == "sorted" else h + "," + ef if r == "elem" else h)
    return out


def build_info():
    import c2build
    t = c2build.table()
    if t is None:
        return dict(name="14.00", hooks=_add_adj_hooks("14.00", HOOKS, ROLES), roles=list(ROLES), sbv=SBV_14,
                    v13=False, sym=SYM9, rules=dict(RULES))
    s = t.get("slots")
    if not s or "slots" not in t.get("hooks", {}):
        b = c2build.name()
        sys.exit("c2slots: build %s is not ported (StackPack mid-function probes in ColorStackElements/colorElemental "
                 "and FUNC frame offsets are not in tools/c2builds/%s.json; use `c2trace.py il --c2 %s` for pass-level "
                 "IL)" % (b, b, c2build.cli_name()))
    allh = t["hooks"]["slots"]
    names = ROLES + ROLES_EXTRA
    hooks = [h for h in allh if h]                  # a null entry: the role does not exist on that build
    roles = [names[k] for k, h in enumerate(allh) if h]
    hooks = _add_adj_hooks(c2build.name(), hooks, roles)
    return dict(name=c2build.name(), hooks=hooks, roles=roles, sbv=s["sbv"], v13=s.get("v13", False),
                sym=s.get("sym", SYM9), sorted=s.get("sorted"), gsbit=s.get("gsbit"), gs_join_probe=s.get("gs_join_probe"),
                besp=s.get("besp", False), dbl8=s.get("dbl8", "0"), rules={k: s.get(k, v) for k, v in RULES.items()})


def expand(h, sbv, sym=SYM9):
    def lod(x):
        nx = ">0x%x" % sbv["next"]
        return ",".join("%s>0%s#%d" % (x, nx * k, sbv["words"]) for k in range(12))
    h = re.sub(r"\{LOD:([^}]+)\}", lambda m: lod(m.group(1)), h)
    return re.sub(r"\{SYM:([^}]+)\}", lambda m: sym.replace("{x}", m.group(1)), h)


# ---------------------------------------------------------------- trace parsing
def _val(v):
    if v == "?" or v is None:
        return None
    if v.startswith('"'):
        return v.strip('"')
    if v.startswith("["):
        return [None if x == "?" else int(x, 16) for x in v[1:-1].split()]
    return int(v, 16)


def s32(x):
    return None if x is None else (x - (1 << 32) if x >= 1 << 31 else x)


def lod_bits(nodes, sbv):
    """(set of element indices, False or the last element index covered when the set has more than 12 nodes)."""
    out, trunc, last = set(), False, -1
    for k, n in enumerate(nodes):
        if not isinstance(n, list) or n[0] is None:
            break
        if sbv["bits"] == 64:
            base, lo, hi, nxt = n
            bits = (lo or 0) | (hi or 0) << 32
        else:
            base, nxt, bits = n
            bits = bits or 0
        i = 0
        while bits:
            if bits & 1:
                out.add(base + i)
            bits >>= 1
            i += 1
        last = base + sbv["bits"] - 1
        if k == 11 and nxt:
            trunc = True
        if not nxt:
            break
    return out, (last if trunc else False)


def _sym(v, k=0):
    kf = v[k + 4] or 0
    if not v[k + 6] and (kf & 0xff) == 4 and isinstance(v[k + 9], int) and v[k] is not None:
        v = list(v)
        v[k + 6] = "$T%d" % v[k + 9]                   # a front-end temporary: the listing calls it $T<SSR+0x28>
    return dict(sym=v[k], idx=v[k + 1], size=s32(v[k + 2]), uses=v[k + 3], kind=kf & 0xff, fl5=kf >> 8 & 0xff,
                fl6=kf >> 16 & 0xff, fl7=kf >> 24 & 0xff, key=v[k + 5], name=v[k + 6] if isinstance(v[k + 6], str) else None,
                align=(v[k + 7] or 0) & 0xff, ty=(v[k + 8] or 0) & 0xffff, tnum=v[k + 9])


def parse(log, info):
    """Per function: elements (by index), the final colouring run, the offsets the packer gave."""
    import c2trace
    roles = info.get("roles") or ROLES
    funcs, F, cur, col = [], None, None, None
    ctx, thr = {}, "0"              # c2 17.00 compiles on worker threads: "# thread N" says whose events follow
    for ln in log.splitlines():
        if ln.startswith("# thread "):
            ctx[thr] = (F, cur, col)
            thr = ln.split()[2]
            F, cur, col = ctx.get(thr, (None, None, None))
            continue
        if "|" not in ln or ln[:2] not in ("E ", "X "):
            continue
        head, _, rest = ln.partition("|")
        f = head.split()
        role = roles[int(f[3])]
        v = [_val(x) for x in c2trace._split(rest)]
        regs = [int(x, 16) for x in f[4:]]
        if role == "start":
            F = dict(name=v[0], nstack=v[2], nparams=v[3], elems={}, params=[], runs=[[]], cols=[], pend={},
                     done=None, redo=None, sorted=None, frame=None)
            funcs.append(F)
            cur = col = None
            continue
        if F is None:
            continue
        if role == "frame":
            if v[0] == F["name"] and F["frame"] is None:
                F["frame"] = dict(A=s32(v[1]), F=s32(v[2]), pushed=s32(v[3]), B=s32(v[4]))
                if len(v) >= 12:     # + FUNC+0x74 / +0x78 (frame registers of locals / params), RegSym[5] = rsp, the
                    rsp = (v[7] + 5 * 0x64) & 0xffffffff        # dynamic-alignment bit and cap, FUNC+0xe4 / +0xe8
                    F["frame"].update(lrsp=v[5] == rsp, prsp=v[6] == rsp, dyn=v[8] & 1, cap=v[9],
                                      alloca=bool(v[10] & 0x1000 or v[11] & 0x100))
            continue
        if role == "fend":
            if v[0] == F["name"] and F["frame"] is not None and "Fend" not in F["frame"]:
                F["frame"]["Fend"] = s32(v[1])
            continue
        run = F["runs"][-1]
        if role == "pnew":
            e = _sym(v)
            e.update(ssize=s32(v[10]), poff=s32(v[11]), param=True)
            F["elems"][e["idx"]] = e
            F["params"].append(e["idx"])
            cur = dict(idx=e["idx"])
        elif role in ("pnew_lod", "pjoin_lod", "cjoin_lod", "cnew_lod"):
            if cur is not None:
                bits, tr = lod_bits(v, info["sbv"])
                ce = F["elems"][cur["idx"]]
                ce["lod"], ce["lodtrunc"] = sorted(bits), tr
                if role == "cnew_lod":
                    cur["res"] = ("c", cur["ncol"])
        elif role == "ptry":
            F["pend"].setdefault(v[1], []).append(("p", v[0], s32(v[2])))
        elif role == "pjoin":
            e = _sym(v, 1)
            e["param"] = False
            old = F["elems"].get(e["idx"], {})
            old.update(e)
            F["elems"][e["idx"]] = old
            r = dict(idx=e["idx"], tries=F["pend"].pop(e["idx"], []), res=("p", v[0]), gs=0)
            run.append(r)
            cur = r
        elif role == "elem":
            e = _sym(v)
            e["param"] = False
            old = F["elems"].get(e["idx"], {})
            old.update(e)
            F["elems"][e["idx"]] = old
            if len(v) > 12 and v[12] is not None:
                old["f37"] = v[12]                    # SYM+0x37 (& 0x40000: StkColorWeightForEBPAdj skips it)
            r = dict(idx=e["idx"], tries=F["pend"].pop(e["idx"], []), res=None, ncol=v[10], gs=0)
            run.append(r)
            cur = r
        elif role == "ctry":
            if cur is not None:
                cur["tries"].append(("c", v[0], s32(v[1])))
        elif role == "cjoin":
            if cur is not None:
                cur["res"] = ("c", v[0])
        elif role in ("gs_join", "gs_new"):
            if cur is not None and "tries" in cur and (role == "gs_new" or f[0] == "X" or
                                                       (v and info.get("gs_join_probe"))):
                lvl = (regs[0] if f[0] == "X" else v[0]) & 0xff
                cur["gs"] = lvl if not info["v13"] else 1
        elif role == "done":
            v = v + [None] * 4
            ebp = (0 if v[2] else 1) if info.get("besp") else v[2]
            F["done"] = dict(T=v[0], npc=v[1], ebp=ebp, joins=v[3])
            cur = None
        elif role == "redo":
            F["redo"] = dict(T=v[0])
            F["runs"].append([])
            cur = None
        elif role == "sorted":
            if info.get("sorted"):                    # named fields (x64: no EBP frame, no EbpAdj)
                d = dict(zip(info["sorted"], v))
                ebp = (0 if d["besp"] else 1) if "besp" in d else (d.get("ebp") or 0)
                F["sorted"] = dict(ncol=d.get("ncol"), T=d.get("T"), ebp=ebp, nparams=d.get("nparams"),
                                   arraypad=d.get("pad"), fflags=d.get("fflags"), ebpadj=s32(d.get("ebpadj") or 0),
                                   gs=bool((d.get("gsopt") or 0) & (info.get("gsbit") or 0) and d.get("pad")),
                                   gscopies=bool((d.get("fflags") or 0) & 1), alloc=s32(d.get("alloc")),
                                   cap=d.get("cap"), dalign=d.get("dalign"))
                if not ebp and (d.get("dflags") or 0) & int(info.get("dbl8", "0"), 16):
                    # 12.00.8966: a function whose stack c2 aligns to 8 (`and esp, -8`): the ESP offset loop gives a
                    # colour with a double in it alignment 8 (1074bc70 -> 10793d52), the others _DefaultAlign
                    F["sorted"]["cap"] = 8
                    for x in F["elems"].values():
                        if x.get("ty") == 0x4008 and not x.get("param"):
                            x["align"] = 4                  # an alignment code: 1 << (4 - 1)
            elif info["v13"]:
                n, T, ebp, npar, pad, fflags, adj, gsopt, alloc, cap, dalign = v[:11]
                F["sorted"] = dict(ncol=n, T=T, ebp=ebp, nparams=npar, arraypad=pad, fflags=fflags, ebpadj=s32(adj),
                                   gs=bool((gsopt or 0) & 1 and pad), gscopies=False, alloc=s32(alloc), cap=cap,
                                   dalign=dalign)
            else:
                n, T, ebp, npar, pad, fflags, adj, gsopt, alloc, cap = v[:10]
                F["sorted"] = dict(ncol=n, T=T, ebp=ebp, nparams=npar, arraypad=pad, fflags=fflags, ebpadj=s32(adj),
                                   gs=bool((gsopt or 0) & 0x20000 and pad), gscopies=bool((fflags or 0) & 1),
                                   alloc=s32(alloc), cap=cap, dalign=4)
                if len(v) >= 10 + len(ADJ_FIELDS):      # TryEbpAdjust's inputs (ADJ_HOOKS)
                    F["sorted"]["adjin"] = dict(zip(ADJ_FIELDS, [s32(x) for x in v[10:10 + len(ADJ_FIELDS)]]),
                                                gsopt=gsopt, fflags=fflags)
            cur = None
        elif role in ("col", "col2"):
            col = dict(c=v[0], base=s32(v[1]), members=[])
            F["cols"].append(col)
        elif role in ("mem", "mem2"):
            if role == "mem2" and len(v) > 4 and (v[4] or 0) & 0xff != 4:
                v[2] = v[3]                         # a compiler temporary: no name record, its offset is in the SYM
            if col is not None:
                col["members"].append((v[1], s32(v[2])))
    return funcs


# ---------------------------------------------------------------- the model
def align4(n):
    return (n + 3) & ~3


def roundup(v, a):
    return (v + a - 1) & ~(a - 1) if a > 0 else v


class Model:
    """The packer of ColorStackElements / colorElemental / QSortColors / the offset loop, for one function.
    elems: {idx: dict(size, uses, param, never, align, gs, ty, fl7, ssize, poff)}; lod: {idx: set};
    fn: dict(npc, ebp, nparams, gs, gscopies, alloc, cap, dalign, ebpadj, v13)."""

    def __init__(self, elems, lod, fn, nall):
        self.e, self.fn, self.n = elems, fn, nall
        allm = (1 << nall) - 1
        self.lod = {}
        for i, x in elems.items():
            m = 0
            for b in lod.get(i, ()):
                m |= 1 << b
            self.lod[i] = allm | m if x.get("never") else m

    def conflict_member(self, E, members):
        """A member of `members` that conflicts with E (E in LOD[m] or m in LOD[E]), or None."""
        le = self.lod[E]
        for m in members:
            if le >> m & 1 or self.lod[m] >> E & 1:
                return m
        return None

    def amin(self, code, cap):
        a = (1 << (code - 1)) if code >= 1 else 0
        c = cap or self.fn.get("capdef") or 4
        return a if a < c else c

    def run(self, order, record=False):
        """order: element indices in visiting order (params included; they are coloured first, in that order)."""
        fn, e = self.fn, self.e
        params = [i for i in order if e[i]["param"]]
        locs = [i for i in order if not e[i]["param"]]
        log = {} if record else None

        def fresh(nparam_colours):
            cols = []
            for p in params[:nparam_colours]:
                cols.append(dict(members=[p], mask=1 << p, interf=self.lod[p], size=align4(e[p].get("ssize") or e[p]["size"]),
                                 uses=e[p]["uses"], poff=e[p].get("poff"), align=0, gs=0, created=len(cols), param=True))
            return cols

        npar = len(params)
        cols = fresh(npar)
        npc = fn["npc"] if fn.get("npc") is not None else npar
        T, joins = 0, 0
        gsfunc = fn.get("gs") or fn.get("gscopies")
        for E in locs:
            x = e[E]
            tries, done = [], False
            for c in range(npc):
                C = cols[c]
                if x["size"] > C["size"]:
                    tries.append((c, "size"))
                    continue
                if fn.get("palign"):
                    a = (1 << (x.get("align", 1) - 1)) if x.get("align", 1) >= 1 else 1
                    if C["poff"] is None or abs(C["poff"] - 8) % a:
                        tries.append((c, "align"))
                        continue
                if fn.get("v13"):
                    if fn.get("gs") and (x.get("fl7", 0) & 0x20 or (x["size"] > 4 and x.get("ty") != 0x4008)):
                        tries.append((c, "gs"))
                        continue
                elif gsfunc:
                    tries.append((c, "gs"))
                    continue
                m = self._cf(E, C)
                if m is not None:
                    tries.append((c, ("conf", m)))
                    continue
                C["members"].append(E)
                C["mask"] |= 1 << E
                C["interf"] |= self.lod[E]
                C["uses"] += x["uses"]
                joins += 1
                done = True
                if record:
                    log[E] = dict(tries=tries, res=c, new=False)
                break
            if not done:
                T = self._elemental(E, cols, npar, T, tries, log)
        undo = False
        if fn.get("undo", True) and not fn.get("ebp") and joins > 0 and T >= 0x70:
            undo = True
            cols, npar, T = [], 0, 0
            if record:
                log.clear()
            for E in locs:
                T = self._elemental(E, cols, 0, T, [], log)
        nfixed = npar
        created = list(cols)
        sort = T > 0x80 or bool(fn.get("gs")) or bool(fn.get("gscopies") and not fn.get("v13"))
        if sort:
            self._qsort(cols, nfixed, len(cols) - 1, bool(fn.get("ebp")))
        offs, bases = {}, []
        alloc = fn.get("alloc") or 0
        idxs = range(len(cols)) if fn.get("ebp") or fn.get("up") else range(len(cols) - 1, -1, -1)
        bases = [None] * len(cols)
        for c in idxs:
            C = cols[c]
            if c < nfixed:
                base = C["poff"]
            elif fn.get("up"):
                base, alloc = self._allotemp_up(alloc, C["size"], C["align"])
            else:
                alloc = self._allotemp(alloc, C["size"], C["align"])
                base = alloc
            if fn.get("ebp") and fn.get("v13"):              # 13.10 shows every colour, parameter homes too, rebiased
                base_shown = base + (fn.get("ebpadj") or 0)
            else:
                base_shown = base
            bases[c] = base_shown
            for m in C["members"]:
                offs[m] = self._member_off(C, c, nfixed, base, e[m])
        for p in params:                    # after the undo, params have no colour and keep their homes
            if p not in offs and e[p].get("poff") is not None:
                offs[p] = e[p]["poff"]
        return dict(cols=cols, created=created, T=T, undo=undo, sort=sort, bases=bases, offs=offs, log=log,
                    nfixed=nfixed, joins=joins)

    def _cf(self, E, C):
        if C["interf"] >> E & 1 or self.lod[E] & C["mask"]:
            m = self.conflict_member(E, C["members"])
            return m if m is not None else C["members"][0]
        return None

    def _elemental(self, E, cols, npar, T, tries, log):
        x, fn = self.e[E], self.fn
        for c in range(len(cols) - 1, npar - 1, -1):
            C = cols[c]
            if x["size"] > 2 * C["size"]:
                tries.append((c, "size"))
                continue
            m = self._cf(E, C)
            if m is not None:
                tries.append((c, ("conf", m)))
                continue
            C["members"].append(E)
            C["mask"] |= 1 << E
            C["interf"] |= self.lod[E]
            C["uses"] += x["uses"]
            if x["size"] > C["size"]:
                T += self._tr(x["size"]) - C["size"]
                C["size"] = x["size"]
            if x.get("gs"):
                C["gs"] = x["gs"]
            C["align"] = max(C["align"], self.amin(x.get("align", 3), fn.get("cap")))
            if log is not None:
                log[E] = dict(tries=tries, res=c, new=False)
            return T
        cols.append(dict(members=[E], mask=1 << E, interf=self.lod[E], size=x["size"], uses=x["uses"], poff=None,
                         align=self.amin(x.get("align", 3), fn.get("cap")), gs=x.get("gs", 0), created=len(cols),
                         param=False))
        if log is not None:
            log[E] = dict(tries=tries, res=len(cols) - 1, new=True)
        return T + self._tr(x["size"])

    def _tr(self, n):
        return roundup(n, self.fn.get("tround") or 4)

    def _cmp(self, p, x, d):
        if p["gs"] != x["gs"]:
            return (1 if d else -1) if p["gs"] > x["gs"] else (-1 if d else 1)
        kp, kx = 1000 * p["uses"] // p["size"], 1000 * x["uses"] // x["size"]
        return 0 if kp == kx else (1 if kp > kx else -1)

    def _qsort(self, a, lo, hi, d):
        while lo < hi:
            mid = (lo + hi) // 2
            a[lo], a[mid] = a[mid], a[lo]
            last = lo
            for i in range(lo + 1, hi + 1):
                if self._cmp(a[lo], a[i], d) < 0:
                    last += 1
                    a[last], a[i] = a[i], a[last]
            a[lo], a[last] = a[last], a[lo]
            self._qsort(a, lo, last - 1, d)
            lo = last + 1

    @staticmethod
    def _allotemp_up(alloc, size, align):
        """x64 allotemp 0x10047e30 / align_base 0x10047e90: (base, new Alloc_local); the frame grows upward."""
        align = align or 16                        # TLS+0x11698, the default alignment
        size = roundup(size, align)
        if size == 1:
            base = alloc
        elif size == 2 and align > 1:
            base = (alloc + 1) & ~1
        else:
            base = roundup(alloc, align)
        return base, base + size

    def _allotemp(self, alloc, size, align):
        fn = self.fn
        cap = fn.get("cap") or 4
        if align:
            align = min(align, cap)
            size = roundup(size, align)
        if fn.get("v13"):
            d = align if align else (fn.get("dalign") or 4)
            v = size - alloc
            if size == 2:
                v = roundup(v, d) if d <= 1 else (v + 1) & ~1
            elif size != 1:
                v = roundup(v, d)
            return -v
        d = align if align else 4
        return -roundup(size - alloc, d)

    def _member_off(self, C, c, nfixed, base, m):
        fn = self.fn
        if not fn.get("ebp") or fn.get("up"):
            return base
        a0 = (1 << (m.get("align", 3) - 1)) if m.get("align", 3) >= 1 else 0
        if c < nfixed:
            a = a0 if a0 < 4 else 4
        else:
            cap = fn.get("cap") or 4
            a = a0 if a0 < cap else cap
        if a == 0 and fn.get("malign_def"):
            a = fn.get("dalign") or 4
        t = m["size"] - C["size"] - base
        if fn.get("v13"):
            if m["size"] == 2:
                t = roundup(t, a) if a <= 1 else (t + 1) & ~1
            elif m["size"] != 1:
                t = roundup(t, a)
            return (fn.get("ebpadj") or 0) - t
        return -roundup(t, a)


# ---------------------------------------------------------------- the EBP adjustment
def _idiv(a, b):
    """C's signed division (truncates toward zero)."""
    q = abs(a) // abs(b)
    return q if (a >= 0) == (b >= 0) else -q


def ebp_adjust(s, res):
    """TryEbpAdjust 0x10bebd40 (15.00 0x5113a720) with EbpAdjIsLegal, WorthitEbpAdj, StkColorWeightForEBPAdj, on the
    model's colours in their final (sorted) order. frame.md 4.9.
    -> dict(adj, known, why, cand=[(candidate, EbpAdj after WorthitEbpAdj's colour-boundary loop, w0, w, kept)],
    alignpad, os15 (the /Os +15 applied), dummy (a note: the dummy colour is not modelled)).
    known=False: the snapshot lacks the inputs (no `adjin`: older trace, or 13.x) and only the gates decided nothing."""
    fn = s["fn"]
    T = res["T"]
    A = fn.get("adjin")
    out = dict(adj=0, known=True, why="", cand=[], alignpad=None)
    if T <= 0x80:
        out["why"] = "T <= 128: not tried"
        return out
    if not fn.get("ebp"):
        out["why"] = "ESP frame: not legal"
        return out
    if not A:
        out.update(known=False, why="T > 128, EBP frame, but no TryEbpAdjust inputs in the snapshot")
        return out
    cols, npar, n = res["cols"], res["nfixed"], len(res["cols"])
    alloc = fn.get("alloc") or 0
    ebpsym = (A.get("ebpsym") or 0) & 0xffffffff
    fflags = A.get("fflags") or 0
    E = A["E"] or 0
    canon = bool(A.get("canon"))
    st = dict(adj=0, pad=A.get("mdpad") or 0)

    def legal():
        return (A["pogo"] != 1 and A["fpo"] != 0 and not A["asmebp"] and not (fflags & 0x20000000)
                and not ((A["eflags"] or 0) & 0x400) and (A["f64"] & 0xffffffff) == ebpsym and not (fn.get("cap") or 0)
                and (A["f60"] & 0xffffffff) == ebpsym)

    def weight(c, end, adj):                       # StkColorWeightForEBPAdj(c, end, adj)
        base = E + adj
        hi, lo = base + 0x80, base - 0x80
        if canon:
            hi -= (A["canonsz"] or 0) + st["pad"]
        C = cols[c]
        size = C["size"]
        start = end - size
        if start >= hi or end <= lo:
            return 0
        if start < lo:
            return _idiv((end - lo) * C["uses"], size)
        if end > hi:
            w = 0
            for m in C["members"]:
                x = s["elems"][m]
                if (x.get("f37") or 0) & 0x40000:
                    continue
                w += _idiv((x["size"] - end + hi) * x["uses"], x["size"])
            return _idiv(w * 3, 4)
        return C["uses"]

    def worthit():                                  # WorthitEbpAdj
        st["pad"] = A.get("mdpad") or 0
        if canon:
            ebx, first = 0, True
            if (A["f52"] & 1 and (A["f60"] & 0xffffffff) != ebpsym
                    and ((A["eflags"] or 0) & 0x1000 or fflags & 0x140000)):
                st["pad"] += 4
            if fn.get("gs") and A.get("cookie") is not None:     # GS on and FUNC+0x5c (__$ArrayPad) set
                ebx = A["cookie"]
            ebp_ = -alloc
            if fflags & 0x100000:
                out["dummy"] = "FUNC flags & 0x100000: StkCheckIfDummyColorNeeded not modelled (assumed no dummy)"
            for c in range(npar, n):
                C = cols[c]
                if C["size"] + ebx > st["adj"]:
                    st["adj"] = ebx
                    if not C.get("gs"):
                        break
                a = C["align"] or 1
                rs = roundup(C["size"], a)
                ebp_ = roundup(ebp_ + rs, a)
                ebx = roundup(ebx + rs, a)
                if ebp_ - ebx != (A["canonsz"] or 0) + st["pad"]:
                    if not first:
                        return False, 0, 0
                    st["pad"] = ebp_ - (A["canonsz"] or 0) - ebx
                    if st["pad"] < 0:
                        return False, 0, 0
                first = False
            if st["adj"] % 4:
                return False, 0, 0
        w0 = wa = cum = 0
        for c in range(n):
            cum += cols[c]["size"]
            w0 += weight(c, cum, 0)
            wa += weight(c, cum, st["adj"])
        if (A["globopt"] and not A["wvmsafe"] and (A["eflags"] or 0) & 0x1000 and not A["speed"] and not A["f52"] & 1
                and not A["stackcheck"] and (A["e60"] & 0xffffffff) < (A["threshold"] & 0xffffffff)):   # and FUNC+0x4c == 0: the hook
            # sees TryEbpAdjust's result there, not its input; it is 0 the first time a function is packed
            w0 += 15                                # /Os, SEH-free, small stack: the unadjusted frame gets +15
            out["os15"] = True
        return wa >= w0 + 3, w0, wa

    st["adj"] = 0x78 - E
    if st["adj"] > 0 and legal():
        c0 = st["adj"]
        ok, w0, wa = worthit()
        out["cand"].append((c0, st["adj"], w0, wa, ok))
        if ok:
            out.update(adj=st["adj"], why="first candidate 0x78 - %d" % E, alignpad=st["pad"])
            return out
    elif st["adj"] > 0:
        out["why"] = "not legal"
        return out
    if not (fn.get("gs") or fflags & 1):
        out["why"] = out["why"] or "first candidate not worth it, no GS"
        return out
    if not legal():
        out["why"] = "not legal"
        return out
    gsb = 0
    for c in range(npar, n):
        gsb += roundup(cols[c]["size"], 4)
        if not cols[c].get("gs"):
            break
    cand = min(gsb - alloc + 0x80, T - alloc - 0x80)
    st["adj"] = (cand + 3) & ~3
    if gsb:
        c0 = st["adj"]
        ok, w0, wa = worthit()
        out["cand"].append((c0, st["adj"], w0, wa, ok))
        if ok:
            out.update(adj=st["adj"], why="GS candidate min(%d - %d + 128, %d - %d - 128)" % (gsb, alloc, T, alloc),
                       alignpad=st["pad"])
            return out
    out["why"] = "no candidate worth it"
    return out


EBPADJ_MODE = "trace"      # --ebpadj model: final offsets use the model's EbpAdj (ebp_adjust), not the traced one


def used_ebpadj(s, res):
    """(EbpAdj, AlignPad) the final offsets use: traced, or with --ebpadj model the model's."""
    A = s["fn"].get("adjin") or {}
    if EBPADJ_MODE == "model":
        ea = res.get("ebpadj") or ebp_adjust(s, res)
        if ea["known"]:
            return ea["adj"], ea["alignpad"] if ea["alignpad"] is not None else A.get("alignpad")
    return s["fn"].get("ebpadj") or 0, A.get("alignpad")


def fix_offset(off, adj, A, alignpad):
    """FixOffsetsForEbpAdj 0x10bec220 for one frame offset (an auto's SSR+0x18 or a temp's SYM+0x28)."""
    if not adj:
        return off
    if A and A.get("canon") and off <= 0 and adj + off >= (A["canonoff"] or 0) - (alignpad or 0):
        return off + (A["canonsz"] or 0) + adj + (alignpad or 0)
    return off + adj


# ---------------------------------------------------------------- snapshot
def snapshot(F, info, lst=None):
    """The JSON snapshot of one function: everything the model needs plus the observed result."""
    run = F["runs"][-1]
    elems = {}
    for i, x in F["elems"].items():
        y = {k: x.get(k) for k in ("idx", "size", "uses", "param", "kind", "fl6", "fl7", "key", "name", "align", "ty",
                                   "ssize", "poff", "lod", "lodtrunc", "tnum", "f37")}
        y["never"] = bool((x.get("fl6") or 0) & 4)
        y["gs"] = 0
        elems[i] = y
    for r in run:
        if r["idx"] in elems:
            elems[r["idx"]]["gs"] = r.get("gs", 0)
    S = F["sorted"] or {}
    infer(F, elems, S, info)
    fn = dict(npc=(F["done"] or {}).get("npc"), ebp=S.get("ebp"), nparams=S.get("nparams"), gs=S.get("gs"),
              gscopies=S.get("gscopies"), alloc=S.get("alloc"), cap=S.get("cap"), dalign=S.get("dalign"),
              ebpadj=S.get("ebpadj"), v13=info["v13"], T=S.get("T"), ncol=S.get("ncol"))
    if S.get("adjin"):
        fn["adjin"] = S["adjin"]
    rules = info.get("rules") or RULES
    if rules != RULES:                             # x64 and later: the rules of the build table (RULES)
        fn.update(rules)
    if F.get("frame"):
        fn["frame"] = F["frame"]
    obs = dict(run=[dict(idx=r["idx"], tries=r["tries"], res=r["res"], ncol=r.get("ncol")) for r in run],
               undo=F["redo"] is not None, cols=[dict(c=c["c"], base=c["base"], members=c["members"]) for c in F["cols"]],
               done=F["done"])
    return dict(build=info["name"], func=F["name"], nstack=F["nstack"], params=F["params"], elems=elems, fn=fn,
                obs=obs, listing=lst or {})


def infer(F, elems, S, info):
    """LiveOnDef sets cut at 12 nodes lose bits, never add any. Where the trace refused a colour for a conflict that
    the recorded sets do not show, the conflict is with a member whose set (or the element's) was cut: those pairs
    are added to `lod` (and listed in `inferred`), except for elements that end in one colour (they are compatible)."""
    if not any(x.get("lodtrunc") is not False and x.get("lodtrunc") is not None for x in elems.values()):
        return
    allb = lambda x: x.get("never")
    L = {i: set(x.get("lod") or ()) for i, x in elems.items()}

    def unknown(x, b):
        t = elems[x].get("lodtrunc")
        return t is not None and t is not False and b > t

    def conf(E, m):
        return allb(elems[E]) or allb(elems[m]) or m in L[E] or E in L[m]
    gsfunc = bool(S.get("gs") or (S.get("gscopies") and not info["v13"]))
    for k, run in enumerate(F["runs"]):
        if not run:
            continue
        members, final = {}, {}
        if k == 0:
            for c, p in enumerate(F["params"]):
                members[c] = [p]
        for r in run:
            if r["res"]:
                final[r["idx"]] = r["res"][1]
        for c, p in enumerate(F["params"] if k == 0 else []):
            final[p] = c
        for r in run:
            E = r["idx"]
            x = elems.get(E)
            if x is None:
                continue
            for kind, c, csz in r["tries"]:
                if r["res"] and (kind == r["res"][0] or kind == "c") and c == r["res"][1]:
                    continue
                if csz is not None and x["size"] > (csz if kind == "p" else 2 * csz):
                    continue
                if kind == "p" and gsfunc and not info["v13"]:
                    continue
                if kind == "p" and (info.get("rules") or RULES).get("palign") and c < len(F["params"]):
                    po = elems.get(F["params"][c], {}).get("poff")
                    al = 1 << (x.get("align", 1) - 1) if x.get("align", 1) >= 1 else 1
                    if po is None or abs(po - 8) % al:
                        continue                  # refused for the home's alignment, not a conflict
                M = members.get(c, [])
                if any(conf(E, m) for m in M):
                    continue
                cand = [m for m in M if (unknown(E, m) or unknown(m, E)) and final.get(m) != final.get(E)]
                for m in cand:
                    L[E].add(m)
                    L[m].add(E)
                    elems[E].setdefault("inferred", []).append(m)
                    elems[m].setdefault("inferred", []).append(E)
            if r["res"]:
                members.setdefault(r["res"][1], []).append(E)
    for i, x in elems.items():
        if x.get("inferred"):
            x["lod"] = sorted(L[i])


def load(path):
    s = json.load(open(path))
    s["elems"] = {int(k): v for k, v in s["elems"].items()}
    s["listing"] = {int(k): v for k, v in s.get("listing", {}).items()}
    return s


def base_order(s):
    """Visiting order = element index order (EnumerateStackElements numbers the sorted list)."""
    return sorted(s["elems"])


def model_of(s, elems=None, lod=None):
    elems = elems or s["elems"]
    lod = lod if lod is not None else {i: set(x.get("lod") or ()) for i, x in elems.items()}
    n = max(list(elems) + [s.get("nstack") or 0]) + 1
    return Model(elems, lod, s["fn"], max(n, s.get("nstack") or 0))


def check(s, res):
    """Differences between a model run and the trace (empty = exact)."""
    obs, bad = s["obs"], []
    if not obs["cols"]:
        return ["no offset events in the trace"]
    if obs["undo"] != res["undo"]:
        bad.append("undo: trace %s, model %s" % (obs["undo"], res["undo"]))
    # colouring decisions (last run)
    log = res["log"]
    for r in obs["run"]:
        m = log.get(r["idx"])
        if m is None:
            bad.append("element %d: not coloured by the model" % r["idx"])
            continue
        if r["res"] is not None:
            want = r["res"][1]
            if want != m["res"]:
                bad.append("element %d: trace colour %s, model %d" % (r["idx"], want, m["res"]))
        tt = [t[1] for t in r["tries"] if t[1] != (r["res"] or (0, -1))[1]]
        mt = [c for c, why in m["tries"]]
        if tt != mt:
            bad.append("element %d: tried %s in the trace, %s in the model" % (r["idx"], tt, mt))
    # sorted order, bases, member offsets
    tc = [sorted(i for i, _ in c["members"]) for c in sorted(obs["cols"], key=lambda c: c["c"])]
    mc = [sorted(C["members"]) for C in res["cols"]]
    if tc != mc:
        k = next((k for k in range(min(len(tc), len(mc))) if tc[k] != mc[k]), min(len(tc), len(mc)))
        bad.append("colour order differs from sorted position %d (%d colours in the trace, %d in the model)"
                   % (k, len(tc), len(mc)))
    for c in obs["cols"]:
        if c["c"] < len(res["bases"]) and res["bases"][c["c"]] != c["base"]:
            bad.append("colour %d: base %s in the trace, %s in the model" % (c["c"], c["base"], res["bases"][c["c"]]))
        for i, off in c["members"]:
            if res["offs"].get(i) != off:
                bad.append("element %d: offset %s in the trace, %s in the model" % (i, off, res["offs"].get(i)))
    ea = res.get("ebpadj") or ebp_adjust(s, res)
    res["ebpadj"] = ea
    if ea["known"] and s["fn"].get("ebpadj") is not None and ea["adj"] != s["fn"]["ebpadj"]:
        bad.append("EbpAdj %s in the trace, %s in the model (%s)" % (s["fn"]["ebpadj"], ea["adj"], ea["why"]))
    return bad


# ---------------------------------------------------------------- listing
SYMLINE = re.compile(r"^(\S+) = (-?\d+)\s*(?:; size = (\d+))?\s*$")      # x64 listings give no size
OPSYM = re.compile(r"([_$A-Za-z0-9?@]+)\[(?:esp|ebp|rsp|rbp|r1[0-5]\b)")


def listing_slots(asm, func):
    """{listing symbol: dict(off, size, refs, line)} for one function of a /FAsc listing."""
    import c2trace
    text = open(asm, errors="replace").read()
    i, j = c2trace.listing_proc(text, func)
    head = text[:i].splitlines()
    syms = {}
    for ln in reversed(head[-4000:]):
        m = SYMLINE.match(ln)
        if not m:
            if syms or ln.strip() == "" or ln.startswith(";") or "PROC" in ln or "ENDP" in ln:
                if syms and not ln.startswith("_") and not ln.startswith("$") and not ln.startswith("tv"):
                    break
                continue
            break
        syms[m.group(1)] = dict(off=int(m.group(2)), size=int(m.group(3)) if m.group(3) else None, refs=0, line=None,
                                lines=[])
    line = None
    for ln in text[i:j].splitlines():
        m = re.match(r"^; (\d+)\s*:", ln)
        if m:
            line = int(m.group(1))
            continue
        code = ln.split(";")[0]
        for m in OPSYM.finditer(code):
            s = syms.get(m.group(1))
            if s is not None:
                s["refs"] += 1
                if s["line"] is None:
                    s["line"] = line
    return syms


def frame_deltas(fr):
    """(locals, parameter homes): what MdmInsertEntryExit and the listing add to a packed offset / a home (8 + 8i).
    Locals: + A when their frame register (FUNC+0x74) is rsp and B == A, else + A - B (alloca frames: rbp = rsp + B;
    dynamic alignment: the aligned rbp, so + 0). Homes: + F + pushed bytes, - B when the parameters' frame register
    (FUNC+0x78) is not rsp (alloca: rbp, or r13 next to a dynamically aligned rbp), - F when
    TryRemoveArgumentAreaFromStackFrame deleted the `sub rsp, F` (F = 0 at encoding: role `fend`). Frame records
    without the registers: the rsp rule."""
    lrsp, prsp = fr.get("lrsp", True), fr.get("prsp", True)
    gone = fr["F"] if fr.get("Fend") == 0 and fr["F"] else 0     # the argument area removed: homes - F
    return (fr["A"] if lrsp and fr["B"] == fr["A"] else fr["A"] - fr["B"],
            fr["F"] + fr["pushed"] - (0 if prsp else fr["B"]) - gone)


def attach_listing(F, syms):
    """{element idx: dict(lname, loff, lsize, lrefs, line)} by name stem (or tv<key>) and final offset."""
    offs = {}
    fr = F.get("frame")                     # x64: the listing gives [rsp+N], i.e. packed + A (homes: + F + pushed)
                                            # (alloca / dynamic alignment: frame_deltas)
    for c in F["cols"]:
        for i, off in c["members"]:
            offs[i] = off
            if fr and off is not None:
                offs[i] = off + frame_deltas(fr)[1 if c["c"] < len(F["params"]) else 0]
    used, out = set(), {}
    by = collections.defaultdict(list)
    for n, s in syms.items():
        by[n.split("$")[0] if not n.startswith("$") else n].append(n)
    for i, e in F["elems"].items():
        cands = []
        if e.get("name"):
            nm = e["name"]
            stem = nm if nm.startswith("$") else nm.split("$")[0]
            cands = [n for n in by.get(stem, []) + by.get("_" + stem, []) + ([nm] if nm in syms else []) if n not in used]
        else:
            t = "tv%d" % (e.get("key") or -1)
            cands = [t] if t in syms else []
        pick = [n for n in cands if syms[n]["off"] == offs.get(i)] or ([cands[0]] if len(cands) == 1 else [])
        if pick:
            n = pick[0]
            used.add(n)
            s = syms[n]
            out[i] = dict(lname=n, loff=s["off"], lsize=s["size"], lrefs=s["refs"], line=s["line"])
    return out


def ename(s, i):
    L = s["listing"].get(i)
    if L:
        return L["lname"]
    e = s["elems"][i]
    return e.get("name") or "tv%s" % e.get("key")


def eline(s, i):
    L = s["listing"].get(i)
    import unitcompose                # a composed unit (--unit): the candidate's line
    return ("L%s" % unitcompose.label(L["line"])) if L and L.get("line") else ""


# ---------------------------------------------------------------- report
def report(s, res, bad, tried_max=8, out=sys.stdout):
    fn, E = s["fn"], s["elems"]
    w = out.write
    cols = res["cols"]
    why = []
    if res["sort"]:
        why.append("T > 128" if res["T"] > 0x80 else "GS")
    w("# %s  (c2 %s)\n" % (s["func"], s["build"]))
    fr = fn.get("frame")
    if fn.get("argarea"):
        kind = "rsp frame, A=%s F=%s pushed=%s" % ((fr["A"], fr["F"], fr["pushed"]) if fr else ("?", "?", "?"))
        if fr and fr.get("Fend") == 0 and fr["F"]:
            kind += ", argument area removed (no sub rsp; homes - F)"
        if fr and (fr.get("alloca") or fr.get("dyn")):
            kind = kind[4:] + ", B=%d%s%s; locals from %s, homes from %s" % (
                fr["B"], ", alloca" if fr.get("alloca") else "", ", dynamic alignment %d" % fr["cap"] if fr.get("dyn")
                else "", "rsp" if fr.get("lrsp") else "the frame register", "rsp" if fr.get("prsp") else
                "the frame register")
    else:
        kind = "%s frame" % ("EBP" if fn.get("ebp") else "ESP")
    w("# %d elements (%d params), %d colours, T=%d%s, %s%s%s\n" % (
        len(E), len(s["params"]), len(cols), res["T"], " sorted (%s)" % ", ".join(why) if res["sort"] else
        " (creation order: T <= 128, no GS)", kind,
        adj_note(s, res), ", undo: param homes dropped (T >= 112)" if res["undo"] else ""))
    w("model: %s\n" % ("reproduces the trace exactly (decisions, colour order, offsets)" if not bad else
                       "%d differences: %s" % (len(bad), "; ".join(bad[:6]))))
    fin = final_offsets(s, res)
    if fin is not None:
        ok, n, miss = listing_agree(s, fin)
        w("listing: %d of %d named elements at the model's final offset (%s)%s\n"
          % (ok, n, "packed + EbpAdj, FixOffsetsForEbpAdj" if not fn.get("argarea") else
             "packed + A; param homes + F + pushed", "; differ: " + ", ".join("%s %s/%s" % m for m in miss[:6]) if miss else ""))
    w("\n## colours, in final (sorted) order; offsets as the packer gave them%s\n"
      % (("; `final` = the [rsp+N] of the listing" if fn.get("argarea") else "; `final` = [ebp+N] after "
          "FixOffsetsForEbpAdj") if fin is not None else ""))
    w("%4s %4s %7s%s %5s %6s %8s  %s\n" % ("pos", "made", "offset", " %6s" % "final" if fin is not None else "", "size",
                                          "uses", "key", "members (name:packer uses/listing refs line)"))
    for k, C in enumerate(cols):
        key = 1000 * C["uses"] // C["size"] if C["size"] else 0
        mem = []
        for m in C["members"]:
            L = s["listing"].get(m)
            mem.append("%s:%d/%s%s" % (ename(s, m), E[m]["uses"], L["lrefs"] if L else "-",
                                       (" " + eline(s, m)) if eline(s, m) else ""))
        w("%4d %4s %7s%s %5d %6d %8d  %s%s\n" % (k, ("p" if C.get("param") else "") + str(C["created"]),
                                             res["bases"][k], " %6s" % fin.get(C["members"][0]) if fin is not None
                                             else "", C["size"], C["uses"], key,
                                             ", ".join(mem[:12]), " ... +%d" % (len(mem) - 12) if len(mem) > 12 else ""))
    w("\n## elements in visiting order (size asc, uses desc, first to reach the count)\n")
    w("%4s %5s %4s %5s %5s  %-26s %-14s %s\n" % ("vis", "idx", "size", "uses", "lst", "name", "-> colour/off", "tried (newest first): reason"))
    created_pos = {id(C): k for k, C in enumerate(cols)}
    made = {C["created"]: C for C in res["created"]}
    order = base_order(s)
    for v, i in enumerate(order):
        x = E[i]
        L = s["listing"].get(i)
        lg = res["log"].get(i) if not x["param"] else None
        if x["param"]:
            dest = "param home"
            tr = ""
        elif lg is None:
            dest, tr = "?", ""
        else:
            C = made[lg["res"]] if lg["res"] in made else None
            dest = "%s%d%s" % ("new " if lg["new"] else "", lg["res"], "" if C is None else "@%s" % res["offs"].get(i))
            parts = []
            for c, r in lg["tries"][:tried_max]:
                if r == "size" or r == "gs":
                    parts.append("%s%d:%s" % ("p" if c < res["nfixed"] else "", c, r))
                else:
                    parts.append("%s%d:conf %s" % ("p" if c < res["nfixed"] else "", c, ename(s, r[1])))
            if len(lg["tries"]) > tried_max:
                parts.append("+%d more" % (len(lg["tries"]) - tried_max))
            tr = " ".join(parts)
        nm = ename(s, i) + ((" " + eline(s, i)) if eline(s, i) else "")
        w("%4d %5d %4d %5d %5s  %-26s %-14s %s%s\n" % (v, i, x["size"], x["uses"], L["lrefs"] if L else "-", nm[:26], dest,
                                                     tr, ("  [LOD cut at #%d%s]" % (x["lodtrunc"], ", %d inferred" % len(x["inferred"]) if x.get("inferred") else "")) if x.get("lodtrunc") not in (None, False) else ""))


def adj_note(s, res):
    """', EbpAdj ...' for the report header: the traced value and the model's (frame.md 4.9)."""
    fn = s["fn"]
    ea = res.get("ebpadj") or ebp_adjust(s, res)
    t = fn.get("ebpadj")
    if not t and not ea["adj"] and (res["T"] <= 0x80 or not fn.get("ebp")):
        return ""
    if not ea["known"]:
        return ", EbpAdj %s (traced; model: inputs not traced)" % t
    return ", EbpAdj %s traced, %s model (%s%s)" % (t, ea["adj"], ea["why"], "; " + ", ".join(
        "%d: w0 %d, w %d%s" % (c0, w0, wa, " ok" if ok else "") for c0, _, w0, wa, ok in ea["cand"]) if ea["cand"] else "")


def final_offsets(s, res):
    """x64 (`argarea`): {element: [rsp+N] at the end}, from the model's packed offsets and the frame (role `frame`):
    MdmInsertEntryExit adds A to every local (A - B in an alloca frame, B = min(A, 0xf0)) and F + the pushed bytes to
    the parameters and whatever shares their homes. None on builds without the frame record."""
    fn = s["fn"]
    fr = fn.get("frame")
    if not fn.get("argarea") and fn.get("ebp") and fn.get("adjin") and not fn.get("v13"):
        adj, pad = used_ebpadj(s, res)            # x86 EBP frame (14.00, 15.00): FixOffsetsForEbpAdj
        out = {i: fix_offset(o, adj, fn["adjin"], pad) for i, o in res["offs"].items() if o is not None}
        return out
    if not fn.get("argarea") or not fr:
        return None
    d, dp = frame_deltas(fr)
    out = {}
    for k, C in enumerate(res["cols"]):
        for m in C["members"]:
            if res["offs"].get(m) is not None:
                out[m] = res["offs"][m] + (dp if k < res["nfixed"] else d)
    for p in s["params"]:
        if p not in out and res["offs"].get(p) is not None:
            out[p] = res["offs"][p] + dp
    return out


def listing_agree(s, fin):
    """(agree, compared, [(name, ours, listing)]) over the elements the listing names."""
    ok, n, miss = 0, 0, []
    for i, L in s["listing"].items():
        if L.get("loff") is None or i not in fin:
            continue
        n += 1
        if fin[i] == L["loff"]:
            ok += 1
        else:
            miss.append((L["lname"], fin[i], L["loff"]))
    return ok, n, miss


# ---------------------------------------------------------------- what-if
def resolve(s, name):
    if name.startswith("#"):
        return int(name[1:])
    hits = [i for i in s["elems"] if ename(s, i) == name]
    if not hits:
        hits = [i for i in s["elems"] if (s["elems"][i].get("name") or "") == name or ename(s, i).split("$")[0] == name]
    if not hits and re.fullmatch(r"L\S+", name):      # L<line>: the element(s) whose source line is that
        hits = [i for i in s["elems"] if eline(s, i) == name]
    if len(hits) != 1:
        hint = ""
        if not hits and name.startswith("$T"):
            hint = (" ($T numbers can change between compiles of the same source: "
                    "name the element by its idx column, #N, or by its source line, L<line>)")
        sys.exit("what-if: %r names %d elements%s%s" % (name, len(hits), (": " + ", ".join("#%d=%s" % (i, ename(s, i)) for i in hits[:8])) if hits else "", hint))
    return hits[0]


def apply_edits(s, edits):
    """(elems, lod, order) after the edits."""
    elems = {i: dict(x) for i, x in s["elems"].items()}
    lod = {i: set(x.get("lod") or ()) for i, x in elems.items()}
    order = base_order(s)
    for ed in edits:
        kind, _, arg = ed.partition(":")
        if kind in ("uses", "size"):
            nm, _, val = arg.partition("=")
            front = val.endswith("^")
            i = resolve(s, nm)
            elems[i][kind] = int(val.rstrip("^"))
            order.remove(i)
            k = _slot_for(order, elems, i, front)
            order.insert(k, i)
        elif kind == "pos":
            nm, _, val = arg.partition("=")
            i = resolve(s, nm)
            order.remove(i)
            order.insert(int(val), i)
        elif kind in ("conf+", "conf-"):
            a, b = (resolve(s, x) for x in arg.split(","))
            if kind == "conf+":
                lod[a].add(b)
                lod[b].add(a)
            else:
                lod[a].discard(b)
                lod[b].discard(a)
        elif kind == "add":
            parts = arg.split(",")
            nm, size, uses = parts[0], int(parts[1]), int(parts[2])
            pos, confs = None, []
            for p in parts[3:]:
                if p.startswith("conf="):
                    confs = [resolve(s, q) for q in p[5:].split(";") if q]
                else:
                    pos = int(p)
            i = max(elems) + 1
            elems[i] = dict(idx=i, size=size, uses=uses, param=False, name=nm, align=3 if size >= 4 else 1 if size == 1 else 2,
                            never=False, gs=0)
            lod[i] = set(confs)
            for c in confs:
                lod[c].add(i)
            s["listing"][i] = dict(lname=nm, loff=None, lsize=size, lrefs=None, line=None)
            order.insert(pos if pos is not None else _slot_for(order, elems, i, False), i)
        else:
            sys.exit("unknown edit %r (uses: size: pos: conf+: conf-: add:)" % ed)
    return elems, lod, order


def _slot_for(order, elems, i, front):
    """Where AddStackElement's order puts i: size ascending, uses descending; among equals at the end (or front)."""
    x = elems[i]
    for k, j in enumerate(order):
        y = elems[j]
        if (y["size"], -y["uses"]) > (x["size"], -x["uses"]) or (front and (y["size"], -y["uses"]) == (x["size"], -x["uses"])):
            return k
    return len(order)


def run_edits(s, edits):
    elems, lod, order = apply_edits(s, edits)
    mdl = Model(elems, lod, s["fn"], max(max(elems) + 1, s.get("nstack") or 0))
    return mdl.run(order, record=True), elems


def what(s, edits, out=sys.stdout):
    base = model_of(s).run(base_order(s), record=True)
    res, elems = run_edits(s, edits)
    moved = [(i, base["offs"].get(i), res["offs"].get(i)) for i in sorted(set(base["offs"]) | set(res["offs"]))
             if base["offs"].get(i) != res["offs"].get(i)]
    out.write("# what-if %s: T %d -> %d, %d colours -> %d%s; %d elements moved\n" % (
        " ".join(edits), base["T"], res["T"], len(base["cols"]), len(res["cols"]),
        " (sorted %s)" % base["sort"] if base["sort"] == res["sort"] else " (sorted %s -> %s)" % (base["sort"], res["sort"]),
        len(moved)))       # the sort state always (an add: or size: edit that keeps T on its side of 128 included)
    # the elements the edits name by number, spelled out (the source edit should not need the ranked list)
    for i in sorted({int(t[1:]) for ed in edits for t in re.findall(r"#\d+", ed)}):
        e = s["elems"].get(i)
        if e is None:
            out.write("  #%-3d (no such element)\n" % i)
            continue
        ln = eline(s, i)
        out.write("  #%-3d = %s  (size %s, uses %s%s%s)\n" % (i, ename(s, i), e.get("size"), e.get("uses"),
                  ", param" if e.get("param") else "", ", " + ln if ln else ""))
    for i, a, b in moved:
        out.write("  %-28s %6s -> %s\n" % (ename(s, i) if i in s["elems"] or i in s["listing"] else "#%d" % i, a, b))
    return res


# ---------------------------------------------------------------- the original's frame slots
FRAMEOP = re.compile(r"\[(esp|ebp)(?:\s*\+\s*e[a-z]{2}(?:\s*\*\s*\d)?)?(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?\]")


def _num(t):
    return int(t, 16) if t.startswith("0x") else int(t)


def read_orig(path=None, image=None, va=None):
    """[(va, mnemonic, operands)] of the original function: orig.s lines, or recursive descent in an image."""
    if path:
        out = []
        for ln in open(path):
            p = ln.split(None, 2)
            if len(p) >= 2 and re.fullmatch(r"(0x)?[0-9a-fA-F]+", p[0]):
                if len(p) > 2 and re.fullmatch(r"[0-9a-f]{2,}", p[1]) and not re.fullmatch(r"[a-z]+", p[1]):
                    p = [p[0]] + p[2].split(None, 1)              # 'VA bytes mnemonic operands'
                out.append((int(p[0], 16), p[1].lower(), (p[2].strip() if len(p) > 2 else "").lower()))
        return out
    import capstone, pefile
    pe = pefile.PE(image, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    x64 = is_x64()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if x64 else capstone.CS_MODE_32)

    def rd(a, n):
        return pe.get_data(a - base, n)
    seen, work = {}, [va]
    ibase = {}                          # x64: registers holding the image base (`lea rdx, [rip - X]` = __ImageBase)
    while work:
        a = work.pop()
        ibase = {}
        while a not in seen:
            i = next(md.disasm(rd(a, 16), a), None)
            if i is None:
                break
            seen[a] = (i.address, i.mnemonic, i.op_str)
            m = i.mnemonic
            if x64:
                # a jump table: `lea rB, [rip + d]` (= the image base), `mov ecx, [rB + rI*4 + T]` (RVAs), `add rcx,
                # rB`, `jmp rcx`; every entry inside the function's neighbourhood is a case
                rip = re.fullmatch(r"(r\w+), \[rip ([+-]) (0x[0-9a-f]+)\]", i.op_str) if m == "lea" else None
                if rip and i.address + i.size + int(rip.group(3), 16) * (1 if rip.group(2) == "+" else -1) == base:
                    ibase[rip.group(1)] = True
                else:
                    tb = re.fullmatch(r"\w+, dword ptr \[(r\w+) \+ r\w+\*4 \+ (0x[0-9a-f]+)\]", i.op_str) \
                        if m == "mov" else None
                    if tb and tb.group(1) in ibase:
                        T = base + int(tb.group(2), 16)
                        for k in range(4096):
                            v = base + int.from_bytes(rd(T + 4 * k, 4), "little")
                            if not (va <= v < va + 0x100000):
                                break
                            work.append(v)
            if m == "ret" or (m == "jmp" and not i.op_str.startswith("0x")):
                if m == "jmp" and "*4 +" in i.op_str:          # jump table: jmp dword ptr [reg*4 + T]
                    t = re.search(r"\+ (0x[0-9a-f]+)\]", i.op_str)
                    if t:
                        T = int(t.group(1), 16)
                        for k in range(4096):
                            v = int.from_bytes(rd(T + 4 * k, 4), "little")
                            if not (va <= v < va + 0x100000):
                                break
                            work.append(v)
                break
            if m.startswith("j") and i.op_str.startswith("0x"):
                work.append(int(i.op_str, 16))
                if m == "jmp":
                    break
            a += i.size
    return [seen[a] for a in sorted(seen)]


def image_callee_pop(image):
    """callee_pop(va) for direct calls into `image`: the N of the callee's first `ret N` (after a jmp thunk)."""
    import capstone, pefile
    pe = pefile.PE(image, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    memo = {}

    def pop(t, hop=0):
        if t in memo:
            return memo[t]
        r = 0
        try:
            code = pe.get_data(t - base, 0x4000)
            for i in md.disasm(code, t):
                if i.mnemonic == "ret":
                    r = int(i.op_str, 0) if i.op_str else 0
                    break
                if i.mnemonic == "jmp" and i.address == t and i.op_str.startswith("0x") and hop < 4:
                    r = pop(int(i.op_str, 16), hop + 1)
                    break
        except Exception:
            r = 0
        memo[t] = r
        return r
    return pop


def _prologue(ins, m0=None):
    """Addresses of the prologue's frame instructions (callee-saved pushes, sub esp / __chkstk, push ebp; mov ebp,
    esp, an aligned frame's `and esp`, the /GS cookie): pushes there are not call arguments. The scheduler mixes
    other instructions into the prologue (M&B 004362e0: `mov eax, [esp+0x18]` first, then `sub esp, 8; push ebx;
    mov ebx, [esp+0x20]; push ebp; ..`): those are stepped over, so the scan ends only at a call, a jump, a pop or
    a push that cannot be the prologue's (a register pushed twice, or `push ecx` after the frame or other code).
    Stopping at the first of them counted the callee-saved pushes as the first call's arguments, and that call
    (callee pops) popped them: every later depth 16 off."""
    out, saved, other = set(), set(), False
    alloc = False
    for k in range(min(len(ins), 32)):
        a, mn, ops = ins[k]
        if (k == 0 and m0) or (k == 1 and m0 and mn == "call"):
            out.add(a)
            alloc = True
            continue
        if mn == "push":
            if ops in ("ebx", "ebp", "esi", "edi") and ops not in saved:
                saved.add(ops)
                out.add(a)
                continue
            if ops == "ecx" and not (other or alloc or saved):
                out.add(a)                  # `push ecx` for a 4-byte frame: first, before anything else
                alloc = True
                continue
            break
        if (mn == "sub" and ops.startswith("esp,")) or (mn == "and" and ops.startswith("esp,")) or \
                (mn == "mov" and ops == "ebp, esp"):
            out.add(a)
            alloc = alloc or mn == "sub"
            continue
        if (mn == "mov" and re.match(r"e[a-d]x, dword ptr \[0x[0-9a-f]+\]$", ops)) or \
                (mn == "xor" and re.match(r"e[a-d]x, e[bs]p$", ops)):
            # the /GS cookie load (`mov eax, [cookie]`, `xor eax, ebp|esp`) sits inside an aligned frame's prologue
            # (`push ebp; mov ebp, esp; and esp, -16; mov eax, [cookie]; sub esp, N; push ebx ..`)
            out.add(a)
            continue
        if mn in ("call", "pop", "ret", "leave", "enter") or mn.startswith("j") or mn.startswith("push") or \
                mn.startswith("pop") or re.match(r"esp\b", ops) or (mn == "lea" and ops.startswith("esp")):
            break
        other = True                        # an instruction the scheduler moved in: stepped over
    return out


def is_x64():
    import c2build
    return c2build.get("arch") == "x64"


# ---------------------------------------------------------------- x64: the original's frame walk
# Win64 code: the frame is fixed after the prologue (callee-saved pushes, `sub rsp, F` or `mov eax, F; call
# __chkstk; sub rsp, rax`; callee-saved registers also saved into the home slots before it, `mov [rsp+8], rbx`, or
# into the frame later, shrink-wrapped); no pushes or callee pops in the body, so a call changes nothing. Frame
# registers: `mov rbp, rsp` / `lea rbp, [rsp+N]` (alloca, rbp frames), `and rbp, -cap` (dynamic alignment: rbp's
# distance to rsp is unknown, its operands get keys of their own), and any other register set from rsp the same way
# (r13 next to an aligned rbp). Keys as on x86: relative to the return-address slot at entry (homes of the four
# register arguments +8 .. +32, stack arguments from +40, locals negative); a dynamically aligned register's
# operands are keyed ALIGNED + displacement.
FRAMEOP64 = re.compile(r"\[(r[a-z0-9]+)(?:\s*\+\s*r[a-z0-9]+(?:\s*\*\s*\d)?)?(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?\]")
ALIGNED = -(1 << 20)
_R64 = r"r[abcd]x|r[sd]i|r[sb]p|r(?:[89]|1[0-5])"
_SUB = {}
for _r in ("ax", "bx", "cx", "dx"):
    _SUB["r" + _r] = {"r" + _r, "e" + _r, _r, _r[0] + "l", _r[0] + "h"}
for _r in ("si", "di", "bp", "sp"):
    _SUB["r" + _r] = {"r" + _r, "e" + _r, _r, _r + "l"}
for _n in range(8, 16):
    _SUB["r%d" % _n] = {"r%d%s" % (_n, x) for x in ("", "d", "w", "b")}
_NOWRITE = ("cmp", "test", "push", "call", "bt", "ucomiss", "ucomisd", "comiss", "comisd")


def _writes(mn, ops, reg):
    """Does `mn ops` write the 64-bit register reg (or a part of it)? (Destination = the first operand.)"""
    if mn == "pop":
        return ops.strip() in _SUB.get(reg, {reg})
    if mn in _NOWRITE or mn.startswith("j"):
        return False
    dst = ops.split(",", 1)[0].strip()
    if mn in ("xchg", "xadd") and "," in ops:
        return dst in _SUB.get(reg, {reg}) or ops.split(",", 1)[1].strip() in _SUB.get(reg, {reg})
    return dst in _SUB.get(reg, {reg})


def orig_slots64(ins):
    """orig_slots for Win64 code (see FRAMEOP64): [(index into ins, [frame keys])] and the frame summary (pushed
    bytes, F, the frame registers)."""
    if not ins:                         # no original read (an unparsed listing): nothing to map, no IndexError
        return [], dict(reached=0, total=0, conflicts=0, frame=None, pushed=None, fregs=[], body=0, states={})
    by = {a: k for k, (a, _, _) in enumerate(ins)}
    nxt = {ins[k][0]: ins[k + 1][0] for k in range(len(ins) - 1)}
    depth = {}                          # address -> (bytes below the return-address slot, {frame reg: its depth})
    work, conflicts = [(ins[0][0], 0, ())], 0
    pushed = F = None
    fregs = collections.Counter()
    seeded = False
    while work or not seeded:
        if not work:
            # code the descent did not reach (jump tables: `jmp rcx`): walked at the body's state
            seeded = True
            if not depth:
                break
            st = collections.Counter(depth.values()).most_common(1)[0][0]
            work = [(a, st[0], st[1]) for a, _, _ in ins if a not in depth][::-1]
            if not work:
                break
        a, d, fp = work.pop()
        if seeded and a in depth:
            continue
        fp = dict(fp)
        eax = None
        while a in by:
            k = by[a]
            if a in depth:
                if depth[a][0] != d:
                    conflicts += 1
                break
            depth[a] = (d, tuple(sorted(fp.items())))
            _, mn, ops = ins[k]
            o = [x.strip() for x in ops.split(",")]
            if mn == "push":
                d += 8
                if F is None:
                    pushed = (pushed or 0) + 8
            elif mn == "pop":
                d -= 8
            elif mn in ("sub", "add") and o[0] == "rsp" and len(o) == 2:
                if o[1] == "rax" and eax is not None:          # mov eax, F; call __chkstk; sub rsp, rax
                    n = eax
                else:
                    try:
                        n = _num(o[1])
                    except ValueError:
                        n = None
                if n is not None:
                    d += n if mn == "sub" else -n
                    if mn == "sub" and F is None:
                        F, pushed = n, pushed or 0
            elif mn in ("mov", "lea") and o[0] == "rsp" and len(o) == 2:      # epilogue: rsp from a frame register
                m = FRAMEOP64.fullmatch(o[1]) if mn == "lea" else None
                src = m.group(1) if m else o[1]
                disp = (_num(m.group(3)) * (1 if m.group(2) == "+" else -1) if m and m.group(3) else 0)
                if src in fp and fp[src] is not None:
                    d = fp[src] - disp
            if mn == "mov" and re.fullmatch(r"eax, (0x[0-9a-f]+|\d+)", ops):
                eax = _num(ops.split(",")[1].strip())
            # frame registers
            for r in list(fp):
                if mn == "and" and o[0] == r:
                    fp[r] = None                                # dynamically aligned
                elif _writes(mn, ops, r) and not (mn in ("mov", "lea") and o[0] == r and o[1].startswith(("rsp", "[rsp"))):
                    del fp[r]
            if len(o) == 2 and re.fullmatch(_R64, o[0]) and o[0] != "rsp":
                if mn == "mov" and o[1] == "rsp":
                    fp[o[0]] = d
                    fregs[o[0]] += 1
                elif mn == "lea" and o[1].startswith("[rsp"):
                    m = FRAMEOP64.fullmatch(o[1])
                    if m and "*" not in o[1] and o[1].count("+") + o[1].count("-") <= 1:
                        fp[o[0]] = d - (_num(m.group(3)) * (1 if m.group(2) == "+" else -1) if m.group(3) else 0)
                        if o[0] in ("rbp", "r13"):
                            fregs[o[0]] += 1
            if mn == "ret":
                break
            if mn.startswith("j") and re.fullmatch(r"0x[0-9a-f]+", ops):
                work.append((int(ops, 16), d, tuple(sorted(fp.items()))))
                if mn == "jmp":
                    break
            elif mn == "jmp":
                break
            a = nxt.get(a)
    out = []
    for k, (a, mn, ops) in enumerate(ins):
        if a not in depth or mn == "nop" or mn.startswith("prefetch"):
            continue
        d, fp = depth[a]
        fp = dict(fp)
        keys = []
        for m in FRAMEOP64.finditer(ops):
            r = m.group(1)
            disp = _num(m.group(3)) * (1 if m.group(2) == "+" else -1) if m.group(3) else 0
            if r == "rsp":
                keys.append(disp - d)
            elif r in fp:
                keys.append(disp - fp[r] if fp[r] is not None else ALIGNED + disp)
        if keys:
            out.append((k, keys))
    # the body depth: the deepest point (x64 has no pushes after the prologue; shrink-wrapped paths are shallower)
    body = max((d for d, _ in depth.values()), default=0)
    return out, dict(reached=len(depth), total=len(ins), conflicts=conflicts, frame=F, pushed=pushed,
                     fregs=sorted(fregs), body=body, states={k: depth[a] for k, (a, _, _) in enumerate(ins) if a in depth})


_REG64 = re.compile(r"(?:" + _R64 + r"|r(?:[89]|1[0-5])[dwb]|e?[abcd]x|[abcd][lh]|e?[sd]i|[sd]il|e?[sb]p|[sb]pl|"
                    r"[xy]mm\d+|st\(\d\))")


def _shape64(ins):
    """regmap.shape with the x64 registers (regmap's REG is the 32-bit set: r12 would be an immediate)."""
    ops = re.sub(r"\b(xmmword|ymmword|mmword|tbyte|dword|qword|word|byte|short)\s+ptr\b|\bshort\b|\boffset\b", "",
                 ins[1].lower())
    ops = re.sub(r"[^,]*\[[^\]]*\][^,]*", "M", ops)
    parts = []
    for o in ops.split(","):
        o = o.strip()
        parts.append("M" if o == "M" else "R" if _REG64.fullmatch(o) else "I" if o else "")
    return ins[0].lower() + " " + ",".join(parts)


def align_ins(ours, orig):
    """regmap.align (same mnemonic and operand shape), with the x64 operand shapes on an x64 build."""
    import regmap
    if not is_x64():
        return regmap.align(ours, orig)
    import seqmatch
    a = [_shape64(x) for x in ours]
    b = [_shape64(y) for y in orig]
    sm = seqmatch.SequenceMatcher(None, a, b, autojunk=False)
    pairs = []
    for op, i1, i2, j1, j2 in sm.get_opcodes():
        if op == "equal":
            pairs.extend(zip(range(i1, i2), range(j1, j2)))
        elif op == "replace" and i2 - i1 == j2 - j1:
            pairs.extend((i, j) for i, j in zip(range(i1, i2), range(j1, j2)) if a[i] == b[j])
    return pairs


def orig_slots(ins, callee_pop=None):
    """[(index into ins, [frame keys])] and the frame summary. A key is the operand's address relative to the
    return-address slot at entry (0 = the return address, +4 the first stack argument; esp operands: displacement
    minus push depth; ebp operands: displacement plus where ebp points). Depth: push/pop/sub/add esp, calls (callee pops when no `add esp` follows: the pushes since
    the previous call), `mov eax, N` + call at the start (__chkstk). x64: orig_slots64."""
    if is_x64():
        return orig_slots64(ins)
    by = {a: k for k, (a, _, _) in enumerate(ins)}
    nxt = {ins[k][0]: ins[k + 1][0] for k in range(len(ins) - 1)}
    depth, work, conflicts = {}, [(ins[0][0], 0, 0, None)], 0      # bytes below the return-address slot
    frame = None
    m0 = re.match(r"eax, (0x[0-9a-f]+|\d+)$", ins[0][2]) if ins[0][1] == "mov" else None
    if m0:
        frame = _num(m0.group(1))
    # prologue: callee-saved pushes, sub esp / __chkstk, push ebp; mov ebp, esp: not call arguments
    prologue = _prologue(ins, m0)
    # call targets the caller cleans up after (an `add esp, N` within a few instructions of some call to them): cdecl
    cdecl = set()
    for k, (_, mn, ops) in enumerate(ins):
        if mn != "call":
            continue
        for k2 in range(k + 1, min(k + 64, len(ins))):     # the scheduler can defer the `add esp` a long way (F3 009c7730: 42)
            m2, o2 = ins[k2][1], ins[k2][2]
            if m2 == "add" and o2.startswith("esp,"):
                cdecl.add(ops)
                break
            if m2 in ("call", "ret", "push") or m2.startswith("j"):
                break
    seeded = False
    while work or not seeded:
        if not work:
            # code the descent did not reach (switch cases through jump tables): walk it at the body depth
            seeded = True
            if not depth:
                break
            body = collections.Counter(d for d, _ in depth.values()).most_common(1)[0][0]
            ebps = collections.Counter(e for _, e in depth.values() if e is not None)
            eb = ebps.most_common(1)[0][0] if ebps else None
            work = [(a, body, 0, eb) for a, _, _ in ins if a not in depth][::-1]
            if not work:
                break
        a, d, since, ebp = work.pop()
        if seeded and a in depth:
            continue
        while a in by:
            k = by[a]
            if a in depth:
                if depth[a][0] != d:
                    conflicts += 1
                break
            depth[a] = (d, ebp)
            _, mn, ops = ins[k]
            if mn == "push":
                d += 4
                if a not in prologue:
                    since += 4
            elif mn == "pop":
                d -= 4
            elif mn in ("sub", "add") and ops.startswith("esp, "):
                try:
                    n = _num(ops[5:])
                    d += n if mn == "sub" else -n
                    if mn == "add":
                        since = 0
                except ValueError:
                    pass
            elif mn == "mov" and ops == "ebp, esp":
                ebp = d
            elif mn == "lea" and ops.startswith("ebp, [esp"):
                mm = FRAMEOP.search(ops)
                ebp = d - (_num(mm.group(3)) * (1 if mm.group(2) == "+" else -1) if mm and mm.group(3) else 0)
            elif mn == "call":
                if frame is not None and a == ins[min(1, len(ins) - 1)][0] and depth.get(ins[0][0], (1,))[0] == 0:
                    d += frame
                else:
                    if callee_pop is not None and ops.startswith("0x"):
                        d -= callee_pop(int(ops, 16))
                    elif ops not in cdecl:
                        d -= since                      # stdcall / thiscall / virtual: the callee pops its pushes
                since = 0
            if mn == "ret":
                break
            if mn.startswith("j") and ops.startswith("0x"):
                work.append((int(ops, 16), d, since, ebp))
                if mn == "jmp":
                    break
            elif mn == "jmp":
                break
            a = nxt.get(a)
    out = []
    for k, (a, mn, ops) in enumerate(ins):
        if a not in depth:
            continue
        d, ebp = depth[a]
        keys = []
        for m in FRAMEOP.finditer(ops):
            disp = _num(m.group(3)) * (1 if m.group(2) == "+" else -1) if m.group(3) else 0
            if m.group(1) == "esp":
                keys.append(disp - d)
            elif ebp is not None:
                keys.append(disp - ebp)
        if keys and not mn.startswith("lea") or keys and mn == "lea":
            out.append((k, keys))
    return out, dict(reached=len(depth), total=len(ins), conflicts=conflicts, frame=frame)


def _region(k):
    return 2 if k < ALIGNED // 2 else int(k > 0)


def _our_fields(s, L_, ours):
    """{(our instruction, operand number): byte offset into its element}. The listing writes an operand as
    `name$[REG+X]` = REG + name$ + X, name$ relative to the region's frame register (FUNC+0x74 locals, +0x78 homes:
    rsp, or rbp in an alloca / dynamically aligned frame); when that register is rsp but the code addresses through
    another (inflate: `push ..; mov rbp, rsp; sub rsp, 128`, then `hbuf$[rbp-128]`), X also holds rsp - REG, read off
    our own walk (orig_slots64). The rest of X is the field: `this$[rbp-127]` (a `code` struct's byte +1) votes for the
    struct's base, `format$[rsp+8]` (va_start: the address after a home) for the home."""
    if not L_.decoded or not L_.addrs:
        return {}
    mine = [(a, mn, ops) for a, (mn, ops) in zip(L_.addrs, tsweep_cs(L_))]
    slots, info = orig_slots64(mine)
    okeys, states = dict(slots), info["states"]
    fr = s["fn"].get("frame") or {}
    out = {}
    for i, (mn, ops) in enumerate(ours):
        ms = list(LSTOP.finditer(ops))
        ks = okeys.get(i, [])
        if not ms or len(ms) != len(ks) or i not in states:
            continue
        d, fp = states[i]
        fp = dict(fp)
        for q, (m, k) in enumerate(zip(ms, ks)):
            reg = m.group(2).lower()
            rest = re.sub(r"\b\w+\s*\*\s*\d+", "", m.group(3))
            X = sum(int(v.replace(" ", ""), 0) for v in re.findall(r"[+-]\s*(?:0x[0-9a-fA-F]+|\d+)\b(?!\s*\*)", rest))
            X0 = 0
            if reg != "rsp" and fp.get(reg) is not None and fr.get("prsp" if k > 0 else "lrsp", True):
                X0 = fp[reg] - d
            out[(i, q)] = X - X0
    return out


LSTOP = re.compile(r"([_$A-Za-z0-9?@]+)\[(rsp|rbp|r1[0-5]|esp|ebp)\b([^\]]*)\]", re.I)


def tsweep_cs(L_):
    import tsweep
    return tsweep.cs_text(L_)


def orig_map(s, asm, ins, callee_pop=None):
    """{element idx: (orig offset in our packer's coordinates, votes, total)} by aligning our listing with ins."""
    import regmap, tsweep
    orig = [(mn, ops) for _, mn, ops in ins]
    if is_x64():
        # the listing's text carries the slot names; capstone of its bytes (the original's form) gives the shapes
        L_ = tsweep.listing_instrs(asm, s["func"])
        ours = [regmap.norm(tsweep.canon_listing(mn, ops)) for mn, ops in L_]
        pairs = align_ins(tsweep.cs_text(L_) if L_.decoded else ours, orig)
        field = _our_fields(s, L_, ours)
    else:
        field = {}
        lst = tsweep.listing_offsets(asm, s["func"])           # the text: its operands carry the slot names
        offs = sorted(lst)
        ours = [regmap.norm(tsweep.canon_listing(lst[o].split()[0], lst[o].split(None, 1)[1] if " " in lst[o] else ""))
                for o in offs]                                 # in capstone's operand order, as orig (test, xchg)
        pairs = regmap.align(ours, orig)
    slots, info = orig_slots(ins, callee_pop)
    okeys = dict(slots)
    # lower case: `ours` went through regmap.norm, which lower-cases operands; a local with a capital letter was
    # missed (fix from DovaSinS/c2scope-predictor, c2scope issue #9)
    name2i = {L["lname"].lower(): i for i, L in s["listing"].items()}
    votes = collections.defaultdict(collections.Counter)
    diffs = {True: collections.Counter(), False: collections.Counter()}     # keyed by "above the return address"
    for i, j in pairs:
        ns = [m.group(1) for m in OPSYM.finditer(ours[i][1])]
        ks = okeys.get(j, [])
        if not ns or len(ns) != len(ks):
            continue
        for q, (n, key) in enumerate(zip(ns, ks)):
            e = name2i.get(n)
            if e is None:
                continue
            key -= field.get((i, q), 0)            # x64: the field our operand touches (its element's base votes)
            votes[e][key] += 1
            L = s["listing"][e]
            if L.get("loff") is not None:
                diffs[key > 0][key - L["loff"]] += 1
    # the listing gives locals relative to the return-address slot in an ESP frame and params relative to 4 below
    # it (ebp-style), so the two regions get their own shift
    # the locals' shift: the one that puts the most elements at our offset (then the most votes). Counting votes
    # alone lets a few scalars with many uses outvote every array (F3 009c7730: 4-byte locals in other slots, the
    # 16-byte arrays all in place)
    def _fit(c):
        n = 0
        for e, v in votes.items():
            key = v.most_common(1)[0][0]
            L = s["listing"][e]
            n += key <= 0 and L.get("loff") is not None and key - c == L["loff"]
        return (n, diffs[False][c])
    CL = max(diffs[False], key=_fit) if diffs[False] else 0
    CP = diffs[True].most_common(1)[0][0] if diffs[True] else (CL if s["fn"].get("ebp") else CL - 4)
    out = {}
    fr = s["fn"].get("frame") if s["fn"].get("argarea") else None
    if fr and info.get("body") is not None:
        # x64: absolute, no fitted shift. A key is relative to the return-address slot, so a home's key is its packer
        # offset (8 + 8i) whatever the original's frame size; a local sits at body rsp + A + packed (MdmInsertEntryExit,
        # rbp frames included), so packed = key + the original's body depth - A, with A (the outgoing-argument area)
        # taken as ours; a dynamically aligned frame register's operands: packed = displacement - the locals' delta
        dl = frame_deltas(fr)[0]
        region = {}                         # 1: a home / stack argument (8 + 8i), else a packed local (c2force64)
        for e, v in votes.items():
            key, n = v.most_common(1)[0]
            r = region[e] = _region(key)
            out[e] = (key if r == 1 else key - ALIGNED - dl if r == 2 else key + info["body"] - fr["A"], n,
                      sum(v.values()))
        # the shift the x86 fit would take, in the listing's coordinates: -(body depth) when the frames agree
        return out, dict(info, pairs=len(pairs), ours=len(ours), orig=len(orig), shift=CL, pshift=CP, region=region,
                         # no local seen: the shift is a 0 fallback, not a fit (fix from DovaSinS/c2scope-predictor)
                         absolute=-(info["body"] - fr["A"] + frame_deltas(fr)[0]) if not fr.get("dyn") and diffs[False]
                         else None)
    # x86: the listing's offsets are the packer's (ESP frames relative to the return-address slot)
    for e, v in votes.items():
        key, n = v.most_common(1)[0]
        out[e] = (key - (CP if key > 0 else CL), n, sum(v.values()))
    return out, dict(info, pairs=len(pairs), ours=len(ours), orig=len(orig), shift=CL, pshift=CP)


def print_orig_info(oi, out=sys.stdout):
    if oi.get("body") is not None:          # x64
        out.write("\n# original: %d instructions, %d reached (%d depth conflicts), %d aligned with ours; frame: %d pushed, "
                  "sub rsp %s, body depth %d%s; locals: packed = key + %d - A%s\n" % (
                      oi["total"], oi["reached"], oi["conflicts"], oi["pairs"], oi["pushed"] or 0, oi["frame"],
                      oi["body"], (", frame registers " + " ".join(oi["fregs"])) if oi["fregs"] else "", oi["body"],
                      "" if oi.get("absolute") is None or oi["absolute"] == oi["shift"] else
                      " (the best-fitting shift differs by %+d: another argument area or frame?)" % (
                          oi["shift"] - oi["absolute"])))
        return
    out.write("\n# original: %d instructions, %d reached (%d depth conflicts), %d aligned with ours, shift %d (locals) %d "
              "(params)\n" % (oi["total"], oi["reached"], oi["conflicts"], oi["pairs"], oi["shift"], oi["pshift"]))


def side_by_side(s, om, res, out=sys.stdout):
    w = out.write
    agree = sum(1 for i, (o, n, t) in om.items() if res["offs"].get(i) == o)
    w("\n## ours against the original (offsets in our packer's coordinates)\n")
    w("# %d of %d elements seen in both are at the original's offset\n" % (agree, len(om)))
    w("%-28s %5s %5s %7s %7s %s\n" % ("element", "size", "uses", "ours", "orig", "votes"))
    for i in sorted(om, key=lambda i: (res["offs"].get(i) or 0)):
        o, n, t = om[i]
        mine = res["offs"].get(i)
        w("%-28s %5d %5d %7s %7s %d/%d%s\n" % (ename(s, i)[:28], s["elems"][i]["size"], s["elems"][i]["uses"], mine, o, n, t,
                                              "" if mine == o else "  <-"))
    return agree


# ---------------------------------------------------------------- the Rust engine (tools/c2rs, `c2scope slots`)
# `what` (the command) and search() run in Rust when tools/c2rs/target/release/c2scope is built: the same output
# (tests/slots_rs_diff.py diffs the two, also from tests/run_tests.py). C2SCOPE_PY=1 keeps the Python code, as does a
# checkout without the binary (cargo build --release --manifest-path tools/c2rs/Cargo.toml). A change to Model,
# apply_edits, what or search here must be made in tools/c2rs/crates/slots too. docs/c2/slots.md section 7.
RUST_BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "c2rs", "target", "release", "c2scope") + (
    ".exe" if os.name == "nt" else "")


def rust_engine():
    """The c2scope binary, or None (not built, C2SCOPE_PY=1, or a composed unit (--unit) whose line labels only the
    Python code knows: then the Python code runs)."""
    import c2build
    if c2build.rust_bin(RUST_BIN) is None:   # (also a binary this host cannot run)
        return None
    um = sys.modules.get("unitcompose")
    if um is not None and getattr(um, "ACTIVE", None):
        return None
    return RUST_BIN


def run_rust(args, snap=None, stdin=None, capture=False):
    """`c2scope slots ARGS` with the snapshot `snap` (a dict: written to a temporary file that replaces the
    {SNAP} argument). -> exit code (capture: (code, stdout))."""
    import subprocess, tempfile
    tmp = []
    try:
        if snap is not None:
            fd, path = tempfile.mkstemp(suffix=".json", prefix="c2slots_")
            with os.fdopen(fd, "w") as fp:
                json.dump({k: v for k, v in snap.items() if k != "_bad"}, fp)
            tmp.append(path)
            args = [path if x == "{SNAP}" else x for x in args]
        sys.stdout.flush()
        if capture:
            r = subprocess.run([RUST_BIN, "slots"] + args, input=stdin, capture_output=True, text=True)
            if r.stderr:
                sys.stderr.write(r.stderr)
            return r.returncode, r.stdout
        return subprocess.call([RUST_BIN, "slots"] + args)
    finally:
        for p in tmp:
            os.unlink(p)


def search(s, om, top=15, limit=800, out=sys.stdout):
    """Single edits ranked by how many elements end at the original's offset."""
    if rust_engine() and out is sys.stdout:
        import tempfile
        fd, tpath = tempfile.mkstemp(suffix=".json", prefix="c2slots_target_")
        with os.fdopen(fd, "w") as fp:
            json.dump([[i, o] for i, (o, n, t) in om.items()], fp)
        try:
            rc = run_rust(["search", "{SNAP}", "--target", tpath, "--top", str(top), "--limit", str(limit)], snap=s)
        finally:
            os.unlink(tpath)
        if rc:
            sys.exit(rc)
        return None
    target = {i: o for i, (o, n, t) in om.items()}
    base = model_of(s).run(base_order(s), record=True)

    def score(res):
        return sum(1 for i, o in target.items() if res["offs"].get(i) == o)
    b0 = score(base)
    cands = []
    E = s["elems"]
    wrong = {i for i, o in target.items() if base["offs"].get(i) != o}
    mates = set()
    for C in base["cols"]:
        if any(m in wrong for m in C["members"]):
            mates.update(C["members"])
    nonp = {i for i in E if not E[i]["param"]}
    focus = sorted(wrong & nonp) + sorted((mates - wrong) & nonp)      # the misplaced elements first
    for i in focus:
        nm = "#%d" % i
        for d in (-3, -2, -1, 1, 2, 3):
            u = E[i]["uses"] + d
            if u >= 1:
                cands.append(["uses:%s=%d" % (nm, u)])
                cands.append(["uses:%s=%d^" % (nm, u)])
        order = base_order(s)
        run = [k for k, j in enumerate(order) if E[j]["size"] == E[i]["size"]]
        for k in run[:: max(1, len(run) // 24)]:
            cands.append(["pos:%s=%d" % (nm, k)])
        lg = base["log"].get(i) or {}
        for c, why in lg.get("tries", []):
            if isinstance(why, (list, tuple)) and why[0] == "conf":
                cands.append(["conf-:%s,#%d" % (nm, why[1])])
        if lg and not lg.get("new"):
            for m in base["created"][lg["res"]]["members"][:4]:
                if m != i:
                    cands.append(["conf+:%s,#%d" % (nm, m)])
    cands = cands[:limit]
    out.write("\n## search: %d single edits over %d elements (base: %d of %d at the original's offset)\n" % (
        len(cands), len(focus), b0, len(target)))
    rows = []
    for ed in cands:
        try:
            res, _ = run_edits(dict(s, listing=dict(s["listing"])), ed)
        except SystemExit:
            continue
        sc = score(res)
        if sc > b0:
            rows.append((sc, ed))
    rows.sort(key=lambda r: -r[0])
    for sc, ed in rows[:top]:
        out.write("  %+4d  %4d  %s   (%s)\n" % (sc - b0, sc, " ".join(ed), ", ".join(
            ename(s, int(x[1:])) for x in re.findall(r"#\d+", " ".join(ed)))))
    if not rows:
        out.write("  no single edit improves the match\n")
    return rows


# ---------------------------------------------------------------- driver
def trace(src, func, cl, keep=None):
    import c2trace, tempfile
    info = build_info()
    hooks = [expand(h, info["sbv"], info.get("sym", SYM9)) for h in info["hooks"]]
    d = keep or tempfile.mkdtemp(prefix="c2slots_")
    img, hk, rc, out, log = c2trace.run_trace(src, hooks, cl, keep=d, quiet=True)
    if rc:
        sys.stdout.write(out)
    funcs = [F for F in parse(log, info) if c2trace.func_match(func, F["name"] or "")]
    funcs.sort(key=lambda F: (F["name"] or "").strip('"') != func)      # a function named exactly F first
    asm = os.path.join(d, os.path.splitext(os.path.basename(src))[0] + ".asm")
    return info, funcs, asm, d


def main(argv):
    if argv[:1] in (["what"], ["search"], ["orig"]):
        return offline(argv)
    if argv[:1] == ["ebpadj"]:
        return ebpadj_cmd(argv[1:])
    ap = argparse.ArgumentParser(prog="c2trace.py slots", usage=__doc__)
    ap.add_argument("src")
    ap.add_argument("--func", required=True)
    ap.add_argument("--keep")
    ap.add_argument("--export")
    ap.add_argument("--all", action="store_true", help="every function --func selects (default: the first)")
    ap.add_argument("--tried", type=int, default=8, help="colours shown per element (default 8)")
    ap.add_argument("--what", nargs="+", default=[], metavar="EDIT")
    ap.add_argument("--orig")
    ap.add_argument("--image")
    ap.add_argument("--va")
    ap.add_argument("--search", action="store_true")
    ap.add_argument("--top", type=int, default=15)
    ap.add_argument("--limit", type=int, default=800)
    ap.add_argument("--quiet", action="store_true", help="only the summary and model lines")
    ap.add_argument("--ebpadj", choices=("trace", "model"), default="trace",
                    help="final offsets with the traced EbpAdj (default) or the model's (both are always compared)")
    cl = []
    if "--" in argv:
        k = argv.index("--")
        argv, cl = argv[:k], argv[k + 1:]
    a = ap.parse_args(argv)
    global EBPADJ_MODE
    EBPADJ_MODE = a.ebpadj
    info, funcs, asm, d = trace(a.src, a.func, cl, a.keep)
    if not funcs:
        sys.exit("no stack packing seen for %r (no frame elements, or the compile failed)" % a.func)
    rc = 0
    for F in (funcs if a.all else funcs[:1]):
        s = run_one(F, info, asm, a)
        rc |= 1 if s.get("_bad") else 0
    if not a.keep:
        import shutil
        shutil.rmtree(d, ignore_errors=True)
    return rc


def run_one(F, info, asm, a):
    lst = {}
    if os.path.exists(asm):
        try:
            lst = attach_listing(F, listing_slots(asm, F["name"]))
        except KeyError:
            lst = {}
    s = snapshot(F, info, lst)
    res = model_of(s).run(base_order(s), record=True)
    bad = check(s, res)
    s["_bad"] = bad
    if a.quiet:
        fin = final_offsets(s, res)
        lst_ = ""
        if fin is not None:
            ok, n, miss = listing_agree(s, fin)
            lst_ = "; listing %d/%d%s" % (ok, n, (" (" + ", ".join("%s %s/%s" % m for m in miss[:4]) + ")") if miss else "")
        print("# %s: %d elements, %d colours, T=%d; model: %s%s" % (s["func"], len(s["elems"]), len(res["cols"]), res["T"],
              "exact" if not bad else "%d differences: %s" % (len(bad), "; ".join(bad[:4])), lst_))
    else:
        report(s, res, bad, a.tried)
    if a.export:
        path = a.export
        if a.all:                                   # one snapshot per function: SNAP.<name>.json
            path = re.sub(r"(\.json)?$", "." + re.sub(r"[^A-Za-z0-9_]+", "_", s["func"] or "f").strip("_") + ".json",
                          a.export, count=1)
        json.dump({k: v for k, v in s.items() if k != "_bad"}, open(path, "w"), indent=0)
    if a.what:
        print()
        what(s, a.what)
    if a.orig or a.image:
        ins = read_orig(a.orig, a.image, int(a.va, 16) if a.va else None)
        om, oi = orig_map(s, asm, ins, image_callee_pop(a.image) if a.image else None)
        print_orig_info(oi)
        side_by_side(s, om, res)
        if a.search:
            search(s, om, a.top, a.limit)
    return s


def ebpadj_cmd(argv):
    """c2slots.py ebpadj [--ebpadj trace|model] SNAP.json ...: per snapshot the traced EbpAdj, the model's
    (ebp_adjust), and the listing's offsets against the model's final ones; a total at the end."""
    global EBPADJ_MODE
    if argv[:1] == ["--ebpadj"]:
        EBPADJ_MODE, argv = argv[1], argv[2:]
    tot = collections.Counter()
    for p in argv:
        s = load(p)
        res = model_of(s).run(base_order(s), record=True)
        bad = [b for b in check(s, res) if not b.startswith("EbpAdj")]
        ea = res["ebpadj"]
        t = s["fn"].get("ebpadj")
        same = ea["known"] and t is not None and ea["adj"] == t
        tot["n"] += 1
        tot["known"] += ea["known"]
        tot["same"] += same
        fin = final_offsets(s, res)
        lst = ""
        if fin is not None and s["listing"]:
            ok, n, miss = listing_agree(s, fin)
            tot["lok"] += ok
            tot["ln"] += n
            tot["lfn"] += 1
            tot["lfnok"] += ok == n
            lst = "  listing %d/%d%s" % (ok, n, (" (" + ", ".join("%s %s/%s" % m for m in miss[:3]) + ")") if miss else "")
        print("%-5s T=%-5d trace %-5s model %-5s %-44s packer %s%s  %s" % (
            "ok" if same else ("?" if not ea["known"] else "DIFF"), res["T"], t, ea["adj"] if ea["known"] else "?",
            ea["why"][:44], "exact" if not bad else "%d diffs" % len(bad), lst, os.path.basename(p)))
    print("# EbpAdj: model = trace in %d of %d snapshots (%d decided); listing offsets: %d of %d "
          "elements, %d of %d functions all right (--ebpadj %s)" % (tot["same"], tot["n"], tot["known"], tot["lok"],
                                                                  tot["ln"], tot["lfnok"], tot["lfn"], EBPADJ_MODE))
    return 0 if tot["same"] == tot["known"] else 1


def offline(argv):
    SEARCH = ("search needs the snapshot (--export), our listing (--asm) and the original (--orig or --image/--va). "
              "The listing is not in the snapshot: it is the /FAsc listing DIR/<source stem>.asm that the same "
              "compile kept with --keep DIR, e.g. `c2trace.py slots SRC --func F --export SNAP.json --keep DIR`, "
              "then `c2slots.py search SNAP.json --asm DIR/SRC.asm --orig ORIG.s`")
    ap = argparse.ArgumentParser(prog="c2slots.py " + argv[0], epilog=SEARCH if argv[0] == "search" else None)
    ap.add_argument("snap", nargs="?" if argv[0] == "orig" else None)
    ap.add_argument("edits", nargs="*")
    ap.add_argument("--orig", help="the original function: 'VA mnemonic operands' lines")
    ap.add_argument("--image", help="the original image (with --va VA, hex)")
    ap.add_argument("--va")
    ap.add_argument("--asm", metavar="OUR.asm",
                    help="search: required; our /FAsc listing, DIR/<source stem>.asm from the snapshot's compile with "
                         "--keep DIR (the snapshot alone has no instructions to align)")
    ap.add_argument("--top", type=int, default=15)
    ap.add_argument("--limit", type=int, default=800)
    a = ap.parse_args(argv[1:])
    if argv[0] == "search" and not a.asm:
        sys.exit("search: --asm OUR.asm is missing. " + SEARCH)
    if argv[0] == "search" and not os.path.isfile(a.asm):
        sys.exit("search: --asm %s: no such file. %s" % (a.asm, SEARCH))
    if argv[0] in ("orig", "search") and not (a.orig or (a.image and a.va)):
        sys.exit("%s needs the original: --orig ORIG.s or --image EXE --va VA" % argv[0])
    for p in (a.orig, a.image):
        if p and not os.path.isfile(p):
            sys.exit("%s: %s: no such file" % (argv[0], p))
    if argv[0] == "orig":
        ins = read_orig(a.orig, a.image, int(a.va, 16) if a.va else None)
        slots, info = orig_slots(ins)
        cnt = collections.Counter(k for _, ks in slots for k in ks)
        print("# %d instructions, %d reached, %d depth conflicts%s" % (info["total"], info["reached"], info["conflicts"],
              ", frame %#x" % info["frame"] if info["frame"] else ""))
        for k in sorted(cnt):
            print("%6d  %4d refs" % (k, cnt[k]))
        return 0
    if argv[0] == "what" and rust_engine():
        return run_rust(["what", a.snap] + list(a.edits))
    s = load(a.snap)
    if argv[0] == "what":
        what(s, a.edits)
        return 0
    ins = read_orig(a.orig, a.image, int(a.va, 16) if a.va else None)
    om, oi = orig_map(s, a.asm, ins, image_callee_pop(a.image) if a.image else None)
    print_orig_info(oi)
    res = model_of(s).run(base_order(s), record=True)
    side_by_side(s, om, res)
    search(s, om, a.top, a.limit)
    return 0


if __name__ == "__main__":
    import c2trace  # noqa: F401  (takes --c2 and --unit / --f3pack out of argv)
    sys.exit(main(sys.argv[1:]))
