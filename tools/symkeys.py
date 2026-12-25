#!/usr/bin/env python3
"""Symbol keys (SYM.key: the number c2 hashes and sorts symbols by): traced, replayed, what-if.  Doc: docs/c2/symkeys.md

usage: symkeys.py keys    <src> --func F [--all] [--brief] [--grep RE] [--phase reader|inline|opt] [-- <cl args>]
       symkeys.py sites   <src> --func F [--line LO-HI] [--pass 1|2] [--source FILE] [-- <cl args>]
       symkeys.py events  <src> --func F [-- <cl args>]
       symkeys.py whatif  <src> --func F EDIT [EDIT..] [--show RE] [--batch FILE|- [--compact]] [-- <cl args>]
       symkeys.py levers  <src> --func F --var NAME (--to LO-HI | --above K | --below K | --mod8 R | --hash-above H
                          | --hash-below H) [--line LO-HI] [--match REF.json] [--n 1,2,16 | --max N] [--no-inline]
       symkeys.py levers  <src> --func F --site LINE:A>B [--site ..] [--sites-file F] [--classes frame,tmp,glob]
                          [--n ..|--max N] [--depth 1|2|3] [--pool K] [--per-expansion]   (several wanted orders at once)
                          [--keep-rest | --keep-sorts K,K..]      (the other sorts keep their order; a site also `K234:2nd>1st`)
       symkeys.py sites | levers <src> --func F --asm-vs ORIG.s  [--only K,K..] [--asm-no-keep] [--asm-all]   (orders read
                          off the original's code, opsites.py: right / WRONG / not compared; levers fixes the WRONG ones
                          and keeps the right ones)
       symkeys.py compare <src> --func F [EDIT..] --vs VARIANT.json      (prediction vs a traced variant)
       symkeys.py export  <src> --func F --out FILE.json [--trim]
   Every command takes --from FILE.json (an export) instead of <src>: no compile.  --c2 13.10 / 15.00 / 17.00 (x64) as usual.
   A traced command prints progress to stderr (`symkeys: [N s] ...`: the compile's functions so far and log size every
   30 s, then the parse) and parses only the --func functions.  --trim (--func one function): the unit is traced
   without the file-scope definitions F does not reach by name (cheapunit's trim, #line kept): on Mount & Blade's
   agent_logic.cpp the whole unit logs 1000+ functions for one (symkeys.md section 5; `$T<n>` names then differ: c1xx numbers them across the unit).

keys     one row per symbol in key order: key, pool class, kind, name (user variable or parameter; `base+off.ty`
         field view; `$T<fekey>` a c1xx temporary, named as in the /FAsc listing; `$tN` / `$fN` unnamed temp / frame
         symbol), the inline expansion it was made in (`Callee#k`, k-th expansion), the line offset (relative to the
         function's first line) current when it was made, the OptHashNode hash (32*key folded to 16 bits) and key mod 8
         (what a pointer's member operands hash by), and the c2 function that made it (a value-numbering temp:
         `/walk`, `/assign` or `/later`, where in the optimiser it was numbered, symkeys.md section 8).  Default: symbols still alive at
         the first OptFuncExpr that are named, field views or user-made; --all adds temporaries and freed symbols.
         The header says `replay: N/N keys reproduced`: the allocator model below reproduces every traced key.
sites    every two-operand commutative sort (OptLeftWeightTree: x87 / integer operand order, x87.md rule 2) of the
         function, operands in the chosen order (1st = evaluated first, for two memory leaves the one loaded with fld),
         with weight SU/count/hash and the key that sets the hash (an intrinsic's OPARG temporary, 17.00 x64: the symbol
         or nested intrinsic behind it, the temp in braces: `b (key 6) {t77}`, `(m key 9, b key 6) {t132}`).  Pass 2 (the OptFuncExpr in PreLowerGlobalOpts) is
         the one the code follows.
events   the raw stream: every SymAlloc (class, key, creator), SymFree (keys pushed on which free list), new block of
         32 keys, inline read/splice, pass marker and operand sort.
whatif   replay the stream with edits; prints the keys that change and the pass-2 operand orders that flip.
         --batch FILE|- [--compact]: one edit set per line, all against one load of the trace (stdin is read line by
         line, so it doubles as a persistent mode: each answer ends with `## end`; --compact: one line per set).  EDITs:
           add:CLASS@V[:n]   n more allocations of CLASS (frame | tmp | glob | other) just before V's first one
           sub:CLASS@V[:n]   n fewer: the last n CLASS allocations before V that are still alive there
           add:CLASS@#E[:n]  at event index E (as `events` prints it)
           del:V             V is never allocated (its frees vanish)
           swap:V,W          V's first allocation moves to just before W's (V first referenced later / earlier)
           move:V,W          V's whole declaration statement moves to just before W's: V's key and those of the reader's
                             temporaries for its initialiser
           name:$oN@W        the value of optimiser temporary $oN is kept in a named local with two definitions (a dead
                             initialiser, or the same value assigned again) first referenced just before W: it then has
                             a frame key and a named symbol's hash (symkeys.md 14.7).  name: runs in Python
         V is a symbol as `keys` prints it (`_x`, `_v+4.f4`, `_t@Helper#2`, `$T5944+0.f4@Cls::Fn#2`); when several share
         the name, `NAME@KEY` picks one by its key (`_dir+0@169`).  `e1|e2` is one edit made at several places.
levers   every single add/sub edit at every first reference of a named symbol (and every inline expansion start) before
         --var, n from --n / 1..--max; prints those that put --var's key where asked, ranked by the other operand orders
         they flip, with the source construct each one stands for.  --match REF.json ranks instead by how many pass-2
         operand orders still differ from REF (a draft whose code already matches, or any reference trace).
         --site LINE:A>B (repeatable; A, B substrings of two operands as `sites` prints them, LINE an offset, LO-HI or
         *): edit sets (singles, then pairs / triples of the best) that give every such sort the wanted order at once,
         ranked by how many are satisfied (partial solutions included), then other orders flipped.  An operand is also
         `#KEY` or `NAME@KEY` (by symbol key), or the `?hXXXX` label of an unnamed subtree.  A wanted order the keys
         cannot give (SU / node count / an unfollowable hash decides it) is reported first, with what would change it
         (tools/sulever.py has the source rewrites), and left out of the search.  Each edit prints its `level:`
         (reader / inline xN / optimiser): an edit in an inline helper's body is made in every expansion (--per-expansion
         keeps the single-expansion edits).
compare  predicts VARIANT from <src> + EDITs: share of keys and of pass-2 operand orders predicted exactly.

What is modelled (docs/c2/symkeys.md section 1): keys come in blocks of 32 per pool class (frame, global, temp,
label/function, hash), handed out when a class's block is full; freed keys go on a LIFO list per class (13.10: temp and
frame only) and are reused first.  The replay is exact for the traced stream; an edit is exact as far as the source
change makes those allocations and no others (the construct table in symkeys.md section 4 says what each construct
allocates).
"""
import argparse, collections, json, os, re, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c2trace

CLASSES = ("tmp", "frame", "glob", "other", "hash")
# SymAlloc kind -> pool class (SymAlloc 0x10bef1d0, index table 0x10bef395)
KIND_CLASS = {0: "tmp", 1: "tmp", 2: "tmp", 3: "tmp", 6: "tmp", 4: "frame", 5: "frame", 13: "frame",
              7: "glob", 8: "glob", 9: "other", 10: "other", 11: "other", 15: "hash"}
# a build whose SymAlloc picks its free lists by other kind ranges (the Xbox 360 c2): {kind: class}
KIND_CLASS = {int(k): v for k, v in (c2trace.c2build.get("symkeys_kind_class") or {}).items()} or KIND_CLASS
# SymFree: the free list is picked from (head kind - 3) through the table at 0x10bef44c; kind 6: no list
FREE_CLASS = {0: "tmp", 1: "frame", 2: "frame", 3: None, 4: "glob", 5: "glob", 6: "other", 7: "other", 8: "other"}

# 14.00.50727.762 hooks, by role (the parser dispatches on the role, not the position).  Another c2 build gives its
# own in tools/c2builds/<build>.json: "hooks": {"symkeys": {role: hook}} (hex VAs are fine), plus the options below.
HOOKS = {
    "init": "@SymInit@0",                                               # new per-function table
    # kind (al), the line global (current line offset), stack words 0..8 (return addresses for the creator); key, sym
    "alloc": "@SymAlloc@4=eax,g10d0d6fc>0,a0,a1,a2,a3,a4,a5,a6,a7,a8/xeax>0x1c,eax",
    "free": "@SymFree@4+0x33=esi>0x1c,s4",                              # each chain member freed: key, head kind-3
    "uservar": "@SymMakeUserVar@4=eax>4$,eax,eax>0x28/xeax",            # SSR name, SSR, FE key; SYM
    "equiv": "@SymNewEquiv@16=ecx,ecx>8,eax/xeax,eax>0x10,eax>0x20",    # sym, base, offset; member, ty, size
    "splice": "@InlineInlinee@28=s5>0x28>0x18>4$,s5>0x14/xeax",         # splice an inlinee: callee name, call line
    "read": "@RdrReadProc@4/xeax",                                      # reader (nested = an inlinee)
    "opt": "@OptFuncExpr@8=g10d123ac>0>0>4$",                           # operand sort pass (x87.md rule 2)
    "gc": "@SymGarbageCollection@4",
    "pool": "@SymAllocPool@0/xeax>4>0x1c",                              # a block of 32: its first key
    "getinl": "@GetInlinee@28=ebx>4>0x28>0x18>4$,ebx>4>0x14/xeax",      # read the callee: name, call line
    # the operand sort of OptLeftWeightTree (x87.md rule 2): MscMergeSort called from 10bb662d; at exit ebp = the
    # instruction, eax = the sorted operand list: per operand its kind, weight and leaf sym key; for an instruction
    # operand (kind 13, a subtree) the kind and sym key of its first source
    "sort": "@MscMergeSort@8=a0/xebp>4~10ceb3d8$,ebp>0x14,eax>8,eax>0x10,eax>0x18>0x1c,eax>0x28>8,eax>0x28>0x18>0x1c,"
            "eax>0>8,eax>0>0x10,eax>0>0x18>0x1c,eax>0>0x28>8,eax>0>0x28>0x18>0x1c",
    # the same node at OptLeftWeightTree's exit (right after its sort): first and second source of each of the first
    # two operands: kind, sym key, and for a memory source its base leaf's key and displacement
    "sortx": "@OptLeftWeightTree@4/xeax>0x28>0x28>8,eax>0x28>0x28>0x18>0x1c,eax>0x28>0x28>0x2c>0x18>0x1c,"
             "eax>0x28>0x28>0x28,eax>0x28>0x28>0>8,eax>0x28>0x28>0>0x18>0x1c,"
             "eax>0x28>0>0x28>8,eax>0x28>0>0x28>0x18>0x1c,eax>0x28>0>0x28>0x2c>0x18>0x1c,eax>0x28>0>0x28>0x28,"
             "eax>0x28>0>0x28>0>8,eax>0x28>0>0x28>0>0x18>0x1c,"
             # then the node and its sources with their definitions (weight trees, _wt_record; 69 words)
             "eax,eax>4,eax>8,eax>0x10,eax>0x28,eax>0x28>8,eax>0x28>0x10,eax>0x28>4,eax>0x28>0x18>0x1c,eax>0x28>0x18>4,eax>0x28>0x18>0x14,eax>0x28>0x18,eax>0x28>0x2c,eax>0x28>0x2c>8,eax>0x28>0x2c>0x18>0x1c,eax>0x28>0x2c>0x18>4,eax>0x28>0x2c>0x18>0x14,eax>0x28>0x28,eax>0x28>0x30>8,eax>0x28>0x30>0x18>0x14,eax>0x28>0,eax>0x28>0>8,eax>0x28>0>0x10,eax>0x28>0>4,eax>0x28>0>0x18>0x1c,eax>0x28>0>0x18>4,eax>0x28>0>0x18>0x14,eax>0x28>0>0x18,eax>0x28>0>0x2c,eax>0x28>0>0x2c>8,eax>0x28>0>0x2c>0x18>0x1c,eax>0x28>0>0x2c>0x18>4,eax>0x28>0>0x2c>0x18>0x14,eax>0x28>0>0x28,eax>0x28>0>0x30>8,eax>0x28>0>0x30>0x18>0x14,eax>0x28>0>0,eax>0x28>0>0>8,eax>0x28>0>0>0x10,eax>0x28>0>0>4,eax>0x28>0>0>0x18>0x1c,eax>0x28>0>0>0x18>4,eax>0x28>0>0>0x18>0x14,eax>0x28>0>0>0x18,eax>0x28>0>0>0x2c,eax>0x28>0>0>0x2c>8,eax>0x28>0>0>0x2c>0x18>0x1c,eax>0x28>0>0>0x2c>0x18>4,eax>0x28>0>0>0x2c>0x18>0x14,eax>0x28>0>0>0x28,eax>0x28>0>0>0x30>8,eax>0x28>0>0>0x30>0x18>0x14,eax>0x28>0>0>0,eax>0x28>0>0>0>8,eax>0x28>0>0>0>0x10,eax>0x28>0>0>0>4,eax>0x28>0>0>0>0x18>0x1c,eax>0x28>0>0>0>0x18>4,eax>0x28>0>0>0>0x18>0x14,eax>0x28>0>0>0>0x18,eax>0x28>0>0>0>0x2c,eax>0x28>0>0>0>0x2c>8,eax>0x28>0>0>0>0x2c>0x18>0x1c,eax>0x28>0>0>0>0x2c>0x18>4,eax>0x28>0>0>0>0x2c>0x18>0x14,eax>0x28>0>0>0>0x28,eax>0x28>0>0>0>0x30>8,eax>0x28>0>0>0>0x30>0x18>0x14,eax>0x28>0>0>0>0",
    # the operand list again right after the sort (a probe in OptLeftWeightTree, node in ebp): third and fourth
    # sorted operands (kind, weight, leaf key, first source's kind and key, memory base key, displacement; the fourth
    # without its source and displacement) and the fifth one's kind, so that n-ary sorts (an OPADD of three
    # operands: an address base + index*size + index*size) are seen whole
    "sort3": "10bb6635=ebp>0x28>0>0>8,ebp>0x28>0>0>0x10,ebp>0x28>0>0>0x18>0x1c,ebp>0x28>0>0>0x28>8,"
             "ebp>0x28>0>0>0x28>0x18>0x1c,ebp>0x28>0>0>0x2c>0x18>0x1c,ebp>0x28>0>0>0x28,ebp>0x28>0>0>0>8,"
             "ebp>0x28>0>0>0>0x10,ebp>0x28>0>0>0>0x18>0x1c,ebp>0x28>0>0>0>0x2c>0x18>0x1c,ebp>0x28>0>0>0>0>8",
    # value numbering (docs/c2/symkeys.md section 8): HshBuildTable's walk numbers every expression of the function in
    # tuple order, then every OPASSIGN (HshEnterAssign) after the walk; a hash temp made inside the first is "walk",
    # inside both "assign", any other "later" (assertions, sweeps, loops).  Optional: without them hph stays None.
    "hshwalk": "@HshBuildTable@4/xeax",
    "hshasg": "@HshEnterAssign@8/xeax",
    # "rebuild", "rebuild2" (14.00.6251 Xbox 360, optional): probes in OptRebuildTuples in front of its two weight compares
    # (a node inside a tree, a statement's root): the binary node (opcode, line, type word, pointer) and its two
    # operands' kinds and weights (_rebuild_row, symkeys.md 14.6)
    # optional roles (13.10): "free2" a second chain-free loop (same specs as free; 17.00 x64 has free2..free5, the
    # copies of SymFree's loop inlined in four functions), "equivp" a probe right after a
    # member SYM is made where SymNewEquiv is inlined: new sym, base, offset.  13.10's "sort" also logs at entry
    # (a1-a10 after the return address): weight, kind, memory base key, displacement of the first two list members,
    # then each one's second-source base key, for member operands (memory leaves) and subtrees over them
}
HOOKS = c2trace.c2build.hooks("symkeys", HOOKS)
# 12.00.8966 has no GetInlinee: its inliner calls RdrReadProc itself; the return address of that call (hooks.symkeys.read
# logs the callee's name, the call's line and the return address)
INL_RET = int(c2trace.c2build.get("symkeys_inl_ret", "0"), 16)
SORT_RET = int(c2trace.c2build.get("symkeys_sort_ret", "10bb6632"), 16)   # return address of that call
# creators that only forward: {function name or start VA: stack words from its return address to its caller's}
SKIP = c2trace.c2build.get("symkeys_skip", {
    "@SymMakeTmpReg@4": 4, "@SymMakeHashVar@4": 4, "@TupMakeTmpReg@4": 4, "@TupMakeTmpVar@4": 4})
# "kind": the free probes log the member's kind byte (13.10: kind 3 -> tmp list, anything else -> frame list)
FREE_BY = c2trace.c2build.get("symkeys_free_by", "headkind")
FREE_KIND = {3: "tmp"}
# pool classes that have no free list (14.00/15.00: hash; 13.10: also globals and others)
NOFREE = set(c2trace.c2build.get("symkeys_nofree", ["hash"]))
# "kindmap" (17.00 x64): the free probe logs the head's kind byte, mapped by this table (other kinds: the default)
FREE_MAP = {int(k): v for k, v in (c2trace.c2build.get("symkeys_free_map", {}) or {}).items()}
FREE_DEFAULT = c2trace.c2build.get("symkeys_free_default", "frame")
# tuple kinds: [K, d] = raw kinds >= K are logged d lower than 14.00's (17.00 x64: an instruction operand is 12)
KIND_SHIFT = c2trace.c2build.get("symkeys_kind_shift")
# a memory leaf's base sits at the source-list offset, so a sort's "first source" fields are its base (17.00 x64;
# 13.00.9044 shifts kinds too but keeps the base at its own offset, logged by the sort's entry fields)
MEM_SRC = c2trace.c2build.get("symkeys_mem_src", bool(KIND_SHIFT))
# the sort exit logs the two operands' displacements after the 12 x86 values (17.00 x64)
SORT_DISP = c2trace.c2build.get("symkeys_sort_disp", False)
# keys SymInit itself takes from a class's first block, unseen by the alloc hooks (Xbox 360: frame key 0)
INIT_USED = dict(c2trace.c2build.get("symkeys_init_used") or {})
# the equiv entry's offset is absolute; a 4th value is the root's offset, subtracted (17.00 x64)
EQUIV_REL = c2trace.c2build.get("symkeys_equiv_rel", False)


# the worker pools inherit the loaded snapshot by fork; Windows has no fork, so it runs the edits in one process
_CAN_FORK = __import__("multiprocessing").get_all_start_methods().count("fork") > 0

def tkind(k):
    """A logged tuple kind in 14.00's numbering (leaves 1-12, an instruction 13)."""
    if KIND_SHIFT and k is not None and k >= KIND_SHIFT[0]:
        return k + KIND_SHIFT[1]
    return k


def shash(sym, key):
    """The hash a symbol's key gives it as a leaf: 32*key folded for named symbols, 64*key for temporaries and
    the optimiser's value-numbering temps (when they have several definitions; else their definition's weight)."""
    return (key << 6) & 0xffff if sym is not None and sym.cls in ("tmp", "hash") else h16(key)


def h16(key):
    """OptHashNode 0x10bb6813 for a named variable / temp leaf: fold the key to 16 bits, then rotate-ish by 5."""
    e = ((key >> 16) ^ (key & 0xffff)) & 0xffffffff
    return (((e << 5) & 0xffffffff) >> 16 ^ ((e & 0x7ff) << 5)) & 0xffff


class Sym:
    __slots__ = ("idx", "cls", "kind", "key", "ptr", "name", "creator", "line", "inl", "base", "off", "phase",
                 "freed", "user", "ssr", "fe", "hph")

    def __init__(self, **kw):
        for k in self.__slots__:
            setattr(self, k, kw.get(k))


class Func:
    def __init__(self):
        self.name = None
        self.events = []      # ('alloc', sym) ('free', [keys], cls) ('pool', firstkey) ('inl+', name, line, id)
        self.syms = []        # ('inl-',) ('mark', what)
        self.optidx = None    # event index of the first OptFuncExpr
        self.line0 = 0        # source line of the function (FUNC+0x44): line offsets are relative to it
        self.imms = []        # --imm (13.00.9044): ('imm', ...) ('walk', ...) ('gr', ...) events of the immediate table
        self.orders = []      # role "order" (13.00.9044): OptRebuildTuples' evaluation order of a binary node


def _vals(rest):
    return c2trace._split(rest)


def _str(v):
    return v[1:-1] if v.startswith('"') else None


def parse(text, hooks, img, want=None):
    """-> [Func] in compile order.  c2 17.00 compiles each function on one of its worker threads (SymInit and the
    symbol table are per thread): the log's `# thread N` lines say whose events follow, and each thread's events
    are parsed on their own; functions are ordered by their SymInit.
    want(name): parse only the functions whose name (OptFuncExpr's) it accepts; the others' lines are dropped first
    (each function's events start at its SymInit and nothing carries over, so this is the same Func for those kept).
    A big unit's full log holds hundreds of functions and the target is one (Mount & Blade 0x44eb00); trace() has the
    DLL log only that one, with an `# other NAME` line for each function it dropped."""
    lines = text.splitlines()
    del SEEN_NAMES[:]
    if not any(ln.startswith("# thread ") for ln in lines):
        return _parse(_select(list(enumerate(lines)), want), img)
    groups, head, thr = {}, [], "0"
    for i, ln in enumerate(lines):
        if ln.startswith("# thread "):
            thr = ln.split()[2]
        elif ln.startswith("# c2trace base "):
            head.append((i, ln))
        else:
            groups.setdefault(thr, []).append((i, ln))
    funcs = []
    for t in groups:
        funcs += _parse(_select(head + groups[t], want), img)
    funcs.sort(key=lambda f: f.order)
    return funcs


SEEN_NAMES = []         # the function names _select saw, those the DLL dropped included (for "no function matching")


def _select(lines, want):
    """The numbered lines without the functions (SymInit to the next SymInit) whose name want() rejects; a function
    without a name (no OptFuncExpr) is dropped too (no command selects it). Lines before the first SymInit stay."""
    if want is None:
        return lines
    rk = {v: k for k, v in ROLE.items()}
    init, opt = rk.get("init"), rk.get("opt")
    if init is None or opt is None:
        return lines
    pi, po = re.compile(r"E \S+ \S+ %d\b" % init), re.compile(r"E \S+ \S+ %d\b" % opt)
    out, cur, name = [], None, None
    for item in lines:
        ln = item[1]
        if ln.startswith("# other "):
            SEEN_NAMES.append(ln[8:])
            continue
        if ln[:2] == "E " and pi.match(ln):
            if cur is not None and name is not None and want(name):
                out += cur
            cur, name = [item], None
        elif cur is None:
            out.append(item)
        else:
            cur.append(item)
            if name is None and ln[:2] == "E " and po.match(ln):
                v = _vals(ln.partition("|")[2])
                name = _str(v[0]) if v else None
                if name:
                    SEEN_NAMES.append(name)
    if cur is not None and name is not None and want(name):
        out += cur
    return out


def _parse(lines, img):
    funcs, f = [], None
    stack = []            # open SymAlloc frames (exit order), each a dict
    uvar = []             # open SymMakeUserVar frames: (name, ssr)
    equiv = []            # open SymNewEquiv frames: (base ptr, off)
    inl = []              # open inline expansions: [name, id]
    rd_inl = []           # INL_RET: per open RdrReadProc, whether the inliner called it
    nread = 0
    sorts, nopt, lastsort = [], 0, None
    wrec = {}             # tuple pointer -> its latest OptLeftWeightTree record in this pass (_wt_record)
    bykeys = {}           # frozenset of a sort's operand keys -> its event index (an intrinsic's args, sorted earlier)
    pend3 = None          # the operand list of the sort just logged, until the sort3 probe adds operands 3 and 4
    live, bykey = {}, {}  # sym ptr / key -> Sym (current function)
    counts = {}
    names = {}            # va -> creator name cache

    delta = [0]          # runtime base - preferred base (15.00's c2.dll is rebased under wine)
    hsh = [0, 0, "hshwalk" in ROLE.values()]   # depth in HshBuildTable, HshEnterAssign

    def creator(words):
        a = [(int(x, 16) - delta[0]) & 0xffffffff if x != "?" else 0 for x in words]
        k, fn = 0, "?"
        while k < len(a):
            hit = names.get(a[k])
            if hit is None:
                r = c2trace.containing(img, a[k])
                nm = r["symbol"] if r else "%08x" % a[k]
                m = re.match(r"\?(\w+)@@", nm)            # 15.00 C++ names: ?SymMakeTmpReg@@YI... -> SymMakeTmpReg
                mc = None if m else re.match(r"\?(\w+)@(\w+)@@", nm)    # 17.00 members: ?MakeTmpBinary@Tuple@@
                hit = names[a[k]] = (m.group(1) if m else "%s::%s" % (mc.group(2), mc.group(1)) if mc else nm, nm,
                                     "%08x" % r["va"] if r else "")
            fn = hit[0]
            step = SKIP.get(hit[1]) or SKIP.get(hit[2]) or SKIP.get(fn)
            if not step:
                return fn
            k += step
        return fn

    for lno, ln in lines:
        if ln.startswith("# c2trace base "):
            delta[0] = int(ln.split()[3], 16) - img.base
            continue
        if not (ln.startswith("E ") or ln.startswith("X ")):
            continue
        head, _, rest = ln.partition("|")
        hd = head.split()
        hk = ROLE.get(int(hd[3]))
        v = _vals(rest)
        ent = hd[0] == "E"
        if hk == "init" and ent:
            f = Func()
            f.order = lno
            funcs.append(f)
            live, bykey, stack, uvar, equiv, inl, nread = {}, {}, [], [], [], [], 0
            rd_inl = []
            sorts, nopt, lastsort = [], 0, None
            wrec = {}
            bykeys = {}
            pend3 = None
            counts = {}
            continue
        if f is None:
            continue
        ev = f.events
        if hk in ("alloc", "alloc2"):    # alloc2: a second allocator (the Xbox 360 c2's temporaries)
            if ent:
                stack.append(dict(kind=(int(v[0], 16) & 0xff) if hk == "alloc" else 3, cr=creator(v[2:]),
                                  line=int(v[1], 16) & 0xffff if v[1] != "?" else 0))   # alloc2: always a temporary
            elif stack:
                fr = stack.pop()
                s = Sym(idx=len(ev), cls=KIND_CLASS.get(fr["kind"], "tmp"), kind=fr["kind"], key=int(v[0], 16),
                        ptr=v[1], creator=fr["cr"], line=fr["line"], inl="%s#%d" % tuple(inl[-1]) if inl else None,
                        phase="opt" if f.optidx is not None else ("inline" if inl else "reader"))
                if uvar:
                    s.user = True
                if equiv:
                    s.base, s.off = equiv[-1]
                    s.base = live.get(s.base)
                if s.cls == "hash" and hsh[2]:
                    s.hph = "assign" if hsh[0] and hsh[1] else "walk" if hsh[0] else "later"
                live[s.ptr] = s
                bykey[s.key] = s
                ev.append(("alloc", s))
                f.syms.append(s)
        elif hk in ("free", "free2", "free3", "free4", "free5"):
            k = int(v[0], 16)
            if FREE_BY == "kind":
                cls = FREE_KIND.get(int(v[1], 16) & 0xff, "frame") if v[1] != "?" else "frame"
            elif FREE_BY == "kindmap":
                cls = FREE_MAP.get(int(v[1], 16) & 0xff, FREE_DEFAULT) if v[1] != "?" else FREE_DEFAULT
            else:
                cls = FREE_CLASS.get(int(v[1], 16))
            ev.append(("free", k, cls, hd[1]))
            s = bykey.pop(k, None)
            if s is not None:
                s.freed = len(ev) - 1
                live.pop(s.ptr, None)
        elif hk == "uservar":
            if ent:
                uvar.append((_str(v[0]), v[1], v[2] if len(v) > 2 else "?"))
            elif uvar:
                name, ssr, fek = uvar.pop()
                s = live.get(v[0])
                if s is not None and s.name is None:
                    s.name = name or ("$T%d" % int(fek, 16) if fek != "?" else None)
                    s.ssr = ssr
        elif hk == "equiv":
            if ent:
                off = int(v[2], 16)
                if EQUIV_REL and len(v) > 3 and v[3] != "?":
                    off = (off - int(v[3], 16)) & 0xffffffff
                    off = off - (1 << 32) if off >= 1 << 31 else off
                equiv.append((v[1], off))
            elif equiv:
                equiv.pop()
                s = live.get(v[0])
                if s is not None and len(v) > 2 and v[2] != "?":
                    s.fe = "%x/%d" % (int(v[1], 16) & 0xffff, int(v[2], 16))
        elif hk == "equivp":
            sm = live.get(v[0])
            if sm is not None and sm.base is None:
                sm.base, sm.off = live.get(v[1]), int(v[2], 16) if v[2] != "?" else 0
                if len(v) > 4 and v[3] != "?" and v[4] != "?":
                    sm.fe = "%x/%d" % (int(v[3], 16) & 0xffff, int(v[4], 16))   # type word, size (13.00.9044)
        elif hk in ("splice", "getinl"):
            if ent:
                nm = _str(v[0]) or "?"
                if hk == "getinl" or nm not in counts:
                    counts[nm] = counts.get(nm, 0) + 1
                inl.append([nm, counts[nm]])
                ev.append(("inl+" if hk == "getinl" else "spl+", nm, counts[nm], int(v[1], 16) & 0xffff if v[1] != "?" else 0))
            elif inl:
                inl.pop()
                ev.append(("inl-" if hk == "getinl" else "spl-",))
        elif hk == "read":
            if INL_RET and ent:
                rd_inl.append(len(v) > 2 and v[2] != "?" and (int(v[2], 16) - delta[0]) & 0xffffffff == INL_RET)
                if rd_inl[-1]:                      # 12.00.8966: the inliner's own call of the reader reads an inlinee
                    nm = _str(v[0]) or "?"
                    counts[nm] = counts.get(nm, 0) + 1
                    inl.append([nm, counts[nm]])
                    ev.append(("inl+", nm, counts[nm], int(v[1], 16) & 0xffff if v[1] != "?" else 0))
            ev.append(("mark", "read" if ent else "read-end"))
            if INL_RET and not ent and rd_inl and rd_inl.pop() and inl:
                inl.pop()
                ev.append(("inl-",))
        elif hk == "opt":
            if f.name is None:
                f.name = _str(v[0])
                f.line0 = int(v[1], 16) if len(v) > 1 and v[1] != "?" else 0
            if f.optidx is None:
                f.optidx = len(ev)
            nopt += 1
            wrec = {}
            ev.append(("mark", "OptFuncExpr"))
        elif hk == "gc":
            ev.append(("mark", "GC"))
        elif hk in IMM_ROLES:
            _parse_imm(f, hk, ent, v)
        elif hk == "order":
            _parse_order(f, nopt, v, bykey)
        elif hk in ("rebuild", "rebuild2"):
            row = _rebuild_row(nopt, v, wrec, bykey)
            if row is not None:
                ev.append(row)
        elif hk in ("hshwalk", "hshasg"):
            j = 0 if hk == "hshwalk" else 1
            hsh[j] = max(0, hsh[j] + (1 if ent else -1))
            if hk == "hshwalk":
                ev.append(("mark", "HshBuildTable" if ent else "HshBuildTable-end"))
        elif hk == "pool" and not ent:
            ev.append(("pool", int(v[0], 16)))
        elif hk == "sort":
            def num(x):
                return int(x, 16) if x != "?" else None
            if ent:
                # optional entry fields (13.10; the exit has no room, MAXSPEC 12): 1-8 weight, kind, base leaf key,
                # displacement of the first two list members, so that a memory-leaf operand gets its base; 9-10 the
                # base leaf key of each one's second source (used when sortx says that source is a memory operand)
                pre = [[num(x) for x in v[j:j + 4]] + [num(v[9 + k]) if len(v) > 9 + k else None]
                       for k, j in enumerate((1, 5)) if len(v) >= j + 4]
                sorts.append(((int(v[0], 16) - delta[0]) & 0xffffffff if v[0] != "?" else 0, pre))
            elif sorts and sorts[-1][0] == SORT_RET:
                pre = sorts.pop()[1]
                ops = []
                for j in (2, 7):
                    kind, w, key, skind, skey = (num(x) for x in v[j:j + 5])
                    if kind is None:
                        break
                    kind = tkind(kind & 0xff)
                    skind = tkind(skind & 0xff) if skind is not None else None
                    leaf = key if kind in (1, 2) else None
                    sub = skey if kind == 13 and skind is not None and (skind & 0xff) in (1, 2) else None
                    ops.append(dict(kind=kind, w=w, key=leaf, dkey=sub, op=None,
                                    sym=bykey.get(leaf) if leaf is not None else None,
                                    dsym=bykey.get(sub) if sub is not None else None))
                    if MEM_SRC and kind == 6 and skind in (1, 2) and skey is not None:
                        # 17.00 x64: a memory leaf's base is at the source-list offset (+0x30), so the "first
                        # source" fields are its base leaf (the displacement is not logged here)
                        dv = num(v[12 + len(ops) - 1]) if SORT_DISP and len(v) > 13 else None
                        dv = (dv - (1 << 32) if dv >= 1 << 31 else dv) if dv is not None else "?"
                        ops[-1]["mem"] = (skey, dv, bykey.get(skey))
                    # a memory leaf (13.10's sort operands are [base+d] leaves): its base from the entry fields,
                    # matched by kind and weight (the sort is stable, so equal ones keep the entry order)
                    for q, (pw, pk, pb, pd, pb2) in enumerate(pre):
                        if pk is not None and pk & 0xff == kind and pw == w:
                            if kind == 6 and pb is not None:
                                ops[-1]["mem"] = (pb, pd, bykey.get(pb))
                            if kind == 13 and pb2 is not None:
                                ops[-1]["b2"] = pb2
                            del pre[q]
                            break
                if len(v) >= 14 + 2 * DEF_FIELDS:
                    for o, j in zip(ops, (14, 14 + DEF_FIELDS)):
                        t = _def_tree(o, [num(x) for x in v[j:j + DEF_FIELDS]], bykey, bykeys, ev)
                        if t is not None:
                            o["tree"] = t
                opn = _str(v[0]) or OPNAMES.get("%x" % (num(v[0]) or 0)) or "op%s" % v[0]
                ev.append(("sort", nopt, opn, (num(v[1]) or 0) & 0xffff, ops))
                if all(o["key"] is not None for o in ops):
                    bykeys[frozenset(o["key"] for o in ops)] = len(ev) - 1
                lastsort = ops
                pend3 = ops if len(ops) == 2 else None
            elif sorts:
                sorts.pop()
        elif hk == "sort3" and pend3 is not None:
            # the 3rd and 4th operands of the list just sorted (none when the list has two: the reads give '?')
            def num(x):
                return int(x, 16) if x != "?" else None
            vals = [num(x) for x in v] + [None] * 12
            for kind, w, key, skind, skey, mb, md in (vals[0:7], vals[7:11] + [None, None, None]):
                if kind is None or w is None:
                    break
                kind = tkind(kind & 0xff)
                skind = tkind(skind & 0xff) if skind is not None else None
                if kind not in (1, 2, 6, 7, 8, 9, 13, 3, 4, 5):
                    break
                o = dict(kind=kind, w=w, key=key if kind in (1, 2) else None, dkey=None, op=None,
                         sym=bykey.get(key) if kind in (1, 2) and key is not None else None, dsym=None, nth=True)
                if kind == 13 and skind is not None and (skind & 0xff) in (1, 2) and skey is not None:
                    o["dkey"], o["dsym"] = skey, bykey.get(skey)
                if kind == 6 and mb is not None:
                    o["mem"] = (mb, md, bykey.get(mb))
                pend3.append(o)
            if vals[11] is not None and len(pend3) == 4:
                pend3.append(dict(kind=tkind(vals[11] & 0xff), w=None, key=None, dkey=None, op=None, sym=None, dsym=None, nth=True))
            pend3 = None
        elif hk == "sortx" and not ent and len(v) >= WT_AT + WT_FIELDS:
            # every OptLeftWeightTree exit (17.00 x64): the node, its sources and their definitions (_wt_record)
            rec = _wt_record(v, wrec, bykey, lastsort is not None)
            if lastsort is not None:
                if rec is not None and rec["t"] == "op":
                    for o, ch in zip(lastsort, rec["a"]):
                        o["wt"] = ch
                        if o["kind"] in (1, 2):
                            call_name(o)
                _sortx_srcs(lastsort, v, bykey)
                lastsort = None
        elif hk == "sortx" and not ent and lastsort is not None:
            _sortx_srcs(lastsort, v, bykey)
            lastsort = None
    for f in funcs:
        name_syms(f)
        finish_names(f)
    return funcs


def _sortx_srcs(lastsort, v, bykey):
    """sortx (OptLeftWeightTree's exit right after a sort): first and second source of the two operands."""
    def num(x):
        return int(x, 16) if x != "?" else None
    for o, j in zip(lastsort, (0, 6)):
        if o["kind"] != 13:
            continue
        sk, key, base, disp, sk2, key2 = (num(x) for x in v[j:j + 6])
        sk = tkind(sk & 0xff) if sk is not None else None
        sk2 = tkind(sk2 & 0xff) if sk2 is not None else None
        if sk2 is not None and (sk2 & 0xff) in (1, 2) and key2 is not None:
            o["dkey2"], o["dsym2"] = key2, bykey.get(key2)
        elif sk2 is not None and (sk2 & 0xff) == 6 and o.get("b2") is not None:
            o["mem2"] = (o["b2"], None, bykey.get(o["b2"]))     # second source [base+d] (13.10)
        sk = sk & 0xff if sk is not None else None
        if sk in (1, 2) and key is not None:
            o["dkey"], o["dsym"] = key, bykey.get(key)
        elif sk == 6 and base is not None:
            o["mem"] = (base, disp, bykey.get(base))


# 17.00 x64 (docs/c2/symkeys.md 10.1, c2scope issue #2): an operand that is a temporary with a single definition
# (SYM +0x18) hashes by that definition. The sort hook logs, per operand, DEF_FIELDS words after its 14: the def's
# opcode, its first source's kind, key and weight, that source's own def opcode (an intrinsic:
# OPARG(OPINTRINSIC(..))), then per argument of that intrinsic (two) kind, key, def opcode, the def's first source
# kind, key and weight, and a third argument's kind (more than two: not modelled).
DEF_FIELDS = 18
HASH_OP0 = int(c2trace.c2build.get("symkeys_hash_op0", "4f6"), 16)   # OptHashNode: + opcode - this per instruction


def _opn(op):
    return OPNAMES.get("%x" % op) if op is not None else None


def _leaf(kind, key, w, bykey):
    """A leaf of a def tree. The source's SYM pointer read through a temp's def can be stale (a later def pointer
    of an intrinsic's second argument, seen on the probes); the source's own weight is not: a named leaf whose
    key is not a live symbol of that hash is found by its hash (h16 is one-to-one on 16-bit keys)."""
    kind = tkind(kind & 0xff) if kind is not None else None
    if kind not in (1, 2):
        return dict(key=None, sym=None)
    s = bykey.get(key) if key is not None else None
    lo = w & 0xffff if w is not None else None
    if lo is not None and (s is None or _g(s, s.key) != lo):
        hit = [x for x in bykey.values() if x.cls in ("frame", "glob") and h16(x.key) == lo]
        s = hit[0] if len(hit) == 1 else None
    return dict(key=s.key if s is not None else key, sym=s)


def _node(op, child_args, key, more=False, sev=None):
    return dict(op=_opn(op), c=(op - HASH_OP0) & 0xffff, t=key, args=child_args, more=more, sev=sev)


def _tkey(t):
    """The key of what a tree node is: a leaf's symbol key, an instruction's result temporary."""
    return t["t"] if "op" in t else t["key"]


def _def_tree(o, d, bykey, bykeys, ev):
    """The subtree behind a temporary operand (OPARG x, OPARG(OPINTRINSIC(OPARG y, OPARG z))) from the def fields,
    or None. An argument of a sorted intrinsic takes its tree from that sort's operand (logged when it was sorted)."""
    if o["kind"] not in (1, 2) or o["sym"] is None or o["sym"].cls not in ("tmp", "hash"):
        return None
    dop, sk, skey, sw, iop = d[0:5]
    if _opn(dop) != "OPARG":
        return None
    if _opn(iop) == "OPINTRINSIC" and skey is not None:
        args = []
        for j in (5, 11):
            ak, akey, adop, ask, askey, asw = d[j:j + 6]
            if _opn(adop) == "OPARG":
                args.append(_node(adop, [_leaf(ask, askey, asw, bykey)], akey))
            else:
                args.append(_leaf(ak, akey, None, bykey))
        sev = bykeys.get(frozenset(_tkey(a) for a in args))
        if sev is not None:
            prev = {p["key"]: p for p in ev[sev][4]}
            for k, a in enumerate(args):
                p = prev.get(_tkey(a))
                if p is not None and p.get("tree") is not None:
                    args[k] = p["tree"]
        inner = _node(iop, args, skey, more=d[17] is not None, sev=sev)
        inner["sops"] = ev[sev][4] if sev is not None else None
        return _node(dop, [inner], o["key"])
    return _node(dop, [_leaf(sk, skey, sw, bykey)], o["key"])


def tree_hash(t, newkey):
    """The low 16 bits OptHashNode gives a tree with the keys in `newkey` (id(sym) -> key; others keep theirs):
    a leaf its key's hash (_g), an instruction Σ hash(src_i) << i + opcode - 0x4f6, the sources of a sorted
    (commutative) intrinsic in the order the sort gives them with these keys. None when a part is unknown."""
    if "op" not in t:
        s = t["sym"]
        return _g(s, newkey.get(id(s), s.key)) if s is not None else None
    if t["more"] or t["op"] is None:
        return None
    args = list(t["args"])
    if t.get("sops") is not None and len(args) == 2:
        sops = t["sops"]
        if len(sops) != 2 or [_tkey(a) for a in args] != [p["key"] for p in sops]:
            return None
        wa, wb = op_weight(sops[0], newkey), op_weight(sops[1], newkey)
        if wa is None or wb is None:
            return None
        if wa < wb:
            args.reverse()
    h = t["c"]
    for i, a in enumerate(args):
        x = tree_hash(a, newkey)
        if x is None:
            return None
        h += x << (i & 7)
    return h & 0xffff


def tree_leaves(t):
    if "op" not in t:
        return [t["sym"]] if t["sym"] is not None else []
    return [x for a in t["args"] for x in tree_leaves(a)]


def tree_text(t, name):
    """A tree as `sites` names it: a leaf by `name(sym)` (or t<key>), OPARG transparent, an intrinsic as (x, y)."""
    if "op" not in t:
        return name(t["sym"]) if t["sym"] is not None else ("t%d" % t["key"] if t["key"] is not None else "?")
    inner = [tree_text(a, name) for a in t["args"]]
    if t["op"] == "OPARG" and len(inner) == 1:
        return inner[0]
    return "(%s%s)" % (", ".join(inner), ", .." if t["more"] else "")


def tree_map(t, fn):
    """A copy of the tree with each leaf's sym replaced by fn(sym) (None stays None); `sops` is left out (the
    export keeps `sev`, the event index of that sort, and tree_link restores it)."""
    if "op" not in t:
        return dict(t, sym=fn(t["sym"]) if t["sym"] is not None else None)
    return dict({k: v for k, v in t.items() if k != "sops"}, args=[tree_map(a, fn) for a in t["args"]])


def tree_link(t, events):
    if "op" in t:
        t["sops"] = events[t["sev"]][4] if t.get("sev") is not None else None
        for a in t["args"]:
            tree_link(a, events)


def op_syms(o):
    """The symbols an operand's weight reads: leaf, first / second source, memory bases, the leaves of its tree."""
    out = [o[k] for k in ("sym", "dsym", "dsym2") if o.get(k) is not None]
    out += [o[k][2] for k in ("mem", "mem2") if o.get(k) and o[k][2] is not None]
    if o.get("tree") is not None:
        out += tree_leaves(o["tree"])
    if wt_used(o) is not None:
        out += wt_leaves(o["wt"])
    return out


# Weights through subtrees (17.00 x64; T33, the rules after DovaSinS's c2scope-predictor, docs/c2/symkeys.md 10.5).
# The sortx hook logs at every OptLeftWeightTree exit (0x100abf60) after its 12 words WT_FIELDS more: the node
# (pointer, opcode, kind, weight) and per source (four; a fifth one's pointer) WT_SRC words: pointer, kind, weight,
# opcode, symbol key, symbol kind byte, single definition, +0x28, memory base (pointer, kind, symbol key, kind
# byte, definition), displacement, index kind and definition. OptLeftWeightTree weighs a source first: a symbol
# leaf whose SYM has a single definition (+0x18), and a memory operand whose base (else index) is such a leaf, take
# that definition's weight whole (OptLeftWeightTree run on it: 0x100ac0d9, 0x100ac150, 0x100ac1a2); another leaf
# count 1 (0 for constants, kinds 7-8) | OptHashNode; a subtree its own weight. A node: count 1 + sum, SU the
# Sethi-Ullman max(SU_0, SU_i + 1) (+7 kind 14, +5 an intrinsic: x64 kinds; the code uses 14.00's numbers, tkind),
# hash (OptHashNode 0x100ac8c0) opcode - 0x4f6 +
# sum(hash(src_i) << (i & 7)) over the stored source weights in list order (after the sort of a commutative node);
# a memory leaf fold(d) + opcode - 0x4f6 + (hash(base) << 8). Each record is a node of a weight tree; a sort's
# operands get the tree of their source (`wt`). A node is `ok` when it reproduces its recorded hash at the traced
# keys and all below it do; only then (and when a key is under it: `kd`) op_weight hashes it with new keys,
# re-sorting the sources of sorted nodes (`srt`) by their new weights.
WT_AT, WT_FIELDS, WT_SRC = 12, 69, 16
# OptHashNode's opcode base for instructions and memory leaves (x64 0x4f6; 13.10.3077 0x24a, 14.00 0x274, 15.00 0x2bf)
WT_OP0 = int(c2trace.c2build.get("symkeys_wt_op0", "274"), 16)
# a memory source takes its base's definition's weight: "else" (17.00, 14.00, 15.00; 13.10 has no index check and its
# index words repeat the base) when the base is a single-def leaf, else the index's; "both" (13.00.9466, 13.00.9044)
# only when the base is one and the index is absent or one too
WT_IDX = c2trace.c2build.get("symkeys_wt_idx", "else")
WT_FN = {"h16": h16, "t6": lambda k: (k << 6) & 0xffff, "fold": lambda k: ((k >> 16) ^ k) & 0xffff}


def _s32(x):
    return x - (1 << 32) if x >= 1 << 31 else x


class NamedKey(int):
    """A new key of a temporary that an edit (`name:`) keeps in a named local: it hashes as a named symbol (h16)."""


def _wt_leaf(kind, key, skb, w, bykey):
    """A symbol leaf (OptHashNode 0x100ac914): kind 3 the folded key; a SYM of kind byte 3 (a temporary without a
    single definition) 64*key; else h16."""
    s = bykey.get(key) if key is not None else None
    if s is None:
        return dict(t="unk", w=w)
    fn = "fold" if kind == 3 else "t6" if skb is not None and skb & 0xff == 3 else "h16"
    return dict(t="sym", s=s, f=fn, w=w)


def _wt_ref(wrec, ptr, w):
    """The record of a subtree or definition (logged just before: OptLeftWeightTree recursed into it)."""
    r = wrec.get(ptr) if ptr else None
    if r is None or (w is not None and r["w"] != w):
        return dict(t="unk", w=w)
    return r


def _wt_src(s, wrec, bykey):
    P, k, pw, popc, key, skb, sdef, _c28, base, bk, bkey, bskb, bsdef, disp, ik, isdef = s
    k, bk, ik = (tkind(x & 0xff) if x is not None else None for x in (k, bk, ik))   # 14.00's kind numbers
    if k in (1, 2):
        return _wt_ref(wrec, sdef, pw) if sdef else _wt_leaf(k, key, skb, pw, bykey)
    if k == 3:
        return _wt_leaf(3, key, skb, pw, bykey)
    if k in (5, 6):
        if WT_IDX == "both" and bk in (1, 2) and bsdef:
            # 13.00 (9466 1070eea3, 9044 1071fd83): the base's definition only with no index or a single-def one;
            # else OptHashNode hashes the base by its definition (not followed here)
            if ik is None or (ik in (1, 2) and isdef):
                return _wt_ref(wrec, bsdef, pw)
            return dict(t="unk", w=pw)
        if bk in (1, 2) and bsdef:
            return _wt_ref(wrec, bsdef, pw)
        if WT_IDX != "both" and ik in (1, 2) and isdef:
            return _wt_ref(wrec, isdef, pw)
        if bk in (1, 2, 3) and popc is not None and disp is not None:
            c = ((_s32(disp) >> 16) ^ (disp & 0xffff)) + (popc & 0xffff) - WT_OP0
            return dict(t="mem", c=c & 0xffff, a=[_wt_leaf(bk, bkey, bskb, None, bykey)], w=pw)
        return dict(t="unk", w=pw)
    if k in (4, 7, 8, 9, 10, 11, 12):
        return dict(t="fix", w=pw)
    if k is not None and k >= 13:
        return _wt_ref(wrec, P, pw)
    return dict(t="unk", w=pw)


def _wt_su(kind, ws):
    """(SU, count) OptLeftWeightTree gives a node over sources of weights ws (0x100ac075..0x100ac0cd)."""
    cnt, su = ((ws[0] >> 16) & 0xff) + 1, ws[0] >> 24
    for x in ws[1:]:
        cnt += (x >> 16) & 0xff
        su = max(su, (x >> 24) + 1)
    su += 7 if kind == 15 else 5 if kind == 19 else 0
    return su & 0xff, cnt & 0xff


def _wt_check(n):
    """Set n["ok"] (the node reproduces its recorded hash from its sources' recorded ones, and they are ok) and
    n["kd"] (a symbol key is under it)."""
    t, w = n["t"], n["w"]
    if t == "sym":
        n["ok"], n["kd"] = w is None or WT_FN[n["f"]](n["s"].key) == w & 0xffff, True
    elif t == "fix":
        n["ok"], n["kd"] = w is not None, False
    elif t == "unk":
        n["ok"], n["kd"] = False, False
    elif t == "mem":
        b = n["a"][0]
        if "ok" not in b:
            _wt_check(b)
        n["ok"] = b["ok"] and w is not None and (n["c"] + (WT_FN[b["f"]](b["s"].key) << 8)) & 0xffff == w & 0xffff
        n["kd"] = b["kd"]
    else:
        a = n["a"]
        ok = not n.get("more") and w is not None and all(x["ok"] and x["w"] is not None for x in a)
        if ok:
            h = n["c"]
            for i, x in enumerate(a):
                h += (x["w"] & 0xffff) << (i & 7)
            ok = h & 0xffff == w & 0xffff and (not n["srt"] or all(a[i]["w"] >= a[i + 1]["w"] for i in range(len(a) - 1)))
        n["ok"], n["kd"] = ok, any(x["kd"] for x in a)
        n["su"] = w is not None and all(x["w"] is not None for x in a) and \
            _wt_su(n["k"], [x["w"] for x in a]) == (w >> 24, (w >> 16) & 0xff)


def _wt_record(v, wrec, bykey, srt):
    """One OptLeftWeightTree exit record -> its node (also kept in wrec by tuple pointer), or None."""
    x = [int(y, 16) if y != "?" else None for y in v[WT_AT:WT_AT + WT_FIELDS]]
    ptr, opc, kind, w = x[0:4]
    if not ptr or w is None or kind is None:
        return None
    kind = tkind(kind & 0xff)
    srcs = []
    for i in range(4):
        s = x[4 + WT_SRC * i:4 + WT_SRC * (i + 1)]
        if not s[0]:
            break
        srcs.append(s)
    if kind < 13 or not srcs or opc is None:
        n = dict(t="unk", w=w)      # a leaf weighed as a node, or no sources (the weight is not recomputed)
    else:
        n = dict(t="op", c=((opc & 0xffff) - WT_OP0) & 0xffff, a=[_wt_src(s, wrec, bykey) for s in srcs], w=w,
                 srt=srt, k=kind, op=opc & 0xffff, more=bool(x[4 + 4 * WT_SRC]))
        for c in n["a"]:
            if "ok" not in c:
                _wt_check(c)
    _wt_check(n)
    wrec[ptr] = n
    return n


def wt_hash(n, newkey):
    """The low 16 bits of a weight tree's hash with the keys in newkey (id(sym) -> key); None if unknown."""
    t = n["t"]
    if t == "sym":
        s = n["s"]
        k = newkey.get(id(s), s.key)
        return h16(k) if isinstance(k, NamedKey) else WT_FN[n["f"]](k)
    if t == "fix":
        return n["w"] & 0xffff
    if t == "unk" or n.get("more"):
        return None
    hs = []
    for a in n["a"]:
        h = wt_hash(a, newkey)
        if h is None:
            return None
        hs.append(h)
    if t == "mem":
        return (n["c"] + (hs[0] << 8)) & 0xffff
    if n.get("srt") and len(hs) > 1:
        ws = [(a["w"] & ~0xffff) | h for a, h in zip(n["a"], hs)]
        hs = [hs[i] for i in sorted(range(len(hs)), key=lambda i: -ws[i])]
    h = n["c"]
    for i, x in enumerate(hs):
        h += x << (i & 7)
    return h & 0xffff


def wt_leaves(n, out=None):
    out = [] if out is None else out
    if n["t"] == "sym":
        out.append(n["s"])
    for a in n.get("a", ()):
        wt_leaves(a, out)
    return out


def wt_canon(n, names):
    """A weight tree as text that does not depend on the order sorts gave the sources of its commutative nodes
    (their texts sorted): symbols by `names` (stable names), constants by hash, a node by its opcode constant."""
    t = n["t"]
    if t == "sym":
        return names.get(id(n["s"]), "?")
    if t == "fix":
        return "#%x" % (n["w"] & 0xffff)
    if t == "unk":
        return "?"
    a = [wt_canon(x, names) for x in n["a"]]
    if t == "mem":
        return "[%s+%x]" % (a[0], n["c"])
    if n.get("srt"):
        a.sort()
    return "%x(%s)" % (n["c"], ",".join(a))


def wt_name(n, names):
    """compare / --match name of a subtree operand: up to three of its symbols and a 16-bit FNV-1a of wt_canon, so
    that a subtree whose inner sort flips with the edit (and so whose first source changes) still pairs."""
    h = 0x811c9dc5
    for b in wt_canon(n, names).encode():
        h = ((h ^ b) * 0x01000193) & 0xffffffff
    lv = sorted({names.get(id(s), "?") for s in wt_leaves(n)})
    return "(%s%s %04x)" % (",".join(lv[:3]), ",.." if len(lv) > 3 else "", (h ^ (h >> 16)) & 0xffff)


def wt_used(o):
    """The operand's weight tree when op_weight hashes it (ok, and a key under it), else None."""
    t = o.get("wt")
    return t if t is not None and t.get("ok") and t.get("kd") and t["w"] == o["w"] else None


def _parse_order(f, nopt, v, bykey):
    """role "order" (13.00.9044, a probe in OptRebuildTuples before its OptCmpHashVal call): a binary node (TupIsBinary:
    OPADD..OPSHR, OPCMP, OPEQ..OPGE) being turned back into tuples.  Its second operand's subtree is emitted (evaluated)
    first when weight(src0) < weight(src1), unsigned, and the node's type class is not float (0x4000); the operand
    order of the node itself is kept.  Logged: opcode, line, type word, then per operand kind, weight, leaf key and
    the opcode of the leaf's single definition (the subtree a temporary stands for)."""
    def num(x):
        return int(x, 16) if x not in ("?", None) else None
    vals = [num(x) for x in v] + [None] * 12
    op, line, ty = vals[0], vals[1], vals[2]
    ops = []
    for kind, w, key, dop in (vals[3:7], vals[7:11]):
        kind = tkind(kind & 0xff) if kind is not None else None
        leaf = key if kind in (1, 2) else None
        ops.append(dict(kind=kind, w=w, key=leaf, sym=bykey.get(leaf) if leaf is not None else None,
                        dop=OPNAMES.get("%x" % dop) if dop is not None else None))
    for j, o in enumerate(ops):          # D's 2nd / 3rd sources (13.00.9044 logs them after the 11 fields above)
        srcs = []
        for k in range(2):
            sk, key, sk2, key2 = vals[11 + 8 * j + 4 * k: 15 + 8 * j + 4 * k]
            sk = tkind(sk & 0xff) if sk is not None else None
            sk2 = tkind(sk2 & 0xff) if sk2 is not None else None
            if sk in (1, 2) and key is not None and sk2 in (1, 2, 3) and key2 is not None and o["dop"]:
                srcs.append([sk2, key2, bykey.get(key2)])     # a temporary defined by OPARG x / OPASSIGN x: x
            elif sk in (1, 2, 3) and key is not None:
                srcs.append([sk, key, bykey.get(key)])
            else:
                srcs.append([sk, None, None])
        o["srcs"] = srcs
    if len(ops) < 2 or ops[0]["w"] is None or ops[1]["w"] is None:
        return
    swap = (ty or 0) & 0xf000 != 0x4000 and ops[0]["w"] < ops[1]["w"]
    f.orders.append(dict(npass=nopt, op=OPNAMES.get("%x" % (op or 0)) or "op%x" % (op or 0), line=(line or 0) & 0xffff,
                         ops=ops, swap=swap))


EVAL = "/eval"          # opcode suffix of an evaluation-order row (is_eval)
FLOAT_CLASS = int(c2trace.c2build.get("symkeys_float_class", "5000"), 16)


def is_eval(e):
    """A sort event that is no MscMergeSort but OptRebuildTuples' evaluation order of a non-commutative binary node
    (_rebuild_row): it has no `swap FUNC K` ordinal and no sort pointer."""
    return e[0] == "sort" and e[2].endswith(EVAL)


def is_sort(e):
    return e[0] == "sort" and not e[2].endswith(EVAL)


def _rebuild_row(nopt, v, wrec, bykey):
    """roles "rebuild", "rebuild2" (OptRebuildTuples of 14.00.6251, 0x1087e05b and 0x1087e453): a binary node about to be
    turned back into tuples.  Its second operand's subtree is emitted (evaluated) first when weight(src0) <
    weight(src1), unsigned, unless the node's type is of the float class; the operands themselves keep their places.
    That is the order MscMergeSort would give the pair (descending, stable), so the row is kept as a two-operand sort
    event `OPCMP/eval` whose first operand is the one evaluated first: whatif, levers, compare and the Rust engine then
    predict it like a sort.
    Left out: sorted (commutative) nodes, which have their sort row, float nodes, and nodes with a leaf on either side
    (nothing of it is emitted)."""
    x = [int(y, 16) if y != "?" else None for y in v[:8]]
    op, line, ty, node, k0, w0, k1, w1 = x + [None] * (8 - len(x))
    n = wrec.get(node)
    if None in (op, ty, w0, w1) or ty & 0xf000 == FLOAT_CLASS or n is None or n["t"] != "op" or n["srt"] or len(n["a"]) < 2:
        return None
    ops = []
    for kind, w, wt in ((k0, w0, n["a"][0]), (k1, w1, n["a"][1])):
        if (w >> 16) & 0xff < 2:
            return None
        o = dict(kind=tkind(kind & 0xff), w=w, key=None, dkey=None, op=None, sym=None, dsym=None)
        if wt["w"] == w:
            o["wt"] = wt
        call_name(o)
        ops.append(o)
    if w0 < w1:
        ops.reverse()
    return ("sort", nopt, (_opn(op & 0xffff) or "op%x" % op) + EVAL, (line or 0) & 0xffff, ops)


def call_name(o):
    """Xbox 360: name an operand that is a call's result by the symbols its hash reads (`t75 = call(b key 250)`, the
    object of a virtual call, the arguments), kept in the operand (`what`, also in the export for the Rust engine)."""
    n = o.get("wt")
    if c2trace.c2build.get("arch") != "ppc" or n is None or n["t"] != "op":
        return
    seen, at = [], []

    def walk(x, d):
        if x["t"] == "op" and x.get("k") == 15:
            at.append(d)
        for a in x.get("a", ()):
            walk(a, d + 1)
    walk(n, 0)
    if not at and o.get("key") is not None:
        return
    for s in wt_leaves(n):
        if s not in seen:
            seen.append(s)
    o["wtsyms"] = seen[:4]
    o["wtcall"] = "call" if at and at[0] == 0 else "expr"


def pass1_rows(f):
    """Two calls whose order pass 1 settles (Xbox 360).  Pass 1 sorts or rebuilds `(a->F() + 3) / b->F()` with both calls
    below the node; the value emitted first is then live across the other call and gets a statement of its own, so
    pass 2 finds a temporary there and has no row for the pair.  Such a pass-1 row is repeated as a pass-2 one,
    `OPDIV/p1/eval`: it is an emission order (is_eval) and has no K."""
    if c2trace.c2build.get("symkeys_wt_op0") is None or c2trace.c2build.get("arch") != "ppc":
        return
    leaves = lambda o: tuple(sorted(s.idx for s in wt_leaves(o["wt"]) if s.cls != "tmp"))

    def pair(e):
        ops = [o for o in e[4] if (o["w"] or 0) >> 24 >= 7 and o.get("wt") is not None]
        if len(e[4]) != 2 or len(ops) != 2:
            return None
        return e[2].split("/")[0], e[3], tuple(sorted(map(leaves, ops)))
    have = {pair(e) for e in f.events if e[0] == "sort" and e[1] == 2}
    out = []
    for e in f.events:
        out.append(e)
        if e[0] == "sort" and e[1] == 1:
            k = pair(e)
            if k is not None and k not in have:
                out.append(("sort", 2, e[2].split("/")[0] + "/p1" + EVAL, e[3], [dict(o) for o in e[4]]))
    f.events[:] = out


def finish_names(f):
    """The text of call_name()'s operands, once every symbol has its name."""
    pass1_rows(f)
    for e in f.events:
        for o in e[4] if e[0] == "sort" else ():
            if "wtsyms" in o:
                a = ", ".join("%s key %d" % (label(s), s.key) if s.cls != "tmp" or s.phase == "opt" else "t%d" % s.key
                              for s in o.pop("wtsyms"))
                o["what"] = "%s%s(%s)" % ("t%d = " % o["key"] if o["key"] is not None else "", o.pop("wtcall"), a)


def orddesc(o):
    w = o["w"] or 0
    s = o["sym"]
    what = ("%s (key %d)" % (label(s), s.key) if s is not None and s.cls != "tmp" else
            "t%d" % o["key"] if o["key"] is not None else LEAFKIND.get(o["kind"], "kind%s" % o["kind"]))
    if o.get("dop"):
        args = []
        for sk, key, sy in o.get("srcs") or []:
            if key is None:
                args.append(LEAFKIND.get(sk, "kind%s" % sk) if sk is not None else "?")
                continue
            t = "%s(key %d)" % (label(sy), key) if sy is not None and sy.cls != "tmp" else "t%d" % key
            # the hash such a leaf contributes (11.3): &x its folded key, a named symbol 32*key folded, a temporary
            # with several definitions 64*key (one with a single definition hashes by it: not modelled here)
            hh = (key & 0xffff) ^ (key >> 16) if sk == 3 else shash(sy, key)
            args.append("%s%s h%04x" % ("&" if sk == 3 else "", t, hh))
        what += " = %s(%s)" % (o["dop"], ", ".join(args)) if args else " = %s(..)" % o["dop"]
    return "%-40s SU%d n%d h%04x" % (what, w >> 24, (w >> 16) & 0xff, w & 0xffff)


def print_orders(f, a, lo, hi):
    """sites (13.00.9044, role "order"): the binary nodes whose two operands are both subtrees (count >= 2), with
    the operand OptRebuildTuples evaluates first.  Lines with only leaves or constants on one side are left out
    (their order does not move code)."""
    rows = [e for e in f.orders if lo <= e["line"] <= hi and (not a.pass_ or e["npass"] == a.pass_)
            and all(((o["w"] or 0) >> 16) & 0xff >= 2 for o in e["ops"])]
    if not rows:
        return
    print("#### %s: evaluation order of binary nodes (OptRebuildTuples: the 2nd operand's subtree first when its "
          "weight is larger)" % f.name)
    for e in rows:
        o0, o1 = e["ops"]
        first, second = (o1, o0) if e["swap"] else (o0, o1)
        print("pass %d line %4d %-10s first  %s%s" % (e["npass"], e["line"], e["op"], orddesc(first),
                                                    "   (2nd operand, heavier)" if e["swap"] else
                                                    "   (1st operand%s)" % (", tie" if o0["w"] == o1["w"] else "")))
        print("%31s then   %s" % ("", orddesc(second)))


def _parse_imm(f, hk, ent, v):
    """--imm (13.00.9044): the immediate table of Globregs (GrgRewriteImmedAsReg, its 64 buckets, the walk that frees
    the unused ones) and every globreg number GrgNewGlobreg hands out (a freed record keeps its number)."""
    def num(x):
        return int(x, 16) if x not in ("?", None) else None
    if hk == "immnew":
        kind, val = num(v[0]), num(v[1])
        kind = kind & 0xff if kind is not None else None
        name, fe = (_str(v[2]), num(v[3])) if kind == 3 else (_str(v[4]), num(v[5])) if kind == 4 else (None, None)
        if kind == 7 and val is not None:
            what, bucket = "%d" % (val - (1 << 32) if val >= 1 << 31 else val), val & 0x3f
        else:
            what, bucket = ("&" if kind == 3 else "") + (name or "?"), fe & 0x3f if fe is not None else None
        f.imms.append(dict(ev="imm", kind=kind, what=what, fe=fe if kind in (3, 4) else None, bucket=bucket, gr=None))
    elif hk == "immwalk":
        f.imms.append(dict(ev="walk", sym=v[0], bucket=(num(v[1]) or 0) // 4, refs=num(v[2])))
    elif hk == "immfree":
        f.imms.append(dict(ev="free", gr=num(v[0])))
    elif hk == "newgr":
        if ent:
            f._grpend = dict(ev="gr", sym=v[0], kind=num(v[1]), ikind=num(v[2]), val=num(v[3]), name=_str(v[4]),
                             top=num(v[5]))
            return
        g, f._grpend = getattr(f, "_grpend", None), None
        if g is None:
            return
        g["gr"] = num(v[0])
        g["reused"] = g["top"] is not None and g["top"] == g["gr"]
        walked = any(x["ev"] == "walk" for x in f.imms)
        if not walked:
            # before the walk: only an immediate's own web, made at its first reference, is of interest
            if (g["kind"] or 0) & 0xff == 0xd and f.imms and f.imms[-1]["ev"] == "imm" and f.imms[-1]["gr"] is None:
                f.imms[-1]["gr"] = g["gr"]
            return
        f.imms.append(g)

TYCLS = {1: "i", 2: "u", 3: "p", 4: "p", 5: "f", 6: "b", 7: "b"}
# the TY word's class nibble per build (13.00.9044: 1 int, 2 unsigned, 3 pointer, 4 float, 5 block)
TYCLS = {int(k): v for k, v in (c2trace.c2build.get("symkeys_tycls") or {}).items()} or TYCLS


def tyname(ty):
    """TY word (il_sym.md section 7) as a short name: f4 float, f8 double, i4 int, u2, p4 pointer, b12 block."""
    c, n = ty >> 12, ty & 0xfff
    return "%s%d" % (TYCLS.get(c, "t%x_" % c), n)


def name_syms(f):
    """Give every symbol a printable name: user names, `base+off` field views, `$t` temps, inline suffixes;
    unnamed symbols made by the optimiser (after the first OptFuncExpr) are `$o<n>`, the n-th symbol the optimiser
    made: a name that survives an edit before it, where `$t<key>` would not."""
    nopt = 0
    for s in f.syms:
        if s.phase == "opt":
            nopt += 1
        if s.name:
            pass
        elif s.phase == "opt" and not (s.base is not None and s.base.name):
            s.name = "$o%d" % nopt
        elif s.base is not None and s.base.name:
            s.name = "%s+%d" % (s.base.name, s.off)
            if s.fe:
                s.name += "." + tyname(int(s.fe.split("/")[0], 16))
        elif s.cls == "frame":
            s.name = "$f%d" % s.key          # unnamed frame symbol: inliner local sN, promoted temp
        elif s.cls == "glob":
            s.name = "$g%d" % s.key
        else:
            s.name = "$t%d" % s.key
    # field views made before their base got its name (rare): retry once
    for s in f.syms:
        if s.base is not None and s.name.startswith("$") and s.base.name and not s.base.name.startswith("$"):
            s.name = "%s+%d" % (s.base.name, s.off)


def label(s):
    """Unique handle: name, plus @Callee#k for symbols made inside an inline expansion."""
    if s.inl and not re.match(r"\$[tfgo]\d", s.name):
        return "%s@%s" % (s.name, short(s.inl))
    return s.name


OPS = {"0": None, "1": "~", "2": "operator new", "3": "operator delete", "4": "operator=", "G": "operator-",
       "H": "operator+", "D": "operator*", "K": "operator/", "A": "operator[]", "R": "operator()", "Y": "operator+=",
       "Z": "operator-=", "X": "operator*=", "8": "operator==", "9": "operator!=", "M": "operator<", "O": "operator>"}


def short(inl):
    m = re.match(r"\?\?([0-9A-Z])([^@?]+)@", inl)
    if m:
        c, cls = m.group(1), m.group(2)
        n = cls + "::" + (cls if c == "0" else "~" + cls if c == "1" else OPS.get(c, "operator" + c))
        return n + inl[inl.rindex("#"):] if "#" in inl else n
    m = re.match(r"\?([^@?]+)@(?:([^@]+)@)?", inl)
    if m:
        n = m.group(2) + "::" + m.group(1) if m.group(2) else m.group(1)
        return n + inl[inl.rindex("#"):]
    return inl


# ---------------------------------------------------------------- replay

def stream(f):
    """The allocator ops: ('a', cls, sym) / ('f', cls, key), in order."""
    ops = []
    for e in f.events:
        if e[0] == "alloc":
            ops.append(["a", e[1].cls, e[1]])
        elif e[0] == "free":
            ops.append(["f", e[2], e[1]])
    return ops


def replay(ops):
    """SymInit + SymAlloc + SymFree.  Keys for the 'a' ops (list, same order); free keys are renamed to the keys
    the replay gave the symbol they belonged to."""
    nxt = 0
    cur = {}
    for c in ("frame", "glob", "tmp", "other"):     # SymInit: four blocks in this order
        cur[c] = [nxt + INIT_USED.get(c, 0), nxt + 32]
        nxt += 32
    cur["hash"] = None
    free = {c: [] for c in CLASSES}
    out = []
    owner = {}       # traced key of a live sym -> replayed key (for frees)
    for op in ops:
        if op[0] == "a":
            c = op[1]
            if c not in NOFREE and free[c]:
                k = free[c].pop()
            else:
                p = cur[c]
                if p is None or p[0] == p[1]:
                    p = cur[c] = [nxt, nxt + 32]
                    nxt += 32
                k = p[0]
                p[0] += 1
            out.append(k)
            if op[2] is not None:
                owner[op[2].key] = k
        else:
            c, k = op[1], op[2]
            k = owner.pop(k, k) if op[2] in owner else k
            if c is not None:
                free[c].append(k)
    return out


class FastKeys:
    """Keys of a few symbols (deps) after edits, replayed from a snapshot of the unedited allocator taken just
    before the first op the edits change, and only up to the last dep's allocation: what `levers --site` evaluates
    thousands of times.  The result equals keys_after() for those symbols."""

    def __init__(self, f, deps, every=256):
        self.f, self.ops = f, stream(f)
        self.deps = set(deps)
        idx = [i for i, op in enumerate(self.ops) if op[0] == "a" and op[2] is not None and id(op[2]) in self.deps]
        self.stop = max(idx) if idx else len(self.ops) - 1
        self.snaps = []
        st = self._init()
        for i, op in enumerate(self.ops[:self.stop + 1]):
            if i % every == 0:
                self.snaps.append((i, self._copy(st)))
            self._step(st, op)

    @staticmethod
    def _init():
        nxt, cur = 0, {}
        for c in ("frame", "glob", "tmp", "other"):
            cur[c] = [nxt + INIT_USED.get(c, 0), nxt + 32]
            nxt += 32
        cur["hash"] = None
        return dict(nxt=nxt, cur=cur, free={c: [] for c in CLASSES}, owner={})

    @staticmethod
    def _copy(st):
        return dict(nxt=st["nxt"], cur={c: (list(v) if v else v) for c, v in st["cur"].items()},
                    free={c: list(v) for c, v in st["free"].items()}, owner={})

    @staticmethod
    def _step(st, op):
        if op[0] == "a":
            c = op[1]
            if c not in NOFREE and st["free"][c]:
                k = st["free"][c].pop()
            else:
                p = st["cur"][c]
                if p is None or p[0] == p[1]:
                    p = st["cur"][c] = [st["nxt"], st["nxt"] + 32]
                    st["nxt"] += 32
                k = p[0]
                p[0] += 1
            if op[2] is not None:
                st["owner"][op[2].key] = k
            return k
        c, k = op[1], op[2]
        k = st["owner"].pop(k, k)
        if c is not None:
            st["free"][c].append(k)
        return None

    def _pos(self, name):
        if not hasattr(self, "_posmap"):
            self._posmap = {}
            for i, op in enumerate(self.ops):
                if op[0] == "a" and op[2] is not None:
                    self._posmap.setdefault(id(op[2]), i)
        try:
            return self._posmap.get(id(find(self.f, name)))
        except SystemExit:
            return None

    def keys(self, edits):
        """{id(sym): key} for the deps (unmoved deps are left out: callers default to sym.key)."""
        ops = self.ops
        m = re.match(r"^add:(frame|tmp|glob|other|hash)@([^#|].*?)(?::(\d+))?$", edits[0]) if len(edits) == 1 and "|" not in edits[0] else None
        if m and self._pos(m.group(2)) is not None:
            # one insertion: the edited stream is the base with n new allocations at the anchor (no O(n) rebuild)
            p = self._pos(m.group(2))
            ed = ops[:0]
            tail = [["a", m.group(1), None] for _ in range(int(m.group(3) or 1))]
        else:
            ed = apply_edits(self.f, edits)
            p = 0
            n = min(len(ed), len(ops))
            while p < n and ed[p] is ops[p]:
                p += 1
            tail = None
        k = max(i for i, (at, _) in enumerate(self.snaps) if at <= p) if self.snaps else 0
        at, snap = self.snaps[k]
        st = self._copy(snap)
        # the prefix before `at` is unedited: frees there name their own (traced = replayed) keys
        out, left = {}, set(self.deps)
        seq = (ops[at:p] + tail + ops[p:]) if tail is not None else ed[at:]
        for op in seq:
            key = self._step(st, op)
            if key is not None and op[2] is not None and id(op[2]) in left:
                out[id(op[2])] = NamedKey(key) if len(op) > 3 else key
                left.discard(id(op[2]))
                if not left:
                    break
        return out


def point_classes(f):
    """For pruning levers: per op index of the stream, (ops of each class so far, blocks taken so far) in the
    unedited replay.  Two insertion points with the same counts for class C (no C op and no new block between
    them) give identical keys for every symbol after an add/sub of C, so only the first one is evaluated."""
    if getattr(f, "_ptcls", None) is not None:
        return f._ptcls
    ops = stream(f)
    cnt = {c: 0 for c in CLASSES}
    nb = 0
    st = FastKeys._init()
    out = []
    for op in ops:
        out.append((dict(cnt), nb))
        before = st["nxt"]
        FastKeys._step(st, op)
        nb += st["nxt"] != before
        cnt[op[1]] = cnt.get(op[1], 0) + 1 if op[1] is not None else cnt.get(op[1], 0)
    out.append((dict(cnt), nb))
    f._ptcls = out
    return out


def prune_points(f, pts, cls):
    """pts (anchor, where, op index) reduced to one per equivalence class for edits of class cls; the others are
    reported as 'same as'.  Points without an op index (just before the target) are kept."""
    pc = point_classes(f)
    keep, seen = [], {}
    for p in pts:
        if p[2] is None or p[2] >= len(pc):
            keep.append(p)
            continue
        c, nb = pc[p[2]]
        sig = (c.get(cls, 0), nb)
        if sig in seen:
            seen[sig][1] += 1
            continue
        seen[sig] = [p, 0]
        keep.append(p)
    return keep, {id(v[0]): v[1] for v in seen.values()}


def check_replay(f):
    ops = stream(f)
    got = replay(ops)
    want = [op[2].key for op in ops if op[0] == "a"]
    return sum(1 for a, b in zip(got, want) if a == b), len(want)


# ---------------------------------------------------------------- reporting

def sort_syms(f):
    """ids of the symbols an operand sort depends on (leaf, first / second source, memory base)."""
    if getattr(f, "_sortsyms", None) is None:
        ids = set()
        for e in f.events:
            if e[0] == "sort":
                for o in e[4]:
                    ids.update(id(x) for x in op_syms(o))
        f._sortsyms = ids
    return f._sortsyms


def visible(f, s, show_all):
    if f.optidx is not None and s.idx > f.optidx:
        # made by the optimiser: shown (and followed by whatif / compare) when an operand sort depends on it
        return s.phase == "opt" and id(s) in sort_syms(f)
    if s.freed is not None and (f.optidx is None or s.freed < f.optidx):
        return show_all
    if show_all:
        return True
    return s.cls in ("frame", "glob") or s.user


def print_brief(f, a):
    """One line: the user-visible symbols in allocation order, name:key, plus per-class allocation counts."""
    rows = [s for s in f.syms if visible(f, s, False)]
    n = {}
    for s in f.syms:
        if f.optidx is None or s.idx < f.optidx:
            n[s.cls] = n.get(s.cls, 0) + 1
    print("%-34s %s   [%s]" % (f.name, " ".join("%s:%d" % (label(s), s.key) for s in rows),
                               " ".join("%s %d" % (c, n[c]) for c in CLASSES if c in n)))


def print_keys(f, a):
    if a.brief:
        return print_brief(f, a)
    ok, n = check_replay(f)
    print("#### %s  (%d symbols allocated before OptFuncExpr, %d events; replay: %d/%d keys reproduced)" % (
        f.name, sum(1 for s in f.syms if f.optidx is None or s.idx < f.optidx), len(f.events), ok, n))
    blocks = [e[1] for e in f.events if e[0] == "pool"]
    print("# blocks of 32 (first key, in the order taken): %s" % " ".join(str(b) for b in blocks[:64]) +
          (" ..." if len(blocks) > 64 else ""))
    print("%5s %-5s %-4s %-28s %-24s %5s %6s %4s %s" % ("key", "class", "kind", "symbol", "inline", "line", "hash",
                                                       "mod8", "made by"))
    rx = re.compile(a.grep) if a.grep else None
    rows = [s for s in f.syms if (visible(f, s, a.all) or (a.phase == "opt" and s.phase == "opt" and a.all))
            and (a.phase in (None, "all") or s.phase == a.phase)]
    for s in sorted(rows, key=lambda s: (s.key, s.idx)):
        line = "%5d %-5s %-4d %-28s %-24s %5d %6s %4d %s%s%s" % (
            s.key, s.cls, s.kind, s.name, short(s.inl) if s.inl else "", s.line, "%04x" % shash(s, s.key), s.key % 8,
            s.creator + ("/" + s.hph if s.hph else ""),
            " (freed)" if s.freed is not None and (f.optidx is None or s.freed < f.optidx) else "",
            " (optimiser; in operand sorts)" if s.phase == "opt" and id(s) in sort_syms(f) else
            " (optimiser)" if s.phase == "opt" else "")
        if rx is None or rx.search(line):
            print(line)
    if getattr(a, "imm", False):
        print_imms(f)


def print_imms(f):
    """--imm: the immediate table (13.00.9044, Globregs).  Integer constants and addresses held in registers are
    SYMs of kind 0xd that GrgRewriteImmedAsReg makes with getmem, not SymAlloc: they have no key.  What orders their
    webs is the globreg number: an immediate's own web is numbered at its first reference; webs made after the
    table walk (variables' webs in 1073053e, Color's split pieces) take freed numbers first, the last freed first.
    The walk frees unused immediates bucket by bucket (0..63): bucket = value & 63 for a constant, the c1 symbol
    number (SSR +0x28) & 63 for an address, so a declaration before the function changes the order."""
    if not f.imms:
        print("# immediates: none traced (pass --imm; 13.00.9044 and 13.00.9466 only)")
        return
    seen = {}
    for x in f.imms:
        if x["ev"] == "imm":
            seen.setdefault((x["kind"], x["what"]), []).append(x)
    imms = [v[0] for v in seen.values()]
    for x in imms:
        x["nref"] = len(seen[(x["kind"], x["what"])])
    print("# immediates in first-reference order (GrgRewriteImmedAsReg; integer constants and addresses held in registers "
          "are getmem'd SYMs of kind 0xd: no key): c1 number, bucket, references, web number")
    print("%-28s %6s %6s %5s %6s %s" % ("immediate", "c1#", "bucket", "refs", "web", "fate"))
    walk = [x for x in f.imms if x["ev"] in ("walk", "free")]
    fate, last = {}, None
    for x in walk:
        if x["ev"] == "walk":
            last = x
        elif last is not None:
            fate[x["gr"]] = "freed (refs %s)" % last["refs"]
    order = [x["gr"] for x in walk if x["ev"] == "free"]
    for x in imms:
        print("%-28s %6s %6s %5d %6s %s" % (x["what"], x["fe"] if x["fe"] is not None else "", x["bucket"] if x["bucket"]
                                             is not None else "?", x["nref"], x["gr"] if x["gr"] is not None else "-",
                                             fate.get(x["gr"], "kept" if x["gr"] is not None else "not enregistered")))
    if order:
        print("# freed in bucket order (webs): %s; the free list hands them out last-freed first: %s" % (
            " ".join(str(g) for g in order), " ".join(str(g) for g in reversed(order))))
    later = [x for x in f.imms if x["ev"] == "gr"]
    if later:
        print("# webs numbered after the walk (variables' webs, Color's split pieces): number (reused = a freed one)")
        for x in later:
            k = (x["kind"] or 0) & 0xff
            if k == 0xd:
                v = x["val"]
                what = "piece of %d" % (v - (1 << 32) if v >= 1 << 31 else v) if (x["ikind"] or 0) & 0xff == 7 and \
                    v is not None else "piece of an address immediate"
            else:
                what = x["name"] or ("a temporary's web" if k == 3 else "sym %s (kind %d)" % (x["sym"], k))
            print("   %-34s web %4s%s" % (what, x["gr"], "  (reused)" if x.get("reused") else ""))


def event_text(f, i):
    """One event as `events` prints it (for `#N` anchors: what event N is)."""
    e = f.events[i]
    if e[0] == "alloc":
        return "alloc %s key %d %s line %d" % (e[1].cls, e[1].key, label(e[1]), e[1].line)
    if e[0] in ("inl+", "spl+"):
        return "%s %s (call line %d)" % ("read inlinee" if e[0] == "inl+" else "splice", short("%s#%d" % (e[1], e[2])),
                                        e[3])
    if e[0] in ("inl-", "spl-"):
        return "%s end" % ("read inlinee" if e[0] == "inl-" else "splice")
    return " ".join(str(x) for x in e[:3])


def print_tmps(f, a):
    """The tmp-class symbols allocated in an event range, grouped by the construct they were made in (the inline
    expansion, else the function itself) and the source line current then: a `sub:tmp@#N:k` lever needs k of
    these gone, and this says where they come from."""
    num = lambda t: int(str(t).lstrip("#")) if t is not None else None
    hi, lo = num(a.before), num(a.after) or 0
    hi = len(f.events) if hi is None else hi
    print("#### %s: tmp allocations in events [%d, %d)" % (f.name, lo, hi))
    if hi < len(f.events):
        print("# event #%d = %s" % (hi, event_text(f, hi)))
    groups = collections.OrderedDict()
    for i in range(lo, min(hi, len(f.events))):
        e = f.events[i]
        if e[0] != "alloc" or e[1].cls != "tmp":
            continue
        s = e[1]
        k = (short(s.inl) if s.inl else "(the function's own code)", s.line)
        groups.setdefault(k, []).append((i, s))
    total = sum(len(v) for v in groups.values())
    print("# %d tmp allocations; by construct and line (line = offset from the function's first line):" % total)
    for (con, line), v in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        print("  %4d  %-40s line %4d   events %s%s" % (len(v), con[:40], line, ", ".join("#%d" % i for i, _s in v[:6]),
                                                       " ..." if len(v) > 6 else ""))


def print_events(f):
    print("#### %s" % f.name)
    print("# the first column is the event index (add:CLASS@#E); a sort's `K` is its ordinal as `swap FUNC K` takes it")
    ordk = sort_ordinals(f)
    for i, e in enumerate(f.events):
        if e[0] == "alloc":
            s = e[1]
            print("%6d alloc %-5s key %5d  %-26s %s line %d" % (i, s.cls, s.key, label(s), s.creator, s.line))
        elif e[0] == "free":
            print("%6d free  %-5s key %5d" % (i, e[2] or "-", e[1]))
        elif e[0] == "sort":
            print("%6d sort  K %s pass %d line %d %s: %s" % (i, ordk.get(i, "-"), e[1], e[3], e[2], " | ".join(opdesc(o) for o in e[4])))
        elif e[0] == "pool":
            print("%6d block %d..%d" % (i, e[1], e[1] + 31))
        elif e[0] in ("inl+", "spl+"):
            print("%6d %s %s (call line %d)" % (i, "read inlinee" if e[0] == "inl+" else "splice", short("%s#%d" % (e[1], e[2])), e[3]))
        elif e[0] in ("inl-", "spl-"):
            print("%6d %s end" % (i, "read inlinee" if e[0] == "inl-" else "splice"))
        else:
            print("%6d -- %s" % (i, e[1]))
    for e in f.orders:      # role "order" (13.00.9044): not part of the key stream, printed after it
        o0, o1 = e["ops"]
        print("order pass %d line %d %s: first %s | then %s" % (e["npass"], e["line"], e["op"],
              orddesc(o1 if e["swap"] else o0).strip(), orddesc(o0 if e["swap"] else o1).strip()))


LEAFKIND = {1: "reg", 2: "sym", 3: "&", 4: "code", 5: "ea", 6: "mem", 7: "iconst", 8: "iconst", 9: "fconst"}


def _disp(d):
    """A memory operand's displacement as printed: '?' when the trace does not log it (17.00 x64 sort leaves)."""
    return d if isinstance(d, str) else "%d" % (d or 0)


def opdesc(o):
    w = o["w"] or 0
    t = "SU%d n%d h%04x" % (w >> 24, (w >> 16) & 0xff, w & 0xffff)
    if o.get("what"):
        what = o["what"]            # a call's result (call_name)
    elif o["kind"] in (1, 2) and o.get("tree") is not None:
        # a temporary that stands for OPARG x / OPARG(OPINTRINSIC(..)): name what it computes, the temp in braces (no letters: --site substrings)
        tr, x = o["tree"], o["tree"]["args"][0] if o["tree"]["args"] else {}
        nm = lambda x: "%s key %d" % (label(x), x.key) if x.cls != "tmp" or x.phase == "opt" else "t%d" % x.key
        if "op" not in x and x.get("sym") is not None and (x["sym"].cls != "tmp" or x["sym"].phase == "opt"):
            what = "%s (key %d) {t%d}" % (label(x["sym"]), x["sym"].key, o["key"])
        else:
            what = "%s {t%d}" % (tree_text(tr, nm), o["key"])
    elif o["kind"] in (1, 2):
        s, d = o["sym"], o["dsym"]
        if s is not None and (s.cls != "tmp" or s.phase == "opt"):
            what = "%s (key %d)" % (label(s), s.key)
        else:
            what = "t%d" % o["key"]
    elif o["kind"] == 13:
        d, m = o["dsym"], o.get("mem")
        if m:
            b = m[2]
            what = "([%s+%s] ..)" % ("%s key %d" % (label(b), b.key) if b is not None and (b.cls != "tmp" or b.phase == "opt") else
                                     "t%d" % m[0], _disp(m[1]))
        else:
            what = "(%s ..)" % ("%s key %d" % (label(d), d.key) if d is not None and (d.cls != "tmp" or d.phase == "opt") else
                                "t%d" % o["dkey"] if o["dkey"] is not None else "?h%04x" % (w & 0xffff))
        m2 = o.get("mem2")
        if m2 and m2[2] is not None and m2[2].cls != "tmp":
            what = what[:-4] + " [%s key %d+..] ..)" % (label(m2[2]), m2[2].key)
    elif o["kind"] == 6 and o.get("mem"):
        m = o["mem"]
        b = m[2]
        what = "[%s+%s]" % ("%s key %d" % (label(b), b.key) if b is not None and (b.cls != "tmp" or b.phase == "opt") else "t%d" % m[0],
                            _disp(m[1]))
    else:
        what = LEAFKIND.get(o["kind"], "kind%d" % o["kind"])
    return "%-46s %s" % (what, t)


def line_note(f):
    """Site lines are offsets from the function's first source line (FUNC+0x44), as --line and --site take them."""
    if f.line0:
        return "# line = offset from the function's first line (source line %d): absolute = %d + line" % (f.line0, f.line0)
    return "# line = offset from the function's first line (that line was not traced)"


CREATOR_HINT = {"HshInsertEntry": "value-numbering temp: a value the line computes (a repeated one is numbered once)",
                "TupMakeTmpBinary": "result temp of a binary operation of that line",
                "TupMakeTmpUnary": "result temp of a unary operation / conversion of that line",
                "OptRebuildTuples": "temp made rebuilding the tuples of that line (a subtree evaluated first)"}


def opt_syms(o):
    """The optimiser-made (`$o<n>`) symbols an operand reads: leaf, first / second source, memory bases."""
    out = op_syms(o)
    seen = []
    for x in out:
        if x.phase == "opt" and x not in seen:
            seen.append(x)
    return seen


def first_line(f, src):
    """The source line of the function's first line: traced (FUNC+0x44), else the first line of `src` that declares
    its undecorated name (the offsets `sites` prints count from there)."""
    if f.line0:
        return f.line0
    m = re.match(r"\??(?:\?\?\w)?([^@?]+)@", f.name or "")
    if m and src:
        rx = re.compile(r"(?<![\w:])(?:\w+::)?%s\s*\(" % re.escape(m.group(1)))
        for i, ln in enumerate(src):
            if rx.search(ln):
                return i + 1
    return 0


def prov(f, o, src=None):
    """Where an optimiser temporary of this operand comes from: the c2 step that made it and the source line it
    was made for (the line offset is the one `--line` takes; `src` = the source file's lines, when known)."""
    out = []
    for x in opt_syms(o):
        mk = re.sub(r"^@|@\d+$", "", re.sub(r"/\w+$", "", x.creator or ""))
        t = "%s: made by %s at line %d" % (label(x), mk, x.line)
        l0 = first_line(f, src)
        if l0 and src and 0 < l0 + x.line <= len(src):
            t += " (source %d: %s)" % (l0 + x.line, src[l0 + x.line - 1].strip()[:90])
        if mk in CREATOR_HINT:
            t += ", " + CREATOR_HINT[mk]
        out.append(t)
    return out


def sort_ordinals(f):
    """{event index: K} for f's operand sorts: K is the number `swap FUNC K` (c2force) takes, the sort's 0-based
    ordinal among all of the function's sorts, every OptFuncExpr pass counted (the DLL counts them the same way)."""
    return {i: k for k, i in enumerate(i for i, e in enumerate(f.events) if is_sort(e))}


def print_sites(f, a):
    lo, hi = (0, 1 << 30)
    if a.line:
        p = a.line.split("-")
        lo, hi = int(p[0]), int(p[-1])
    srcf = getattr(a, "source", None) or (a.src if a.src and os.path.isfile(a.src) else None)
    try:
        src = open(srcf, errors="replace").read().split("\n") if srcf else None
    except OSError:
        src = None
    print("#### %s: commutative operand sorts (OptLeftWeightTree), first operand = evaluated first / loaded" % f.name)
    print(line_note(f))
    print("# K = the sort's ordinal as `swap FUNC K` takes it (c2force; every pass counted, 0-based)")
    if any(is_eval(e) for e in f.events):
        print("# OP/eval (no K) = a non-commutative node: 1st is the operand whose code is emitted first (symkeys.md 14.6)")
    ordk = sort_ordinals(f)
    for i, e in enumerate(f.events):
        if e[0] != "sort" or not lo <= e[3] <= hi or (a.pass_ and e[1] != a.pass_):
            continue
        ops = e[4]
        if a.leaves and not all(o["kind"] in (1, 2, 6) for o in ops):
            continue
        tie = len(ops) > 1 and ops[0]["w"] == ops[1]["w"]
        print("K %4s pass %d line %4d %-10s 1st %s" % (ordk.get(i, "-"), e[1], e[3], e[2], opdesc(ops[0]) if ops else "-"))
        for k, o in enumerate(ops[1:]):
            print("%38s %s %s%s" % ("", ("2nd", "3rd", "4th", "5th")[min(k, 3)], opdesc(o) if o["w"] is not None else
                                    "%s (5th or later: not logged)" % LEAFKIND.get(o["kind"], "kind%d" % o["kind"]),
                                    "   (tie: source order)" if tie and k == 0 else ""))
        shown = set()
        for o in ops:
            for t in prov(f, o, src):
                if t not in shown:
                    shown.add(t)
                    print("%38s ^ %s" % ("", t))
    print_orders(f, a, lo, hi)


# ---------------------------------------------------------------- what-if

def _label_count(f):
    if getattr(f, "_lc", None) is None:
        f._lc = {}
        for s in f.syms:
            f._lc[label(s)] = f._lc.get(label(s), 0) + 1
    return f._lc


def anchor_of(f, s):
    """The name an edit uses for symbol s: its label, plus `@KEY` when another symbol has the same label (two field
    views of one variable, `_dir+0` keys 16 and 169)."""
    return label(s) if _label_count(f)[label(s)] == 1 else "%s@%d" % (label(s), s.key)


_NOTED = set()


def find(f, name):
    """A symbol by label or name.  `NAME@KEY` (or `#KEY`) picks the one with that key when several share the label
    (`_dir+0@169`); a bare name takes the first and says so."""
    hits = [s for s in f.syms if label(s) == name] or [s for s in f.syms if s.name == name]
    if not hits:
        m = re.fullmatch(r"(.*?)@(\d+)", name) or re.fullmatch(r"()#(\d+)", name)
        if m:
            hits = [s for s in f.syms if s.key == int(m.group(2)) and (not m.group(1) or label(s) == m.group(1) or s.name == m.group(1))]
    if not hits:
        raise SystemExit("no symbol %s (names are as `keys` prints them; NAME@KEY or #KEY selects by key)" % name)
    if len(hits) > 1 and (id(f), name) not in _NOTED and len({s.key for s in hits}) > 1 and label(hits[0]) == name:
        _NOTED.add((id(f), name))
        sys.stderr.write("symkeys: %s names %d symbols (keys %s); using key %d, select one with %s@KEY\n" % (
            name, len(hits), ", ".join(str(s.key) for s in hits), hits[0].key, name))
    return hits[0]


def split_edits(edits):
    """An edit may be several joined by `|` (one source change made at every expansion of an inline helper)."""
    return [x for e in edits for x in e.split("|")]


def expand_inline(f, e):
    """An add/sub edit anchored at a symbol inside an inline expansion's body, as the one source change it stands for:
    the same edit in every expansion of that helper (its body is one piece of source; no construct gives one
    expansion a different offset).  Other edits are returned as they are."""
    m = re.match(r"^(add|sub):(\w+)@([^#|].*?):(\d+)$", e)
    if not m:
        return e
    try:
        s = find(f, m.group(3))
    except SystemExit:
        return e
    if not s.inl:
        return e
    base = s.inl.rsplit("#", 1)[0]
    peers = {}
    for x in f.syms:
        if x.inl and x.inl.rsplit("#", 1)[0] == base and x.name == s.name and x.inl not in peers:
            peers[x.inl] = x
    if len(peers) < 2:
        return e
    return "|".join("%s:%s@%s:%s" % (m.group(1), m.group(2), anchor_of(f, x), m.group(4))
                    for x in sorted(peers.values(), key=lambda x: x.idx))


def edit_level(f, e):
    """Where in the source an edit lives: `reader` (a statement of the function itself), `inline stage` (before the
    inliner reads one helper: the function's own locals have their keys by then, so only another inline call there does it), `inline xN` (in a helper's body, so in all N expansions), `inline x1` (a helper expanded once),
    `optimiser` (value-numbering temps: code-neutral constructs, symkeys.md 8.2)."""
    parts = split_edits([e])
    if len(parts) > 1:
        return "inline x%d (the helper's body: every expansion gets it)" % len(parts)
    m = re.match(r"^(?:add|sub):(\w+)@(#?)(.+?)(?::\d+)?$", e)
    if not m:
        return "reader (first references reordered)"
    if m.group(1) == "hash":
        return "optimiser"
    if m.group(2):
        return "inline stage (between two inline expansions)"
    try:
        if find(f, m.group(3)).inl:
            return "inline x1 (a helper expanded once)"
    except SystemExit:
        pass
    return "reader"


def _sub_drop(ops, at, cls, n):
    """sub:CLS@..:n -> the op indices it drops: the last n allocations of cls before `at` not freed before `at`."""
    freed_before = {op[2] for op in ops[:at] if op[0] == "f"}
    out = set()
    for i in range(at - 1, -1, -1):
        op = ops[i]
        if op[0] == "a" and op[1] == cls and op[2] is not None and op[2].key not in freed_before:
            out.add(i)
            if len(out) == n:
                break
    return out


def sub_drops(f, edits):
    """The symbols the sub: edits of an edit set remove (what the source change has to delete)."""
    ops = stream(f)
    pos = {id(op[2]): i for i, op in enumerate(ops) if op[0] == "a" and op[2] is not None}
    out = []
    for e in split_edits(edits):
        m = re.match(r"sub:(frame|tmp|glob|other|hash)@(#?)(.+?)(?::(\d+))?$", e)
        if not m:
            continue
        cls, ev, where, n = m.group(1), m.group(2), m.group(3), int(m.group(4) or 1)
        if ev:
            at = sum(1 for x in f.events[:int(where)] if x[0] in ("alloc", "free"))
        else:
            at = pos.get(id(find(f, where)))
            if at is None:
                continue
        out += [ops[i][2] for i in sorted(_sub_drop(ops, at, cls, n))]
    return out


def used_syms(f):
    """id()s of the symbols an operand sort reads (either pass): a source change cannot remove them."""
    if getattr(f, "_used", None) is None:
        u = set()
        for e in f.events:
            if e[0] != "sort":
                continue
            for o in e[4]:
                u.update(id(x) for x in op_syms(o))
        f._used = u
    return f._used


def realizable(f, edits, keep=()):
    """False when a sub: edit would remove a named symbol the function still reads (an operand of a sort, or one
    of `keep`): no source change deletes a variable that is used (docs/c2/symkeys.md 10.3)."""
    used = used_syms(f) | {id(x) for x in keep}
    for s_ in sub_drops(f, edits):
        if s_.creator == "SymInit" or id(s_) in used and s_.name and not s_.name.startswith("$"):
            return False          # SymInit's dummy, or a symbol a sort reads
    return True


def named_drops(f, edits):
    """The named symbols an edit set removes: each must be dead in the source (an initialised, unread local)."""
    return [x for x in sub_drops(f, edits) if x.name and not x.name.startswith("$")]


PY_EDITS = ("name:",)       # edits only the Python engine reads


def move_swaps(f, e):
    """`move:V,W`: V's declaration statement moved to just before W's, as the list of `swap:`s (by symbol) it stands for.
    `swap:V,W` moves one key; a statement's reader-time temporaries (what its initialiser computes) move with it: every
    reader allocation of V's source line goes before the first one of W's.  The later allocations (inlined callees,
    value numbering, loops) keep their place: moving V's too predicts fewer orders and keys (symkeys.md 14.7).
    -> [(sym, before sym)]"""
    m = re.match(r"move:(.+),(.+)$", e)
    if not m:
        raise SystemExit("bad edit %r (move:V,W)" % e)
    v, w = find(f, m.group(1)), find(f, m.group(2))
    if v.inl or w.inl or v.phase != "reader" or w.phase != "reader":
        raise SystemExit("%s: V and W are locals of the function itself (not of an inline helper)" % e)
    if v.line <= w.line:
        raise SystemExit("%s: V's statement must come after W's in the source (an earlier one moves later when the "
                         "statements after it move up: move those)" % e)
    rows = [s for s in f.syms if s.phase == "reader" and s.creator != "SymInit"]
    at = next(s for s in rows if s is w or s.line == w.line)
    return [(s, at) for s in rows if s.line == v.line and s.idx > at.idx]


def apply_edits(f, edits):
    """-> list of ops (with ('a', cls, None) for inserted symbols) after the edits."""
    ops = stream(f)
    pos = {}         # sym -> op index
    for i, op in enumerate(ops):
        if op[0] == "a":
            pos[id(op[2])] = i
    ins = []         # (op index, [ops])
    drop = set()
    for e in split_edits(edits):
        if e.startswith("move:"):
            for sv, sw in move_swaps(f, e):
                drop.add(pos[id(sv)])
                ins.append((pos[id(sw)], [ops[pos[id(sv)]]]))
            continue
        m = re.match(r"name:(\$[^@]+)@(.+)$", e)
        if m:
            # the value of an optimiser temporary kept in a named local with two definitions: a frame key at its first
            # reference, and the temporary is not made (NamedKey, keys_after)
            sv = find(f, m.group(1))
            if sv.phase != "opt":
                raise SystemExit("%s: not an optimiser temporary" % e)
            ins.append((pos[id(find(f, m.group(2)))], [["a", "frame", sv, "named"]]))
            drop.add(pos[id(sv)])
            continue
        e = re.sub(r"^add:", "+", re.sub(r"^sub:", "-", re.sub(r"^del:", "-", e)))
        m = re.match(r"([+-])(frame|tmp|glob|other|hash)@(#?)(.+?)(?::(\d+))?$", e)
        if m:
            sign, cls, ev, where, n = m.group(1), m.group(2), m.group(3), m.group(4), int(m.group(5) or 1)
            if ev:
                ei = int(where)
                at = sum(1 for x in f.events[:ei] if x[0] in ("alloc", "free"))
            else:
                at = pos[id(find(f, where))]
            if sign == "+":
                ins.append((at, [["a", cls, None] for _ in range(n)]))
            else:
                drop |= _sub_drop(ops, at, cls, n)
            continue
        m = re.match(r"swap:(.+),(.+)$", e)
        if m:
            # V's first allocation is moved to just before W's (V first referenced earlier / later)
            sv, sw = find(f, m.group(1)), find(f, m.group(2))
            iv, iw = pos[id(sv)], pos[id(sw)]
            drop.add(iv)
            ins.append((iw, [ops[iv]]))
            continue
        m = re.match(r"-(.+)$", e)
        if m:
            s = find(f, m.group(1))
            drop.add(pos[id(s)])
            continue
        raise SystemExit("bad edit %r" % e)
    moved_ops = {id(op) for _, x in ins for op in x if op[2] is not None}
    named = {id(op[2]) for _, x in ins for op in x if len(op) > 3}
    dropped_keys = {ops[i][2].key for i in drop if id(ops[i]) not in moved_ops and id(ops[i][2]) not in named}
    out = []
    insd = {}
    for at, x in ins:
        insd.setdefault(at, []).extend(x)
    for i, op in enumerate(ops):
        out.extend(insd.get(i, []))
        if i in drop:
            continue
        if op[0] == "f" and op[2] in dropped_keys:
            continue          # (approximation: a key reused later by another sym is not dropped twice)
        out.append(op)
    out.extend(insd.get(len(ops), []))
    return out


def keys_after(f, ops):
    got = replay(ops)
    res, j = {}, 0
    for op in ops:
        if op[0] == "a":
            if op[2] is not None:
                res[id(op[2])] = NamedKey(got[j]) if len(op) > 3 else got[j]
            j += 1
    return res


def interesting(f, s):
    return visible(f, s, False)


def whatif(f, edits, show=None):
    base = {id(s): s.key for s in f.syms}
    new = keys_after(f, apply_edits(f, edits))
    rx = re.compile(show) if show else None
    moved = []
    for s in f.syms:
        if (not interesting(f, s) and not (rx and rx.search(label(s)))) or id(s) not in new:
            continue
        if new[id(s)] != base[id(s)] or (rx and rx.search(label(s))):
            moved.append((s, base[id(s)], new[id(s)]))
    return moved


def _g(sym, key):
    """The part of an operand's hash that depends on this symbol's key (OptHashNode 0x10bb6720): 32*key folded to
    16 bits for a named variable or field view, 64*key for a temporary with several definitions; None if unknown."""
    if sym is None:
        return None
    if sym.cls in ("frame", "glob") or isinstance(key, NamedKey):
        return h16(key)
    if sym.cls in ("tmp", "hash"):
        return (key << 6) & 0xffff
    return None


def _tmp_ok(sym, lo, shift=0):
    """A temporary hashes by its key only when it has no single definition (else it takes its def's weight):
    accept it when the recorded hash is (64*key << shift) plus an opcode constant."""
    if sym is None or sym.cls in ("frame", "glob"):
        return True
    return ((lo - ((_g(sym, sym.key) or 0) << shift)) & 0xffff) < 0x100 if shift == 0 else True


# memory bases whose hash is their key: named variables and field views (32*key), and the optimiser's
# value-numbering temporaries (hash pool class, HshInsertEntry: 64*key, so through the `<< 8` only key & 3 counts;
# Fallout 3 0x00806ab0: [$o key 8554] h8025, key 8557 h4025).  A reader temporary as a base may hash by its single
# definition instead and is taken as fixed.
KEYED_BASE = ("frame", "glob", "hash")


def op_weight(o, newkey):
    """The operand's sort weight with the keys in `newkey` (id(sym) -> key); the recorded weight when the
    operand's hash does not depend on keys the trace can follow (a deeper subtree, a single-def temporary)."""
    w = o["w"]
    if w is None:
        return None
    lo = w & 0xffff
    wt = wt_used(o)
    if wt is not None:
        h = wt_hash(wt, newkey)
        return (w & ~0xffff) | h if h is not None else w
    if o.get("tree") is not None and tree_hash(o["tree"], {}) == lo:
        h = tree_hash(o["tree"], newkey)
        return (w & ~0xffff) | h if h is not None else w
    if o["kind"] in (1, 2):
        s = o["sym"]
        if s is None or _g(s, s.key) is None or (s.cls not in ("frame", "glob") and lo != _g(s, s.key)):
            return w
        return (w & ~0xffff) | (lo - _g(s, s.key) + _g(s, newkey.get(id(s), s.key))) & 0xffff
    if o["kind"] in (6, 13):
        m, m2, d2 = o.get("mem"), o.get("mem2"), 0
        if m2 and m2[2] is not None and m2[2].cls in KEYED_BASE:
            b = m2[2]          # a second source [base+d]: its hash enters the subtree's shifted by 1 (OptHashNode)
            d2 = ((_g(b, newkey.get(id(b), b.key)) << 8) - (_g(b, b.key) << 8)) << 1
        if m and m[2] is not None and m[2].cls in KEYED_BASE:
            b = m[2]
            d = ((_g(b, newkey.get(id(b), b.key)) << 8) - (_g(b, b.key) << 8))
            return (w & ~0xffff) | (lo + d + d2) & 0xffff
        if o["kind"] == 6:
            return w
        s, s2 = o["dsym"], o.get("dsym2")
        if s is not None and _g(s, s.key) is not None and _tmp_ok(s, lo) and s2 is None:
            lo = lo - _g(s, s.key) + _g(s, newkey.get(id(s), s.key))
        elif s is not None and s.cls in ("frame", "glob") and _g(s, s.key) is not None:
            lo = lo - _g(s, s.key) + _g(s, newkey.get(id(s), s.key))
        if s2 is not None and s2.cls in ("frame", "glob"):
            lo = lo - (_g(s2, s2.key) << 1) + (_g(s2, newkey.get(id(s2), s2.key)) << 1)
        return (w & ~0xffff) | (lo + d2) & 0xffff
    return w


def flips(f, newkey, pass_=None, lines=None):
    """Sort decisions (two-operand commutative nodes) whose order changes with the new keys:
    [(event, 'flip' | 'tie')]."""
    out = []
    for e in f.events:
        if e[0] != "sort" or len(e[4]) < 2 or (pass_ and e[1] != pass_):
            continue
        if lines and not lines[0] <= e[3] <= lines[1]:
            continue
        if len(e[4]) > 2:
            how = nary_change(e[4], newkey)
            if how:
                out.append((e, how))
            continue
        a, b = e[4]
        if a["w"] is None or b["w"] is None:
            continue
        wa, wb = op_weight(a, newkey), op_weight(b, newkey)
        if wa == a["w"] and wb == b["w"]:
            continue
        if wa < wb:
            out.append((e, "flip"))
        elif wa == wb and a["w"] != b["w"]:
            out.append((e, "tie"))
    return out


def nary_order(ops, newkey):
    """The order MscMergeSort gives an n-operand list with the new keys: weight descending, stable. The input
    order of the list is not traced, only the sorted one; operands whose weights were equal keep their traced
    order (a stable sort leaves them as the input had them), which is what this does.  None when an operand's
    weight is unknown (a fifth operand: the probe stops at four)."""
    if any(o["w"] is None for o in ops):
        return None
    ws = [op_weight(o, newkey) for o in ops]
    return sorted(range(len(ops)), key=lambda i: -ws[i]), ws


def nary_change(ops, newkey):
    """'flip' when the predicted order of an n-ary sort differs from the traced one, 'tie' when two operands whose
    weights differed become equal (their order then depends on the untraced input order), else None."""
    r = nary_order(ops, newkey)
    if r is None:
        return None
    order, ws = r
    if order != list(range(len(ops))):
        return "flip"
    for i in range(len(ops) - 1):
        if ws[i] == ws[i + 1] and ops[i]["w"] != ops[i + 1]["w"]:
            return "tie"
    return None


def print_flips(fl, n=20, newkey=None):
    for e, how in fl[:n]:
        if len(e[4]) > 2 and newkey is not None:
            r = nary_order(e[4], newkey)
            print("    %s pass %d line %d %s (%d operands): was %s; now %s" % (
                how, e[1], e[3], e[2], len(e[4]), " / ".join(opdesc(o).split("  ")[0] for o in e[4]),
                " / ".join(opdesc(e[4][i]).split("  ")[0] for i in r[0]) if r else "?"))
            continue
        a, b = e[4][:2]
        print("    %s pass %d line %d %s: was 1st %s / 2nd %s%s" % (how, e[1], e[3], e[2], opdesc(a).split("  ")[0],
                                                               opdesc(b).split("  ")[0],
                                                               " / %d more (n-ary)" % (len(e[4]) - 2) if len(e[4]) > 2 else ""))
    if len(fl) > n:
        print("    ... %d more" % (len(fl) - n))


def print_whatif(f, a):
    newkey = keys_after(f, apply_edits(f, a.edits))
    moved = whatif(f, a.edits, a.show)
    print("#### %s  edits: %s" % (f.name, " ".join(a.edits)))
    nm = sum(1 for _, k0, k1 in moved if k0 != k1)
    print("# %d user-visible symbols change key" % nm)
    for s, k0, k1 in sorted(moved, key=lambda t: t[1]):
        print("  %-30s %5d -> %5d   hash %04x -> %04x  mod8 %d -> %d%s" % (
            label(s), k0, k1, shash(s, k0), shash(s, k1), k0 % 8, k1 % 8, "" if k0 != k1 else "  (unchanged)"))
    fl = flips(f, newkey, a.pass_ or 2)
    print("# %d operand orders flip (pass %d sorts; weights recomputed as in x87.md rule 2)" % (len(fl), a.pass_ or 2))
    print_flips(fl, 40, newkey)


def whatif_batch(f, a):
    """Many edit sets against one loaded trace: one per line of --batch FILE (or stdin, read line by line, so a
    driving process can keep this running and send sets as it goes: each answer ends with `## end`).  Blank lines
    and lines starting with # are skipped."""
    src = sys.stdin if a.batch == "-" else open(a.batch)
    k = 0
    for ln in src:
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        k += 1
        a.edits = ln.split()
        try:
            if a.compact:
                newkey = keys_after(f, apply_edits(f, a.edits))
                moved = sum(1 for _, k0, k1 in whatif(f, a.edits) if k0 != k1)
                fl = flips(f, newkey, a.pass_ or 2)
                print("set %d: %s | %d keys move, %d orders flip%s" % (k, ln, moved, len(fl), "".join(
                    " | line %d %s %s" % (e[3], e[2], how) for e, how in fl[:8]) + (" ..." if len(fl) > 8 else "")))
            else:
                print("## set %d: %s" % (k, ln))
                print_whatif(f, a)
        except SystemExit as x:
            print("set %d: %s | error: %s" % (k, ln, x))
        print("## end", flush=True) if not a.compact else sys.stdout.flush()


# ---------------------------------------------------------------- levers

def target_ok(a, k):
    if a.to:
        lo, hi = (int(x) for x in a.to.split("-"))
        return lo <= k <= hi
    if a.above is not None:
        return k > a.above
    if a.below is not None:
        return k < a.below
    if a.mod8 is not None:
        return k % 8 == a.mod8
    if a.hash_above is not None:
        return h16(k) > a.hash_above
    if a.hash_below is not None:
        return h16(k) < a.hash_below
    return True


def resolve_ref(f, v):
    """--above/--below/--hash-* may name a symbol: its current key (hash)."""
    return v


def same_statement_start(f, i):
    """Is event i (an inline expansion's start) in the same statement as an earlier top-level expansion, or inside
    another expansion's body?  Then no source statement of the caller falls between the two, and an edit there has
    no reader-level construct (a local declared in the caller lands before the whole statement, so before the first
    of them); it exists only as an edit of the helper's body, in every expansion."""
    depth, prev = 0, None
    for e in f.events[:i]:
        if e[0] == "inl+":
            if depth == 0:
                prev = e
            depth += 1
        elif e[0] == "inl-":
            depth -= 1
    return depth > 0 or (prev is not None and prev[3] == f.events[i][3])


def candidate_points(f, target, inline_too=True, opt_too=False, per_exp=False):
    """Insertion points before the target's allocation, as (edit anchor, description, op index):
    the first allocation of each named symbol of the function itself (reader order), the start of each inline
    expansion (reading the callee), and, inside expansions, the first named local of each one."""
    pts, seen, opi = [], set(), 0
    f._skipped_inl = 0
    for i, e in enumerate(f.events):
        if e[0] == "alloc" and e[1] is target:
            break
        if e[0] == "alloc":
            s = e[1]
            if s.user and s.cls in ("frame", "glob") and (s.inl is None or inline_too) and not s.name.startswith("$"):
                k = ("v", label(s), s.key if _label_count(f)[label(s)] > 1 else 0)
                if k not in seen:
                    seen.add(k)
                    pts.append(("@" + anchor_of(f, s), ("before parameter %s (parameters take keys last to first: a frame "
                                                 "symbol here is one more parameter after it)" % label(s))
                                if s.kind == 5 and s.inl is None else "before the first reference of %s" % label(s), opi))
        elif e[0] == "inl+" and inline_too and not per_exp and same_statement_start(f, i):
            f._skipped_inl += 1
        elif e[0] == "inl+" and inline_too:
            pts.append(("@#%d" % i, "at the start of inline %s" % short("%s#%d" % (e[1], e[2])), opi))
        if e[0] == "alloc" and opt_too and e[1].phase == "opt" and e[1].cls == "hash":
            # the optimiser's value-numbering temps: one point per source line and phase (walk / assign / later)
            k = ("o", e[1].line, e[1].hph)
            if k not in seen:
                seen.add(k)
                pts.append(("@" + label(e[1]), "in the optimiser, at the first value-numbering temp of line %d%s"
                            % (e[1].line, HPH_WHERE.get(e[1].hph, "")), opi))
        if e[0] in ("alloc", "free"):
            opi += 1
    return pts


CONSTRUCT = {
    "frame": "one more frame symbol: a referenced local (even a dead `int u = 0;`), a reference or pointer local, "
             "a struct field touched for the first time, or (in an inline helper) one more local / by-value parameter",
    "tmp": "one more reader temporary: one more operation or value (call result, address, conversion) in this "
           "statement or before it",
    "glob": "one more global (or string literal, static local) referenced for the first time",
    "other": "one more label / call target referenced for the first time",
    "hash": "one more optimiser value-numbering temporary at that point: one more distinct value in that statement "
            "(code-neutral, all builds, symkeys.md 8.2: one more pair of parentheses around a float subexpression "
            "that is not a bare variable or load, `((e))` +2; a `(float)` cast of a float expression; a float sum "
            "through a `double` local (+1, 13.10 +3); a `bool` flag for a float compare: +1 here, +2 assignment "
            "entries after the walk, +1 later); repeated spellings of one value add nothing",
}
SWAP_CONSTRUCT = ("declare it with an initialiser, or give it a dead store (`x = 0;`, removed by the optimiser), before "
                  "that local's first use: a local takes its key at its first reference")
UNCONSTRUCT = {
    "frame": "one frame symbol fewer: reuse an existing local instead of a new one, drop a dead initialised local or "
             "a reference local",
    "tmp": "one reader temporary fewer: one operation / value fewer (fold a computation, pass a variable instead of an "
           "expression)",
    "glob": "one global fewer referenced before here",
    "other": "one label / call target fewer before here",
    "hash": "one optimiser value-numbering temporary fewer before here: one distinct value fewer (code-neutral: drop "
            "a redundant pair of parentheses around a product in a sum, `(a * b) + c` -> `a * b + c`; spell an "
            "abs as `(float)fabs(x)` instead of an inline `float(fabs(x))` helper: -2 on 14.00/15.00, -1 on 13.10; "
            "or make it the same expression as an earlier one)",
}
# where in the optimiser a hash point sits (Sym.hph, from the hshwalk / hshasg hooks)
HPH_WHERE = {"walk": " (HshBuildTable's walk: the value is numbered at its first occurrence in tuple order)",
             "assign": " (assignment entries, numbered after the whole walk: one per assignment to a variable)",
             "later": " (made after HshBuildTable: assertions on branch arms, propagation sweeps, loops)"}


def _prefix_key(ops, at, ins_cls, n, sign, tidx):
    """Replay ops[:tidx+1] with n allocations of ins_cls inserted (sign '+') or the last n live ones removed
    (sign '-') at op index `at`; -> the key the op at tidx gets (None if the edit is impossible)."""
    if sign == "+":
        e = ops[:at] + [["a", ins_cls, None]] * n + ops[at:tidx + 1]
    else:
        freed = set(op[2] for op in ops[:at] if op[0] == "f")
        drop, k = set(), 0
        for i in range(at - 1, -1, -1):
            op = ops[i]
            if op[0] == "a" and op[1] == ins_cls and op[2] is not None and op[2].key not in freed:
                drop.add(i)
                k += 1
                if k == n:
                    break
        if k < n:
            return None
        gone = {ops[i][2].key for i in drop}
        e = [op for i, op in enumerate(ops[:tidx + 1]) if i not in drop and not (op[0] == "f" and op[2] in gone)]
    return replay(e)[-1]


def levers(f, a):
    tgt = find(f, a.var)
    k0 = tgt.key
    want = a.to or ("> %s" % a.above if a.above is not None else "< %s" % a.below if a.below is not None else
                    "mod8 %s" % a.mod8 if a.mod8 is not None else "hash > %#x" % a.hash_above
                    if a.hash_above is not None else "hash < %#x" % a.hash_below)
    print("#### %s: %s key %d (hash %04x, mod8 %d); want key %s" % (f.name, label(tgt), k0, h16(k0), k0 % 8, want))
    if target_ok(a, k0):
        print("# already there")
    ops = stream(f)
    tidx = next(i for i, op in enumerate(ops) if op[0] == "a" and op[2] is tgt)
    keep = re.compile(a.keep) if a.keep else None
    lines = tuple(int(x) for x in a.line.split("-")) if a.line else None
    if lines and len(lines) == 1:
        lines = (lines[0], lines[0])
    opt = tgt.phase == "opt" or "hash" in (a.classes or "")
    pts = candidate_points(f, tgt, not a.no_inline, opt, a.per_expansion) + [("@" + anchor_of(f, tgt), "just before %s itself" % label(tgt), tidx)]
    ns = [int(x) for x in a.n.split(",")] if a.n else list(range(1, a.max + 1))
    if f._skipped_inl:
        print("# %d inline-expansion start points left out: no statement of the caller falls between them and the "
              "previous expansion (--per-expansion keeps them)" % f._skipped_inl)
    hits = []
    fk = None
    lclasses = (a.classes or ("frame,tmp,other,glob,hash" if opt else "frame,tmp,other,glob")).split(",")
    for anchor, where, at in pts:
        for cls in lclasses:
            for sign in ("+", "-"):
                for n in ns:
                    ex = "%s:%s%s:%d" % ("add" if sign == "+" else "sub", cls, anchor, n)
                    ex = ex if a.per_expansion else expand_inline(f, ex)
                    if "|" in ex:
                        # a helper's body: the edit lands in every expansion
                        try:
                            fk = fk or FastKeys(f, {id(tgt)})
                            k1 = fk.keys([ex]).get(id(tgt), tgt.key)
                        except (SystemExit, KeyError, IndexError, ValueError, StopIteration):
                            k1 = None
                    else:
                        k1 = _prefix_key(ops, at, cls, n, sign, tidx)
                    if k1 is not None and target_ok(a, k1):
                        if sign == "-" and not realizable(f, ["sub:%s%s:%d" % (cls, anchor, n)], [tgt]):
                            break       # it removes a symbol the code reads: no source change does that
                        hits.append((anchor, where, cls, sign, n, k1))
                        break
    if a.match:
        return levers_match(f, a, pts, ops, tgt, ns)
    # the target first referenced before another named local of the function (17.00 measurement, symkeys.md 10.3)
    if tgt.user and tgt.cls == "frame" and tgt.kind == 4 and tgt.inl is None:
        for w in f.syms:
            if w.idx < tgt.idx and w.user and w.cls == "frame" and w.kind == 4 and w.inl is None and w.name and \
                    not w.name.startswith("$"):
                try:
                    k1 = keys_after(f, apply_edits(f, ["swap:%s,%s" % (label(tgt), label(w))])).get(id(tgt))
                except (SystemExit, KeyError):
                    continue
                if k1 is not None and target_ok(a, k1):
                    hits.append((anchor_of(f, w), "%s first referenced just before %s" % (label(tgt), label(w)), "frame",
                                 "swap", 1, k1))
    res = []
    done = set()
    for anchor, where, cls, sign, n, k1 in hits:
        e = ("swap:%s,%s" % (anchor_of(f, tgt), anchor) if sign == "swap" else
             "%s:%s%s:%d" % ("add" if sign == "+" else "sub", cls, anchor, n))
        if not a.per_expansion:
            e = expand_inline(f, e)
        if e in done:
            continue            # the same helper edit reached from another expansion
        done.add(e)
        newkey = keys_after(f, apply_edits(f, [e]))
        if "|" in e:
            k1 = newkey.get(id(tgt), k1)       # the helper edit at every expansion moves the target differently
            if not target_ok(a, k1):
                continue
        moved = [(s, s.key, newkey[id(s)]) for s in f.syms if s is not tgt and interesting(f, s) and id(s) in newkey
                 and newkey[id(s)] != s.key]
        fl = flips(f, newkey, a.pass_ or 2)
        fixed = [x for x in fl if (lines is None or lines[0] <= x[0][3] <= lines[1]) and
                 any(o.get("sym") is tgt or o.get("dsym") is tgt for o in x[0][4])]
        other = [x for x in fl if x not in fixed]
        bad = [s for s, _, _ in moved if keep and keep.search(label(s))]
        res.append((len(other), len(bad), len(moved), n, e, where, cls, sign, k1, moved, fixed, other))
    res.sort(key=lambda r: (r[0], r[1], r[2], r[3]))
    if not res:
        print("# no single edit of %s symbols at %d points reaches the target" % ("/".join(map(str, ns)), len(pts)))
    print("# %d points x 4 classes x add/sub, n in %s: %d edits reach it; ranked by other order flips, then keys "
          "moved" % (len(pts), ",".join(map(str, ns)), len(res)))
    for no, nb, nm, n, e, where, cls, sign, k1, moved, fixed, other in res[:a.top]:
        print("%s\n    -> %s key %d (hash %04x); %d target sorts change, %d other sorts flip, %d other keys move%s" % (
            e, label(tgt), k1, h16(k1), len(fixed), no, nm, (", %d of --keep" % nb) if keep else ""))
        print("    level: %s" % edit_level(f, e))
        print("    %s: %s" % (where, SWAP_CONSTRUCT if sign == "swap" else (CONSTRUCT if sign == "+" else UNCONSTRUCT)[cls])
              + (" (x%d)" % n if n > 1 else ""))
        if sign == "-" and named_drops(f, [e]):
            print("    removes: %s (each must be an unread local in the source)" % ", ".join(
                label(x) for x in named_drops(f, [e])))
        if other:
            print_flips(other, 4)
    return res


# ---------------------------------------------------------------- levers --site: several operand orders at once

def opname(o):
    """The operand's text as `sites` prints it (without the weight)."""
    return opdesc(o).split("  ")[0].strip()


PLACE = ("1st", "2nd", "3rd", "4th", "5th")     # an operand by its present place in the sorted list


def parse_site(t):
    """'LINE:A>B' (LINE an offset as `sites` prints it, LO-HI, or *; A and B substrings of two operands' text):
    in every pass-2 sort on those lines with an operand matching A and another matching B, A must come first."""
    m = re.match(r"^([^:]+):(.+?)>(.+)$", t)
    if not m:
        raise SystemExit("bad --site %r (LINE:A>B, e.g. '12:_vs>_p0' or '*:g_scene>t64')" % t)
    ln, A, B = m.group(1), m.group(2).strip(), m.group(3).strip()
    m = re.match(r"^K(\d+)$", ln)
    if m:
        if A not in PLACE or B not in PLACE or A == B:
            raise SystemExit("bad --site %r (K234:2nd>1st: a sort by its K, two operands by their present place)" % t)
        return dict(text=t, lo=0, hi=1 << 30, A=A, B=B, k=int(m.group(1)))
    lo, hi = (0, 1 << 30) if ln == "*" else (int(ln.split("-")[0]), int(ln.split("-")[-1]))
    return dict(text=t, lo=lo, hi=hi, A=A, B=B)


def op_match(nm, text):
    """Does operand text `nm` (as `sites` prints it) match the --site operand `text`?  A substring, or a key selector:
    `#169` (any operand with a symbol of key 169) / `_dir+0@169` (that name and key); an unnamed subtree as `?h00c8`
    is its printed label, a plain substring."""
    m = re.fullmatch(r"(.*?)@(\d+)", text) or re.fullmatch(r"()#(\d+)", text)
    if m:
        return m.group(1) in nm and re.search(r"\bkey %s\b" % m.group(2), nm) is not None
    return text in nm


def site_events(f, site, pass_):
    out = []
    if site.get("k") is not None:       # K234:2nd>1st
        ks = [e for e in f.events if is_sort(e)]
        ia, ib = PLACE.index(site["A"]), PLACE.index(site["B"])
        if site["k"] < len(ks) and max(ia, ib) < len(ks[site["k"]][4]):
            out.append((ks[site["k"]], ia, ib))
        return out
    for e in f.events:
        if e[0] != "sort" or e[1] != pass_ or not site["lo"] <= e[3] <= site["hi"] or len(e[4]) < 2:
            continue
        nm = [opname(o) for o in e[4]]
        # an exact operand name wins over a substring match: with substrings only, `A>B` and `B>A` could pick the
        # same two operands (each name inside both) and print the same verdict for both directions (M&B feedback)
        ia = [i for i, x in enumerate(nm) if x == site["A"]] or [i for i, x in enumerate(nm) if op_match(x, site["A"])]
        ib = [i for i, x in enumerate(nm) if x == site["B"] and i not in ia[:1]] or \
            [i for i, x in enumerate(nm) if op_match(x, site["B"]) and i not in ia[:1]]
        if ia and ib:
            amb = len({i for i, x in enumerate(nm) if op_match(x, site["A"])} & {i for i, x in enumerate(nm) if op_match(x, site["B"])}) > 0 \
                and nm[ia[0]] != site["A"] and nm[ib[0]] != site["B"]
            if amb:
                sys.stderr.write("symkeys: --site %s is ambiguous at line %s: %r and %r both match %s; name the operands "
                                 "exactly\n" % (site["text"], e[3], site["A"], site["B"], ", ".join(nm)))
            out.append((e, ia[0], ib[0]))
    return out


def site_state(e, ia, ib, newkey):
    """'ok' when operand ia comes before ib with the new keys, 'tie' when two operands end with equal weights (their
    order then follows the untraced input order), else 'no'."""
    ops = e[4]
    if len(ops) > 2:
        r = nary_order(ops, newkey)
        if r is None:
            return "no"
        order, ws = r
        if ws[ia] == ws[ib] and ops[ia]["w"] != ops[ib]["w"]:
            return "tie"
        return "ok" if order.index(ia) < order.index(ib) else "no"
    wa, wb = op_weight(ops[ia], newkey), op_weight(ops[ib], newkey)
    if wa is None or wb is None:
        return "no"
    if wa == wb:
        return "ok" if ia < ib and ops[ia]["w"] == ops[ib]["w"] else "tie"
    return "ok" if wa > wb else "no"


_SW = None


def _site_one(e):
    """levers --site worker: (sites satisfied, states, []) for one edit."""
    return _SW([e])


def wstr(w):
    return "SU%d n%d h%04x" % wparts(w) if w is not None else "?"


def wparts(w):
    return (w >> 24, (w >> 16) & 0xff, w & 0xffff)


def key_dependent(o):
    """Does the operand's weight move with a symbol key, as the model follows it (op_weight: a named leaf, a field
    view, a memory base, a temporary that hashes by its own key, a subtree's first sources)?  Not a constant, an
    unnamed subtree (`?h00c8`: its leaves are not logged), or a temporary that hashes by its definition."""
    if o["w"] is None:
        return True
    syms = op_syms(o)
    for d in (1, 5, 33, 64, 2049):
        if op_weight(o, {id(x): x.key + d for x in syms}) != o["w"]:
            return True
    return False


def decide(ops, ia, ib):
    """Which component of the weight (SU << 24 | count << 16 | hash) puts operand ia relative to ib:
    -> (component, satisfied, reachable): `SU` / `count` / `hash` / `equal`; satisfied = ia sorts before ib now;
    reachable = a symbol-key edit can still give A before B (the hash decides and some operand's hash moves with a key)."""
    A, B = ops[ia], ops[ib]
    if A["w"] is None or B["w"] is None:
        return "?", ia < ib, True
    sa, na, ha = wparts(A["w"])
    sb, nb, hb = wparts(B["w"])
    comp = "SU" if sa != sb else "count" if na != nb else "hash" if ha != hb else "equal"
    sat = ia < ib
    if comp in ("SU", "count"):
        return comp, sat, False
    return comp, sat, key_dependent(A) or key_dependent(B)


def need_lines(A, B, comp):
    """What would have to change for A to sort before B when SU / count (not the hash) decides."""
    sa, na, ha = wparts(A["w"])
    sb, nb, hb = wparts(B["w"])
    need = []
    if comp == "SU":
        need.append("raise A to SU%d (count / hash then decide: B is n%d h%04x)" % (sb, nb, hb))
        need.append("raise A to SU%d (wins outright)" % (sb + 1))
        need.append("lower B to SU%d" % sa + " (then count: A n%d vs B n%d at the same SU)" % (na, nb))
    else:
        need.append("raise A's count to %d or more (or the same count and a larger hash)" % nb)
        need.append("lower B's count below %d" % na)
    return need


def sort_change(ops, newkey):
    """flips()' answer for one sort: 'flip', 'tie' or None."""
    if len(ops) > 2:
        return nary_change(ops, newkey)
    a, b = ops
    if a["w"] is None or b["w"] is None:
        return None
    wa, wb = op_weight(a, newkey), op_weight(b, newkey)
    if wa == a["w"] and wb == b["w"]:
        return None
    return "flip" if wa < wb else "tie" if wa == wb and a["w"] != b["w"] else None


def spelling(f, e):
    """The source change a frame edit of the function itself stands for, or None: the declaration order for swap: /
    move:, a named local more or fewer for add: / sub:frame. In a helper's body: how many locals it has and needs."""
    parts = [re.match(r"^add:frame@([^#].*):(\d+)$", x) for x in e.split("|")]
    if all(parts):
        at = [find(f, m.group(1)) for m in parts]
        inl = {re.sub(r"#\d+$", "", s.inl or "") for s in at}
        if len(inl) == 1 and "" not in inl and len({m.group(2) for m in parts}) == 1:
            n, own = int(parts[0].group(2)), [s for s in f.syms if s.inl == at[0].inl and s.cls == "frame" and s.phase != "opt"
                                              and s.kind != 5 and s.name and "+" not in s.name and not s.name.startswith("$")]
            return "`%s` with %d initialised local%s more: it has %d now, %d in total (parameters do not count)" % (
                short(inl.pop() + "#1")[:-2], n, "" if n == 1 else "s", len(own), len(own) + n)
    m = re.match(r"^(add|sub):hash@([^#].*):(\d+)$", e)
    if m and "|" not in e:
        n, s = int(m.group(3)), find(f, m.group(2))
        return "%d optimiser temporar%s %s before `%s` (line %d): a value the statements there compute, named, repeated or no longer " \
            "distinct (docs/c2/symkeys.md 8.2)" % (n, "y" if n == 1 else "ies", "more" if m.group(1) == "add" else "fewer", label(s), s.line)
    if "|" in e:
        return None
    m = re.match(r"^(swap|move):(.+),(.+)$", e)
    if m:
        v, w = find(f, m.group(2)), find(f, m.group(3))
        return "%s `%s` (line %d) above `%s` (line %d)" % (
            "move the declaration of" if m.group(1) == "move" else "declare and initialise", label(v), v.line, label(w), w.line)
    m = re.match(r"^(add|sub):frame@(#?)(.+):(\d+)$", e)
    if not m:
        return None
    n = int(m.group(4))
    if m.group(2):          # an inline call of the function's own statements
        ev = f.events[int(m.group(3))]
        if ev[0] != "inl+":
            return None
        where = "`%s` (line %d)" % (short("%s#%d" % (ev[1], ev[2])), ev[3])
        if m.group(1) == "add":
            return "an inline helper with %d local%s of its own called just before %s (a local of the function takes its key " \
                "before every inline expansion)" % (n, "" if n == 1 else "s", where)
        return "%d frame symbol%s fewer from the inline calls before %s" % (n, "" if n == 1 else "s", where)
    s = find(f, m.group(3))
    if s.inl or s.kind == 5:
        return None
    where = "the first use of `%s` (line %d)" % (label(s), s.line)
    return "%d named local%s %s before %s%s" % (
        n, "" if n == 1 else "s", "more" if m.group(1) == "add" else "fewer", where,
        ": a value there kept in a local, or `int d = 0;`" if m.group(1) == "add" else "")


def ease(f, e):
    """How far a frame edit is from an ordinary source change (among edits of one effect the easiest is shown): the lines
    a declaration moves, then the locals added or removed; 1000 for an edit without a spelling."""
    t = spelling(f, e)
    if t is None or ":hash@" in e or t.endswith("(parameters do not count)"):       # (inside a helper: every expansion changes)
        return 1000
    m = re.match(r"^(?:swap|move):(.+),(.+)$", e)
    if m:
        return abs(find(f, m.group(1)).line - find(f, m.group(2)).line)
    return int(e.rsplit(":", 1)[1]) + (100 if "@#" in e else 10)


ASM_CLASSES = "frame,tmp,glob,move"         # what `levers --asm-vs` searches first (opsites.prepare)


def levers_sites(f, a):
    """Edit sets that satisfy several wanted operand orders at once (--site LINE:A>B, repeatable, or --sites-file):
    every single add/sub edit before the last symbol the sites depend on, then pairs (--depth 2) and triples
    (--depth 3) of the --pool best ones, ranked by sites satisfied, then kept orders broken, then other pass-2 orders
    flipped, then size.  Kept: the sorts of --keep-sorts K,K.. (their present order), with --keep-rest every sort but
    those the sites name."""
    import time
    t0 = time.time()
    pass_ = a.pass_ or 2
    specs = list(a.site or [])
    if a.sites_file:
        specs += [l.strip() for l in open(a.sites_file) if l.strip() and not l.startswith("#")]
    sites = [parse_site(t) for t in specs]
    evs = []
    for st in sites:
        hits = site_events(f, st, pass_)
        if not hits:
            raise SystemExit("--site %s: no pass-%d sort with operands matching %r and %r (see `sites`)" % (st["text"], pass_, st["A"], st["B"]))
        evs.extend((st, e, ia, ib) for e, ia, ib in hits)
    base = {id(s): s.key for s in f.syms}
    print("#### %s: %d site constraints, %d sorts" % (f.name, len(sites), len(evs)))
    print(line_note(f))
    for st, e, ia, ib in evs:
        print("  %-28s line %d %s: %s before %s now: %s" % (st["text"], e[3], e[2], opname(e[4][ia]), opname(e[4][ib]),
                                                          site_state(e, ia, ib, base)))
    named_ev = {id(e) for _, e, _, _ in evs}
    ordk = sort_ordinals(f)
    want_k = {int(x) for x in a.keep_sorts.split(",")} if a.keep_sorts else set()
    free_k = {int(x) for x in a.free_sorts.split(",")} if a.free_sorts else set()
    kept = [(ordk[i], e) for i, e in enumerate(f.events) if i in ordk and e[1] == pass_ and len(e[4]) > 1 and
            (a.keep_rest or ordk[i] in want_k) and ordk[i] not in free_k and id(e) not in named_ev]
    if kept:
        nk_ = len(kept)
        kept = [(k, e) for k, e in kept if any(key_dependent(o) for o in e[4])]
        print("# %d other sorts keep their present order%s; %d of them follow a symbol key: K %s" % (
            nk_, " (--keep-rest)" if a.keep_rest else "", len(kept), " ".join(str(k) for k, _ in kept) or "-"))
    blocked = []
    for st, e, ia, ib in evs:
        comp, sat, reach = decide(e[4], ia, ib)
        if not sat and not reach:
            blocked.append((st, e, ia, ib, comp))
    if blocked:
        print("# %d of %d wanted orders cannot be given by symbol keys (the weight is SU << 24 | count << 16 | hash; "
              "keys move only the hash):" % (len(blocked), len(evs)))
        for st, e, ia, ib, comp in blocked:
            A, B = e[4][ia], e[4][ib]
            if comp in ("SU", "count"):
                gap = (wparts(B["w"])[0] - wparts(A["w"])[0], "SU") if comp == "SU" else \
                    (wparts(B["w"])[1] - wparts(A["w"])[1], "node(s)")
                print("#   %s line %d %s: %s (%s) vs %s (%s): shape mismatch, decided by %s, A is %d %s behind" % (
                    st["text"], e[3], e[2], opname(A), wstr(A["w"]), opname(B), wstr(B["w"]), comp, gap[0], gap[1]))
                for x in need_lines(A, B, comp):
                    print("#       to change it: %s" % x)
            else:
                print("#   %s line %d %s: %s (%s) vs %s (%s): decided by the %s, which no symbol key moves "
                      "(neither operand's hash follows a key: an unnamed subtree, a constant, or a temporary that hashes "
                      "by its definition)" % (
                          st["text"], e[3], e[2], opname(A), wstr(A["w"]), opname(B), wstr(B["w"]), comp))
        print("#   source rewrites that change the deciding property: tools/sulever.py <SRC | --from EXPORT.json> "
              "--func <F> --site '%s' [--spell '<operand text>']" % blocked[0][0]["text"])
        evs = [x for x in evs if not any(x[1] is b[1] and x[2] == b[2] and x[3] == b[3] for b in blocked)]
        if not evs:
            print("# nothing left for keys to do: no key search")
            return []
        print("# searching keys for the remaining %d sorts" % len(evs))
    deps = set()
    for _, e, ia, ib in evs:
        for o in (e[4][ia], e[4][ib]):
            deps.update(id(x) for x in op_syms(o))
    last = max((s for s in f.syms if id(s) in deps), key=lambda s: s.idx, default=None)
    if last is None:
        raise SystemExit("the sites' operands have no symbol whose key an edit can move")
    classes = (a.classes or "frame,tmp,glob").split(",")
    moves = "move" in classes
    classes = [c for c in classes if c != "move"]
    pts = candidate_points(f, last, not a.no_inline, "hash" in classes, a.per_expansion) + [("@" + anchor_of(f, last), "just before %s itself" % label(last), None)]
    ns = [int(x) for x in a.n.split(",")] if a.n else list(range(1, a.max + 1))
    if f._skipped_inl:
        print("# %d inline-expansion start points left out: no statement of the caller falls between them and the "
              "previous expansion (--per-expansion keeps them)" % f._skipped_inl)
    site_ids = {id(e) for _, e, _, _ in evs} | {id(e) for _, e in kept} | \
        {id(e) for i, e in enumerate(f.events) if i in ordk and ordk[i] in free_k}

    fk = FastKeys(f, deps | {id(x) for _, e in kept for o in e[4] for x in op_syms(o)})
    print("# replay snapshots: %d (ops up to the last dependency: %d) in %.1f s" % (len(fk.snaps), fk.stop, time.time() - t0))

    def score(edits, full=False):
        """(sites satisfied, states, kept orders broken [(K, how)], other flips); the other flips (a whole replay)
        only when full."""
        try:
            newkey = keys_after(f, apply_edits(f, edits)) if full else fk.keys(edits)
        except (SystemExit, KeyError, StopIteration, IndexError, ValueError):
            return None
        st = [site_state(e, ia, ib, newkey) for _, e, ia, ib in evs]
        brk = [(k, how) for k, how in ((k, sort_change(e[4], newkey)) for k, e in kept) if how]
        other = [x for x in flips(f, newkey, pass_) if id(x[0]) not in site_ids] if full else []
        return (sum(1 for x in st if x == "ok"), st, brk, other)

    singles = []
    cand = []
    for cls in classes:
        kp, _ = prune_points(f, pts, cls)
        cand += [("%s:%s%s:%d" % (sign, cls, anchor, n), n) for anchor, where, _ in kp for sign in ("add", "sub") for n in ns]
    if not a.per_expansion:
        # an edit inside an inline helper's body is made in every expansion of it (one piece of source)
        seen_c, c2 = set(), []
        for e_, n_ in cand:
            e_ = expand_inline(f, e_)
            if e_ not in seen_c:
                seen_c.add(e_)
                c2.append((e_, n_))
        cand = c2
    # a sub that removes a symbol the code still reads is no source change (the sites' own operands included)
    keep = [s_ for s_ in f.syms if id(s_) in deps]
    nc = len(cand)
    cand = [c for c in cand if not c[0].startswith("sub:") or realizable(f, [c[0]], keep)]
    # first references in another order: a named local of the function moved before an earlier one (declare / first use
    # it earlier), one of the two a local the sites depend on
    locs = [s_ for s_ in f.syms if s_.user and s_.cls == "frame" and s_.kind == 4 and s_.inl is None and s_.name
            and not s_.name.startswith("$")]
    for v in locs:
        for w in locs:
            if w.idx < v.idx and (id(v) in deps or id(w) in deps):
                cand.append(("swap:%s,%s" % (anchor_of(f, v), anchor_of(f, w)), 1))
    if moves:
        # the same with the declaration's initialiser: the temporaries it makes move along (only where it makes some)
        for v in locs:
            for w in locs:
                if (id(v) in deps or id(w) in deps) and w.line < v.line and v.phase == "reader" == w.phase:
                    e = "move:%s,%s" % (anchor_of(f, v), anchor_of(f, w))
                    if len(move_swaps(f, e)) > 1:
                        cand.append((e, 1))
    if nc != len(cand):
        print("# %d sub edits dropped (they remove a symbol the code reads), %d swaps added" % (
            nc - sum(1 for c in cand if not c[0].startswith(("swap:", "move:"))), sum(1 for c in cand if c[0].startswith("swap:"))))
    global _SW
    _SW = score
    njobs = a.jobs or min(8, os.cpu_count() or 1) if _CAN_FORK else 1
    print("# %d single edits to try, %d worker processes" % (len(cand), njobs), flush=True)
    if njobs > 1 and len(cand) > 50 and _CAN_FORK:
        import multiprocessing
        with multiprocessing.get_context("fork").Pool(njobs) as pool:
            got = pool.map(_site_one, [c[0] for c in cand], chunksize=max(1, len(cand) // (njobs * 8)))
    else:
        got = [_site_one(c[0]) for c in cand]
    for (e, n), r in zip(cand, got):
        if r is not None:
            singles.append((r[0], -len(r[2]), -n, [e], r))
    singles.sort(key=lambda x: (x[0], x[1], x[2]), reverse=True)
    res = list(singles)
    pool = singles[:a.pool]
    print("# %d single edits (%d points, pruned per class to those that differ, x %s x add/sub x n in %s) in %.1f s" % (len(singles), len(pts), "/".join(classes),
                                                                           ",".join(map(str, ns)), time.time() - t0))
    if a.depth >= 2 and pool:
        combos = []
        for i in range(len(pool)):
            for j in range(i + 1, len(pool)):
                ea, eb = pool[i][3][0], pool[j][3][0]
                if not ea.startswith(("swap:", "move:")) and ea.rsplit(":", 1)[0] == eb.rsplit(":", 1)[0]:
                    continue                    # the same edit with another n: covered by the n list (two swaps
                    #                             are two edits: `swap:b,a swap:y,x`)
                if (ea.startswith("sub:") or eb.startswith("sub:")) and not realizable(f, [ea, eb], keep):
                    continue
                combos.append([ea, eb])
        if a.depth >= 3:
            top3 = pool[:max(6, a.pool // 3)]
            for i in range(len(top3)):
                for j in range(i + 1, len(top3)):
                    for k in range(j + 1, len(top3)):
                        c3 = [top3[i][3][0], top3[j][3][0], top3[k][3][0]]
                        if any(x.startswith("sub:") for x in c3) and not realizable(f, c3, keep):
                            continue
                        combos.append(c3)
        for c in combos:
            r = score(c)
            if r is not None:
                res.append((r[0], -len(r[2]), -sum(1 if x.startswith(("swap:", "move:")) else int(x.rsplit(":", 1)[1]) for x in c), c, r))
        print("# %d combinations of the %d best singles in %.1f s" % (len(combos), len(pool), time.time() - t0))
    # other operand orders: a whole replay, for the best candidates only
    res.sort(key=lambda x: (x[0], x[1], -len(x[3]), x[2]), reverse=True)
    best, seen0 = [], set()
    now = sum(1 for _, e, ia, ib in evs if site_state(e, ia, ib, base) == "ok")
    same = {}                           # kept orders: the edit sets of one effect (sites satisfied, orders broken)
    uniq = []
    for r in res:
        key = tuple(sorted(r[3]))
        if key in seen0:
            continue
        seen0.add(key)
        if kept:
            sig = (tuple(r[4][1]), tuple(k for k, _ in r[4][2]))
            same.setdefault(sig, []).append(r)
        else:
            uniq.append((r, None))
    cost = {}
    for sig, rs in same.items():        # the easiest one stands for them
        for e in {e for r in rs for e in r[3]}:
            if e not in cost:
                cost[e] = ease(f, e)
        rs.sort(key=lambda r: sum(cost[e] for e in r[3]))
        uniq.append((rs[0], sig))

    def whole(r, sig):
        rr = score(r[3], full=True)
        return None if rr is None else (rr[0], -len(rr[2]), -len(named_drops(f, r[3])), -len(rr[3]), r[2], r[3], rr, sig)
    for r, sig in uniq:
        x = whole(r, sig)
        if x is not None:
            best.append(x)
        if len(best) >= max(3 * a.top, 30):
            break
    full = sum(1 for r in res if r[0] == len(evs) and r[1] == 0)
    part = sum(1 for r in res if r[0] == len(evs) and r[1] < 0)
    best.sort(key=lambda x: (x[0], x[1], x[2], x[3], -len(x[5]), x[4]), reverse=True)
    print("# %d edit sets satisfy all %d sorts%s; best (sites satisfied, then %sfewest named symbols removed, fewest other "
          "flips, fewest edits):" % (full, len(evs), " and break none of the kept orders (%d more satisfy them and break some)"
                                     % part if kept else "", "fewest kept orders broken, " if kept else ""))

    ev_of = dict(kept)

    def show(x):
        _s, _nb, _nd, _nfl, _nn, edits, (sat, st, brk, other), sig = x
        print("%d/%d sites  %s%3d other flips  %s" % (sat, len(evs), "%d kept BROKEN  " % len(brk) if brk else "", len(other),
                                                      " ".join(edits)))
        lv = sorted({edit_level(f, e) for e in edits})
        if lv != ["reader"]:
            print("    level: %s" % "; ".join(lv))
        sp = [t for t in (spelling(f, e) for e in edits) if t]
        if sp:
            print("    source: %s" % "; ".join(sp))
        gone = [label(e) for e in named_drops(f, edits)]
        if gone:
            print("    removes: %s (each must be an unread local in the source)" % ", ".join(gone))
        if sig is not None and len(same[sig]) > 1:
            more = [" ".join(e.split("|")[0] + ("|..(x%d)" % (e.count("|") + 1) if "|" in e else "") for e in r[3])
                    for r in same[sig][1:4]]
            print("    the same effect: %s%s" % (" or ".join(more), " (+%d more)" % (len(same[sig]) - 4)
                                                 if len(same[sig]) > 4 else ""))
        if sat < len(evs):
            print("    unsatisfied: %s" % ", ".join("%s (%s)" % (e[0]["text"], s_) for e, s_ in zip(evs, st) if s_ != "ok"))
        if brk:
            print("    BREAKS (kept orders):")
            print_flips([(ev_of[k], how) for k, how in brk], 8, keys_after(f, apply_edits(f, edits)))
        if other:
            print_flips(other, 3)
    for x in best[:a.top]:
        show(x)
    if kept and best and all(x[1] for x in best[:a.top]):
        clean = [(r, sig) for r, sig in uniq if r[1] == 0 and r[0] > now][:3]
        print("# %s" % ("the best that break no kept order (%d of the %d sites hold without an edit):" % (now, len(evs)) if clean
                        else "no edit set tried satisfies one more site (%d of the %d hold without an edit) without breaking a kept "
                        "order" % (now, len(evs))))
        for r, sig in clean:
            x = whole(r, sig)
            if x is not None:
                show(x)
    if a.note:
        print("# %s" % a.note)
    if not full and a.classes in (None, ASM_CLASSES):              # (temporaries of the optimiser: many more points, so only when needed)
        print("#\n# no edit of frame, tmp and glob keys gives them all: once more with hash, the optimiser's temporaries")
        own, a.classes = a.classes, (a.classes or "frame,tmp,glob") + ",hash"
        try:
            return levers_sites(f, a)
        finally:
            a.classes = own
    return [x[:7] for x in best]


def shape_mismatch(e, names, want):
    """A wanted order (operand names, first to last) that the sort's (SU, count) contradicts, as (A, B, op A, op B)
    with A wanted before B but of a smaller SU << 8 | count: no key edit reaches it (keys move only the hash; after
    DovaSinS's c2scope-predictor). None when the order is reachable as far as the shape goes."""
    if len(set(names)) != len(names) or any(n not in names for n in want):
        return None
    ops = {n: o for n, o in zip(names, e[4])}
    for i, x in enumerate(want):
        for y in want[i + 1:]:
            A, B = ops[x], ops[y]
            if A["w"] is not None and B["w"] is not None and A["w"] >> 16 < B["w"] >> 16:
                return x, y, A, B
    return None


def mismatches(sa, sb):
    return [k for k in sa if k in sb and set(sigord(sa[k])) == set(sigord(sb[k])) and sigord(sa[k]) != sigord(sb[k])]


def levers_match(f, a, pts, ops, tgt, ns):
    """Rank single edits by how many pass-2 operand orders still differ from a reference trace (--match: a draft
    that already matches the original's code, or the original's order written down)."""
    ref = [g for g in from_json(json.load(open(a.match))) if g.name == f.name]
    if not ref:
        raise SystemExit("--match: %s not in %s" % (f.name, a.match))
    sb = sort_sig(ref[0], nocallee=True)
    base = mismatches(sort_sig(f, nocallee=True), sb)
    print("# --match %s: %d operand orders differ now:" % (a.match, len(base)))
    evs = {}
    sa0 = sort_sig(f, nocallee=True, evs=evs)
    for k in base[:12]:
        print("    line %d %s #%d: now 1st %s, wanted 1st %s" % (sa0[k][2], k[0], k[-1], sa0[k][0], sb[k][0]))
    shape = [(k, sm) for k in base for sm in [shape_mismatch(evs[k][0], evs[k][1], list(sigord(sb[k])))] if sm]
    if shape:
        print("# %d of them are shape mismatches: (SU, count) put the operands the other way round, so no key edit "
              "reaches them (they stay in the counts below):" % len(shape))
        for k, (x, y, A, B) in shape[:12]:
            print("    line %d %s #%d: wanted %s (%s) before %s (%s)" % (sa0[k][2], k[0], k[-1], x, wstr(A["w"]), y,
                                                                      wstr(B["w"])))
        if len(shape) == len(base):
            print("# nothing left for keys to do: no key search")
            return []
    import time
    t0 = time.time()
    mclasses = (a.classes or "frame,tmp,hash").split(",")
    jobs = []
    for cls in mclasses:
        if cls == "hash":
            continue
        kp, _ = prune_points(f, pts, cls)
        for anchor, where, at in kp:
            for sign in ("add", "sub"):
                for n in ns:
                    jobs.append(("%s:%s%s:%d" % (sign, cls, anchor, n), n, where, cls, sign))
    if "hash" in mclasses:
        # value-numbering temps are made by the optimiser, after the target: their points span the whole function
        # (a hash key moves only the sorts that depend on it, e.g. Fallout 3's [$o] * $T crosses)
        hp = prune_points(f, [p for p in candidate_points(f, None, False, True) if "value-numbering" in p[1]], "hash")[0]
        for anchor, where, at in hp:
            for sign in ("add", "sub"):
                for n in ns:
                    jobs.append(("%s:hash%s:%d" % (sign, anchor, n), n, where, "hash", sign))
    global _MW
    _MW = (f, FastKeys(f, sort_syms(f)), sb)
    njobs = a.jobs or min(8, os.cpu_count() or 1) if _CAN_FORK else 1
    print("# %d edits to try, %d worker processes" % (len(jobs), njobs), flush=True)
    if njobs > 1 and len(jobs) > 50 and _CAN_FORK:
        import multiprocessing
        with multiprocessing.get_context("fork").Pool(njobs) as pool:
            got = pool.map(_match_one, [j[0] for j in jobs], chunksize=max(1, len(jobs) // (njobs * 8)))
    else:
        got = [_match_one(j[0]) for j in jobs]
    res = [(len(mm), n, e, where, cls, sign, mm) for (e, n, where, cls, sign), mm in zip(jobs, got) if mm is not None]
    print("# %.1f s" % (time.time() - t0))
    res.sort(key=lambda r: (r[0], r[1]))
    print("# %d edits tried (%d points x %s x add/sub x %d n); best:" % (len(res), len(pts), "/".join(mclasses), len(ns)))
    for nmm, n, e, where, cls, sign, mm in res[:a.top]:
        print("%-60s %d orders differ" % (e, nmm))
        print("    %s: %s" % (where, (CONSTRUCT if sign == "add" else UNCONSTRUCT)[cls]) + (" (x%d)" % n if n > 1 else ""))
    return res


_MW = None


def _match_one(e):
    """levers --match worker: the operand orders that still differ from the reference after edit e (None if the
    edit cannot be made)."""
    f, fk, sb = _MW
    try:
        newkey = fk.keys([e])
    except (SystemExit, KeyError, StopIteration, ValueError):
        return None
    return mismatches(sort_sig(f, newkey, nocallee=True), sb)


# ---------------------------------------------------------------- accuracy: prediction vs a traced variant

def stable_names(f, nocallee=False):
    """id(sym) -> a name that survives a source edit: $T<fekey> temporaries become $T, plus an ordinal per name;
    nocallee: also drop which helper an inlined symbol came from (to compare drafts that use other helpers)."""
    cache = f.__dict__.setdefault("_stable", {})
    if nocallee in cache:
        return cache[nocallee]
    out, cnt = {}, {}
    cache[nocallee] = out
    for s in f.syms:
        if not visible(f, s, False):
            continue
        n = re.sub(r"\$T\d+", "$T", label(s))
        n = re.sub(r"^\$o\d+", "$o", n)      # optimiser symbols: the k-th one an operand sort depends on
        n = re.sub(r"#\d+$", "", n)
        if nocallee:
            n = re.sub(r"@.*$", "@", n)
        cnt[n] = cnt.get(n, 0) + 1
        out[id(s)] = "%s~%d" % (n, cnt[n])
    return out


def sort_sig(f, newkey=None, pass_=2, nocallee=False, evs=None):
    """{(opcode, operand names, ordinal): (first operand, second operand, line)} (stable names) for the pass's
    two-operand sorts; with newkey the order is the predicted one.  Sorts are matched by opcode and operand set
    (k-th sort of that set), not by visit order: a flip upstream changes the order later sorts are visited in.
    evs: a dict that gets {key: (sort event, the name of each of its operands)}."""
    names = stable_names(f, nocallee)
    out, cnt = {}, {}

    def nm(o):
        if o.get("tree") is not None:          # a temp standing for OPARG x / an intrinsic: what it computes
            return tree_text(o["tree"], lambda x: names.get(id(x), "?"))
        wt = wt_used(o)
        if wt is not None and wt["t"] == "op":  # a subtree: by what it computes, whatever order its inner sorts gave
            return wt_name(wt, names)
        s = o.get("sym") or o.get("dsym") or (o.get("mem") or (0, 0, None))[2]
        n = names.get(id(s), "?") if s is not None else "%s/%s" % (o["kind"], (o["w"] or 0) >> 16)
        if o["kind"] == 13 and (s is None or n == "?"):
            # first source unnamed (an address temporary): name the subtree by its second source
            s2 = o.get("dsym2") or (o.get("mem2") or (0, 0, None))[2]
            if s2 is not None and id(s2) in names:
                n = "(.. %s)" % names[id(s2)]
        return n
    for e in f.events:
        if e[0] != "sort" or e[1] != pass_ or len(e[4]) < 2:
            continue
        if len(e[4]) > 2:                              # n-ary: the whole order (sigord) decides
            ops = e[4]
            if newkey is not None:
                r = nary_order(ops, newkey)
                if r is not None:
                    ops = [ops[i] for i in r[0]]
            names_ = tuple(nm(o) for o in ops)
            k = (e[2], tuple(sorted(names_)))
            cnt[k] = cnt.get(k, 0) + 1
            if evs is not None:
                evs[k + (cnt[k],)] = (e, [nm(o) for o in e[4]])
            out[k + (cnt[k],)] = (names_[0], names_[1], e[3], names_)
            continue
        a, b = e[4]
        k = (e[2], tuple(sorted((nm(a), nm(b)))))     # line offsets move when the edit adds lines
        cnt[k] = cnt.get(k, 0) + 1
        if evs is not None:
            evs[k + (cnt[k],)] = (e, [nm(a), nm(b)])
        if newkey is not None:
            wa, wb = op_weight(a, newkey), op_weight(b, newkey)
            if wa < wb:
                a, b = b, a
        out[k + (cnt[k],)] = (nm(a), nm(b), e[3])
    return out


def sigord(v):
    """The order a sort_sig value stands for: all operands of an n-ary sort, else the first two."""
    return v[3] if len(v) > 3 else v[:2]


def compare(fa, edits, fb):
    """Predict fb (a traced variant) from fa + edits; report key and sort-order agreement."""
    newkey = keys_after(fa, apply_edits(fa, edits)) if edits else {id(s): s.key for s in fa.syms}
    na, nb = stable_names(fa), stable_names(fb)
    kb = {nb[id(s)]: s.key for s in fb.syms if id(s) in nb}
    both = [(na[id(s)], newkey.get(id(s), s.key), kb[na[id(s)]], s.key) for s in fa.syms if id(s) in na and na[id(s)] in kb]
    ok = sum(1 for _, p, t, _ in both if p == t)
    moved = [(n, p, t, o) for n, p, t, o in both if t != o]
    okm = sum(1 for _, p, t, _ in moved if p == t)
    print("keys: %d symbols in both; predicted = traced for %d (%.1f%%); of the %d whose key really moved, %d predicted "
          "exactly" % (len(both), ok, 100.0 * ok / max(1, len(both)), len(moved), okm))
    bad = [(n, p, t, o) for n, p, t, o in both if p != t]
    for n, p, t, o in bad[:12]:
        print("   %-40s base %5d predicted %5d traced %5d" % (n, o, p, t))
    sa, sb = sort_sig(fa, newkey), sort_sig(fb)
    common = [k for k in sa if k in sb and set(sigord(sa[k])) == set(sigord(sb[k]))]
    agree = sum(1 for k in common if sigord(sa[k]) == sigord(sb[k]))
    base = sort_sig(fa)
    changed = [k for k in common if sigord(base.get(k, ())) != sigord(sb[k])]
    chok = sum(1 for k in changed if sigord(sa[k]) == sigord(sb[k]))
    print("sorts (pass 2, two or more operands, same operand set in both): %d; predicted order = traced for %d (%.1f%%); "
          "%d really changed order, %d of them predicted" % (len(common), agree, 100.0 * agree / max(1, len(common)),
                                                             len(changed), chok))
    for k in [k for k in common if sigord(sa[k]) != sigord(sb[k])][:12]:
        print("   line %d %s #%d: predicted 1st %s, traced 1st %s" % (sa[k][2], k[0], k[-1], sa[k][0], sb[k][0]))
    return ok, len(both), agree, len(common)


# ---------------------------------------------------------------- driver

ROLE = {}
OPNAMES = c2trace.c2build.get("opnames", {}) or {}


IMM_ROLES = ("immnew", "immwalk", "immfree", "newgr")    # keys --imm (a build table's optional roles)


T0 = time.time()
PROGRESS_EVERY = 30         # seconds between progress lines while the traced compile runs


SHOW_PROGRESS = False       # symkeys' own command line turns it on (main); a tool that calls trace() stays quiet


def progress(msg):
    """One `symkeys: [N s] ...` line on stderr, flushed (a big unit's export takes minutes: say where it is)."""
    if not SHOW_PROGRESS:
        return
    sys.stderr.write("symkeys: [%d s] %s\n" % (time.time() - T0, msg))
    sys.stderr.flush()


def _watch_log(path, init_idx, stop):
    """While the traced compile runs: every PROGRESS_EVERY s, the log's size and the functions c2 has started (SymInit
    entries, and the `# other NAME` lines of the functions left out), read incrementally from the growing log."""
    pos, nfun, rest = 0, 0, b""
    pat = re.compile(rb"^(?:E \S+ \S+ %d\b|# other )" % init_idx, re.M)
    t0 = time.time()
    while not stop.wait(PROGRESS_EVERY):
        try:
            with open(path, "rb") as fp:
                fp.seek(pos)
                chunk = fp.read()
        except OSError:
            progress("compiling (%d s; no log yet: the front end is reading the unit)" % (time.time() - t0))
            continue
        pos += len(chunk)
        chunk = rest + chunk
        cut = chunk.rfind(b"\n") + 1
        nfun += len(pat.findall(chunk, 0, cut))
        rest = chunk[cut:]
        progress("compiling (%d s): %d functions started by c2, log %.1f MB" % (time.time() - t0, nfun, pos / 1e6))


def trimmed(src, func, keep):
    """--trim: the unit without the file-scope definitions `func` does not reach by name (cheapunit's trim, with
    #line so every line keeps its number and __FILE__ is the source's), written to keep/<the source's name>.
    -> (path, extra cl args (/I<the source's directory>, which #line does not give), what was removed) or None when
    `func` names no single definition of the unit or nothing can be removed."""
    import cheapunit
    try:
        text = open(src, errors="replace").read()
    except OSError:
        return None
    us = cheapunit.unit_for(text, func, path=src, kinds=("trim",)) if func and not func.startswith("~") else []
    if not us:
        return None
    u = us[0]
    p = os.path.join(keep, "src", os.path.basename(src))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as fp:
        fp.write(u.make(text))
    return p, u.cl_extra(), "%d of %d file-scope definitions removed" % (len(u.cut), len(cheapunit._fs_functions(text)))


def byfunc(func, roles):
    """run_trace's byfunc for these roles: log only `func`'s events, from its SymInit on. c2trace's own function filter
    (func=) cannot: a function's keys are handed out from SymInit on, _CurFunc names it only in the reader."""
    return (func, roles.index("init"), roles.index("read")) if func and "init" in roles and "read" in roles else None


def trace(src, cl, imm=False, func=None, trim=False):
    """The unit's Func list (every function, or with `func` only those whose name c2trace.func_match()es it: the
    others' events are not logged, byfunc(), and an older c2trace.dll's log of all of them is cut down before it is
    parsed). Progress lines go to stderr (progress()).
    trim: compile the unit without the definitions `func` does not reach (trimmed()): on a big unit most of the
    traced compile is the other functions (Mount & Blade agent_logic.cpp: 1000+ functions logged for one)."""
    if not isinstance(HOOKS, dict) or not HOOKS:
        b = c2trace.c2build.name()
        sys.exit("symkeys: build %s has no ported symkeys hooks in tools/c2builds/%s.json (mid-function "
                 "SymFree/OptLeftWeightTree probes and SYM/Symbol offsets are not ported; use `--from EXPORT.json` "
                 "for offline analysis)" % (b, b))
    import shutil, tempfile, threading
    roles = [r for r in HOOKS if imm or r not in IMM_ROLES]
    ROLE.clear()
    ROLE.update(enumerate(roles))
    keep = tempfile.mkdtemp(prefix="symkeys_")
    tr = trimmed(src, func, keep) if trim else None
    if trim and not tr:
        progress("--trim: %s names no single definition of the unit (or none can be removed): the whole unit"
                 % (func or "no --func"))
    stop = threading.Event()
    w = threading.Thread(target=_watch_log, args=(os.path.join(keep, "c2trace.log"), roles.index("init"), stop),
                         daemon=True)
    progress("tracing %s (%s)" % (os.path.basename(src), "trimmed: " + tr[2] if tr else
                                  "one compile of the whole unit, %s logged" % (
                                      "only --func's functions" if func else "every function")))
    if SHOW_PROGRESS:
        w.start()
    try:
        # not c2trace's _CurFunc filter (func=False): keys are assigned before _CurFunc names the function
        img, hooks, rc, out, text = c2trace.run_trace(tr[0] if tr else src, [HOOKS[r] for r in roles],
                                                      (tr[1] + cl) if tr else cl, maxn=None, keep=keep, quiet=True,
                                                      func=False, byfunc=byfunc(func, roles))
    finally:
        stop.set()
        if w.is_alive():
            w.join()
        shutil.rmtree(keep, ignore_errors=True)
    if tr and rc:
        m = re.search(r"[^\n]*\berror C\d+[^\n]*", out or "")
        progress("--trim: the trimmed unit does not compile (%s): tracing the whole unit" % (
            m.group(0).strip()[-200:] if m else "exit %s" % rc))
        return trace(src, cl, imm=imm, func=func)
    hit = c2trace.STATS.get("cached")
    progress("traced%s: log %.1f MB; parsing" % (" (from the compile cache)" if hit else "", len(text) / 1e6))
    if rc:
        sys.stdout.write(out)
    funcs = parse(text, hooks, img, want=(lambda n: c2trace.func_match(func, n)) if func else None)
    progress("parsed %d function%s%s" % (len(funcs), "" if len(funcs) == 1 else "s",
                                         " (those matching --func; the others left out)" if func else ""))
    return funcs


def to_json(funcs):
    out = []
    for f in funcs:
        idx = {id(s): i for i, s in enumerate(f.syms)}
        wn, wix = [], {}

        def wnode(n):
            """A weight tree node's index in the function's `wn` table (children first; a node without a key
            under it, or not ok, is kept as its recorded weight)."""
            if id(n) not in wix:
                if not (n["ok"] and n["kd"]):
                    d = dict(t="fix" if n["ok"] else "unk", w=n["w"])
                else:
                    d = dict(t=n["t"], w=n["w"])
                    if n["t"] == "sym":
                        d.update(s=idx.get(id(n["s"])), f=n["f"])
                    else:
                        d.update(c=n["c"], a=[wnode(a) for a in n["a"]])
                        if n.get("srt"):
                            d["srt"] = 1
                        if n["t"] == "op":
                            d.update(k=n["k"], op=n["op"])
                if n["ok"]:
                    d["ok"] = 1
                if n["kd"] and n["ok"]:
                    d["kd"] = 1
                wix[id(n)] = len(wn)
                wn.append(d)
            return wix[id(n)]
        syms = [dict((k, getattr(s, k)) for k in Sym.__slots__ if k not in ("base",)) for s in f.syms]
        for d, s in zip(syms, f.syms):
            d["base"] = idx.get(id(s.base)) if s.base is not None else None
        def sop(o):
            o = dict(o)
            o["sym"] = idx.get(id(o["sym"])) if o["sym"] is not None else None
            o["dsym"] = idx.get(id(o["dsym"])) if o["dsym"] is not None else None
            if o.get("dsym2") is not None:
                o["dsym2"] = idx.get(id(o["dsym2"]))
            for k in ("mem", "mem2"):
                if o.get(k):
                    o[k] = [o[k][0], o[k][1], idx.get(id(o[k][2])) if o[k][2] is not None else None]
            if o.get("tree") is not None:
                o["tree"] = tree_map(o["tree"], lambda y: idx.get(id(y)))
            if o.get("wt") is not None:
                o["wt"] = wnode(o["wt"])
            return o
        evs = [["alloc", idx[id(e[1])]] if e[0] == "alloc" else
               ["sort", e[1], e[2], e[3], [sop(o) for o in e[4]]] if e[0] == "sort" else list(e) for e in f.events]
        ix = lambda y: idx.get(id(y)) if y is not None else None
        ords = [dict(e, ops=[dict(o, sym=ix(o["sym"]), srcs=[[a, b, ix(c)] for a, b, c in o.get("srcs", [])])
                             for o in e["ops"]]) for e in f.orders]
        out.append(dict(name=f.name, build=c2trace.c2build.name(), optidx=f.optidx, line0=f.line0, syms=syms,
                        events=evs, imms=f.imms, orders=ords))
        if wn:
            out[-1]["wn"] = wn
    return out


def from_json(data):
    funcs = []
    for d in data:
        f = Func()
        f.name, f.optidx, f.line0 = d["name"], d["optidx"], d.get("line0", 0)
        f.imms = d.get("imms", [])
        f.orders = d.get("orders", [])
        f.syms = [Sym(**{k: v for k, v in s.items() if k != "base"}) for s in d["syms"]]
        for s, sd in zip(f.syms, d["syms"]):
            s.base = f.syms[sd["base"]] if sd["base"] is not None else None
        wn = []
        for n in d.get("wn", ()):          # weight tree nodes (children before parents)
            n = dict(n, ok=bool(n.get("ok")), kd=bool(n.get("kd")), srt=bool(n.get("srt")))
            if "s" in n:
                n["s"] = f.syms[n["s"]] if n["s"] is not None else None
                if n["s"] is None:
                    n["t"], n["ok"], n["kd"] = "unk", False, False
            if "a" in n:
                n["a"] = [wn[i] for i in n["a"]]
            wn.append(n)

        def lop(o):
            o = dict(o)
            o["sym"] = f.syms[o["sym"]] if o["sym"] is not None else None
            o["dsym"] = f.syms[o["dsym"]] if o["dsym"] is not None else None
            if o.get("dsym2") is not None:
                o["dsym2"] = f.syms[o["dsym2"]]
            for k in ("mem", "mem2"):
                if o.get(k):
                    o[k] = (o[k][0], o[k][1], f.syms[o[k][2]] if o[k][2] is not None else None)
            if o.get("tree") is not None:
                o["tree"] = tree_map(o["tree"], lambda i: f.syms[i])
            if o.get("wt") is not None:
                o["wt"] = wn[o["wt"]]
            return o
        nopt = 0
        for sy in f.syms:                    # exports made before optimiser symbols were named `$o<n>`
            if sy.phase == "opt":
                nopt += 1
                if re.fullmatch(r"\$[tfg]\d+", sy.name or ""):
                    sy.name = "$o%d" % nopt
        f.events = [("alloc", f.syms[e[1]]) if e[0] == "alloc" else
                    ("sort", e[1], e[2], e[3], [lop(o) for o in e[4]]) if e[0] == "sort" else tuple(e)
                    for e in d["events"]]
        for e in f.events:
            if e[0] == "sort":
                for o in e[4]:
                    if o.get("tree") is not None:
                        tree_link(o["tree"], f.events)
        for e in f.orders:
            for o in e["ops"]:
                o["sym"] = f.syms[o["sym"]] if o["sym"] is not None else None
                o["srcs"] = [[a, b, f.syms[c] if c is not None else None] for a, b, c in o.get("srcs", [])]
        funcs.append(f)
    return funcs


# ---------------------------------------------------------------- the Rust engine (tools/c2rs, `c2scope symkeys`)
# keys, whatif (--batch), levers and compare run in Rust when it is built: the same output (tests/symkeys_rs_diff.py
# diffs the two, also from tests/run_tests.py), many times faster on big exports. C2SCOPE_PY=1 keeps the Python code
# below, as does a checkout without the binary (cargo build --release --manifest-path tools/c2rs/Cargo.toml). A change
# to those four commands here must be made in tools/c2rs/crates/symkeys too. docs/c2/symkeys.md section 12.
RUST_CMDS = ("keys", "whatif", "levers", "compare")
RUST_BIN = c2trace.c2build.exe(os.path.join(os.path.dirname(os.path.abspath(__file__)), "c2rs", "target", "release", "c2scope"))


def rust_engine():
    """The c2scope binary, or None (not built, or C2SCOPE_PY=1: then the Python code runs)."""
    if c2trace.c2build.rust_bin(RUST_BIN) is None:   # (also a binary this host cannot run)
        return None
    return RUST_BIN


def run_rust(a, cl):
    """Run the command in `c2scope symkeys` with the parsed arguments (an export: --from; a source: traced here, then
    exported to a temporary file). stdin / stdout are inherited, so `whatif --batch -` stays a persistent mode."""
    import subprocess, tempfile
    edits = list(a.edits)
    tmp = None
    if a.from_:
        if a.src:
            edits.insert(0, a.src)
        path = a.from_
    else:
        if not a.src:
            sys.exit("need <src> or --from")
        funcs = trace(a.src, cl, func=a.func, trim=a.trim)
        if a.func and not any(f.name for f in funcs):      # the export would not hold the other functions' names
            sys.exit("no function matching %s (compiled: %s)" % (a.func, ", ".join(SEEN_NAMES)))
        fd, tmp = tempfile.mkstemp(suffix=".json", prefix="symkeys_")
        with os.fdopen(fd, "w") as fp:
            json.dump(to_json(funcs), fp)
        path = tmp
    argv = [a.cmd] + edits + ["--from", path, "--func", a.func or ""]
    for opt, v in (("--phase", a.phase), ("--grep", a.grep), ("--show", a.show), ("--var", a.var), ("--to", a.to),
                   ("--above", a.above), ("--below", a.below), ("--mod8", a.mod8), ("--hash-above", a.hash_above),
                   ("--hash-below", a.hash_below), ("--keep", a.keep), ("--max", a.max), ("--top", a.top),
                   ("--line", a.line), ("--pass", a.pass_), ("--n", a.n), ("--vs", a.vs), ("--match", a.match),
                   ("--sites-file", a.sites_file), ("--classes", a.classes), ("--depth", a.depth), ("--pool", a.pool),
                   ("--jobs", a.jobs), ("--batch", a.batch), ("--keep-sorts", a.keep_sorts), ("--free-sorts", a.free_sorts), ("--note", a.note)):
        if v is not None:
            argv += [opt, str(v)]
    for t in a.site or []:
        argv += ["--site", t]
    for opt, v in (("--all", a.all), ("--brief", a.brief), ("--no-inline", a.no_inline),
                   ("--per-expansion", a.per_expansion), ("--compact", a.compact), ("--keep-rest", a.keep_rest)):
        if v:
            argv.append(opt)
    sys.stdout.flush()
    try:
        return subprocess.call([RUST_BIN, "symkeys"] + argv, env=dict(os.environ, C2_BUILD=c2trace.c2build.name()))
    finally:
        if tmp:
            os.unlink(tmp)


def export_build(path):
    """The c2 build an export was traced with (its first function's `build`), or None (exports made before the field)."""
    try:
        with open(path) as fp:
            m = re.search(r'"build": "([^"]+)"', fp.read(1 << 16))
    except OSError:
        return None
    return m.group(1) if m else None


def main(argv=None):
    global SHOW_PROGRESS
    SHOW_PROGRESS = True
    argv = sys.argv[1:] if argv is None else argv
    cl = []
    if "--" in argv:
        i = argv.index("--")
        argv, cl = argv[:i], argv[i + 1:]
    ap = argparse.ArgumentParser(usage=__doc__)
    ap.add_argument("cmd", choices=("keys", "events", "whatif", "levers", "export", "sites", "compare", "tmps"))
    ap.add_argument("--before", help="tmps: list the temporaries allocated before this event (#N as levers "
                    "prints it in `sub:tmp@#N`, or a plain number), grouped by construct and line")
    ap.add_argument("--after", help="tmps: and at or after this event (#N)")
    ap.add_argument("src", nargs="?")
    ap.add_argument("edits", nargs="*")
    ap.add_argument("--from", dest="from_")
    ap.add_argument("--func", default="")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--brief", action="store_true")
    ap.add_argument("--phase")
    ap.add_argument("--grep")
    ap.add_argument("--show")
    ap.add_argument("--var")
    ap.add_argument("--to")
    ap.add_argument("--above", type=int)
    ap.add_argument("--below", type=int)
    ap.add_argument("--mod8", type=int)
    ap.add_argument("--hash-above", type=lambda x: int(x, 0))
    ap.add_argument("--hash-below", type=lambda x: int(x, 0))
    ap.add_argument("--keep")
    ap.add_argument("--max", type=int, default=4)
    ap.add_argument("--top", type=int, default=15)
    ap.add_argument("--out")
    ap.add_argument("--line")
    ap.add_argument("--pass", dest="pass_", type=int)
    ap.add_argument("--leaves", action="store_true")
    ap.add_argument("--trim", action="store_true", help="trace the unit without the file-scope definitions --func (one "
                    "function) does not reach by name: a big unit's export in a fraction of the time (symkeys.md 5)")
    ap.add_argument("--imm", action="store_true", help="keys (13.00.9044, 13.00.9466): also trace and print the immediate table "
                    "(constants / addresses held in registers: no key; their bucket, c1 number and globreg numbers)")
    ap.add_argument("--n")
    ap.add_argument("--vs", help="compare: the traced variant (export JSON) to predict")
    ap.add_argument("--match", help="levers: rank edits by operand orders that differ from this export")
    ap.add_argument("--no-inline", action="store_true")
    ap.add_argument("--per-expansion", action="store_true", help="levers: keep an edit inside an inline expansion to that "
                    "one expansion (no source construct does that: a helper's body is one piece of source)")
    ap.add_argument("--source", help="sites: the source file, to print the source line a `$o` temporary was made for "
                    "(default: <src> when it is a file)")
    ap.add_argument("--site", action="append", help="levers: a wanted order LINE:A>B (repeatable)")
    ap.add_argument("--sites-file", help="levers: wanted orders, one LINE:A>B per line")
    ap.add_argument("--classes", help="levers: allocation classes to edit (frame,tmp,glob,other,hash; with --site also "
                    "move: a declaration moved up with its initialiser; defaults: --site frame,tmp,glob (--asm-vs: and move), "
                    "--match frame,tmp,hash, --var frame,tmp,other,glob (+hash for an optimiser target))")
    ap.add_argument("--depth", type=int, default=2, help="levers --site: 1 singles, 2 pairs, 3 triples")
    ap.add_argument("--pool", type=int, default=40, help="levers --site: singles combined into pairs/triples")
    ap.add_argument("--jobs", type=int, help="levers --match: worker processes (default min(8, cores))")
    ap.add_argument("--batch", help="whatif: edit sets from FILE (or - for stdin), one per line; the export is loaded once")
    ap.add_argument("--compact", action="store_true", help="whatif --batch: one line per edit set")
    # wanted orders read off the original's code (tools/opsites.py, after DovaSinS's c2scope-predictor)
    ap.add_argument("--asm-vs", help="levers / sites: the original's code (ORIG.s); the wanted order of every pass-2 "
                    "sort it shows becomes a --site (docs/c2/symkeys.md section 13)")
    ap.add_argument("--asm-func", help="levers / sites --asm-vs: unused (ORIG.s holds one function); kept for symmetry")
    ap.add_argument("--asm-ours", help="levers / sites --asm-vs: our compile as saved by --asm-save (no compile)")
    ap.add_argument("--asm-save", help="levers / sites --asm-vs: save our traced compile (export, IL, listing) here")
    ap.add_argument("--asm-all", action="store_true", help="levers --asm-vs: list every sort, not only the WRONG and the "
                    "not compared ones")
    ap.add_argument("--asm-keep", action="store_true", help="levers --asm-vs: keep the orders read as already right (the "
                    "default since 2026-12-22; accepted for older command lines)")
    ap.add_argument("--asm-no-keep", action="store_true", help="levers --asm-vs: do not keep the orders read as right (the "
                    "old default: they count as other flips)")
    ap.add_argument("--keep-rest", action="store_true", help="levers --site / --asm-vs: every sort the sites do not name, "
                    "n-ary ones included, keeps its present order; an edit that moves one is listed with what it breaks")
    ap.add_argument("--only", help="levers --asm-vs: go only for these WRONG sorts (K,K,.. as the report numbers them); the "
                    "others may stay as they are or flip")
    ap.add_argument("--keep-sorts", help="levers --site: only these sorts (K,K,.. as `sites` numbers them) keep their order")
    ap.add_argument("--free-sorts", help="levers --site: these sorts (K,K,..) may flip freely, neither kept nor counted as "
                    "other flips (--asm-vs: the ones whose code is the same for both orders)")
    ap.add_argument("--note", help=argparse.SUPPRESS)       # a line levers repeats after its answers (opsites)
    ap.add_argument("--image", help="sites / whatif / levers on an Xbox 360 build: the game image (x360img.py pe), with "
                    "--va: orders are right / wrong against its code, flips are FIX / BREAK (tools/ppcorders.py)")
    ap.add_argument("--va", type=lambda x: int(x, 16))
    ap.add_argument("--size", type=lambda x: int(x, 0))
    a = ap.parse_intermixed_args(argv)
    if a.from_:
        b = export_build(a.from_)
        if b and b != c2trace.c2build.name():
            # the allocator's options (reserved keys, classes without a free list) are the build table's: with another
            # build's the replay is off for every symbol (6251 frame keys all one too low under 14.00's)
            import subprocess
            sys.stderr.write("symkeys: %s was traced with c2 %s: using that build, not %s\n" % (
                a.from_, b, c2trace.c2build.name()))
            sys.stdout.flush()
            return subprocess.call([sys.executable, os.path.abspath(__file__)] + argv + (["--"] + cl if cl else []),
                                   env=dict(os.environ, C2_BUILD=b))
    if (a.image or a.asm_vs) and c2trace.c2build.get("arch") == "ppc" and a.cmd in ("sites", "whatif", "levers"):
        import ppcorders
        return ppcorders.run(a, cl)
    if a.asm_vs and a.cmd in ("levers", "sites"):
        import opsites
        if opsites.prepare(a, cl, sys.modules[__name__]):
            return 0
    py_only = any(x.startswith(PY_EDITS) for e in a.edits + ([a.src] if a.from_ and a.src else [])
                  for x in e.split("|"))
    if a.batch and a.batch != "-" and not py_only:
        py_only = any(x.startswith(PY_EDITS) for ln in open(a.batch) for x in ln.replace("|", " ").split())
    if a.cmd in RUST_CMDS and not a.imm and not py_only and rust_engine():
        return run_rust(a, cl)
    if a.from_:
        if a.src:
            a.edits.insert(0, a.src)
        funcs = from_json(json.load(open(a.from_)))
    else:
        if not a.src:
            ap.error("need <src> or --from")
        if a.imm and not all(r in HOOKS for r in IMM_ROLES):
            sys.exit("--imm: this build table has no immediate-table hooks (13.00.9044 and 13.00.9466 only)")
        funcs = trace(a.src, cl, imm=a.imm, func=a.func, trim=a.trim)
    sel = [f for f in funcs if f.name and c2trace.func_match(a.func, f.name)]
    if a.func and not sel:
        sys.exit("no function matching %s (compiled: %s)" % (a.func, ", ".join(SEEN_NAMES or [f.name or "?" for f in funcs])))
    if a.cmd == "export":
        if not a.from_:
            progress("writing %s" % a.out)
        json.dump(to_json(sel), open(a.out, "w"))
        print("wrote %s (%d functions)" % (a.out, len(sel)))
        return 0
    if a.cmd == "compare":
        fb = [g for g in from_json(json.load(open(a.vs))) if g.name and c2trace.func_match(a.func, g.name)]
        for f in sel:
            g = [x for x in fb if x.name == f.name]
            if not g:      # the edit changed the signature (added / removed parameters): the same undecorated name
                base = re.sub(r"^\?([^@]+)@.*$", r"\1", f.name)
                g = [x for x in fb if re.sub(r"^\?([^@]+)@.*$", r"\1", x.name) == base]
                g = g if len(g) == 1 else []
            print("#### %s  edits: %s%s" % (f.name, " ".join(a.edits) or "(none)",
                                           "  (vs %s)" % g[0].name if g and g[0].name != f.name else ""))
            if g:
                compare(f, a.edits, g[0])
            else:
                print("# %s not in %s" % (f.name, a.vs))
        return 0
    for f in sel:
        if a.cmd == "keys":
            print_keys(f, a)
        elif a.cmd == "sites":
            print_sites(f, a)
        elif a.cmd == "events":
            print_events(f)
        elif a.cmd == "tmps":
            print_tmps(f, a)
        elif a.cmd == "whatif" and a.batch:
            whatif_batch(f, a)
        elif a.cmd == "whatif":
            print_whatif(f, a)
        elif a.cmd == "levers" and (a.site or a.sites_file):
            levers_sites(f, a)
        elif a.cmd == "levers":
            if not a.var:
                ap.error("levers needs --var (or --site LINE:A>B for several orders at once)")
            levers(f, a)
    return 0


if __name__ == "__main__":
    sys.exit(main())
