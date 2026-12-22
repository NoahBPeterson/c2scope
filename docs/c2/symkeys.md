# Symbol keys: which number orders x87 operands, how it is assigned, and how to move it

Back end `c2.dll` of cl 14.00.50727.762 (VS2005 SP1); section 7 covers 13.10.3077, 13.10.3052 and 15.00.30729.1,
section 10 the x64 cross compiler cl 17.00.61030, section 11 the VC6 Processor Pack back end 13.00.9044. Tool:
`tools/symkeys.py` (tracer.md, `symkeys`). Probes: `work/scratch/symkeys/` (`p1.cpp`, `c1.cpp`..`c4.cpp`,
`tu_a.cpp`/`tu_b.cpp`), regression file `tests/data/symkeys.cpp`. **[C]** = read in the code at the address given or
seen in a traced compile of the named probe; **[I]** = inferred; **[M]** = measured: a probe in `tests/data/rules/RX_*.cpp` decides it on all four builds (checks in `tests/probes/misc.py`). il_sym.md describes the symbol records themselves;
this page is about the number.

## 0. Rules for matching

1. **The number is `SYM.key` (+0x1c), the back end's own per-function id, not c1xx's symbol id.** `OptHashNode`
   0x10bb6720 hashes a named variable leaf as `fold(key) << 5` (0x10bb6813..6845), a temporary without a single
   definition as `key << 6` (0x10bb6803), and a memory operand `[base+d]` as `d + (opcode - 0x274) + (hash(base) << 8)`
   (0x10bb6798). That hash is the low 16 bits of the weight `OptLeftWeightTree` 0x10bb64b0 sorts commutative operands
   by (x87.md rule 2). c1xx's id (`SSR.key` +0x28) is used only in `SymCmpSym`'s last tie (il_sym.md section 6) and in
   the listing names of temporaries (`$T5944`). **[C]**
2. **The hash is periodic.** For a named symbol `hash = ((key & 0x7ff) << 5) ^ (key >> 11)`, so keys 2048 apart hash
   almost alike and **a key just past 2048 or 4096 hashes lower than every key below it**. For a member operand only
   `(key(pointer) & 7) << 13` (plus `(key >> 11) << 8` once keys pass 2048) survives the `<< 8`; for a pointer held in a
   temporary only `key & 3`. **[C: code; 806ab0 below]**
3. **Keys are handed out by an allocator, not by the source.** Five pool classes (frame = locals, parameters, field
   views, compiler temporaries `$T`; global; temp; label/function; hash), each filled from its current block of 32
   consecutive keys; a full class takes the next 32 keys after the last block anyone took. A freed key goes on a LIFO
   list of its class and is the next one that class hands out. **[C: il_sym.md section 4; replayed exactly, section 5]**
4. **The table is per function** (`SymInit` from `startproc`); inline expansions are read into the caller's table.
   Functions earlier in the unit, and helpers instantiated earlier, change nothing (`tu_a.cpp` vs `tu_b.cpp`: 79 symbols
   identical). c1xx's ids are per unit and do shift, which only renames `$T`s. **[C]**
5. **Order of allocation** (each one takes the next key of its class):
   - parameters first, in reverse declaration order (`this` first); then every local, field view and reader temporary
     at its **first reference in the IL**, which is evaluation order, not declaration order; **[C: c1 kparams, order2,
     firstuse]**
   - the inliner runs after the reader: for each call in IL order, depth first (a callee's own inlines inside its
     expansion), it reads the callee: the callee's parameters, then its locals by first reference; a parameter it can
     substitute is **freed at the splice**, so the next frame allocations reuse those keys (LIFO). Call arguments are
     evaluated, and so inlined, **right to left**: in `f(g(), h())` h is expanded before g. **[C: c2 two, nest; c4 e2]**
   - the optimiser then makes temporaries and value-numbering temps (hash class); `SymGarbageCollection` frees
     unreferenced temps, whose keys are reused. **[C: p1 events]**
6. **In a big function the frame class runs through many blocks.** Its keys jump (29, 160, 191, 992, 1600, 2176 ... in
   0x00806ab0) because the temp class takes blocks in between. A frame symbol's key is therefore *block base + position*:
   one more temp in the reader can move every later frame key by 32 (hash + 0x400) without changing key mod 8; one more
   frame symbol moves the later ones by 1 each until the next block boundary, then by 32 at once. **[C]**
7. **To move a variable's key, change allocation counts before its first allocation, then check with `whatif`
   before compiling.** `symkeys.py levers --var X --hash-below H` lists the single edits that do it; `--match` ranks them
   against a draft whose code is already right. Section 4 says which construct makes which allocation.

## 1. What uses the key

| user | what the key decides | evidence |
|---|---|---|
| `OptHashNode` / `OptLeftWeightTree` (optimize.obj) | order of operands of OPADD/OPMUL/OPAND/OPOR/OPXOR/OPEQ/OPNE: which one is evaluated first; for two memory leaves which is `fld` and which the memory operand (x87.md rule 2) | code 0x10bb6720, 0x10bb6625; `symkeys.py sites` [C] |
| `SymCmpSym` 0x10bf00b0 | order of registers/temps (kinds 1, 3) by key; same-size memory symbols by offset, then FE key | il_sym.md section 6 [C] |
| `EnumerateSymbols` / `CreateGlobregs` (globregs.obj) | GLOBREG web numbers are given in pool order, i.e. key order (regalloc_cost.md section 2) | [C] there; so **the GLOBREG record numbers of webs follow SYM keys**; split pieces then come from the LIFO record list (regalloc.md 3.6) |
| bit vectors (live sets, `_HshTmps`, frame/global key sets) | indexing only, no order | [C] |
| frame slot order | nothing: slots are sorted by GS level and `1000*uses/size` (T > 128 or /GS), else kept in colour creation order, which is the element list order (size, uses, first to reach the count in the instruction stream; slots.md rules 2, 7). **Correction**: not key order. `o_args` (`use2(&a, &b)`, keys a < b, b pushed first) and `o_hoist` (b's second use in a loop before a's) put b's slot first | [M: `tests/data/rules/RX_slotseed.cpp`, `symkeys.py keys` and `slots`, all four builds] |

## 2. Where the keys come from: the allocation stream

The tool hooks (14.00 VAs; tracer.md has the 13.10/15.00 equivalents):

| event | hook | logged |
|---|---|---|
| new table | `SymInit` 0x10bef020 | (four blocks: frame 0..31, global 32..63, temp 64..95, other 96..127; key 0 is a dummy) |
| allocation | `SymAlloc` 0x10bef1d0 entry/exit | kind in al, current line (`[0x10d0d6fc]`), stack words for the creator; key, SYM |
| free | `SymFree` 0x10bef3e3 (inside the chain loop) | each member's key and the head's kind; the list is chosen by the head's kind (table 0x10bef44c: 3 temp, 4/5 frame, 7/8 global, 9-11 other, 6 none) |
| block | `SymAllocPool` 0x10beef50 exit | first key of the block |
| user variable | `SymMakeUserVar` 0x10bef7b0 | SSR name, SSR, FE key (names unnamed c1xx temps `$T<fekey>` like the listing) |
| field view | `SymNewEquiv` 0x10befce0 | base, offset; type and size at exit (`_v+4.f4`, `_v+4.b0` = the 8-byte rest view) |
| inline read / splice | `GetInlinee` 0x10b6b950 (nested `RdrReadProc`) / `InlineInlinee` 0x10b6c770 | callee name (`ebx>4>0x28>0x18>4`), call line |
| operand sort | `MscMergeSort` 0x10b9d4b0 called from 0x10bb662d, and `OptLeftWeightTree` exit | sorted operand list: kind, weight, leaf key, first two sources of a subtree |

`replay()` in symkeys.py is the allocator: classes, blocks of 32, per-class LIFO free lists (13.10: temp and frame
only). On every traced compile so far it reproduces **every** key: 0x00806ab0 48 486/48 486, 0x005c6320 6 504/6 504, all
probe functions, on all four builds. **[C]**

## 3. The hash and the order (what to aim for)

A two-operand commutative node puts the operand with the larger weight first: `SU << 24 | count << 16 | hash`. With
equal SU and count (two loads, two field views, two `(double)` conversions of loads) the hash decides:

| operand | hash (low 16 bits) |
|---|---|
| named variable or field view, key k | `((k & 0x7ff) << 5) ^ (k >> 11)` |
| temporary with several definitions | `(k << 6) & 0xffff` |
| temporary with one definition | its definition's weight |
| `[base + d]` (a memory leaf, OPBASED 0x27c) | `d + (0x27c - 0x274) + (hash(base) << 8)` = `d + 8 + (hash(base) << 8)` (`[p+0]` with p key 2: 0x4008) |
| member at `d != 0` before AddrModes: `[t+0]` with `t = p + d` (one definition) | the weight of `OPADD(p, d)`: `h(p) + 2·d + (0x2a5 - 0x274 = 0x31)` (13.10: `+ 0x2e`), SU 1, count 2 |
| conversion / negation of x | `hash(x) + opcode - 0x274` |

`symkeys.py sites --line L --pass 2` prints each sort with both operands, their keys and weights, after its `K`: the
sort's ordinal as c2force's `swap FUNC K` takes it (every pass counted; `events` and opsites print it too).

The `+ 0x31` once given here for `[base + d]` was the OPADD constant of the address temporary, not the leaf's: the code
(`OptHashNode` case 2, 0x10bb6798) adds the leaf's own opcode minus 0x274, which is 8 for OPBASED, and the R200 /
R450 notes of f3decomp quote the two forms (rules_xref.md). Traced on all four builds with
tests/data/rules/R200_memhash.cpp: `p->a * q->a` sorts h4008 / h2008, `p->c * q->b` h0081 / h0059 (13.10: h007e /
h0056). **[C]**

**Sorts of more than two operands.** The optimiser flattens associative chains, so `a + b + c + d` and an address
such as `&scene[vs].visitors[p0].troop` (`base + vs*size + p0*8 + d`) reach OptLeftWeightTree as one OPADD with a
list of three or four operands, which `MscMergeSort` sorts by the same weight, descending; the merge sort is stable.
The `sort3` probe (right after the call: 14.00 0x10bb6635, 13.10.3077 0x1075d977, 3052 0x10770243, 15.00
0x51103975) logs the third and fourth sorted operands and the fifth one's kind, and the model re-sorts the whole
list (operands whose weights stay equal keep the traced order: the input order is not traced). Probe
tests/data/symkeys_nary.cpp: `kn4` sorts `_a _b _c _d` (keys 4..1); in `kcall3` referencing `c` first
(`int c = f3();` before a and b) turns `c b a` into `b a c`, predicted by `swap:_c,_a` (`compare`: 1 of 1, all
four builds). In Mount & Blade's Operation::execute the `scene(vs)->visitors[p0]` adds are four-operand sorts
(`[$o58791 key 24043+0]`, `(?g_visitor_scene key 4135 ..)`, `$o53502`, a constant; lines 1260-1269). **[C]**

**When SU or count decides** (`levers --site` says so up front; `tools/sulever.py --site LINE:A>B` has the detail): no
key edit moves the order, and the operand has to change shape without changing code. Of the three components of the
weight only the hash moves with a key; on 13.10 most operand-order rows left over after the key search are decided by
SU, node count or the hash of an unnamed subtree (`(?h00c8 ..)`, whose leaves are not logged). `levers --site` checks
every wanted order first: A before B is *blocked* when SU or count differs (it prints both weights, how far A is
behind, and what would have to change) or when neither operand's hash follows a key (constants, unnamed subtrees,
temporaries that hash by their definition); blocked sites are left out of the search, and with none left there is no
search (the output ends `nothing left for keys to do`). Known constructs **[C]**:
- a zero-extended narrow variable in memory (a byte or short parameter) is SU0; `(*(unsigned*)&x & 0xff)` (a 32-bit
  view of it, masked) is SU1. On 14.00 and 15.00 instruction selection turns `and m32, 0xff` back into
  `movzx r32, byte ptr [m]` (code the same: Spore 0x0068c6d0, `(hi << 8) | lo | (g & 0xffff0000)` with lo before the
  mask term, byte match; tests/data/sulever_fam.cpp n04). **On 13.10.3077 and 3052 it does not**: the dword load and
  `and eax, 255` stay (6 instructions against 4), so the view-mask is not a spelling there. `(unsigned)x & 0xff` is
  folded before pass 1; a wider mask (`& 0xffff`) gives SU1 but keeps the `and` on every build.
- a single-use local, a pointer local (`int* r = &q->b; *r`), a reference local (`int& r = q->b`) or a `v |= ..`
  chain is substituted before the sort (no effect); used twice it weighs as the expression written twice. An inner
  pair under another opcode (`+`, `^`) is one operand of the outer sort but changes the instruction.
- identity rewrites change nothing: `x + 0`, `x | 0`, `x ^ 0`, `x * 1`, `x << 0`, `x & -1`, `~~x`, `-(-x)`, `(x, x)`,
  `(0 ? 1 : x)`, `+x`, redundant parentheses, same-type casts, `p[0]` / `*(p + 0)` / `*(int*)p` for `*p`,
  `(&q->a)[1]` / `*(int*)((char*)q + 4)` / `q[0].b` for `q->b`: all weights equal, on 13.10.3077, 3052, 14.00 and
  15.00 (39 functions, tests/data/sulever_fam.cpp, checked by the suite). **[M]** A byte or short member is a
  conversion of its load (SU1 n3 at d != 0).
- an offset-0 member is SU0 n1 (or n2 through a float conversion); there is no known code-neutral way to raise it
  (Fallout 3 0x00a72450: 12 spellings, `rot.Column(n).x` CSEs into a hash temp, still SU0), and a member at d != 0
  is SU1 n2 whatever the spelling of the access: only the layout decides.
- so on 13.10 a wanted order decided by SU / count is, as far as measured, a different expression shape (and
  different code), not a spelling; the 14.00 / 15.00 view-mask is the only code-neutral SU lever found. Not found
  does not mean absent: `sulever.py --spell` tries the catalogue spellings of one operand with real traced compiles
  (and bdiff against the original with `--asm-vs`), and prints per spelling whether the site order came out as wanted.

## 4. Constructs: what takes a key (probes `c1.cpp` .. `c4.cpp`, 14.00, the same on 15.00)

| construct | frame keys | other | probe |
|---|---|---|---|
| unused local, no initialiser | 0 | - | c1 unused1 [C] |
| unused local with initialiser (`int u = 0;`), also in an inline helper | 1 (at the store) | the store's temps | c1 unused2/3, c3 ul [C] |
| local in an `if (0)` block | 1 (c1xx keeps the code) | + temps | c1 deadif [C] |
| declaration order | none: only first reference counts | - | c1 order2, firstuse [C] |
| block-scoped locals | 1 each; keys are never reused after the scope | - | c1 scope1 [C] |
| for-init variable | 1 at first reference | - | c1 forinit [C] |
| reference local (`float& r = x`) | 1 (a pointer local) | - | c1 ref1 [C] |
| static local, string literal, global | 0 frame; 1 global key at first reference | - | c1 stat1, str1, glob1 [C] |
| struct local, fields touched | 1 + one per (offset, type) touched + the `b0` rest views: `V v; v.x=..; v.y=..; v.z=..` = 6 | - | c1 struct1/2 [C] |
| by-value struct parameter of an inline helper | 1 + 2 per field read (copied, views) | - | c2 byval: 12 keys for two V [C] |
| inline helper parameters | 1 each, **freed at the splice when substituted** (keys come back LIFO) | - | c2 two, c3 up [C] |
| inline helper locals | 1 each per expansion | - | c2 two [C] |
| a by-value return of an inline helper | `$T` (1) + `___$ReturnUdt` (freed) + views of the `$T` | - | c3 rvsub2 [C] |
| EH: a local with a destructor | `__$EHRec` + 1 view | - | c3 eh1/eh2 [C] |
| `switch` | 0 frame | temps only | c3 sw1 [C] |
| local array, elements touched | 1 + 1 per element offset touched | - | c3 arr1 [C] |
| function earlier in the unit | nothing | - | tu_a/tu_b [C] |
| struct copied element by element through an inlined `operator=` (f3decomp R310) | 14.00/15.00: the `+0` field view is made inside the first `operator=` expansion (its `this` is the local's own address), so element 0 gets a low key; `+12`, `+24` views are made later by the optimiser. 13.10: every element gets a reader-time view first (no asymmetry) | - | rules/R310_copy_elem0.cpp: `_m+0.f4` key 6 (`V::operator=#1`), `_m+12.f4` 13, `_m+24.f4` 14; 13.10: 4, 5, 6 [C] |
| `if ((x & 0x80000000) == 0)` instead of `if (x >= 0)` (R480) | +1 symbol before OptFuncExpr, +7 keys in all (the AND and compare temps); code `test; js` against `test; jl`, all builds | temps | rules/R480_js_jl.cpp: 10 / 42 against 11 / 49 [C] |

**Counts, not keys (R470).** `double s = x*x; s += y*y; s += z*z;` gives the first OPADD of pass 2 the accumulator
(the converted `x*x`) with count 4 against 3 for `y*y` (13.10: 5 against 4), so `x*x` is evaluated first whatever
the keys; a plain float sum `x*x + y*y + z*z` has equal counts and the keys decide. All four builds. **[C: `sites`
on rules/R470_double_acc.cpp]**

## 5. The tool, and how accurate it is

```sh
uv run tools/symkeys.py keys   tu.cpp --func F -- /TP /MT /GS /EHsc /Gy          # every symbol: key, class, origin
uv run tools/symkeys.py sites  tu.cpp --func F --line 293-294 --pass 2 -- ...     # operand orders and their keys
uv run tools/symkeys.py export tu.cpp --func F --out a.json -- ...                # then --from a.json, no compile
uv run tools/symkeys.py whatif --from a.json 'add:frame@_vC01:3'                  # keys that move, orders that flip
uv run tools/symkeys.py levers --from a.json --var 'X' --hash-below 0x9b41 [--match ref.json] [--n 1,2,16]
uv run tools/symkeys.py compare --from a.json 'add:frame@_r:1' --vs variant.json  # prediction vs a real compile
```

**Big units, `--func` (2026-12-22, asked for by the Mount & Blade decompilation).** The trace is one compile of the whole
unit, but with `--func` only that function's events are read and logged, so it costs about the plain compile. The
tracer's usual function filter cannot do this: a function's keys are handed out from `SymInit` on, and `_CurFunc` names
the function only in the IL reader. c2 has the name earlier, though: `RdrReadProc`'s argument is the function's
front-end symbol, and the first `RdrReadProc` after a `SymInit` is the function's own (the later ones read inlinees).
Between the two there are only the allocator's first key blocks (some ten lines). So the DLL (config directives `begin`,
`named`, `bfunc`; tracer.md "Function filter") starts a function at SymInit, decides at the reader, takes the few lines
back when the name does not match, and then reads and formats nothing until the thread's next SymInit; it writes
`# other NAME` for each function left out. Where the name is, per build: table key `reader_name` (14.00: `s1>4`).

- Nothing carries over between functions that the export needs. The key counters, the free lists and the inline
  bookkeeping all restart at SymInit; `glob` keys are per function; an inlinee read earlier for another caller is read
  again (`GetInlinee`) inside this one's events; front-end temps (`$T<n>`) are named in the events themselves.
- Checked: each function of the 61 sources in tests/data exported alone and from a full trace, all equal, symbol
  pointers and event sequence numbers included: 416 functions on 13.10.3052, 14.00 and 15.00 each, 444 on 14.00.6251,
  308 of 309 on 12.00.8966 and 13.00.9044 (the other one is in an anonymous namespace, whose name has a new random
  number in every compile there: select it by its short name). A few sources do not compile on some builds. 17.00 x64
  compiles on several threads, so two full traces already differ in pointers, sequence numbers, `$T` numbers and the
  order of the functions; 409 functions equal but for those. 30 functions spread over agent_logic.cpp (13.10.3052)
  equal but for symbol pointers, which change with every run there. opsites' bundle (sort nodes, IL dumps, listing):
  14 or 15 functions on each of 13.10.3052, 14.00, 15.00, 17.00 x64 and 6251.
- Mount & Blade agent_logic.cpp (11,900 lines, 1,437 functions, 13.10.3052, local wine, a loaded Mac): the export
  of `append_skinned` took 287 s with a 248 MB log (7 minutes and more when the machine is busier), now 19 to 23 s with
  2.3 MB; the plain compile takes 14 to 24 s. tests/data/realize.cpp (22 functions): 1.9 s before, 0.8 s now, 0.7 s plain.
- The cost was reading and formatting the events (2.7 million lines; `sortx` alone follows 72 pointer chains per event),
  not the log file: the same trace with its log discarded was no faster, and parsing the one function took 1.5 s.
- `sites` / `levers --asm-vs`, `addrwhy`, c2force's `swap` derive, sulever, effectmine's `keys` feature and realize's key
  edits trace the same way. `--asm-save` without a function to keep, and any command without `--func`, log everything.
- An older c2trace.dll ignores the directives and logs every function; the tools read the function from that log as
  before and say so once (`every function was logged, slower with the same result; reinstall it`).

**Big units, before that (2026-12-01).** Mount & Blade 0x44eb00 (`rgl::mesh::append_skinned`, agent_logic.cpp) ran into a
900 s timeout with no output. Since then:

- every traced command prints progress to stderr, flushed: `symkeys: [N s] tracing agent_logic.cpp (...)`, every
  30 s `compiling (N s): K functions started by c2, log M MB`, then `traced: log M MB; parsing` and `parsed 1
  function` (the symkeys command line only; tools that call `symkeys.trace()` stay quiet);
- only the functions `--func` selects are parsed (`parse(..., want=)`: each function's events run from its SymInit
  to the next and nothing carries over, so the Func is the one a full parse gives; run_tests checks it);
- `--trim` (with `--func` naming one function; with the filter above rarely worth it): the unit is traced without the file-scope definitions the function
  does not reach by name (tools/cheapunit.py's trim, the plan rwsweep's cheap units use), written with `#line` so
  every line keeps its number and `__FILE__` is the source's, compiled with `/I<the source's directory>` first. On
  tests/data/symkeys.cpp the export of `kinl`, `kx87` and `kthis` is the full unit's but for raw symbol and SSR
  pointers and event sequence numbers (run_tests symkeys_export_tests). On agent_logic.cpp it removes 202 of 283
  definitions, but the headers' inline members and the explicit instantiations still give ~800 functions. One
  difference there: c1xx numbers its temporaries across the unit, so 28 of 0x44eb00's 4121 symbols have other
  `$T<n>` names (`$T141575` for `$T177065`); every key, class, line, event and sort is the full unit's. Name such a
  symbol in an edit as the trimmed export prints it (or by `NAME@KEY`);
- `sites` / `levers --asm-vs` (opsites.py's bundle) parse only `--func` too and take `--trim`;
- c2trace.dll's pointer reads (`>` chains in a hook spec) no longer fault on the NULL page: a read below 0x10000
  fails without the access violation. Under wine each fault is a signal and an exception dispatch, 0.18 ms
  (measured: 20,000 in 3.7 s), and symkeys' `sortx` hook follows ~60 chains per event that end in a NULL pointer
  (`?` in the log): millions of faults on a big unit. Same values logged (exports of tests/data/symkeys.cpp and
  symkeys_nary.cpp identical on 13.10.3052; agent_logic's --trim export identical). Needs `uv run tools/c2trace.py
  install` per build (not yet run on the shared toolchains).

Measured on 0x44eb00 (13.10.3052, local wine, a loaded machine; the untraced compile of the unit takes 39 s):
the whole unit 3129 s before (246 MB of log, 1400+ functions; the parse of only the target 2 s), 542 s with the
DLL fix (the same export but for raw pointers), 687 s with `--trim` alone, 170 s with both. The fix and `--trim`
change no key; `--trim` changes the `$T` names above.

Also (tracer.md): `whatif --batch FILE|-` (one edit set per line, one load; stdin doubles as a persistent mode),
`levers --site LINE:A>B` (several wanted orders at once, below), and optimiser symbols as `$o<n>`: every symbol
made after the first OptFuncExpr is named by its rank among the optimiser's allocations (`$o34` = the 34th), which
an edit before it does not change while `$t<key>` would; `keys` shows those an operand sort depends on (`--phase
opt --all` all of them, with the c2 function that made them: `HshInsertEntry` value-numbering temps, `GdfInstrSdsu`,
`OptRebuildTuples`, `TupMakeTmpBinary`), whatif and compare follow them, and `levers --var '$o34'` targets one.
Their keys are replayed exactly; what is assumed is that the optimiser makes the same symbols after the edit.

**Addressing symbols and operands (13.10 feedback, wave S1).** Several symbols can share one name (the second field
view of a struct local: `_dir+0` keys 16 and 169; `keys` lists both). Anywhere a symbol is named (`whatif`, `levers
--var`, `swap:`, anchors) `NAME@KEY` picks the one with that key (`add:frame@_dir+0@169:1`, `--var '_dir+0@169'`); a bare
name still takes the first and now says so on stderr. In `--site` an operand is a substring of its printed text, or
`#KEY` (any operand with a symbol of that key), or `NAME@KEY`: `--site '*:_dir+0@169>_dir+0@16'`. `levers` writes
the anchor of a repeated name in that form itself, and no longer skips the second one. An unnamed subtree prints as
`(?h00c8 ..)`, its subtree hash (the weight's low 16 bits, stable for one export), and `--site '*:?h00c8>_a'` addresses
it. `sites` follows each optimiser temporary of an operand (`$o34`) with a `^` line: the c2 step that made it and the
line offset it was made for, with the source line's text when `--source FILE` (or the traced `<src>`) is given (the function's first line is the
traced one, else the first source line that declares its name) (`^ $o34: made by HshInsertEntry at line 5 (source 1263: ...), value-numbering temp`).
The step names are those of `keys --phase opt`; only the line is exact, not which sub-expression of it.

**Reader level and inline level.** `levers` tags every edit with where in the source it lives (`level:` line):
*reader* (a statement of the function itself, or the call statement of an inline helper), *inline xN* (inside a
helper's body: the edit is made in all N expansions at once, written `add:frame@_s@sq2#1:2|add:frame@_s@sq2#2:2|...`,
because a helper's body is one piece of source and no construct gives one expansion a different offset), *optimiser*
(value-numbering temps, section 8). An edit at the start of an expansion that has no caller statement before it (it
shares its call line with the previous expansion, or sits in another helper) has no reader-level construct and is
left out, with a count; `--per-expansion` brings back the old one-expansion-at-a-time edits (an offset between two
expansions of one helper in one statement exists only as such an edit: the M&B 0x49e9c0 dead end). `|` joins edits in `whatif` / `compare` too.

**The hash pool class (value-numbering temporaries).** `HshInsertEntry` makes the optimiser's value-numbering
temps from the hash pool (blocks of 32, no free list of their own; after the optimiser they are freed onto the
temp list, section 8.1). As a memory base they hash by `64*key`, so
through the `<< 8` of a memory operand only `key & 3` reaches the weight (`[$o key 8554+0]` h8025, 8557 h4025;
model: `KEYED_BASE` in symkeys.py); a reader temporary as a base may hash by its single definition, which only the
weight trees of 7.2 / 10.5 follow (every build: 13.00.9044, 13.00.9466, 13.10.3052 / 3077, 14.00, 15.00, 17.00; not
the Xbox 360 table). Edits: `add:hash@V:n` / `sub:hash@V:n` (V any symbol, `$o<n>` included: the n-th symbol the
optimiser made), and `levers` tries hash edits at the first value-numbering temp of every source line (for
`--match` over the whole function, since those temps come after any reader target; `--classes` picks the
classes). `compare` and `levers --match` name optimiser symbols `$o~k` (the k-th one a sort depends on), so a
hash-class difference now counts. Fallout 3 0x00806ab0 (work/scratch/f3/keywall/RESULTS.md): jp18 against best1
differs only in 3 value-numbering temps made at line offset 218 in best1; `whatif --from 806/jp18.keys.json
'add:hash@$o20695:3'` (the first hash temp of line 218) moves the site-1 temp `$o20956` from 8554 to 8557, the
key measured in best1, and flips exactly the four `[$o] * $T` crosses (lines 439, 513, 660, 734 = source 1191,
1265, 1412, 1486). It also flips 12 later sorts (lines 65-68, 167-202) whose `$o` temps (keys 13.6k-13.9k) the
three extra temps shift; in jp18 the same three temps are made later rather than not at all, so the edit that
stands for moving vDCrossE back is `add:hash@$o20695:3` plus a `sub:hash@..:3` where jp18 makes them. **[C keys;
I: which later sorts best1 keeps]**

`levers --match` and `levers --site` evaluate their edits in parallel (`--jobs`, default min(8, cores)) from the
allocator snapshot (`FastKeys`), and evaluate only one insertion point per equivalence class: two points with no
op of the edited class and no new block of 32 between them give every symbol the same key (exact; checked on 116
samples of 0x00806ab0, 0 differ). On 0x00806ab0 (94k events, 792 sorts) an edit costs about 0.1 s of CPU;
`levers --match jp18 --n 17,18 --classes frame` (664 edits after pruning) took 30 s on 8 workers, so 14 n values
with frame and tmp is a few minutes. On M&B Operation::execute (186k events, 1909 pass-2 sorts) `levers --site`
with three g_visitor_scene sites and `--classes glob --n 1,2,4,8 --depth 2`: 2029 points pruned to 1296 single
edits in 128 s, 120 pairs in 35 s more (a loaded machine), 187 edit sets satisfying all three; the wanted
direction in that run was a guess, not the original's.

**Several sites at once.** `levers --site '1260:(?g_visitor_scene>[$o' --site ...` takes the wanted order at N
sorts (A and B substrings of two operands as `sites` prints them), tries every single add/sub of the chosen
classes (`--classes`, default frame,tmp,glob; `--n`) at every insertion point before the last symbol the sites
depend on, then pairs (and with `--depth 3` triples) of the `--pool` best, and ranks by sites satisfied, then
other pass-2 orders flipped (computed for the best candidates only), then size; partial solutions are listed with
the sites they miss. The single evaluations replay only from a snapshot of the allocator before the edit up to
the last dependency (`FastKeys`, equal to the full replay on the M&B export).

Predictive mode is a replay of the traced stream with edits (add/sub n allocations of a class at a point, delete a
symbol, swap two first references); the sort model recomputes every two-operand weight whose hash depends on a key it
can follow (named leaves, field views, multi-def temps, member operands, the first two sources of a subtree; on
every build but Xbox 360 whole subtrees and single-definition temps through the weight trees, 7.2 / 10.5). `compare` and `levers --match` pair
the sorts of two compiles by opcode and operand set (the k-th sort of that set), not by visit order, which a flip
upstream changes (before this the table's first and last rows counted 788 and 131 pairs). Pure
source analysis is not attempted: the temp counts come from the reader and the optimiser. The cheapest input is one
traced compile (3-5 s for 0x00806ab0). Measured accuracy, prediction vs a traced compile of the edited source:

| edit (function) | keys predicted exactly | pass-2 operand orders predicted |
|---|---|---|
| 3 dead locals before `vC01` (0x00806ab0) | 468/468 (411 moved) | 794/794 (12 changed) |
| 15 dead locals before `vC01` | 468/468 (411 moved) | 794/794 (20 changed) |
| the decompiler's padded helper (16 locals in `EC`), as `add:frame@_r@EdgeCross#2:16` | 460/460 (191 moved) | 792/792 (4 changed) |
| swap first references of `left`/`right` (0x005c6320) | 239/239 | 133/133 (1 changed) |
| tests/data/symkeys.cpp (dead local in a function and in an inline helper) | all | all, on all four builds |
| 13.10 member operands: 6 unused parameters between `p` and `q` in `p->x * q->x` (`work/scratch/symkeys/mem1310/l0`, `l6`), as `add:frame@_p:6` | 5/5 | 1/1 (1 changed: `fld [q]` first, as the listing) |
| the same in `p->x * q->y + p->z * q->x` (`m0`, `m6`): the flip is the outer OPADD, through a second source `[p+0]` | 5/5 | 5/5 (1 changed) |

The edit is only as right as its translation of the source change: a construct that also adds temps or reorders
first references needs those edits too, and a different helper (another inline body) is not modelled (it changes which
symbols meet at the site). Sorts whose operands are deeper subtrees are taken as unchanged where no weight tree
covers them (none differed in the runs above). Keys made after the first OptFuncExpr (optimiser temps) are replayed with the traced stream, so they are right
only while the edit does not change what the optimiser makes.

## 6. Fallout 3

**0x00806ab0** (`FUN_00ea3d60`, 14 KB; draft fn3-test `work/806ab0/ba0.cpp`, copy in `work/scratch/symkeys/f3/806ab0`).
Baseline regdiff 28 (17 of them are the jump table, which every draft has). The only code difference is R11
(+0xa9b..+0xacf): in `fC01Dot = vC01.Dot(vDelta)` and `fC01Vel = vC01.Dot(vRelVel)` the x products come out with the
EdgeCross result first. `sites --line 293-294 --pass 2`:

| product | 1st (ours) | 2nd | original wants |
|---|---|---|---|
| x of fC01Dot | `$T5944+0.f4` (EdgeCross#2's return temp) key 4081, hash fe21 | `$T5942+0.f4` (p0 - center) key 3790, d9c1 | the other first |
| x of fC01Vel | `$T5944+0.f4` key 4081 | `_vRelVel+0.f4` key 3290, 9b41 | the other first |

So `$T5944+0.f4` needs a hash below 0x9b41: a key in 4096..5337 (past the 4096 wrap). The decompiler's padding (16
dead `int`s in a copy of EdgeCross) does exactly that: key 4161, hash 0822. `levers --match best1` (the padded draft,
which matches the original's code) over 5184 single edits: **exactly +16 frame allocations, made anywhere from the first
reference of `center` (switch case 1) to the read of EdgeCross#2, leaves 0 operand orders different from the matching
draft**; 15 or 17 leave 4-5, the same +16 earlier in the function leaves 8 or more, and no temp edit of 1-40 does it
(2 orders remain). Natural edits tried, each traced and diffed: the cross product of vC01 through
`FUN_00475280`, `Cross`, initialisation instead of assignment (vA-vE); the same for vC00 (vF, vG); `center` as a
copy (n1, +10 temps, no frame change), the switch's arrays declared in another order (n3, nothing moves), `center`
dropped (n4, -10 frame, other damage). None fixes the site without breaking another (vA/vC/vF/vG break a second site at
+0x1093, lines 440/514/661/735, the `[this+d] * $T` products in the FUN_00475280 crosses). **No natural fix found**;
what one must do is known: a +16 net frame-allocation change in that window (for example a ReworkPoint local or
temporary with its fields touched, about 6 each, in the switch cases), checkable in seconds with `compare --vs`.

**0x005c6320** (`SearchC::FUN_005c6320`, 3205 B; draft `work/5c6320/c8.cpp`). Baseline regdiff 48. The x87 order
sites are member-by-member products; their order is set by `(key(pointer) & 7) << 13`:

| src line | sort | 1st | 2nd |
|---|---|---|---|
| 3257 wedge | `left->y*right->y` | `[_left+..]` key 30 (mod 8 = 6, hash c0..) | `[_right+..]` key 29 (mod 8 = 5) |
| 3259 probe | `left->x*tangent->from.x` | `[_left+0]` key 30 | `[$t2232+0]` (address temp, key mod 4 = 0) |
| 3266-3267 ax/bx | `a.radius*tangent->from.x` | `[$t2114+0]` (mod 4 = 2) / `_a+12.f4` key 235 | |
| 3271 crossA | `first.x*delta.z` ... | `_c@V3C::V3C#3` key 872 | `_first+0.f4` key 363 |

Swapping the first references of `left` and `right` is predicted (and measured: 239/239 keys, 131/131 orders) to flip
exactly the wedge sort, and that makes the code worse (regdiff 52). The address-temp sites depend on reader temp keys
mod 4, i.e. on the number of reader temporaries before them; not pursued further here.

## 7. Other builds

| | 13.10.3077 / 13.10.3052 | 14.00 | 15.00.30729.1 |
|---|---|---|---|
| blocks of 32, four initial blocks, same order | yes | yes | yes |
| free lists | temp and frame only; SymFree puts every non-temp chain on the frame list | per class | per class |
| key order of the probes in tests/data/symkeys.cpp, c3.cpp | same (fewer field views: 13.10 makes one view per field read, no `b0` rest views; c2-made globals have no name) | | identical to 14.00 |
| replay exact | yes | yes | yes |
| operand-sort hash (OptHashNode) | same code shape; memory operand `fold(d) + opcode - 0x24a + (hash(base) << 8)` (3052 0x10753452: d +0x30, base +0x34) | | same |
| member operands in `sites` / `whatif` | `[_p key 2+0]`: base and displacement of a memory leaf, base of a subtree's second source | `([_p key 3+0] ..)` | as 14.00 |

Hooks are in the build tables (`"hooks": {"symkeys": {...}}`, `symkeys_*` options). 13.10's `SymNewEquiv` is inlined;
a probe at 0x10769fe9 names the views. 13.10's sort operands are memory leaves (no float to double conversion), not
subtrees as on 14.00; the trace's `MscMergeSort` exit has no room left (MAXSPEC 12), so the hook's entry logs for the
first two list members weight, kind, memory base key (+0x34 > +0x18 > +0x1c), displacement (+0x30) and the base key of
the second source, and the parser pairs them with the sorted operands by kind and weight (the sort is stable). The
model then moves a member operand's weight by `(hash(new) - hash(old)) << 8` (`<< 9` through a second source), as on
14.00. Probe `work/scratch/symkeys/mem1310/l0.cpp` (`return p->x * q->x;`) and `l6.cpp` (6 unused parameters between):
`sites` shows `[_p key 2+0] h4008` before `[_q key 1+0] h2008`, and in l6 `[_q key 1+0]` before `[_p key 8+0] h0008`;
`whatif add:frame@_p:6` on l0 predicts that flip and `compare --vs l6` scores 5/5 keys, 1/1 orders; the /FAs listings
change from `fld [p]; fmul [q]` to `fld [q]; fmul [p]`; the same on 3052. 13.10.3052 has the same hooks as 3077, found
by unique byte context and read side by side (port-1310.md section 16). Not modelled (as on 14.00): a member operand
whose base is an address temporary with one definition (`[t64+0]`, hash from its definition), except through the
weight trees of 7.2 (13.10.3077). **[C: runs; I: that no other 13.10 site creates views]**

### 7.1 What a global costs in keys (13.10.3077, probe tests/data/symkeys_glob.cpp) **[C]**

Measured as allocations per class against a function that names no global (Mount & Blade's measurements, each
checked; tests/run_tests.py checks the row on 13.10):

| construct (S a struct global, i a parameter) | global keys | frame keys | 14.00 |
|---|---|---|---|
| `(void)gs;` (bare mention) | 1 (the symbol) | 0 | same |
| `gi + i` (scalar global) | 1 | 0 | same |
| `gs.a` (offset-0 field) | 2: the symbol at first use + 1 view `+0` | 0 | same (`+0.i4`) |
| `gs.b` (field at offset 4); `gs.b + gs.b` | 3: symbol + 2 views `+4` (14.00: `+4.b0` and `+4.i4`) | 0 | same |
| `gs.m()` (member call) | 2: symbol + view `+0` | 0 | 1 (no view) |
| `gs.arr[i]` (variable index) | 2: symbol + view `+8` | 0 | same (`+8.b0`) |
| `gs.arr[3]` (constant index) | 3: symbol + `+8` + `+20` | 0 | same |
| `S* p = &gs; p->b` or `S& r = gs; r.b` | 1 (the symbol) | 1 (p / r) | 1 + a view made later |

So a field read through a pointer or reference local costs no global key beyond the struct's own one, and each
further field (offset, or array base) is one or two more global keys the first time it is named. Global keys come
from their own pool (class glob, blocks of 32) in first-reference order, so removing or adding globals before a
global moves its key by that many; the hash is periodic (rule 2): g_visitor_scene in Operation::execute was the
72nd global, key 4135 (`keys` on work/from-mb/lane_sib/base.cpp reproduces it), just past the 4096 wrap, so its
hash (04e2) is tiny and its operand sorts last in the four-operand adds above; a key just below 4096 hashes high
(4095: ffe1). Keys move by whole blocks of 32 when a block boundary is crossed (rule 6), so the number of globals
to remove is found with `levers`, not by subtraction. The constraint is function-wide and
coupled across sites, which is what `levers --site` is for.

### 7.2 Weights through subtrees on x86 (T33) **[C]**

OptLeftWeightTree has the 17.00 code shape on 13.10.3077 (0x1075d908), 14.00 (0x10bb64b0) and 15.00 (0x511037e0):
a source whose SYM (+0x18) has a single definition (+0x14) takes that definition's weight whole; a memory source
whose base (14.00 / 15.00 +0x2c, 13.10 +0x34) is such a leaf does too, then (14.00 / 15.00 only) the index (+0x30);
any other leaf count 1 (0 for kinds 7-9) | OptHashNode; a node SU / count as 10.5 (+7 kind 15, +5 an intrinsic, kind
19). OptHashNode: `opcode - B + Σ hash_i << (i & 7)` over the stored hashes (+0x10), memory `fold(d) + opcode - B +
(hash(base) << 8)`, B = 0x24a (13.10.3077), 0x274 (14.00), 0x2bf (15.00) (`symkeys_wt_op0`; 17.00 0x4f6). The
`sortx` hook of those three builds logs the same 69 words with their offsets (tuple: opcode +4, kind +8, weight
+0x10, sources +0x28, next +0; SYM +0x18: kind byte +4, definition +0x14, key +0x1c; 13.10's index fields repeat
the base, which its OptLeftWeightTree does not check), so the parser and model of 10.5 apply unchanged (kinds in
14.00's numbers). Every tree reproduces its recorded weights, so it is enabled on the three builds:

| build | input | pass-2 operands | trees ok | modelled before / after | the rest |
|---|---|---|---|---|---|
| 14.00 | tests/data/symkeys.cpp, symkeys_nary, symkeys_hash, symkeys_glob | 437 | 437 (460 instruction nodes: hash and SU / count all) | 208 / 370 | 67 constants |
| 15.00 | the same | 437 | 437 (460) | 208 / 370 | 67 constants |
| 13.10.3077 | the same | 426 | 426 (236) | 225 / 359 | 67 constants |
| 14.00 | Fallout 3 0x005c6320 (work/scratch/symkeys/f3/5c6320/c8.cpp; keys 6 504/6 504 as before) | 266 | 264 | 160 / 188 | 76 constants, 2 calls' subtrees (SU9) not reproduced: fixed as before |
| 14.00 | zlib 1.2.1, the 12 library .c files | 5 934 | 5 934 (1 259 instruction nodes) | 2 563 / 3 821 | 2 113 constants |
| 15.00 | the same | 5 950 | 5 950 (1 263) | 2 564 / 3 836 | 2 114 constants |
| 13.10.3077 | the same | 5 847 | 5 847 (1 216) | 3 063 / 3 768 | 2 079 constants |
| 14.00 | Fallout 3 0x00806ab0 (best1.cpp; keys 48 486/48 486) | 1 588 | 1 588 (1 543) | 904 / 1 427 | 161 constants |

What-if against compiles: sub.cpp /DPAD as `add:frame@_v:30` (tests/data/symkeys_subtree_x86): every pass-2 sort
weight predicted, 26 of 26 on 14.00 and 15.00 (old model 23), 25 of 25 on 13.10.3077 (old 24); orders 26/26, 25/25
(1 really changed, predicted). Fallout 3 0x00806ab0, ba0.cpp against pk3 / pk15 (3 or
15 dead locals before `vC01`, section 5's rows) as `add:frame@_vC01:3` / `:15`: every pass-2 sort weight tuple predicted,
794 of 794 both (old model 516 and 507); orders 794/794 (15 and 20 really changed, all predicted);
keys 711 / 709 of 712 (the misses are optimiser temporaries, section 5).

On 13.10.3077, 13 operands of symkeys_hash.cpp differ from the old model under a key shift: `[$o83 key 167+..]`
second sources taken as a hash-class base (64*key through `<< 9`) are single-definition temporaries, whose
definition the tree follows.

**13.10.3052, 13.00.9466, 13.00.9044.** OptLeftWeightTree read on each (3052 0x107701d4, 9466 0x1070eea3, 9044
0x1071fd83) next to 3077's, with its SU / count helper (3052 0x1077025e, 9466 0x1070e30b, 9044 0x1071f734: the same
loop, +7 kind 15, +5 kind 19 in 14.00's numbers, count 0 for kinds 7-9) and OptHashNode (`sub ax, B`: 3052 0x24a,
9466 0x248 = 3077's minus 2 like every pseudo-opcode, 9044 0x247; memory `fold(d) + opcode - B + (hash(base) << 8)`).
3052 is 3077's code byte for byte (index words repeat the base). 9466 and 9044 differ in one rule: a memory source
takes its base's definition's weight only when the index (9466 +0x38, 9044 +0x34) is absent or a single-definition
leaf too (9466 0x10710b4e..0x10710b9e, 9044 0x1071fe2d..0x1071fe78); otherwise OptHashNode hashes it, the base by its
definition, which the parser leaves unfollowed (`unk`). Build key `symkeys_wt_idx: "both"`; the sortx index words
read the index there. In every input below no pass-2 memory source had an index (the case never arose), so the
rule is code-read only. 9044's layout (weight +0xc, sources +0x1c, leaf SYM +0x14, memory base +0x30, displacement
+0x2c) goes into its 69 words (work/port1300/mktable9044.py `WTX`); 9466's are 3077's with the index at +0x38
(work/port9466/mktable9466.py); 3052's are 3077's at its address. Traced on a RunPod CPU pod (tools/pod), zlib 1.2.1
the official sources (inflate.c without the game patch used in the rows above):

| build | input | pass-2 operands | trees ok | instruction nodes (hash, SU / count) | modelled before / after | the rest |
|---|---|---|---|---|---|---|
| 13.10.3052 | tests/data/symkeys.cpp, symkeys_nary, symkeys_hash, symkeys_glob | 426 | 426 | 236 / 236 | 225 / 359 | 67 constants |
| 13.00.9466 | the same | 426 | 426 | 237 / 237 | 225 / 359 | 67 constants |
| 13.00.9044 | the same (6 functions in symkeys.cpp) | 364 | 364 | 208 / 208 | 189 / 310 | 54 constants |
| 13.10.3052 | zlib 1.2.1, the 12 library .c files | 5 881 | 5 866 | 1 223 / 1 223 | 3 072 / 3 780 | 2 086 constants; 15 fifth operands of five-operand sorts (no record) |
| 13.00.9466 | the same | 5 911 | 5 896 | 1 225 / 1 225 | 3 087 / 3 810 | 2 086 constants; 15 fifth operands |
| 13.00.9044 | the same | 5 315 | 5 308 | 1 015 / 1 015 | 2 864 / 3 404 | 1 904 constants; 7 fifth operands |

Every recorded tree reproduces (hash, SU and count at every node), so the trees are enabled on the three builds.
What-if against traced compiles: sub.cpp /DPAD as `add:frame@_v:30`: 25 of 25 pass-2 sort weights on each (old
model 23; the same script gives 23 on 3077's fixture), keys 55/55, orders 25/25 (1 really changed, predicted).
zlib dead-local variants as 10.5's (1, 3 at the top of adler32 and longest_match, 6 / 30 inflate_fast, 5 / 17 inflate,
2 / 7 compress_block, 3 / 5 send_tree; `add:frame@<first local>:n`, 12 compiles per build): weights 1 666 / 1 666
(3052, 9466; old model 1 454) and 1 656 / 1 656 (9044; old 1 446), keys 548/548 (9044 540/540), orders 1 666/1 666
(1 656/1 656), 2 really changed (inflate +17), both predicted. Fixtures tests/data/symkeys_subtree_x86/*.13.10.3052,
*.13.00.9466, *.13.00.9044 (run_tests symkeys_subtree_x86_tests).

## 8. The optimiser's value-numbering temps (hash class)

Probes `work/scratch/hashkeys/` (`p1.cpp`..`p4.cpp`, `pr.py` prints per function the hash temps made in the walk
(MW), in the assignment tail (AS) and later (LT), and whether the code is the same; `hk.py` lists each one with
the pass that made it), regression file `tests/data/symkeys_hash.cpp`. `keys --phase opt --all` now shows the
phase as `@HshInsertEntry@12/walk`, `/assign` or `/later` (hooks `hshwalk`, `hshasg` on every build).

### 8.1 When a value-numbering temp is made (14.00, code read; the other builds by trace, 8.3)

1. **One walk over the whole function.** `HshBuildTable` 10b5eb30 (GlobalOptimize step 3g, opt.md section 1)
   follows the tuple list from the first block (`[[FUNC+8]]+0x1c`, layout order at that time, i.e. after dead-store
   removal, single-use copy propagation, unrolling and branch folding) to the end, and per tuple: **[C]**
   - first its memory operands (tuple flag +9 bit 0): every `[base+d]` operand (kind 5/6) among the sources
     (+0x28), then the destinations (+0x2c), gives an `OPBASED (base value, d)` entry, and the operand's symbol
     (+0x18) becomes that entry's temp. This is the `[$o key K+0]` base of the operand sorts;
   - then the tuple itself, by kind (+8): an expression (kind 13) without side effects
     (`TupQuerySideEffectHelper`) becomes `TupMakeHshSym` → `HshEnter(opcode, operand value numbers)`, and its result
     temp is replaced by the entry's temp (`HshFixDst` 10b5f0f0 frees the reader's temp). `OPSUB x, K` is first
     rewritten `OPADD x, -K`. `OPARG`: nothing. `OPCMP` feeding a branch: `HshCompareAssertion` 10b5f0a0 makes the
     entry of the branch's condition (OPLT, OPGE, ...). A call of a pure intrinsic (`fabs`; intrinsic attribute
     0x20) gives an `OPLOCAL` entry for its argument list (`HshEnterArgList` 10b5f230) and one for the call. Other
     calls, stores, branches, labels: nothing.
2. **Then the assignment tail.** After the walk the same list is walked again and every `OPASSIGN` goes through
   `HshEnterAssign` 10b5f4d0 (an entry per assignment of a value to a variable). So all assignment entries of the
   function are numbered **after every walk entry** of the function. Then `HshBuildKillLists`. **[C]**
3. **An entry is new only when no equal one exists**: same opcode, type and source value numbers
   (`HshGetKey` 10b5f9b0 hashes `(opcode & 0xfff) + type + Σ leaf values` mod 101; `HshGetLeafVal` 10b5f940: a
   variable or temp is its SYM key, an integer constant its value; `HshFindEntry` 10b5fa00 compares). This is
   lexical: by symbol, not by the value it holds (an assignment in between does not make `a + 1` a new entry; the
   kill lists decide what is available). Hence per expression kind: **[C: code; probes p3]**

   | expression | temps |
   |---|---|
   | variable, parameter, constant, a global read directly (`gi`: a direct memory leaf) | none |
   | `a + b`, `a * b` (any operator, first occurrence; commutative operands ordered) | 1; repeated (`(a+b)*(a+b)`, a common subexpression, a compare spelled `b > a`): 0 |
   | `*p` | 2: `OPBASED [p+0]`, `OPLOAD` |
   | `p[1]` | 3: `OPADD p, 4`, `OPBASED`, `OPLOAD`; the same load again: 0 |
   | `a < b` feeding `if` | 1 in the walk (the branch condition) + 1 later (GdfInsertAssertions: the other arm) |
   | float arithmetic on 14.00/15.00 | each float→double `OPCONVERT` of an x87 operand is an entry (13.10 has none: fewer temps) |
   | parentheses around a float expression that is not a bare variable or load | 1 `OPPAREN` per pair (`/fp:precise` keeps them); none for ints |
   | `(float)fabs(x)` | `OPPAREN` of x, convert, `OPLOCAL`, the intrinsic, convert, parens of the call expression |
   | an inline helper's body | as if written at the call: its parameters are substituted before (the caller's value numbers), its locals give assignment entries |
   | dead code, `(void)(a + b)`, a dead local, `x + 0` | none (gone before the walk) |
   | a CSE candidate that is later not used, a value later folded | counted: the walk sees everything that reached it |
   | a single-use named local (`int c = a + b; return c;`) | none (propagated before the walk) |
   | a local used twice; `gi = c` | +1 assignment entry per assignment |
   | a `const T&` bound to a temporary | +1 walk, +2 assignment entries |

4. **Later passes add more**, all after the walk and its tail: `GdfInsertAssertions` 10b35240 (assertions on
   branch arms), the propagation sweeps (`GoptOptimizeBlock` → `GoptRehashLexicalHelper` 10b50900: a new entry for
   every expression and assignment copy or constant propagation rewrote; `GoptRehashMemRefs` 10b50630: `OPBASED`
   for rewritten memory operands), the loop phase (`LoptInit`, `LoptMakeIVorRC` induction values,
   `LoptReplaceInductionVariable` 10b42f50 calls `SymMakeHashVar` itself), `GoptRemoveAssumes`. A loop typically
   adds 10-16 such temps (p3 `i0_v20`). In 0x00806ab0 (j1): 6242 = 2633 walk + 374 tail + 3235 later
   (assertions and sweep 1 about 2700, the loop phase about 450; `hk.py --sum`). **[C: trace]**
5. **Pool and freeing.** `HshInsertEntry` 10b5f880 → `SymMakeHashVar` 10bef720 → `SymAlloc` kind 15: class hash,
   its own blocks of 32, no free list, so **key mod 32 = the temp's rank among the function's hash temps, and
   key & 3 = (number of hash temps made before it) mod 4**. `SymMakeHashVar` then sets the SYM's kind byte to 3
   (temporary). After the optimiser's last one, `GoptCleanUp` / `HshFreeSymsAndLeafTuples` 10b5ea60 free nearly all
   of them, and because of that kind byte they go on the **temp** class's LIFO list: the temporaries of pass 2
   (the OptFuncExpr of PreLowerGlobalOpts) are handed those keys. 0x00806ab0: 6198 of 6242 freed, 8985 temp
   allocations reuse a hash key. **[C: code, trace; replay exact]**
6. **Per statement and per block nothing is reset**; the table is per function (`HshInit`). A statement's temps
   are its distinct new values in tuple order; a block's are its statements'.

Consequences for steering:
- A walk temp's key depends on the walk entries before it in tuple order (and on the class's blocks, i.e. only on
  that count); an assignment-tail or later temp depends on the **whole** walk of the function and the tail before
  it. In 0x00806ab0 the four `[$o] * $T` cross sites (source 1191, 1265, 1412, 1486) are walk temps
  (`OPADD this, 8`, the address of a member); the sorts of lines 65-68 and 167-202 that a +3 also flips use later
  temps (keys 13.6k-13.9k).
- One more temp at a point moves every later hash key by one, later temps included, and with them the pass-2
  temporaries that reuse freed hash keys. To move only a range, compensate after it, **exactly** (net 0, not
  0 mod 4): 0x00806ab0 with +3 in the window and +1 after it (`c3`, net +4) still had two x87 differences (a
  temporary key in two radius products), +3 / −3 (`x5`) has none.

### 8.2 Levers (code-neutral constructs, measured with pr.py on all four builds)

| construct (at the statement where the temps should come) | 14.00 | 15.00 | 13.10.3077 | 13.10.3052 | code |
|---|---|---|---|---|---|
| one more pair of parentheses around a float subexpression that is not a bare variable or load: `((A) + (B))` for `(A) + (B)`, `d + (m * v)` for `d + m * v` | walk +1 | +1 | +1 | +1 | same (all builds) |
| two / three more pairs `((e))`, `(((e)))` (nested pairs are new values each) | +2 / +3 | same | same | same | same |
| parentheses around a variable, a load, an `int` expression | 0 | 0 | 0 | 0 | same |
| one pair fewer around a product in a sum, `(a * b) + c` → `a * b + c`; both products in `(e0 * f0) + (e1 * f1)` | −1; −2 | same | same | same | same (13.10: `d + m*d` shape 2) |
| `(float)` cast of a float expression | +1 | +1 | +1 | +1 | same |
| a float sum computed into a `double` local, then `(float)` | +1 | +1 | +3 | +3 | same |
| an inline `float Abs(float f) { return float(fabs(f)); }` instead of `(float)fabs(x)` | +2 per use (p2), +3 (p4) | same | +1 | +1 | same |
| parentheses around an inline call's result `(a.Dot(b))` | +1 | +1 | +1 | +1 | 14.00/15.00: shape 2; 13.10 same |
| a `bool` flag for a float compare (`bool hit = d > r; if (hit)`) | walk +1, tail +2, later +1 | same | same | same | same |
| a reference or pointer alias (`const V& aa = a;`, `const V* pb = &b;`) or a copy of a float parameter used in the compares | tail +1, later +15..+34 | same | tail +1, later +9..+26 | same | same (14.00/15.00) |
| a call's result kept in a local, `L* h = get(k); head = h; if (h->count == 0) use(head);`, instead of stored in the member and read back, `head = get(k); if (head->count == 0) use(head);` (tests/data/symkeys_member.cpp; the function's totals) | −3 (one read back), −11 (two); frame +1 | same | same | same | same |
| dead expressions, dead locals, folded constants, a compare spelled reversed, a repeated spelling of a value | 0 | 0 | 0 | 0 | same |

The parenthesis rows are the cleanest: they add or remove exactly one walk temp at that statement and nothing
else (no frame, temp, global key; `whatif` can follow them as `add:hash@$oN:k` / `sub:hash@$oN:k` with `$oN` the
first value-numbering temp after the statement). `levers` prints these constructs for hash edits and says
whether the point is in the walk, the assignment tail or later (`/walk`, `/assign`, `/later`).

### 8.3 Other builds

| | 14.00 | 15.00.30729.1 | 13.10.3077 | 13.10.3052 |
|---|---|---|---|---|
| `HshBuildTable` | 10b5eb30 | 510ad6a0 | 107637f3 | 107a556f |
| `HshEnterAssign` | 10b5f4d0 | 510ae0d0 | 107617b5 | 1076f051 |
| `HshInsertEntry` | 10b5f880 | 510ae4a0 | 10761516 | 1076eecc |
| `SymMakeHashVar` | 10bef720 | 5113e460 | 107615bc | 1076ed2c |
| `HshGetKey` / `HshFindEntry` | 10b5f9b0 / 10b5fa00 | 510ae5d0 / 510ae630 | 10761253 / 10761176 | 1076ec25 / 1076eb09 |
| `GdfInsertAssertions` | 10b35240 | 51081f10 | 10762ea1 | 1077ea99 |
| `HshFreeSymsAndLeafTuples` | 10b5ea60 | 510ad5d0 | 107950e4 | 10798dd0 |
| walk, tail, later; kind 15, own blocks of 32, key mod 32 = rank; freed keys reused by temps | yes (code) | yes (trace) | yes (trace) | yes (trace) |
| counts per construct (8.2, tests/data/symkeys_hash.cpp) | | = 14.00 | = 14.00 except no float→double converts (fewer temps per float expression) and the `double` local / Abs rows | = 3077 |

Addresses from the PDB indexes (`work/index/*/c2.dll.csv`); on 15.00 and 13.10 only the behaviour was traced
(hooks at these addresses; every probe gives the same walk / tail / later split as 14.00), the code was read on
14.00. **[C: 14.00 code; others trace]**

### 8.4 Fallout 3 0x00806ab0: the three temps found in the source

j1 (vDCrossE before the switch, jumps right) needs, against best1, **+3 walk temps from vC00's statements to the
vC10 cross and −3 before the end of the walk** (best1 has the `??_H` loop's 3 temps right after vC00 and not at
the switch), plus the +17/18 frame keys. Measured with `work/scratch/hashkeys/ev806.py` (site ranks mod 4, walk
and total counts; regdiff), variants in `work/scratch/hashkeys/806/`:

| on jp18 (frame part by padding) | sites (Δ mod 4) | walk / all | regdiff | bcmp |
|---|---|---|---|---|
| jp18 | 0 | 0 / 0 | 45 | |
| +1 paren at each of the C00, C01, C02 radius lines (`radius = ((..) + (..));`) and +1 at C22's (`c3`) | 3 | +4 / +4 | 25 | 6 instructions (two radius products) |
| the same three, and at C22: no parentheses around the two products of `radius` and around `(maxTime) * (fC22Vel)` (4 uses) (`x5`) | 3 | 0 / 0 | **17** | **0 of 4406 differ** |
| x5 on j1 (no padding) | 3 | 0 / 0 | 39 (from 67): the frame sites | |

The source change (jp18 → `806/jp18_x5.cpp`; j1 → `806/j1_x5j1.cpp`, the same lines one earlier):

```
-    radius = (pExtents[1] * (float)fabs(axE[2][0])) + (pExtents[2] * ReworkAbs(axE[1][0]));
+    radius = ((pExtents[1] * (float)fabs(axE[2][0])) + (pExtents[2] * ReworkAbs(axE[1][0])));
     (the same for axE[..][1] (C01) and axE[..][2] (C02))
 ...
-    radius = (pExtents[0] * (float)fabs(axE[1][2])) + (pExtents[1] * ReworkAbs(axE[0][2]));
+    radius = pExtents[0] * (float)fabs(axE[1][2]) + pExtents[1] * ReworkAbs(axE[0][2]);
-                if ((fC22Dot) + ((maxTime) * (fC22Vel)) > (radius))
+                if ((fC22Dot) + (maxTime) * (fC22Vel) > (radius))
     (and the other three `((maxTime) * (fC22Vel))` of the C22 block)
```

So the hash part has a natural form: the window's radius sums are written with one more pair of parentheses
and the C22 block with fewer, i.e. the macro bodies were parenthesised differently. The frame part (+17/18
between case 1's `center` and the vC01 cross) is still the padding: on j1+x5 pads 17-20 give regdiff 16,
16 gives 28, 15 gives 52. Tried and rejected (code changes): reference locals in `Dot` and `EdgeCross`
(`d_*`: 70-141), more locals in the hit-point blocks of the switch (`m_*`: 101-338), float locals in EdgeCross
(`j1x5_E*`: 34 and worse).

**Model gap.** `compare --from jp18.keys.json` with the c3 placement as hash edits predicts all 794 orders of
best1; the compile differs in two radius products. Their operands are subtrees whose weight comes through a
chain of hash temps (paren, convert), which the model takes as unchanged (section 5). For hash edits, `whatif`
narrows the search; a compile decides. Measured against the traced x5 (`806/jp18_x5.keys.json`), x5 written as
edits on jp18 (`add:hash@$o20731:1 add:hash@$o20838:1 add:hash@$o20916:1 del:$o21406 del:$o21408 del:$o21415`,
the three new parens and the three dropped ones): 736 of 738 pass-2 orders predicted (4 of the 6 that really
change); of the 251 symbols whose key moved only 18 exactly, because the optimiser's own symbols after the edit
are not the same ones (`$o~k` pairing). **[C: compare run]**

## 9. Open

- Natural constructs that give exactly +16 frame keys in 0x00806ab0's switch were not searched exhaustively.
- Whether frame-slot seeds and Color ties follow keys anywhere else than through GLOBREG numbering: not checked.
- n-ary sorts: the fifth and later operands of a list are not logged (shown by kind; such a sort is not
  re-sorted). The input order of a list is not traced, so operands that end with equal weights are taken in the
  traced order.
- 13.10: the `free2` probe is the only path for non-temp frees seen. Member operands based on single-definition
  address temporaries (`[t+d]`) are followed through their definition on every build (weight trees, 7.2 and 10.5;
  13.10.3052, 13.00.9466 and 13.00.9044 since the tree hooks of 7.2).

## 10. cl 17.00 x64

The x64 cross compiler (cl 17.00.61030 x86_amd64, `--c2 17.00` / `C2_BUILD=17.00`, table
`tools/c2builds/17.00.61030-x64.json`, generated by `work/port1700/mktable.py`; DLL layout docs/c2/port-1700.md).
`keys`, `sites`, `events`, `whatif`, `compare`, `export` and `levers` run unchanged on its traces; what differs is
in the build table (`hooks.symkeys` and the `symkeys_*` keys) and in parser switches those keys turn on.
**[C]** unless marked.

### 10.1 Hooks (`hooks.symkeys`)

| role | 17.00 VA | function | logged |
|---|---|---|---|
| init | 10093940 | `SymInit` | new table (per worker thread, see 10.2) |
| alloc | 100a8c60 | `SymAlloc` entry/exit | kind in cl, line offset (TLS+0xdcbc, the word `Tuple::CompleteInstr` copies to tuple+0x20), 16 stack words; key (+0x20), SYM |
| free | 10060f1b | `SymFree` chain loop | member key, head kind byte `[ebp-1]` |
| free2 | 100906bd | `SymGarbageCollection` (SymFree inlined) | member key (edi), head kind (ecx) |
| free3 | 100ab747 | `OptPureExpr` (inlined) | ecx, edx |
| free4 | 100a9310 | `OptRebuildTuples` (inlined) | esi, eax |
| free5 | 1009e087 | `LsraProcessIntervals` (inlined) | ebx, ecx |
| uservar | 100a8210 | `SymMakeUserVar` | SSR name `[ecx+4]`, SSR (ecx), FE key (+0x28); SYM |
| equiv | 1018a390 | `SymNewEquiv` | sym, root (+0xc), offset (s2), root's offset (+0x28); view, type (+0), size (+0x24) |
| splice | 100ba7b0 | `InlineInlinee` | callee name (call tuple s3, src +0x30, code leaf +0x24 = SSR, name +4), line (+0x20) |
| getinl | 10094f00 | `GetInlinee` | the same from CANDIDATES (ecx) +4 |
| read | 10126e20 | `RdrReadProc` | nested = an inlinee |
| opt | 100a74b0 | `OptFuncExpr` | `tdccc>0>0>4$` (CurFunc is in TLS) |
| gc | 10090610 | `SymGarbageCollection` | |
| hshwalk / hshasg | 100a4b80 / 100d8d20 | `HshBuildTable` / `HshEnterAssign` | |
| pool | 10093a80 | `SymAllocPool` exit | first key of the block (`eax>4>0x20`) |
| sort | 1016ede0 | `MscMergeSort<Tuple>` called from 0x100ac143 (`symkeys_sort_ret` 100ac148) | node edi: opcode (+8), line (+0x20); per operand kind (+0xc), weight (+0x18), leaf key (+0x24>0x20), first source kind / key; the two displacements (+0x38); per operand the def tree of a temp (18 words, below) |
| sortx | 100abf60 | `OptLeftWeightTree` exit | sources of the first two operands (memory: base +0x30, displacement +0x38); then, at every call, the node and its first four sources with their definitions (69 words, weight trees: 10.5) |
| sort3 | 100ac148 | probe at the sort's return | third and fourth operands, fifth one's kind |
| (skip) | 100a8bc0 / 100a7370 / 100a7410 : 5, 100a7260 : 7, 100cec10 : 4 | SymMakeTmpReg / SymMakeTmpVar / SymMakeHashVar, Tuple::MakeTmpReg, Tuple::MakeTmpVar | forwarders between SymAlloc and the creator |

Every hook has 6 or more bytes of whole instructions and no branch into them (`work/port1700/hookchk.py`). The
operand sort is the same: OptLeftWeightTree (0x100abf60) sorts the source list of a commutative pseudo-opcode
(OPADD .. 0x540, opcode - 0x52c through the table at 0x100ac2a0) with `OptCmpHashVal`; the weight is
`SU << 24 | count << 16 | hash` at operand+0x18, and OptHashNode (0x100ac8c0) has 14.00's formulas: a named leaf
`((k & 0x7ff) << 5) ^ (k >> 11)` of the folded key, a temporary of kind 3 without a single definition `k << 6`, a
memory leaf `fold(d) + (opcode - 0x4f6) + (hash(base) << 8)` (= `d + 8 + ...`, as 14.00), an instruction
`Σ hash(src_i) << (i & 7) + opcode - 0x4f6`. So `symkeys_*` hash code and `op_weight` apply as they are.

Commutative intrinsics are sorted too, by the same call. A node outside the OPADD range whose kind (+0xc) is 0x12
(an intrinsic) is looked up by its intrinsic number (+0x48) in `Intrin_attrs` (0x102e7678, 24-byte entries, filled
at load: all zero in the file); flag `0x800000` set takes the MscMergeSort at 0x100ac143 (OptLeftWeightTree
0x100ac054 -> 0x100ac264). Their weights follow the instruction formula (OPARG 0x50d: +0x17, OPINTRINSIC 0x553:
+0x5d; a peer's measurement on Fallout 4). Traced (2026-11-28, `sites`, one function each): `_mm_and_ps`,
`_mm_or_ps`, `_mm_and_si128`, `_mm_add_ps`, `_mm_mul_ps` give an OPINTRINSIC sort in pass 1 and 2; `_mm_sub_ps`
and `_mm_andnot_ps` give none. **[C]**

The operands of such a sort are temporaries: each argument is an `OPARG x` whose result temp the intrinsic reads, and
a temp with a single definition (SYM +0x18) hashes by that definition. So an operand's weight is
`h(x) + 0x17` (OPARG of a leaf), and an intrinsic nested as an argument gives `OPARG(OPINTRINSIC(OPARG y, OPARG z))`
= `(h(y) + 0x17) + 2*(h(z) + 0x17) + 0x5d + 0x17`: h(arg0) + 2*h(arg1) + 0x74 over the two OPARG weights, as
c2scope issue #2 writes it (m key 9, b key 6: 0x137 + 2*0xd7 + 0x74 = h0359). The `sort` hook logs, after its 14 words, 18 more per
operand (DEF_FIELDS in symkeys.py): the def's opcode (`+0x24>0x18>8`), its first source's kind, key and weight, that
source's own def opcode (OPINTRINSIC when nested), and per argument of that intrinsic (two) kind, key, def opcode and
the def's first source kind, key and weight, then a third argument's kind (an intrinsic with more than two: not
modelled). The parser builds a def tree per operand (`tree` in the export): `sites` prints the symbol behind the temp,
the temp in braces (`b (key 6) {t77}`; a nested arm `(m key 9, b key 6) {t132}`), `op_weight` hashes the tree with
the new keys (only when the tree reproduces the recorded hash with the old keys; else the weight stays fixed), and
`compare` / `--match` name such operands by their leaves. Two things the probes showed:

- The SYM pointer of a nested intrinsic's second argument, read through the temps' def pointers at the outer sort,
  is sometimes stale (the leaf's +0x24 is no SYM: its "+0x20" reads back the pointer itself); the leaf's own weight
  (+0x18) is right, and a named leaf has a one-to-one hash (h16 on 16-bit keys), so the parser takes the live frame
  or glob symbol of that hash. An argument of a sorted inner intrinsic takes its tree from that sort's operand (logged
  when it was sorted).
- A sorted inner intrinsic hashes its sources in the sorted order, not the source order: `_mm_and_si128(a, m)` with m
  above a sorts `m, a`, and the outer `_mm_or_si128` operand for it is `h(m) + 2*h(a) + 0x74` = h0219, not the h0259
  of the written order (tests/data/symkeys17_intrin/sse_intrin_order.cpp). The model re-sorts such an inner
  intrinsic with the new keys (its own sort event, `sev` in the export) before hashing the outer one.

Measured on the issue's probe (tests/data/symkeys17_intrin/sse_intrin_sort_probe.cpp, `/TP /O2 /GS- /MD /GR`,
exports base.json / flip.json; DovaSinS's output reproduced): `whatif swap:b,a swap:y,x` predicts 10 pass-2 flips,
the 9 `a`/`b` and `x`/`y` sites and the outer nested select, with the inner `and(m, a)` kept (m still outranks a);
`compare --vs flip.json` 25 of 25 pass-2 orders, 10 really changed, 10 predicted, keys 27 of 27. The order probe
with m declared first (`/DM_FIRST`, `swap:m,a`): 7 of 7 pass-2 orders (1 changed, predicted) and all 18 OPINTRINSIC
operand weights of both passes predicted exactly, the nested arms of pass 1 included; `levers --site '11:a>m'` finds
`swap:m,a` first. On non-intrinsic code nothing changes: no operand of symkeys.cpp, symkeys_nary.cpp or ncol/fp.cpp
gets a tree (the OPARG temps appear only in intrinsic sorts). Since T33 the weight trees of 10.5 cover these operands
too (and take precedence when they reproduce the recorded weights); `tree` still names them in `sites` and `compare`. run_tests symkeys17_intrin_tests; the Rust engine has
the same model (tests/symkeys_rs_diff.py covers the fixtures). Not covered: more than two arguments, a nesting whose
inner intrinsic is the OPARG's source directly (kind 13) rather than through a temp, and naming the intrinsic itself
(the arm is printed as its leaves, `(m key 9, b key 6)`).

### 10.2 Where the x64 key allocator differs

| | x86 (14.00 / 15.00) | 17.00 x64 |
|---|---|---|
| where the table lives | globals | `[TLS+0x11534]` of the compiling thread: +0 next key, pools +0x18 frame, +0x1c glob, +0x20 hash, +0x24 tmp, +0x28 other; free lists +0x30 frame, +0x34 glob, +0x2c tmp, +0x38 other |
| threads | one | each function is read, optimised and compiled on one of the 4 workers; every worker has its own table and SymInit per function. The parser splits the log by `# thread N` and orders functions by their SymInit |
| block size | 32 SYMs | 32 (SymAllocPool: 0xc8c bytes = 12-byte header + 32 SYMs of 0x64; keys numbered from +0 at block creation) |
| initial blocks | frame 0-31, glob 32-63, tmp 64-95, other 96-127; key 0 a dummy | the same; key 0 is SymInit's `SymAlloc(4)`, marked free (kind 0x10) but on no list; the hash pool is taken at the first hash temp |
| kind → class | table 0x10bef395 | the same (0x100a900d: 0-3, 6 tmp; 4, 5, 13 frame; 7, 8 glob; 9-11 other; 15 hash) |
| free-list choice | head kind - 3 through 0x10bef44c (6: none) | head kind byte: 3 tmp, < 6 frame, 6-8 glob, else other (`symkeys_free_by: "kindmap"`, `symkeys_free_map`); the inlined copies use a jump table with the same classes for 3-11 (6 there is a null entry, never reached) |
| free-list order | LIFO per class | LIFO per class (the SYM's +0x2c links the list) |
| where frees happen | SymFree | SymFree plus four inlined copies of its loop (free2..free5 above). Without them the replay failed: 35 of 61 keys of `S::meth` in tests/data/symkeys.cpp, 28 of 49 of `kparams` |
| pass 1 / pass 2 | OptFuncExpr twice | the same (pass 2 after HshBuildTable and SymGarbageCollection) |
| reader globals | first reference | the same, then at the end of the reader `DummyGlobal` and `DummySafeGlobal` take the next two glob keys in every function (32, 33 in 104 of 168 functions measured) |
| temporaries | | OptPureExpr makes a temp per pure tree and frees it at once (three allocations of the same key in a row are common); OptRebuildTuples, GdfInstrSdsu and the hash pool's frees (to the tmp list, as 8.1.5) as on x86; LsraProcessIntervals frees after pass 2 |
| SYM record | key +0x1c (il_sym.md) | 0x64 bytes: type +0, SSR +4, kind +8, root SYM +0xc, chain next +0x10, single definition +0x18, key +0x20, size +0x24, offset +0x28, free link +0x2c |
| tuple kinds in the sort | an instruction operand is kind 13 | kind 12 (x64 has one leaf kind fewer, mask 0xffe): raw kinds >= 12 are shifted up by one (`symkeys_kind_shift: [12, 1]`) |
| memory operand of a sort | a subtree's source | often the leaf itself (no float to double conversion): its base sits at +0x30 like a source list, so the sort's "first source" fields are the base (read so when `symkeys_kind_shift` is set); its displacement is logged separately (`symkeys_sort_disp`) |
| field view offset | relative | SymNewEquiv's offset is the absolute one; the name uses offset - root offset (`symkeys_equiv_rel`) |
| names | `_x` (C decoration) | as c2 has them: `x`, `this`, some C symbols with a scope suffix (`val$1`); a c1xx temporary without a name is `$T<fekey>` as before |

Rules 1-7 of section 0 and the construct table of section 4 hold on the probes measured (tests/data/symkeys.cpp:
parameters in reverse, `c:1 b:2 a:3 r:4 q:5`; an unused local takes no key, an initialised dead one does,
`b:1 a:2 d:3 r:4`; `r@S::meth#1:7`; `t@dot#1:8 t@dot#2:9`; call arguments inlined right to left, tB 5 < tA 7).

The first OptFuncExpr of a function is called from `Vectorize_Finish` (return 0x1009b4d7), the second, pass 2, from
`dop2_PreLowerGlobalOpts` (0x1004efb2), traced on a one-function probe; `sites --pass 2` is the one the code
follows, as on x86.

### 10.3 Measured

Replay (`keys`: `replay: N/N keys reproduced`; one traced compile per file, local wine, /O2):

| input | functions | keys replayed | pass-2 sorts |
|---|---|---|---|
| tests/data/symkeys.cpp, symkeys_nary.cpp, symkeys_hash.cpp, symkeys_glob.cpp, tests/data/ncol/c1.c, sum.c, c2.cpp, fp.cpp | 52 | 21 813 / 21 813 | 670 (10 n-ary) |
| zlib 1.2.1, all 14 .c files (`/I` the zlib folder) | 116 | 124 411 / 124 411 | 3 202 (60 n-ary) |

Every allocation and free of every function is reproduced, optimiser temporaries and the hash class included.
Of 129 822 zlib allocations 107 163 are tmp, 14 487 hash, 2 226 frame, 533 glob, 2 other; 112 611 frees go to the
tmp list and 32 to the frame list.

What-if (`compare`: the base trace plus the edit against a traced compile of the edited source; keys = the symbols
`keys` shows that exist in both, sorts = pass-2 sorts with the same operand set in both):

| edit (function) | as | keys | pass-2 orders | really changed, predicted |
|---|---|---|---|---|
| symkeys.cpp: `float e = 1;` before r (kdead), `float e = 2;` in dot (kinl) | `add:frame@r:1`; `add:frame@t@dot#1:1 add:frame@t@dot#2:1` | 8/8, 18/18 | 2/2, 12/12 | 0, 0 |
| `int p0 = 0, .., p29 = 29;` before a local t compared with a global (three probes: `t * gf`, `(t + gi) * a`, `t * gf + u * gf`) | `add:frame@t:30` | 23/23 | 5/5 | 4, 4 (t's key jumps from 2-4 to the next frame block, 128-130, and hashes above the global's key 33) |
| 1, 3 dead initialised locals at the top of adler32, inflate_fast, longest_match, send_tree; 1, 5, 17 in inflate; 2, 7 in compress_block; 6, 30 in inflate_fast; 5 in send_tree | `add:frame@<next frame symbol>:k` | 774/774 | 2 356/2 356 | 4, 4 (send_tree +3, +5: `len` 29 crosses into the next frame block, 544, and now hashes above the temp `$o1659`, key 1149) |
| `int d0 = 0, d1 = 1, d2 = 2;` before r in `r * s + a` (k_dead) | `add:frame@r:3` | 9/9 | 4/4 | 0, 0 |
| 3 or 6 unused parameters between p and q (`p->x * q->y + p->y * q->x`, `p->fx * q->fx`) | `add:frame@p:3`, `:6` | 12/14 | 6/6 | 0, 0 |
| locals first referenced in another order (`int y = g2(); int x = g1();`) | `swap:y,x`, `swap:c,a` | 11/11 | no common sort | |

In all, 855 of 857 keys and 2 385 of 2 385 pass-2 orders, the 8 orders that really changed all predicted. The two
keys missed are optimiser temporaries of the unused-parameter probe: the parameters' new keys flip a pass-1 sort,
which changes the tuple order the optimiser numbers its temps in (section 5: optimiser symbols are right only while
the edit does not change what the optimiser makes). Few orders change because on x64 most commutative operands are
temporaries that hash by their definition (followed since T33: 10.5), constants, or `[$o+d]` members whose base is
an address temp (the x64
code loads a pointer member's address into a temp first: `p->fx * q->fx` sorts `[$o22 key 64+0]` against
`[$o21 key 65+0]`, not `[p+0]` against `[q+0]`), and a pad at the top shifts every later frame key alike; what flips
orders is a key crossing into a later block (rule 6) against an operand of another class.

**Levers checked by compiles** (2026-11-22). `levers` was run on a target, its best edit applied as a source
change, the variant compiled and exported, and `compare` run against it:

| function | target | best lever | source change | target reached | keys | pass-2 orders |
|---|---|---|---|---|---|---|
| symkeys.cpp kparams | `--var r --above 40` | `add:frame@r:28` | 28 initialised dead `int dN = N;` before r | r 128, as predicted | 10/10 | 3/3 |
| symkeys.cpp kdead | `--var r --below 4` | `sub:frame@r:1` (removes d) | drop the dead `float d = 0;` | r 3 | 7/7 | 2/2 |
| symkeys.cpp kx87 | `--site '1:s>[p'` | `add:frame@s:1 add:frame@q:4` | one unused parameter after s, four between q and s | yes (s first) | 12/12 | 7/7 (1 changed, predicted) |
| zlib adler32 | `--site '12:s1>s2'` (16 sorts) | `swap:s2,s1` | declare s2 before s1 | 16/16 | 27/27 | 75/75 (17 changed: 16 + the predicted other flip) |
| zlib inflate_fast | `--site '83:hold>dmask'` | `swap:dmask,state` | `dmask = 0;` (dead) before `state = ...` | yes | 38/38 | 111/111 (1 changed) |
| zlib inflate_fast | `--var len --below 20` | `swap:len,dmask` | `len = 0;` (dead) before `dmask = ...` | len 18 | 38/38 | 111/111 |

6 of 6 levers gave the predicted key or order; 132 of 132 keys and 309 of 309 pass-2 orders predicted. What was
wrong before the run, and is fixed: (1) a `sub` edit removed the last n allocations of a class whatever they
were, so `levers --site` ranked first edits that delete symbols the code reads (adler32: `sub:frame@s2:2` drops s1
and adler; all 102 full solutions were such subs). A sub that drops SymInit's dummy or a symbol a sort reads is
now discarded (`realizable`), and the shown edit sets name the locals they remove (`removes: d (each must be an
unread local in the source)`), ranked after those that remove none. (2) Neither `levers` mode tried a different
first-reference order, which is the realizable answer when two locals of one block must swap: both now try
`swap:V,W` for the function's own named locals (a dead store `V = 0;` before W's first use does it, code-neutral).
(3) A parameter anchor read "before the first reference of a": it is now "before parameter a (... one more
parameter after it)". (4) `compare` did not pair a variant whose signature the lever changed (added parameters):
it now falls back to the undecorated name. Fixtures: tests/data/symkeys17_levers (the three symkeys.cpp variants
and their exports; run_tests symkeys17_levers_tests).

### 10.4 Not covered on x64

- `levers` with the `tmp` and `hash` classes was not checked by compiles (the six runs above are frame edits and
  swaps); the construct table of section 4 and the hash-temp levers of 8.2 were not re-measured beyond the rows
  above.
- A memory leaf's displacement is logged at the sort (`symkeys_sort_disp`), not in `sort3` (shown as `+?` for the
  third and fourth operands when absent); the hash itself is recorded, so the model is not affected.
- Sorts whose first source changes with the edit (an inner sort flips, so the outer OPADD's subtree is named by
  another symbol) were not paired by `compare` (k_two: 3 of its 4 sorts paired); with weight trees they are (10.5).
- The creator column stops after 16 stack words; `Tuple::MakeTmpVar` and deeper forwarders can still appear as
  the creator.
- tests/run_tests.py's symkeys checks expect x86 names (`_c:1`, `_r@S::meth#1:7`); on x64 the same rows read
  `c:1`, `r@S::meth#1:7`, so the tests would need x64 expectations before they run on this build.

### 10.5 Weights through subtrees (T33)

The rules are DovaSinS's (https://github.com/DovaSinS/c2scope-predictor, MIT; docs/msvc17-findings.md section 1.3,
conv.cpp `op_terms` / `LeafRec` / `op_weight_eval`): every pass-2 operand weight is a linear form of symbol keys
through its subtree, so key edits move operands that symkeys used to take as fixed (a single-definition temporary,
a `[t + d]` member whose base is such a temporary, a subtree deeper than its first two sources). His converter reads
the trees off an IL dump at pass 2's entry and matches them to the sort events by weight; here they come from the
trace itself, so every rule is checked against the weight the compiler stored. **[C]**

What OptLeftWeightTree (0x100abf60) and OptHashNode (0x100ac8c0) do, read and then traced:

- A source that is a symbol leaf whose SYM has a single definition (+0x18): OptLeftWeightTree is run on that
  definition and the source takes its whole weight (SU, count and hash; 0x100ac0d9). A memory source whose base
  (+0x30) is such a leaf takes the base's definition's weight whole, whatever the displacement (0x100ac150); else
  the same for the index (+0x34, 0x100ac1a2). DovaSinS saw `[tree_base + 0]` only; the code ignores the displacement.
- Any other leaf: count 1 (0 for constants, kinds 7-8), SU 0, OptHashNode: a named symbol h16(key), a SYM of kind
  byte 3 (a temporary without a single definition) 64*key, kind 3 the folded key, a memory leaf
  `fold(d) + opcode - 0x4f6 + (hash(base) << 8)`, constants their folded value.
- A subtree (kind 12 and up): its own weight, computed first. A node over sources w_0..w_n (in list order, i.e.
  after the sort for a commutative node): count `1 + Σ count_i` (8 bits), SU `max(SU_0, SU_i + 1)` (the code's
  Sethi-Ullman loop; +7 for kind 14, +5 for an intrinsic, kind 18), hash `opcode - 0x4f6 + Σ hash_i << (i & 7)`
  over the stored 16-bit hashes.

The `sortx` hook (OptLeftWeightTree's exit, every call) logs 69 more words: the node (pointer, opcode, kind,
weight) and its first four sources (pointer, kind, weight, opcode, SYM key, SYM kind byte, single definition, +0x28,
memory base pointer, kind, key, kind byte and definition, displacement, index kind and definition), and a fifth
source's pointer. The parser (`_wt_record`) makes one node per record, keyed by tuple pointer for the pass, so a
definition or subtree is the record logged just before (OptLeftWeightTree recursed into it); each sort operand gets
the tree of its source (`wt`; export: the function's `wn` table). A node is `ok` when its hash from its sources'
recorded hashes equals its recorded one and every node below is ok; only such trees with a symbol under them are
used. op_weight then hashes the tree with the new keys, re-sorting the sources of nodes that were sorted (stable,
by their new weights) before hashing their parent; any other operand keeps the old model. `levers`, `whatif`,
`compare` and `sites` read it through op_weight and op_syms; Rust has the same (`WNode`, `wt_hash`).

Checked against the recorded weights (every pass-2 operand of each compile; `ok` = all its nodes reproduce):

| input | pass-2 operands | trees ok | modelled before / after | the rest |
|---|---|---|---|---|
| tests/data/symkeys.cpp | 118 | 118 (60 instruction nodes: hash 60/60, SU and count 60/60) | 57 / 100 | 18 constants |
| tests/data/symkeys17_subtree/sub.cpp (base) | 53 | 53 | 36 / 45 | 2 constants, 6 temps of calls |
| zlib 1.2.1, all 14 .c files | 6 485 | 6 485 (SU and count: every node, with the +7 / +5 above) | 3 180 / 4 075 | 2 338 constants, 64 temps whose tree has no key, 8 that a +1 / +97 key shift leaves equal |

Of the operands both models follow, 2 of 57 on symkeys.cpp and 98 of 3 161 on zlib differ under a key shift: the
old model took a single-definition temporary as 64*key when the recorded hash was within 0x100 of it (`_tmp_ok`), and
the tree, which reproduces every node, says it hashes by its definition. DovaSinS's other two rules do not appear in
the trace: the weighed tree has no OPASSIGN definitions (a temp's definition is the instruction that computes it, so
"a single-source OPASSIGN weighs as its source" is the IL dump's copy, not OptLeftWeightTree's input), and the node's
opcode is read as weighed, so `x + (-c)` needs no OPSUB rewrite here (it is one in the IL at pass 2's entry).

What-if against compiles (`compare` orders, and the multiset of pass-2 sort weight tuples predicted exactly):

| edit | sorts | weights predicted, new / old model | orders predicted (really changed) |
|---|---|---|---|
| kx87 lever (10.3): `add:frame@s:1 add:frame@q:4` | 7 | 7 / 3 | 7/7 (1) |
| sub.cpp /DPAD: 30 dead locals before v, `add:frame@v:30` (6 functions) | 26 | 26 / 21 | 26/26 (1) |
| the other fixtures (kparams, kdead, intrinsic probes) | 37 | as before | as before |
| zlib: 1, 3 dead initialised ints at the top of adler32, longest_match; 6, 30 inflate_fast; 5, 17 inflate; 2, 7 compress_block; 3, 5 send_tree (`add:frame@<first local>:n`, 12 compiles) | 1 644 | 1 644 / 1 415 | 1 644/1 644 (5: send_tree +3, +5 two each, as 10.3; inflate +17 one) |

Keys 568 of 568 in the zlib rows. Every pass-2 weight of the 12 zlib variants (and of the two probes above) is predicted exactly with the trees;
the orders were right before as well (where the old model got a weight wrong it did not cross the other operand), so
what the trees add is weights the search can trust: `levers` now sees the operands it took as fixed move.

**Pairing subtrees in `compare` / `levers --match`.** Sorts are paired by opcode and operand names; a subtree used
to be named by its first source, which changes when an inner sort flips with the edit, so such sorts went unpaired
or were paired with the wrong one (a coordinator's check, work/verify/t33b = tests/data/symkeys17_subtree/pair.cpp,
`((a & b) + (c | d)) * ((b ^ c) + (d & a)) + ...` with `c = 0; b = 0;` at the top as `swap:c,a swap:b,a`: 15
sorts paired, `line 7 OPADD #1: predicted 1st b~1, traced 1st d~1`, although all 17 pass-2 weight tuples were
predicted exactly: the two OPADDs of line 7 had been crossed). A subtree with a weight tree is now named by what it
computes: up to three of its symbols and a 16-bit FNV-1a of its canonical text, the sources of sorted nodes in text
order (`(a~1,s~1 d091)`). That compare now pairs 17 of 17, predicted 17/17, 7 really changed, all predicted.

Shape check (T33 item 3): keys move only the low 16 bits, so a wanted order whose operands' `(SU, count)` say the
other way round cannot be reached. `levers --match` now lists such orders as shape mismatches (`# N of them are
shape mismatches ... wanted A (SU0 n1 h0020) before B (SU1 n4 h60e1)`) and runs no search when all differing orders
are; `levers --site` reported them already (now worded "shape mismatch, decided by SU / count").

Fixtures: tests/data/symkeys17_subtree (sub.cpp, base / pad exports, pair.cpp / pair_var.cpp and their exports,
shape_ref.json: symkeys.cpp's kthis with one pass-2 order reversed); run_tests symkeys17_subtree_tests; the 17.00 fixtures were re-exported with the new hook.

## 11. cl 13.00.9044 (VC6 Processor Pack 5)

The back end of Visual C++ 6.0 Processor Pack 5 (`c2.dll` 13.0.9044 behind cl 12.0.8804, `--c2 9044` /
`C2_BUILD=13.00.9044`, table `tools/c2builds/13.00.9044.json`, generated by `work/port1300/mktable9044.py`; layouts
docs/c2/port-1300.md). `keys`, `sites`, `events`, `whatif`, `compare`, `export` and `levers` run on its traces;
what differs is in the table (`hooks.symkeys`, `symkeys_*`) and in four parser switches those keys turn on. Every
address below was read in the 9044 code next to 3077's (`work/port1300/hookchk9044.py`: 150 hook addresses, whole
instructions over 5 bytes, nothing branches into them, no overlaps). **[C]** unless marked.

### 11.1 Hooks (`hooks.symkeys`)

| role | 9044 VA | function (how it was identified) | logged |
|---|---|---|---|
| init | 107190df | `SymInit` (vt9044 1.0; four `SymAllocPool` calls into frame / glob / tmp / other, then `SymAlloc(4)` marked free) | |
| alloc | 10701701 | `SymAlloc` (match9044; kind in `cl`, class switch 10704600 through the byte table 10704615) | kind, `_LineOffset` 107c44b4 (word; 3077 108a9120), 9 stack words; key (+0x1c), SYM |
| free / free2 | 1071d352 / 1071d37b | `SymFree` 1071d343: its temp-list loop (head kind 3) and its frame-list loop (any other head) | member key, kind byte |
| uservar | 10733750 | `SymMakeUserVar` (match9044; `ecx` = the c1 symbol record SSR, `[SSR+8]` its SYM) | name `[SSR+0x18]`, SSR, c1 number `[SSR+0x28]` (3077's offset); SYM |
| equivp | 1071b35c | `SymMakeEquiv` 1071b2e7, after its inlined SymNewEquiv's `SymAlloc` | view, root (`edi` = `[sym+8]`), absolute offset (`ebp`), type word (`dx`), size (`[esp+0x1c]`) |
| splice | 1075d1dc | `InlineInlinee` (its caller 1075cd17 calls GetInlinee first; same body as 3077 8dc87: call tuple, line, MergeSymTab) | callee name (call tuple s3 src `+0x1c` > leaf `+0x14` > `+0x18`), line (`+0x10`) |
| getinl | 1075ceda | `GetInlinee` (vt9044 high; `ecx` = CANDIDATE, `[ecx+4]` the call) | the same from `ecx>4` |
| read | 1073426e | `RdrReadProc` (`_FromInlining` test, new FUNC of 0x68 bytes, line offset := 0) | |
| opt | 1071d3dd | `OptFuncExpr` (`edx` = pass; pass 1 from 1071ce6a, whose function falls into SymGarbageCollection, pass 2 from dop2_PreLowerGlobalOpts 1073e11a) | name `[[FUNC]+0x18]`, base line `FUNC+0x24` |
| gc | 1071ce7b | `SymGarbageCollection` (match9044; dop2_PreLowerGlobalOpts 1073e109) | |
| hshwalk / hshasg | 107338f0 / 107224d5 | `HshBuildTable` (GlobalOptimize 1073e27e; walk, then every OPASSIGN 0x25d through `HshEnterAssign(ecx, 1)`) / `HshEnterAssign` | |
| pool | 1071c6fb | `SymAllocPool` exit | first key of the block (`eax>4>0x1c`) |
| sort | 10725527 | `MscMergeSort` (`ecx` list, `edx` compare = OptCmpHashVal 10724175, unsigned weight at +0xc, descending) called from 1071fedf (`symkeys_sort_ret` 1071fee4) | entry: return address, weight / kind / memory base key (+0x30) / displacement (+0x2c) of the first two list members, each one's second-source base key; exit: node (`ebp`) opcode and line (+0x10), per operand kind, weight (+0xc), leaf key (+0x14>0x1c), first source kind / key (+0x1c) |
| sortx | 1071fd83 | `OptLeftWeightTree` exit | first two sources of the first two operands (as 3077's, offsets -4 / -0xc); then the 69 weight-tree words (7.2: weight +0xc, sources +0x1c, SYM +0x14, memory base +0x30, displacement +0x2c, index +0x34) |
| sort3 | 1071fdfc | the join after the sort (`mov ecx,ebp; call OptExpr2`) | third and fourth operands, fifth one's kind |
| immnew, immwalk, immfree, newgr | 1072e93b, 10730589, 1073059c, 1070637f | `keys --imm` only (11.5): GrgRewriteImmedAsReg, the bucket walk of 1073053e and its frees, GrgNewGlobreg | |
| (skip) | 1070260e : 3, 10722a72 : 3, 107025f6 : 2, 1071329e : 2 | SymMakeTmpReg, SymMakeHashVar, TupMakeTmpReg, TupMakeTmpVar | forwarders between SymAlloc and the creator |

There is no PDB, so the `made by` column names come from the table's `functions` (the hooked ones and the main
creators: TupMakeTmpBinary 1071d002, TupMakeTmpUnary 107024d5, OptPureExpr 1071d5cd, OptRebuildTuples 1071feec,
GdfInstrSdsu 107257be; vt9044 / match9044 names, read only as far as their call to TupMakeTmpReg **[I]**); other
creators print as the hex return address.

### 11.2 Where the allocator differs

| | 13.10.3077 | 13.00.9044 |
|---|---|---|
| SYM | 0x60 bytes | **0x58**: kind byte +4, root +8, chain next +0xc, type +0x10, single definition +0x14, key +0x1c, size +0x20, offset +0x24, free link +0x28 |
| block | 32 SYMs | 32 (`SymAllocPool`: getmem 0xb0c = 12-byte header + 32 x 0x58; keys from `_SymCount` 107b16b8) |
| initial blocks, key 0 | frame 0-31, glob 32-63, tmp 64-95, other 96-127; key 0 SymInit's dummy | the same; the hash pool (107b1698) starts empty and takes a block at the first value-numbering temp |
| kind -> class | 0-3, 6 tmp; 4, 5, **13** frame; 7, 8 glob; 9-11 other; 15 hash | the same except 13: kinds 12-14 index a null jump-table entry (never allocated) |
| free lists | tmp and frame; SymFree puts every non-temp chain on the frame list | the same (`_SymTmpFreeList` 107b168c, `_SymLocalFreeList` 107b1688), both in SymFree; nothing else references them, so there are **no inlined copies** of its loop (17.00 has four) |
| reader globals | first reference | the same, then at the end of the reader two unnamed c1 globals (SSR kind byte 1, flags 0x26, the same records in every function) take the next two glob keys: 32 and 33 in a function that names no global. They are listed as `$T<c1 number>` |
| field views | one per field read, no rest views | as 14.00: a rest view first (`_v+4.b20`: the 20 bytes from +4), then the field (`_v+4.i4`); names carry the type: the TY class nibble is 1 int, 2 unsigned, 3 pointer, 4 float, 5 block (`symkeys_tycls`; 14.00: 5 float, 6 block) |
| inlining | GetInlinee reads, InlineInlinee splices; parameters freed at the splice | the same (symkeys.cpp: `_r@S::meth#1:7`, `_t@dot#1:8 _t@dot#2:9`, call arguments right to left) |
| tuple kinds | an instruction operand is 13 | 12 (kinds from 0xc are 13.10's minus 1: `symkeys_kind_shift: [12, 1]`); a memory leaf's base is at its own +0x30, not at the source list as on 17.00 (`symkeys_mem_src: false`) |

The VC6 front end emits no body for an inline function nobody calls out of line, so tests/data/symkeys.cpp has 6
functions on this build (10 on the others).

### 11.3 The operand hash (OptHashNode 1071f7f0)

OptLeftWeightTree 1071fd83 keeps the weight at operand +0xc (`SU << 24 | count << 16 | hash`) and sorts the source
list of OPADD .. OPNE (opcodes 0x26e..0x280, test 1071ee5d). OptHashNode switches on the leaf kind (table
10726f38):

| operand | hash (low 16 bits) |
|---|---|
| named variable, field view (kind 1, 2) | `((e & 0x7ff) << 5) ^ (e >> 11)`, `e = (key & 0xffff) ^ (key >> 16)` (as 14.00) |
| temporary (SYM kind 3) without a single definition | `key << 6` |
| a symbol with a single definition (SYM +0x14) | its definition's hash |
| `&x` (kind 3) | `e` itself, not shifted |
| memory `[base+d]` (kind 5, 6) | `fold(d) + opcode - 0x247 + (hash(base) << 8)`: OPBASED is 0x24e, so `d + 7 + ...` (14.00: `+ 8`) |
| integer constant | the folded 64-bit value |
| instruction | `Σ hash(src_i) << (i & 7) + opcode - 0x247` |

So the model's hash code and `op_weight` apply unchanged. OptExpr (1071d4a0, OptLeftWeightTree's only caller) is
also called by three later passes (10728373, 1072b424, 10786e09), so the sorts after the GC between the two
OptFuncExprs count as pass 1 and those after pass 2 as pass 2 (sites shows them all; compare pairs by operand set).

### 11.4 Measured

Replay (`keys`: `replay: N/N keys reproduced`; local wine, /O2):

| input | functions | keys replayed | pass-2 sorts |
|---|---|---|---|
| tests/data/symkeys.cpp, symkeys_nary.cpp, symkeys_hash.cpp, symkeys_glob.cpp (`/TP /MT /GS /EHsc /Gy`) | 29 | 3 599 / 3 599 | 175 (13 n-ary) |
| tests/data/ncol/c1.c, sum.c, fp.cpp (c2.cpp: `long long` is not VC6) | 15 | 3 539 / 3 539 | 107 (7 n-ary) |
| zlib 1.2.1, all 14 .c files (`/I` the zlib folder) | 115 | 89 403 / 89 403 | 2 640 (46 n-ary) |

Of zlib's 89 403 allocations 76 725 are tmp, 11 132 hash, 1 021 frame, 520 glob, 5 other; all 75 394 frees go to the
tmp list (the tests/data files have 27 frame-list frees: inline parameters freed at the splice, section 0 rule 5).

Value numbering (tests/data/symkeys_hash.cpp): `hb` has 51 walk, 4 assignment, 6 later temps, as 13.10 (no float to
double converts), and the `double` local costs +3 as on 13.10; one difference from every other build: parentheses
around a load (`(e[0])` in `hleaf`) are one walk temp more, an OPPAREN of VC6's front end. Key mod 32 = rank, and
freed hash keys reused by temporaries, as 8.1.

`C2_BUILD=13.00.9044 C2TRACE_REMOTE=0 uv run tests/run_tests.py` runs the symkeys checks (no `lacks` entry any more;
9044 expectations: 6 functions in symkeys.cpp, the hash counts above, and the `--imm` dial check of 11.5), and with
them the key checks of realize2, sulever and effectmine: 194 of 194 pass.

What-if (`compare`, prediction from the base trace plus the edit against a traced compile of the edited source):

| edit | as | keys | pass-2 orders | really changed, predicted |
|---|---|---|---|---|
| symkeys.cpp: `float e = 1;` before r (kdead), `float e = 2;` in dot (kinl) | `add:frame@_r:1`; `add:frame@_t@dot#1:1 add:frame@_t@dot#2:1` | 9/9, 22/22 | 2/2, 11/11 | 0 |
| 1, 3 dead initialised locals at the top of adler32, longest_match; 1, 3, 6, 30 in inflate_fast; 1, 3, 5 in send_tree; 2, 7 in compress_block; 1, 5, 17 in inflate | `add:frame@<first local>:k` | 739/739 | 2 334/2 334 | 0 |
| 30 dead locals before t in `t * gf` with t assigned twice (hashes by its key) | `add:frame@_t:30` | 7/7 | 2/2 | 1, 1 (t's key 3 -> 129: h0060 -> h1020, now above `gf`'s h0400) |
| the same in `t * gf + u * gf`, and three probes with a single-definition t (`t * gf`, `(t + gi) * a`, `t * gf + u * gf`) | `add:frame@_t:30` | 42/42 | 13/13 | 0 |
| 3 / 6 unused parameters between p and q (`p->x * q->y + p->y * q->x`, `p->fx * q->fx`) | `add:frame@_p:3`, `:6` | 12/14 | 6/6 | 0 |
| `int d0 = 0, d1 = 1, d2 = 2;` before r; `float y = g2(); float x = g1();` | `add:frame@_r:3`; `swap:_y,_x` | 16/16 | 3/3 | 0 |

In all 847 of 849 keys and 2 371 of 2 371 orders; the two keys missed are optimiser temporaries of the
unused-parameter probe (`$o~1` / `$o~2` made in the other order), as on 17.00. The member operands here are
`[$o key 64+0]`: the address `p + d` goes to a temporary first, which hashes by its definition (h0077 with p key 2,
h0137 with p key 8), the case the model takes as fixed (section 5).

### 11.5 The typedef dial: constants held in registers, and why the window is 8..32 (mod 64)

Question (asked by a decompilation of a VC6 /O2 game): in one of its functions the number N of
`typedef int dN;` lines in front decides the order of two tied immediate webs, -1 and 1 (`or ebx,-1` / `mov ebp,1`
at a join swap), and the game's order holds exactly when N mod 64 is in 8..32. Which key decides it?

**No SYM key does.** A typedef takes no key: compiled with 0 and 20 typedefs, every SymAlloc / SymFree of every
function is identical except the c1 numbers (SSR +0x28) of the per-function dummy globals, which move by one per
typedef (`$T328` -> `$T348`). The constants are not allocated by SymAlloc at all. What moves is the **c1 symbol
number** of other symbols, through Globregs' immediate table and the globreg free list: **[C: code and traces]**

1. `CmdIdentifyImmedCandidates` (1072e5e5, Globregs 1071be9e, after zeroing 64 buckets at 107ad868) walks every
   instruction's sources; for an integer constant (leaf kind 7), an address `&x` (kind 3) or a code address (kind 4)
   that `CmdCanEnregImmed` accepts, `GrgRewriteImmedAsReg` (1072e93b) looks the value up in bucket
   - `value & 63` for a constant (-1: 63, 1: 1),
   - `[SSR(root of x)+0x28] & 63` for `&x`, `[record+0x28] & 63` for a code address: the **c1 number**,
   and on a miss makes a SYM of kind 0xd with getmem (no key; its +0x28 is a copy of the leaf) and numbers its web
   (`GrgNewGlobreg`: the next number, `_NextGlobregNum` 107ad96c). So the constants' own webs are numbered in
   first-reference order and nothing about them depends on N.
2. After the lifetimes, 1073053e (Globregs 1071bf48) walks the buckets 0..63, each chain from its head (the
   immediate made last first), and frees every immediate whose reference count (record +0x14) is below 1:
   `ColRemoveGlobregFromHashTable(web, 0)` clears the record and pushes it on `_FreeGlobs` (107c4658), **keeping its
   number** (+0x1c). Typically these are addresses used once (`push offset ?ga@@3HA`).
3. `GrgNewGlobreg` (1070637f) takes `_FreeGlobs` first, last freed first. The webs numbered after the walk get those
   numbers: the variables' webs (1073053e's second loop, SYMs in key order) and Color's split pieces
   (NewLiveRanges), immediates' pieces included.
4. Color's tie-break: `InsertInList` orders by prio, then defOrd; webs equal in both (immediates and their pieces have
   def 0) are inserted in number order (traced: InsertInList is called in increasing number) and the one inserted
   last, **the larger number, pops first** (regalloc.md section 3.4).

So N moves an address immediate's bucket `(c1 + N) & 63`; when `c1 + N` crosses a multiple of 64 that immediate goes
from the last bucket freed to the first, the free list's order changes, and the pieces made later swap numbers. **The
order can change only at the N where `(c1(a) + N) mod 64 = 0` for a freed address immediate a**, i.e. N ≡ -c1(a)
(mod 64) with c1 taken at N = 0. A window 8..32 means two such immediates, with c1 ≡ 56 and c1 ≡ 31 (mod 64): at
N = 8 the first one wraps to bucket 0 (its number is handed out last instead of first), at N = 33 the second one
does, which restores the relative order of the two numbers the tied -1 / 1 pieces take; the period is 64 because the
table has 64 buckets. The peer's list (game order at 8 20 32 72 80 81 96, swapped at 0 7 33 71 97 103 104) fits 8..32
mod 64.

**Which nodes the operand sort reorders (9044).** OptLeftWeightTree's commutativity test (1071ee5d: `opcode -
0x26e`, byte table 10726e0c) accepts OPADD, OPMUL, OPAND, OPOR, OPXOR, OPEQ and OPNE only. A compare used as a
condition (`if (a == b)`) reaches it as OPCMP feeding the branch, which is not sorted: its operand order is kept. Which
of two call operands is *evaluated* first is decided right after, by weight, when the trees become tuples again
(OptRebuildTuples, 11.7); `sites` lists that decision in its own section. A value compare (`bool t = (a == b);`) is an
OPEQ and is sorted by key / hash. **[C]**

**Only symbols the front end makes after the inserted declarations shift.** N moves c1 numbers by N only for
symbols created after the dial's declarations (the function's own string literals, statics, later externs); an
address whose symbol was made earlier in the unit (e.g. a class's vtable, emitted with the class definition)
keeps its c1 number and its bucket at every N. Predict the edges from the movable immediates only: on four more
game functions of the same kind, the edges predicted from `keys --imm` at N = 0 with this rule were 23 of 23
compiles (one window predicted 44..54 without it, 44..53 with it). In three of them the swapped pair was two
enterloads at a join (`mov edi,_this; mov ebp,_src` in piece-number order); within one bucket the record
inserted later is walked first.

Reproduced on `work/port1300/dial9044.cpp` (r2: a loop with eight `gp(&gvK)` calls whose addresses are used once, and
-1 / 1 / 0 / 32 held in registers or split; the tied pair there is the pieces of 0 and 32, prio 0, def 0, benefit -1
and -2; both stay in memory, so the code does not change, only Color's pop order): `uv run python
work/port1300/dial9044.py work/port1300/dial9044.cpp r2` lists the freed addresses' c1 numbers (318 287 330 298 322
292 301 325 -> buckets 62 31 10 42 2 36 45 5), predicts the order can change only at N = 2 19 22 28 33 54 59 62
(= -c1 mod 64), and every one of the 64 compiles N = 0..63 changes the pieces' numbers exactly there; the traced pop
order of the tied pair (`regs`, `@Color@4+pop`) is the larger number first in all 64: 0's piece first at N = 0-18,
22-27, 33-53, 62-63, 32's at 19-21, 28-32, 54-61.

To find the two immediates of the game function: `symkeys.py keys SRC --func F --imm -- FLAGS` prints the immediate
table: every constant / address in first-reference order with its c1 number, bucket, references and web number, which
ones the walk frees (in bucket order, then the free list's order), and the numbers each later web and piece got
(`reused` = a freed one). At count 0, the freed addresses with c1 ≡ 56 and ≡ 31 (mod 64) are the ones; declaring
either symbol earlier or later, or one more / one fewer used-once address immediate, moves the window, and none of
this touches a SYM key. `--imm` is 9044-only (the immediate roles are in no other table; without the option the
trace is unchanged).

### 11.6 Not covered on 9044

- `levers` runs (tests: `--var` on an optimiser temporary, `--site` on the n-ary add) but was not measured against
  compiles; the construct table of section 4 was checked only through the symkeys.cpp rows.
- `--imm` is not followed by whatif / compare: an edit that adds or removes an address immediate or changes its c1
  number is predicted only by the rule above, not by the replay.
- The rule probes of tests/data/rules (`RX_*`, R310, R480) have no 9044 run here.
- `whatif` / `compare` do not predict the evaluation order of 11.7 (only the commutative sorts); read the keys off
  `sites` and apply the formula there by hand.

### 11.7 Which of two calls feeding a compare is evaluated first (OptRebuildTuples)

Question: two calls of one member function through the same object feed an `if` compare
(`L.Lookup(&elem[i]) == L.Lookup(&h)`, typically an inlined `operator==` inside an inlined find loop). With dead code
added before or after (dead `{ int dN = c * k + 1; }` blocks), the code calls the element's lookup first in one
variant and the handle's in the other. Which decision is that? **[C: code read, traced on
`work/port1300/evalorder9044.py`]**

**Where.** In OptFuncExpr pass 2: the IL at `plgo.SymGarbageCollection` still has the reader's order, at
`plgo.OptFuncExpr2` (and Codegen) the moved one. OptExpr (1071d4a0) takes the compare: OptPureExpr builds its tree
(a temporary with a single definition is replaced by that definition's tree, so both OPCALLs and their OPARGs become
part of the OPCMP's tree), OptLeftWeightTree weights every node (and sorts nothing here: OPCMP is not commutative),
then **OptRebuildTuples** (1071feec) makes tuples again, subtree by subtree, in front of the compare. For a binary
node (TupIsBinary 10720358: OPADD..OPSHR, OPCMP, OPEQ..OPGE, i.e. 0x26e..0x284 except OPMULHI and 0x27a..0x27d) it
calls `OptCmpHashVal(src0, src1)` at 10720133 (10724175: 1 when weight(src0) < weight(src1), unsigned, 0 equal,
-1 above), and when that is positive and the node's type class is not float (`ty & 0xf000 != 0x4000`) it rebuilds
the **second operand's subtree first** (10720160..1072018c), then appends the two operands in their old order.
Otherwise (equal or src0 heavier) the operands are rebuilt in order. Not copy propagation, not code motion: the
compare's operands stay `OPCMP t_elem t_h` in both variants; only the emission order of the two call trees changes.
After register allocation the first call's result waits in a callee-saved register, so the `cmp` operands read the
other way round (`cmp ebp, eax` / `cmp eax, ebp`). The same test sits in the tuple-kind 0xe/0x12 path at 107869ff
(not probed).

**Formula.** The weight is `SU << 24 | count << 16 | hash` (11.3). Two calls of the same shape (one object, one
argument each) have equal SU and count, so the 16-bit hash decides. An OPCALL's hash is
`Σ hash(src_i) << i + (0x286 - 0x247)` over code address (i = 0), `this` (i = 1) and the arguments (i = 2..), an
OPARG's `hash(x) + 0x15`, all mod 0x10000. Everything but the argument is common, so with
`C` = the common part:

    hash(call) = C + 4 * (hash(arg) + 0x15)  (mod 0x10000)
    the handle's call is evaluated first  <=>  hash(call(element)) < hash(call(handle))   (the element written first)

with `hash(arg)` as 11.3: a named variable or parameter of key k `32k` (folded), a temporary with several
definitions (a strength-reduced loop pointer `$o..`) `64k`, `&x` the folded key itself, a single-definition temporary
its definition's hash. The shift by 2 drops the top bits: a loop pointer counts only by `k mod 256`
(`(k << 8) & 0xffff`), a named pointer by `k mod 512`. In the probe (element argument: the loop pointer, handle
argument: the pointer variable `hp`): **element first iff `2 * (k_iv mod 256) >= k_hp mod 512`** (up to the wrap of
`C + ...` past 0xffff). The order flips when either key crosses that line, i.e. when a 32-key block boundary moves one
of them: the loop pointer is an optimiser temporary of the tmp class, so dead code before *or after* the loop moves
it by whole blocks (`+32`), while `hp`'s frame key moves by one per dead local before it.

Measured (`evalorder9044.py K1 K2`, `/O2 /GR`; `C` = 0x1b5 there):

| K1 (before) | K2 (after) | loop pointer key | hp key | weights element / handle | evaluated first |
|---|---|---|---|---|---|
| 0 | 0 | 156 | 4 | | element |
| 1..16 / 17 / 18..32 | 0 | 188 / 220 / 252 | 5..20 / 21 / 22..164 | K1 = 32: hfe09 / h5409 | element (every K1) |
| 33..40 | 0 | 284 | 165..172 | K1 = 33: h1e09 / h5489 | handle |
| 32 | 4, 16 | 284 | 164 | h1e09 / h5409 | handle |
| 32 | 40 | 380 | 164 | h7e09 / h5409 | element |

All 41 + 3 compiles agree with the formula (2·252 = 504 >= 164; 2·28 = 56 < 165; 2·124 = 248 >= 164). The machine
code follows: `push ebx (pointer); call; push eax (hp); call; cmp ebp, eax` at K1 = 32, `push eax (hp); call;
push ebx; call; cmp eax, ebp` at 33.

**What it needs.** Both compare operands must be single-definition temporaries when pass 2 runs, i.e. the calls are
compared directly. A result stored first (`int x = L.Lookup(&h); if (L.Lookup(&e[i]) == x)`, or an inline `Get()`
returning through a c1 temporary `$T`, `return Get() == o.Get();`) stays a separate statement in front of the
element's call at every key on this build (61 compiles, K1 = 0..60: the variable is never propagated;
GoptLocalForwardCopyPropagation 10725e17 folds a single-definition destination only into the next instruction of its
block). If the IL at `@dop2_PreLowerGlobalOpts@4` shows such a variable and the Codegen IL compares the call result
directly, look at `plgo.GlobalOptimize` for the pass that removed it **[I: not reproduced]**; the order itself is
still this decision. Before pass 2 the element's argument is the address arithmetic (`i * 4 + base`: SU 9, count 10)
and outweighs the handle's call whatever the keys; it becomes a single loop pointer (same SU and count) only after
GlobalOptimize's strength reduction, which is why only pass 2 is key-driven here.

**Seeing it on your own source.**

```sh
# the IL after each sub-pass of dop2_PreLowerGlobalOpts (probes plgo.GlobalOptimize, plgo.SymGarbageCollection,
# plgo.OptFuncExpr2, plgo.Half (only when Half runs), plgo.GrgIdentifyCandidates, plgo.2812f, plgo.SizeOpt,
# plgo.28d53, plgo.28eed; table key hooks.il_plgo)
C2_BUILD=13.00.9044 C2TRACE_REMOTE=0 uv run tools/c2trace.py il SRC --func F \
    --at @dop2_PreLowerGlobalOpts@4,plgo.GlobalOptimize,plgo.SymGarbageCollection,plgo.OptFuncExpr2,@dop2_Codegen@4 \
    --grep 'OPCALL|OPARG|OPCMP' -- /O2 /GR
# the decision with both weights and the argument keys that set them (role `order` of hooks.symkeys, 9044 only)
C2_BUILD=13.00.9044 C2TRACE_REMOTE=0 uv run tools/symkeys.py sites SRC --func F --pass 2 -- /O2 /GR
C2_BUILD=13.00.9044 C2TRACE_REMOTE=0 uv run tools/symkeys.py events SRC --func F -- /O2 /GR | rg '^order'
```

`sites` prints, after the commutative sorts, every binary node of the pass whose two operands are both subtrees
(count >= 2), the one evaluated first on top:

```text
pass 2 line   37 OPCMP      first  t218 = OPCALL(&?g_ents..(key 33) h0021, _hp(key 165) h14a0) SU8 n7 h5489   (2nd operand, heavier)
                                then   t205 = OPCALL(&?g_ents..(key 33) h0021, $o240(key 284) h4700) SU8 n7 h1e09
```

The argument column is the leaf behind each source of the call (an OPARG's operand) and its hash. To move the order,
move the key of one argument across the line above (`keys` / `whatif` for frame and tmp keys: a dead local before
the variable's first reference moves it by 1, an optimiser temporary moves by 32 per tmp block taken before it).

## 12. The Rust engine (tools/c2rs, `c2scope symkeys`)

`keys`, `whatif` (also `--batch FILE|-`, `--compact`), `levers` (`--var`, `--match`, `--site`) and `compare` have a
second implementation in Rust: tools/c2rs/crates/symkeys (the replay with the build table's `symkeys_init_used` /
`symkeys_nofree`, FastKeys snapshots, the edits, OptHashNode `op_weight`, flips and n-ary orders, and levers'
scoring loop on threads). It reads the export (`--from`); a traced source is exported to a temporary file first.

```sh
cargo build --release --manifest-path tools/c2rs/Cargo.toml       # once; tools/c2rs/README.md
uv run tools/symkeys.py levers --from a.json --site ...           # runs tools/c2rs/target/release/c2scope symkeys ...
C2SCOPE_PY=1 uv run tools/symkeys.py levers --from a.json ...     # the Python code
```

- symkeys.py hands those four commands to the binary when it exists (argparse first, then the parsed arguments; stdin
  and stdout are inherited, so `whatif --batch -` is still a persistent process ending each answer with `## end`).
  Without a build, or with `C2SCOPE_PY=1`, everything runs in Python as before. `sites`, `events`, `export`, `tmps`
  and `keys --imm` are Python only.
- The output is Python's, byte for byte except the timing figures. `tests/symkeys_rs_diff.py` diffs the two per
  command (stdout, stderr, exit code): 351 of 351 cases on the symkeys17, symkeys17_intrin and symkeys17_subtree
  fixtures (17.00; run_tests runs the 249 `--quick` ones), 79 of 79 on each tests/data/symkeys_subtree_x86 base
  export (14.00, 15.00, 13.10.3077, `--match` the PAD one); on work/ exports 13.10 g1310 + mem1310 201 of 201, Fallout 3 0x00806ab0 (best1, `--match jp18`)
  14 of 14, 0x005c6320 15 of 15, Spore RotateSH 13 of 13, M&B Operation::execute 13 of 13. A change to these commands
  in symkeys.py has to be made in the crate too; the test fails otherwise. Exceptions, Python only: `name:`
  edits and everything with an original on an Xbox 360 build (14.7).
- The same applies to tools/x64metrics.py: `lev` and the difflib opcodes `metrics()` uses run in the extension module
  `c2scope_py` (tools/c2rs/crates/pyext) when it is built: 581 of 581 pairs give the same lev, opcodes and metrics
  (`tests/x64metrics_rs_diff.py`), and metrics() is 12.5x faster on them (10.2 s against 0.81 s).

Measured (M-series laptop with 10 cores, wall clock, one process each, Python with its fork pool of 8, Rust 8 threads):

| run | Python | Rust | |
|---|---|---|---|
| `keys` M&B sk_base (199k events, 103k keys) | 2.2 s | 0.61 s | 3.6x (mostly JSON loading) |
| `whatif` 0x00806ab0 jp18, `add:hash@$o20695:3` (section 5's example) | 0.67 s | 0.19 s | |
| `whatif --batch`, 438 sets, M&B | 272 s | 8.1 s | 34x |
| `whatif --batch`, 432 sets, Spore RotateSH | 203 s | 8.1 s | 25x |
| `whatif --batch`, 446 sets, 0x00806ab0 best1 | 145 s | 4.7 s | 31x |
| `levers --match jp18 --n 1,2,16 --classes frame,tmp,hash`, 0x00806ab0 best1 | 90.6 s | 3.4 s | 27x |
| `levers --match best1 --n 17,18 --classes frame`, 0x00806ab0 jp18 | 8.4 s | 0.56 s | 15x |
| `levers --site` x3 g_visitor_scene `--classes glob --n 1,2,4,8 --depth 2` (section 5's M&B run) | 562 s | 13.1 s | 43x |
| `levers --site` x3 `--depth 3 --pool 12 --classes frame,tmp,glob,hash --per-expansion`, M&B | 3485 s | 53.3 s | 65x |
| the 191 fixture cases (small functions: interpreter start-up dominates) | 28.8 s | 2.8 s | 10x |

## 13. Wanted orders read off the original's code (`--asm-vs`, tools/opsites.py)

The method is DovaSinS's, from https://github.com/DovaSinS/c2scope-predictor (MIT; its docs/msvc17-findings.md
section 2 and conv.cpp `asm_values`): a register-independent value graph over the original's code and ours, in
which commutative instructions pair by the values of their operands, so the original's operand order can be read
against ours whatever registers either allocator chose. tools/opsites.py is our own implementation of the idea
(T33 item 2), wired into `levers` and `sites`:

```sh
uv run tools/symkeys.py sites  tu.cpp --func F --asm-vs ORIG.s [--asm-save B.json] -- <cl args>   # wanted vs ours, per sort
uv run tools/symkeys.py levers tu.cpp --func F --asm-vs ORIG.s [--only K,K..] [--asm-no-keep] [levers options] -- <cl args>
uv run tools/symkeys.py levers --asm-ours B.json --func F --asm-vs ORIG.s ...                     # saved compile: no trace
uv run tools/opsites.py orig variant.cpp --func F --out ORIG.s -- <cl args>       # a compile's listing as an ORIG.s
```

The first line counts everything: `109 operand orders: 41 right, 5 WRONG, 14 NOT COMPARED (10 hidden OPMUL, ..), 49
that change no code`. `levers` prints the same count again as its last line: a summary is only clean when nothing is
WRONG *and* nothing is left not compared.

`levers --asm-vs` turns every WRONG order into `--site`s and **keeps every order read as right** (since 2026-12-22; the K
of each kept sort is printed as a `constraints added` line). An answer that still moves one says `2 kept BROKEN` and
lists them under `BREAKS (kept orders)`; when all the best ones break something, the best that break nothing follow, or
a line that there are none. The old default (right orders only counted as other flips) is `--asm-no-keep`; `--asm-keep`
is accepted and does nothing. `--only 238,242` goes for some of the WRONG sorts, `--keep-rest` (also without an original,
for `--site`) keeps every other sort, n-ary ones and those not compared included, `--keep-sorts K,K..` the listed ones.
Orders that change no code (`either` below) are free: not kept, not counted as flips. Answers with one effect (same sites
satisfied, same orders broken) are shown once, by the edit closest to a source change, with `the same effect: ..` naming
others. A site can be named by the sort's ordinal, `--site 'K234:2nd>1st'`, where operand names are not unique.

**The source spelling.** Under an answer, `source:` says what a frame edit stands for: `swap:` / `move:` the declaration
order (`declare and initialise `_alpha` (line 61) above `_v` (line 59)`), `add:frame@V:n` n more named locals before V's
first use, `add:frame@#E:n` an inline helper with a local called at that point. The last is not a local of the function:
the reader gives all of the function's own locals their keys before the inliner reads the first helper (checked on
light_mesh: a dead local in front of the call moved every later key and broke five more sums, an inline helper with one
local did what the model says). `move:V,W` (14.7) is searched on x86 too, with `--asm-vs` or `--classes ..,move`, where
V's initialiser makes temporaries that move along; it runs in both engines.

**How a sort is tied to an instruction.** The traced compile adds one field to the `sort` hook (the node register at
its exit: the tuple OptLeftWeightTree sorted) and dumps the IL at dop2_Codegen and at EncEmitFunc. The tuple a
pass-2 sort orders is the object codegen lowers, so its pointer names the final instruction (exact, on all
builds; DovaSinS matches sorts to codegen-IL sites by leaf keys instead). Two lowerings make a new tuple: an
intrinsic and x87 `fmul m` / `fadd m`, which take the tuple of the load they fold (found through the sources'
definitions, OPCONVERT / OPPAREN / OPASSIGN, four deep, and nothing else). An intrinsic is lowered (17.00) into
`movaps T <- x; andps T <- T, y; movaps R <- T`, made in the memory of freed tuples, its own OPARGs' among them but in
no fixed relation to it: so the trace also dumps the IL at the entry of dop2_PostLowerPreRegAllocGlobalOpts (the
bundle's `lowered`), and the instruction of an intrinsic sort is the one writer of its result R there that is no
copy (through the copies), whose tuple the final IL keeps. A bundle without `lowered` (written before) falls back to
the final instruction that writes the result temp. The final IL is aligned with our listing by mnemonic.

Before this (c2scope issue #3, DovaSinS): an intrinsic that no final instruction wrote its result temp for (common:
in 2-address code the temp is coalesced into the consumer's) went to the x87 fallback, which took any definition of a
source, an OPARG included, and found the final instruction made in that OPARG's memory: on
tests/data/opsites/chain17.cpp (chained and / or / add / mul intrinsics) 12 of the 15 sorts read were linked to the
instruction of another intrinsic, 2 of them with a wrong verdict, and both real flips were missed. With the lowered
IL: 23 read, 23 right, both flips read; without it (older bundles): 3 read (by the result temp), none wrong. The
reporter's analysis (the fallback stops only at a sorted op, and an OPARG is none) was right; what makes the link
land on an unrelated instruction is the recycled tuple memory, so stopping at OPARG alone would have left the
result-temp rule, which can also land on a coalesced inner op.

**Values** (one hash-consed table for both columns): registers hold the value last written; affine forms for add /
sub / lea / inc / dec / neg / shl / imul by a constant; sorted operand sets for and / or / xor / imul; commutative
pairs for SSE add / mul and packed integer ops; zero idioms; call clobbers (x64: rax, rcx, rdx, r8-r11, xmm0-5;
x86: eax, ecx, edx, xmm); globals by order of first use (the original names them by address, our object by
relocation); loads by address. Unlike conv.cpp, stores are forwarded to later loads of the same address, so a spill
or frame variable reads back as the value stored whatever slot either frame gave it (x87 `fadd [esp+0x14]` against
`fadd [esp+0x10]` pairs). The x87 stack is modelled (fld, fst, fxch, the arithmetic forms, a call's st0).

**Sites and verdicts.** A site is a commutative instruction with two non-constant operands (add, and, or, xor, imul,
test, cmp; SSE scalar / packed add, mul, and, or, xor; packed integer add, mul, compare-equal, min, max, avg; x87
fadd, fmul) or an address `[base + index]` (scale 1). Ours and the original's pair by (kind, family, width, operand
values) when both have equally many such sites (the k-th with the k-th), else by (family, values) when that is
unique. Same order: the sort is right; the other order: swap. Not read, and reported per sort (`sites --asm-vs`):

| status | meaning |
|---|---|
| fixed | a constant operand (sorted last by weight) |
| forced | the codegen IL writes an operand (`s2 = s2 + s1`): `add s2, s1` whatever the order |
| gone | the tuple is no instruction of its own (folded into an address, deleted) |
| memory | SSE / integer site with a memory operand: codegen folds the load into the second position whatever the sort says (kx87: `[p+0]` first or `s` first both give `mulss xmm2, [rcx]`). x64: also an OPADD one of whose two operands is a load (`p + *q`, a kind-6 operand), folded or not (below) |
| hidden | x87: an operand that reached the stack before this block, was used before (copied by `fld st(i)`, stored), or stays after the op (`fadd st(3)`): its place comes from the x87 stack allocation, not from the sort. x64: an intrinsic written back into one of its operands (`x = y OP x`) with addps / mulps / addpd / mulpd / andps / orps / xorps (below) |
| unpaired / equal / ambiguous | no partner in the original, or several; both operands one value; a `--site` text that would select a sort with the other wanted order, or one instruction found for two sorts |
| either | the code is the same for both orders, nothing to fix: (a) x87 on 12.00 to 13.10, a variable (frame symbol, parameter, global) and a load through a pointer: `fld v; fmul [p]` for `v * *p` and `*p * v`; (b) x86, an integer `+`, `\|`, `^`, `*` of a load through a pointer and a variable: `mov t, [p]; xor t, v` (below) |
| part | a sum of three or more: the terms after the first two are in the original's order, the first two are not told apart (one of the reasons above) |
| n-ary | a sum of three or more whose steps are not all found in our final code, or of five and more (the trace has four operands) |

**n-ary sorts (three and more operands, 2026-12-22).** Reported by the Mount & Blade decomp on 0x47b7b0
`rgl::world::light_mesh` (cl 13.10.3052): `levers --asm-vs` said "52 same, 0 swap" while four sums were wrong, all among 23
sorts listed only as `n-ary`. c2 sorts `a + b + c + d` as one list (section 3) and hands codegen `t1 = a + b; t2 = t1 + c;
t3 = t2 + d`; the sorted node is the first step **[C: pointer]**. opsites finds the final instruction of each step (an
address sum's last one may be the address that uses it), which gives the value of each term. An x87 sum or product is
now one value however it is grouped (its terms as a multiset, as integer sums already were), so the original's sum is
the k-th one of that value; it is taken apart step by step, through the stack entries for x87 and the last writer for
integers. The term each later step adds is its place in the original's order, whatever the scheduler did; the first
two are ordered as in a two-operand sort. Verdict per sort: right, WRONG (`the original adds our 3rd, then 1st, then 2nd,
then 4th`) or not compared with the reason. A term that is a product has its own operand order: the line `its terms'
own operands: 1st = K 235 right, ..` points at those sorts. A sum grouped as `(a + b) + (c + d)` in the original is
reported as such: that is a spelling, not a sort. 14.00 and 15.00 keep float sums as pairs (two-operand sorts); integer
and address sums are flattened on every build, x64 included.

One value for a sum also pairs what was `unpaired` before: a sum added in the wrong order gave its result, and
everything loaded back from it, another value (light_mesh: 24 unpaired before, 0 after).

**x87: a variable against `[p + d]` (12.00 to 13.10).** Before 14.00 the codegen IL keeps both operands of an x87 `*` or
`+` in memory, and lowering loads the first (`fld a; fmul b`) with one exception: a load through a pointer and a
variable become `fld v; fmul [p + d]` in either order **[C: IL before and after codegen, 209 such pairs without exception on
light_mesh's unit and two probes, 13.00.9044, 13.00.9466, 13.10.3077, 3052; 12.00 assumed the same, I]**. So `m.s.x * p.x`, m a local and
p a pointer, shows nothing. Such sorts were read as `same` before, which was no information, and as constraints they
would forbid harmless edits. On light_mesh and 13 variants of it 22 of them really flipped, with no change in the code.
14.00 and later load both operands in the IL and keep the order.

**x87 operands held on the stack.** On the same builds `fld st(3); fmul [m]` is (v, m) and `fld [m]; fmul st(3)` is
(m, v): the first operand is the one brought to the top. Read so since 2026-12-22 (they were all `hidden`), except where
two peepholes (x87.md section 6) make one code of both orders, v on top of the stack: `fld st(0); fmul m` becomes
`fld m; fmul st(1)`, and `fld m; fmulp st(1)` becomes `fmul m`; and except when m is read twice between two calls (it may
have an x87 register of its own). On 14.00 and 15.00 either load may be folded: still hidden (tried on 14.00: 2 of 29 wrong).

**An integer load operand (x86).** `*p ^ v`, `*p + v`, `*p | v`, `*p * v` compile to `mov t, [p]; op t, v` for both orders;
only `&` follows the sort **[C: 7 functions per operator, 13.10.3052, 14.00, 15.00]**: `either`, or `memory` when the other
operand is a subtree (not measured).

An x87 site's order is the order its two operands reached the stack (a memory operand at the instruction): stack
positions alone fail when the original schedules an fxch between the loads and the op (0x00806ab0 line 293: ours
`faddp st(2)`, the original `fxch st(2); faddp st(1)`, the same order).

**Measured** (verdicts against the variant's export, sorts paired as `compare` pairs them; "real" = orders that do
differ; levers from the listing alone):

| case | build | read (same + swap) | wrong | real flips read | levers |
|---|---|---|---|---|---|
| tests/data/symkeys17_intrin base vs FLIP_KEYS | 17.00 | 11 (1 + 10) | 0 | 10 of 10 | `swap:b,a swap:y,x` among the 3 sets that satisfy all 10 |
| M&B light_mesh (2026-12-22), the source before their fix, vs the original | 13.10.3052 | 46 (39 right, 7 WRONG) of 109; 49 change no code, 14 not compared | the 7 they found by hand, no other | y and z of the point transform, x of both `v->pos` rotates, three products | `--only 248,262` (the rotates): `swap:_alpha,_v` first, 0 broken: `v` declared after `alpha`, their fix |
| tests/data/opsites/nary.cpp vs 3 variants (n-ary sorts, all kinds) | 13.10, 14.00, 15.00 | 100 to 200 per build, 10 or more flips | 0 | all n-ary flips, with the order | rot vs 3 dead locals: `add:frame@..:3` among the first answer's edits, 0 broken |
| zlib inflate_fast vs `dmask = 0;` before `state = ...` | 17.00 | 12 (11 + 1) | 0 | 1 of 1 | `swap:dmask,state` first (also with `--asm-keep`: 12/12) |
| zlib adler32 vs s2 declared before s1 | 17.00 | 1 (1 + 0) | 0 | 0 of 17 | nothing to do: the 17 flips are `s2 += s1` / `s1 += buf[i]` (forced); the code differs only in registers |
| symkeys17_levers kdead, kparams (no order changes) | 17.00 | 5 (5 + 0) | 0 | - | - |
| symkeys17_levers kx87 (two added parameters move s to the stack) | 17.00 | 0 | 0 | 0 of 1 | the flip is a memory operand; s's value differs (unpaired) |
| tests/data/opsites/opsites_probe.cpp base vs SWAP: acc2, acc3, iacc | 17.00 | 5, 13, 3 (folded addresses read since 2026-12-20; before 1, 9, 3) | 0 | 1/1, 2/2, 2/2 | `swap:t,s`, `swap:t,s`, `swap:v,u` first |
| the same | 14.00 | 11, 12, 2 | 0 | 1/1, 1/2, 2/2 | the same, first |
| the same | 15.00 | 11, 12, 2 | 0 | 1/1, 1/2, 2/2 | |
| the same | 13.10 | 6, 12, 2 | 0 | 0/1, 0/2, 2/2 | (acc2's product: loop-carried x87 operands, hidden) |
| Fallout 3 0x00806ab0 ba0 vs the original (best1 = the matching draft as truth) | 14.00 | 312 (311 + 1) | 0 | the x of fC01Dot read; fC01Vel's x hidden ($T5944.x held for both products) | `--asm-keep --classes frame`: 441 edit sets give all 312, the known +16 (`add:frame@_center:16`) among them; the top ones flip 5 sorts no listing shows |
| 0x00806ab0 jp18 vs the original | 14.00 | 312 (308 + 4) | 0 | 4 of 4 (the `[$o] * $T` crosses) | `add:hash@$o20695:3` gives the 4 but breaks 9 read orders (the later $o temps, section 5); default mode ranks 1287 sets that give the 4, it not first; the compensating sub is not found |

| tests/data/opsites/chain17.cpp base vs /DPAD (579 more keys) | 17.00 | 23 (21 + 2) | 0 (before: 2 of 15) | 2 of 2 | |
| tests/data/opsites/writeback17.cpp base vs SWAP (27 sorts, all flip) | 17.00 | 20 (0 + 20) | 0 (7 without the write-back rule) | 20 of 27, 7 hidden | |
| tests/data/opsites/addr17.cpp base vs 7 unused parameters (9 flips) | 17.00 | 0 | 0 (before: 4 of 4) | 4 memory, 5 gone | |

So far no order read was wrong (777 read, 0 wrong); what the listing does not show is reported.

**Orders the x64 listing does not show** (c2scope issue #5: DovaSinS's probe findings, docs/msvc17-findings.md
section 4 of c2scope-predictor; measured again here, cl 17.00.61030 x64, /TP /O2 /GS- /MD, with and without
/fp:fast, the IL at every pass of `c2trace.py il`'s default list):

1. *Write-back*, `x = _mm_OP(y, x)` in a loop (x and y live across it; tests/data/opsites/writeback17.cpp, 24
   commutative intrinsics and 3 controls, base and SWAP so that every sort flips). The codegen IL is
   `OPINTRINSIC t89 <- OPARG y, OPARG x; OPASSIGN x <- t89`, lowered `movaps T <- y; addps T <- T, x; movaps t89 <- T; movaps x <- t89`.
   - addps, mulps, addpd, mulpd: dop2_PostLowerPreRegAllocGlobalOpts rewrites it to `movaps T <- x; addps T <- T, y`
     (as the reporter found): the listing is `addps x, y` for either sort. **[C]**
   - andps, orps, xorps: the lowered order survives register allocation; LateGlobalOptimize then commutes the
     operands (`andps xmm0=t <- t, x` becomes `andps xmm1=x <- x, t`), leaving a dead `movaps xmm0, xmm2` behind:
     `andps x, y` for either sort again (the code differs by that copy, the site does not). The reporter's list
     (traced up to NColor) has these as keeping the order. **[C]**
   - andpd, orpd, xorpd, cmpeqps, paddb/w/d/q, paddsw, paddusb, pand, por, pxor, pmullw, pmulhw, pmuludq, pcmpeqd:
     the sort's order (`movdqa t, y; pand t, x; movdqa x, t`), read right (17 of 17; cmpeqps since it is a site).
     min / max / avg, madd and the scalar ss / sd forms are not sorted at all (no commutative flag).
   - /fp:fast: the same, op for op. Without write-back (`z = OP(y, x)`) every op follows the sort.
   - opsites: a sort whose result is assigned (codegen IL `OPASSIGN v <- result`) to a variable one of its OPARGs
     reads, at one of those seven mnemonics, is `hidden`. Without the rule the lowered-IL link reads those 7 as
     `same` against truth `swap` (the previous linking found none of them, so no wrong verdict came from it).
2. *A pointer plus a load*, `p + *q` (tests/data/opsites/addr17.cpp; seven unused int parameters move q's key to 8,
   the load's hash `8 + (h(q) << 8)` wraps to 8, and every OPADD (p, *q) sorts p first instead of the load):
   - a store `p[*q] = v` and a mov load of 4 or 8 bytes: `[p + load]` (the load the index) for either sort; a
     movsx / movzx byte load follows the sort (`[load + p]` / `[p + load]`). These sums are folded into the address
     (no instruction of their own: opsites reports them gone and never read them). **[C]**
   - the sum in a register (p used again: `char* r = p + *q`): `mov rbx, [rdx]; add rbx, rcx` for either sort (the
     load is the destination), or `add rcx, [rdx]` when p dies (already `memory`). opsites read the four `add`s
     as `same`, wrong for all four: an x64 OPADD with exactly one load operand is now `memory` (which also covers
     the reporter's `lea`; no `lea` came out of these forms, so that case is not measured here). **[C]**
   - loop-rewritten reads (`s += p[q[i]]`): the address operand is a subtree with the load (SU1) against p (SU0),
     so SU decides and no key edit flips it; not measured either way, read as before.
   Integer ops other than OPADD with a load operand are not covered by the rule (not measured).
3. Their measured table of 326 intrinsic numbers (with and without /fp:fast, single-instruction intrinsics only)
   names the instruction an intrinsic becomes, which their reader needs because it pairs sorts with codegen-IL sites;
   linking by the lowered tuple gives the instruction itself, so the table is not needed here. Their final-IL
   (EncEmitFunc) linking of integer sites is what this section's linking already does. Taken from their notes:
   cmpeqps (and the other commutative compares cmpneq / cmpord / cmpunord, ps and pd) are sites.

Also fixed with #3 (its P.S.): tsweep took a small displacement in an offset-form listing (`+0xOFF`, what
`opsites.py orig` writes; `movzx r10d, byte ptr [rcx + 0x10]`) for a byte index table inside the function and cut
the listing's addresses there, so the report of a later site raised IndexError (tests/data/opsites/bytefield17.cpp);
the table check now skips offset-form listings, and opsites drops what tsweep cuts as data. Offline checks:
run_tests opsites17_tests (bundles and listings in tests/data/opsites, gzip; NAME_var.json.gz: a variant's export
and listings, every function checked against it).

**light_mesh after the fix** (`v` declared after `alpha`): 109 orders, 5 WRONG: y and z of the point transform (K 238, 242)
and `fr.s.x * nd.x`, `fr.f.x * nd2.x`, `fr.u.x * nd2.x` (K 301, 332, 336). For `--only 238,242` the best answer,
`add:frame@_p@to_world_inl#1:1`, breaks one order, the x sum of the next rotate (`[_p@rotate_inl#3]` against `[$o1496]`):
both parameters take their keys from the same free list. No single edit or pair tried does better. Tried in source
(stock compiles): `m->points[v->index].a` for the `vat()` helper fixes y and z and breaks three sums of that rotate; from
there `levers` answers `add:frame@#1140:1` (0 broken), and an inline helper with one reference local around `v->f10`
gives exactly that: **[C]** only the three products are left. Those have no key answer (every edit set that gives them breaks seven or
more orders).

**Gaps.** Sums of five and more terms, and float sums on x64, are not read; nor are the memory-operand SSE / integer sites
(about half of the x64 float sorts); x87 operands held across blocks or reused are hidden (13.10's register-
resident loop variables); the original must be the same function compiled with the same structure (an inlining or
signature difference leaves values unpaired). levers: the pool of pairs is taken from the singles that satisfy most wanted sites, then break fewest kept orders, so a pair
of edits that each fix nothing alone is not tried (before 2026-12-22 `--asm-keep` counted right orders as sites, and
the pool filled with edits that change nothing: jp18, 308 of 312 for the empty edit); one fix was needed in levers itself, in Python and in
the Rust engine: two `swap:` edits were never combined (the "same edit with another n" filter took `swap` for the
edit's stem), so `swap:b,a swap:y,x` could not be found (tests/symkeys_rs_diff.py 162/162 after it).

## 14. Base and index of an address (`tools/addrwhy.py`: x64, x86, Xbox 360; 2026-12-20)

Which register is the base and which the index of `[A + B*s + d]` is decided in two different places, and which one
depends on the scale. `addrwhy.py` names the decision for every two-register address of a function and the lines that
would flip it:

```sh
uv run tools/addrwhy.py SRC --func F [--asm-vs ORIG.s] [--at +0x6d,..] [--no-sorts] [--keep DIR] --c2 17.00 -- FLAGS
uv run tools/addrwhy.py SRC --func F [--asm-vs ORIG.s] ... --c2 13.10|14.00|15.00|13.00.9466 -- FLAGS        # x86 (14.3)
uv run tools/addrwhy.py SRC --func F [--image GAME.pe --va VA [--size N] | --asm-vs ORIG] [--regs] --c2 6251|xbox360 -- /O2   # 14.4
```

| build | scaled `[A + B*s]` | unscaled `[A + B]` / PowerPC `rA, rB` | the registers | oracle |
|---|---|---|---|---|
| 17.00 x64 | codegen: the scaled value is the index | the folded OPADD's pass-2 sort, 1st = base | NColor | `reg`, `swap` |
| 13.00.9466, 13.10, 14.00, 15.00 x86 | the same | the same | RegAssign (short-lived temps), Color (webs) | `scratch`, `reg`, `swap` |
| 14.00.6251, 15.00.8153 Xbox 360 | no scale: the sort places `i*4` too | the sort, 1st = rA; a constant is rB; a 3-operand chain is (1st + 2nd) + 3rd; rA = 0 one register | Color, RegSimpleAssign | none (no c2force): `symkeys levers --site` |

Per address: our instruction, the original's at the same place (registers masked alignment; verdict `same`, `swap`
or other registers), the decision, the values behind base and index, the c2force line(s) that force the other choice
(an oracle, not a match) and the source levers. `DIR/ours.s` is our listing in ORIG.s form.

### 14.1 Scaled index (`[rcx + rax*8]`): NColor's local priority [C]

Codegen puts the scaled value in the index, always; the registers are NColor's (ncolor.md). In the common shape
(a member array read through an accessor: `mov rcx,[r15]; movzx eax,r12w; mov rbp,[rcx+rax*8]`) both values are
local candidates of one block: the zero-extended index (`OPCONVERT t85 <- i`) and the loaded base pointer, which is
materialised (an OPLOAD) right before its consumer, i.e. after the convert. A local's priority is
nTuples - (last - first), so the base, one tuple long, comes before the index (two tuples) and takes the first free
register of rax rcx rdx ..: ours `[rax + rcx*8]`. Fallout 4's `[rcx + rax*8]`
(ConvertBSDynamicTriShapeToBSTriShape +0x6c0) needs the base's range to be the longer one.

Traced on tests/data/addr17/scaled.cpp (`ncolsim why`: "rax held by t202 ... lever: t202 processed before t85";
`c2force --force reg:t202=rcx --force reg:t85=rax` gives the original's instruction, 3 edits). About 30 code-neutral
spellings change nothing: argument orders, casts, an accessor or not, `i[data]`, `*(data + i)`, uint64 / int indices,
the index copied into a 64-bit local before or after the lock. What flips it changes code as well: a later use of
the base pointer (`if (!d) e = 0;`), an equal-arms test on the base (`if ((__int64)d & 1) return e; return e;`, 101
of 103 lines different in the kit-header version), an explicit unlock in both arms. No code-neutral lever is known
[I: the game's source probably reads the array pointer for something else after the load].

### 14.2 Unscaled index (`[rdx + rdi + 0x10]`): the sort of the folded OPADD [C]

An add folded into the address is ordered by OptLeftWeightTree in pass 2 (section 13's `sib` sites): the operand
sorted first is the base. With two value-numbering temporaries the weight's low half is the hash, 64 * key mod
65536, so the later-made temp sorts after the earlier one. Keys are creation order: the optimiser's walk, then the
assignment tail, then later phases; the loop phase's induction values come last. On tests/data/addr17/unscaled.cpp
(TESQuest::FillAliases' shape, `aliases[i].fill` in a loop): K25 sorts `$o194` (the IV `i*24`, key 224) before `$o131`
(the aliases pointer, key 190): ours `[rdi + rdx + 0x10]`, the game's `[rdx + rdi + 0x10]` (+0x167). `swap F 25` gives
the game's instruction (2 rows). `symkeys levers --site '11:$o131>$o194'` finds nothing: a key added before both
shifts both. The hash wraps: a temp whose key passes 1024 hashes below one made just before the boundary
(`symkeys whatif add:hash@$o100:800` predicts the flip here). In a function the size of the game's (2,324 bytes) the
order is set by where the two keys fall modulo 1024, not by which was made first [C on the synthetic, I on the game].

An OPADD with a load operand (`forms[i]`: `mov r15, [r14 + rax]`) is no sort: codegen puts the load in the index of
a 4- or 8-byte mov (section 13 `memory`; addrwhy prints the sort's row with that status).

Before this, opsites read no x64 folded address: NColor renumbers temps after codegen, so the final IL's
`[rdi=t218+rdx=t220]` never matched the codegen IL's `[t224+t190]`; it now matches by the instruction's codegen tuple
(`K 25 ... swap ours: $o194 (key 224), $o131 (key 190)`, the sort row of a former `n-ary ... 0 sites`).

Tests: `addrwhy17_tests` (tests/run_tests.py, C2_BUILD=17.00): both fixtures against our own listing with base and
index exchanged.

### 14.3 x86 (13.00.9466, 13.10.3077, 14.00, 15.00): the same split; the registers are RegAssign's or Color's [C]

Traced on tests/data/addr86/addr86.cpp (`/O2 /GS- /MD`; the listing is the same on all four builds), each with
c2force as the oracle:

- **Unscaled: the sort.** `movsx ecx, byte ptr [edi + eax]` (`p[j + k]`, `p[j]` used too) is the folded OPADD
  `$o60 + _k`, K13; `--force swap:13` gives `[eax + edi]` and nothing else on 14.00, 15.00, 13.10.3077 and
  13.00.9466. `lea edi, [edx + ecx]` is K12 (`_p`, `_j`): `swap 12` gives `[ecx + edx]`. **[C]**
- **Scaled: codegen.** `mov esi, [eax + edx*4]` (`h->arr->data[i]`) is K11's add; `swap 11` changes nothing on any
  of the four builds (the scaled operand is the index whatever the sort). Both registers here are RegAssign picks:
  the index `movzx t81` is pick 3 (edx), the loaded base t144 pick 4 (eax), by the rotation cursor in IL order;
  `--force scratch:t144=edx --force scratch:t81=eax` gives `[edx + eax*4]` (13.10 and 14.00 traced; the later
  rotation picks move with them, so 6 more lines differ). A value that is a Color web (a loop index, f2's `_i`)
  is a `reg FUNC VAR REG` line and `rasim need SNAP reg:VAR=REG`. **[C]**

What addrwhy needed besides the x86 wiring: opsites did not read K13. The add was made by the optimiser
(reassociation of `p + (j + k)` to `(p + j) + k`, sharing `p + j` with `p[j]`), so its sort has line 0, and when it
was folded its tuple's memory went to a later load (`mov t144 <- [t67]`), so the "tuple is no codegen instruction"
test failed too. `fold_addresses` now also pairs such a sort with a two-register address through a shared named
operand (`_k`, unique on both sides), and matches the address in the final code by its codegen tuple on every build
(before: x64 only; on x86 `_k` is loaded into t142 after codegen, so the names differ). The report:

```
+0x28  movsx ecx, byte ptr [edi + eax]
        orig  401028 movsx ecx, byte ptr [eax + edi]   [swap]
  base  t138     edi  Color web t138; pop 2 prio 24 -> edi
  index t142     eax  RegAssign pick #7 of t142 (cursor eax, ROT)
  decision: OptLeftWeightTree's sort of the folded OPADD (pass 2): the operand sorted first is the base
  K 13 line 0 OPADD swap: $o60 (key 138), _k (key 1)   want: _k (key 1), $o60 (key 138)
    c2force (oracle, not a match): `swap ?f1@@YAHPAUHolder@@GPADHH@Z 13`
```

x86 run: one traced compile with c2scratch's hooks (RegAssign picks, Color's allocations, the final IL), the
`symkeys sites --asm-vs` bundle for unscaled addresses, and `regs --export` only when a Color web is involved;
`DIR/scratch_snap.json` is the `rasim scratch` snapshot the `want:tN=REG` line names. Not ported: cl 17.00 x86
(NColor; c2ncol / ncolsim apply, as on x64).

### 14.4 Xbox 360 (14.00.6251, 15.00.8153): rA is the first sorted operand [C]

PowerPC's indexed loads and stores (lwzx, lbzx, lhzx, stwx, stbx, sthx, lfsx, stfsx, lvx128, stvx128, lvlx ...) take
EA = (rA|0) + rB: no scale and no displacement, so every `p[i]` is an add folded into the access. Traced on
tests/data/addrppc/addrppc.cpp (f1: integer, byte, float and a 3-operand chain; g: VMX128 loads and stores):

- **rA = the first operand of the folded OPADD's pass-2 sort**, on both builds, for all 12 two-register addresses
  of f1 and g (6251 and 8153 alike). The scale does not decide here: `p[i]` with 4-byte elements is `i*4` (a
  subtree, SU1) plus `p` (a leaf, SU0), so `i*4` sorts first and is rA (`lfsx f0, r10, r27` = `[m*4 + fp]`); a
  loaded base against a scaled index (`h->arr->data[i]`, both SU1) goes by count and hash. Swapping two parameters'
  keys (f1 with `int j, int k, char* p`) turns `lbzx r11, r31(p), r30(j)` into `lbzx r11, r30(j), r31(p)` on both
  builds, with the sort. There is no c2force on these builds, so the flip is shown through the keys, not forced. **[C]**
- How the address keeps the order: an add folded at codegen (`OPADD t74 <- t192 s` + `OPASSIGN [t74+0] <- 5` ->
  `stwx [t192+s]`) takes the OPADD's operands in order; a vector access is lowered as `add t65 <- t64 v` +
  `lvx128 [r0+t65]` and folded after dop2_PostLowerPreRegAllocGlobalOpts into `lvx128 [t64+v]`, again in the add's
  order. A 3-operand chain sorted `j, k, p` is coded `(j + k) + p`: rA the sum of the first two, rB the third. A
  constant kept in a register (`[srcMat + k0]`, a VMX128 offset) sorts last by weight: rB. rA = 0 (`stfiwx f0, 0,
  r9`, `lvx128 vr0, r0, r11`): an address of one register, codegen's; it is also what the original shows where its
  add has another use and stays an instruction of its own. **[C]**
- Spellings that keep the order (6251, `idx[j]` with 2-byte elements: `lhzx r3, r11(j*2), r3(idx)`): `j[idx]`,
  `*(unsigned short*)((char*)idx + j*2)`, a named `int o = j * 2`, `unsigned short* q = idx + j`, and `j*2` used
  again elsewhere (CSE: a `$o` temp, still first by hash). SU decides first; a key edit cannot flip SU1 against
  SU0. **[C]**

**Grand Theft Auto IV TU8** (the LSC4 reconstruction's near-miss drafts, read only; 6251 `/O2`, words against the
TU8 image as x360check compares them): of 728 drafts, 672 compiled to a function the tools could name (44 symbols not
in the object, 12 compile errors), 629 with the game's word count. **22 (3.3%) have at least one X-form word whose
rA and rB are exchanged against the game's** (33 words), and **in 2 that is the only difference**: 0x82443D40
(`lwzx r8, r9, r31` against the game's `r31, r9`; 1 word of 219) and 0x829332C8 (`stfsx f12, r11, r8` against `r8,
r11`; 1 of 122); in 3 more it is one of at most 3 differing words (0x829B16D8, 0x8296A0F8, 0x82855A18). addrwhy on
those 22 and 80 other drafts (94 traced; 1,056 X-form addresses): 499 rA = 0, 144 a constant in rB, 413 sorts, of
which 305 are tied to their sort K, and every one of the 305 has rA = the first sorted operand (none the other way
round); 30 of the 32 `swap` sites are tied. The 108 not tied are adds the sorts do not name (an offset temp shared by
several accesses, made after pass 2 by the loop phase, or operands renamed). Both 1-word misses are two `$o` temps
past the 1024-key wrap (0x82443D40: `$o2606` key 1139, hash 1cc0, before `$o2265` key 1066, hash 0a80); `symkeys
levers --site` finds only `sub:tmp@...:64` / `sub:hash@$o2076:64` (64 fewer temporaries made before them). 0x82443D40
is now a stock match: three code-neutral edits (`int& c = counts[idx]; bucket[idx][c++] = i;` and both zeroing loops
written as pointer loops to `counts + 9` / `sums + 9`) move those keys by -52. The shift also had to be a multiple of
4, because the function's float sorts are memory leaves whose hash keeps only key & 3 of their base (section 14.5).
**[C]**

How addrwhy ties an address to its sort (opsites' x86 listing reader does not read PowerPC): the sort's tuple is the
OPADD at dop2_Codegen (`OPADD t65 <- t64 v`); the final instruction (EncEmitFunc, one tuple per word) has the tuple of
the lowered access, whose address names the add's operands, directly or through the lowered `add` it was folded from
(the same tuple as the OPADD). A sort is paired by that tuple, else by the address's names (stable from codegen to
the final IL), else by one name where the sort's other operand is a load (`OPADD t90 <- [t67+0] t68`, the final
`[t150+t68]`). Report per site: our word, the original's (`--image GAME.pe --va VA`, or a listing / `ADDRESS WORD`
rows; position for position when both have as many words, else masked-mnemonic runs), the verdict, K and the two
operands' weights, the codegen add, and for `swap` either the `symkeys levers --site` line (equal SU: keys decide)
or that SU decides (the original's operands differ in shape). `--regs` adds the regs rows of both values.

Tests: `addrwhy86_tests` (x86 builds: verdicts, the `scratch` / `swap` lines, and the oracle compile `swap F 13`) and
`addrwhy_x360_tests` (both Xbox builds: every X-form address paired, the chain, two swapped words found) in
tests/run_tests.py.

### 14.5 Xbox 360 14.00.6251: memory-leaf and call-result hashes [C]

OptLeftWeightTree (0x108800c7) sorts as on x86 (section 3). The weight is SU << 24 | count << 16 | hash, computed
by 0x1087e707 with the hash function at 0x1087d6ac, and the sort is descending and unsigned. The hash is 16 bits
(`and eax, 0xffff`), so every sum below is mod 2^16. OptHashNode's opcode base is 0x295: OPADD (0x2c3) adds 0x2e and
OPCALL (0x2da) adds 0x45. hn(k) = ((k & 0x7ff) << 5) ^ (k >> 11) is a named symbol's hash: 32 * key below key 2048.
A temporary without a single definition hashes 64 * key. Traced on cl 14.00.6251 only: there is no 15.00.8153
c2.dll to check against.

- **A memory leaf `[base+d]`** (SU0 n1, integer or float) hashes **fold(d) + 8 + (hash(base) << 8)**. 8 is the
  memory opcode minus 0x295. The index never enters. If the base (or, when the base has none, the index) is a
  temporary with a single definition, the leaf takes that definition's whole weight instead (f_named's `[p+4]`:
  SU1 n2 h0076, the weight of the OPADD `p + 4`). Otherwise:
  - a value-numbering temporary as the base (64 * key) gives **((key & 3) << 14) + 8 + fold(d)**: h0008, h4008, h8008
    or hc008. Only key mod 4 counts: i_loop's leaf load through t165 is h4008. symkeys.py already models this
    (`KEYED_BASE`, `_g(base) << 8`).
  - a named base gives **((hn(key) & 0xff) << 8) + 8 + fold(d)**: key mod 8 below 2048. In f_named, `p->x` (p key 2)
    is h4008 and `q->x` (key 1) is h2008.
  - `fsubs`, `fdivs` and integer subtracts are not sorted: their operands keep the source order. An lfsx's
    two-register address is made at codegen, so in pass 2 its operand is still `[t+d]`.

  89 of 89 leaf memory operands in pass-2 sorts are predicted: 61 with a temporary base, 28 with a named one, over
  probes and 9 LSC4 near-miss drafts (0x82443D40, 0x8296A0F8, 0x827B8198, 0x826252E0, 0x8264F758, 0x82798FF8,
  0x822F7AC8, 0x827B3068, 0x82976BC8). All 73 memory operands that were not leaves had a single-definition base. In
  0x82443D40 the fadds and fmuls sorts are such leaves on the loop's induction temporaries, the same keys as the
  lwzx sort. A key edit that flips the lwzx without flipping them must therefore move those keys by a multiple of 4.
- **A call result** (SU8) hashes from the key k of the object it is called through:

      virtual, slot 0      (hn(k) << 8) + 8 + 2*hn(k) + 0x8B
      virtual, slot s >= 1 (hn(k) << 8) + 8 + 2*hn(k) + 0xA1 + 8*s
      direct FreeF(p)      2*hn(k) + 0x73                          (SU8 n5)

  The constants are measured: slots 0, 1, 3 and 4 and the direct call from traced weights, slot 2 from the order
  (pointer `==`), slot 4's float result by the same rule. The weight trees (below) show where they come from: the
  call is OPCALL (0x45) over the load of its target (the vptr load `[p]` is a memory leaf, hn << 8 + 8) at shift 0 and
  the `this` argument OPARG(p) at shift 1. Two calls with equal SU and count go larger hash first. The 16-bit wrap
  reorders them at a few keys. For slot 0, k = 254 gives 0xFF88 + 0x8B = h0013, so it sorts after k = 250's h7f13.
  Below key 2048, adding the constant wraps at 127, 254, 1151 and 1278 for slots 0 and 1, and also at 381 and 1405
  for slots 3 and 4. A direct call wraps from k = 1023, so key 1022 sorts before keys 1023 to 1030.

  The formula agrees with all 1,272 fitted points of two calls and all 160 held-out probes (`==`, `+`, a direct
  call's `!=`, pointer `==`). A fit without the constant gets 159 of 160; its one miss is 254 / 250 above. The
  formula also agrees with 264 of 264 probes at the wrap keys (slots 0, 1, 3, 4 and direct, both definition orders;
  the fit without the constant gets 48), and with 108 of 108 `==` / `!=` of two calls by codegen order (compares
  had no `sites` row then: now 14.6). From key 2048 up, where hn's `>> 11` term enters, the formula holds too: the 158
  pairs of calls in 14.7's grid with an object key from 2048 to 8,156 (119 with both) come out in the predicted order.

  The `sortx` hook of this build logs the 69 weight-tree words of 7.2 (the tuple has 14.00 x86's layout;
  `symkeys_wt_op0` 0x295), so `whatif` / `levers` re-weigh every operand, call results included. On
  tests/data/addrppc/hash6251.cpp, `add:frame@b:4` predicts the flip the compile shows: a (258) is h8113 and is called
  first, while b (254) wraps to h0013. Over 612 LSC4 near misses and 399 matched sources, 70,776 of 70,776 pass-2
  operands with a tree reproduce their traced hash (119 more, an OPADD's operand of weight 0 or one above it, have none
  and keep the traced weight). A call prints as `t75 = call(b key 250)`: the symbols its hash reads.

  The rule in numbers, against two shorter ones in use: "class first (constant < leaf < offset load < arithmetic), then
  a 16-bit key" is wrong for 186 of the 1,745 two-operand sorts without a constant on 200 near misses: SU and count
  come before the hash, not a class (a memory operand with a deeper address beats an addition, a stored
  temporary's definition counts as its tree). "A named local hashes key << 5, a value-numbering temporary key << 6" is
  right below key 2048 (above, a named one adds `^ key >> 11`).

- **An export belongs to its build.** A 6251 export replayed under another build's allocator options (`--from` with
  C2_BUILD unset) had every frame key one too low, which looked as if `add:hash` moved frame keys. The export now
  carries its build (`build`) and `--from` switches to it, with a note on stderr. Under its own build `add:hash` moves
  hash keys (and what reuses them) only.

### 14.6 Xbox 360 14.00.6251: the order of two calls no sort decides [C]

`a->F() - b->F()`, `<`, `==`, `/`, `<<`: such a node is not sorted, but **OptRebuildTuples** (0x1087dfe9) turns its
tree back into tuples and emits the **second operand's subtree first when weight(src0) < weight(src1)** (unsigned;
0x1087e064 for a node inside a tree, 0x1087e457 for a statement's root; the compare is 0x1087d693), unless the node's
type is of the float class (`ty & 0xf000 == 0x5000`, build key `symkeys_float_class`): then the source order stays.
Section 11.7 found the same rule on 13.00.9044. A call's arguments are not such a node.

The hooks `rebuild` / `rebuild2` log it, and `sites` prints a row `OPSUB/eval` whose 1st operand is the one emitted
first. It has no K: `swap FUNC K` counts MscMergeSort calls only. Nodes with a plain leaf on either side print none
(nothing of it is emitted). `whatif`, `levers --site` and `compare` treat the row as a sort: the condition is the
same descending, stable order.

A pair can be settled in **pass 1**: in `(a->F() + 3) / (b->F() + 3)` the value emitted first gets a statement of its
own (it is live across the other call), so pass 2 has no node with both. `sites --pass 2` repeats that pass-1 row as
`OPDIV/p1/eval`.

### 14.7 Xbox 360: orders against the original, `move:` and `name:` (`tools/ppcorders.py`) [C]

    symkeys.py sites  SRC --func F --image GAME.pe --va VA --c2 6251 -- /O2
    symkeys.py whatif SRC --func F --image GAME.pe --va VA add:frame@b:4 --c2 6251 -- /O2
    symkeys.py levers SRC --func F --image GAME.pe --va VA --c2 6251 -- /O2        (or --asm-vs ORIG for --image / --va)

With an original, every pass-2 order is **right**, **WRONG** (the two operands, or the two calls, are the other way
round there) or **unread** (no instruction shows it). `whatif` then says what an edit does to each: **FIX** a wrong
one, **BREAK** a right one, or flip an unread one, and lists what stays wrong. `levers` searches singles and pairs that
fix every wrong order and break none, ranked by wrong left + right broken. Sorts against a constant are only counted.

An operand is identified by the instruction that last wrote its register, a call by its target and its `this`, an
indexed address by addrwhy's pairing (14.4). When no single instruction shows an order it is right if every word of its
source line is the original's. On 399 matched sources: 1,193 right, 0 WRONG, 83 unread.

Two edits stand for source changes a key count cannot express (`name:` in the Python engine only, section 12):

- `move:V,W`: V's declaration statement moves up to just before W's. V's key and the reader's temporaries of its
  initialiser move. Later temporaries keep their place: moving those of V's line as well (inlined callees, value
  numbering) predicted fewer orders (2,585 of 2,601 against 2,601) and keys.
- `name:$oN@W`: an optimiser temporary's value is kept in a named local first referenced before W, with **two
  definitions** (a dead initialiser, or the value assigned again: with one, the local is propagated away and the
  temporary returns). It then takes a frame key and a named symbol's hash. If the new declaration computes something
  itself, its temporaries come on top (`add:tmp@W:n`).

An equal weight after an edit is reported as a tie: the source order decides, which the trace does not show.

**Held-out check** (cl 14.00.6251, GTA IV sources: 180 matched + 60 near misses drawn after the model was frozen, 199 of
them with a declaration to edit; every order of the edited function against its compile):

| real edit | edits | orders right | orders that really changed: predicted | false flips |
|---|---|---|---|---|
| n dead initialised locals added | 250 | 8,467 / 8,467 | 60 / 60 | 0 |
| the same removed | 250 | 8,465 / 8,467 | 58 / 60 (2 ties) | 0 |
| a declaration moved up | 207 | 7,088 / 7,093 | 31 / 36 (2 ties; 3 in one function, whose move adds a late temporary) | 0 |
| a statement inserted, keys added where the trace has them | 91 | 2,333 / 2,333 | 11 / 11 | 0 |
| two calls (12 shapes, 12 operators, object keys 1 to 7,407), pads added | 520 | 520 / 520 | 105 / 105 | 0 |

(1, 1, 131 and 241 orders have no counterpart in the edited compile: their operands became other symbols.)

The weights are the strong part. Which keys an arbitrary rewrite adds is not predicted: a loop written another way
or a new reference makes temporaries only a compile shows.

**On two matched functions**, from the unfixed source: 0x829B16D8's top `levers` answer is its known fix
(`name:$o1511@off1`, both wrong orders fixed, 0 broken; naming it earlier breaks `off0`). 0x82443D40's wrong `lwzx`
needs its two bases' keys shifted (`sub:tmp@..:52`, 0 broken); the real fix rewrites two loops and moves them by -52
and +12, and those traced keys give the wanted flip and 0 broken in the model too.

Tests: `symkeys_x360_hash_tests` (6251: the slot-0 wrap at keys 254 / 250, and the memory leaves' temporary and
named bases) and `symkeys_x360_order_tests` (6251: tests/data/addrppc/order6251.cpp) in tests/run_tests.py.
