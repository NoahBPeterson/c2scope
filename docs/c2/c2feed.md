# c2feed: feed IL straight into c2's back end

`tools/c2feed.py` replaces one or more functions' tuple streams **at Lower's entry** with IL we supply, then lets c2
finish the compile (Lower, register allocation, scheduling, encoding). It answers the question the C++ route cannot
answer on its own: **does this IL compile to the original machine code?** A miss through C++ can be the IL (Recover)
or the C++ spelling (Write); a miss through c2feed is the IL alone.

**Fed code is never a match for the project.** A match is stock cl compiling a source to the original's bytes. A fed
object comes from a hooked c2 and an IL file no source was shown to produce. It says the IL is right, not that a
source exists.

## Pieces

| piece | what it does |
|---|---|
| c2trace.dll `ipoint` (tools/c2trace.py, the `c2feed` section of DLL_SRC) | at `Lower`'s entry, for each function named in `%C2FEED%`: dump the stream as FIL (`mode dump`), or build a new stream from FIL with c2's own `TupAlloc`, `newlabel`, `SymMakeTmpReg` and `TupAddToBranchList`, splice it between ENTRY and EXIT, and rebuild the flow graph (`FgBuildFlowGraph`) |
| `tools/c2feed.py` | `dump`, `feed`, `roundtrip` (FIL dump fed back), `textrt` (c2il's text dump through il2fil fed back) |
| `tools/il2fil.py` | IL text (the c2il / lift2il dialect) -> FIL against a skeleton; `lifted_prepass` for lift2il's output |
| `tools/lfeed.py VA..` | Spore rows: lift, write the lifted C++ (the skeleton), feed the lifted IL, score with lbench's scorer |

Builds: 14.00.50727.762 and 15.00.30729.1 (addresses in `tools/c2builds/15.00.30729.1.json`, `dll` keys `fd*`).

## FIL

One line per stream tuple between ENTRY and EXIT; ordinals count the old stream's tuples of that class.

```
L <n> [label symbol bytes +0x2c..+0x4b]   a new label (the bytes carry the loop-head mark: $LL and its alignment)
P <ord> <op>                         the old pragma <ord>, reused
I <ord> <kind> <op> <ty> <ifl> <line> <w0c> <w18> <w1c> <w20> [tail words] | dst leaves | src leaves
C <i> <j>..                          branch i's cond-setter list
R <n> <i>..                          label n's references, in list order
D <sym> <i | -1>                     a temp's defining instruction (-1: none, a register candidate)
N <id> <type> [v|v1]                 a new temp (c2's SymMakeTmpReg), named n<id>; v: made a local variable
                                     (SymPromoteTmpvar; v1 also gives it a points-at set)
```

A leaf is `kind.op.type.w0c.w10.f14[.payload]`; symbols are `hN` (the old stream's N-th symbol), `nN` (new),
`LN` (label), `xRVA` (inside c2.dll: physical registers, the candidate mark), `0`. A memory leaf nests its base and
index in `( )`; `^sNb` / `^dNi` is the same object as src / dst N's base / index (c2 lists a memory operand's
registers again as sources).

## What has to be right (measured)

Round trip of `work/own/a.cpp` at 15.00 (72 functions), one hidden field dropped at a time:

| dropped | result |
|---|---|
| nothing | 70 identical listings, 1 same bytes, 1 switch unsupported |
| leaf words +0xc, +0x10; lflags above 0x3f; instruction words; instruction flags; memory alignment; label-ref order | the same |
| memory leaves' points-at-set (PAS) index set to 0 | crash (not a valid index) |
| ... set to the calls' set (may alias anything) | 68 identical, 3 different (store / load order) |
| a temp's defining-instruction link | crash |

So the text dialect needs: which temps are values (one definition, one use, one block) and which are register
candidates, roughly right PAS indexes (il2fil takes the skeleton's PAS of the same memory shape), and the view
operands (`a~b`: a narrow read of another temp, `C2TRACE_ILVIEW=1`). With those, MSVC's own IL text fed back
(`textrt`): 70 of 72 identical, 1 same bytes, 1 switch unsupported; also identical on a 110-instruction Spore
function (005e9a00's lifted C++).

## Lifted IL (lfeed)

The skeleton is the lifted C++ (the writer's first text): it supplies parameters, globals, callees, frame arrays and
call signatures. `lifted_prepass` brings lift2il's lines (after `ilraise.machine`) to c2's Lower-entry shape:
lifter names onto skeleton symbols (`_this` -> `self`, `g_` / `ga_` through alias roots, `_lN` through the frame
array's aliases), calls with their points-at sets, CRT calls the writer made intrinsics as those intrinsics,
returns as `OPRET` + goto exit, three-address machine ops as IL ops, float constants the writer folded read from
the image, symbol addresses forwarded into `[t]`, dead temps dropped, OPARGs last argument first. A name it cannot
place is a refusal, never a guess.

First results (2026-12-11), solved Spore rows: 11 of 13 rows whose lifted IL already equals MSVC's IL MATCH from the
lifted IL alone; 005e9a00 DIFF (89.7% of instructions aligned: argument order, `sar`/`add` where the original has
`lea`, one more register).

Not supported yet: switches (OPSWITCH), EH (OPPUSHSTATE ...), inline asm, functions the skeleton does not compile.

### What c2 needs from fed IL (found 2026-12-12)

Each found by a crash or a wrong result, then confirmed by feeding c2's own IL back with the one thing changed.

| missing or wrong | what happens | il2fil now |
|---|---|---|
| the scope markers `OPBLKSTART` / `OPBLKEND` (early point) | every store to an address-taken local is dead: a struct filled and passed by address comes out as just the call. c2's own IL without its two markers does the same | all of the skeleton's markers: starts first, ends after the exit label (`IL2FIL_BLK`) |
| a value temp nobody reads | `FindSetccPattern` (setcc) and `LoFindTmpRegUse` / `LoSDSUPeep` look for its use and read through null | unread setcc (with its compare), div and mod results dropped (`IL2FIL_DEADQ`) |
| intrinsic 0x219 after a varargs call | c2 makes a tail jump and drops the caller's pushes | `IL2FIL_POST219` |
| a float compare's g / ge without the ordered bit (cc \| 0x100) | unordered-true branch (`jp` paths) | `IL2FIL_FORD` |
| a float pushed through an int argument temp | different code; at Lower an x87 internal error (fpreg.c 949) | the argument temp takes the float type (`IL2FIL_FLTARG`) |
| a negated setcc as `cc ? 0 : 1` | (with the dead one, a crash) | `cc' ? 1 : 0`, as the front end writes it |

Not needed: the tuple word at +0x1c (the front end's 0x100 / 0x200 / 1 there) and line numbers; c2's own IL fed back
without them is identical.

### Mixing two functions' IL (early point, found 2026-12-26)

Tuples of one compile put into another's stream (`C2FEED_AT` = `?ItfBuildInterference@@YIXPAUtagFUNC@@@Z`):

| rule | otherwise |
|---|---|
| a tuple taken from another file carries a line number of the file being compiled (or none) | `LiFSetNewFile` crashes |
| a new local gets the other compile's type (`ty=` on the dump's `Y` line: the size is in it, `607c` = a 0x7c-byte aggregate) | a structure becomes 4 bytes |
| a narrow view `A~B` of a temp is made with a `V` line, not as a second temp | the allocator crashes (`SbvOr` under `RegBuildGlobalConflict`) |
| `N .. v`, not `v1`: the points-at tables are not built yet at this point | `ItfAddPasForTmpVar` crashes |

The dump's `Y` lines: `Y hN KIND ID NAME [root=.. off=..] [ty=TYPE]`. A function's symbol has id 0 and its KIND byte
means nothing (it is part of the name's pointer). A crash inside c2 is logged as `# exception .. callers VA ..`: return
addresses into c2 found on the stack, innermost first; a few may be stale.

Views (`V` lines) that c2 did not make itself, into a block at an offset, crash later passes
(`ReachingOccurGenKill`, or outside c2 at Lower): a word of an address-taken block with no symbol of its own is still
a refusal / crash.

Running many feeds: `MSVC_ENSURE_WINE=0` when the wine on the machine is a pool wrapper (one prefix per call);
msvc.py's own wineserver start then waits on a busy pool slot while holding its lock and every compile stalls.
