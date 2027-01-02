# c2trace: watching c2.dll's decisions during a real compile

`tools/c2trace.py` compiles a `.c` file with a traced copy of the VS2005 SP1 back end (c2.dll 14.00.50727.762)
and prints a log of chosen c2 functions being entered, being left, and of chosen instructions being reached,
together with registers and values you pick (struct fields, globals, table lookups, strings).
The point is to answer "why did it pick ebx here?" by watching the deciding code run, without guessing.

Status: **it works.** Every claim below is marked CONFIRMED (read in the code/binary, or seen in a traced compile)
or INFERRED.

## Quick start

```sh
uv run tools/c2trace.py install          # once: patch the traced copy's c2.dll, build c2trace.dll
uv run tools/c2trace.py t.c              # default hooks: @Color@4, @Spillcosts@12
uv run tools/c2trace.py --exit \
    -H '@Color@4=g10d123ac>0>0>4$' \
    -H '@ChoosePhysReg@12=s1>0x1c/xa1>0x10>0x1c~10cec7b8$' \
    -H '@ChoosePhysReg@12+0x279=esi~10cec7b8$,esi~10d14f10,ebx~10cec7b8$,s5' \
    t.c -- /Oy-                          # cl args after --  (default /c /O2 /FAsc)
```

Options: `-H/--hook` (repeatable), `--exit` (log returns of every entry hook), `--max N` (stop logging after
N events), `--raw` (raw log), `--keep DIR` (keep `c2trace.cfg`, `c2trace.log`, the `.obj` and the `/FAsc` listing).
Options may come anywhere before `--`, before or after the source path; everything after `--` goes to cl
unchanged. A relative source or `--keep` path is taken against the caller's cwd (resolved before the compile;
this holds for every subcommand, which all go through `run_trace`), except that from the repository root a relative
`--keep` outside `work/` goes to `work/keep/` (the root is not a scratch place), and a missing source stops the run
before any directory is made. Earlier, `src --keep d -- /O2` could fail
in argparse and a relative `--keep` did not reach the compile under wine or on the compile server.
An include path after `--` may be a Unix path (`/I/abs/dir`, relative or absolute) or a wine drive path
(`/IZ:\abs\dir`, as a caller that runs cl under wine itself spells it); both work locally and on the compile server.
Earlier the server's client got a drive path glued under the cwd (`Z:\cwd\Z:\...`: "Cannot open include file")
while c2force compiles, which never go to the server, took it.
`install` writes the patched c2.dll and c2trace.dll by rename, so compiles that are running keep the old copy.

The traced toolchain is `work/toolchain/vs2005-trace`, a dereferenced copy (`cp -RL`) of
`work/toolchain/vs2005`. `install` changes only `VC/Bin/c2.dll` there (re-patched from pristine `Bin/c2.dll`
every time, so it can be run again) and adds `VC/Bin/c2trace.dll`. `Bin/` and the original toolchain are not touched.

## Demo (the 10-line test function)

`work/scratch/glass_tracer_demo/t.c`:

```c
int g;
int sum(int *a, int n, int k)
{
    int i, s = 0, t = 1;
    for (i = 0; i < n; i++) {
        s += a[i] * k;
        t ^= a[i] + s;
    }
    g = t;
    return s + t;
}
```

`/O2` puts i, s, t, n, a in eax, edx, esi, edi, ebx, uses ecx for a[i], and uses ebp for a[i]*k. Running the
three hooks from Quick start (without `--exit`) prints (cut down, CONFIRMED):

```
    0 > @Color@4  ecx=0 edx=d0f3e4 eax=0 esp=22ebf8  g10d123ac>0>0>4$="_sum"
    1 > @ChoosePhysReg@12  ... s1>0x1c=8 s2=0
    2   > @ChoosePhysReg@12+0x279  esi~10cec7b8$="eax" esi~10d14f10=0 ebx~10cec7b8$="noreg" s5=d17990
    3   > @ChoosePhysReg@12+0x279  esi~10cec7b8$="ecx" esi~10d14f10=0 ebx~10cec7b8$="eax" s5=0
    ...                              (edx, esi, edi, ebx, ebp are tried too; none beats eax)
    9 < @ChoosePhysReg@12  eax=d17908  a1>0x10>0x1c~10cec7b8$="eax"
   10 > @ChoosePhysReg@12  ... s1>0x1c=9      -> candidates ecx..ebp        -> picks "ecx"
   18 > @ChoosePhysReg@12  ... s1>0x1c=6      -> candidates edx..ebp        -> picks "edx"
   25 > @ChoosePhysReg@12  ... s1>0x1c=7      -> candidates esi,edi,ebx,ebp -> picks "esi"
   31 > @ChoosePhysReg@12  ... s1>0x1c=4      -> candidates edi,ebx,ebp     -> picks "edi"
   36 > @ChoosePhysReg@12  ... s1>0x1c=5      -> candidates ebx,ebp         -> picks "ebx"
```

How to read it: `@Color@4` (10b0cf40) is the graph-coloring register allocator. It runs once per function, and
the function's name is `[[_CurFunc]+0]+4`. `@ChoosePhysReg@12` (10b14b70) runs once for each global pseudo that
gets a register. The probe at +0x279 (10b14de9) sits in its loop over `_RegOrders[class]`: `esi` holds the
candidate register's number, `[_ChoosePhysReg_weights + 4*esi]` holds that register's weight, `ebx` holds the
best register so far, and `[esp+0x14]` holds the best weight. In this function every weight is 0, the compare is a
strict `<` (`cmp [esi*4+weights], eax; jge` at 10b14df1), and so the first register in the order that is still
free wins each time. The six pseudos therefore get eax, ecx, edx, esi, edi, ebx, which is `_RegOrders[0]` in
order. That fully answers "why ebx" for `a`: it was colored last, and ebx was the first free register left.
(CONFIRMED by the trace. That `s1>0x1c` is the pseudo's number is INFERRED: `+0x1c` is the field that
ChoosePhysReg hashes with `& 0x3ff` at 10b14bb2.) ebp is not picked in any ChoosePhysReg call: the a[i]*k temp
gets it from some other path (INFERRED).

The traced compile is byte-identical to an untraced one. CONFIRMED: the `/FAsc` listings are identical for
t.c, for a three-function t2.c, and for `src/c2/bitvect.c` (868 lines, 6 hooks, 10,772 events). The `.obj` differs
only in the embedded obj path and the COFF timestamp. Traced compiles take about 1-2 s, which is the same as untraced.

## How it works

1. **Cave in c2.dll** (`patch_c2` in c2trace.py). CONFIRMED by disassembling the patched file:
   - The PE entry point moves from `__DllMainCRTStartup@12` (RVA 0x1d706d, VA 10cd706d) to a 45-byte cave at
     RVA 0x1d7bb0 (VA 10cd7bb0). The cave sits in the zero slack after the end of .text (VirtualSize 0x1d6bab,
     raw size 0x1d7000; for .text, file offset == RVA). The .text VirtualSize grows to 0x1d6bf0 so that the cave
     is mapped, the PE checksum is recomputed, and nothing else changes (same file size, sections, SizeOfImage).
   - The cave is position-independent: `cmp [esp+8],1 / jne` (DLL_PROCESS_ATTACH only), `pushad`,
     `call $+5 / pop ebx`, `push "c2trace.dll"`, `call [ebx + (IAT LoadLibraryA - here)]` (the IAT slot of
     KERNEL32!LoadLibraryA is RVA 0x1d8028 = VA 10cd8028; c2 already imports it), `popad`,
     `jmp __DllMainCRTStartup@12`.
   - LoadLibraryA finds c2trace.dll in cl.exe's directory (`VC/Bin`). If the DLL is missing, the call returns 0
     and c2 runs normally.
2. **c2trace.dll** (C source: `tools/c2trace_dll.c`, built `/O2 /MT /LD` with our own cl). Its
   DllMain runs while c2's DllMain is still pending, which is after the loader has applied c2's relocations.
   - If `%C2TRACE_CFG%` is unset it does nothing, so the traced toolchain can also be used as a normal compiler
     (CONFIRMED: the output is identical).
   - Otherwise it reads the config and, for each hook, builds a trampoline in VirtualAlloc'd RWX memory:
     `pushfd; pushad; push esp; push id; call on_entry; add esp,8; popad; popfd; <displaced instructions>; jmp back`.
     It then writes `jmp trampoline` (5 bytes, with int3 over any remaining displaced bytes) over the hook address
     in c2's .text, using VirtualProtect. All registers and flags are preserved. The displaced bytes are copied
     from memory, so relocated absolute operands stay correct. Relative `jcc`/`jmp`/`call` among them are
     re-encoded as rel32 to the same target (the config's `i` lines).
   - **Exit logging**: on_entry saves the return address in a shadow stack `frames[depth]` and replaces it with
     the address of exit stub `depth` (`push depth; jmp common`; one 10-byte stub per depth level, 4096 of them).
     The common stub does `pushfd; pushad; push esp; call on_exit_`. on_exit_ logs eax/edx and the exit specs,
     writes the real return address into the slot that `push depth` used, and the stub's `ret` goes there. Using
     one stub per depth level means a return never has to be matched by guessing. On entry, frames whose
     saved esp is <= the current esp are dropped first (they are dead, e.g. after a longjmp).
   - Log lines are buffered (64 KiB) and written with WriteFile to `%C2TRACE_LOG%` when the buffer fills and at
     DLL_PROCESS_DETACH. CONFIRMED: when c2 dies with C1001 the log is still flushed, because cl exits normally.
   - Memory reads made by specs are wrapped in `__try/__except`, so a bad pointer logs `?` instead of crashing.
3. **c2trace.py** (the Rust engine: tools/c2rs/crates/toolchain, hook.rs) resolves each hook's name to a VA (the build's
   table and `work/index/c2.dll.csv`) and chooses the displaced instructions. It refuses a hook if:
   - fewer than 5 bytes are available before ret/int/indirect branch/loop/jecxz;
   - an instruction in the containing function branches into the displaced bytes;
   - the detour would run past the end of the function;
   - a probe is not on an instruction boundary.

   It then writes the config (config.rs), runs cl of `work/toolchain/vs2005-trace` with the C2TRACE_* variables (as Z:\
   paths; run.rs), and decodes the log. `c2scope c2trace ARGS` is the same program without Python.

Raw log format (`--raw`): `E seq depth hook eax ecx edx ebx ebp esi edi esp | specs...` and
`X seq depth hook eax edx | specs...`. `esp` is esp at the hooked instruction (at function entry, `[esp]` is the
return address).

## Adding a hook

You don't edit code: `-H` is the whole interface.

- **Pick the function**: `uv run tools/card.py c2 --module color` lists a module's functions, and
  `uv run tools/card.py c2 @Name@N` prints the decompile and disassembly. Work out where its arguments live.
  c2 is /Gr fastcall (ecx, edx, then the stack), but under LTCG internal functions often take arguments in other
  registers: `@ChoosePhysReg@12` takes one in eax (`mov esi, eax` at 10b14b83) plus two on the stack (Ghidra's
  `param_3`, `param_4` = `s1`, `s2`).
- **Entry hook**: `-H '@Name@N=spec,spec/xspec,spec'`. Specs before `/x` are logged at entry. Specs after `/x` are
  logged at return (this turns on exit logging for that hook). Use `aN` in exit specs to reach the entry stack words,
  because the callee's argument area has already been popped and overwritten by then.
- **Probe on an instruction**: `-H '@Name@N+0xOFF=specs'` or `-H <hex VA>`. It logs every time that instruction runs.
  `sN` is `[esp+4N]` at that point, so locals at `[esp+X]` are `s(X/4)`. Probes have no exit logging. Pick an
  instruction that no branch targets inside the next 5 bytes. The tool checks branches within the same function;
  it does not check branches from other functions.
- **Spec language**: `base { '>' off | '~' table } [ '#' n | '$' | '%' | '%+' ]` (`%`: IL dump from tuple v, `%+`: the same with notes and the P/C/A lines, see `il`)
  - base: `eax ecx edx ebx esp ebp esi edi` (values at the hook), `sN` (stack word N), `aN` (entry stack word N,
    saved, so it can be used at exit), `gHEX` (a c2 VA as a constant, e.g. a global's address; adjusted if c2 were
    rebased).
  - `>off`: v = dword [v + off]. `~HEX`: v = dword [HEX + 4*v] (index a table of dwords or pointers).
  - `#n`: log n dwords at v. `$`: log the C string at v (≤79 chars, non-printables shown as `.`).
- **Global addresses** come from `llvm-pdbutil dump -publics work/pdb/c2.pdb`: `addr = 0003:X` is .data, VA
  10d06000 + X; `0002:X` is .rdata, VA 10cd8000 + X.
- More than about 10 hooks? The DLL takes up to 128 hooks, 12 entry plus 12 exit specs each, and nesting up to
  4096 deep.

## `regs`: the register-allocation report (predict, don't permute)

```sh
uv run tools/c2trace.py regs tu.cpp --func FUN_00e0a0b0 --why center,this -- /TP /MT /GS /EHsc /Gy
```

For each function whose decorated name contains `--func`, it lists the globregs (variables, parameters,
multi-def temporaries) **in the order Color pops them**, with prio, benefit, nrefs, defOrd, the registers
ChoosePhysReg tried and their weights, and the outcome (register, `spill/defer`, `uncolourable`).
`--why a,b` (or `*`) breaks each prio down by block: `w`, `P`, the block's reference cost and the term, or
the live-through penalty. The terms must add up to the popped prio; the report flags a mismatch (a split or a
recomputed range). Hooks used: `@Color@4+0x401` (10b0d341, gr in ebp just after the pop), ChoosePhysReg
entry/exit and its candidate probe, SpillOrDefer, HandleCurrUncolorable, and four probes in Spillcosts'
end-of-block update (10b11487, 10b11495, 10b114c4, 10b114d2). Code: `tools/c2rs/crates/trace/src/regs*.rs`.

On the default c2 build `regs` also records what the register choice is made from (regalloc.md §4), for
`--export` only; the report is unchanged. Hooks 13..26 (`CHOICE_HOOKS`):
- ChoosePhysReg probes: each member of `nbrs` (10b14bd2: record, web number, avail chunk, benefit, colour, name)
  and each of its PREFs (10b14be3; reached only when its benefit is > 0), the globreg's own avail set (10b14d3f)
  and PREFs (10b14d50), each `_UpdatePrefsBv` partner (10b15152);
- `@InsertInList@8` and `+0x6`: the avail set and up to 7 PREFs (an unrolled `>0x38>0>0..` chain; it ends at the
  first `?`) of every globreg entering the priority list; `@InsertByBenefit@8` marks a deferral;
- six probes on Spillcosts' PREF sites (10b1082d, 10b10883, 10b10c31, 10b10d9c, 10b10e5f, 10b11238): the globreg,
  the register and the other side of the copy.

**Locals and parameters with no row.** After the table, `regs` lists every local and parameter of the function
that has no globreg row, with the reason, e.g. (M&B 0x4bd4d0 with `int len = strlen(line);`):

```text
  not in the table (locals and parameters with no globreg row; `regs --why` cannot break these down):
    value param a globreg; left without a register when pop 8 gave key ebp (UpdateAffectedGlobregs, neighbour): taken off the list before its turn, so it lives in memory
    line  param a globreg; left without a register when pop 8 gave key ebp (UpdateAffectedGlobregs, neighbour): taken off the list before its turn, so it lives in memory
    c     local = local8 in the table (its symbol has no name record by Color)
```

The reasons, by the phase that dropped the variable (tests/data/regmissing.c has one of each):
- not seen by GrgIdentifyCandidates, but in the IL at `dop2_PreLowerGlobalOpts`' entry: every reference removed by
  GlobalOptimize (copy or constant propagation, CSE, dead stores), or, if it is still in the IL at Color, only its
  address is used (`&s`, an aggregate whose fields became separate unnamed locals);
- seen, never made a candidate: volatile (leaf flag 0x40), no SSR, a type class or type the candidate test rejects
  (regalloc.md section 7);
- a candidate with no globreg: address-taken (in the aliased set), or kept in memory before Color with N references
  left (a cheap symbol, `GrgSpillCheapSyms` **[I]**), or no reference left by Color;
- a globreg that was never popped: SpillObvious spilled it (benefit) or folded its def into its use (CmdSubstDef),
  or it was left without a register when a neighbour was coloured (`mark nbr` then `remove` in the decisions;
  the pop that took its last register is named).
Hooks (key `regs_cand` of each build table, built in for 14.00): a probe in GrgIdentifyCandidates just after its
call-target test (the leaf, its flags, type word, the symbol, its kind dword, SSR, key and name; 14.00 10b56361,
15.00 510a4799, 13.10.3077 1077c60c, 13.10.3052 107936fe), one on the store that makes a leaf a candidate (10b563c2,
510a4890, 1077c66b, 10793759), and an IL dump at `@dop2_PreLowerGlobalOpts@4`. The snapshot has them as `missing`
(`name, kind, reason`), and `rasim need` / `want` print the reason when asked about such a variable (`rasim: no
coloured globreg named line: param line has no row in the regs table: ...`). Unnamed locals (`local9`) are
grouped on one line. **[C]**

Snapshot fields added (older readers ignore them): `pops[].choice = {avail, prefs, nbrs[], partners[]}`,
`inserts[]`, `pref_events[]`, `regnames`. Registers are c2 numbers; an avail set is decoded from the first SBV
chunk (bit n of chunk `base` = register `base + n`). A build table for another c2 (tools/c2builds) has only the
first 13 events; then these fields are absent and `rasim check` says the registers were not checked.

Workflow for a register swap: run `regs` on the near miss, find the two variables that took each other's
registers, and read `--why` for both. The difference between their prios is the exact amount the source has to
move, and the blocks where their terms differ say where. Then edit only those blocks and check that the prio
moves the way the formula says *before* comparing bytes. **Ties (equal prio) go to the larger `def`**, in every
class and on all three builds: inside one block that is the value defined earlier, across blocks the value defined
in the later block (regalloc.md §3.4; `uv run tools/c2trace.py regs tests/data/tieorder.c --all-classes` shows it
for int and x87, and with `-- /arch:SSE2` for XMM).

Worked example, Fallout 3 0x00a89680 (the draft differs from the original only by `this` and `center` swapping
esi and ebp): `center` 74 → esi, `this` 52 → ebp. Excluding blocks where both score the same, `center` nets +20
in the loop's compare blocks (it is read in three of them), while `this` nets −2 (+26 for the entry copy from
ecx, minus the penalties for living through the loop). The Y compare that appears once in the final code is
still in both branches at allocation time; it is merged after Color. Every spelling of the compares that keeps
the original's branch tree leaves 74/52. So does an inlined helper taking `this`, a `self = this` copy, or
`/Ox`, `/GS-`, `/fp:strict`. Only reading Y once flips the pair (this 61, center 59), and that changes the code.
This was found independently here and by the f3decomp agent (fn3-test docs/TRACER-a89680.md). The merge is
`FgTryHeadMerge` in `dop2_FinalFlowOpts`, after Color; head merging never runs before register allocation
(il_fg.md rule 12, found with `il` below). Also seen with `il`: before Color, loop optimisation hoists
`lea t243 = center+100` and `lea t252 = center+104` into the preheader, and Color's FoldTooCheapDefs folds them
back into each compare, which is what gives `center` its three loop references.

**x87 values on cl 13.10 (FPColor).** With `--c2 13.10` or `13.10.3052` and `--all-classes`, the x87 rows come
from FPColor (x87.md section 11; port-1310.md section 12), in its order: every web that entered its list once, as
`x87 stack` (kept), `split` (not colourable, popped again as pieces), `split (call)` / `split (depth)` (taken out
by FPInitialRegPressure or FPUpdateRegisterPressure before its pop) or `spill (worthless)` (benefit <= 0).
`--why` prints FPSpillcosts' terms per block (`w` but no `P`: `def 4, use 1+1 -> +6`, `enterload -2`, `store -4`,
`live out, not into block S: popped on the edge -> -w`), and for a web that was not colourable the coloured web
whose end forced the split and its source line:

```
  why c (pop 3): prio 5 = 5
      block   2  w=1   def 4, use 1 -> +5                                src +1..+2
      not colourable: coloured web b ends at src +2 while c is on the x87 stack above it (InsertColoredLifetimeEndSplit: split there)
```

The events come from 19 hooks of the build table's `hooks.regs_fp` (after `regs_dec`; `FpHook` in regs_hooks.rs):
FPSpillcosts' block start, edge pop, use, enterload and def sites, FPAddToPriorityList's insert, FPRemoveSplitGlobregs
(entry and each member), FPSpillWorthless' initial-set exception, the entries / exits of FPSpillcosts,
FPCheckColorability and its sub-tests, FPUpdateRegisterPressure and FPInitialRegPressure, and ColMakeSplitPoint /
FPMakeSplitPoint (every split point made inside FPColor: events `csp` / `fsp`).

**The x87 view.** FPCheckColorability's and FPInitialRegPressure's entry hooks also dump the function as FPColor
sees it, with the `&` spec (c2trace.dll `dumpfp`; the format is in the DLL source's comment): "T X B" a block
(BB, flags, first / end tuple, live-in / live-out / referenced sets as `base:bits` chunks, the 8-entry stack image
BB+0x60, predecessor and successor BBs), "T X I" an instruction (opcode, kind, type, depth +0x16, temporaries +0x17,
line offset, destination and source leaves: `rf` x87-typed register leaf, `x` dies, the globreg with `c` when
coloured, `s1` a register SYM, `.R` +0x18 a register, `k<kind>` any other leaf, `k4n` a call target that leaves the
x87 stack alone), "T X L" / "T X N" labels and other tuples, and one "T X W" line per x87 globreg (number, colour,
first / last block, def and end lists). `--export` keeps the dumps in `fp.ils` (indices into `fp.ilpool`, every
distinct line once; a check event's `il`, `fp.il0` for FPInitialRegPressure's). A compile server whose c2trace.dll
predates the dump (no `# fpdump 1` in the log) is detected and the compile is redone here; redeploy the trace
directory's DLL there. `--export` adds the
snapshot key `fp` (`passes` with each web's terms, `events` in order, `pops`); `rasim check` and `rasim need` use it.
`--export 'DIR/%s.json'` writes one snapshot per traced function (`%s` = its decorated name, made file-safe).

Not covered by `regs`: scratch picks (see `scratch`), names for temporaries (shown as
`t<key>`), and mapping a block number to source lines.

### `--func`: one spelling for every tool

`--func` selects functions by their decorated name. `regs`, `scratch`, `il`, `regmap` (also its `--asm-func`),
`c2sched.py`, `tsweep.py`, `rwsweep.py` and `helpersweep.py` all go through one helper (`c2trace.func_pat`,
`func_match`, `func_decl`, `listing_proc`) and accept:

| form | matches |
|---|---|
| `Class::method` (`N::C::m`, `C::C`, `C::~C`) | names containing `?method@Class@` (`?m@C@N@`, `??0C@`, `??1C@`): the qualifier list is left open, so `C::m` also selects `C` inside any namespace (`?m@C@N@@`) and `N::C::m` a `C` nested deeper (`?m@C@N@O@@`) |
| `::name` | the C++ global function `?name@@...` |
| anything else: `tessellate`, `init_screen@CharSheet`, `_sum`, a full decorated name | a substring of the decorated name, as before |

`rwsweep.py` and `helpersweep.py`, which need the class to find the definition in the source, take
`Class::method` and `method@Class` as well as the decorated name. A listing is searched for the selected `PROC`
whether the name is followed by a space or a tab (C names, and every name on cl 13.10, use a tab; `tsweep`'s
`ins()`/`dst()`/`regdiff` and `regmap --asm-func` used to need the full decorated name and failed on those).
Operators and templates have no short form: give a substring of the decorated name. **[C]** (`regs --func
CharSheet::init_screen`, `scratch --func ::eA`, `regmap --func renderer::tessellate --asm-func renderer::tessellate`,
`rwsweep --func CharSheet::init_screen`, each on 13.10 or 14.00.)

### Immediate candidates: which constant an `imm0` is

Every immediate candidate used to print as `imm0`. `regs` now reads the constant from the candidate's symbol
(kind 0xd; a copy of the operand leaf at symbol +0x28, value or symbol at leaf +0x18, kind and type at leaf +8;
the same offsets on 13.10, 14.00 and 15.00) and shows it wherever the name is shown:

```
  2  imm0 imm        6       2    3    0  ecx           ecx:0 edx:0 ebx:0   = 7 (const, 4 bytes)
  why imm0 = &ga (addr, 4 bytes) (pop 2): prio 4 = 4
      imm0                         gr 1053670  cost 0 -> +0   = &?g_game_vars@@3Uini_file@@A#2 (addr, 4 bytes)
```

- `const`: the integer (decimal up to ±4095, else hex), `addr`: `&symbol`, `&symbol+offset`, `&"text"` for a string
  literal whose text is plain, `code`: `&function`. The size is that of the first use; the candidate is shared by
  every size (immcand.md §2.2). `#2`, `#3`: a second or third symbol that prints alike (the same address through
  another member symbol is another candidate).
- `--why 'imm=7'` or `--why 'imm=&ga'` selects immediates by that text (`--why imm0` still selects them all).
- Nothing existing moved: the `var` column still says `imm0`, the note is appended to the row, to the `why`
  header and to the `--block` lines. The export gets `pops[].imm` and `passes[].grs[gr].imm` =
  `{text, kind, size, value | sym}`; rasim and the other readers ignore them.
- How: two specs are appended to the pop event and five to each end-of-block event (after the existing ones;
  `add_imm` in regs_hooks.rs, positions in `Layout::imm_at`), derived from each build's own hook strings, so the build tables
  did not change. A table can switch it off with `"regs_imm": false`, or give the leaf's layout (`{"pay": "0x14", "name": "0x18"}`: the VC6 back ends). The IL dump (`--blocks`, `il`) still prints
  `k0`: that text comes from c2trace.dll and was left alone; the load `OPENTERLOAD k0 <- 1000` names the constant.

What decides whether a constant is a candidate and in which blocks it counts is in docs/c2/immcand.md.
When a candidate gets a register, the byte flag (a one-byte use: ebx only across calls), the penalty it puts on
ebx for everyone coloured before it, and which variable it takes the register from: immcand.md section 6 and
`tools/constregs.py` (per function, every constant's uses by width and block, outcome and levers).

## `il`: the function's IL at chosen passes

```sh
uv run tools/c2trace.py il tu.cpp --func FUN_00e0a0b0 --count center -- /TP /MT /GS /EHsc /Gy   # refs per pass
uv run tools/c2trace.py il tu.cpp --func FUN_00e0a0b0 --at @Color@4,@FgCodeMotion@4 --grep 'center|fcom'
uv run tools/c2trace.py il tu.cpp --func FUN_00e0a0b0 --at @MscRVO@4 -- /TP /MT /GS /EHsc /Gy   # what c1xx handed c2
uv run tools/c2trace.py il tu.cpp --func FUN_00e0a0b0 --diff @Globregs@4,@Color@4 -- /TP /MT /GS /EHsc /Gy
```

At the entry of each pass in `--at` (default: the per-function phases of il_pipeline.md §5.3 plus the passes
around register allocation), it prints the tuple stream of the function being compiled. Start:
`_CurFunc → FUNC.fg (+8) → first block → +0x1c`, then the `next` links. Each instruction shows the opcode name
(`_TupOpcodeName`), its source line offset (tuple +0x14, relative to FUNC+0x44), and dsts `<-` srcs. Operands
print as SSR names, `t<key>` temps, `k<key>` immediate candidates, `phys=pseudo` once registers are assigned,
and `[sym+base+index*s+disp]` for memory, with `:type`. `--count RE` gives one line per pass with the number of
matching instructions; it is the quickest way to find the pass that changes something. Implementation: the
`%` spec suffix in c2trace.dll (dump the stream from tuple v, at most 2,000,000 tuples by default (`ilmax` directive, `C2TRACE_ILMAX`), guarded reads),
`tools/c2il.py` (the compile) and `tools/c2rs/crates/trace` (`il.rs`: the IL's lines as types; `ilcmd.rs`: the report). A pass that runs while the flow graph is being rebuilt can print a partial stream.

**The dump is complete for the 14.00 build** (`il` uses the spec suffix `%+`, the extended dumper `dumpilx` in
c2trace.dll; re-run `uv run tools/c2trace.py install` once after updating, an older installed DLL silently
prints the plain dump). Everything new is either a note at the end of an `I` line, after ` ; `, or a new line
kind, so the `I <tuple> <opcode> <line> <len> | dsts <- srcs` prefix is what it always was; `regs`, `scratch`,
`regmap` and `c2sched.py` keep using the plain `%` dump, which is unchanged. `--plain` gives the old output.
Example (`work/scratch/ilx/ilx_eh.cpp`, `g2`, at `@MscRVO@4`; cut):

```
  P d19540 OPBLKSTART d0d5e0                                  scope marker (a pragma tuple, not an instruction)
  I d19620 OPARG 1 0 | t64:1004 <- _w:1004 ; s0=&             src 0 is &w, not w
  I d19670 OPCALL 1 0 | t65:1004 <- s0:1004 t64:1004 ; s0=??0D@@QAE@XZ      call target
  I d19838 OPPUSHSTATE 1 0 | <- t65:1004 ; eh{fl=1}           EH record; its unwind action follows as A lines
  A I d1975c OPARG 1 0 | t66:1004 <- _w:1004 ; s0=&
  A I d1978c OPCALL 1 0 | <- s0:1004 t66:1004 ; s0=??1D@@QAE@XZ
  I d1762c OPSWITCH 1 0 | <- t67:1004 ; default=Ld19e04 cases=2
  C d1762c 1 1 Ld19958                                        case 1..1 -> label tuple d19958
  C d1762c 2 2 Ld19edc
  L d19958
  ...
  I d173d8 OPDTORACTION 1 0 | <- ; eh{n=2 fl=1}               this exit unwinds two states (y and w)
  I d17444 OPRET 1 0 | <- s5:1004
  I d174b0 OPGOTO 1 0 | <- s0:0 -> ; s0=Ld17478               branch target = the `L d17478` line
  I d17524 OPPOPSTATE 1 0 | <- ; eh{n=1 fl=a1}
  P d1a254 OPBLKEND d0d6f0
```

| output | read from (14.00 offsets; il_tuple.md) | status |
|---|---|---|
| `; cc=ne` on a branch (`OPBRANCH`, `_jcc`) | low nibble of tuple +0x0a, IL condition code 1..15 printed as the x86 suffix (`e ne l g le ge b a be ae s ns p np o`) | CONFIRMED: `TupMakeBranch` 10bf4868; the cc of every `_jcc` at `@EncEmitFunc@4` equals the listing's `jcc` (`work/scratch/ilx/ilx_cc.c`: jge, jb, jne, jns, jle, ja) |
| `; cc=ne` on `OPQUESTION` | byte at tuple +0x30. `dst <- flags a b ; cc=X` is `dst = X(flags) ? a : b` | CONFIRMED: `TupMakeQuestion` 10bf3dde; `a ? 7 : 9` prints `OPCMP _a 0` / `OPQUESTION .. 7 9 ; cc=ne` |
| `sN=L<tuple>` | a CODEADDR leaf (kind 4) whose symbol's +0x33 is a LABEL tuple: branch target, jump-table `_data` entry. The value is the tuple address an `L` line prints | CONFIRMED: `TupMakeBranch` builds the leaf from `label+0x24`, `TupMakeLabel` 10bf4bc2 stores the back pointer |
| `sN=<name>` | any other CODEADDR leaf: the symbol's name pointer at sym+4 (these leaves hold the front-end symbol, so the name is at `[sym+4]`, not `[[sym+0]+4]`). Call and tail-jump targets, `&f`, `__ehhandler$f` | CONFIRMED (trace) |
| `sN=&` / `dN=&` | the operand is a DATAADDR (kind 3) or EA (kind 5) leaf: the address of what is printed. Without the note the same text is the value (kind 2 SYM, kind 6 INDIR) | CONFIRMED (trace: `int *p = &x` is `_p <- _x ; s0=&`, `h(y)` for an array `y` is `OPARG <- _y ; s0=&`, every `lea`) |
| `sN=1.5` | FCONST leaf (kind 9): the 80-bit x87 value at leaf +0x18 (13.10: +0x16, `set fcoff`), converted to a double by the DLL (`%.17g`). `il` shortens it to the shortest text that reads back the same, and adds `(0.1f)` when the value is exactly that float (a float literal used in double arithmetic) | CONFIRMED: `TupMakeFloatConst` 10bf1dc9 copies 3 dwords; 1.5, 0.1, 2.0 and 0.1f print right (`ilx_ops.cpp` f1, f2) |
| `intrin=159` | u16 at tuple +0x30 of `OPINTRINSIC` (159 `_rotl`, 167 `strlen` seen) | CONFIRMED (storage: il_tuple.md §6.3; the two numbers: trace) |
| `default=L<tuple> cases=N` and `C <switch> <low> <high> L<tuple>` | SWITCH +0x30 default LABEL tuple, +0x34 list of CASE nodes {+0xc low, +0x10 high, +0x14 LABEL tuple}; values are in the selector's units after the reader's normalisation (`case 1:` with a preceding `OPSUB t,1` prints 0) | CONFIRMED: `TupMakeCaseListNext` 10bf2350; `case 2: case 3:` prints one line `1 2`, which settles that +0xc/+0x10 is a range and not a 64-bit value (`ilx_cc.c` c3) |
| `L <tuple> $out` | LABEL tuple (+0x24 symbol) with the symbol's name when it has one: user labels, `__catch$f$0`, `__unwindfunclet$f$2` | CONFIRMED (trace) |
| `P <tuple> <opcode> <word>` | every stream tuple that is neither BLOCK, LABEL nor instruction (kinds 23 PRAGMA, 24 ENTRY, 25 EXIT, 28 SPLITPOINT), in stream position; word = tuple +0x20. `OPUSERLABEL` adds the label's name. `OPBLKSTART`/`OPBLKEND`: a matching pair carries the same word; it is non-zero exactly for blocks that declare a variable (a user local or the compiler's return-value temporary) | CONFIRMED (trace) for the pairing and the zero/non-zero rule; that the word points at the block's symbol list is INFERRED (`[[word+4]+4]` was the first local's name in 6 of 7 samples) |
| `eh{n=2 fl=1}` on `OPDTORACTION` / `OPPOPSTATE` | EH record at tuple +0x30 (0x18 bytes): +0 n = number of states the action unwinds, +8 flags | CONFIRMED: reader at 10bcf2a4..10bcf2da; `n` equals the number of live destructible objects (plus the catch state inside a handler) at every exit of `ilx_eh.cpp` and `eh_states.cpp`. Flags seen: 0x21 = the action at the textual end of a scope (no `OPPOPSTATE` follows), 0x01 = an early exit (return, break, continue, goto), 0xa1 = the `OPPOPSTATE` that closes a scope whose end is not reached by falling through; the bit names are INFERRED |
| `eh{fl=1 ...}` on `OPPUSHSTATE`, then `A` lines | record +0 = the unwind action as a detached tuple stream (reader form), +4 = ehinfo (0 until EH canonicalisation), +8 flags (1 = destructor state, 0x101 = the `OPPUSHSTATE <- 0` of a catch handler). After canonicalisation +0 is 0 and the action is the funclet body at `[[[ehinfo+0x34]+8]+0]+0x1c`. The `A` lines are that stream (at most 64 tuples) | CONFIRMED: `RdrOpPushState` 10bd0dd0, `EhFreeOPPUSHSTATE` 10c6c5e1 (same path), trace |
| `state=1 to=0 kind=1` | ehinfo +0x14 = the state number, +0x18 = the state it unwinds to, low byte of +0x10 = kind (1 destructor state, 6 try and catch-handler states). Printed when record +4 looks like an ehinfo (kind 1..15, small state) | CONFIRMED (trace): the numbers equal the `OPNEWSTATE` constants, the `$N` of `__unwindfunclet$f$N` and the listing's `__unwindtable` (`eh_states.cpp` s1: 0/-1, 1/0, 2/1; s3: try 0, x 1, handler 2, y 3). The validity test is a heuristic |
| `eh{flag=1 state=3 to=2 kind=1 next=2}` on `OPNEWSTATE` | record +0 flag, +4 ehinfo, +0xc ehinfo of the state being entered. flag 1 = the store that leaves `state` for `next` just before the destructor call; flag 0 with an ehinfo = the store that enters `state` (for a kind-6 ehinfo: the store that leaves the try) | CONFIRMED (trace) as observed pairs; the meaning of the flag is INFERRED |
| `eh{obj=_e type=??_R0H@8 fl=8}` on `OPCATCH` | reader form: +0 catch variable's symbol, +4 type descriptor symbol, +8 flags (8 seen for `int&`, 0x40 for `catch (...)`). After canonicalisation the record is printed raw as `w=a,b,c` plus the handler's `state=`, and `try=<ptr>` (+0xc), which `OPEHTRY` carries too | CONFIRMED (trace, `ilx_ops.cpp` f11); flag meanings INFERRED |

Things to know when reading it:
- **At `@MscRVO@4` the cc of an unsigned compare is the signed one** (`(unsigned)a >= (unsigned)b` branches away
  on `cc=l`); the operand types of the `OPCMP` (`:2004`) carry the signedness and c2 switches to `b` later
  (`_jcc ; cc=b` at `@EncEmitFunc@4`). `a + b < 0` is `cc=ge` on the reader's `OPCMP` and `ns` after lowering.
  CONFIRMED (`ilx_cc.c` c1).
- `sN`/`dN` count the operands as printed, from 0, including the mirrored address registers and `pas` sets.
- Tuple addresses are stable for the life of a tuple, so `Ld17478` at one pass and `L d17478` at another are the
  same label; a pass that frees a label can leave a note pointing at a tuple the dump no longer lists.
- The funclet body under an `OPPUSHSTATE` is lowered early: at `@dop2_Codegen@4` the `A` lines already read
  `lea ecx, obj / jmp ??1D` while the function itself is still IL. CONFIRMED (`eh_states.cpp` s3).
- `--grep` matches `I`, `A`, `C` and `P` lines; `--count` counts `I` lines only (so the numbers are the same as
  before the notes existed, unless the regex matches a note).

**`--symtab`** appends, after each pass's lines, one `S` line per back-end SYM the dump names (operands, the
symbol of a memory operand) and then the bases those are views of. Without the flag the output is unchanged. It
runs a second compile with the plain dump plus `C2TRACE_ILRAW=16` (raw tuple / leaf words; a memory leaf's SYM
is word 9), `C2TRACE_ILSYMW=24` (`T S`: the 0x60-byte SYM of each leaf) and `C2TRACE_PASDUMP=1` (the
`~kind.+5.leafkind.home.size.base` notes and the alias member lists), paired with the first compile by dump
position as `--leafkind` does, so no DLL change. Fields (14.00 / 15.00 SYM layout, il_sym.md 2; full text in
`c2il.py`'s usage):

```
S s14 d5f670 k=4 f=8.2.0 base=_t1008@d5f430 boff=0 size=1 key=14 home=-588 homed=0 ssr=0 w10=2001 w14=0 w24=0 w28=0 b36=0 src=d
S s11 d5f550 k=4 f=2.82.0 base=_fr0@d5f490 boff=4 size=4 key=11 home=-28 homed=1 ssr=0 w10=1004 w14=0 w24=4 w28=0 b36=0 src=d
S _fr0 d5f490 k=4 f=26 home=-32 homed=1 src=p
```

`k` kind (+4: 3 temp, 4 local, 5 param, 7/8 global; registers are left out), `f` the flag bytes +5.+6.+7
(+5 0x20: has a frame home), `base` the equivalence base (+8; `-` = itself), `boff` the byte offset in the base
(+0x24 minus the base's +0x24), `size` +0x20, `key` +0x1c, `home` the frame location the alias dump prints (the
base's home + boff), `homed` the base's +5 & 0x20 (a frame slot; StkStackAlloc sets it, so it means a slot in the
dumps after `dop2_CodegenUpdate`), then raw `ssr` (+0), `w10` (type word), `w14` (single def tuple), `w24`,
`w28` (a temp's frame offset), `b36` (byte +0x36; GoptSingleUseCpropAliasRefIndex tests `& 8`; after
`dop2_CodegenUpdate` +0x34 holds a pointer on 15.00, so read it in optimizer-stage dumps), and `src`: `d` words from this dump, `e`/`l` from an earlier / later dump (a base
no operand of this dump names), `p` only kind and +5 from the alias dump's member lists (a base no operand ever
names, such as a struct local whose fields are the `sN` views; its views' `boff` is then the home difference).
`--symraw` (implies `--symtab`) ends each full line with `raw=<24 words>`: the whole 0x60-byte SYM, hex,
comma-separated, word i at +4*i, for fields not decoded yet.
Example (00587270, 15.00): `s14` is the low byte of `_t1008` (GoptFindCopyValue's overlap read), and the
function's only frame slot is `_fr0` (0x20 bytes at -32), whose fields are `s11`, `s12`, `s161`... A
`base=?@<addr>` is a base temp whose name never printed.

**`--funcraw`** appends one `F` line per dump: the function's FUNC record, its attribute record and two
register-allocation globals as they are when the pass is entered. It needs no second compile and no DLL change:
the pass hooks get extra specs (`g<_CurFunc>>0#0x30`, `...>0>0x88>0xb3`, `g<flag>>0`, ...) next to the IL dump's,
and their values are read off the event line. The addresses are the build table's `hooks.il_func` (`curfunc`,
`flags` = the flags word's FUNC offset, `ebp`, `ebx`; 14.00: `10d123ac`, `ac`, `10d0fa08`, `10d0fa00`; 15.00:
`51258400`, `b0`, `51255a54`, `51255a4c`). Other builds have no entry yet.

```
F e7a82c fl=828 fpo=0 al=0 fl2=181 da=1 a48=0 attr=150 a8=0 a2=0 ebp=0 ebx=1 w=e4e404,0,..,828,181,0,0 aw=..
```

- `fl` is the flags word (14.00 FUNC+0xac, 15.00 +0xb0). `fpo` is its 0x40, the frame-pointer-omission bit.
  `al` is its 0x20000000, the must-align flag StkSetStackAlignment tests.
- `fl2` is the next word. `da` is its 0x100: CmdSetDoubleAlignFlags (14.00 10c26430, 15.00 511fbba0) sets 0x180
  there, clears `fpo` and the ebp flag.
- `a48` is FUNC+0x48, the frame alignment.
- `attr` is the dword at A+0xb3, where A = [[FUNC]+0x88] is the function's attribute record (`-` when A is 0).
  `a8` is its 0x80000 (StkSetStackAlignment's second path: at least 8) and `a2` its 0x200000 (keep FUNC+0x48).
- `ebp` / `ebx` are the "ebp / ebx allocatable" globals CmdSetConstraints reads.
- `w` and `aw` are FUNC's and A's words 0..0x2f, hex, word i at +4*i.

CmdAdjustIntRegAvail sets the two globals, and MdmDetermineDoubleAlignAndFpo and CmdSetDoubleAlignFlags run,
inside Color. So at `@Color@4` the globals still hold the previous function's values. The first dump after it
(`@dop2_CodegenUpdate@4`) holds this function's.

Example (15.00, `/O2`, the Spore answer-key sources; the values at Color's entry, then at dop2_CodegenUpdate's):

| function | Color: fl / fpo / al / fl2 | after: fl / fpo / fl2 / da / ebp | a48 at EncEmitFunc | attr / a8 | frame |
|---|---|---|---|---|---|
| 00bb1200 | 868 / 1 / 0 / 1 | 828 / 0 / 181 / 1 / 0 | 8 | 150 / 0 | `and esp,-8`, no ebp colour |
| 00c70e20 | 868 / 1 / 0 / 1 | 828 / 0 / 181 / 1 / 0 | 8 | 110 / 0 | `and esp,-8`, no ebp colour |
| 00785500 | 2000082a / 0 / 1 / 9 | 2000082a / 0 / 9 / 0 / 0 | 10 | 150 / 0 | `and esp,-16`, no ebp colour |
| 00670370 | 848 / 1 / 0 / 0 | 848 / 1 / 0 / 0 / 1 | 0 | 150 / 0 | ebp a colour |
| 00ac1dc0 | 868 / 1 / 0 / 1 | 868 / 1 / 1 / 0 / 1 | 0 | 110 / 0 | ebp a colour |
| 00b5d540 | 848 / 1 / 0 / 0 | 848 / 1 / 0 / 0 / 1 | 0 | 150 / 0 | ebp a colour |

The `and esp,-8` frames are CmdSetDoubleAlignFlags' double alignment (`da=1`), which also takes ebp away. They do
not come from StkSetStackAlignment's second path: `al` and `a8` are 0 in both. 00785500 enters Color with the
must-align flag and without the FPO bit, so CmdAdjustIntRegAvail clears ebp.

**`--diff PASS_A,PASS_B[,PASS_C]`** (the former `work/scratch/isel/passdiff.py`) dumps at the listed passes and
prints, per function, a unified diff between each consecutive pair with tuple addresses, line and length fields
removed from the instruction lines (`--addr` keeps them, to see which tuple object moved):

```
$ uv run tools/c2trace.py il work/scratch/ilx/ilx_cc.c --func c3 --diff @MscRVO@4,@dop2_Codegen@4
#### _c3: @MscRVO@4 -> @dop2_Codegen@4: 45 -> 35 lines
-I OPASSIGN | t64:1004 <- _a:1004
-I OPSUB | t71:1004 <- t64:1004 1:1004
-I OPASSIGN | t64:1004 <- t71:1004
-I OPCMP | t72:9000 <- t64:2004 11:2004
+I lea | t137:1004 <- [_a:1004+-1]:1004 _a:1004 ; s0=&
+I OPCMP | t72:9000 <- t137:2004 11:2004
 I OPBRANCH | <- s0:0 t72:9000 -> ; cc=g s0=Ld147a8
```

A function compiled several times at a pass (inline expansions, funclets) is diffed occurrence by occurrence
when the counts agree, otherwise last against last, with a line saying so.

**Other c2 builds.** The extended dump is used when the build table's `il_spec` ends in `%+`: all four builds
(13.10 and 15.00 since 2026-11-19). Their `dll` sections set what differs from 14.00: the EH and user-label opcode
numbers (`ehop`/`ulabop`: 13.10 2ad/2d0, 15.00 326/34b, read from each build's `_TupOpcodeName`) and on 13.10
the FCONST payload offset (`fcoff 16`; the 80-bit value at leaf +0x16, seen in the leaf's words). Checked on
`work/scratch/ilx/*` (20 functions at `@dop2_PreLowerGlobalOpts@4` and `@Color@4`): 15.00's notes equal
14.00's line for line; on 13.10 the only differences are its own IL (no OPLEAVE tuples, another `catch (...)` flag
word, one EH state attached later). To port it to another build, check these and add what differs to
the table's `dll` section (`set` directives; defaults are the 14.00 values): `ext` (0x30: the per-kind word
after the operand lists: QUESTION cc, INTRINSIC number, SWITCH default with the case list at ext+4, EH record
pointer), `labtup` (0x33: label symbol → LABEL tuple), `brcc` (0x0a: BRANCH cc nibble); the existing `blk` is
also used for the +0x20 word of `P` lines. Since 2026-11-21 `dumpilx` also reads the plain dump's layout
variables (`lop`, `lkind`, `lflg`, `lline`, `lsrc`, `ldst`, `lnext`, `lpay`, the `kind` map; defaults = 14.00, so the
x86 builds are unchanged) and has `extin` (INTRINSIC number, default `ext`), `labsym` (LABEL tuple -> symbol, 0x24),
`casen` / `casenx` (CASE node: low, high +4, label +8 / next; 0xc / 0), `fc64 1` (FCONST is a double at `fcoff`).
`ssrn` is the name pointer's offset in a front-end symbol (4; the VC6 back ends: 0x18) and `fcp 1` says an FCONST leaf holds
a pointer to its value (VC6; port-1200-8966.md section 2).
cl 17.00 x64 sets them all (port-1700.md 3.1: its notes agree with 14.00's on 16 of 20 ilx functions, the rest is
other IL); its `il_spec` stays `%` because the x64 parsers of c2ncol / c2sched_x64 read the plain lines. Still not
parameterised: the name pointer at symbol +4, the EH record {+0, +4, +8, +0xc} and ehinfo {+0x10, +0x14, +0x18,
+0x34}, and the opcode offsets inside the EH run (`ehop` + 0..9) and `OPUSERLABEL` (13.10's IL opcodes are numbered
differently).

**Call-target names in the plain dump (13.10, 15.00).** A CODEADDR leaf (call and tail-jump targets, `&f`) holds
the front end's symbol, whose name pointer is at symbol +4; the plain dump printed every leaf as a back-end
symbol, `[[sym+0]+4]`. On 13.10 `[sym+0]` of a function symbol is 0 (the dump printed `s0`) or a pointer to
another record (the dump printed another symbol's name), while data symbols and every other column were right.
The build tables of 13.10.3077, 13.10.3052 and 15.00 now set `fename 1` (`dll` section): the plain dump prints a
CODEADDR leaf that is not a label by the name at +4 (14.00 keeps its plain dump as it was; its `il` notes have
the name). Read on 13.10.3077: `[leaf+0x18]` = `{0, name, ...}` for `_f`, `_f1`, `_f2` (trace of FgMdInstrsMatch).
Before / after (`il --at @EncEmitFunc@4 --grep call`, tests/data/callnames.cpp, 13.10.3077):

```text
I c89b7c call 1 0 | pas5:6000 esp:1004 regset:0 cc:8000 <- s0:1004 ecx=t65:1004 pas5:6000 esp:1004
I c89b7c call 1 0 | pas5:6000 esp:1004 regset:0 cc:8000 <- ?m@A@@QAEXH@Z:1004 ecx=t65:1004 pas5:6000 esp:1004
```

The same dump feeds `regs --blocks`, `scratch` and `c2sched`, so their call lines change the same way. The
DLL writes `# fename 1` into the log when it knows the directive; a compile server whose traced compiler is an
older copy lacks it, and c2trace.py then says so on stderr: copy
`work/toolchain/<build>-trace/VC/Bin` there again, or set `C2TRACE_REMOTE=0`.

**PAS index of memory operands.** With `C2TRACE_ILPAS=1` (or `=<hex offset>`) every memory operand of the dump also
prints the INDIR leaf's points-at-set index: `[t128:1004+0]@7:1004`. The offset is the build table's `dll.ilpas_off`
(default 0x1c, 14.00 and 15.00; 0x24 on 13.10). Off by default; the output is then unchanged. The DLL logs `# ilpas`.
`tools/loadcse.py` uses it (docs/c2/loadcse.md §5).

## `merges`: every tail and head merge, and why a pair stopped

```sh
uv run tools/c2trace.py merges tu.cpp --func Operation::execute -- /TP /MT /GS /EHsc /Gy    # also: il --merges
uv run tools/c2trace.py merges tu.cpp --func Operation::execute --off 1a3f,1b20 -- ...      # one case's jumps
```

Hooks FgDoLateFlowOpts, its per-iteration loop (IL dump), FgTryCommonTailMerge / FgDoCommonTailMerge with two
probes inside (where the backward walk stopped, the size rule's total), FgMdInstrsMatch (every instruction
compare, with the call-target names read at the compare), FgTryTailMerge, FgCrossJumpRemove and the head merges,
and maps tuples to listing offsets through the IL at `@Encode@4`. Per pair: the two jumps, how many instructions
matched, `merged` or the first difference (call target, register, operand, instruction) with both instructions,
and `size N <= 20`. Builds: 14.00, 13.10.3077, 13.10.3052, 15.00. The rules it reports and the addresses:
il_fg.md §7.5.

## `loopheads`: why a loop head has (or lacks) its alignment pad

```sh
uv run tools/c2trace.py loopheads tu.cpp [--func F] -- /TP /MT /GS /EHsc /Gy             # every loop head of F
uv run tools/c2trace.py loopheads tu.cpp --func F --orig orig.s -- ...                    # offset or flag, per pad
uv run tools/c2trace.py loopheads tu.cpp --func F --orig orig.s --search [--line N] -- ... # loop spellings
```

tools/c2loops.py (the compiles), `tools/c2rs/crates/trace/src/loops.rs` (the sites, the report). Probes every write of the loop-head flag (label symbol +0x43 & 4; 13.10 +0x3f): LgFindLoops,
LurUnrollModuloDoLoop, the label coalescers, FgInsertAirlockBlock, LoptRemoveEmptyLoop, TupRemoveLabel of a
flagged label, plus AlignmentWins (o, label, answer) and the dop2 phases as markers. Per label of the listing:
offset, back-edge target, flag, its history (with the labels the flag went to: an airlock's label deleted with
it), the 6a model's o, need, F, A and AlignmentWins' own answer. `--orig`: c2force's pad differences, each called
OFFSET or FLAG (layout.md 6a.1). `--search`: the loop at the pad's source line, or an inline helper's loop called
there, respelled 7 ways in the helper and in a copy of it for that call only (each variant keeps the file's line
count), compiled and traced; FOUND only when a variant removes the pad difference without a larger bdiff. With
`C2FORCE=FILE` in the environment every compile is the forced one (c2force's pad line points here). Builds:
14.00, 15.00, 13.10.3077, 13.10.3052 (tests/data/loopheads.cpp, `loopheads_tests`).

## `symkeys.py`: symbol keys, operand-order sites and what-if edits

```sh
uv run tools/symkeys.py keys   tu.cpp --func F -- /TP /MT /GS /EHsc /Gy           # every symbol's SYM.key and origin
uv run tools/symkeys.py sites  tu.cpp --func F --line 293-294 --pass 2 -- ...      # x87 / commutative operand orders
uv run tools/symkeys.py export tu.cpp --func F --out a.json -- ...                 # then any command: --from a.json
uv run tools/symkeys.py whatif --from a.json 'add:frame@_vC01:3' 'swap:_left,_right'
uv run tools/symkeys.py levers --from a.json --var '$T5944+0.f4@ReworkPoint::EdgeCross#2' --hash-below 0x9b41 \
    [--match matching_draft.json] [--n 1,2,16]
uv run tools/symkeys.py compare --from a.json 'add:frame@_r:1' --vs variant.json   # prediction vs a real compile
uv run tools/symkeys.py whatif --from a.json --batch sets.txt [--compact]          # many edit sets, one load (- = stdin)
uv run tools/symkeys.py levers --from a.json --site '1260:(?g_scene>[$o' --site '1267:(?g_scene>(_params' \
    [--classes glob,frame] [--n 1,2,4,8] [--depth 2] [--pool 40]                  # several wanted orders at once
uv run tools/symkeys.py keys --from a.json --phase opt --all                       # the optimiser's own symbols
```

Additions (symkeys.md sections 3, 5 and 7): sorts of three or more operands (an n-ary OPADD such as an address
`base + i*size + j*size + d`) are traced whole up to four operands (role `sort3`, a probe right after the sort in
OptLeftWeightTree; a fifth operand is shown by kind only), printed as 3rd / 4th by `sites` and re-sorted by
`whatif`/`compare`/`levers` (weight descending, stable). Symbols the optimiser makes after the first OptFuncExpr
are named `$o<n>` (the n-th one it made) and shown by `keys` when a sort depends on them (`--phase opt --all`
lists all); whatif reports them and `levers --var '$o<n>'` targets them. `whatif --batch FILE|-` answers one edit
set per line from one load of the export (stdin is read line by line, each answer ends with `## end`, so it also
serves as a persistent mode). `levers --site LINE:A>B` (repeatable) searches singles and then pairs / triples of
the best ones for edit sets satisfying every wanted order at once and lists partial solutions ranked. The hash
pool class (the optimiser's value-numbering temps) is editable (`add:hash@$o<n>:k`), modelled as a memory base
(`key & 3`), and tried by `levers` (`--classes`); `levers --match` runs in parallel (`--jobs`).

The number that decides x87 operand order (and commutative operand order generally) is `SYM.key`; how it is assigned,
which constructs take keys and the Fallout 3 cases are in docs/c2/symkeys.md. The tool traces every `SymAlloc`
(class, key, creator, line), every member freed by `SymFree`, each new block of 32 keys, `SymMakeUserVar` names,
`SymNewEquiv` field views, inline reads (`GetInlinee`, nested `RdrReadProc`) and splices (`InlineInlinee`), and each
operand sort of `OptLeftWeightTree` (`MscMergeSort` exit: the sorted operands with weight and key; the node again at
`OptLeftWeightTree` exit for the sources of subtree operands). `keys` replays the allocator from the trace and prints
`replay: N/N keys reproduced` (always all, on every compile so far). `whatif`/`levers`/`compare` replay it with edits
and recompute the affected sort weights. Hooks per build: `"hooks": {"symkeys": {role: hook}}` in tools/c2builds/
(13.10.3077, 13.10.3052 and 15.00 entries exist; 15.00's c2.dll is loaded rebased under wine, so return addresses are
corrected by the `# c2trace base` line of the log). On 13.10 the `MscMergeSort` entry also logs, for the first two
list members, weight, kind, base key and displacement of a memory leaf and the base key of a subtree's second source
(the exit is full at MAXSPEC 12), so member operands carry their base there too (symkeys.md section 7). **[C]**
(tests/run_tests.py, symkeys checks, on all four builds)

## `scratch`: scratch-register picks, mapped to listing offsets

```sh
uv run tools/c2trace.py scratch tu.cpp --func FUN_00c7e9a0@SceneOwner -- /TP /MT /GS /EHsc /Gy
```

One row per `RegAssign` call (regasg, after Color; regalloc.md §6), in IL order: the cursor `_NextIntPos`
before the pick (10d0f854, a pointer into the byte array `_IntPhysRegs` 10d0cfd0 = 1 2 3 7 8 4 6 0), the temp's
preferred register (read at exit, since RegAssign sets it itself for copies and `lea`), `ROT` when
`CmdSetNextPos` ran, the register given (RegAssign's return value, `&_RegSym[r]`), the instruction at pick time,
and its **offset in the final listing**. The offset comes from a second IL dump at `@Encode@4`: once
`EncSetOffsets` has run, tuple +0x1c holds each instruction's encoded length, and the running sum equals the
listing offsets (checked on `sum`: 0x20 at the loop label). A pick whose instruction no longer exists at
Encode shows `gone`. That is the hidden-pick case: it moved the cursor but left nothing in the listing. `~` means
the instruction is still there with another opcode (`mov` → `xor`, `lea` → `add`). IL order is not layout
order: EH unwind code, for example, is assigned first and laid out last.

**C rows: registers that are not scratch picks.** A load into a temporary that Color allocated reads exactly like
a scratch pick in the listing (`mov eax, DWORD PTR ?g_river_mask_b`). After the picks the table lists, marked `C`,
each place the final code writes a value Color gave a register: the same compile also traces Color's pops and
`ChoosePhysReg` (the `regs` events 0, 2, 3 at the build's addresses), and every destination `reg=var` of the final
IL whose var Color coloured is a row. Default: temporaries only (`t591`, `$S9`); `--color` lists the named
variables too. Why such a value got its register is `regs --why`. Mount & Blade 0x46bc70 (13.10), the mask temp:

```text
  20  ecx  -    ROT  ecx   0031a  mov  line 61 | t444:2004 <- ?g_river_mask_a@@3IA:2004
...
# C: not a scratch pick. Color gave the value its register (`regs --why` says why); the numbered rows
#    are RegAssign's scratch picks. Where the code writes it: temporaries only, --color adds the named variables (38 rows)
   C  Color $S9      eax   00315  mov | eax=_$S9:2004 <- ?g_river_mask_b@@3IA:2004
```

**R and ? rows: the temps with no pick and no Color pop** (regalloc.md 6.6). On cl 13.10, `Riscify` runs after
RegSimpleAssign and splits memory operands off into loads to new temps, whose registers come from `GetReg`; neither
`regs` nor the picks saw them (Mount & Blade 0x529c30 t437, 0x43c9c0 t385/t386). The same compile now traces every
GetReg call (hooks `origin` of the build table: `@Riscify@4` and `@MdmAvoidMOBStalls@4` with the IL, `@GetReg@8`
with the busy set, byte flag, cursor and the instruction), and lists them as `R` rows: the block, cursor > register,
the busy registers and the temps the call made (`(not split)`: the call still moved the cursor). Every other temp of
the final code with a register and no pick, pop or GetReg call is a `?` row with the phase that gave it, read from
the IL at `RewriteAsReal`'s entry (all builds) and Riscify's entry (13.10): "Color: given eax before RewriteAsReal
without a ChoosePhysReg pop", "RewriteAsReal or RegSimpleAssign without a RegAssign call", "after Riscify". A pick
whose IL name at pick time is not the final code's name (several IL temps share one tmpreg) ends with
`[temp t814 in the final code]` (0x524420: pick 25 `mov t728 <- eax=t815` is the final code's t814). **[C]**

```text
   R    3 blk 2   eax>esi   esi    00036  busy eax,ecx,edx             made t437 | add eax=t470:1004 cc:8000 <- eax=t470:1004 esi=t437:1004
   R   15 blk 20  ecx>esi   esi    0014c  busy ecx,edx                 made t385 t386 | or esi=t385:2004 cc:8000 <- esi=t386:2004 ecx=t400:2004
```

The snapshot (`--export`) has them as `riscify` (one entry per call) and `unmodelled` (the `?` temps). `rasim scratch
SNAP` adds `riscify: 17 of 17 GetReg calls predicted (register); cursor right at 17 of 17; temps made: ...`, and
`rdrop:N` / `rins:N` are what-ifs on the calls (`rdrop:14` on 0x43c9c0: t385 t386 esi -> eax, the original's).
`rasim scratch SNAP want:t437=edi` (or `--want regmap.txt`, every WANTS row) says how a temp got its register and
which single edit gives it the wanted one: for a pick drop:K / ins:K / nopref / pref, for a Riscify temp rdrop:K /
rins:K in its block (0x529c30: `rins:3` gives t437 edi), and for a `?` temp the phase, which rasim does not model.
Riscify does not exist on 14.00 and 15.00 (no `R` rows there). **[C]**

Under every `R` row is the reason Riscify split the instruction or not and whether the split survived
(regalloc.md 6.6): `not split: no memory operand (GetReg is called anyway: the cursor moves)`, `not split: GetReg
found no free register`, `not split: its memory operand ... was refused`, `split, undone by RiscifyEarlyUndo (a
16-bit operation)`, `split, undone after Schedule (Riscify_undo: the load was still right before its use)`,
`split, kept: mov test pop scheduled between the load and its use or store` (0x43c9c0 R15) or `split, kept: the use
no longer names ecx` (R14, `test ecx, 0x100` narrowed to `test ch, 1`). It is read from the IL at Riscify's entry
(the memory operands), after it (the temps made) and at Encode (whether they are still there, and what lies
between the load, the use and the store). The snapshot has it as `riscify[].why`; `rasim scratch want:` prints it
for the call and for the calls before it in the walk. Test: tests/data/riscify2.c (`rmw0` undone, `rmw` kept).

**Several wants at once.** With more than one `want:` (or `--want regmap.txt`), `rasim scratch` first searches for
the edit sets that satisfy all of them together, and prints the per-want answers after it:

```text
$ rasim scratch s4b1930.json --want regmap.txt          # M&B 0x4b1930: picks 5-9 one rotation step off
joint: 5 wants
  now: 0 of 5 hold; missing: t215=edx t212=edx t214=eax t213=ecx t203=eax
  best: 5 of 5 with 1 edit (27 candidates searched: singles, pairs)
  ins:5                    5 of 5; 0 other registers change
  ins:4                    5 of 5; 1 other register change
  ...
```

The candidates are drop:K / ins:K up to the last wanted pick, nopref / pref:N:REG of each wanted pick, and rdrop:K /
rins:K in the blocks of the wanted Riscify temps (up to their call). Every single edit is replayed, then every pair
(ins:K twice is allowed: two more temps), then, if no pair satisfies all, triples grown from the best 40 pairs. The
sets are ranked by wants held, then fewer edits, then fewer other registers moved (picks that are not wanted and
change, and Riscify temps that change or disappear); when no set holds all, the best ones say which wants remain.
A set is a command line: `rasim scratch SNAP ins:5` replays it. **[C model; the edit is still a hypothesis until a
compile confirms it]**

Worked example, Fallout 3 0x008e7d40 (fn3-test checkpoint chk_6207ebabb831472ba89d, compiled after the pack
unit): every pick lands on the original's register except picks 7 (+0xa8), 13 (+0x166) and 14 (+0x1b1). All
three are ordinary rotation picks, so the late `push [mem]` split is not involved. Reading the original's
registers at the same offsets constrains its cursor:
- If pick 13 (`mov r,[this+0x2a0]`) did not rotate, the cursor would give 14 = ecx, 15 = edx and 16 = eax,
  exactly the original. So in the original that load got eax without moving the cursor (a preference, or a
  Color variable).
- Pick 7 (the same load) needs the original's cursor on eax with pick 9 still on edx: exactly one more cursor
  move between picks 5 and 9 than in our draft.

Spelling the load as `GetName()` or `name` makes no difference. Making the load a variable (regalloc.md §7)
does give `push eax` at +0xa8 without moving the cursor. But it raises `this` by 4 in block 12 (pressure 5 → 6),
from a tie with `scene` (79, lost on defOrd) to 83. `this` is then coloured whole in edi instead of being split
into the original's esi and edi pieces: 174+ register lines differ. That was so for all 26 variants tried (named
local, reused `old`, shared local, parameter, both compare spellings). What the original needs, in these terms:
the two `name` loads must not move the cursor, there must be one extra hidden cursor step before pick 9, and
`this` must stay at or below `scene` (79) in Spillcosts pass 2.

`regs --block N` lists every value with a term in block N, for each Spillcosts pass: the referenced ones (they make
up P, and each gets cost·P·w) and the live-through ones (each loses P·w). From pass 2 on, only uncoloured values are
updated and listed, but P still counts the coloured ones. Unnamed values show as `t<key>` (temps), `imm<key>`
(immediates) or `local<key>`. Other `regs` extras used here: `--why` prints each variable's total per Spillcosts pass (split pieces are separate
globregs), the block terms carry source offsets, and `--blocks LO-HI` prints a block's IL at Color entry.

**Block numbers are per Spillcosts pass.** A block's number is its position in that pass's walk, and a pass after
a split round walks only the blocks the split touched, so the same BB has another number there (splitnum.c f4: BB
d17b64 is block 6 in pass 1 and block 4 in pass 2, the same on 13.10). `--why`, `--block` and rasim (`--pass N`)
use the numbers of the pass the web was costed in; `--blocks` lists pass 1. To keep them consistent **[C]**:
- `--why` lines of a web costed in pass 2 or later start with a note and end with `[p1 block K]` where the
  numbers differ (K is what `--blocks` lists; `-` = not walked in pass 1);
- `--block N` heads each pass with the BB and, if different, `pass 1: block K`; `--block N --pass P` shows only
  pass P;
- `--blocks LO-HI` gives each block's numbers in the later passes (`pass 2: block 4`); `--blocks LO-HI --pass P`
  selects blocks by pass P's numbers, so a number from `--why` or rasim can be passed straight back;
- the `--export` snapshot's `passes[].blocks[]` carry `bb` and `b1` (pass-1 number) as well (rasim ignores them).

**EH funclets.** `RegSimpleAssignBody` runs once per unwind funclet as well as for the body, all under the
function's name (0x008e7d40: 13 funclets, then the body). `scratch` used to concatenate all of their picks, which
shifted pick numbers, cursors and offsets in EH functions and made the picks look as if a later pass renamed
registers. Fixed: only the run with the most picks (the body) is reported. There is no renaming pass after
RegAssign: the final scratch registers are the picks, in IL order at `RegSimpleAssignBody`; the scheduler then
reorders the instructions (sched.md).

### `scratch --why`, `--export` and `rasim scratch`: predict the picks, ask what an edit shifts

```sh
uv run tools/c2trace.py scratch tu.cpp --func F --why [--all] -- /TP /MT /GS /EHsc /Gy    # what RegAssign saw
uv run tools/c2trace.py scratch tu.cpp --func F --export s.json -- /TP /MT /GS /EHsc /Gy
rasim scratch s.json [-v] [--run K]      # replay the pick rule: predicted vs traced, every run
rasim scratch s.json drop:13             # what-if: pick 13 does not happen
rasim scratch s.json ins:9 ins:9:2       # a new temp picked before pick 9 (the second one live over 2 more picks)
rasim scratch s.json nopref:2 pref:13:eax
```

The rule is regalloc.md §6. `--why` adds to each row the cursor after the pick (`cur>next`), the **candidates**
(which of eax ecx edx were free in `_RegMap` and outside the temp's conflict set) and, for every pick that is not
simply "the cursor's register by rotation", the reason in brackets: `preferred eax (source register of this
lea)`, `preference edx refused: busy phys`, `eax busy phys` (a coloured variable or a value Color placed holds
it), `eax busy t162` (an earlier temp still live), `ecx conflict` (free now, but in the temp's conflict set: it is
needed before the temp dies). `--all` lists every `RegSimpleAssignBody` run (EH funclets, then the body); the
default is still the body only. These options work on every c2 build (14.00, 15.00, 13.10.3077, 13.10.3052: each
build table's `hooks.scratch_x` has the same events at its addresses; port-1310.md section 13: 1014 of 1014 M&B
picks and cursors). The events (15 hooks: the
4 of the plain table plus `_RegMap`/`regAvail`/cursor/preference at `RegAssign`, `RegResetRegMap`, `RegSpill`,
`RegFixConflict`, and 7 probes inside `RegBuildGlobalConflict` from which the conflict sets are rebuilt). **[C]**

The snapshot (`--export`) has, per run and pick: `tmp`, `cls` (int or the float class), `cur`/`cur_after`,
`pref` and `pref_pre` (set by the conflict builder) and `pref_src` (the earlier temp whose register the
preference copies), `how` (ROT / pref / fit; class 5 also `call` for a call's float result), `reg`, `busy`
(register → `phys` or the temp holding it), `avail`, `conf` (registers the temp conflicts with), `cand`, `why`,
`off` (listing offset) and the instruction. Class-5 (x87 GF) picks on 14.00 / 15.00 also carry `opnum` (tuple
opcode; 0xe is call), `cur_gf` and `cur_gf_after` (`_NextGFXPos` before and after, GF0), and their `busy`,
`avail`, `conf` and `cand` use GF0..GF7; their cursor is shown as `GF0>GF0` in the table (`cur` remains the
unchanged integer cursor). The GF slots are the `_RegMap[31..38]` / `_regAvail[31..38]` words, and `--why`
reports the first-fit skips (`GF0 busy phys`, `GF1 conflict`, ...), the call-result rule (`call result: first
free GF (conflicts ignored)`) and the unmodelled step-4 fallback. Class 5 does not rotate and the GF cursor never
moves (regalloc.md §6.3). **[C]**

`rasim scratch SNAP` replays every run with its own cursor and its own temp → register map and prints one
summary line per run and a total, e.g. `scratch: 63 of 63 integer picks predicted (register and how); cursor
right at 63 of 63; 0 not modelled; 16 non-integer picks skipped; 5 runs`; a miss is listed with both sides and
the model's reason. Results: eA 7/7, eB 6/6, 0x00e0a0b0 23/23, 0x00c7e9a0 63/63 (regalloc.md §6.5). For class-5
picks it adds `GF class 5: N of N predicted (register and how); cursor right at N of N` to the run line and
`GF (class 5): ...; 0 not modelled` to the total (the integer line and counts are unchanged); `non-integer picks
skipped` now counts only the other non-integer classes (MMX / XMM, still not modelled). The class-5 model
predicted 13/13, 18/18 and 18/18 picks and cursor on `tests/data/scratch_gf.cpp` g_f/g_d/g_h on 14.00 and 15.00
(also /O1 and /Od). **[C]**

With edits it prints the picks whose register changes, with their listing offsets:

```
$ rasim scratch e2.json drop:9
    9    +0x8d  removed (was ROT eax)  lea t312:1004 <- _p3:1004
   10    +0x92  ecx -> eax  (ROT -> ROT; cursor ecx -> edx)  [edx busy (coloured variable)]  lea t313:1004 <- _p2:1004
   ...
   21    +0xe5  edx -> ecx  (ROT -> ROT; cursor edx -> ecx)  lea t311:1004 <- _p0:1004
what-if: 12 of 23 integer picks change register (last: pick 21); final cursor eax (as traced)
```

The shift stops at pick 29, which has a single candidate. That is the general pattern: a changed pick count
shifts the rotation only up to the next forced pick. What the what-if holds fixed: Color's result, the conflict
sets and the other temps' lifetimes (all independent of scratch picks in c2 itself, but a source edit can
change them; re-trace to confirm). An inserted temp is assumed to have no preference and no conflicts. Checked
against real compiles on a straight-line function: `drop:2` 9/9 and `ins:5` 8/8 later registers. **[C]** Runs
without conflict sets (EH funclets / /Od local conflict mode) and `RegSpill`/`RegFixConflict` are flagged, not
modelled. Class-5 GF picks are modelled (first fit over GF0..GF7, call result ignoring conflicts, GF0 cursor);
their step-4 `TupFindDstRegInterf`/RegSpill fallback is flagged as not modelled, and MMX/XMM picks (classes
12/13) are skipped. `RegFixConflict` moving an existing temp's register is not simulated (its traced `busy` map
still names the temp; a run that has such moves warns).

### `scratch --phase`: the rotation phase against the original, per switch case, and what re-aligns it

In one large function the eax/ecx/edx cursor runs through every case of a switch (it is never reset inside a run,
regalloc.md §6.1), so a case with one rotation pick more or fewer than the original's puts the later cases a step
off until a forced pick brings the rotation back. `--phase` measures that against the original and asks which
single inserted or removed pick re-aligns the most cases:

```sh
uv run tools/c2trace.py scratch tu.cpp --func 'Operation::execute' --phase orig.s [--asm-func DEC] [--by case|block] \
    [--top K] [--brief] [--no-scan] -- /O2 /MT /Gy /TP ...
```

- The original's pick is read off `orig.s` ('VA mnemonic operands' lines, or another compile's `/FAs` listing
  NAME.asm): our listing is aligned to it (regmap's alignment: mnemonic and operand shape), and at each pick's
  listing offset the register in the position where our instruction has the pick's register is the original's.
- Groups: a switch case is the code from one jump-table target to the next in our layout (from the `DD` / `DB`
  tables of our listing; named `case[i]` by table index, the byte table's when there is one, plus the first
  source line); without a jump table, `--by block` (IL blocks).
- Per group: our picks and the original's (`a c d` = eax ecx edx, `.` = not readable there), the phase (the
  original's register minus ours in rotation steps over the rotation picks: 0, +1, -1; `~` = not all agree) and
  the first pick that differs (number, offset, block). Then the runs of consecutive groups in one phase.
- The scan: `rasim scratch SNAP --target T.json [EDIT..]` (written next to the snapshot) replays every single
  `drop:N` and `ins:N` with the pick rule and ranks them by groups gained minus lost (a group counts when every
  pick of it whose original register is known matches). EDITs given on the command line are applied first, so a
  second step can be scanned on top of the first.

Validated: tests/data/scratchphase.c (40 cases) against a variant with one more temporary in case 3 (`h[1] =
g[2];`): every case up to 3 agrees, 4.. differ, and the best scan answer is the pick at the end of case 3 / start
of case 4 (14.00: `ins:15` / `drop:15` re-aligns case 4; 13.10: `drop:14`, `ins:15` re-align cases 4 and 5).
Mount & Blade Operation::execute (0x49fa10, cl 13.10.3077; `work/from-mb/lane_sib/base.cpp`, 515 groups,
2365 picks, 1492 of them readable in the original): with the case `str_store_quest_name_link` written without
its own temporary for `q` (the state before the M&B fix), the report shows the phase run `-1 case[2314]..case[2340]`
starting exactly at that case, where the original has a value in esi that we pick into ecx; the scan's answers in
that case are `drop:2329..2333` (one rotation pick fewer there: gains 5 groups, loses 3). Times: the traced compile
31-48 s on the compile server, the report and the scan of 4730 edits 0.4 s. **[C]**

Limits: instructions the scheduler ordered differently in the original are read at the aligned (wrong)
instruction when they have the same shape (`mov r, [m]` twice: case 6 of the probe); a pick the original does not
have shows as an unreadable `.`; which identical tails cross-jump (and so which cases share code) is not
modelled, so a re-alignment that changes code size or tails must be confirmed by a compile; the what-if holds
Color's result fixed, which a real edit (a value made a variable) does not.

### `scratch --cases`: which cases of a big switch are wrong in themselves, and which only follow

`--phase` says by how much each case is off. `--cases` says where to start: one row per case in the original's order, with
what differs in it and whether that is its own fault.

```sh
uv run tools/c2trace.py scratch tu.cpp --func 'Operation::execute' --cases orig.s [--asm-func DEC] [--image GAME.exe] \
    [--json OUT.json] [--keep DIR] [--all] -- /O2 /MT /Gy /TP ...
uv run tools/c2trace.py scratch tu.cpp --func F --cases orig.s --from DIR      # again from the kept compile, no compile
```

The original is `VA mnemonic operands` lines, another compile's `/FAsc` listing (`--asm-func`: its function), or
`--cases image --image EXE --va VA --size N`. Its jump tables are read from `--image EXE` or from `#table ADDR T1 T2 ..` /
`#btable ADDR B1 B2 ..` lines in orig.s (neartriage.md 1.2): without them the switch is not cut and the function is one row.

Example (tests/data/caseframe.c, cl 14.00; the original has `h[1] = g[2]; { int y; take(&y, b); }` more in case 3; cut):

```
# 29 rows: 17 without a difference, 1 own, 11 inherited, 0 unclear

## places to fix, in the original's order, with the rows that hang on them (`alone`: on nothing else)
case     line hanging  alone  shown by  what
case 3     13       7      5  replay    rotation cursor at edx before pick 20 (21 pick(s) read off the original right only with it, ..); `ins:20`
case 3     13       6      4  replay    frame: 3 elements at the original's offset only with the edit (#5 is _x$2554); `uses:#5=2`

first: case 3 (line 13): uv run tools/lift.py ...

case     line     orig  differs           verdict   why / from
outside     8        0  slots             inherited from case 3 (frame, replayed)
case 3     13       f1  instructions      own       structure
case 4     14      122  slots + registers inherited from case 3 (cursor, replayed), case 3 (frame, replayed)
case 5     15      13c  registers         inherited from case 3 (cursor, replayed)
```

`outside` is the code in no case: prologue, dispatch, epilogue. `differs`: none, slots, registers, both, operand order (a
commutative instruction or an address), issue order, instructions.

- **own**: its instructions or operand order differ; or a pick of it has another register than the rule gives with every
  earlier shift; or a slot only it names is off and no edit explains it.
- **inherited**: every difference follows from the places named, and no difference is left over. `replayed`: c2's rule was
  run again with the change at that place and gives the original's registers or offsets. `inferred`: only for a different
  number of saved registers, which moves every slot by 4.
- **unclear**: it cannot be shown, with the reason: a variable's register (Color, not the rotation: `regmap`), an x87 or XMM
  register, a slot no edit explains, a shift that only one pick shows, or an issue order, a copy between registers or a
  load folded into its use that may follow from a shift in force there (cl 13.10 does the last two).

How the two are followed:

- *Cursor.* The original's picks are read off its code at the aligned instructions. Behind a case with other instructions
  its cursor can be at any of eax, ecx, edx: all three are replayed (rasim's pick rule on our picks) and the original's
  registers rule the wrong ones out. A shift counts when two picks are right only with it, or one pick and the case's own
  count of loads more or fewer. The edit printed (`ins:N`, `drop:N`, or `cur:N:REG`: the cursor at REG before pick N) can be
  given to `rasim scratch SNAP`. On cl 13.10 Riscify's registers are replayed with the shifted picks live.
- *Frame.* Each element's offset is compared with the original's. Edits to the packer's input (an element more, fewer, of
  another size or use count, at the cases whose code differs; another size for any element) are replayed by the slots
  model (slots.md); the one that leaves the fewest neighbouring slots at a wrong distance is kept, then the next, up to 12.
  They are believed only when they put 80% of the compared elements at the original's offset; else such rows are unclear.
  The edit is an equivalent for the packer, not the source change: others may do the same (the report says how many). `c2slots.py what SNAP EDIT` shows it (new edit there: `del:NAME`).

What it cannot tell: two neighbouring cases with other instructions and no readable pick between them are named together
(`case 7 or case 9`); an original built from other declarations can differ in operand order all over the function through
the symbol keys (`symkeys.py sites`), which shows here as each such case's own; Color's registers are taken as they are.
Two operands loaded the other way round show as `issue order`, not `operand order`: the instructions are the same.
Bytes of the original's frame that no instruction touches are seen only through the slots they move: the report then names
a size (`size:#5=12`) and cannot say whether a larger local, a local nothing uses or alignment is there; one element more
is tried only at cases whose instructions differ. A second switch whose table neartriage cannot bound is not cut, and the
notes count the instructions that are in no row.
One edit per change is looked for: where a new local both adds a slot and widens another, the notes say how many elements
the kept edits explain (`634 of 638 .. with: add:new,224,1,643`) and the rows that name the others are `unclear`.

Cost (cl 13.10.3052 on a shared laptop, generated switches; the times of one run varied by up to 2x): 13,234 instructions
and 3,480 picks 20 to 43 s, of it 7 s the traced compile; 17,645 and 4,691: 35 s; 22,691 and 5,969: 76 to 138 s, of it 20 to
32 s the compile. `--from` leaves out the compile.

Builds: those with both the scratch and the slots hooks (support-matrix.md). Tests: `case_report_tests`.

## `tsweep.py`: sweep variants scored by trace numbers

In plain words: try N one-line source variants and tabulate how close each one's code is to the original. Write the
alternatives into the source as `{{first<|>second}}`; every combination is compiled, and with `--asm-vs orig.s` and
nothing else the table has one row per variant with the metric `(rdiff, bdiff)` (closeness: 0 is the original's
code), `ninstr` (its instruction count) and `frame` (its frame size), best first. Use it instead of a script of your
own; `rwsweep.py` is the same search with the variants written for you (mechanical rewrites of one function).

```sh
uv run tools/tsweep.py tmpl.cpp --func FUN_00c7e9a0@SceneOwner \
    --metric "hinge(prio('this',2), prio('scene',2)) + 10*(dst(0xa8)!='eax')" \
    --show "prio('this',2)" --show "ins(0xa8)" --show regdiff \
    --asm-vs orig.s --asm-func 'FUN_00c7e9a0@SceneOwner@@QAEXPAUArgument@@PBD@Z' -- /TP /MT /GS /EHsc /Gy
```

`tools/tsweep.py` starts `c2scope tsweep` (crates/tsweep; the listing readers and the scores are crates/listing,
which the Python tools that import `tsweep` also use through it). `--metric` / `--show` are read by the engine: the
operators, literals, names and string methods the script's `--help` lists, not arbitrary Python.

The template uses `sweep.py`'s `{{a<|>b}}` alternatives. Every combination is traced (the `regs` hooks, the
`scratch` hooks, or both, chosen from the names the expressions use) and ranked by `--metric`, lower first. Use it
when the fix is "make X outrank Y" or "get eax at +0xa8", where most steps toward the fix look like no progress in
bytes. The names available are listed in the script's docstring:
- `prio(var[, pass])`, which falls back to the latest earlier pass, since later passes only re-cost new pieces;
- `reg`, `pops`;
- the scratch picks `cur(n)`, `sreg(n)`, `rot(n)`, `off(n)`, `gone()`, `sat(offset)`;
- `ins(offset)` and `dst(offset)` from our listing;
- `bdiff` (the default `--metric` with `--asm-vs`; `--asm-func` defaults to `--func`): the **byte-faithful** score,
  and the ranking key of tsweep, rwsweep, helpersweep and realize. Definition: both sides become capstone text (the
  original's `orig.s` as it is; ours by decoding the listing's code bytes, so frame variables, `OFFSET`s and the
  listing's spellings disappear), each instruction one key: the mnemonic and every operand as encoded (registers,
  memory operand with its displacement, immediates mod 2^32, operand order and size). Masked: a relocated field
  (`A`; ours by the object's relocation table when the `.obj` sits next to the listing, else by the listing's
  symbols (`OFFSET x`, a bare symbol immediate, a non-frame symbol in a memory operand); both sides by image-address range: 0x400000..0x4000000, or the 64 MB from the
  function's 16 MB boundary for a function above that), call targets (`T`), jump targets (`L`), alignment padding (a
  run of pads is one key; the image's `jmp` over a pad, also in several parts like npad 14's `jmp X; lea esp, [esp];
  jmp X; lea ecx, [ecx]; X:`, is part of the pad), our in-procedure data and the original's jump/index tables after the code. Alignment
  (since 2026-11-12): regdiff's sequence alignment over the instruction *shapes* (mnemonic plus the registers of
  each operand, displacements and immediates masked), so exchanged or moved stack slots no longer break the
  alignment (F3 0x007bc740 r2_pad28: 125 with the old full-key alignment, 46 now, regdiff 4). Count: unmatched
  instructions 1 per side (our trailing EH funclets ignored); each aligned pair whose full keys differ (a
  displacement, immediate or operand size) 1; each aligned jump whose target aligns to another instruction than
  the original's 1; each change of the byte offset between consecutive aligned pairs 1 (where our code moves
  against the original's: an encoding of another length, an inserted or dropped instruction).
  `tsweep._bparts(ours, orig)` returns the parts (`fields`, `jumps`, `shifts`, and `moved`, the aligned pairs at
  another offset, which is not counted; `addends`, below, is among `fields`). 0 = the original's instruction stream
  up to the masks.
  **The addend of a relocated field is not masked away** (since 2026-12-30; before, `mov edx, [g+0x84]` against
  `mov edx, [g+0x88]` scored 0, c2force said MATCH and neartriage `match` for a draft reading another member of a
  global, or two members into each other's registers). Our side has symbol + addend per relocated data field (the
  symbol from the listing's text or the object's relocation, the addend in the field's bytes), the original has an
  address. Over the aligned pairs with equal keys, the original's number minus our addend is the symbol's address:
  one number per symbol of ours over the function. Each pair that disagrees with its symbol's most frequent number
  (ties: the first seen) counts 1, in `fields` and in the part `addends`; `tsweep.addend_diffs(ours, orig)` returns
  the rows (symbol, both addresses, both addends); neartriage's `addend_text` says one clause per symbol. With every number seen once
  and the original's addends a rearrangement of ours (two loads of one global the other way round), every field that
  differs counts and the rows say `exchanged`. What it leaves out: call and jump targets; a symbol with one field in
  the function (nothing to compare it with); our side without relocation names (a listing with no `.obj` beside it,
  two orig.s listings); x64 (rip-relative fields); c2force's `--score regions` slices; rdiff (an exchange is a register
  choice for it: rdiff 0, bdiff 2). An original that is a listing or object too is compared by its own symbol and
  addend. A row is not always another member: where the original has another global, constant or string at that
  place than our symbol (`__real@3d4ccccd +0 against the original's -3564`), the field also disagrees with the
  symbol's address elsewhere in the function. On 60 Mount & Blade near-miss pairs (bdiff 2 to 1,708) it added 27
  to the scores: float constants, a string, a global pointer's neighbour, and one exchanged pair of members (the
  rows' text only; the listings were not read against them). Test: tests/probes/bdiff_addend.py. Validation
  (2026-11-12, 2.3k listings of 146 functions, cmpobj byte verdicts): bdiff 0 never had differing bytes, every byte
  match had bdiff 0, and on the benchmark functions bdiff ranked the byte-best variant at least as high as regdiff
  on 64 of 65 by cmpobj bytes and 66 of 66 by aligned bytes. The shift term was kept because it beat the same
  score without it on both measures (63/65 and 65/66). The older full-key bdiff, on those listings: 61/65 and
  64/66. Without code bytes in the listing it falls back to regdiff. Python:
  `tsweep.bdiff(ours, orig)` with `ours = listing_instrs(..)`, `orig = orig_instrs(..)` (or another listing);
- `rdiff` (since 2026-11-20 the ranking key, before bdiff: the default `--metric` is `(rdiff, bdiff)`): bdiff **up to
  register allocation and scheduling**. bdiff's keys include the registers, so one changed instruction that moves
  the allocator's choices makes every later instruction count (Mount & Blade 0x4db660, `f184 |= 1`: bdiff 9 -> 48,
  of which 40 are other registers for the same values; 0x51ee80: bdiff 14 for code identical up to an eax/ecx/edx
  exchange, where the register-keyed alignment also paired the wrong calls). Definition, on bdiff's keys:
  - the alignment key has each general register replaced by its width (`r`, `r16`, `r8`; esp stays), each local
    frame slot (`[esp+N]` named by its offset from the entry esp, counting pushes, pops and esp adjustments since
    entry; `[ebp-N]` when `mov ebp, esp` is in the prologue) by `[slot]`, an incoming argument by `[arg+N]` (not
    renamed: the calling convention fixes it), and a push of a callee-saved register not yet written by
    `save REG` (c2's save order is fixed, so another order is a difference);
  - registers and slots are bound **per value**: where an aligned pair defines a new value (`mov`, `lea`, `movzx`,
    `movsx`, `pop`, `setcc` into a full register, `xor r, r`; a store to a slot), the two sides' names are bound to
    each other; a later read that disagrees with the binding counts 1. A call ends ecx and edx and binds eax to
    eax. An unscaled `[r1+r2+D]` is matched in the order that agrees with the bindings, and 1 is counted when that
    needs the swap (the order comes from the IL's operands, a source lever, not from allocation);
  - count: unmatched instructions 1 per side (our trailing EH funclets ignored, as bdiff), an unmatched pair of one
    key within 8 positions 1 (moved by the scheduler), a pair differing only in a displacement or immediate 1,
    each disagreeing read 1, each swapped base/index 1. Computed on two alignments (register-blind, and bdiff's)
    and the lower is taken: difflib's longest-block-first matching can land worse on either.
  `tsweep._rparts(ours, orig)` gives the parts (`unmatched`, `moved`, `fields`, `reads`, `order`, and `renamed`:
  aligned value definitions in another register or slot, not counted; `why=[]` collects the counted reads). 0 =
  the original's code up to register and slot choice and the order of independent instructions; a match is still
  bdiff 0. Measured (2026-11-20) on the 130 near-miss rows of the model F seeding (61 Mount & Blade, 13.10; 69
  Spore, 15.00): median bdiff 10.5, rdiff 4; mean 26.4 and 19.9. rdiff is above bdiff on 1 row (x87 operands in
  another order, by one), and 0 with bdiff > 0 on 5, each checked by hand: an exchange of registers (0x46bc70,
  0x51ee80, Spore 0x74fea0, 0xcf0cf0) or an /Od frame laid out 4 bytes apart (Spore 0x437990, bdiff 15).
  0x4db660 `|= 1` is rdiff 7 against the draft's 2: our 13.10 compile splits the OR into `mov`/`or`/`mov`, which
  the original does not, so the variant is not yet closer in code; bdiff said 48 against 9 for a renaming;
- `regdiff`: an **aligned** difference against a `VA mnemonic operands` disassembly of the original: instructions
  (mnemonic plus registers) left unmatched by a sequence alignment, both sides counted, our trailing EH funclets
  ignored. `posdiff` is the old positional count. Use `regdiff`: one inserted instruction shifts every later line
  in a positional count (0x008e7d40's best variant: posdiff 238, regdiff 5). Printing differences between the
  listing and the disassembler are not counted (since 2026-11-12, so older numbers can be higher): register
  names inside symbols (`??_C@_01..@?$CL?$AA@` is not `cl`), capstone's `imul r, r, imm` for the listing's
  `imul r, imm`, and alignment padding (the listing's `npad n` against `lea r, [r]`, `nop`, `mov edi, edi` or a
  `jmp` over the pad; a run of pad instructions counts as one). Mount & Blade `CharSheet::init_screen`: 102 before
  for the draft, 5 after, all of it the one real difference. regdiff is blind to displacements and immediates (an
  x87 sum in another order, another parameter loaded, a store of a register instead of an immediate all score 0 or
  better): rank by `bdiff`, keep regdiff for comparisons with older numbers;
- `hinge(x, t)`.

Traces are cached (tools/ccache.py, below), so re-scoring a finished sweep with a different metric takes seconds
(64 variants in 19 s).

**`--metric inplace`** ranks by `(notinplace, bdiff)`: the original's instructions that are not paired in place with
ours, region by region, after masking registers, frame slots and targets (`inplace` is the `in place: N of M` figure
of `neartriage.py --regions`, computed by neartriage's own code), then bdiff. The table shows inplace, rdiff, bdiff,
ninstr and frame. Which metric when: on a draft that is still far (hundreds of differing instructions, blocks
missing or at another place), rdiff and bdiff come from one alignment of the two whole functions, and an edit that
makes one block right can shift that alignment and score worse (reported: rdiff 816 with 929 in place against
rdiff 966 with 977 in place); inplace counts what is right where it stands. Near a match (tens of differences, the
same blocks) `(rdiff, bdiff)`, the default, is the better one: inplace does not see registers, slots or
displacements, which is what is left there. A byte-exact variant has notinplace 0 and bdiff 0, so it is first
under both.

**`--search hill`** is for a grid over `--max` (35 two-way spots are 3.4e10 combinations). From `--start 0,1,..`
(default: the first alternative of each spot) every single-alternative change of the best so far is compiled (one
round, `--jobs` at a time); the best improvement under the metric is kept, and the round's improving changes are
also tried together. A round that finds nothing is followed by one round of random two- and three-spot changes
(`--seed`, default 0: the same run prints the same report); when that finds nothing either the search ends, as it
does at metric 0, after `--budget SEC` (no new round) or `--trials N` variants. The report: the table of the best
variants, `best:` with its source file and its alternatives as a `--start` line, and `which alternatives mattered`:
the best combination with each changed spot put back to the start's alternative, so a spot whose line says `no
change` is not needed. It is a local search: another `--start` can end elsewhere.

Two guards. A grid over `--max` is refused and the variant directory of an earlier run of that template is removed
(a script that read the directory after the refusal took the old variants for the new run). The first variant is
compiled alone before the others: when it does not compile, the run stops there with the compiler's error and the
compiler used (the default is cl 14.00; `--c2 BUILD` or `C2_BUILD` for another).

Variants go to `work/tsweep/<template>-<hash of its directory>/vNNN/`, which keeps the traces' listings. Checked on 0x008e7d40 with a
4-variant grid: it reproduces the measured trade-off (named local: dst(0xa8) = eax but `this` 83, regdiff 174; the
draft: ecx, 79, regdiff 7).

## `c2force.py`: force a value's register (an oracle, never a match)

`tools/c2force.py SRC --func F --force reg:VAR=REG [--asm-vs ORIG.s] [--run DRIVER.c]` compiles with ChoosePhysReg's
pick overridden for VAR when that is legal (class, reserved, byte, avail set), reports each directive as applied /
refused (why) / not reached, and with `--asm-vs` says whether the forced listing is the original's: "is register
choice the only difference?". The DLL side is the `fpoint` config line and the `C2FORCE` directive file. Doc:
docs/c2/c2force.md. Under `--c2 17.00` the decision point is NColor's (after NColDeterminePhysregAvail returns, the
`fpoint64` line: the hook's locations and the two c2 functions the DLL calls for c2's own full-cover test); VAR is
the c2ncol name, REG rax..r15 / xmm0..15, and `--image EXE --va VA` compares with the original's bytes.

## `rasim`: what-if simulator for Color's priorities (Rust)

```sh
cargo build --release --manifest-path tools/c2rs/Cargo.toml          # once; binary tools/c2rs/target/release/rasim
uv run tools/c2trace.py regs tu.cpp --func F --export snap.json -- /TP /MT /GS /EHsc /Gy
rasim check  snap.json                                    # does the model reproduce this trace?
rasim check  snap.json --predict [-v]                     # spill / defer / split decisions predicted, per round
rasim blocks snap.json --pass 2 scene this                # per-block terms side by side
rasim order  snap.json --pass 2 var:nm1:12                # the colouring order after an edit
rasim need   snap.json --pass 2 var:nm1:12 'scene>this'   # which single edits (then pairs) restore the order
rasim regs   snap.json [CHANGE|EDIT...]                   # every colouring's register per the ChoosePhysReg model
rasim need   snap.json reg:this=esi reg:center=ebp        # which changes (source-level edits first) give these registers
rasim want   snap.json regmap.txt                         # the same, targets read from `c2trace.py regmap` output
rasim fold   snap.json t                                  # does a reload fold into t; the single edit that folds it
```

`rasim ... | head` ends quietly: rasim restores the default SIGPIPE action, so a closed stdout ends it with status
141 in every subcommand (it panicked with "failed printing to stdout: Broken pipe"); c2trace.py, regmap.py,
c2scratch.py and c2regs.py do the same for BrokenPipeError on stdout (`c2trace.pipe_safe`).

**x87 on cl 14.00 / 15.00 (`x87stack.rs`, x87.md section 12).** `regs --export` on these builds runs one more
traced compile (`tools/c2x87.py`; `C2X87=0` skips it) and adds the key `x87`: the GF form at
BuildLiveOnEntryAndExitSets (`%` dump plus the `^` globreg view for the block edges), the mapped code at FPPeeps,
every call's kill set (LoAddCallScratchRegs exit) and every earlier body's x87 push count (MscCollectUsedRegs).
`rasim check SNAP --predict` then prints `x87 stack (X87MapGFxToSTx, cl 14.00) F: calls N of N kill sets predicted;
blocks N of N mapped exactly (N of N x87 instructions in order); airlocks N of N` (`-v`: each call's reason and
each block that differs), and `rasim need SNAP stack:V` answers what splits, reloads or keeps V. No DLL change: the
hooks use the existing `%` and `^` specs and resolve their addresses from the build's own index.

**x87 on cl 13.10 (`fpcolor.rs`).** A 13.10 snapshot also carries FPColor's passes and events (key `fp`).
`rasim check` (and `check --predict`) then adds a line like
`x87 (FPColor, cl 13.10) F: 2 costing passes, 31 webs; terms 85 (0 mismatches against cost*w), priorities 31 of 31,
pops 11 of 11 in model order, worthless drops 20 of 20` and a second line with the colourability answers (taken
from the trace, with the sub-test that said "split"). The model: prio = benefit = Σ cost·w − Σ w(S) over edge
pops; FPAddToPriorityList's insertion order; FPSpillWorthless' benefit <= 0 rule with the initial-split-set
exception; pieces of a split costed and inserted into the remaining list (x87.md section 11). `rasim need SNAP
'A>B'` with x87 webs (both names x87 webs and not int globregs) answers from FPColor's list: the gap at the first
pop that decides between them, and the single edits that close it (or, when it holds, the ones that would break
it): `ref:VAR:B:COST` (1 = a use of a double, 2 / 4 = a def of a float / double), `unref:VAR:B`, `w:B:N`. An x87
web's priority does not depend on any other web, so each edit moves exactly one. With the x87 view in the snapshot,
`check` also prints `FPCheckColorability predicted from the x87 view: N of N answers, sub-test calls N of N, split
points N of N` (the model of x87.md section 11.1 run on the view at each check; a miss is listed with both call
sequences), the sub-tests that returned 1 in the trace, the copy sinkings / enterload moves the model made, and
`split sets predicted: FPInitialRegPressure ..., FPUpdateRegisterPressure ...`. `rasim need SNAP stack:V` answers
what keeps V on the stack: V's fate (dropped as worthless, split before its pop, kept, split), at its check the
blockers (the rule, the coloured web, the source line) and, per coloured blocker, whether V would stay had it popped
first and the priority it needs for that (`need 'V>C'` lists the edits):

```
$ rasim need tf.json stack:c
c (web 4, prio 5, def 10): not colourable: split (trace; model: split)
  blocker: b (web 3) ends at src +2 while c is on the stack above it (InsertColoredLifetimeEndSplit)
    popped before b (b prio 6, def 13): c would be colourable; it needs +2 priority (rasim need SNAP 'c>b' lists the edits)
  split points: src +2, src +2
```

The snapshot holds every Spillcosts pass: its class, each block's w and true P, and each uncoloured globreg's
per-block terms, plus the actual pops. rasim applies the Spillcosts formula and the tie-break (regalloc.md §3.2,
§3.4) to that block × globreg matrix. At pass k the list is pass k's new pieces plus every earlier-costed globreg
of the class that was neither popped nor replaced by split pieces; those keep the priority they were costed with.
Edits are what source changes do to the IL (regalloc.md §7):
- `ref:VAR:B[:C]`: a reference in block B;
- `unref:VAR:B`: no reference, still live through B;
- `drop:VAR:B`;
- `extend:VAR:B`: the range grows to reach block B (a reference there, the blocks in between lived through);
- `var:NAME:B[:C],..`: a new globreg, e.g. a named local;
- `w:B:N`, `P:B:N`.

A new reference changes P_B, so it moves every other variable in the block too. `need` only proposes references
in blocks where the variable is already live (elsewhere the edit would also stretch its range, which isn't
modelled), and runs in milliseconds.

**Which pass `need 'A>B'` and `blocks` answer in.** With `--pass N`: that pass. Without it they follow the
variables named: the register class those variables are costed in (int, x87, XMM: each class has its own
priority list), and in it the pass in which the first of them is popped, provided all of them are in that pass's
list; otherwise the first pass that has them all. When that is not the first integer pass, the choice is printed:

```text
$ rasim need sh0.json 'local6079#169a840>dq0#1c8f500'
pass 31 (x87 class) chosen from the variables named: the first of them is popped in it; --pass N overrides
  local6079: x87 class, costed in passes 29, 32, 57
  dq0: x87 class, costed in passes 29, 30
local6079#169a840 (4026, def 15771) before dq0#1c8f500 (6648, def 15731): slack -2622  (VIOLATED)
```

Variables of different classes are never compared by c2, so that is an error, not an answer from one of the two
passes (`these variables are in different register classes ...`, with each variable's class and passes); so is a
name no pass costs. Before this, the default was always the first integer pass, where an x87 or XMM name is
either missing or, worse, another value of the same name. The snapshot must hold the classes asked about, which
any `regs --export` does (the export always has every class; `--all-classes` only changes the printed report).
**[C: `default_pass` in tools/c2rs/crates/rasim/src/lib.rs; the example is Spore's RotateSH]**

`check` results (every per-block term and every Spillcosts total matches the formula in all of them):

| snapshot | terms | colouring order predicted |
|---|---|---|
| 0x00a89680 draft | 150 | 29 / 29 |
| 0x008e7d40 by-value draft | 851 | 69 / 69 |
| 0x008e7d40 match (v_match) | 905 | 69 / 69 |
| p4 / p6 probes (4 functions) | 7..86 | all |
| 26k-instruction synthetic (b250.c) | 323,019 | 2546 / 2548 |

What made the order exact (each read from c2's code, then checked):
- **Splits are recorded, not guessed.** `regs` probes RemoveSplitGlobregs (10b11ae9) and the export lists, per
  pass, the globregs split during its colouring (`split_removed`). Earlier, splits were inferred from names, which
  fails for immediates (all named `imm0`) and inlined locals (`p`, `a`).
- **A globreg is (record pointer, the pass it was costed in).** GLOBREG records are recycled (`_FreeGlobs`), even
  under the same name.
- **Deferral.** A deferred web is re-inserted by InsertByBenefit with its neighbour's priority, so its second
  pop is checked against the deferral order (non-immediates by ascending spill cost, then immediates), not
  against a total (regalloc.md §3.5).
- **Ties.** Equal prio: the larger defOrd first (`regs`' `def` column; within a block the earlier def, across
  blocks the def in the later block). **Exact ties** (equal prio and defOrd) follow insertion order backwards
  (regalloc.md §3.4): bucket descending in the initial list; later split rounds first and higher web number
  first among split pieces. Deferred webs (benefit ≤ 0, InsertByBenefit) are outside both rules, see above.

### Register choice (`rasim check`, `regs`, `need reg:`)

`check` also replays ChoosePhysReg (regalloc.md §4; code `tools/c2rs/crates/rasim/src/choose.rs`) and prints a second line:

```text
registers: 26 of 26 int colourings predicted from the simulated state (26 of 26 with the traced inputs); 0 state divergences
```

- *simulated state*: each globreg starts with the avail set it has when InsertInList first queues it; its PREFs
  are the Spillcosts events; from there the model removes each chosen register from the neighbours' avail sets and
  adds the partner preferences itself. The register is predicted from that state.
- *traced inputs*: the formula applied to exactly what ChoosePhysReg read (a check of the formula alone).
- *state divergences*: places where c2's avail set or PREF list differs from the model's (re-queues and every
  neighbour sighting are compared too). After a divergence the replay continues from the traced state.

`rasim need SNAP reg:V=R ...` prints, under each target's line, where every nonzero weight of its colouring comes
from (ChoosePhysReg, regalloc.md 4): an uncoloured neighbour's PREF count (`+1 t5 (an uncoloured neighbour) prefers
ecx`), 100 x benefit of a neighbour whose last register it is (and whether that was its only register from the
start, e.g. a byte value live across a call, which can only have ebx, or the others were taken), and the value's
own PREFs (`-5 its own preference for eax`). M&B 0x4ea290: `i`'s `ebx:400` is the immediate candidate `0` (benefit 4)
with ebx only. The terms come from a free run of the model with the given changes (`Mods::explain`). **[C]**

Trace facts, not predictions: the initial avail sets, the neighbour list and partner list of each colouring, the
Spillcosts preference events, and which globregs are split, spilled or deferred.

Results **[C]**: every colouring predicted with 0 divergences on eh_helpers eA/eB/nA/nB (6, 7, 4, 4), 0x00e0a0b0
and 16 source variants of it (26 or 27 each), 0x00e0a950 (32), 0x00e0a550 (22), 0x00c7e9a0 v_match (77) and the
26k-instruction synthetic b250.c (1360).

`need reg:VAR=REG ...` runs the model free (its own registers feed the later choices) under every single change
and lists those that give every target its register, with the other registers each one moves. Source-level edits
(`ref:`, `unref:`, `drop:`, `extend:`) are tried first; they are described under "Combined what-ifs" below. The
abstract changes are:

| Change | Meaning | Source-level lever |
|---|---|---|
| `before:A:B`, `after:A:B` | A is coloured just before / after B | a priority change: `rasim need snap 'A>B'`; the gap shown is the priority difference to close |
| `interf:A:B`, `nointerf:A:B` | A and B interfere / do not | overlapping or separating two live ranges |
| `pref:A:REG[:N]` | N more preferences (N < 0: fewer) | a copy with a fixed register: a call result (eax), `return` (eax), a thiscall/fastcall argument (ecx, edx) |
| `copy:A:B`, `nocopy:A:B` | A and B are / are not copy partners | `a = b` that survives to Color as a `mov` |
| `noreg:A:REG`, `canreg:A:REG` | A cannot / can have REG | A lives (no longer lives) across something that overwrites REG: a call (eax ecx edx), a shift count (ecx), a division (eax edx), an argument loaded into ecx or edx |

`regs snap CHANGE...` prints the whole assignment under given changes, with each colouring's candidates and
weights. VAR is a name, or `name@pN` for the piece coloured as pop N.

What the model cannot decide is said in the output:
- `[I: n inferred relations]`: the change colours A before B although the trace had B first. c2 records "B is a
  neighbour (partner) of A" only while B is uncoloured, so the model takes it from "A was a neighbour (partner) of
  B". For interference this held in the one case tested (below); for copy partners c2's rule is not symmetric
  (regalloc.md §4.3), so treat those as hints. A move across a Spillcosts round is also flagged: the splits are
  replayed as traced.
- `not decidable`: a web is left with no register (c2 would split or spill it), or a piece would be coloured
  before the split that creates it.
- A change is applied to the choice only. The source edit that realises it also changes priorities, P and
  possibly live ranges; re-trace.

Tested against a real compile **[C, one case]**: work/scratch/f3/rw/a2.cpp and a3.cpp differ by one statement that
keeps `this` alive after a call, which raises its priority from 52 to 92 (pop 24 becomes pop 16, across the split
round after pop 17). `rasim regs a2.json before:this:t350` gives the registers, candidate lists and weights of all
26 colourings of the a3 trace (`this` esi with esi:0 edi:0 ebp:0, `center` ebp, `quadrant` edx:0 ebx:200, ...),
using 5 inferred neighbour relations. Interference, preference, copy and source-level edits are tested against
compiles under "Combined what-ifs" below.

Answer for 0x00e0a0b0 (e2.cpp; `this` has ebp and `center` esi, the original has the reverse),
`rasim need e2.json reg:this=esi reg:center=ebp`. `center` (pop 21, prio 74) is coloured with esi:0 ebp:0 and
takes esi by register order; that removes esi from its neighbour `this` (pop 24, prio 52), which is left with
ebp. Any one of these, each with no other register moving:
- order: `this` coloured before `center` (close the gap of 22; this is `need 'this>center'` above, and what a3
  does);
- interference: `this` with the `mid` piece coloured ebp at pop 17 (`this` then has only esi left, so `center`
  sees esi:+800 and takes ebp); or `center` with `outA` or `t332` (both esi), so that esi is gone for `center`;
- preference: `this` (or `quadrant`, `context`) prefers esi, which costs `center` esi:+1; `copy:outA:this` or
  `copy:t332:this` is the same thing through a copy with a value already in esi.

Known limits:
- `SpillObvious` (10b11560) is not modelled by the what-if commands (`check --predict` does model it, below). A
  globreg that is never popped and never split is treated as removed (trace fact), so an edit cannot add or undo
  such a removal. For `var:` edits this means a new value is assumed
  to survive; a real named local with 2 references is usually folded away (`CmdSubstDef`). For the *other*
  variables' priorities only the new value's presence in P matters, and an immediate candidate (cost 0, leaves no
  code: frontend.md) is the cheapest way to get it.
- Splitting is not simulated by the what-if commands. `check --predict` predicts *which* webs are split and when;
  the pieces are replayed. An edit that changes the colouring order can change later splits; re-trace to confirm.
- `order` and `need 'A>B'` answer about priorities only. `regs`, `need reg:` and `want` carry an edit through
  both models (next section). Which register each value *should* have comes from `regmap` (below).

**Speed of `need reg:` and `want`.** Every candidate change is one run of the register model; a function with n
coloured values has about 2·n² of them (b250.c, 1,360 colourings: 4.78 million for one target, of which 1.07
million are source edits). They are evaluated on all cores (`par_map` in combo.rs; `RASIM_THREADS=N` to limit, 1 =
serial; the report is in the same order), and a change between two values that are both coloured after the last
target is not run at all (it cannot reach a target; it is counted as tried with nothing moved, and is run if picked
for a pair; an undecidable one among them is not counted in the "not decidable" lines). What makes one run cheap
(code: `Model::trace`, `Model::run_diff`, `Dr`, `Dx` in choose.rs; `Uni::quick`, `Ctx::prep` in combo.rs):
- **Differences from the unedited run, not a run.** The unedited run is simulated once per step order (the traced
  order, and the order `Uni::steps` computes, which edits use) and recorded: every web's state after each step that
  changed it, the webs each step changed, and every step that touches each web and how (`Model::touches`: queued,
  benefit, coloured or restricted, a Spillcosts preference for it, the source of one, a neighbour or partner of the
  web being coloured). A candidate's state is that recording with the webs whose state differs laid over it
  (`Ov`). Only the steps that touch such a web, or that the change concerns (an added or removed edge or copy, a
  changed benefit or register set, an extended range), are simulated; every other step is the trace's, and its
  colourings and inferred lines are referenced, not copied. A web leaves the overlay as soon as it behaves as the
  trace's again (equal, PREF nodes in the same order; or coloured alike and no longer live). There is no
  convergence test and no saved state to copy: when the overlay is empty and the change concerns nothing later, the
  rest is the trace's.
- **The colouring from the trace's.** A step that colours a web whose own state is the trace's starts from the
  trace's weights and corrects them by the differing neighbours only (each one's weight with its state minus with
  the trace's); if the register is the trace's, only the differing webs are written. Only when the register changes
  is the step simulated in full (a real cascade).
- **Orders as runs.** A candidate order is matched against the trace's (`align`: the common head and tail, a greedy
  match in between; one moved colouring is placed directly): aligned runs, steps the trace takes elsewhere (their
  writes are laid over), steps only the candidate takes here.
- **Source edits** (`Uni::quick`, one `ref:`, `unref:` or `extend:` at a time): the edited var's new priority from
  the changed blocks only, the other vars' through per-block coefficients; if every changed priority keeps its
  neighbours in the colouring order the step order is the unedited one, otherwise the few changed vars are merged
  into the unedited order. The vars an extension meets come from per-var presence intervals. The description lines
  are made only for printed answers. `RASIM_QCHECK=1` compares every such edit with the overlay path (`Ov`, which
  pairs and descriptions use) and aborts on a difference.
- Outcomes are compared as differences too: which registers move, and whether any colouring's candidates or weights
  differ, from the overlaid webs and the referenced ranges.

Output is byte-identical to the previous implementation, run side by side (the binary of git 52ff20c, and the
pre-fast-path binary the previous change was checked against, on the first set): on 204 snapshots under work/ and the scratch
directories (1,505 distinct rasim snapshots exist; every 14th of those under 300 KB, two disjoint sets) for
`check`, `check --predict`, `regs`, `need reg:` on three targets, a two-target `need --depth 3 --pool 30`, `need`
with a given change, `want`, `need 'A>B'` and `regs` with each of the first answers `need` printed (5,679
commands, with `RASIM_QCHECK=1`); on the 62 snapshots of 300 KB to 5 MB (1,801
commands); and for the larger runs in the table. The only differences were x87 lines of `check` (FPColor, a concurrent change of fpcolor.rs).
`RASIM_REF=1` runs the reference path in the same binary (a full state copy and a full run per candidate; `regs`
always uses it); tests/run_tests.py checks that both print the same for four searches on eA, with the quick edits
self-checked.

| snapshot | coloured | HEAD before (52ff20c): wall / CPU | now: wall / CPU |
|---|---|---|---|
| b600.c (14.00, `c2trace.py regs --export`), `need reg:i@p1619=edi` (26.1 million candidates, 5.1 million of them source edits; the ones after the target are not run) | 3,237 | not run | 23 min 42 s / 5,314 s |
| b250.c (rasim_combo/out/b250.json), `need reg:i@p681=edi` | 1,360 | 8 min 0 s / 2,299 s | 2 min 14 s / 391 s |
| b250.c, `need reg:t28513=ecx reg:i@p681=edi --depth 3 --pool 30` | 1,360 | 14 min 44 s / 2,566 s | 2 min 8 s / 396 s |
| b100.c (port1310), one target / two targets `--depth 3` | 542 | 51 s / 173 s; 51 s / 173 s | 13 s / 37 s; 14 s / 38 s |
| M&B `CharSheet::init_screen` (csn.json), `need reg:t261=esi` | 308 | 6.1 s / 17 s | 1.9 s / 5.5 s |

Wall times on a 10-core machine (rasim runs locally; only traced compiles go to the compile server), shared with other agents
(load 25 to 200), so they spread. On b250 the time is now spread over all kinds of change (shares of the run time, one target): `extend:` 42 %, `ref:`/`unref:` 20 %, order
changes 24 %, interference and copy 12 %. It is still short of a minute: most of what is simulated is a web that
differs only in its available registers or benefit, in a way the colourings that touch it cannot see (two thirds of
the differing webs looked at). Keeping such webs as a register/benefit delta that is woken only where the delta can
show (precomputed from the recorded states) was tried and was slower: the wake-ups and re-materialisations cost more
than the visits they saved. Memoising source edits by their resulting mods and order was tried too: few hits
(each block gives a different order). **[C]**

### Combined what-ifs: source-level edits in the register model, pairs, `want`

```sh
rasim check snap.json                                  # third line: can edits be simulated for this snapshot?
rasim regs  snap.json ref:this:12                      # every register after "one more reference to this in block 12"
rasim regs  snap.json extend:p0:1 pref:x:eax noreg:y:ecx   # edits and abstract changes mix freely
rasim need  snap.json reg:this=esi reg:center=ebp [--top K] [--pool N] [--depth 1|2|3]
uv run tools/c2trace.py regmap tu.cpp --func F --asm-vs orig.s --asm-func DECORATED --all -- /TP /MT /GS /EHsc /Gy > regmap.txt
rasim want  snap.json regmap.txt                       # smallest change sets that give every wanted register at once
```

Code: `tools/c2rs/crates/rasim/src/combo.rs`. Blocks are numbered as `regs --why` numbers them (the first int Spillcosts pass).

**What an edit does in the model.** **[C]** for the formula parts (regalloc.md §3.2, §4), **[I]** where marked:

| Edit | Priority | Benefit | Overlaps and registers |
|---|---|---|---|
| `ref:V:B[:C]` | cost +C (default 2) in B; P_B += 1 for everyone if V was only live through | += C·w_B | unchanged |
| `unref:V:B` | V's cost in B goes, V pays the live-through penalty; P_B -= 1 for everyone | −= cost·w_B | unchanged |
| `drop:V:B` | B must be an end of V's range; the range shrinks to the nearest block that still has a reference | −= cost·w_B | V stops interfering with the values it met only there; it gets back the registers killed in the blocks it lived through **[I]** |
| `extend:V:B` | a reference (cost 2) in B, a penalty for every block in between | += 2·w_B | V interferes with every value present in a block it now lives through or live across a block boundary it now crosses **[I: block granularity]**; V loses the registers killed in the blocks in between **[I]** |

- **Order.** The colouring order is recomputed from the edited priorities with the sort rule of regalloc.md §3.4.
  Round by round: a split round still starts after the pop that started it in the trace **[I]**, so a value whose
  priority rises above that pop is coloured in the earlier round (the a2/a3 case). A value the trace split
  before its turn is coloured whole if it now outranks the split **[I]**.
- **Killed registers** of a block are estimated from the other values **[I]**: the registers no value living
  through the block may use; if no value lives through it, which of eax ecx edx a value spanning it lacks.
- **An extended value that runs out of registers** before its turn is split by c2. The model continues with one
  piece over the extension: the value's initial set minus the register just taken and the registers of the
  coloured values the extension overlaps **[I, fitted on the Fallout 3 case below]**. A value that has no register
  at its turn is reported as split, with its pieces not modelled.
- **Not modelled.** Priorities of split pieces (a later Spillcosts pass visits a subset of the blocks and numbers
  them from 1, so an edit is applied to the first pass only); new splits; the register of a new variable (`var:`
  only raises P); preferences an edit creates (give `pref:` / `copy:` / `noreg:` with it).

`rasim check` prints a third line saying whether the order recomputed from the unedited priorities is the traced
one. If not, edits are refused and only abstract changes are searched. It holds **[C]** on eh_helpers eA,
0x00e0a0b0 (e2, 4 rounds), 0x00c7e9a0 v_match (12 rounds), b250.c (34 rounds) and the probes below.

**The search.** `need reg:` and `want` try every single change: edits on every source variable (not on `imm0`
or `t123` temporaries, which no source edit addresses; name them explicitly if wanted), then the abstract kinds.
If no single source-level edit works they try pairs of the `--pool` (160) most promising single source-level
edits, ranked by targets missed, how near the misses are, and cost. If no single change of any kind works, the
pairs are taken from all kinds, and then triples are tried (the 40 best pairs, each with one of the 60 best
singles). Answers are listed with the fewest other
registers moved first, and each says which other registers move. `--depth 1` stops at singles. When nothing is
found the three closest attempts are printed with the targets they leave unmet. Run time: 0.05 s on 0x00e0a0b0,
2 s on 0x00c7e9a0 with 67 targets.

**`want`.** The file is `regmap` output. A `WANTS r` row is a target for every coloured piece of that variable
that now has the row's register; `WANTS r for q` for the pieces that have q; with `regmap --all` every `ok` row
pins that variable's registers, so an answer cannot move them; `mixed` rows and scratch temporaries are skipped
and listed. Lines of the form `VAR=REG` are accepted too.

**Fallout 3 0x00a89680** (e2.cpp has `this` ebp and `center` esi; the original has the reverse).
`rasim want e2.json e2_regmap_all.txt` (2 wanted, 24 pinned) and `need e2.json reg:this=esi reg:center=ebp` give,
each with no other register moving:
- `ref:this:1`, `ref:this:4` or `ref:this:12`: one more reference to `this` in the entry, the loop head or after
  the loop (prio 52 → 78, 80, 92);
- `unref:center:4` or `unref:center:10`;
- `extend:p0:1` (also to block 2, 3, 6, 7 or 9): "p0 range 12..12 -> 1..12, now overlaps this context center in p3
  cur quadrant". p0 then has only ebp left from pop 9 on, runs dry when `mid` takes ebp, and its piece has esi
  and edi; `in` takes edi, so `center` sees esi:+400 and takes ebp, and `this` gets esi. This is what
  work/scratch/f3/surv/match_min.cpp does: the second callee gets a body that only reads `*p0`, so p0 is one web
  from the entry to its use after the loop. The traced match has the same chain (p0 prio 64 as predicted, the
  piece queued with esi edi, `center` esi:200 ebp:0); only the weight differs (the piece's benefit is 2, the
  model keeps 4).
On the by-value draft of 0x008e7d40 (6 wanted, 61 pinned, 10 rows skipped) nothing up to triples gives all six;
the closest single change leaves one unmet. The original splits `this` there, which no change in the model does.

**Against real compiles [C].** `uv run python work/scratch/rasim_combo/pairs.py [-v]` compiles 15 pairs (a base
and a variant that differs by one source edit), gives rasim the base trace and the edit, and compares every
predicted register with the variant's trace (values matched by name; temporaries only when both sides number them
alike). Probe sources: work/scratch/rasim_combo/src/probes.cpp and the Fallout 3 files.

| Pair | Source edit | Given to rasim | Really moved | Predicted |
|---|---|---|---|---|
| f3_p0 | e2 → match_min (callee body that only reads `*p0`) | `extend:p0:1` | this, center | 25 / 25 |
| f3_this | a2 → a3 (`this` kept after the second call) | `ref:this:12` | this, center | 14 / 14 named |
| ord_ref | `s += g(y)` → `s += g(y) ^ y` | `ref:y:4` | x, y | 3 / 3 |
| ord_unref | `s = g(x)` → `g(x)` | `unref:s:2` | x, y | 3 / 3 |
| ord_pair | three stores added in block 1 (a pair-search answer) | `ref:y:1:4 ref:x:1` | y, s | 3 / 3 |
| int_ref | `gy = x;` added (a `need` answer) | `ref:x:3` | x, y | 6 / 6 |
| int_ext | `+ w` at the end: w now crosses two calls | `extend:w:7` | none | 5 / 6 |
| int_drop | the reverse | `drop:w:7` | none | 6 / 6 |
| iv_ext | `+ w` at the end, w the most referenced value | `extend:w:5` | w, x, a, b | 5 / 5 |
| iv_drop | the reverse | `drop:w:5` | w, x, a, b | 5 / 5 |
| fc_pref | `fc(x, y)` → `fc(y, x)` (fastcall) | `pref:x:ecx:-1 pref:x:edx pref:y:edx:-1 pref:y:ecx canreg:x:edx noreg:y:edx` | x, y | 4 / 4 |
| cp_copy | `y = x; gy = u;` → `y = u; gy = x;` | `copy:u:y nocopy:x:y interf:x:y nointerf:u:y` | x, u, a | 7 / 7 |
| h_ext_ref | `gz = x;` added (a `need` answer) | `ref:x:1` | x, s | 5 / 5 |
| h_f3_loop | e2 with `g_keep = this;` in the loop head (a `need` answer) | `ref:this:4` | this, center | 14 / 14 named |
| h_ret | `gy = y; return x;` → `gy = x; return y;` | `pref:x:eax:-2 pref:y:eax:2` | x, y | 4 / 4 |

109 of 110 registers; in 14 pairs the values that move are exactly the predicted ones. How to read this:
- The `h_` pairs were written after the model was frozen. h_ext_ref and h_f3_loop were right on the first run.
  h_ret was first given as `pref:x:eax:-1 pref:y:eax` and predicted no change (2 of 4): the `return` copy exists
  twice at Color (the tail is duplicated into both branches), so x holds eax:2. The base trace shows it (x's
  weights column has eax:-2); count the copies there before writing a `pref:` change.
- The other pairs were used while building the model. Three things were fitted on them: the split-piece rule
  (f3_p0), the kill estimate (iv_drop), and the comparison by register set when a value is coloured in a
  different number of pieces than traced (iv_ext, iv_drop).
- **A preference rarely comes alone.** fc_pref with the four `pref:` changes alone predicted 2 of 4: loading an
  argument register also takes that register from every other value live at that point (regalloc.md §3.3.3),
  hence `canreg:x:edx noreg:y:edx`. cp_copy with the two copy changes alone predicted 4 of 7: the copy's source
  does not interfere with the destination at that def, the other value does, hence `interf:x:y nointerf:u:y`.
  rasim does not derive these companions from a source statement; they have to be given.
- The one miss, int_ext: w has no register left at its turn, c2 splits it and gives the pieces eax; the model
  says "c2 splits it; its pieces are not modelled" and predicts the other five.
- All probe functions are small (3 to 11 globregs) except the Fallout 3 one (29). `extend:` and `drop:` are
  checked on 5 pairs only, at block granularity; an overlap inside one block cannot be expressed.

Answers on the two Fallout 3 functions (millisecond runs):
- 0x00a89680, `need 'this>center'`: any one of
  - one more reference to `this` in block 1 (the entry, P=13) or block 12 (after the loop, P=20);
  - dropping `center`'s reference in block 10 or 12.
- 0x008e7d40, `need --pass 2 var:nm1:12 'scene>this'`: with the site-1 variable in place, any one of
  - one more reference to `scene` in a block where it is live: 27 (P=13), 36 (P=10), 30 or 35 (P=8);
  - one fewer reference to `this` in block 1, 2 or 6 (initialize's `name` handling).

### `rasim check --predict`: spill, deferral and split decisions predicted, not replayed

```sh
uv run tools/c2trace.py regs tu.cpp --func F --export snap.json -- /TP /MT /GS /EHsc /Gy
rasim check snap.json --predict        # per-round table, the first misses
rasim check snap.json --predict -v     # every miss, every round on its own line
rasim check snap.json                  # fourth line: "decisions: N of M predicted ..."
```

`check` replays the order and the registers with the splits, spills and deferrals taken from the trace.
`--predict` runs Color's loop as a model instead (tools/c2rs/crates/rasim/src/predict.rs; rules in regalloc.md §3.6): it keeps
its own priority list (InsertInList and InsertByBenefit node for node), its own benefit, priority, deferred flag,
avail set and PREF list per globreg, and at every pop decides what c2's code decides:

- which web is at the head of the list;
- the branch: SpillOrDefer, no register left, or colour;
- in SpillOrDefer: pin to the preferred register (RestrictToReg), defer, spill, or cut into single-block lives,
  and which other deferred webs are cut in the same call;
- the register;
- after a colouring, which neighbours are left without a register (they are split);
- whether a split round starts before the next pop;
- at the start of each round, which new globregs SpillObvious spills, and the order the rest enter the list.

Each decision is compared with the trace. After a miss the model is put back on the trace, so every decision is
scored against a correct history and one miss is counted once.

```text
predict: ?FUN_00e0a0b0@QuadSplitter@@...: 29 int pops in 4 rounds; each decision is predicted from the model's own state and checked against the trace
  round    new   list head      branch spill/defer    register    no-reg   cut set split round SpillObvious ins order
      1     31       17/17       17/17           -       17/17       1/1         -         1/1        34/34     31/31
      2      2         7/7         7/7         1/1         6/6       1/1         -         1/1          2/2       2/2
      3      1         1/1         1/1           -         1/1       1/1         -         1/1          1/1       1/1
      4      0         4/4         4/4         2/2         2/2         -         -           -          1/1         -
    all     34       29/29       29/29         3/3       26/26       3/3         -         3/3        38/38     34/34
  SpillObvious spills: 4 of 4 predicted; RemoveSplitGlobregs sets consistent with the marks: 3/3
  split rounds: 3 of 3 are started by a decision of the model alone (...); 0 by _NeedNewLives (...), 0 only by InsertSplitPoints' replayed set (...)
  replayed from the trace (need the IL): the 3 pieces of 3 split rounds; the neighbour and partner lists of 26 colourings; ...
  state: 0 places where the model's record differs from c2's (it is then taken from the trace)
```

Columns: `new` = globregs entering the list in that round; `no-reg` = colourings after which a neighbour has no
register left (the set must match); `cut set` = the deferred webs cut together; `split round` = traced rounds the
model also starts, `+N` = rounds only the model starts; `ins order` = the insertion order follows the web-number
rule (regalloc.md §3.4). Rounds with one pop and nothing new are folded into one line unless `-v`.

**Results [C]**: every decision as c2 made it on the validation set (eh_helpers eA and eB, 0x00e0a0b0 in 4 rounds,
0x00c7e9a0 in 12 rounds, b250.c in 34 rounds: 3933 pops, 2573 spill/defer decisions, 33 round starts) and on every
function of 15 traced compiles (257 functions: list head 4401/4401, spill/defer kind 2054/2054, register
2338/2338, round starts 270/270, SpillObvious 5085/5085; /O1 and /Oy- included). The per-round tables are in
regalloc.md §3.6.8.

**Other builds [C]** (`regs --c2 13.10|13.10.3052|15.00 ... --export`; every column a/a, 0 state differences):

| | 13.10.3077 | 13.10.3052 | 15.00.30729.1 |
|---|---|---|---|
| eh_helpers eA | 24 of 24 | 24 of 24 | 24 of 24 |
| f3 (tests, byte registers, 9 rounds) | list head 34/34, SpillObvious 44/44 | the same | 34/34, 45/45 |
| b25.c | 420 pops, 8 rounds, spill/defer 273/273, register 147/147, SpillObvious 582/582 | identical | 588 pops, 31 rounds, 359/359, 229/229, 1587/1587 |
| b250.c | 3787 pops, spill/defer 2427/2427, register 1360/1360, SpillObvious 3804/3804 | identical | not run (the traced compile takes over 15 minutes) |
| real code | M&B slice s0040a640, 25 functions: 120 pops (`renderer::tessellate` 27/27, 6 rounds); M&B `Terrain::tessellate` (mesh_terrain.cpp): 117 pops, 14 rounds | s0040a640: identical | Spore slice s0059f510, 23 functions: 196 pops (`BlockGetAbilities` 81/81) |
| record numbers (3.6.9) | b25 413/413, b250 2735/2735, Terrain::tessellate 93/93, slice 42/42; reload groups all ascending | identical | b25 1347/1347, slice 50/50 |

Before these tables carried the decision hooks, `--predict` on any of these snapshots printed "not run (this
snapshot has no decision events ...)".

**What is still replayed, and why.** Each of these needs the instructions, which the snapshot does not hold:

| Replayed | c2 function | What it would take |
|---|---|---|
| the pieces of a split round: how many, their blocks, costs, benefit, avail set, PREFs | ColProcessSplitGlobregs, Spillcosts | now modelled from the round's IL (`regs --pieces`, `rasim pieces`, `check --predict --pieces`); avail set and PREFs still replayed |
| the neighbours and copy partners of each colouring | InsertSplitPoints, `_UpdatePrefsBv` | per-instruction liveness |
| InsertSplitPoints' own split set (webs cut for register pressure) | InsertSplitPoints | the live count at every instruction |
| byte-register restrictions of queued webs | InsertSplitPoints, CmdProcessBytePressure | the same, for byte values |
| whether a def is substituted, folded or re-queued, and BetterToDefer's priority | CmdSubstDef, FoldAwaySplitGlobreg, ProcessFoldableDefs, BetterToDefer | instruction patterns, the def's components |
| benefit changes after a spill, `_NeedNewLives` | CmdUpdateCost, Spill | which globregs share an instruction with the spilled one |

**Record numbers and the reload order** (regalloc.md 3.6.9; two more lines at the end of `--predict`):

```text
  record numbers (LIFO _FreeGlobs, regalloc.md 3.6.9): 450 of 450 records handed out get the number the free list predicts (NewLiveRanges pieces 187/187, reload pieces of RewriteSplitGlobregs 63/63, def pieces 200/200, other -)
  split parents taken in ascending number: 5/5; enterloads at one place in ascending piece number: 87/87 (613 reloads)
```

The model keeps `_FreeGlobs` (last in, first out) and `_NextGlobregNum` from Color's entry and gives every record
handed out in the trace the number the list says; it checks that each NewLiveRanges call takes its parents in
ascending number and that the enterloads GrgAirlockEnterloads puts at one place (a block entry after a split
point: the reloads after a loop) are in ascending order of those numbers. Which records are retired, how many
pieces a parent gets and which uses need a reload are taken from the trace. The lines are printed when a split
round handed out a record; `number miss:` lines follow the other misses.

So `--predict` answers "given the webs of each round, what does Color decide", which is what was replayed before;
it does not answer "what pieces does this split make". A what-if that changes which webs are split (`rasim regs`
with an edit) therefore still stops at the split and says so.

**Snapshot fields** (added by `regs --export` on every c2 build: 14.00 and, through their build tables, 13.10.3077,
13.10.3052 and 15.00.30729.1; older readers ignore them, and a snapshot without them makes `--predict` say so and
leaves the fourth `check` line out):

- `decisions[]`: one entry per event, in order, with `npass` and `after_pop`. `t` is `so` (SpillObvious looks at a
  new globreg: `nrefs`, `ben`, `lastop`), `spill`, `subst` (CmdSubstDef; `ok` = folded), `remove` (a record is
  retired), `restrict` (`ret` 1 = pinned), `force1` / `forceair`, `btd` (BetterToDefer; `ret`), `fold`
  (FoldAwaySplitGlobreg; `ret`), `mark` (`fl5 |= 2`; `site` = `isp` for InsertSplitPoints' set, `nbr` / `nbr8` for a
  neighbour without a register, `needlives` for a web whose user was deleted by a spill), `recalc`, `bencost`
  (CmdUpdateCost: `delta`), `bytepress` (`regs` = the registers the web is restricted to).
- `inserts[].x`, `pops[].x`: the GLOBREG record when it enters the list and when it is popped: `fl5`, `fl6`,
  `nrefs`, `single` (firstBlk == lastBlk), `nenter`, and for inserts `prio`, `defOrd`, `name`, `kind`; for pops
  `avail_empty`, the last def's opcode and `Opcode_dope` word, and `_Speed`.
- `split_rounds[]`: every RemoveSplitGlobregs set, also of a round whose Spillcosts pass walks no block (such a
  pass has no entry in `passes`); `npasses`: the number of Spillcosts calls.
- record numbers (regalloc.md 3.6.9), also in `decisions[]`: `freelist` (Color's entry: `next` =
  `_NextGlobregNum`, `ids` = the first 11 records of `_FreeGlobs`, `full` = the list ended within them), `new`
  (GrgNewGlobreg returned record `num`), `piece` (`site` `nlr` = NewLiveRanges, `use` / `def` =
  RewriteSplitGlobregs; `pnum` = the parent's number), `reload` (GrgAirlockEnterloads: an enterload for piece
  `num` before tuple `tup`). `remove` events carry the number pushed on the free list.
- `c2` (another build only): `build` and `ops`, the opcode numbers the rules test (`enterload`, `last` = the first
  pseudo-opcode); absent means 14.00's.

Hooks (`decisions14` in tools/c2rs/crates/trace/src/regs_hooks.rs, 28 of them, after the choice hooks; another build's are its table's
`hooks.regs_dec`, the same 28 events at its addresses, port-1310.md section 15 and port-1500.md section 12): a probe in SpillObvious' loop
(10b115b2), `@Spill@8`, `@CmdSubstDef@12`, `@ColRemoveGlobregFromHashTable@8`, `@RestrictToReg@4`,
`@ForceSingleBlockLives@4`, `@ForceNoAirlocks@4`, `@BetterToDefer@4`, `@FoldAwaySplitGlobreg@4`, the three
`fl5 |= 2` sites of UpdateAffectedGlobregs (10b156de, 10b158aa, 10b15ab2) and the one in Spill (10b1788f), a third
probe in InsertInList (10b1197d), a probe after the pop (10b0d350), `@TryToRecalc@4`, the four `benefit +=` sites
of CmdUpdateCost (10c2435a, 10c24387, 10c243c2, 10c243f9), the two byte-pressure sites (10c25147, 10b148ec), and
for the record numbers a probe after each GrgNewGlobreg call of NewLiveRanges (10b12771) and RewriteSplitGlobregs
(10b1301b, 10b13235), one before GrgAirlockEnterloads' CmdInsertEnter (10b59678), one at Color's entry (10b0cf45)
and the exit of `@GrgNewGlobreg@4`. The `regs` report itself is unchanged.

**Limits.**
- Integer class only, on every build. 14.00 and 15.00 colour x87 values in Color's class loop (class 1), which
  the model skips; 13.10 colours them in FPColor, outside the loop (its record frees and allocations are in the
  event stream, so the record numbers hold through them). FPColor's own priorities, list order and worthless drops
  are checked by `rasim check` (fpcolor.rs, below); its colourability answers are replayed from the trace. /O1 is handled (`_Speed` is in the snapshot), but RestrictToReg's load cost at /O1 is
  approximated (2 for an immediate, 3 otherwise; the real values depend on the constant and on whether ebp is
  free). It was right in the 9 /O1 pins traced.
- Never exercised by a trace: a web popped with no register (HandleCurrUncolorable), a web that starts with none
  (OrderGlobregs), RestrictToReg's `nrefs == 3` exception. The rules are in the model; they have no test.
- A state difference seen twice (bitvect.c `SbvAnd`): `fl5 & 4` becomes set while the web is queued. The model
  reports it and takes the trace's value.

### `rasim pieces SNAP`: what the pieces of a split round look like (regalloc.md 3.6.11)

```sh
uv run tools/c2trace.py regs tu.c --func F --pieces --export snap.json -- <cl args>   # any build: --c2 13.10 | 15.00
rasim pieces snap.json [-v]            # each round from the IL c2 had at that round
rasim pieces snap.json --chain         # each later round from the model's own IL (first round's input onwards)
rasim check snap.json --predict --pieces [--chain]   # the decisions with the pieces' records from the model
```

`regs --pieces` adds one hook, `@ColProcessSplitGlobregs@12`, whose spec dumps the whole function as the globreg view
(`^`, `dumpg` in c2trace_dll.c; snapshot key `gdumps`, one per split round, with `npass`, `cls`, `after_pop`):
blocks with their predecessors, successors, live-in / live-out / present SBVs, loop and loop level (`T G B`), every
instruction with each REG leaf's GLOBREG number and the flags c2 keeps on it (`T G I`: tie index, last use, bottom
piece, airlock, store-needed, the leaf's type), split points with their webs (`T G S`), every GLOBREG record (`T G R`:
colour, flags, blocks, nEnter, prio, benefit, defOrd, symbol kind, loop index, an immediate's value),
`_NewGlobregs` (`T G N`) and every loop (`T G O`: enclosing loop, header, exits, reference set). On 14.00 two probes in
Spillcosts (10b109b7, 10b10ff9) also log the cost of every reference (`refcosts`), which `rasim pieces` checks
reference by reference. A build table supplies the layout (`dll`: `gdump`, `gsbv32`, `gloop`, `gloopp`, `grhash`,
`gnew`, `gspb`/`gsps`/`gspl`); the compile server's older c2trace.dll lacks the view, so `--pieces` compiles locally
(the tool says so). The export is large for big functions (b25.c: 5.7 MB on 14.00, 25 MB on 15.00; b250.c: 10 MB).

`rasim pieces` runs ColProcessSplitGlobregs as c2 does (pieces.rs; the rules are regalloc.md 3.6.11) with the round's
split set (RemoveSplitGlobregs' webs) and the record numbers c2 handed out in that round, then Spillcosts on the
pieces, and compares with the trace:

```text
$ rasim pieces f4.json          # tests/data/splitnum.c f4, 14.00
pieces: _f4: 2 split rounds dumped (c2 14.00)
  round  pass parents    pieces    blocks     terms     nrefs   benefit  last def      prio     exact
      1     2       8         8       1/1       8/8       8/8       8/8       8/8       8/8       8/8
      2     3       1         1       1/1       1/1       1/1       1/1       1/1         -       1/1
  all: 2 rounds; piece sequence 2/2; blocks walked 2/2; per-block terms 9/9; nrefs 9/9; benefit 9/9; last def 9/9; priority 8/8; nEnter/single/airlock 8/8; pieces exact 9/9
```

Columns: `pieces` = records handed out (`*` = the sequence of site / parent / number differs from c2's); `blocks` =
Spillcosts walks the same blocks (airlock blocks the model makes are matched by position) with the same w and P;
`terms` = every per-block term of the piece as c2's (cost and P·w term, also live-through ones); `nrefs`, `benefit`,
`last def` = SpillObvious' inputs; `prio`, and (in the summary) nEnter / single block / airlock flag = the record
InsertNewGlobregs inserts; `exact` = all of it. Also checked: the enterloads and exitsaves of every piece, block by
block, against the next round's dump.

`--chain` carries the model's IL: the next round starts from the model's own result of the previous round, and only
what happens at the pops in between comes from that round's dump: the colours and flags of every record, the
records retired (a spilled web's operands become memory operands), and the split points the pops made (put after
the same instruction). `check --predict --pieces` replaces, for every record a split round puts in the list, the
trace's benefit, priority, nrefs, single-block flag, nEnter, airlock flag and last def with the model's, so each
decision after the first round is made from modelled pieces (avail sets and PREFs still come from the trace).

**Results [C]** (regalloc.md 3.6.11 has the table): the record sequence of every round as c2's on all four builds
(splitnum f4 / f6, b25.c, b250.c, v_match, M&B Terrain::tessellate, the Spore slice s0059f510); every piece exact on b250.c (14.00: 3133/3133 in 33 rounds, 13453 of 13453 reference costs as Spillcosts' probes), b25.c
(14.00: 450/450, 13.10.3077 and 3052: 413/413), v_match 35/35 and splitnum on 14.00 / 15.00; the misses elsewhere are
all one rule, the cost of a two-address dst (CmdCanDirectSubstitute's accept rule, regalloc.md 3.6.11 item 9).
`check --predict --pieces` on b25.c (14.00): 291 of 291 piece records from the model and every decision as with the
trace's records (list head 430/430, spill/defer 283/283, register 147/147, SpillObvious 620/620); the same on
v_match (31 of 31 records; 98/98, 77/77) and b25.c on 13.10 (271 of 271; 420/420, 273/273); on Terrain::tessellate
(77 of 77 records) the tied-dst cost misses move the list head at 13 of 117 pops (branch 116/117, spill/defer and
register every one).

**Limits.** Integer class only. Split points made at the pops come from the trace; the pieces' avail sets and PREFs
come from the trace; 13.10's loop record offsets inside the loop (+8 enclosing, +0x14 header, +0x24 exits) are 14.00's
and were checked only through Spillcosts' +0x38 test and the results.

### `rasim fold SNAP VAR`: does a reload fold into the variable (regalloc.md 3.6.10)

For the shape `int t = (int)params[2];` with `params` address-taken: is the dword loaded straight into t, or into
a reload web that is then copied (`mov eax,[params+16]; mov esi,eax`)? The snapshot needs the IL at Color's entry
(key `il`, exported by `regs --export` since this command exists; re-export older snapshots). For every
`mov VAR <- S` right after a reload of S in the same block it prints S's stretch (the reload to the next reload or
the block end) with each reference, whether the reload folds (one reference, not read again in a later block before
a reload there), and otherwise the extra references, which single edit folds it (exactly one extra: make that read
use VAR, e.g. by putting VAR's first use after the next call) or that no single edit does, the edit in rasim's EDIT
language for `rasim order`, and the exact priority tie between S and VAR if there is one (the reload always wins it
by one defOrd; not a fold lever). Copies of a memory symbol with no reload are listed as folded. Then the
SpillObvious outcome of each of VAR's webs (split pieces included): spilled behind a reload (the split-round form
of the fold), CmdSubstDef tried and refused (it never folds a reload: its def must be a `mov`), or kept. Same
output on every build. On `tests/data/fold.cpp` (14.00; 13.10 and 15.00 alike):

```text
$ rasim fold fa.json t
?fa@@YAXPAH@Z: t
  pop   2  pass 1  prio 8  benefit 4  defOrd 18  -> esi
reloads copied into t (Color entry; Enterloads keeps a reload whose stretch has 2+ references or is live out):
  block 1 (+5): t <- local5  [pop 1, prio 8, defOrd 19, eax]
    stretch: 2 references: mov +5 (the copy), push +6
    not folded: one reference too many. Single edit: make the push +6 read t instead of local5 (e.g. write t's
      first use after the next call or store that may write local5's memory, so the optimizer does not
      copy-propagate local5 into it); then t is loaded straight from memory
    model of the edit (priorities after it): rasim order SNAP drop:local5:1 ref:t:1:2
    tie: local5 and t both prio 8; local5 pops first (defOrd 19 vs 18: the reload is the instruction just before
      the copy). Not a fold lever: the order decides registers only (rasim regs SNAP before:t:local5)
SpillObvious on t's webs (each pass's new globregs):
  pass 1  d25648  nrefs 2  benefit 4  def op 1: CmdSubstDef tried (2 references) and refused: ...
single edits that fold a reload into t:
  local5 in block 1: 1 reference(s) to move to t
$ rasim fold fb.json t
  block 1 (+5): t <- s5: folded, t is loaded from memory (no web for s5 here)
```

Limits: "live out" is approximated from the IL (a read in a later block before any reload there; no flow graph is
exported) and marked [I]; `CmdCanDirectSubstitute` is not modelled, so a refused CmdSubstDef of a `mov`-defined web
names the possible reasons.

## `regmap`: which register each variable should have (inverse constraints)

```sh
uv run tools/c2trace.py regmap tu.cpp --func FUN_00c7e9a0@SceneOwner --asm-vs orig.s \
    --asm-func '?FUN_00c7e9a0@SceneOwner@@QAEXPAUArgument@@PBD@Z' -- /TP /MT /GS /EHsc /Gy
```

The final IL (at `@Encode@4`) writes every allocated operand as `reg=var`. regmap places each instruction in our
listing by its encoded offset, aligns our listing to the original (same mnemonic and operand shape), and, where we
have `var` in register r, takes the original's register at the same operand position as a vote. Per variable it
prints our registers, the votes and a verdict (`ok`, `WANTS r`, `mixed`, judged instruction by instruction, so
split ranges and inlined locals that share a name are handled), then the swaps (A has what B wants and vice
versa), which become `rasim need 'A>B'` constraints.

**Our side is read from the bytes.** orig.s is capstone text, and the listing (MASM) writes some instructions'
operands in the other order for the same bytes: `test` and `xchg` are `test reg, r/m` in the listing and
`test r/m, reg` in capstone (`84 c3` is the listing's `test al, bl`, capstone's `test bl, al`). Compared as text,
every `test r8, r8` gave each operand a vote for the other's register: on Mount & Blade 0x46bc70 four of five
WANTS and all three swaps were that. regmap, `scratch --phase`, tsweep's `regdiff`/`posdiff` and realize's
regmap input therefore read our instructions as capstone decodes the listing's code bytes (`tsweep.cs_text`,
`listing_cs_offsets`); where only the text is usable (a listing without code bytes; `slots --orig` and
framefields, which need the operands' slot names) it is put in capstone's order (`tsweep.canon_listing`: test and
xchg swapped, fcomip/fucomip named fcompi/fucompi). Checked on 14.00 and 13.10 listings: imul (2 and 3 operands),
cmpxchg, xadd, shld/shrd, bt/bsf and the x87 two-operand forms keep their order (tests/data/testorder.c).

**Commutative two-address ops are voted by role.** `add ebp, eax` (original) and `add eax, ebp` (ours) compute the
same sum; only the register the result goes to differs. For add, adc, and, or, xor, imul and test with two register
operands, the result (the variable the final IL writes) is voted by the destination's position, and a source that
the original has in the other position votes for its own register: no WANTS for the operands. Before, Mount &
Blade 0x524420 gave `t728 WANTS ebp` and `base mixed` besides the sum's `t814 WANTS ebp`; now only t814, with a
`note:` line saying that the original's result sits in the other operand's register (the IL's operand order:
symkeys.py), not a register choice (tests/data/twoaddr.c). Every non-ok integer row also gets a `from:` line: Color
(a globreg: `rasim want`), a scratch pick or a Riscify call (`rasim scratch ... want:`), or the phase of a `?` temp.

**Address order and issue order are not register votes.** An address with the same registers in the other
base/index order (`[edx + edi + 0x30]` against our `[edi + edx + 0x30]`) is the address's operand order (which
value is the base: the CSE temp of the address, M&B PartyWindow::frame_update), and two nearby instructions (at
most four aligned pairs apart, other instructions between them allowed) that the original issues the other way
round are a scheduling difference: the alignment pairs them by shape, so each looked like a register swap. regmap
counts the first kind as agreeing and pairs the second crosswise, and reports each on a `# base/index order` /
`# issue order` line. In the Mount & Blade split-round triage (2026-11-19, 66 rows) these were two of the seven
late-round candidates: Skin::read 0x4e7b30 and read_mesh 0x41d6f0 now agree everywhere, cell_grid::walk 0x437290
keeps one scratch WANTS (tests: run_tests.py rasim_tests, `regmap: base/index order ...`).
**[C]**

**Every register class is covered**, on 14.00, 13.10 and 15.00 (the final IL names all of them):
- integer rows first, unchanged, in the format `rasim want` reads;
- then `# XMM values (Color class 6): N checked, M agree everywhere` and one row per XMM value (15.00 writes the
  scalar views `xmm0s`/`xmm0d`/`xmm0l`; they count as `xmm0`), then MMX if any;
- then `# x87 values, by stack position`: the final IL writes `ST(2)=var`, so the "register" of an x87 value is
  the stack position it has at each aligned instruction. A row is a layout check (the original has the value at
  the same depth there, or `WANTS st(1) for st(2)`), not a colour to ask rasim for; why the layouts differ is
  read from `regs --all-classes` and x87.md rules 5, 8 and 11. MASM's `faddp ST(1), ST(0)` and capstone's
  `faddp st(1)` are aligned as the same operand.
- the last lines give the total and, when more than the integer class is present, `# by class: int 64 of 116,
  xmm 325 of 1121`. Swaps are listed per class (the first 12 for a class with more).

`rasim want` reads only integer registers; it skips the XMM and x87 rows (their names are not coloured values of
its snapshot's integer class), so a regmap file with all classes can be passed to it as it is.

Example, `tests/data/fpclasses.c -- /arch:SSE2` against a variant of itself compiled the same way (the variant
swaps two statements of the loop; `work/scratch/regmap_xmm/` has the files and `objasm.py`, which turns an object
file's function into the `--asm-vs` format). cl 15.00, function `_f`:

```text
var (IL)     regs name      ours                     original's votes             verdict
# XMM values (Color class 6): 9 checked, 7 agree everywhere
_s           s              xmm2:3                   xmm1:1 xmm0:1 xmm2:1         mixed (2 of 3 votes differ: xmm2->xmm1:1 xmm2->xmm0:1)
      00031  ours addps xmm3, xmm2                     orig addps xmm3, xmm1
      00034  ours movaps xmm2, xmm3                    orig movaps xmm0, xmm3
_t           t              xmm0:1                   xmm2:1                       WANTS xmm2
      00028  ours mulps xmm3, xmm0                     orig mulps xmm3, xmm2
# 12 variables checked, 10 agree with the original everywhere
# by class: int 3 of 3, xmm 7 of 9
```

Spore 0x00f7d9d0 (`UpdateNormalMapRegion`, cl 15.00, `/O2 /MD /Gy /TP /GS- /arch:SSE /fp:fast`; 8,379
instructions of ours against 8,430): before this, 116 integer variables and no XMM row; now `int 64 of 116, xmm
325 of 1121`. The alignment is `difflib`'s, on mnemonic and operand shape, and this function has nine similar
inlined bodies: only about a quarter of its instructions align, so its rows are evidence, not a verdict. **[C for
the output; I for how much of it to trust on a function that aligns this badly]**

On 0x008e7d40: the by-value draft has 16 variables off, including `this` (5 of 13 votes want esi: the
original splits it) and a set of edi/esi and scratch swaps. The best variant (v_best5): 157 of 157 variables
agree everywhere, so its remaining 5-instruction difference is instruction selection, not allocation.

## `slots`: stack-slot packing, replay model, what-if and the original's slot map

```sh
uv run tools/c2trace.py slots SRC --func F [--export SNAP.json] [--what EDIT ...] [--orig ORIG.s [--search]] -- FLAGS
uv run tools/c2slots.py what SNAP.json 'uses:_i$=3' 'conf+:_a,_b'
```

18 probes in ColorStackElements, colorElemental and the offset loop (hooks key `slots` on every build; addresses in
docs/c2/slots.md section 2) record each element (size, uses, alignment, GS level, its LiveOnDef set as up to 12
bit-vector nodes), every colour it tried, where it went, the sort and every offset. The report lists the colours in
final order (creation number, offset, size, summed uses, key 1000*uses/size, members with the listing's reference
count and first source line) and the elements in visiting order with each refusal (`size`, `gs`, `conf X`). A
model (crates/slots) replays the packing from the recorded elements and conflicts and must reproduce the trace
exactly (`model:` line); LiveOnDef sets cut at 12 nodes are completed from the trace's own refusals. `--what` edits
(uses, size, visiting position, conflicts, a new element) print every element that moves; `--orig` aligns our
listing with the original's frame operands (push depth removed) and prints both offsets per element; `--search`
ranks single edits by how many elements then sit at the original's offsets. Rules, validation and limits:
docs/c2/slots.md.

## `helpersweep.py`: inline-helper rewrites that fix a colouring order without changing code

```sh
uv run tools/helpersweep.py tu.cpp --func '?FUN_00c7e9a0@SceneOwner@@QAEXPAUArgument@@PBD@Z' \
    --want 'scene>this' --pass 2 --asm-vs orig.s -- /TP /MT /GS /EHsc /Gy
```

For a function whose own code is right but whose register order is not (the `regs`/`rasim` diagnosis: "A must be
coloured before B"), it finds the inline helpers the function uses, lists every member address and reference
parameter taken in them (`&p->m`, `&t`), and rewrites each to `&hs_bind(...)`: a reference binding, which in an EH
function leaves a pick-neutral variable (frontend.md, catalogue). Each single rewrite is traced once (gap of A>B,
code change against the baseline, scratch-pick change). Combinations are predicted by adding the single gaps
(the priority formula is linear in P, rasim's model) and only the best predicted sets are compiled.

On 0x008e7d40, starting from the by-value draft: 59 helpers, 9 sites, 3 code-neutral singles (gap −1, −1, −4
against a gap of 6), 1 predicted combination, verified byte-exact: 11 compiles in all, against about 500 hand-written
variants in the session that first found the match, and the same three edits. On 0x00a89680 (no EH frame) it
finds no sites, as the rule predicts.

### rwsweep: the general rewrite search

`tools/rwsweep.py tu.cpp --func DECORATED [--asm-vs orig.s] [--want 'A>B' --pass K] [--families ...] [--vars v,w]`
does not assume a rule. It enumerates mechanical, meaning-preserving rewrites of the target's own body, compiles
each once with the regs trace, and reports per variant: `shape` (aligned diff against the baseline with registers
masked; 0 = code-neutral), `regs` (the same with registers), `rdiff` against the original (the sort key; ties by
`bdiff`), `bdiff` and `regdiff`, and the change of the `--want` gap. Its baseline numbers are tsweep's: before 2026-11-12 rwsweep had its
own alignment that did not merge runs of padding, so its regdiff was higher by the number of extra pad
instructions (1 to 10 on the benchmark drafts). Code-neutral variants that help are then combined and verified. Families:

| family | rewrite |
|---|---|
| `wrap` | one variable use, member chain or call argument through an inline identity helper (by value, by value through a local, by reference) |
| `alias` | `T a = V;` or `T& a = V;` at a statement boundary, later uses in the block renamed |
| `touch` | a do-nothing use of V at a statement boundary (`(void)V;`, empty inline helper, `if (V) { }`, `__assume`, `V = V;`) |
| `cflow` | if/else arms swapped under a negated condition; `while` as `for(;;)`+break, `for(;c;)`, if+do-while or a goto loop; the statement after an if copied into both arms |
| `cmp` | an if / while condition that is one relational compare: `b > a` for `a < b`, and `!(a >= b)` (floats: differs for NaN; check the hit). On x87 it picks the load order, compare form and branch (Spore 00c22a80) |
| `paren` | redundant parentheses around a right-hand side, return value, call argument, additive term or left prefix (`(a + b) + c`) |
| `guard` | `delete p; p = 0;` <-> `if (p) { delete p; p = 0; }` |
| `swap` | two adjacent independent statements exchanged |
| `split` | `T x = e;` as `T x; x = e;` |
| `mix` | a value tested and read again: each read spelled as a local or as the member, every mix (for a second test the original keeps and ours drops; loadcse.md 10) |
| `reread` | a use of X after `X = p->m;` spelled `(p->m)` again (check by eye: only safe if nothing stores there in between) |
| `subst` | `T v = E;` (scalar or pointer T) read once afterwards in the same block, with no call, store, step or loop in between: the declaration removed and the read spelled `((T)(E))`. One variable and one front-end assignment fewer; c2's copy propagation usually removes such a local anyway, so an unchanged result shows the extra comes from E itself (effectmine.md §7) |
| `repair` | (not in the default set) rewrites that CHANGE the meaning, for a draft whose statement differs from the original's (icount `structure`): a simple statement or an early `if (..) return;` removed, `L = C` as `L |= C` / `L &= C` and back, `<` <-> `<=` / `>` <-> `>=` in a condition, a local's signedness flipped, `X = --N` as `X = N - 1`, `X = N--` as `X = N`. A hit is a hypothesis about the original's source: check it against what the function must do |
| `recompute` | (not in the default set) `V = E;` with E made of literals and pure math calls (`dq = sqrt(13.0 / 8.0);`) written again before a later statement that uses V after a call: same value, still computed once, but V is one live range per call-free stretch instead of one across the calls (x87.md §10) |
| `const` | a `char`/`short` store of −1.. or 128.. through the type of the other signedness (same byte, another constant candidate); `for (T i = K; ..)` with the init hoisted over 1 to 3 statements, split off, or sunk back (immcand.md §3) |

Result on 0x00a89680 (no EH frame; `this` 52 must reach `center` 74): about 1300 variants, the `this`/`center`
gap moved in none of them (the four loop spellings of `cflow` compile to identical code), and no variant that changed anything was closer to the original. In detail: 722 of the
804 wrap/alias/swap/split variants and all 468 `touch` variants for `this` and `center` compile to the baseline
with the same priorities. So, outside EH frames, c1xx and c2's early passes remove every copy, alias, identity
helper and dead use before Color **[C for this function]**; a rewrite has to change the IL's block structure or a
real use to move a priority here. The match came from outside the function: the second callee's body (frontend.md,
"Applied to 0x00a89680"). rwsweep's value there was closing off the caller's body quickly. A negative result takes about five minutes per 500 variants.

#### Big units: the cheap unit, the deadline, bodies the unit lacks (2026-11-30)

The include snapshot (`tools/incsnap.py`) lives under `work/incsnap/` (`INCSNAP_DIR`), not in `$TMPDIR`: under wine
each header lookup in the snapshot resolves the path's components, and with 65,162 entries in macOS's `$TMPDIR` a
traced compile of Mount & Blade's game_state_load.cpp took 133 s from the snapshot against 5 s from the live tree. That,
not the size of the unit, was most of the "10-20 s per compile" (more under load) that timed out converge's mb1 run.

A variant differs from the unit only in the target's body (and, for `byval`, a helper just before it), so rwsweep
does not have to compile the whole unit each time (`tools/cheapunit.py`; `--cheap auto|full|pch|trim|pch+trim`):

- `pch`: the unchanged text before the target is compiled once into a precompiled header (`#pragma hdrstop` at the
  last file-scope point before the definition, `/Yc`, `/Zm400`); each variant compiles with `/Yu` and parses only the
  target and what follows. Most of a Mount & Blade compile is the front end reading 200+ headers.
- `trim`: the file-scope definitions the target does not reach by name are removed (closed over the kept bodies;
  constructors and destructors through their class name; operators always kept), before and after it.

Neither is trusted. With `auto` (the default, from 4 variants on) every candidate compiles the unmodified function
first, and a candidate is used only when its code bytes (every instruction of the PROC with its offset: the whole
extent, so the size too), instruction keys, relocated offsets (since 2026-12-01; `DIFFERENT relocations` otherwise)
and the `--want` gap are the full unit's, and it is clearly faster (under 0.8 x the full unit's measured time). Lines: `unit trial: KIND same bytes,
S s per compile` or `DIFFERENT code (...; first change at OFFSET)`, then `unit: KIND ...` or `unit: full (...)`.
A compile server cannot take `/Yu` (it refuses `/Y*` options), so a pch unit compiles locally; with the server up
the full unit is usually the faster one and `auto` keeps it. Each variant directory keeps `vNNNN.cpp` (the whole
variant, include paths pointing at the live tree: what converge compiles again and a reader diffs) and
`vNNNN.unit.cpp` (what was compiled: snapshot paths, the cheap form).

`--budget SEC`: no variant starts after SEC seconds from the start, nor after twice what the measured compile time
predicts (`estimate: N variants x S s / J jobs`) plus the verified combinations; what was measured is still
reported, after `CUT OFF: the deadline passed after M of N variants (...)`. `progress: M/N variants measured` lines
come every tenth of the variants or every minute.

Under `--budget` the variants are measured in spread order (`--order auto|ids|spread`; auto: spread under a budget),
so a run the deadline cuts has measured a sample of the whole search, not its first N ids: the families take turns
(in the `--families` order), and within a family the sites (the source line of a variant's first edit) are visited
in van der Corput order over the body (first, middle, quarters, ...), one variant per site per round. rwsweep has no
ranking before a compile on x86 (the scores come from the compile), so it spreads rather than guesses. An `order:`
line says how many variants the deadline leaves room for when that is fewer than all, and the cut-off line counts the
skipped ones per family: `CUT OFF: ... 527 not measured (measured in spread order: ...; skipped: alias 527)`. Each
variant is scored (rdiff, bdiff, shape) in its worker as it finishes, and stdout is line-buffered: on Mount & Blade
0x4556d0 (8 KB, 2,090 instructions) the scores of 424 measured variants were computed after the cut-off, took longer
than converge's grace, and the killed run kept none of them (results.jsonl: `variants 0`, `best_bdiff null`).

The `unit trial:` lines give every candidate's time, also for a refused one, and a refusal's first difference as
both instructions, the cheap unit's against the full unit's: `DIFFERENT code (N instructions against M; first change
at OFF: MNEMONIC BYTES against MNEMONIC BYTES; S s per compile)`; the `unit:` line ends with why the others were not taken (`not taken: pch+trim slower,
24.6 s, trim slower, 42.0 s` or `... refused: DIFFERENT code`).

Measured on Mount & Blade (cl 13.10.3052, local wine, `--jobs 4`, a loaded machine), 0x51db70's `alias` stage (50
variants): 1703 s before (snapshot in `$TMPDIR`), 246 s with the snapshot moved (full unit, 11-13 s per compile),
40 s with `pch+trim` (0.8 s per compile), the same table each time. The first 12 of converge's 73 rows: all 11
rewritable ones chose `pch+trim` (0.7-2.8 s per compile against 5-20 s for the full unit), and every trial
reproduced the full unit's bytes; `trim` alone saves almost nothing (13.6 s against 11.4 s): the cost is the headers.

**When the text before the target does not compile alone (2026-12-01).** Mount & Blade 0x4e6a70 (PolyMesh::
build_ribbons): `template class std::vector<Skin>;` near the top makes the head's end instantiate
`vector<ArrSet>::size`, and `ArrSet` is completed only after the target (arr_set.h is included at line 1177), so the
pch of the head failed (`vector(516) : error C2036`) and converge ran the row on the full unit at 47 s per compile.
`cheapunit.build_pch` now tries, at most `PCH_TRIES` (5) times: the head alone; the same point with `/Yc` over the
whole unit (the precompiled header still holds the compiler's state at the `#pragma hdrstop`, and the pending
instantiations run at the end of the unit, where the types are complete); then earlier file-scope points (1, 2, 4, 8
.. back) with the head alone. Each failure is a line `unit trial: KIND pch at line L (head) did not build: <first
error>`, and the unit says which attempt built: `unit: pch+trim (pch of 31818 of 49231 bytes, to line 937, /Yc over
the whole unit, 1 pch attempt before failed: line 937 head: vector(516) : error C2036 ..., 38 unreached definitions
removed ...)`. On 0x4e6a70 (local wine, a loaded machine): pch+trim reproduces the full unit's 637 instructions byte
for byte, 5.8 s per compile against 50.4 s for the full unit (pch alone 6.1 s, trim 24.9 s). The whole-unit `/Yc`
costs one full compile, once. Test: tests/data/cheapunit/pchlate.cpp.

**`#line` (2026-12-01).** A pch unit inserts `#pragma hdrstop` and a trimmed one replaces each removed definition by
a line break, so every later line had another number than in the full unit: `__LINE__` (an assert's line argument is
an immediate in the code) differed, and the baseline check refused the unit. Every cheap unit now carries `#line N`
after those places (and after the target when a variant added or removed lines), so each line has its full unit's
number (pre + text, the prelude counted, for rwsweep); `cheapunit.LINES = False` turns it off. With a `path` (unit_for
below) the first line is `#line 1 "<path>"`, so `__FILE__` is the source's too. Two things checked on 13.10.3052 and
14.00: `#line` does not change where cl looks for a quoted include (the directory of the file compiled, not the one
`#line` names: `#include "h.h"` after `#line 1 "B/x.cpp"` is C1083 when h.h is only in B), so a unit compiled from
elsewhere still needs `/I<the source's directory>` (`Unit.cl_extra()`); and a `/FAsc` listing opens the file a
`#line` names (C1083 when it does not exist), so the name is always the real source. A line number past the end of
the file is fine. tests/data/cheapunit/lineno.cpp: the trim unit is the full unit's bytes with `#line`, not without.
With `#line` on, both M&B units above kept the baseline check (0x4e6a70 pch+trim, 637 instructions).

**A plain caller: `cheapunit.unit_for(text, span, path=None, lines=None, kinds=None)`** (2026-12-01; for chk.py
--fast in Mount & Blade, which rebuilt rwsweep's `pre`, span and variant model by hand). `span` is the function's
`(start, end)` in the source, or a position (a `// @ 0x<va>` marker before it) or a name for `cheapunit.span_of`;
the result is the candidate units, cheapest first, with no prelude; the span is widened back to a file-scope point
and the pch point is never after the definition's start.

```python
units = cheapunit.unit_for(text, (lo, hi), path=src)         # or unit_for(text, "Class::method", path=src)
for u in units:
    if u.pch_at is not None:
        cheapunit.build_pch(u, yc)                            # yc(u, source): cl /Yc /Fp<u.pch> /Zm400 on source; raise on failure
    open(tmp, "w").write(u.make(edited))                      # edited: the source changed inside the span only
    cl(flags + u.cl() + u.cl_extra() + [tmp])                 # /Yu /Fp.. /Zm400, /I<the source's directory>
```

`Unit.make(text)` with the unchanged source is the baseline; `Unit.describe()` says what the unit is, which pch
attempt built and why the earlier ones failed. Check a unit against the full compile (code bytes and relocated
offsets of the target) before using its figures, as rwsweep and chk.py do. `Unit(...)` and `candidates(...)` keep
their signatures (rwsweep's form), with the `#line` options as keywords.

A function whose body the unit does not have (a class template's member instantiated from a header, an inline
member of a header's class) stops before the snapshot and any compile: `not rewritable here: body in <header>
(template class hash_map (the member operator[] is inside the class body))` (Mount & Blade 0x4d92c0). Families with
no site in the body stop it the same way, after the enumeration and before any compile: `no variant: ...`.

#### bdiff 0 is not a MATCH; `--ci` scores under the CI rule (2026-12-01)

rwsweep's `bdiff` is tsweep's instruction compare of our listing against ORIG.s: whole instructions with relocated
fields, call targets and padding masked, our instructions after the last aligned one not counted (EH funclets), no
size check and no check of where the relocations are. bdiff 0 is necessary for a match, not sufficient, so a variant
at bdiff 0 is printed as `bdiff 0 against the listing (...)`, never as a match. `--ci CORPUS:VA` decides: each
variant (and combination) at bdiff 0 is compiled again as the whole unit (`vNNNN.cpp`, live include paths) and
scored by lbench.ci_verify, the CI rule converge and lbench use (same size; every byte outside the mask equal; each
of our relocations on a masked byte; each retail fixup covered), one line per variant:
`ci: v0089 MATCH bdiff 0 osz 658 of 658: <path>` or `ci: v0012 DIFF bdiff 3 osz 640 of 658: <path>`. The run must
use the row's compiler build (`--c2` / C2_BUILD); otherwise `--ci` refuses before any compile.

Why: converge's mb3 run printed 7 variants of Mount & Blade 0x43f6d0 (cl 13.10.3052) as `bdiff 0 against the
original (MATCH candidate)` and then scored them `DIFF bdiff 268 osz 646` (658 bytes). Neither compare was wrong
about its own compile: converge compiled the variants in its own process, and tools/msvc.py chooses its toolchain
when it is imported, from C2_BUILD as it was then (unset: cl 14.00); converge set C2_BUILD only for the rwsweep
child. Compiled by 13.10.3052, all 7 are MATCH under the CI rule; by 14.00 they are 646 bytes. Now msvc.BUILD records
the build of the toolchain, `msvc.check_build()` (w8_score.compile_one) refuses a compile when C2_BUILD has changed
since, `msvc.check_build(row["c2"])` (lbench.ci_verify) refuses a row of another build, and the CI verdict comes from
rwsweep's own process, which runs with the row's build. The cheap unit was not the cause (its baseline check had
reproduced the full unit's 173 instructions byte for byte; the re-run's `ci:` lines are MATCH from the full unit).

### converge: the rewrite search over a corpus

`tools/converge.py run CORPUS --from RUNDIR [--classes ...] [--vas VA,..] [--jobs J] [--timeout S] [--cheap ...]
[--all-stages] [--tag T]` runs rwsweep in stages (alias first, then the wider families when a stage moved something
closer) over the DIFF rows of an lbench `--task src` run; rwsweep runs with the row's build and `--ci`, so every
bdiff-0 variant and combination is verified under the CI rule there (lbench.ci_verify; see "bdiff 0 is not a MATCH"
above; before 2026-12-01 converge compiled them itself, with its own process's compiler, and combinations were never
found on disk); `<va>.verify` lists each verdict; a match is written to
`work/converge/<corpus>/<tag>/<va>.cpp` and `.diff`, never into the project's tree. Per row: a function the unit does
not define is `SKIP` with rwsweep's `not rewritable here: ...` reason, found without a compile; `--timeout` (default
1800) caps the row, each stage gets its share of the rest as rwsweep's `--budget` (`--stage-share`, below), and the
process is killed only when it overruns
that by more than three of its compiles; stage 1's chosen unit is passed to the later stages (`--cheap KIND`: one
baseline check, no trials). rwsweep's `unit:`, `estimate:`, `progress:` and `CUT OFF` lines are relayed as they come;
results.jsonl records `unit`, `compile_s`, `cut` (how far a cut-off stage got) and `ci` (the CI verdicts at bdiff
0, counted). A stage with no variant is skipped without a compile and does not stop the row (before, an empty
`alias` stage ended it as "no improvement": M&B 0x463cc0 has 34 variants in stage 3 only); a crash of rwsweep is
`ERROR` with its last line, not "no improvement" with 0 variants (0x513b40, a `cflow` IndexError, now fixed).
The stop after a stage that moved nothing closer is a heuristic, not a proof: `--all-stages` runs every stage.

**Variant ids per stage (2026-12-01).** rwsweep numbers its variants from v0000 in every run, and every stage of a
row used one directory (`work/rwsweep/<unit>@<build>/vNNNN`), emptied at the start of each stage: an id in the log of
an earlier stage pointed at the last stage's variant on disk (M&B mb4a, 0x44eb00: stage 1's v0266 was `ref e at
body line 34`, on disk v0266 was stage 3's `hs_nopr(other)`). Now converge runs each stage with `rwsweep --stage
s<k>`: its variants go to `work/rwsweep/<unit>@<build>/s<k>/vNNNN` (the stage directories of an earlier run of the
row are removed by the first stage that has variants), and rwsweep writes `variants.jsonl` there: per id its
family, rewrite and the source line of its first edit. `<va>.log` heads each stage with its directory (`### stage 2:
split,... (variants: .../s2)`), each `<va>.verify` line reads `stage 2 v0003 MATCH <detail> | swap line 19: <rewrite>
| <file>`, and results.jsonl gives a MATCH's `stage`, `variant`, `family`, `rewrite`, `line` and `path`, and for
any row the closest variant as `best` (stage, variant, family, rewrite, line, bdiff, rdiff, path). The CI
verification reads the path rwsweep printed for the variant, which is now its stage's.

What can be skipped soundly (no variant of the enabled families could MATCH), 2026-12-01: only a row whose body is
not in its unit (`SKIP`) and a stage whose families have no site (`no variant`). Both follow from what the families
are: rewrites of the target's body (plus file-scope helpers before it), so with no body or no site there is no
variant to compile. Nothing about the residue is a sound reason: the families change scheduling, allocation, frame
layout, inlining of the identity helpers and, through `touch`'s `__assume`, which code survives, so the size, the
instructions and the relocations a variant compiles to are only known by compiling it, and the CI rule compares no
relocation targets (a call set would not decide it either). On M&B's 73 rows of ne2all (schedule, copies, regalloc,
frame): 3 not rewritable (0x427590, 0x4d92c0, 0x4d9450), 0 without a variant in every stage, 1 with an empty first
stage (0x463cc0, which the old stop skipped).

**Selection, `--from`, stage shares, unit trials (2026-12-02; Mount & Blade 0x4556d0, Agent::update_controls).**
That run (8,252 bytes, `--timeout 7200`) ended NONE: stage 1 (`alias`, 951 variants at 21.7 s per compile on the
pch unit) measured 424 in the whole 2 h, the later families never ran, and the measured table was lost (above).
- `--classes` keeps its default (schedule,copies). When rows of other classes are left out of a selection that
  ends empty (or out of `--vas`), converge counts them per class and says how to include them, and exits 1 without
  running: `0 rows selected (class structure not in --classes schedule,copies: structure 1); --classes
  schedule,copies,structure includes them`. A `--vas` row that is not DIFF, has no symbol or is over `--max-size`
  is named with the reason.
- `--from` is optional: the newest finished lbench `--task src` run of the corpus with a DIFF row (with `--vas`:
  with all of them as DIFF rows) is used and named in the first line (`--from work/lbench/mb/ne2all (the newest
  ...)`); two equally new candidates (M&B cc3052 / cc3077, 2026-12-01 09:53) are refused with both names. `converge.py
  run --help` lists the corpora (work/corpus/*.jsonl) with their src runs (tag, date, rows/DIFF rows) and how both
  are made (`corpus.py mb`, `lbench.py run mb --task src --status nonmatching --tag T`).
- `--stage-share even|none` (default even; `--timeout` and its default 1800 are unchanged): each stage gets at most
  the row's time left / the stages left as rwsweep's `--budget`, so what a stage does not use passes on to the later
  ones (7200 s and three stages: 2400 s for stage 1; if it takes 600 s, 3300 s each for stages 2 and 3). The
  variants of a cut stage are a spread sample (rwsweep's spread order), and a cut at the share does not end the row:
  a sample is not evidence that the wider families do not help, so the next stage runs (as with an empty stage).
  `none` is the old behaviour (stage 1 may take everything; a cut ends the row). results.jsonl: `budgets` (per
  stage), `cuts` (stage, measured, of, skipped per family, budget) besides `cut`; the row's line is followed by
  `stage K cut at its S s share: M of N measured (spread order), skipped alias 527`.
- The unit trials go into results.jsonl (`unit_trials`: stage, kind, ok, secs, result; `unit_line`, rwsweep's
  choice) and on a `unit trials:` line under the row. On 0x4556d0 nothing was refused: `pch+trim same bytes,
  24.6 s`, `pch same bytes, 21.7 s`, `trim same bytes, 42.0 s` against 43.8 s for the full unit; pch was the
  fastest that reproduced the bytes. The pch removes the 200+ headers (22 s); trim saves under 2 s there, so most
  of the rest is the 8 KB target's own traced compile (inferred, not measured apart), which every unit pays: no trim
  fix applies to this row.

Shell note: pass cl flags literally (`-- /TP /MT /GS /EHsc /Gy`). In zsh an unquoted `$F` holding several flags
is one argument, cl then compiles with other settings, and the traces silently describe a different compile.

## LTCG builds: `c2ltcg.py` and `ltcgstub.py`

A function compiled with `/GL` and linked `/LTCG` depends on its callees' memory summaries, register kill sets and
calling conventions (rules and evidence: docs/c2/ltcg.md). `c2ltcg.py` builds an LTCG probe and makes every tool
here work on it: the link writes a map and a listing disassembled from the output image in the `/FAsc` line
format, so `regmap`, `tsweep`, `rwsweep` and `helpersweep` run unchanged through it; `ltcgstub.py` reads the
callee facts from the original executable, writes stubs that reproduce them, and compares the target.

```sh
uv run tools/c2ltcg.py --c2 13.10 asm a.c --with b.c --out DIR                      # map + listing + NAME.s files
uv run tools/c2ltcg.py --c2 13.10 regmap t.cpp --with stubs.cpp --export SYM --func F --asm-vs orig.s --asm-func F -- /MD /Gy /TP
uv run tools/c2ltcg.py --c2 13.10 tsweep t.cpp --with stubs.cpp --export SYM --func F --metric regdiff --asm-vs orig.s --asm-func F -- ...
uv run tools/ltcgstub.py callees EXE VA                                              # keeps edx across a call? callee kill sets
uv run tools/ltcgstub.py stubs EXE --protos protos.txt --prelude decls.h --out stubs.cpp
uv run tools/ltcgstub.py --c2 13.10 cmp EXE VA t.cpp --with stubs.cpp --func F --export SYM --check-stubs protos.txt -- /MD /Gy /TP
```

Workflow for a decompiler agent: docs/c2/ltcg.md section 9. On Spore's Raster::Initialize (cl 13.10.3077) the
stubs bring regdiff from 25 to 2, the same as the real callee body.

## `realize.py`: from a model's abstract edit to a source rewrite

```sh
uv run tools/realize.py edit tu.cpp --func F ref:n:3 [extend:p0:1 ..] [--asm-vs orig.s] -- /TP /MT /GS /EHsc /Gy
uv run tools/realize.py --from-rasim auto tu.cpp --func F --asm-vs orig.s -- ...   # regmap, rasim want, rewrites
uv run tools/realize.py measure base.cpp variant.cpp --func F [--keys] -- ...      # what did my change do
uv run tools/realize.py pairs probes.cpp [--keys] -- ...                           # X__base against X__<variant>
```

The inverse of `rasim need` / `want` and `symkeys levers`: it maps the edit's block to source lines (the `src`
column of `regs --why`), applies every catalogued construct for that kind of edit there, compiles and traces
each variant and reports whether the edit happened, what else moved (as abstract edits measured from the two
traces) and the code cost. The catalogue (edit kind x construct, on the three builds), the pipeline's stages and
the validation runs are in docs/c2/realize.md. **[C]** (tests/run_tests.py, realize checks, on all four builds)
`keep:VAR[@LINE]` (realize.md 2.11) is the edit for a store the original keeps: it names the removing pass from IL
dumps first, then compiles opt.md 6's constructs.

## Function filter: log only while one function is compiled (`C2TRACE_FUNC`, `func`)

A big TU traced at many passes writes every function's events and IL dumps (Mount & Blade 0x47cfe0: 10 MB for
16 IL hooks, 270 KB filtered; a 60-pass `icount` trace of a large TU would be hundreds of MB). The DLL can log only
while a chosen function is being compiled:

- config directive `func <text>` (up to 4): an event (entry or exit) is written, and counted for `max`, only when
  the decorated name of the function being compiled (`[[[_CurFunc]+0]+4]`, the same name the `il` header prints)
  contains every `<text>`; `set curfunc <VA>` gives `_CurFunc` for another build (c2trace.py writes it from the
  build table's `globals._CurFunc`; 14.00: 10d123ac). Hooks still run and exit frames are still tracked, so only
  the log changes. The DLL writes `# func <n>` into the log when it filters.
- `run_trace(..., func=PAT)` writes the lines for a `--func` value (func_pat; split around anonymous-namespace
  hashes, which depend on the compile's path). With `func` left out, the filter is the environment variable
  `C2TRACE_FUNC` if it is set, else the tool's own `--func` (read from its command line when c2trace is imported).
  So every tool that takes `--func` logs only that function's compile: regs, scratch, slots, merges, il, regmap,
  loadcse, c2sched, schedwant, c2x87, x87round, icount, and the sweeps (tsweep, rwsweep, helpersweep, realize, effectmine),
  with the same results (the suite on all four builds, and filtered/unfiltered runs compared). Mount & Blade
  `agent_logic.cpp` (463 KB, 13.10, `regs --func ?move_dir@Agent@@...`, local wine): 193 MB of log and 76 s
  unfiltered, 4 KB and 11 s filtered, the same report. `C2TRACE_FUNC=`
  (set, empty) turns the filter off; `func=False` does the same for one call.
- From the function's start (`begin`, 2026-12-22): symbol keys are assigned before `_CurFunc` names the function, so
  this filter would drop those events. `symkeys.py` and opsites' bundle (sulever, addrwhy, effectmine's and realize's
  keys, c2force's `swap` derive) use a second one, `run_trace(..., func=False, byfunc=(PAT, k, j))` with hook k =
  SymInit's entry and j = RdrReadProc's: `begin k` (an entry of hook k starts a function on its thread), `named j SPEC`
  (the first entry of hook j after it: SPEC is the function's name, from the build table's `reader_name`), `bfunc TEXT`
  (up to 4, as `func`). The lines between the two are cut from the log's buffer again when the name does not match
  (they stay if another thread wrote in between; a function without a name is dropped by the readers). Until the next
  `begin` that thread's hooks return at once: nothing read, no exit hooked, but `seq` counts as in a full log, so the kept
  lines are a full log's lines. A name that cannot be read: logged. The log has `# byfunc <n>` at its head and
  `# other NAME` per function left out. State is per thread (17.00) and starts afresh for each file of a batch.
- `func=False` with everything logged is left where the whole unit is the subject: c2inline / c2inline17 (compile order,
  callee sizes and earlier rejects of other functions decide a site; few hooks, small logs), x360/opnamer. c2force17,
  c2feed and pgolayout_trace pass it with no event hooks, so there is nothing to filter.
- A compile server whose c2trace.dll predates the directive ignores it (no `# func` line) and logs everything;
  the Python side filters by name as before, so results are the same, only bigger. Builds: all four.

## Composed units (`--unit SPEC`, `--f3pack DIR`; `tools/unitcompose.py`)

A candidate function is usually checked inside a bigger translation unit than its own file: a header hoisted first,
the project's unit headers, a pragma, then the candidate with some of its lines removed. Tracing the candidate file
alone gives another compile. Every tool built on c2trace.py (`regs`, `scratch`, `slots`, `il`, `regmap`,
`merges`, `symkeys`, `tsweep`, `rwsweep`, `realize`, `icount`, `schedwant`, `effectmine`, `loadcse`, `sulever`,
`framefields`, ...) takes `--unit SPEC`: the options are taken out of the command line when c2trace is imported
(like `--c2`), SRC is the candidate, and the tool runs on the composed unit instead.

    uv run tools/c2trace.py slots cand.cpp --unit unit.json --orig orig.s
    uv run tools/icount.py cand.cpp --f3pack ../packs/clm_x --asm-vs orig.s          # an adapter, below
    uv run tools/unitcompose.py compose unit.json cand.cpp -o tu.cpp                 # just write the unit

The spec (JSON, paths relative to it; full format in `unitcompose.py --help`):

    {"parts": [{"text": "#include <windows.h>"},              literal lines
               {"hoisted": true},                              where hoisted candidate lines go
               {"include": "inc/h_types.h"},                   an #include "/absolute/path" line
               {"inline": "inc/h_more.h", "drop": ["RE"]},     the file's text, minus lines a regex finds
               {"text": "#pragma optimize(\"\", on)"},
               {"candidate": true, "hoist": ["RE"], "drop": ["RE"]}],
     "flags": ["/MT", "/O2", "/GS", "/EHsc", "/Gy"], "func": "FUN_00401000"}

- **Where it goes:** `--unit-out PATH`, else the `--keep` directory, else next to `--export`, else
  `work/units/<hash>/<stem>.unit.cpp`; with it `<stem>.unit.json`, the line map. A sweep's kept variant of the
  unit gives back its candidate part with `unitcompose.py extract UNIT VARIANT`.
- **Flags and function:** the spec's flags go after `--` before yours (a later flag of yours wins); `--func` is
  added from `func` when you give none, and C2TRACE_FUNC (the function filter above) is set to it unless it is
  already in the environment or you gave `--func`. `C2TRACE_FUNC=` (empty) keeps every event: some reports need
  events of helpers compiled before the function (see the function filter above).
- **Line numbers:** reports that print absolute source lines print the candidate's: `slots` (`L<n>`),
  `scratch --phase` (a case's first line), `icount` (`line <n>`, assertion lines). A line outside the candidate
  prints as `tu:N` (or `name.h:L` inside an inlined file). `regs --why` (`src`), `realize`, `rwsweep` and
  `symkeys` print offsets from the function's first line, which composition does not move. `unitcompose.py line
  UNIT N` maps one line; `unitcompose.cand_line` / `unit_line` / `label` do it in Python. The listing itself keeps
  the unit's numbering (it must equal the checker's compile), and a listing line from an inline function in an
  `#include`d header carries that header's number, which the tools cannot tell apart (inline such headers).
- **Remote compiles:** the composed unit is an ordinary source file; headers named by `include` parts are absolute
  `#include "..."` lines, which the compile server's client ships and rewrites like any project header, and
  `inline` parts need nothing.

### Adapter: f3decomp packs (`--f3pack DIR` = `--unit f3pack:DIR`)

Builds the spec from a pack directory's `pack.json` (`headers`, `flags`, `symbol`, `source`), as the checker
composes it: `#include <windows.h>`; the candidate's other `#include <...>` and `#pragma intrinsic|function`
lines (hoisted); `#include "DIR/<header>"` for each header in pack.json's order; the unit source's own text
when it has more than those header includes (inlined, without them); `#pragma optimize("", on)`; the candidate
without its `#include <windows.h>` and without any other preprocessor line. On F3 0x00608e00
(clm_7bf5256f4270481bbc0b) the unit equals the hand-built `mk.sh` one byte for byte for all 12 candidates there, and a
traced compile of c1.cpp gives the same listing as mk.sh's unit (pack flags, and with `-- /O2`) and the same
`slots` report, its lines mapped back by 3. Other
checkers are other adapters: a tools/NAME_adapter.py with PREFIX, OPTION and spec(DIR) (`unitcompose.py --help`).

## Compile cache (`tools/ccache.py`)

`c2trace.run_trace` (so `regs`, `il`, `scratch`, `regmap`, `tsweep`) and `chk.py` cache by content: the
source, every file it pulls in with `#include "..."` (recursively), the compiler arguments without output paths,
the trace config and the hashes of the traced c2.dll and c2trace.dll. A hit restores the log, listing and object
(2.7 s → 0.2 s per trace). `CCACHE=0` bypasses it, `CCACHE=refresh` recomputes; `uv run tools/ccache.py
stats|clear`. System headers are not hashed (the toolchain is fixed). The IL dump's tuple cap is now 2,000,000
per dump (`C2TRACE_ILMAX` to change it; it was 20,000).

### The front end's output (`tools/fecache.py`)

A trace that is not in the cache still reuses the front end: c1xx's intermediate files are kept per source, and the next
compile with other hooks (another tool, another c2force trial) runs c2 alone on them. Measured on 14 Mount & Blade units
(13.10.3052): 7 to 17 s for the whole compile, 0.7 to 1.3 s for c2 alone; listing, object (time stamp aside) and messages
the same each time. Seven tools in a row on one function: 65 s -> 22 s; c2force on it 74 s -> 11 s.

It rests on three undocumented switches of cl: `/Bk<name>` keeps the intermediate files under that name, `/B1` and `/Bx`
name the C and C++ front end to run (here a DLL that does nothing). Checked on 13.00.9466, 13.10, 14.00, 15.00, 17.00 x64
and x86, and both Xbox 360 compilers (tests/test_fecache.py); not tried on the VC6 ones. An entry is valid while every
file cl read (`/showIncludes`) is unchanged, `<..>` headers included. IL dumps show other addresses than after a whole
compile: c2 starts with an unused heap. Not used with precompiled headers, /Zi /ZI /Z7, /GL, or a compile server.
`C2_FECACHE=0` turns it off. c2force's `--cheap auto` therefore uses the full unit wherever this applies.

## Rust: the traced-compile runner (`tools/c2rs/crates/toolchain`)

Everything between a tool's request and c2trace.dll's log runs in the engine: the build tables, c2.dll's image and index,
hook texts, the c2force points a directive file needs, the trace config, both caches, compile clients, Wine, composed
units. c2trace.py, msvc.py, ccache.py, fecache.py, image.py and unitcompose.py are its Python face (tools/engine.py loads
it), so a compile needs the engine built. Python keeps the setup (`c2trace.py install`: the patch of c2.dll and the build
of c2trace.dll; tools/c2build.py). A Rust tool makes a `TraceRequest`, gives it to `Tracer::run` and gets a
`TraceOutput`.

- Cache keys are the ones the Python had: entries from before 2026-12-31 still hit, on 13 builds.
- tests/toolchain_saved.py holds the Python's answers from before: every tool's hooks, trace configs, relocation masks,
  cache keys, units, toolchain directories, on 13 builds (it skips those not set up).
- One difference: a trace never goes to the plain compile server of `msvc.py`, which makes no log.

## Rust: the trace reader (`c2scope_py.split`, `c2scope trace ..`)

`il`, `merges` and `loopheads` are Rust as a whole, but for the compile: `c2scope trace il|merges|loopheads LOG ..` reads a kept
log (options: `tools/c2rs/crates/trace/src/flowcmd.rs`). `il.rs` there is the model of c2's IL to build on: every line of a
dump is a `Line` (block, label, marker, instruction, case ..), an instruction has typed operands (`Leaf`: register, allocated
value, symbol, constant, memory ..) and notes, and prints back as the DLL wrote it. `--grep` and `--count` take Rust's regex
syntax. Differences from the Python they replaced (2026-12-31): `merges` finds a branch's target on 19.38 x64 too, where the dump
prints it as the operand (before: `nothing but a label before the jmp's target LNone`); two destinations at other displacements
of one base are different ones; `loopheads --search` does not respell the function itself as a helper of its own line.

## Rust: the trace reader and the register reports (`c2scope trace regs | scratch | regmap`)

The log's lines, and the register reports made from them, are read by tools/c2rs (crate `trace`); there is no Python
version beside it.

- `c2trace._split`, the tokenizer of an event line's values that the parsers still in Python call once per event, is
  `c2scope_py.split` from the extension module. Rust readers start from `events::lines` (events.rs): an event, a dump
  line or a note, and an event's values by position, where an error names the log's line.
- `c2trace.py regs`, `scratch` and `regmap` compile with the trace DLL and start `c2scope trace regs LOG`, `scratch LOG`
  or `regmap LOG` on the kept log (`c2scope trace` alone prints their options). regs_hooks.rs holds 14.00's hook lists,
  reads another build's from its table, and says what each hook is for; the Python side asks it for the lists.
- regs.rs and regs_fp.rs read Color's and FPColor's events, regs_missing.rs the variables without a row, regs_report.rs
  prints, regs_snapshot.rs writes what `rasim` reads. scratch.rs reads RegAssign's picks, scratch_origin.rs the
  registers that are no picks (Color, Riscify, untraced phases), scratch_report.rs prints and writes `rasim scratch`'s
  snapshot, scratch_phase.rs compares with the original per switch case. regmap.rs aligns and votes, regmap_report.rs
  prints. The disassembly of both sides comes from tsweep.py.
- The functions of c2regs.py, c2scratch.py and regmap.py that other tools import (`parse`, `export`, `parse_segments`,
  `origins`, `orig_regs`, `analyse`, ..) hand over the engine's records (`c2regs.rust(CALL, LOG, ..)`; api.rs lists the calls).
- `c2trace.py regs --log KEEP/c2trace.log [--func F] [--pieces] --export PATH [--export-only]` reads a kept log (an
  earlier `regs --keep DIR` with the same build and `--pieces`) instead of compiling: the report and the snapshots as
  before, without the x87 key (that needs a second compile). A log another tool kept (c2force's `regmap/`,
  `scratch/`: c2scratch's hooks first, regs' after them) is read through the c2trace.cfg beside it: each of its
  hooks that sits where a regs hook does, with the same specs, is renumbered to that hook, the other hooks' events
  are left out.
- `tests/regs_saved.py` holds the saved answers of the three reports, their snapshots and the functions above on nine
  builds; `tests/trace_saved.py` the tokens and snapshots of five more logs and the symkeys exports of nine builds.

## Things learned while building it (useful for the specs)

| Fact | Where | Status |
|---|---|---|
| `_CurFunc` (VA 10d123ac) == `_Function` (10d0d700) == the argument of `@Color@4` (in edx at entry, also `[esp+4]`) | trace | CONFIRMED |
| `[[_CurFunc]+0]` is the function's symbol; its name (decorated, e.g. `_sum`, `@FbvSetBit@8`) is at `+4` | trace; `@SSGetUnameW@4` 10bc14d0 reads a symbol's name at `+4` | CONFIRMED |
| `_RegName` (10cec7b8): `char*[]` indexed by c2 register number: 0 noreg, 1 eax, 2 ecx, 3 edx, 4 ebx, 5 esp, 6 ebp, 7 esi, 8 edi, 9 ax, 10 cx, 11 dx ... | read from the binary | CONFIRMED |
| `_RegSym` (10d09f70): array of 0x60-byte register symbols; entry n has register number n at `+0x1c`, and `+8` points to itself | trace dump | CONFIRMED |
| ChoosePhysReg stores its answer as `pseudo->+0x10 = &_RegSym[reg]` | 10b14b70 decompile, trace | CONFIRMED |
| `_RegOrders` (10ce5a08) `[0]` -> {eax, ecx, edx, esi, edi, ebx, ebp, 0}: the order ChoosePhysReg tries registers in for class 0 (int32) | read from the binary, seen in the trace | CONFIRMED |
| `_ChoosePhysReg_weights` (10d14f10, 0x174 bytes, memset at entry 10b14b85): per-register cost; lowest wins, ties go to the earliest in `_RegOrders` | 10b14df1 `cmp/jge`, trace | CONFIRMED |
| In `sum`, all weights were 0, so the order alone decided the picks | trace | CONFIRMED (this function only) |
| `@Color@4` runs once per function compiled; `@Spillcosts@12` (10b10420) runs 1-2 times per Color call in these tests (56 per 40 in bitvect.c) | trace | CONFIRMED (these inputs) |

### Byte comparers and the checker trap (`chk.py`, `sweep.py`, `ltcg.py`, `ltcgstub.py cmp`)

A comparison against an original image masks relocated bytes on both sides. Ours come from the `.obj`'s
relocations (or our DLL's `.reloc`); an original exe without a `.reloc` table only has a guess, `Image.reloc_mask`,
which masks 4-byte displacements and immediates that hold an image address. The guess never reached jump tables
(data, which capstone decodes as junk or stops at), so a switch compared as "different" in every table entry while
ours, all relocations, was masked: the trap M&B's checker fell into (every case jumping into a shared block looked
different). Fixed **[C, unit test in tests/run_tests.py]**:
- `Image.paired_mask(va, n, mine, rmask)` (used by `chk.py`, `sweep.py`, `ltcg.py` in place of `reloc_mask`): with
  a real `.reloc` it is `reloc_mask`; otherwise it also masks an original instruction's image-address dwords when
  ours has a relocated instruction of the same masked shape, and every aligned run of 2+ image-address dwords
  when ours has a run of relocated dwords (a jump table).
- `chk.align` (`tokens`) takes instruction lengths from the masked bytes, so a masked table splits into the same
  tokens on both sides. Constructed switch (3 cases, table, byte table; original without `.reloc`): aligned
  difference 13 bytes before, 0 after.
- `ltcgstub.py cmp` (two linked images, the same operand guess on both sides) also masks aligned runs of 2+
  image-address dwords: the table entries differ by the image base and were compared raw.
- Not affected: `regdiff`, `bdiff` (capstone text with relocated fields masked by symbol and address range, not
  raw bytes), `regmap`, `calleesum` (no byte comparison).

## Limits

- **x86-only, this exact c2.dll.** The patch asserts the pristine entry point, the .text size and the zero slack.
- **Displacement constraints**: a hook needs 5 bytes of displaceable instructions with no branch into them. Branches
  from *other* functions into a hooked prologue (cross-function tail merges) are not checked; they are rare in
  c2 but possible. If a hook makes a compile misbehave, compare the listing with an untraced compile.
- **Exit hooks change the return address** while the function runs. Any c2 code that inspects its own return
  address would see the stub (none is known). Code that unwinds by longjmp (c2's `fatal` / error recovery)
  leaves stale frames, which are dropped at the next entry. The exit of the function that longjmp'd is not logged.
- **One thread assumed** (c2 compiles serially in-process). The shadow stack and the log buffer are not
  thread-safe.
- **No reads of floating point or SSE state**, and no logging of memory *writes* (use a probe after the store).
  Specs print hex dwords, strings or one of the DLL's built-in dumps (`%` / `%+` IL, `&` x87 view); any other
  struct is yours to interpret (`src/c2/tuple.h` etc.).
- **LTCG (`/GL` + `link /LTCG`)**: link.exe loads c2.dll from the same `VC/Bin` and the cave fires there too;
  `tools/c2ltcg.py` runs the traced link (section "LTCG builds").
- **Cost**: each event costs a sprintf. 10k events add no measurable time. A hook on a very hot function
  (`@SbvNext@4` gets ~5k calls in bitvect.c) produces large logs, so use `--max`.

## Options evaluated

**(a) Binary patch + helper DLL: chosen, and it works** (above). It costs one 45-byte cave in c2.dll. The detours
are written at runtime by our own DLL, so adding a hook needs no repatching or rebuild.

**(b) winedbg `--gdb` + lldb: works, but slow and awkward; kept as a fallback for mid-instruction-level
experiments.** wine-11.16 runs cl.exe as a WoW64 process; lldb is Apple's `/usr/bin/lldb`; there is no gdb.
Results (CONFIRMED):
- `winedbg --gdb --no-start --port P <...>/cl.exe ...` plus `lldb` with `gdb-remote 127.0.0.1:P` connects and shows
  i386 registers. The proxy accepts **one** connection only: probing the port with `nc -z` uses it up.
- lldb does not see DLL loads as modules. A breakpoint set before c2.dll maps is never inserted. Each DLL load is
  reported as a SIGTRAP stop, and c2.dll is mapped after about 8 stops.
- `lldb --batch` stops running commands at the first signal stop, so it has to be scripted in Python
  (`SBProcess.Continue` loop).
- `Z0` (software breakpoint) gets an empty reply (unsupported). `Z1` (hardware) replies OK but **never fires**:
  Rosetta does not emulate the debug registers (INFERRED; it was observed not firing).
- What does work: write `0xCC` yourself with `SBProcess.WriteMemory` once c2 is mapped. On the stop at bp+1,
  restore the byte, set pc back, `StepInstruction`, and re-arm. That caught all 3 `@Color@4` calls for t2.c, with
  the same ecx/edx as the tracer, and 105 `@SbvNext@4` calls in about 0.6 s, i.e. a few ms per hit.
- Prototype script: `work/scratch/glass_tracer_dbg/glass_tracer_lldb2.py` (usage: start
  `winedbg --gdb --no-start --port P cl.exe ...` in the background, then
  `lldb --batch -o "command script import .../glass_tracer_lldb2.py" -o "command script add -f glass_tracer_lldb2.run tr" -o "tr P <va> <first-byte-hex>"`).

  Its advantages: no displacement constraints (any instruction), and you can stop and look around interactively.
  Its drawbacks: about 1000x slower per event than (a), single-stepping through wine's proxy, fragile setup.

**(c) Other ideas, not needed**: an import-table entry for c2trace.dll instead of the cave (larger PE change); a
proxy c2.dll that forwards cl's few entry points to a renamed original (it works in principle, but it is more
work than the cave and gives no extra visibility); wine's `WINEDEBUG=+relay` only shows calls
between DLLs (cl<->c2 entry points), not c2's internal decisions.
