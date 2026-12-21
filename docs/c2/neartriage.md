# Near-miss triage from two listings (`tools/neartriage.py`)

The first step for any near miss, before a traced compile: read the original's listing and the draft's, say which
kind of difference keeps them apart, and print the c2scope command to run next. It compiles nothing and takes a few
milliseconds per function (21,492 synthetic rows in 84 s), so it sorts thousands of near misses at
once. It does by rule what the AGENTS.md table "Which tool for which symptom" asks a reader to do by eye.

Design after LSC4's PowerPC tools `nearcause.py` and `ppc_diagnostics` (Large Steal Car 4, GTA IV) and alliebyte's
PR #2132 there: a reversed compare with its branch mirrored is operand order, an inverted branch is order. The code
is c2scope's own (MIT); nothing was copied from that GPLv3 repository.

```sh
uv run tools/neartriage.py orig.s my.s                         # one function, both in orig.s form
uv run tools/neartriage.py orig.s build/f.asm --func F          # the draft as a /FAsc listing (code bytes)
uv run tools/neartriage.py --image GAME.exe --va 0x4c25e0 --size 412 build/f.asm
uv run tools/neartriage.py orig.s my.s --src f.cpp --func F -- /O2 /MD /Gy   # fill the next-step command in
uv run tools/neartriage.py batch DIR | MANIFEST.jsonl [--rows] [-v] [--json OUT]
uv run tools/neartriage.py perturb orig.s KIND [--seed S] [-o OUT.s]       # a synthetic near miss of a known class
uv run tools/neartriage.py --c2 13.10 ...                       # any build; x64: --c2 17.00
```

One row per function:

```
0062bdb0.asm   registers/callee-saved   bdiff 12   n 92/92
    registers: callee-saved: ebp->ebx x5, ebx->ebp x3
    next: uv run tools/c2trace.py regmap SRC --func F --asm-vs orig.s --all -- FLAGS   (then rasim want; ...)
```

`-v` (always on for one function) prints a detail line per class found; `also:` lists the other classes with their
counts. Without `--src`, `--func` and the flags after `--` the command names them `SRC`, `F`, `FLAGS`; on a build
other than 14.00 it carries `--c2 BUILD`.

## 1. Input

- The original: an orig.s (`VA mnemonic operands`, capstone style, or `+0xOFF mnemonic operands`), or
  `--image EXE --va VA --size N` (read with pefile, disassembled with capstone, jump tables cut off the code as
  `c2judge.orig_listing` does).
- The draft: the same orig.s form (`my.s`), or our /FAsc listing. A listing needs its code bytes (`/FAsc`, not
  `/FAs`): they are decoded with capstone, so both sides are compared in one spelling. `--func` picks the PROC; by
  default the one whose name holds the original's address (`FUN_005c50b0`), else the largest.
- The readers and instruction keys are tsweep's (`orig_instrs`, `listing_instrs`, `_bside`): what bdiff, rdiff,
  regmap and c2force score with. Relocated addresses are `A`, call targets `T`, jump targets `L` (compared by the
  instruction they land on), alignment pads one `npad`. The row's `bdiff` is tsweep's.

## 2. The classes

One class per row: the first of this list that the row has, in the order AGENTS.md "Workflow for one function"
works on a function (instructions first, then registers, scratch, operand and issue order).

| class | what the two listings show | next |
|---|---|---|
| `match` | nothing bdiff counts | |
| `structure` | over 40% of the instructions on one side only (or under half paired): another statement or function, not a near miss | `lift.py SRC --func F --asm-vs orig.s` (what the original computes), `judge.py --listing` (equivalent?) |
| `calls` | the call census differs: a call more or fewer, or one through another dispatch form (direct, `[reg+N]`, register, global) | `callform.py orig.s my.s --targets` |
| `tail-merge` | a run of 2+ instructions ending in `ret` / `jmp` on one side only that also stands elsewhere on that side: a tail copied where the other side jumps to it | `c2trace.py merges SRC --func F --pairs`, then `c2force --derive flow` |
| `saved-set` | only `push` / `pop` of callee-saved registers on one side: one saved register more or fewer | `icount.py`; `c2trace.py regs` (which value took it) |
| `x87-fxch` | only `fxch` on one side: the x87 operands come in the other order | `symkeys.py sites` (and icount's `flags:` line for a missing `/fp:fast`) |
| `count` | other instructions on one side only, or one instruction in another form (`instruction choice`); the detail names the mnemonics on each side | `icount.py SRC --func F --asm-vs orig.s` |
| `values` | an immediate, a member displacement (not a frame slot), an operand width (`and ecx, 7` / `and al, 7`) or a signed / unsigned branch (`jl` / `jb`): a constant, a member offset or a type | `lift.py` (what the original does at that line); the declaration |
| `frame-size` | `sub esp, N` differs (every slot above the frame moves with it) | `slotwant.py SRC --func F --asm-vs orig.s` |
| `block-order` | an inverted branch (`je` / `jne` at one place), blocks in another order, a jump to another block, a mirrored branch with no compare reversed before it | `c2trace.py merges`, layout.md; `rwsweep --families cflow` for an inverted branch |
| `motion` | an instruction moved into another basic block (hoisted above a branch, sunk below one) | `c2trace.py il SRC --func F --diff @Globregs@4,@Color@4` (which pass moved it) |
| `issue-order` | the same instructions inside one block in another order | `schedwant.py SRC --func F --asm-vs orig.s` |
| `operand-order` | a compare reversed with its jcc mirrored (`cmp edi, esi; jg` for `cmp esi, edi; jl`: sub `compare`), a commutative pair the other way round or the two loads of a commutative op exchanged (`mov eax, X; add eax, Y` / `fld X; fmul Y` for Y, X: `commutative`), `fsub` / `fsubr` (`x87`), the base and index of an address (`sib`) | `rwsweep --families cmp` (compare), `symkeys.py sites` then `levers` (commutative, x87), `addrwhy.py` (sib) |
| `slots` | frame displacements only (esp / ebp slots; x64 also the homes of saved registers) | `c2trace.py slots SRC --func F --orig orig.s`; x64 `c2force.py --image` (slot lines) |
| `registers` | the same instructions, other registers; sub by which registers trade places: `callee-saved` (ebx esi edi ebp; x64 also r12-r15), `scratch` (eax ecx edx; x64 also r8-r11), `x87` (st(i) only), `xmm`, `mixed` | callee-saved / mixed: `c2trace.py regmap` then `rasim want`, `regs --why A,B`; scratch: `c2trace.py scratch --why`; x87: `rasim check --predict`; 17.00 x86 and x64: `c2ncol.py --why` |
| `pad` | only an alignment pad (`npad`, `lea r, [r]`, `mov edi, edi`) on one side | `c2trace.py loopheads SRC --func F --orig orig.s` |

## 3. How a row is read

1. Both sides become instruction keys (bdiff's), then two shapes each: *mid* (registers masked by width, frame
   displacements masked, the jcc condition, `fsubr` / `fsub` and the operand order of a compare or commutative op
   folded) and *coarse* (immediates and member displacements masked too).
2. difflib aligns the mid shapes; each unequal run is aligned again on the coarse shapes, and an equal-length run is
   paired position by position when the coarse shapes agree up to register width and operand size. What stays
   unpaired is missing (original only) or extra (draft only). A trailing run of a /FAsc listing past its last pair
   (EH funclets) is dropped, as bdiff does.
3. An unpaired instruction whose mid shape is unpaired on the other side too was moved: inside its block (the paired
   neighbours are in the original's same basic block: `issue-order`), across a block boundary (`motion`), or a jump /
   `ret` (`block-order`). Blocks are the original's: leaders at jump targets and after jumps and returns.
4. The rest decide `tail-merge`, `calls` (the census over what is not a copied tail), `saved-set`, `x87-fxch`, `pad`
   and `count`, in that order.
5. Every pair is compared operand by operand: registers (a substitution `orig -> draft`), frame displacements
   (`slots`), `sub esp` (`frame-size`), other values (`values`), a mnemonic in another form (`count`, `instruction
   choice`), jcc inverted or mirrored, a jump to another block.

Rules that keep renames apart from reversals (each found on a real row; the synthetic set checks all of them):

- Two register operands the other way round (`cmp esi, edi` / `cmp edi, esi`, `add ecx, eax` / `add eax, ecx`) are a
  rename when the same two registers are renamed into each other in the dozen pairs before it (where the values were
  made), and an operand order otherwise, or always when the compare's jcc is mirrored. Spore 00c04960, 005c50b0 and 35
  more c2force rows read `cmp`/`test` reversals as operand order before this rule; Spore 00ec92b0 (`swap` directive,
  `add ecx, eax` / `add eax, ecx`) is operand order under it.
- Base and index exchanged (`[esi + edi]` / `[edi + esi]`) follow the same rule (a callee-saved swap renames both).
- Two loads of a commutative op exchanged are operand order unless their registers are renamed the same way
  elsewhere (Spore 00c04960: `movss xmm0, [ebx]; comiss xmm0, [edi]` with ebx and edi traded is a rename). A store
  (`mov [eax], esi`) is never such a load.
- Two paired instructions of one block whose exact keys are each other's (`mov [esp+4], ebx; mov [esp+8], edi`
  issued the other way round pairs up position by position) are `issue-order`, unless they are a rename seen
  elsewhere too.
- Two paired instructions of one block whose values cross (`+0x14` here and `+0x10` there, then the reverse) are
  operand order when one is a commutative op or an x87 load (M&B 004952f0: `fld a; fmul b` / `fld b; fmul a` in
  two products), issue order otherwise; after an inverted branch they are its exchanged arms (`block-order`).

## 4. Validation (2026-12-20)

| set | rows | result |
|---|---|---|
| Spore (15.00) c2force MATCH rows, `work/c1w/regder`: the stock compile's listing against the original; truth = the classes of the directive kinds that made it match (`reg` / `prio` / `scratch` -> registers, `swap` -> operand-order, `order` -> issue-order) | 110 | 110 (100%): 95 registers, 6 operand-order (4 `commutative`, 2 `sib`), 5 operand-order or registers, 4 issue-order or registers |
| FO4 (17.00 x64) c2force FORCED MATCH rows, `work/c2force64/f4slots`, original read with `--image Fallout4.exe` | 43 | 43 (100%): all `slots` (22 also registers, one class first) |
| Synthetic: 2,507 matched originals (Spore, M&B, Fallout 3, lifter corpora), each perturbed once per kind (`perturb`), class known by construction | 21,492 | 21,405 (99.6%); per class below |
| M&B (13.10) `work/bench/mb` drafts against M&B's own comparator class (`base_cmp.txt`: another heuristic, not truth) | 71 | agreement on every near row read by hand (below) |

Sub-class against the directive kinds (Spore, the 103 rows called registers): `callee-saved` 29 rows, all with a
`reg` / `prio` line (Color); `scratch` 54 rows, 38 with a `scratch` line and 16 Color webs that sit in eax / ecx /
edx (`reg` / `prio` only: regmap says which; `scratch --why` reads RegAssign's picks only); `mixed` 13; `xmm` 6. The
4 rows with an `order` directive show no order difference in the stock listing: their `order` lines moved RegAssign's
scratch picks (the listing reads registers, which is what the stock code differs by).

Synthetic, per class (rows, right; misses):

| perturbation | class | rows | right | misses |
|---|---|---|---|---|
| none (addresses re-emitted) | match | 2,507 | 2,507 | |
| esi / edi (ebx, ebp) exchanged | registers/callee-saved | 1,424 | 1,422 | 2 operand-order |
| eax / ecx / edx exchanged between two calls | registers/scratch | 2,366 | 2,316 | 48 issue-order (two identical loads, `mov ecx, [ebp+12]; push ecx` twice: a rename and an exchange are the same text), 2 operand-order |
| st(1) / st(2) | registers/x87 | 130 | 130 | |
| loads of a commutative op, `test` operands, cmp + mirrored jcc, SIB, fsub/fsubr | operand-order | 1,201 | 1,193 | 8 count |
| two adjacent instructions of a block exchanged | issue-order | 2,497 | 2,497 | |
| a mov / lea hoisted above the compare before it | motion | 1,422 | 1,422 | |
| two frame displacements exchanged | slots | 389 | 367 | 14 issue-order, 8 operand-order (two adjacent stores, or `fld [esp+4]; fmul [esp+8]`: the same ambiguity) |
| `sub esp, N+8` and every slot above | frame-size | 533 | 533 | |
| an if / else inverted, arms exchanged | block-order | 532 | 532 | |
| one instruction deleted | count | 2,504 | 2,504 | |
| one call deleted | calls | 2,168 | 2,168 | |
| a member displacement +4 | values | 2,069 | 2,069 | |
| a `jmp` to a `pop; ret` tail replaced by a copy | tail-merge | 32 | 32 | |
| `push` / `pop` of an unused callee-saved register | saved-set | 823 | 820 | 3 count |
| `fxch st(1)` inserted | x87-fxch | 458 | 456 | 2 count |
| `lea ecx, [ecx]` before a loop head | pad | 437 | 437 | |

M&B rows read by hand where the two tools disagree (`work/neartriage` in the main checkout keeps the inputs):
00412150 (M&B `registers`; here `fld a; fmul b` against `fld b; fmul a`: operand order), 0047c810 (`scratch-registers`;
here `[edx+eax+48]` / `[eax+edx+48]`: sib), 00432860 (`stack-slots/imm`; here two fld/fmul pairs issued after a store:
issue order), 004952f0 (`stack-slots/imm`; the x87 products above: operand order). Rows M&B calls `frame` are `count`,
`calls` or `tail-merge` here when instructions differ as well (a frame-size difference is listed after them; 23 of
24 rows with M&B's frame difference show `frame-size` or `structure`; the 24th, 0052ba1d, is `count` with no
`frame-size` component, not read further).

Not validated: lbench residual rows (their `cls` is diffclass's own guess, and the listings are not kept), 13.00 and
17.00 x86 originals (the code paths are the x86 ones; 17.00 x86 registers point at `c2ncol`).

## 5. Limits

- A listing cannot tell a rename from an exchange when the instructions are identical up to the registers (two
  `mov ecx, [ebp+12]; push ecx` sequences) or two frame slots from two stores issued the other way round. The row
  takes the order reading; the `also:` counts keep both.
- `scratch` means "eax / ecx / edx trade places", not "RegAssign decided it": 16 of 54 Spore rows were Color webs.
  Start with `regmap` when `scratch --why` shows no pick for the register.
- `values` covers constants, member offsets, operand widths and signed / unsigned branches: all source declarations,
  but which one is the detail line's to say.
- `calls` compares dispatch forms and counts, not callees (an orig.s from an image has addresses, our listing
  names); `callform.py --targets` pairs them.
- Precedence hides lower classes: a row with one extra instruction and a register swap is `count`. Fix it and
  triage again.

## 6. Files

- `tools/neartriage.py`: the tool (`triage(orig, draft)` for scripts; `perturb()` for synthetic rows).
- `tests/run_tests.py` `neartriage_tests`: a synthetic 37-instruction function against hand-made drafts, one per
  class, every perturbation kind, a /FAsc listing and a batch manifest (no game bytes).
- Batch manifests: JSONL rows `{"name", "orig" | "image" + "va" + "size", "draft", "func"?, "src"?, "flags"?,
  "truth"?}`; `truth` is a class, `class/sub`, or a list of acceptable ones. A directory holds `NAME.orig.s` +
  `NAME.draft.{s,asm,cod}` or `NAME/orig.s` + `NAME/draft.{s,asm,cod}`.
