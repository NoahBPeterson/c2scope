# Near-miss triage from two listings (`tools/neartriage.py`)

The first step for any near miss, before a traced compile: read the original's listing and the draft's, say which
kind of difference keeps them apart, and print the c2scope command to run next. It compiles nothing and takes a few
milliseconds per function (21,492 synthetic rows in 84 s), so it sorts thousands of near misses at
once. It does by rule what the AGENTS.md table "Which tool for which symptom" asks a reader to do by eye.

Design after LSC4's PowerPC tools `nearcause.py` and `ppc_diagnostics` (Large Steal Car 4, GTA IV) and alliebyte's
PR #2132 there: a reversed compare with its branch mirrored is operand order, an inverted branch is order. The code
is c2scope's own (MIT); nothing was copied from that GPLv3 repository.

The Mount & Blade decompilation (cl 13.10.3052) tried it on ten of its near misses and reported three faults, fixed
on 2026-12-21: jump targets compared by the instruction they land on, a biased loop pointer read as a wrong constant,
and no way to give it an object file. Section 4 has the ten rows before and after.

The MSVC-2012-Decomp project (cl 17.00 x86, c2.dll) reported on 2026-12-21, from its work on LgoEvaluateZero, that the cold
part of a profile-split function was not read, that the `structure` text gave the wrong reason, and that one row says
little about a big switch; its own one-off cut that function into cases. Sections 1.1 and 1.2 are the result.

```sh
uv run tools/neartriage.py orig.s my.s                         # one function, both in orig.s form
uv run tools/neartriage.py orig.s build/f.asm --func F          # the draft as a /FAsc listing (code bytes)
uv run tools/neartriage.py orig.s build/f.obj --func F          # the draft as a COFF object, no listing needed
uv run tools/neartriage.py --image GAME.exe --va 0x4c25e0 --size 412 build/f.asm
uv run tools/neartriage.py orig.s my.s --src f.cpp --func F -- /O2 /MD /Gy   # fill the next-step command in
uv run tools/neartriage.py orig.s build/f.obj --func F --by-case --image GAME.exe        # one row per switch case (1.2)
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
  `--image EXE --va VA --size N` (read with pefile, disassembled with capstone, jump tables taken out as
  `c2judge.orig_listing` does; `--cold VA:SIZE[,VA:SIZE]` names the function's parts elsewhere in the image).
- The draft: the same orig.s form (`my.s`), our /FAsc listing, or a COFF object. A listing needs its code bytes (`/FAsc`, not
  `/FAs`): they are decoded with capstone, so both sides are compared in one spelling. `--func` picks the PROC; by
  default the one whose name holds the original's address (`FUN_005c50b0`), else the largest (`FUN_<address>` before other names that hold it).
- An object (`.obj`, x86, or x64 with `--c2 17.00`; recognised by its header, not its name) is read with `tools/coff.py`:
  `--func` picks the symbol as it picks a PROC (decorated name, part of one, `Class::method`), the same defaults
  otherwise. The function ends at the next function symbol; its jump tables are left out; fields under a
  relocation are masked like a listing's symbols, a tail jump goes outside the function. /GL and /bigobj objects are
  refused with a message.
- The original may be a listing or an object too (say, another build's): `--func` then names the function on both sides.
- The readers and instruction keys are tsweep's (`orig_instrs`, `listing_instrs`, `_bside`): what bdiff, rdiff,
  regmap and c2force score with. Relocated addresses are `A` (tsweep takes numbers up to
  0x4000000 for addresses; a higher one, up to 0xfffffff, is masked here when only the other side has a relocation for
  it: M&B's globals reach 0x8f00000. `bdiff` still counts those), call targets `T`, jump targets `L` (compared by
  place, section 3), alignment pads one `npad`. The row's `bdiff` is tsweep's.

### 1.1 Jump tables and split functions

A profile (or c2force's `counts` / `layout` lines) splits a function: the hot part, its jump tables, and a cold part
elsewhere. All of it is compared **[C]**:

- An orig.s. A jump table read as code gives garbage rows. `tools/jumptables.py` finds each table from the instructions
  that read it (the indirect jump, the byte index table's `movzx`, the bounds check for the length; x64: the image-relative
  forms) and leaves out its bytes, no more. Code behind a table stays when it belongs to the function: a jump leads there, or,
  where the table's entries are not known, two jumps lead back. Anything else is taken for the next function of a listing
  that is too long (M&B 0x4b9110) and left out; the row then has a `note:` with the number of rows, and bdiff's users a
  warning. A switch without a bounds check (`__assume(0)`) leaves the table's end unknown: its rows are left out up to the
  first place the code jumps to, and the note says so. `#table ADDR T1 T2 ..` and `#btable ADDR B1 B2 ..` lines state the
  tables; the listing must then not have their bytes.
- A /FAsc listing. The cold part follows the tables inside the PROC, with offsets from 0 again. Its rows get addresses behind
  the hot part, and jumps between the parts their targets. EH funclets restart the same way but no jump reaches them.
- An object. The cold part is a section `.text$zy`, a COMDAT associated with the function's own; no symbol names it
  (`coff.Object.cold`). Without /Gy the functions share one: the jumps into it say where each function's part starts. When that
  is not clear, or nothing leads to an associated section, a `note:` says what is not read.

### 1.2 By case (`--by-case`)

A switch with 40 cases seldom has them in the original's order, and one alignment then pairs little. `--by-case` reads both
sides as control flow and compares one row per case:

- The switches come from the indirect jumps (1.1), the cases from the tables' contents: an object and a listing have them,
  an orig.s needs `#table` / `#btable` lines or `--image EXE` next to it (the tables are read at the addresses the code
  names). Several switches are paired by the case values they share.
- A row is a set of values that go to one place on each side (`case 4,6`), `default`, or `outside`: everything else. Its
  blocks come in walk order: jumps followed, pads dropped, each jcc in one polarity (`jne` as `je` with its arms
  exchanged). What most cases reach (more than two thirds of a switch's targets) is the code behind the switch and is in
  `outside`. A case that goes on into another case ends there when both sides do so; otherwise both are walked through.
- The table is one line per row, then `batch`'s summary and the next command per class; `-v` prints the details, `--json` both.
- Notes name what is not compared: a switch of one side only, a table that is not known, cases that only leave the switch,
  instructions no path reaches.

Limits: a jump the walk writes where it meets code it had written is `block-order`, never `count`. A row that matches but
leaves to another place than the original's is `block-order`; the place is compared by the next six mnemonics only. `bdiff`
of a row is that of the rewritten blocks, so the rows do not add up to the function's.

## 2. The classes

One class per row: the first of this list that the row has, in the order AGENTS.md "Workflow for one function"
works on a function (instructions first, then registers, scratch, operand and issue order).

| class | what the two listings show | next |
|---|---|---|
| `match` | nothing bdiff counts | |
| `structure` | over 40% of the instructions on one side only, or under half paired in order: another statement or function, not a near miss. The detail line says which test it was, with its numbers; in the second case most instructions may stand elsewhere on the other side (blocks in another order: try `--by-case`) | `lift.py SRC --func F --asm-vs orig.s` (what the original computes), `judge.py --listing` (equivalent?) |
| `calls` | the call census differs: a call more or fewer, or one through another dispatch form (direct, `[reg+N]`, register, global) | `callform.py orig.s my.s --targets` |
| `tail-merge` | a run of 2+ instructions ending in `ret` / `jmp` on one side only that also stands elsewhere on that side: a tail copied where the other side jumps to it | `c2trace.py merges SRC --func F --pairs`, then `c2force --derive flow` |
| `saved-set` | only `push` / `pop` of callee-saved registers on one side: one saved register more or fewer | `icount.py`; `c2trace.py regs` (which value took it) |
| `x87-fxch` | only `fxch` on one side: the x87 operands come in the other order | `symkeys.py sites` (and icount's `flags:` line for a missing `/fp:fast`) |
| `count` | other instructions on one side only, or one instruction in another form (`instruction choice`); the detail names the mnemonics on each side | `icount.py SRC --func F --asm-vs orig.s` |
| `values` | an immediate, a member displacement (not a frame slot), an operand width (`and ecx, 7` / `and al, 7`) or a signed / unsigned branch (`jl` / `jb`): a constant, a member offset or a type | `lift.py` (what the original does at that line); the declaration |
| `values/biased-pointer` | the only value differences are displacements off one pointer (its register may be renamed), all off by the same N, and the pointer starts N bytes the other way: `lea ebp, [esp+0xe8]` with `[ebp+4]`, `[ebp+8]`, `[ebp]` against `lea ebx, [esp+0xf0]` with `[ebx-4]`, `[ebx]`, `[ebx-8]`. Every access reaches the same address: no constant or type is wrong | a loop pointer: `c2trace.py il SRC --func F --at @LoptStrengthReduce@12,@LoptFindInductionVariables@4,@LoptEliminateInductionVariables@8` (the loop's pointers, one per field, then merged into one), then the order the body reads the fields in: `rwsweep.py --families swap,reread,subst,alias,unalias` (loopopt.md 4). Outside a loop: the same rwsweep |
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
   `ret` (`block-order`; a jcc to the same place that only crossed one or two plain instructions stayed, they moved:
   `motion`). Blocks are the original's: leaders at jump targets and after jumps and returns.
4. The rest decide `tail-merge`, `calls` (the census over what is not a copied tail), `saved-set`, `x87-fxch`, `pad`
   and `count`, in that order.
5. A jump goes to another place when its two targets do not have the same number of aligned pairs in front of them. So
   a target block whose first instructions were issued in another order, or that got an instruction moved in from
   another block, is the same place.
6. Biased pointers are found before all this, on an alignment without displacements: a register is followed from each
   definition to the next on both sides, and the displacements off it in one such stretch must all differ by the same
   N, with equal steps (`add r, 32`) and a start N bytes further along. A start that cannot be compared (a masked
   global's address; a local, whose own slot may differ) is accepted only for a loop pointer with two or more
   different displacements. A reload from the pointer's home or a copy goes with it, and so does the end pointer it
   is compared with. Equal starts mean a member offset: `values`.
7. Every pair is compared operand by operand: registers (a substitution `orig -> draft`), frame displacements
   (`slots`), `sub esp` (`frame-size`), other values (`values`), a mnemonic in another form (`count`, `instruction
   choice`), jcc inverted or mirrored, a jump to another block.

When what is left over on the two sides is the same instructions up to their displacements (`[r]`, `[r+4]` against
`[r+4]`, `[r+8]`: the two `[r+4]` pair up and the ends stay), the alignment without displacements is used: these are
`values`, not a `count` of one `mov` on each side.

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

### 3.1 Value types (`value types (original/draft): ...`)

Printed under any class but `match`: facts about widths and signedness in which the two sides differ, counted over each
whole function, so nothing has to pair. A fact counts only when it goes up where its opposite goes down (8-bit against
32-bit compares, `movsx` against `movzx`, `sar` against `shr`, `idiv` against `div`, signed against unsigned integer
branches); both up is more code, not another type. `dword local read as a byte` (an int stored in the frame and compared or
loaded as a byte: a cast to `char` / `bool` of an int result) counts when only one side has it. A `test` with a mask is left
out: its encoding is as short as the mask allows. Float compares' `jb` / `ja` are left out as well.

Fix these first: a cast can change the registers of the whole function. M&B 0x4b3910 read `tail-merge`, and its line says
`dword local read as a byte 1/0 (original: 4b3a52 cmp byte ptr [esp+28], al)`: the source is `(char)f(a) != (char)f(b)`
with an int-returning inline `f` (their aligned distance 65 -> 44 with the casts).

Measured: no line on the 153 stock drafts whose types are right (110 Spore and 43 Fallout 4 rows that match when forced), nor
on 118 other Fallout 4 near misses (their types are not proven); a line for each of 12 deliberate changes (a cast to char, an unsigned, `signed char` or `unsigned
short` member; 13.10, 14.00, 17.00 x64). Asked for by the Mount & Blade decompilation.

### 3.2 Return type (`note: return type: ...`, x86, with `--image`)

A draft that returns a value where the original returns nothing (or the reverse) keeps eax busy up to every `ret`: other
registers, another block order, other slots, and no class names the cause. With `--image` the original's callers do
(tools/rettype.py, also a command of its own):

- the draft returns a value, some direct call drops eax and none reads it: **try void**. No note when the original writes
  eax before a `ret` and nothing reads it (`xor al, al`; `mov eax, esi`): the optimizer would have dropped that write in a
  void function. The `add eax, ebx` left over from an address folded into the accesses beside it does not count.
- the draft is void and a caller reads eax, or eax is written only to be returned: **does it return a value?**

Constructors, floats and classes returned by value are not judged. Calls through pointers are not seen, and the draft's
name must be decorated (an object or a /FAsc listing). M&B 0x51d7c0 (`NavData::walk`): 15 instructions off as `int*`,
byte-exact as `void`. Asked for by the Mount & Blade decompilation, whose voidscan.py it follows.

Measured on byte-exact functions, where every note is a false one: `try void` on 35 of 743 (M&B) and 39 of 1,106 (Spore)
functions that return a value and have a direct caller; the void note on 9 of 1,452 and 30 of 4,061. Mostly functions
whose result their few callers ignore. So it is one compile to try, not a verdict.

## 4. Validation (2026-12-20, again 2026-12-21)

2026-12-21, after the changes from Mount & Blade's report (`before` is the tool of 2026-12-20 on the same rows):

| set | rows | before | after |
|---|---|---|---|
| Spore (15.00) c2force MATCH rows, stock /FAsc listing; the stock object instead | 110 | 110; - | 110; 110 |
| FO4 (17.00 x64) c2force FORCED MATCH rows, listing; object | 43 | 43; - | 43; 43 |
| synthetic, the kinds of the table below, from 2,922 originals (Spore, M&B, Fallout 3; not the same originals as on 2026-12-20, whose list was not kept) | 25,433 | 25,342 (99.6%) | 25,342 (99.6%), no row changed sides |
| new kind `headorder`: the first two instructions of a jump's target block exchanged (issue-order) | 1,833 | 153 (1,680 block-order) | 1,833 |
| new kind `sink`: a mov / lea in front of a jcc moved to the head of its target (motion) | 178 | 1 (177 block-order) | 177 |
| new kind `bias`: `lea r, [b+X]` 8 further along, every displacement off r 8 less (values/biased-pointer) | 188 | 0 (146 values, 42 count) | 186 (2 values) |
| new kind `layout`: two or more displacements off one pointer 4 more, its start unchanged (values, no sub) | 1,219 | 640 (562 count) | 1,219 |

The object reader gives the /FAsc reader's instructions and jump targets on all 4,127 functions compared (13.10.3052
824, 13 with jump tables; 15.00 2,404; 17.00 x64 899), up to the EH funclets a listing keeps in the PROC (67) and
tail jumps, which the listing reader took for a jump to the next instruction (neartriage since reads them as leaving the
function).

Mount & Blade's ten rows (13.10.3052):

| row | before | after |
|---|---|---|
| 0049b4f0 | block-order | **motion** (`mov ecx, edi` sunk across the jne) |
| 004b5c30 | values | **values/biased-pointer** (starts 8 bytes further along, step 32) |
| 0052ba10 | count (`mov ecx, 0x8ee3c48`, an address above tsweep's range) | **issue-order** |
| 00443140 | calls, also 7 block-order | calls, no block-order |
| 0041b960, 0046b940 | issue-order | the same; the next step now names the scratch pick (section 5) |
| 004d92c0 | frame-size | the same |
| 0051c5a0, 0051db70 | count | the same (0051c5a0: section 5) |
| 0051ee80 | registers/scratch | the same |

The first run, 2026-12-20:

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

### 4.1 Odd C++ through cl 17.00 (2026-12-21, tests/oddsyntax/)

The sets above change listings by hand or come from finished work. `tests/oddsyntax/run.py` asks the compiler instead:
random functions of odd constructs (Duff's device, comma chains, `3[p]`, `-~x`, `goto` loops, bitfields, fall-through,
virtual calls), about 23 one-edit permutations of each, all compiled by cl 17.00 for x64 and x86 at /O2 and /O1, every
verdict compared with an oracle written from section 2 that shares no code with the tool. Seeds 1 to 4 (45,656 pairs)
were used to fix the tool, 5 and 6 were not looked at before:

| seed 5, 11,288 pairs | before | after |
|---|---|---|
| verdicts the oracle contradicts | 350 | 4 (moved instructions, which it cannot see) |
| `match` although a constant differs | 4 | 0 |
| cmovcc / setcc conditions | all wrong (`count`) | all right |
| an opposite condition with the same blocks | `block-order` | `values` |

Seed 6: 2 of 10,644 judged. No crash in 68,236 pairs. What it found: the condition rules were for jcc only; `je` /
`jne` with nothing moved is a wrong condition, not a layout; `jl` / `jle` was described as signed / unsigned; two moves
that traded places paired up as an operand width; and tsweep's keys masked every number of the image's address range, so
`0x3200000` and `0x3280000` (100 << 19, 101 << 19) were equal for bdiff, rdiff and every tool built on them. Where our
side knows its relocations a number without one is now a constant (`tsweep.address_range`). **[C]**

The other compilers (`--builds`, seed 8, 100 functions, 3,882 pairs each, never used for a fix): 13.10.3052 2 of 3,581
judged contradicted, 14.00 3 of 3,583, 15.00.30729.1 3 of 3,579; no crash. An inverted branch whose two arms have one
shape once addresses are masked (`push X; call F` both) stays `block-order`: an exchange of the arms would look the same.

The oracle abstains on mixed differences (6% of the pairs), and permutations of the source seldom give a pure register
difference on this compiler (about 20 rows a seed): the register classes rest on the sets above.

### 4.2 Split functions (2026-12-21)

LgoEvaluateZero (0x1006d150, cl 17.00 x86; the original has 3,354 instructions, 1,424 before its table) **[C]**:

| pair | before | after |
|---|---|---|
| the original against itself | match, n 1422/1422 | match, n 3353/3353 |
| against the object of a split build | structure, n 1422/1404 | calls, n 3353/3442 |
| against the same build's listing | structure, n 1422/3442 | calls, n 3353/3442 |
| that listing against that object | - | match, n 3442/3442 |

By case, on their best build: 41 rows, count 18, slots 8, issue-order 5, block-order 3, calls 3, match 2, structure 1,
tail-merge 1, and 2 cases that only leave the switch. Their own cut of the same pair, written for this function alone, has 43
rows: count 18, slots 8, issue-order 5, block-order 3, calls 4, match 4, structure 1; its 2 more matches are those 2 cases.
Two rows read differently: a copied tail is `tail-merge` here and `count` there, and case 318 goes on into another case on
both sides, so it ends there here (`count`) and takes that case's calls along there (`calls`).

Existing rows: 6,392 orig.s files are read as before except the two of that function and two listings that start at
address 0, where a member offset was taken for a table (15 of 1,696 and 4 of 1,491 instructions read). 2,981 x86 listing /
original pairs (Spore, M&B, Fallout 3) keep bdiff, rdiff and class; regdiff drops on 5 of them, by the 9 or 16 table rows it
counted. On x64 a jump's target was never found in an image above 4 GB, so 884 Fallout 4 pairs changed in class 100 times:
80 went from `block-order` to `match` (all of them byte matches) and 20 to `block-order`, and 15 bdiffs rose by 1 or 2; the
two read by hand (0x140480c70, 0x14035d330) are the 1 and 2 bytes their forced builds were known to differ in.
656 functions of c2.dll and c1xx.dll with a table, listed 3,000 bytes too far, keep no row of the next function.
tests/oddsyntax seed 9 (17.00 x64 and x86, 13.10.3052; 17,586 pairs of objects): no verdict changed.

## 5. Limits

- 32-bit code that reads thread-local variables (`__declspec(thread)`): a draft that is not linked does not know a variable's
  offset in the TLS block (`_v[eax]`), the original has it (`[eax+4]`), so each access counts in bdiff and as `values: 4/A`.
  17.00 x64 is not affected. The index and the array (`__tls_index`, `fs:__tls_array`) compare as equal.
- Two loads exchanged around an equality compare in different places (`mov ecx, [rdi]; cmp [rsp+80], ecx` against
  `mov ecx, [rsp+80]; cmp [rdi], ecx`) is still `count`, not operand order.

- `issue-order` with a scratch register that differs too can be the scratch pick's doing: a register taken again too
  early pins the instructions that still need it. In M&B 0046b940 the original keeps -1.0f in edx and issues its
  stores late, ours has it in eax, so both stores must come before `lea eax, [esp+12]`; 0041b960 and 0052ba10 are the
  same with ecx. The class stays `issue-order`; the next step says to start with `c2trace.py scratch --why`.
- A tail that both sides reach by a `jmp`, shared from an earlier instruction on in one of them (M&B 0051c5a0: `lea`,
  `mov`, `push` in front of the join copied in the original, in other registers), is `count` and not `tail-merge`: the
  copied run does not end in `ret` / `jmp`. `c2trace.py merges` is the better next step there.
- A biased pointer whose start is a masked global's address is plain `values` outside a loop.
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
  class, every perturbation kind, a /FAsc listing and a batch manifest; Mount & Blade's three points on hand-made
  functions and x86 / x64 objects the test writes (no game bytes).
- `tools/coff.py` `Object`: the object reader (x86 and x64), with a function's cold parts.
- `tools/jumptables.py`: the tables in a listing (shared with tsweep and c2judge); `tools/neartriage_cases.py`: `--by-case`.
- Batch manifests: JSONL rows `{"name", "orig" | "image" + "va" + "size", "draft", "func"?, "src"?, "flags"?,
  "truth"?}`; `truth` is a class, `class/sub`, or a list of acceptable ones. A directory holds `NAME.orig.s` +
  `NAME.draft.{s,asm,cod,obj}` or `NAME/orig.s` + `NAME/draft.{s,asm,cod,obj}`.
