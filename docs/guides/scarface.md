# c2scope for the Scarface decompilation (cl 13.10.3052)

For contributors to [scarface_decomp](https://github.com/scarface-decomp/scarface_decomp), and for anyone else matching
code from Visual C++ .NET 2003. Their [COMPILER_NOTES.md](https://github.com/scarface-decomp/scarface_decomp/blob/main/docs/COMPILER_NOTES.md)
records which spelling gives which bytes, measured with thousands of small compiles. c2scope answers the next question:
*why did the compiler do that in this function, and what has to change?* The two fit together.

**Read this first.** c2scope loads a tracer into a private copy of Microsoft's `c2.dll`, and its rules come from
disassembling that DLL. Scarface's HELP_WANTED 1.12 and COMPILER_NOTES ask contributors to study the compiler only from
its behaviour. Whether c2scope results are welcome there is the maintainers' decision: ask before you use it for a
contribution. Every result below also stands on plain compiles, without a trace.

## Setup

You need [uv](https://docs.astral.sh/uv/), [Rust](https://rustup.rs), wine (not on Windows) and the Visual C++ Toolkit
2003 that the Scarface portal already uses. Its `portal/tools/msvc71` folder (`bin/ include/ lib/`) has the layout
`--from` expects, and setup checks the `c2.dll` hash.

```sh
git clone https://github.com/NoahBPeterson/c2scope && cd c2scope
uv sync
(cd tools/c2rs && cargo build --release)          # rasim, the allocator model
uv run tools/c2build.py setup --c2 13.10.3052 --from ../scarface_decomp/portal/tools/msvc71
```

The README's `setup.py --vs2005` step is for the default 14.00 build. The code of `c2build.py setup` does not need it
for 13.10, and does without a Windows SDK, but this shorter path **has not been tried on a clean machine**: report what
breaks.

Three things that go wrong:

- **Pass `--c2 13.10.3052` to every command** (or `export C2_BUILD=13.10.3052` in the same shell). Without it the
  tools run cl 14.00 and give believable wrong answers.
- **Flags go after `--`, spelled out**: `-- /O2 /Ot /Oy /G7 /Gd /GR /EHsc /Zp4`. In zsh a `$FLAGS` variable arrives as one word.
- **Do not add `/GS-`.** 13.10 has no such switch: it reads it as `/GS` and turns the buffer check *on*.

The tools want the original as text, one instruction per line, `VA mnemonic operands` (`orig.s` below): make it from
your own copy of the game. A near miss needs only its draft for most of these commands.

## From symptom to command

The classes are those of their census of 1,774 open functions. `F` is a decorated name or part of one.

| First difference | Share of blocked bytes | Start with | Rules |
|---|---|---|---|
| not sure which kind | | `neartriage.py orig.s mine.s` | [neartriage.md](../c2/neartriage.md) |
| stack layout: frame size, slots elsewhere | 40.2% | `c2trace.py slots SRC --func F`: every variable's slot, the visiting order, and why each earlier slot was refused. `slotwant.py --want with:A,B` for the edit that makes two share | [slots.md](../c2/slots.md), [frame.md](../c2/frame.md) |
| stack layout: the saved-register set | (in the row above) | `c2trace.py regs SRC --func F`; `constregs.py SRC --func F` when the extra register holds a constant | [regalloc.md](../c2/regalloc.md), [immcand.md](../c2/immcand.md) |
| exception frame | 29.9% | a draft with the objects in place: `il2c_lift.py lift EXE VA --size N` writes many exception states as C++ scopes. Then `c2trace.py regs --why`, and `helpersweep.py` for registers | [lift2il.md](../c2/lift2il.md) "EH scopes" |
| float / x87 | 8.4% | `symkeys.py sites SRC --func F --asm-vs orig.s` for operand order; `rasim need stack:V` for a value kept on the stack | [x87.md](../c2/x87.md) sections 1 and 11 |
| the starter does not compile, or is far off | 5.5% | `il2c_lift.py lift EXE VA --size N`: C++ written from the machine code, often byte for byte. The registry credits it with about 2,000 functions already | [lift2il.md](../c2/lift2il.md) |
| a missing or extra instruction | 7.4% | `icount.py SRC --func F --asm-vs orig.s`: the pass that made or removed each one | [icount.md](../c2/icount.md) |
| instruction order | 2.4% | `schedwant.py SRC --func F --asm-vs orig.s`: the dependence that must go | [sched.md](../c2/sched.md) |
| registers, ESI EDI EBX EBP | 2.1% | `c2trace.py regs --export s.json`, then `rasim need s.json 'a>b'` | [regalloc.md](../c2/regalloc.md) |
| registers, EAX ECX EDX | (in the row above) | `c2trace.py scratch --export s.json`, then `rasim scratch s.json want:tN=eax` | [regalloc.md](../c2/regalloc.md) section 6 |
| `[a+b]` against `[b+a]` | | `addrwhy.py SRC --func F --asm-vs orig.s` | [symkeys.md](../c2/symkeys.md) section 14 |
| a tail shared or duplicated | 3.1% | `c2trace.py merges SRC --func F` | [il_fg.md](../c2/il_fg.md) section 7 |
| is it only the compiler's choices? | | `c2force.py SRC --func F --asm-vs orig.s`: a forced match says the source is right and names the choice. It is never a match | [c2force.md](../c2/c2force.md) |

`rasim` is `tools/c2rs/target/release/rasim`; the others are `uv run tools/NAME.py`.

## Worked examples

Examples 1 to 3 are functions from their
[parked list](https://github.com/scarface-decomp/scarface_decomp/blob/main/reports/parked/PARKED.md), checked byte for
byte and reference by reference against an Xbox build of the game. Their sources stay in their repository (GPL-3.0);
only the change is described here.

### 1. Two registers swapped: Xbox `0x002446A0`, 80 to 109 of 109 bytes

`node` and `parent` sat in each other's registers. Parked after four shapes of the parent choice, nine type pairs and
all 24 orders of the stores.

```
$ uv run tools/c2trace.py regs xb_002446A0.cpp --func sub_002446A0 --export s.json --c2 13.10.3052 -- /O2 /Ot /Oy /G6 /Gd /GR /Zp4
  pop  var       kind    prio benefit refs  def  -> reg        cands (weight)
    1  t129      temp      41      14    7    4  esi           esi:0 edi:0 ebx:0 ebp:0
    2  parent    local     38      12    6   22  edi           edi:0 ebx:0 ebp:0
$ rasim need s.json 'parent>t129'
parent (38, def 22) before t129 (41, def 4): slack -3  (VIOLATED)
20 single edits tried, 6 satisfy every constraint (deficit now 4):
  deficit    0  ref:parent:4:2               block 4 (w=1 P=3; refs imm0 parentId parent)
```

`parent` loses by 3, and one more mention of it in the block that chooses it is enough. The draft assigned the default
once, for both failing tests. Giving each test its own assignment adds the mention:

```cpp
if (parentId != ROOT_ID) {
    parent = &table[parentId];
    if (parent->parent == 0) parent = &root;
} else
    parent = &root;
```

The two assignments become one instruction after registers are given out, so nothing but the registers changes. This is
the "late clean-up" their notes ask about: the count is taken before identical tails are merged.

### 2. A load one instruction early: Xbox `0x000CE430`, 239 to 248 of 248 bytes

`schedwant.py SRC --func vfunc_06 --asm-vs orig.s` replays the scheduler, finds the first wrong choice and lists the
smallest changes that give the original's order:

```
   WANTED ns:2-1
   WANTED cut:2>13(mem-anti)
   WANTED cut:2>5(mem-anti)
```

Node 2 is the load of a global id and `mem-anti` means "a later store might overwrite it". So the original's compiler
knew that no store could: the global is file-local. Their notes have this rule for stores; here it applies to a load.
The registry already held the evidence, a start-up function that fills this global from a name, which is what
`static unsigned int id = MakeId("...", 0);` compiles to.

### 3. One byte, `shr` for `sar`: Xbox `0x0029F810` and `0x002C49B0`

A grey level `(R*76 >> 8) + (G*149 >> 8) + (B*29 >> 8)`. With the usual signed `Red()` the sum came out in the wrong order;
an unsigned one fixed the order and cost one wrong byte. Three-term sums are sorted by a weight whose low part is a hash
of internal symbol numbers:

```
$ uv run tools/symkeys.py sites draft.cpp --func sub_0029F810 --pass 2 ...       (colours added by hand)
K   44 pass 2 line  111 OPADD      1st (?h091d ..)     SU1 n5 h091d        green
                                   2nd (?h07e4 ..)     SU1 n4 h07e4        blue
                                   3rd (?h072d ..)     SU1 n4 h072d        red
$ uv run tools/symkeys.py keys draft.cpp --func sub_0029F810 ...
   40 glob  7    _DAT_004BD500          the colour
   48 glob  7    _DAT_004BD500+2        its red byte, numbered when the optimiser first splits it off
```

Red must gain `0x7e4 - 0x72d = 0xb7`, and each number is worth 0x20: **six** more. Compiled with n extra globals
mentioned after the line: five gives the old order, six gives 1375 of 1375 bytes. The signed accessor was right all
along, and the real function mentions at least six more globals (dead branches of an inlined SDK helper would do it
[I]). Those extra mentions are a *diagnosis*, not a source to submit.

`0x002C09C0` (1277 of 1279) is the same kind of difference in two addresses. Its note blamed the compiler's build. With
some 450 more compiler symbols before the copy, both flip and the function matches, so the build is not the cause:
the real function contains more inlined code than the draft.

### 4. Why three zeros make no register, but two and four do

Their "Not settled" list asks why exactly three stores of 0 after `if (a) f(a);` give immediates while two or four give a
zero register. [tests/data/guides/zero_register.cpp](../../tests/data/guides/zero_register.cpp):

```
$ uv run tools/constregs.py tests/data/guides/zero_register.cpp --func T::two --c2 13.10.3052 -- /O2 /G7
  const 0 (const)  prio 10 (list position 3 of 3)  benefit 3  refs dword 5 + 1 load(s)  avail at queue {ebx,ebp,esi,edi}
```

| function | zeros stored | zeros counted | benefit | code |
|---|---|---|---|---|
| `two` | 2 | 4 | 3 | `xor edi, edi` |
| `two_plus` (two zeros and a 5) | 2 | 2 | 1 | immediates |
| `three` | 3 | 3 | 2 | immediates |
| `four` | 4 | 4 | 3 | `xor edi, edi` |

The benefit is the counted stores less one for the load, and a callee-saved register is kept only from 3 up
([immcand.md](../c2/immcand.md) section 6). A final block of one or two instructions is copied into both arms *before* the count
and merged again afterwards, so two stores count as four. Three instructions are not copied. `two_plus` is the
prediction that follows, and it holds.

A store to offset 0 of the object is not counted at all: `mov [esi], 0` has no displacement to save, so a register gains
nothing ([immcand.md](../c2/immcand.md) section 6). When the first zeroed member lies there, two and four zeros give
immediates as well and it takes five (24 compiles, `/G6` and `/G7`).

### 5. Which locals share a stack slot

Their table says a local of the function's own scope never shares. That holds for locals whose **address is taken**. Plain ones
share whenever their lives do not overlap ([tests/data/guides/shared_slot.cpp](../../tests/data/guides/shared_slot.cpp)):

```
$ uv run tools/c2trace.py slots tests/data/guides/shared_slot.cpp --func plain --c2 13.10.3052 -- /O2 /G7
 pos made  offset  size   uses      key  members (name:packer uses/listing refs line)
   0    0      -8     4      5     1250  _a$:3/3 L7, _e$:2/2 L9
```

The general rule ([slots.md](../c2/slots.md) section 1): variables are visited smallest size first, then most used first. Each takes the newest
slot that is free for its whole life, or opens a new one. Small frames keep that order from the lowest address up.
Read backwards on PC `0x005DA1C0`
([issue 637](https://github.com/scarface-decomp/scarface_decomp/issues/637)), it says to give up the hand-made structs:
plain locals put the virtual table load where the issue wants it, and the two unused outputs, which lie lowest in the
original, must have been visited first: smaller, or counted more often, than the draft has them.

## Their rules and the general ones

| COMPILER_NOTES says | The general rule |
|---|---|
| the most used value gets ESI, then EDI, EBX, EBP; a use in a loop counts about eight times | priority is the sum over blocks of uses x pressure x loop weight, less a charge for blocks lived through; the next free register in that order ([regalloc.md](../c2/regalloc.md)). `regs --why a,b` prints the sum |
| `[index+base]` flips with a period of 4 temporaries | the period belongs to the operands: 4 when the pointer is a temporary, 8 when it is a named variable, 1,024 when both are computed values ([symkeys.md](../c2/symkeys.md) sections 0 and 14) |
| of two added members, the one touched first is loaded first; `self = this` re-ranks them | the same hash of symbol numbers: an earlier mention is a lower number, and `self` adds symbols |
| a store to a global holds later reads back unless it is `static` | an edge in the scheduler's dependence graph; `schedwant.py` names the edge and which declarations remove it |
| `mov ecx, obj` before the pushes when a parameter is one or two bytes | also decides where a temporary's `lea ecx` goes. The parked PC `0x005C18B0` (420 of 444) needs `bool` for a value the draft declares `int`; three matched functions in the registry already declare it so |

## What they measured that c2scope does not document

Credit to the Scarface contributors; useful leads for our specs:

- the exact array sizes at which a fill or copy aligns the frame (129 bytes, or 2,001 when a stack parameter is read);
- the order of `push -1`, the handler and `mov eax, fs:[0]` as a function of the registers the first block saves;
- the state numbers of exception frames, and which spelling gives which number.

## What c2scope cannot do for them yet

- No tool explains an exception-frame *difference* between a draft and the original on 13.10 (their second largest
  class): the lifter drafts such frames, and after that their own notes are the better guide.
- `realize.py` and `rwsweep.py` found neither the fix of example 1 nor those for PC `0x005F9210`, `0x004C91F0` and
  `0x004ED760`: they rarely restructure an `if`. Read the model's answer and write the restructuring yourself.
- A forced match needs the original's listing, so it cannot run from a near-miss note alone.
